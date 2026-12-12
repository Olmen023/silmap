// Package store persists observations and the derived entity graph. Two
// backends implement Store: an in-memory one and a SQLite one (one file per
// engagement). Everything derives from the append-only observations table.
package store

import (
	"bytes"
	"net"
	"sort"
	"sync"
	"time"

	"silmap/internal/model"
)

// lessIP orders two IP strings by numeric value, so 10.0.0.3 sorts before
// 10.0.0.20 (a plain string sort would reverse them). Non-IP or unparseable
// values fall back to a string compare, and IPv4/IPv6 compare consistently via
// the 16-byte form.
func lessIP(a, b string) bool {
	ipa, ipb := net.ParseIP(a), net.ParseIP(b)
	if ipa == nil || ipb == nil {
		return a < b
	}
	return bytes.Compare(ipa.To16(), ipb.To16()) < 0
}

// combineOSGuesses picks the OS family with the highest corroborated
// confidence for one host. perFamily maps a family to its distinct signals and
// each signal's confidence. Within a family, distinct signals combine by
// noisy-OR (1 - Π(1-cᵢ)), so independent agreeing signals raise confidence
// while repeated sightings of the same signal do not (same key, kept once). A
// single signal keeps its own confidence exactly. Returns the winning family,
// its combined confidence and its sorted signals, or ("", 0, nil) when empty.
func combineOSGuesses(perFamily map[string]map[string]float64) (family string, conf float64, signals []string) {
	for fam, sigs := range perFamily {
		var combined float64
		if len(sigs) == 1 {
			for _, c := range sigs {
				combined = c
			}
		} else {
			p := 1.0
			for _, c := range sigs {
				p *= 1 - c
			}
			combined = 1 - p
		}
		const eps = 1e-9
		better := combined > conf+eps
		tie := combined > conf-eps && combined < conf+eps
		switch {
		case family == "", better:
			family, conf, signals = fam, combined, sortedKeys(sigs)
		case tie && len(sigs) > len(signals):
			family, conf, signals = fam, combined, sortedKeys(sigs)
		case tie && len(sigs) == len(signals) && fam < family:
			family, conf, signals = fam, combined, sortedKeys(sigs)
		}
	}
	return family, conf, signals
}

func sortedKeys(m map[string]float64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Schema is the SQLite DDL for the on-disk engagement store.
const Schema = `
CREATE TABLE IF NOT EXISTS observations (
    id       INTEGER PRIMARY KEY,
    ts       TEXT NOT NULL,
    protocol TEXT NOT NULL,
    iface    TEXT, src_ip TEXT, src_mac TEXT,
    hostname TEXT, service TEXT, domain TEXT, role TEXT, os_hint TEXT, summary TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    ip TEXT, mac TEXT, iface TEXT, vendor TEXT, device TEXT, first_seen TEXT, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS hostnames (
    host_id INTEGER NOT NULL, name TEXT NOT NULL,
    UNIQUE(host_id, name)
);
CREATE TABLE IF NOT EXISTS services (
    host_id INTEGER NOT NULL, protocol TEXT, name TEXT,
    UNIQUE(host_id, protocol, name)
);
CREATE TABLE IF NOT EXISTS os_guesses (
    host_id INTEGER NOT NULL, family TEXT, confidence REAL, signal TEXT,
    UNIQUE(host_id, family, signal)
);
CREATE TABLE IF NOT EXISTS domain_rels (
    host_id INTEGER NOT NULL, domain TEXT, role TEXT,
    UNIQUE(host_id, domain, role)
);
CREATE TABLE IF NOT EXISTS wanted_names (
    querier TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
    UNIQUE(querier, name)
);
CREATE TABLE IF NOT EXISTS wanted_ips (
    ip TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS net_facts (
    kind TEXT NOT NULL, value TEXT NOT NULL,
    UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS host_sources (
    host_id INTEGER NOT NULL, protocol TEXT NOT NULL,
    UNIQUE(host_id, protocol)
);
`

// Store persists raw observations and the derived host graph.
type Store interface {
	SaveObservation(model.Event) error
	UpsertHost(ip, mac, iface string, ts time.Time) (int64, error)
	AddHostname(hostID int64, name string) error
	AddService(hostID int64, proto model.Protocol, name string) error
	AddOSGuess(hostID int64, family string, confidence float64, signal string) error
	AddDomainRel(hostID int64, domain, role string) error
	SetVendor(hostID int64, vendor string) error
	// SetDevice records the advertised hardware model (first non-empty wins).
	SetDevice(hostID int64, device string) error
	// AddSource records that a protocol observed this host (corroboration).
	AddSource(hostID int64, proto string) error
	// AddWantedName records that querier asked for name (LLMNR/NBT-NS). The
	// name is network-wide intel; the querier is the host that asked, which —
	// when the name never resolves — is a concrete LLMNR/NBT-NS poisoning
	// (Responder) candidate. querier may be "" if the source IP is unknown.
	AddWantedName(querier, name string) error
	WantedNames() []string
	// WantedQueriers maps every queried name to the sorted list of hosts that
	// asked for it; the list is empty when no source IP was known.
	WantedQueriers() map[string][]string
	// AddWantedIP records an IP a host ARP-requested (who-has). One that never
	// announces itself is a silent host — a candidate target.
	AddWantedIP(ip string) error
	WantedIPs() []string
	// AddNetFact records a segment-level infrastructure fact (kind is e.g.
	// "gateway", "dns" or "domain"); like wanted names, these are network-wide.
	AddNetFact(kind, value string) error
	NetFacts() []NetFact
	// Conflicts reports IPs seen bound to more than one MAC across the capture
	// (possible ARP spoofing / IP conflict), derived from the observation log.
	Conflicts() []IPConflict
	Hosts() []model.Host
	Close() error
}

// NetFact is a network-wide infrastructure fact learned passively, e.g.
// {"gateway", "10.0.0.1"} or {"dns", "10.0.0.2"} from a DHCP offer.
type NetFact struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// IPConflict is an IP address observed bound to more than one MAC, a classic
// sign of ARP spoofing / gateway impersonation (or a stale lease reassigned).
type IPConflict struct {
	IP   string   `json:"ip"`
	MACs []string `json:"macs"`
	// Expected lists the MACs in this conflict that are a first-hop redundancy
	// protocol (FHRP) virtual MAC — the legitimate address a standby group
	// answers for the virtual gateway IP. When non-empty, every other MAC in
	// the conflict is suspect. Populated by the report layer, never the store.
	Expected []string `json:"expected_macs,omitempty"`
}

// conflictsFrom builds the IP-conflict list from a set of (ip → macs) seen
// bindings: the IPs with more than one distinct MAC, sorted, each with its
// MACs sorted. Shared by both store backends.
func conflictsFrom(bindings map[string]map[string]bool) []IPConflict {
	var out []IPConflict
	for ip, macs := range bindings {
		if len(macs) < 2 {
			continue
		}
		ms := make([]string, 0, len(macs))
		for m := range macs {
			ms = append(ms, m)
		}
		sort.Strings(ms)
		out = append(out, IPConflict{IP: ip, MACs: ms})
	}
	sort.Slice(out, func(i, j int) bool { return lessIP(out[i].IP, out[j].IP) })
	return out
}

// Memory is an in-memory Store, used when no engagement DB file is given.
type Memory struct {
	mu       sync.Mutex
	obs      []model.Event
	byKey    map[string]*model.Host
	byID     map[int64]*model.Host
	wanted   map[string]map[string]bool // queried name → set of querier IPs
	wantedIP map[string]bool            // IPs ARP-requested (who-has targets)
	facts    map[NetFact]bool
	// osg accumulates OS guesses per host: hostID → family → signal → confidence.
	// The projected OS fields on each Host are recomputed from this on every add.
	osg    map[int64]map[string]map[string]float64
	nextID int64
}

var _ Store = (*Memory)(nil)

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		byKey:    map[string]*model.Host{},
		byID:     map[int64]*model.Host{},
		wanted:   map[string]map[string]bool{},
		wantedIP: map[string]bool{},
		facts:    map[NetFact]bool{},
		osg:      map[int64]map[string]map[string]float64{},
	}
}

// AddWantedName records that querier asked for name.
func (m *Memory) AddWantedName(querier, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if name == "" {
		return nil
	}
	if m.wanted[name] == nil {
		m.wanted[name] = map[string]bool{}
	}
	if querier != "" {
		m.wanted[name][querier] = true
	}
	return nil
}

// WantedNames returns the queried names, sorted.
func (m *Memory) WantedNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.wanted))
	for n := range m.wanted {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// WantedQueriers maps every queried name to the sorted querier IPs (empty
// when no source IP was known).
func (m *Memory) WantedQueriers() map[string][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string][]string, len(m.wanted))
	for name, qs := range m.wanted {
		list := make([]string, 0, len(qs))
		for q := range qs {
			list = append(list, q)
		}
		sort.Strings(list)
		out[name] = list
	}
	return out
}

// AddWantedIP records an IP that was ARP-requested.
func (m *Memory) AddWantedIP(ip string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ip != "" {
		m.wantedIP[ip] = true
	}
	return nil
}

// WantedIPs returns the ARP-requested IPs, sorted.
func (m *Memory) WantedIPs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.wantedIP))
	for ip := range m.wantedIP {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// AddNetFact records a segment-level infrastructure fact. Like the per-host
// lists, each kind is bounded: once a kind already holds MaxFactsPerKind
// distinct values, a NEW value is silently dropped (existing values still
// dedupe), so a crafted DHCP/RIP flood cannot grow memory without limit.
func (m *Memory) AddNetFact(kind, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if kind == "" || value == "" {
		return nil
	}
	nf := NetFact{Kind: kind, Value: value}
	if m.facts[nf] {
		return nil // already present (dedupe)
	}
	if m.countKind(kind) >= MaxFactsPerKind {
		return nil // at the cap: a new value is dropped
	}
	m.facts[nf] = true
	return nil
}

// countKind returns how many distinct values of kind are already stored.
func (m *Memory) countKind(kind string) int {
	n := 0
	for f := range m.facts {
		if f.Kind == kind {
			n++
		}
	}
	return n
}

// NetFacts returns the infrastructure facts, sorted by kind then value.
func (m *Memory) NetFacts() []NetFact {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]NetFact, 0, len(m.facts))
	for f := range m.facts {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// identityKey keys a host by MAC when known (a NIC is unique), else by IP, so
// a MAC-only sighting (e.g. a DHCP discover) and a later IP+MAC sighting of
// the same machine merge into one host.
func identityKey(ip, mac string) string {
	if mac != "" {
		return "m:" + mac
	}
	return "i:" + ip
}

// SaveObservation appends an event to the append-only log.
func (m *Memory) SaveObservation(e model.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.obs = append(m.obs, e)
	return nil
}

// UpsertHost creates or refreshes a host keyed by (IP, MAC). Sightings may
// arrive out of order (several pcaps of one engagement), so LastSeen only moves
// forward and FirstSeen only moves backward: LastSeen never precedes FirstSeen.
func (m *Memory) UpsertHost(ip, mac, iface string, ts time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := identityKey(ip, mac)
	if h, ok := m.byKey[k]; ok {
		if ts.After(h.LastSeen) {
			h.LastSeen = ts
		}
		if ts.Before(h.FirstSeen) {
			h.FirstSeen = ts
		}
		if h.IP == "" && ip != "" {
			h.IP = ip
		}
		if h.MAC == "" && mac != "" {
			h.MAC = mac
		}
		return h.ID, nil
	}
	m.nextID++
	h := &model.Host{ID: m.nextID, IP: ip, MAC: mac, Iface: iface, FirstSeen: ts, LastSeen: ts}
	m.byKey[k] = h
	m.byID[h.ID] = h
	return h.ID, nil
}

// AddHostname attaches a hostname to a host if not already present.
func (m *Memory) AddHostname(hostID int64, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil {
		h.Hostnames = addUnique(h.Hostnames, name)
	}
	return nil
}

// AddService records a service a host offers.
func (m *Memory) AddService(hostID int64, _ model.Protocol, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil {
		h.Services = addUnique(h.Services, name)
	}
	return nil
}

// AddOSGuess records an OS family inference from one signal and recomputes the
// winning family. Distinct signals that agree on a family corroborate it
// (noisy-OR); the highest corroborated confidence wins. The signal keeps the
// best confidence seen for that (family, signal) pair.
func (m *Memory) AddOSGuess(hostID int64, family string, confidence float64, signal string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.byID[hostID]
	if h == nil || family == "" {
		return nil
	}
	fams := m.osg[hostID]
	if fams == nil {
		fams = map[string]map[string]float64{}
		m.osg[hostID] = fams
	}
	sigs := fams[family]
	if sigs == nil {
		sigs = map[string]float64{}
		fams[family] = sigs
	}
	if confidence > sigs[signal] {
		sigs[signal] = confidence
	}
	h.OS, h.OSConfidence, h.OSSignals = combineOSGuesses(fams)
	return nil
}

// AddDomainRel records the host's domain and/or role (first non-empty wins).
func (m *Memory) AddDomainRel(hostID int64, domain, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil {
		if domain != "" && h.Domain == "" {
			h.Domain = domain
		}
		if role != "" && h.Role == "" {
			h.Role = role
		}
	}
	return nil
}

// SetVendor records the NIC vendor (first non-empty wins).
func (m *Memory) SetVendor(hostID int64, vendor string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil && h.Vendor == "" {
		h.Vendor = vendor
	}
	return nil
}

// SetDevice records the hardware model (first non-empty wins).
func (m *Memory) SetDevice(hostID int64, device string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil && h.Device == "" {
		h.Device = device
	}
	return nil
}

// AddSource records a protocol that observed the host.
func (m *Memory) AddSource(hostID int64, proto string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil {
		h.Sources = addUnique(h.Sources, proto)
	}
	return nil
}

// Conflicts reports IPs bound to more than one MAC across the observation log.
func (m *Memory) Conflicts() []IPConflict {
	m.mu.Lock()
	defer m.mu.Unlock()
	bindings := map[string]map[string]bool{}
	for _, e := range m.obs {
		if e.SrcIP == "" || e.SrcMAC == "" {
			continue
		}
		if bindings[e.SrcIP] == nil {
			bindings[e.SrcIP] = map[string]bool{}
		}
		bindings[e.SrcIP][e.SrcMAC] = true
	}
	return conflictsFrom(bindings)
}

// Hosts returns a snapshot of discovered hosts, sorted by IP then MAC.
func (m *Memory) Hosts() []model.Host {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.Host, 0, len(m.byID))
	for _, h := range m.byID {
		out = append(out, *h)
	}
	sortHosts(out)
	return out
}

// sortHosts orders hosts numerically by IP, then by MAC. Hosts are keyed by
// MAC, so two of them can share an IP (an FHRP virtual MAC and an impostor
// both claiming the virtual gateway): the MAC tie-break keeps the order
// deterministic. Shared by both store backends.
func sortHosts(hs []model.Host) {
	sort.Slice(hs, func(i, j int) bool {
		if hs[i].IP != hs[j].IP {
			return lessIP(hs[i].IP, hs[j].IP)
		}
		return hs[i].MAC < hs[j].MAC
	})
}

// Close is a no-op for the in-memory store.
func (m *Memory) Close() error { return nil }

// maxPerHost bounds a per-host string list (hostnames, services), so a host
// flooding distinct names cannot bloat memory or the report. Well above what a
// real host announces.
const maxPerHost = 64

// MaxFactsPerKind bounds the distinct values stored per infrastructure-fact
// kind (gateway, dns, route, …), so a crafted DHCP/RIP flood cannot grow memory
// or the database without limit. Well above what a real segment advertises.
// Exported so writers (core) can stop at the cap instead of amplifying writes.
const MaxFactsPerKind = 256

func addUnique(s []string, v string) []string {
	if v == "" {
		return s
	}
	for _, x := range s {
		if x == v {
			return s
		}
	}
	if len(s) >= maxPerHost {
		return s
	}
	return append(s, v)
}
