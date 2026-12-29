// Package store persists observations and the derived entity graph. Two
// backends implement Store: an in-memory one and a SQLite one (one file per
// engagement). Everything derives from the append-only observations table.
package store

import (
	"bytes"
	"errors"
	"maps"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"silmap/internal/fingerprint"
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
CREATE TABLE IF NOT EXISTS host_ips (
    host_id INTEGER NOT NULL, ip TEXT NOT NULL,
    UNIQUE(host_id, ip)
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
-- One row per (requester, target) pair of the ARP who-has traffic, with the
-- earliest request (UTC). IF NOT EXISTS adds it to an older database.
CREATE TABLE IF NOT EXISTS arp_requests (
    mac TEXT NOT NULL, ip TEXT NOT NULL, target TEXT NOT NULL, first_seen TEXT NOT NULL,
    UNIQUE(mac, ip, target)
);
CREATE TABLE IF NOT EXISTS net_facts (
    kind TEXT NOT NULL, value TEXT NOT NULL,
    UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS host_sources (
    host_id INTEGER NOT NULL, protocol TEXT NOT NULL,
    UNIQUE(host_id, protocol)
);
CREATE TABLE IF NOT EXISTS vrrp_vips (
    ip TEXT NOT NULL, mac TEXT NOT NULL,
    UNIQUE(ip, mac)
);
-- The (source IP, source MAC) bindings kept for Conflicts, at most MaxMACsPerIP
-- MACs per IP (first come, first kept); a binding over the cap stays in the
-- observation log but is not recorded here. See SQLite.SaveObservation.
CREATE TABLE IF NOT EXISTS ip_macs (
    ip TEXT NOT NULL, mac TEXT NOT NULL,
    UNIQUE(ip, mac)
);
-- Frame MACs of routed datagrams, set aside by RoutedSource: not bindings,
-- counted by Conflicts only for an IP that has one.
CREATE TABLE IF NOT EXISTS routed_ips (
    ip TEXT NOT NULL, mac TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
    UNIQUE(ip, mac)
);
-- Store.Truncated: the new elements each cap dropped, kept across runs so a
-- reused database still reports a cap an earlier capture filled. IF NOT EXISTS
-- adds it to a database written before it existed.
CREATE TABLE IF NOT EXISTS truncated (
    key TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0
);
-- Facts about the database file itself. host_ip_cap: every host was written by a
-- silmap that refuses a full host's new address whole (see OpenSQLite).
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY, value TEXT NOT NULL
);
-- UpsertHost looks a host up by mac, or by ip when the MAC is unknown (only
-- among the hosts without one: any number of MACs can share an ip);
-- AddWantedName checks whether a name is already known.
CREATE INDEX IF NOT EXISTS hosts_mac ON hosts(mac);
CREATE INDEX IF NOT EXISTS hosts_ip ON hosts(ip);
CREATE INDEX IF NOT EXISTS hosts_ip_nomac ON hosts(ip) WHERE mac IS NULL OR mac='';
CREATE INDEX IF NOT EXISTS wanted_names_name ON wanted_names(name);
-- Conflicts groups the observations by src_ip, counts distinct src_mac, then
-- reads (src_ip, src_mac, ts) of the IPs with several MACs: this index covers
-- both without touching the table.
CREATE INDEX IF NOT EXISTS observations_ip_mac ON observations(src_ip, src_mac, ts)
  WHERE src_ip != '' AND src_mac != '';
`

// ErrHostIPsFull is returned by UpsertHost (with the host's id) when it
// refused a new address because the host already holds MaxPerHost. It is not a
// failure of the store: see Store.UpsertHost.
var ErrHostIPsFull = errors.New("store: host IP list is full, address refused")

// ErrHostsFull is returned by UpsertHost (with id 0) when it refused a NEW host
// because the store already holds MaxHosts. Like ErrHostIPsFull it is not a
// failure of the store: see Store.UpsertHost.
var ErrHostsFull = errors.New("store: host table is full, new host refused")

// Store persists raw observations and the derived host graph.
//
// Error contract of every write method: a value the store refuses, caps or
// already holds, or one for an unknown host id, is NOT an error (a cap is
// counted in Truncated and the call returns nil). The only refusals reported
// through a return value are UpsertHost's two sentinels, ErrHostsFull and
// ErrHostIPsFull. Any other error means the store itself failed, and the
// caller must stop the capture (core.Consume does).
type Store interface {
	SaveObservation(model.Event) error
	// RoutedSource is asked about a routed datagram (model.Event.Routed) before
	// it is recorded: true when ip is already bound to some MAC, so the event is
	// recorded as any other; false when it is not, so the caller must leave the
	// frame's MAC (the router's) out of it. In that case (ip, mac) is kept apart,
	// under the caps of the bindings, and counts in Conflicts once ip is bound.
	// A host then listed by ip alone is taken over by the first NEW MAC host
	// seen at that address (UpsertHost).
	RoutedSource(ip, mac string, ts time.Time) (bound bool, err error)
	// UpsertHost creates or refreshes a host and returns its id. A host holds at
	// most MaxPerHost addresses: when ip is NEW and the list is full, it is
	// refused, counted in Truncated()["host-ips"], NOTHING else of the host
	// changes (not even its last_seen) and the host's id comes back with
	// ErrHostIPsFull. The caller must then not attach anything the event
	// carried to that host: it was learnt at an address the host does not
	// record, so the report's per-address scope check cannot vouch for it.
	// The store also holds at most MaxHosts hosts: a NEW host past that is
	// refused, counted in Truncated()["hosts"], and comes back with id 0 and
	// ErrHostsFull (the caller attaches nothing; existing hosts keep updating).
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
	// AddARPRequest records that the host mac/ip ARP-requested target at ts:
	// one entry per (mac, ip, target), keeping the earliest ts whatever the
	// arrival order. It is ignored with an empty target, with neither mac nor
	// ip, or with a zero ts (which says nothing about the request rate). At
	// most MaxARPRequests pairs are kept.
	AddARPRequest(mac, ip, target string, ts time.Time) error
	// ARPRequests returns the pairs sorted by MAC, IP and Target. One with
	// neither MAC nor IP is a target asked for by an unknown host (a SQLite
	// database written before the pairs were kept); its First means nothing.
	ARPRequests() []ARPRequest
	// AddNetFact records a segment-level infrastructure fact (kind is e.g.
	// "gateway", "dns" or "domain"); like wanted names, these are network-wide.
	AddNetFact(kind, value string) error
	NetFacts() []NetFact
	// Conflicts reports IPs seen bound to more than one MAC across the capture
	// (possible ARP spoofing / IP conflict), derived from the observation log;
	// one whose MACs were seen one after another is marked Sequential.
	Conflicts() []IPConflict
	Hosts() []model.Host
	// LegacyHostIPs reports whether hosts read from this store may hold data
	// learnt at an address a full host refused (a database written, even in
	// part, by a silmap that merged it): the report then drops a full host.
	// Always false for the in-memory store.
	LegacyHostIPs() bool
	// Truncated counts, per cap, the NEW elements dropped because the cap was
	// already reached (first come, first kept): "facts:<kind>", "hosts", "ip-macs", "conflict-ips",
	// "host-ips", "host-names",
	// "host-services", "os-families", "os-signals", "wanted-names",
	// "wanted-queriers", "wanted-ips", "arp-requests" and "vrrp-pairs". A duplicate of a stored
	// element is not a drop. nil when nothing was dropped. The in-memory store
	// counts this run; SQLite keeps the counts in the database, so a reused
	// database also reports the drops of earlier runs (see SQLite.Truncated).
	Truncated() map[string]int
	// ReadErr returns the first error a read (Hosts, NetFacts, Wanted*,
	// Conflicts, Truncated) hit, or nil: those methods return what they could
	// read, so a caller must check this before trusting a short or empty
	// result. Always nil for the in-memory store.
	ReadErr() error
	Close() error
}

// Keys of Store.Truncated, one per cap; a fact kind's cap is truncFactKey(kind).
const (
	truncHostNames      = "host-names"
	truncHostIPs        = "host-ips"
	truncHosts          = "hosts"
	truncIPMACs         = "ip-macs"
	truncConflictIPs    = "conflict-ips"
	truncHostServices   = "host-services"
	truncOSFamilies     = "os-families"
	truncOSSignals      = "os-signals"
	truncWantedNames    = "wanted-names"
	truncWantedQueriers = "wanted-queriers"
	truncWantedIPs      = "wanted-ips"
	truncARPRequests    = "arp-requests"
	truncVRRPPairs      = "vrrp-pairs"
	truncObservations   = "observations"
)

func truncFactKey(kind string) string { return "facts:" + kind }

// copyCounts returns a copy of a drop counter, or nil when nothing was dropped,
// so both backends report "no truncation" the same way.
func copyCounts(m map[string]int) map[string]int {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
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
	// Expected lists the MACs in this conflict that legitimately claim the IP:
	//   - a first-hop redundancy protocol (FHRP) virtual MAC — the address a
	//     standby group answers for the virtual gateway IP (added by the report
	//     layer, see report.BuildInventory);
	//   - the nodes of a VRRP cluster without virtual MAC (keepalived without
	//     use_vmac, or any VRRP implementation without virtual MAC): each node
	//     takes the VIP over with its own MAC on failover. The store marks
	//     them only when the IP is a VIP that VRRP advertised, EVERY MAC in
	//     the conflict sent a VRRP advertisement for that very VIP, and none
	//     is an FHRP virtual MAC (that group is not a vmac-less cluster); one
	//     other claimant leaves the conflict unmarked. VRRP is unauthenticated:
	//     an intruder that also forges VRRP for the VIP is marked as a node.
	// When non-empty, every other MAC in the conflict is suspect.
	Expected []string `json:"expected_macs,omitempty"`
	// Sequential marks a conflict whose MACs were each seen over a window that
	// never overlaps another's, with at least reassignGap of silence between
	// consecutive windows: the IP was reused over time (most likely a DHCP lease
	// reassigned, e.g. a phone rotating a random MAC), not claimed by two hosts
	// at once. It is context, not a downgrade: a passive sensor does not see a
	// quiet victim, so an ARP takeover of a host that simply said nothing looks
	// the same, and the report keeps it a warning and a finding. Never set on
	// infrastructure (a gateway, DNS or DHCP server, a CDP/LLDP management IP,
	// a VRRP VIP), with an FHRP virtual MAC, or when Expected is set.
	Sequential bool `json:"sequential,omitempty"`
	// Seen holds, for a Sequential conflict, each MAC's sighting window in
	// chronological order, so the operator can judge the reassignment.
	Seen []ConflictSighting `json:"seen,omitempty"`
}

// ConflictSighting is the window over which one MAC was seen with a conflict's
// IP: its first and last observation.
type ConflictSighting struct {
	MAC   string    `json:"mac"`
	First time.Time `json:"first_seen"`
	Last  time.Time `json:"last_seen"`
}

// reassignGap is the least silence between one MAC's last sighting of an IP
// and the next MAC's first for a conflict to read as the IP being reused over
// time (Sequential) rather than contested. Ten minutes rules out a spoofer
// alternating with its victim within a capture, while a lease handed to
// another device after the first left still fits.
const reassignGap = 10 * time.Minute

// conflictInfraKinds are the NetFact kinds whose IPs are infrastructure: a
// conflict on one of them is never downgraded to Sequential (a gateway that
// changes MAC is exactly what an impersonation looks like).
var conflictInfraKinds = []string{"gateway", "dns", "dhcp-server", "mgmt-ip"}

// infraFactIP is the IP of an infrastructure fact value: a "mgmt-ip" value is
// "IP (device)", the others are the bare IP.
func infraFactIP(v string) string {
	if i := strings.Index(v, " ("); i > 0 {
		return v[:i]
	}
	return v
}

// sighting is the window over which one (IP, MAC) binding was observed. As for
// hosts, first only moves backward and last only forward, so the window does
// not depend on the order the events (or pcaps) arrive in.
type sighting struct{ first, last time.Time }

// addSighting widens the (ip, mac) window in b to cover t. A NEW ip when b
// already tracks maxConflictIPs of them is not recorded (refused is
// truncConflictIPs), nor is a NEW mac for an ip that already holds maxMACsPerIP
// (truncIPMACs); refused is "" when the sighting was recorded (an already-held
// mac always widens its window). Used by the in-memory store and by the SQLite
// Conflicts read, whose input is already capped.
func addSighting(b map[string]map[string]sighting, ip, mac string, t time.Time) (refused string) {
	macs := b[ip]
	w, ok := macs[mac]
	if macs == nil && len(b) >= maxConflictIPs {
		return truncConflictIPs
	}
	if !ok && len(macs) >= maxMACsPerIP {
		return truncIPMACs
	}
	if macs == nil {
		macs = map[string]sighting{}
		b[ip] = macs
	}
	switch {
	case !ok:
		w = sighting{first: t, last: t}
	default:
		if t.Before(w.first) {
			w.first = t
		}
		if t.After(w.last) {
			w.last = t
		}
	}
	macs[mac] = w
	return ""
}

// sequentialSightings returns the MACs' windows in chronological order and
// true when they are pairwise disjoint with at least reassignGap between
// consecutive ones. Sorted by first sighting, each window starting reassignGap
// after the previous one ends implies every pair is disjoint, so with three or
// more MACs a single overlap keeps the conflict contested. A zero (unknown)
// time never reads as a reassignment.
func sequentialSightings(ms []string, macs map[string]sighting) ([]ConflictSighting, bool) {
	seen := make([]ConflictSighting, 0, len(ms))
	for _, m := range ms {
		w := macs[m]
		if w.first.IsZero() || w.last.IsZero() {
			return nil, false
		}
		seen = append(seen, ConflictSighting{MAC: m, First: w.first, Last: w.last})
	}
	sort.Slice(seen, func(i, j int) bool {
		if !seen[i].First.Equal(seen[j].First) {
			return seen[i].First.Before(seen[j].First)
		}
		return seen[i].MAC < seen[j].MAC
	})
	for i := 1; i < len(seen); i++ {
		if seen[i].First.Sub(seen[i-1].Last) < reassignGap {
			return nil, false
		}
	}
	return seen, true
}

// conflictsFrom builds the IP-conflict list from the (ip → mac → window) seen
// bindings: the IPs with more than one distinct MAC, sorted, each with its
// MACs sorted. vrrp maps each VRRP-advertised VIP to the MACs that advertised
// it; a conflict whose MACs all advertised its IP gets them all as Expected (a
// keepalived failover, not spoofing). infra holds the infrastructure IPs
// (conflictInfraKinds). A conflict that is not infrastructure, not a VRRP VIP,
// has no FHRP virtual MAC and no Expected MAC is marked Sequential when its
// windows qualify (sequentialSightings). Shared by both store backends.
func conflictsFrom(bindings map[string]map[string]sighting, vrrp map[string]map[string]bool, infra map[string]bool) []IPConflict {
	var out []IPConflict
	for ip, macs := range bindings {
		if len(macs) < 2 {
			continue
		}
		ms := make([]string, 0, len(macs))
		allVRRP := len(vrrp[ip]) > 0
		anyFHRP := false
		for m := range macs {
			ms = append(ms, m)
			_, virtual := fingerprint.FHRPVirtual(m)
			if virtual {
				anyFHRP = true
			}
			if virtual || !vrrp[ip][m] {
				allVRRP = false
			}
		}
		sort.Strings(ms)
		c := IPConflict{IP: ip, MACs: ms}
		if allVRRP {
			c.Expected = append([]string(nil), ms...)
		}
		if len(c.Expected) == 0 && !anyFHRP && !infra[ip] && len(vrrp[ip]) == 0 {
			if seen, ok := sequentialSightings(ms, macs); ok {
				c.Sequential, c.Seen = true, seen
			}
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return lessIP(out[i].IP, out[j].IP) })
	return out
}

// Memory is an in-memory Store, used when no engagement DB file is given.
type Memory struct {
	mu sync.Mutex
	// bindings is every (source IP → source MAC) pair seen in an observation
	// with both set, with the window it was seen over: all Conflicts needs from
	// the log, so the events themselves are not kept (they would grow by the
	// whole event on every packet).
	bindings map[string]map[string]sighting
	// routed is every (source IP → frame MAC) pair RoutedSource left out of
	// bindings, under the same caps. See withRouted.
	routed   map[string]map[string]sighting
	byKey    map[string]*model.Host
	byID     map[int64]*model.Host
	wanted   map[string]map[string]bool // queried name → set of querier IPs
	wantedIP map[string]bool            // IPs ARP-requested (who-has targets)
	arp      map[arpKey]time.Time       // (requester, target) → first request, UTC
	facts    map[NetFact]bool
	nfacts   map[string]int // facts held per kind
	// osg accumulates OS guesses per host: hostID → family → signal → confidence.
	// The projected OS fields on each Host are recomputed from this on every add.
	osg map[int64]map[string]map[string]float64
	// vrrp maps each VIP a VRRP advertisement listed to the MACs that sent it
	// (see vrrpPairs); bounded at MaxFactsPerKind pairs, like vrrp_vips.
	vrrp   map[string]map[string]bool
	nvrrp  int
	nextID int64
	// trunc counts the new elements each cap dropped (see Store.Truncated).
	trunc map[string]int
}

var _ Store = (*Memory)(nil)

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		bindings: map[string]map[string]sighting{},
		routed:   map[string]map[string]sighting{},
		byKey:    map[string]*model.Host{},
		byID:     map[int64]*model.Host{},
		wanted:   map[string]map[string]bool{},
		wantedIP: map[string]bool{},
		arp:      map[arpKey]time.Time{},
		facts:    map[NetFact]bool{},
		nfacts:   map[string]int{},
		osg:      map[int64]map[string]map[string]float64{},
		vrrp:     map[string]map[string]bool{},
		trunc:    map[string]int{},
	}
}

// Truncated returns how many new elements each cap dropped (nil if none).
func (m *Memory) Truncated() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return copyCounts(m.trunc)
}

// ReadErr is always nil: in-memory reads cannot fail.
func (m *Memory) ReadErr() error { return nil }

// vrrpPairs returns the (VIP, sender MAC) pairs a VRRP advertisement carries:
// one per advertised virtual IP, keyed by the MAC it was sent from. Nothing for
// any other protocol or without a source MAC. The observation log keeps no
// VIPs (they ride in Event.Routers), so both backends record these pairs at
// SaveObservation for Conflicts to recognise a VRRP failover.
func vrrpPairs(e model.Event) [][2]string {
	if e.Protocol != model.ProtoVRRP || e.SrcMAC == "" {
		return nil
	}
	// A group that advertises from its virtual MAC is no vmac-less cluster:
	// its VIP is the virtual MAC's, and a node pair must not be learnt from it.
	if _, virtual := fingerprint.FHRPVirtual(e.SrcMAC); virtual {
		return nil
	}
	var out [][2]string
	for _, vip := range e.Routers {
		if vip != "" {
			out = append(out, [2]string{vip, e.SrcMAC})
		}
	}
	return out
}

// AddWantedName records that querier asked for name. Bounded: a NEW name is
// dropped once MaxWantedNames distinct names are held, and a NEW querier of a
// name once it already has maxQueriersPerName (first come, first kept).
func (m *Memory) AddWantedName(querier, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if name == "" {
		return nil
	}
	qs := m.wanted[name]
	if qs == nil {
		if len(m.wanted) >= wantedNameCap {
			m.trunc[truncWantedNames]++
			return nil // at the cap: a new name is dropped
		}
		qs = map[string]bool{}
		m.wanted[name] = qs
	}
	if querier != "" && !qs[querier] {
		if len(qs) >= querierCap {
			m.trunc[truncWantedQueriers]++
			return nil // at the cap: a new querier is dropped
		}
		qs[querier] = true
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

// AddWantedIP records an IP that was ARP-requested. A NEW IP is dropped once
// MaxWantedIPs distinct IPs are held.
func (m *Memory) AddWantedIP(ip string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ip == "" || m.wantedIP[ip] {
		return nil
	}
	if len(m.wantedIP) >= wantedIPCap {
		m.trunc[truncWantedIPs]++
		return nil // at the cap: a new IP is dropped
	}
	m.wantedIP[ip] = true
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

// arpKey is the identity of one ARP (requester, target) pair.
type arpKey struct{ mac, ip, target string }

// ignoredARPRequest reports what AddARPRequest does not record: no target, no
// requester at all, or no time.
func ignoredARPRequest(mac, ip, target string, ts time.Time) bool {
	return target == "" || mac == "" && ip == "" || ts.IsZero()
}

// AddARPRequest records one requester asking for target (see Store).
func (m *Memory) AddARPRequest(mac, ip, target string, ts time.Time) error {
	if ignoredARPRequest(mac, ip, target, ts) {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := arpKey{mac, ip, target}
	first, known := m.arp[k]
	switch {
	case !known && len(m.arp) >= arpRequestCap:
		m.trunc[truncARPRequests]++ // at the cap: a new pair is dropped
	case !known || ts.Before(first):
		m.arp[k] = ts.UTC()
	}
	return nil
}

// ARPRequests returns the pairs, sorted by MAC, IP and Target.
func (m *Memory) ARPRequests() []ARPRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ARPRequest, 0, len(m.arp))
	for k, first := range m.arp {
		out = append(out, ARPRequest{MAC: k.mac, IP: k.ip, Target: k.target, First: first})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.MAC != b.MAC {
			return a.MAC < b.MAC
		}
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		return a.Target < b.Target
	})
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
	if m.nfacts[kind] >= MaxFactsPerKind {
		m.trunc[truncFactKey(kind)]++
		return nil // at the cap: a new value is dropped
	}
	m.facts[nf] = true
	m.nfacts[kind]++
	return nil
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

// SaveObservation records what Conflicts needs from an event: its (source IP,
// source MAC) binding and the window it was seen over when both are set, and
// its VRRP (VIP, MAC) pairs.
func (m *Memory) SaveObservation(e model.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.SrcIP != "" && e.SrcMAC != "" {
		if key := addSighting(m.bindings, e.SrcIP, e.SrcMAC, e.Timestamp); key != "" {
			m.trunc[key]++
		}
	}
	for _, p := range vrrpPairs(e) {
		vip, mac := p[0], p[1]
		if m.vrrp[vip][mac] {
			continue // already present
		}
		if m.nvrrp >= MaxFactsPerKind {
			m.trunc[truncVRRPPairs]++
			continue // at the cap: a new pair is dropped
		}
		if m.vrrp[vip] == nil {
			m.vrrp[vip] = map[string]bool{}
		}
		m.vrrp[vip][mac] = true
		m.nvrrp++
	}
	return nil
}

// RoutedSource, see Store.
func (m *Memory) RoutedSource(ip, mac string, ts time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.bindings[ip]) > 0 {
		return true, nil
	}
	if key := addSighting(m.routed, ip, mac, ts); key != "" {
		m.trunc[key]++
	}
	return false, nil
}

// withRouted returns the bindings Conflicts works on: to each IP that has a
// binding it adds the frame MACs RoutedSource set aside for it, so a forwarder
// seen before the address's owner still shows as a second claimant. An IP with
// no binding of its own stays out: that is ordinary routing. Each side is capped
// on its own, so an IP can show up to twice maxMACsPerIP MACs. bindings is not
// modified.
func withRouted(bindings, routed map[string]map[string]sighting) map[string]map[string]sighting {
	if len(routed) == 0 {
		return bindings
	}
	out := maps.Clone(bindings)
	for ip, macs := range routed {
		if len(bindings[ip]) == 0 {
			continue
		}
		merged := maps.Clone(bindings[ip])
		for mac, w := range macs {
			if old, ok := merged[mac]; ok {
				if old.first.Before(w.first) {
					w.first = old.first
				}
				if old.last.After(w.last) {
					w.last = old.last
				}
			}
			merged[mac] = w
		}
		out[ip] = merged
	}
	return out
}

// LegacyHostIPs is always false: the in-memory store is written only by this
// version, within this run.
func (m *Memory) LegacyHostIPs() bool { return false }

// UpsertHost creates or refreshes a host keyed by (IP, MAC); a new address that
// the host's full list refuses returns ErrHostIPsFull and changes nothing else.
// Sightings may arrive out of order (several pcaps of one engagement), so
// LastSeen only moves forward and FirstSeen only moves backward: LastSeen never
// precedes FirstSeen.
func (m *Memory) UpsertHost(ip, mac, iface string, ts time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := identityKey(ip, mac)
	// A new MAC at an address listed without one because it was only seen
	// routed takes that row over: one address, one host.
	if mac != "" && ip != "" && m.byKey[k] == nil && len(m.routed[ip]) > 0 {
		if h := m.byKey[identityKey(ip, "")]; h != nil {
			delete(m.byKey, identityKey(ip, ""))
			h.MAC = mac
			m.byKey[k] = h
		}
	}
	if h, ok := m.byKey[k]; ok {
		// A new address the full list refuses is counted and nothing else of
		// the host changes, not even LastSeen (see Store.UpsertHost).
		ips, dropped := addCapped(h.IPs, ip)
		if dropped {
			m.trunc[truncHostIPs]++
			return h.ID, ErrHostIPsFull
		}
		h.IPs = ips
		if ts.After(h.LastSeen) {
			h.LastSeen = ts
		}
		if ts.Before(h.FirstSeen) {
			h.FirstSeen = ts
		}
		if h.IP == "" && ip != "" {
			h.IP = ip
		}
		// No MAC to fill in: a host found by a MAC key was created with that
		// MAC, and one found by an IP key is only looked up without a MAC.
		return h.ID, nil
	}
	// A NEW host past the cap is refused (existing hosts above keep updating).
	if len(m.byID) >= maxHostsLimit {
		m.trunc[truncHosts]++
		return 0, ErrHostsFull
	}
	m.nextID++
	h := &model.Host{ID: m.nextID, IP: ip, MAC: mac, Iface: iface, FirstSeen: ts, LastSeen: ts}
	h.IPs, _ = addCapped(nil, ip)
	m.byKey[k] = h
	m.byID[h.ID] = h
	return h.ID, nil
}

// AddHostname attaches a hostname to a host if not already present.
func (m *Memory) AddHostname(hostID int64, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil {
		var dropped bool
		if h.Hostnames, dropped = addCapped(h.Hostnames, name); dropped {
			m.trunc[truncHostNames]++
		}
	}
	return nil
}

// AddService records a service a host offers.
func (m *Memory) AddService(hostID int64, _ model.Protocol, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil {
		var dropped bool
		if h.Services, dropped = addCapped(h.Services, name); dropped {
			m.trunc[truncHostServices]++
		}
	}
	return nil
}

// AddOSGuess records an OS family inference from one signal and recomputes the
// winning family. Distinct signals that agree on a family corroborate it
// (noisy-OR); the highest corroborated confidence wins. The signal keeps the
// best confidence seen for that (family, signal) pair. Families and signals
// per host are capped at maxOSFamilies and maxOSSignals.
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
		if len(fams) >= maxOSFamilies {
			m.trunc[truncOSFamilies]++
			return nil // at the cap: a new family is dropped
		}
		sigs = map[string]float64{}
		fams[family] = sigs
	}
	if _, seen := sigs[signal]; !seen && len(sigs) >= maxOSSignals {
		m.trunc[truncOSSignals]++
		return nil // at the cap: a new signal is dropped
	}
	if confidence > sigs[signal] {
		sigs[signal] = confidence
	}
	h.OS, h.OSConfidence, h.OSSignals = combineOSGuesses(fams)
	return nil
}

// AddDomainRel records the host's domain and/or role. The first non-empty
// domain wins, and so does the first role, with one exception: "dc" may
// replace a role of "server" or "workstation" only. This keeps the result
// independent of arrival order: a DC's Browser announcement ("server" or
// "workstation") and its DOMAIN<1c> ("dc") arrive in any order, and without
// the upgrade the first one seen would win. "dc" never replaces "network-device" or "phone"
// (CDP/NDP/EIGRP/RIP) and is never replaced. Trade-off: a forged late <1c> can
// relabel only a NetBIOS server or workstation as "dc"; before, it could do
// that by arriving first, so the spoofing power is unchanged in kind. The
// SQLite store (AddDomainRel and the Hosts projection) must stay in step.
func (m *Memory) AddDomainRel(hostID int64, domain, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil {
		if domain != "" && h.Domain == "" {
			h.Domain = domain
		}
		if role != "" && (h.Role == "" || (role == "dc" && (h.Role == "server" || h.Role == "workstation"))) {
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

// Conflicts reports IPs bound to more than one MAC across the observations.
func (m *Memory) Conflicts() []IPConflict {
	m.mu.Lock()
	defer m.mu.Unlock()
	infra := map[string]bool{}
	for f := range m.facts {
		for _, k := range conflictInfraKinds {
			if f.Kind == k {
				infra[infraFactIP(f.Value)] = true
			}
		}
	}
	return conflictsFrom(withRouted(m.bindings, m.routed), m.vrrp, infra)
}

// Hosts returns a snapshot of discovered hosts, sorted by IP then MAC.
func (m *Memory) Hosts() []model.Host {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.Host, 0, len(m.byID))
	for _, h := range m.byID {
		c := *h
		ipv4First(&c)
		out = append(out, c)
	}
	sortHosts(out)
	return out
}

// ipv4First makes a host's primary address an IPv4 one whenever it has any:
// IPv4 addresses come first in IPs, in arrival order, then the IPv6 ones in
// arrival order, and IP is IPs[0] if that is IPv4. A host that was first seen
// over IPv6 (a Neighbor Discovery or DHCPv6 packet, a link-local address)
// therefore reports the IPv4 it later answers ARP with as its address, and
// keeps the IPv6 ones as secondary. A host with no IPv4 keeps the IPv6 address
// it was first seen with. It is applied when hosts are read, by both backends,
// so a database written before this rule reads the same as a new one, and the
// stored first address (which the per-host cap and the IP-keyed lookups use)
// never changes. IPs is replaced, not edited in place: the caller's slice may be
// shared with the store.
func ipv4First(h *model.Host) {
	if len(h.IPs) < 2 {
		return
	}
	out := make([]string, 0, len(h.IPs))
	for _, ip := range h.IPs {
		if isIPv4(ip) {
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return
	}
	for _, ip := range h.IPs {
		if !isIPv4(ip) {
			out = append(out, ip)
		}
	}
	h.IPs = out
	h.IP = out[0]
}

// isIPv4 reports whether s is a textual IPv4 address.
func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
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

// maxPerHost bounds a per-host string list (hostnames, services, IPs), so a
// host flooding distinct names cannot bloat memory or the report. Well above
// what a real host announces.
const maxPerHost = MaxPerHost

// MaxPerHost is maxPerHost, exported for the report filter: a host whose IP
// list is full may have dropped further addresses unseen.
const MaxPerHost = 64

// MaxFactsPerKind bounds the distinct values stored per infrastructure-fact
// kind (gateway, dns, route, …), so a crafted DHCP/RIP flood cannot grow memory
// or the database without limit. Well above what a real segment advertises.
// Exported so writers (core) can stop at the cap instead of amplifying writes.
const MaxFactsPerKind = 256

// MaxHosts bounds the hosts a store holds (the in-memory host map, or the
// SQLite hosts table and the per-host rows hanging off it), so a flood of
// frames with random source MACs or IPs (DHCP starvation, ARP storms) cannot
// grow the host inventory without limit. (The SQLite observation log has its
// own cap, MaxObservations.) Once reached, a NEW host is refused
// (UpsertHost returns ErrHostsFull and Truncated()["hosts"] counts it) while
// the hosts already held keep updating. Far above any real segment; a database
// that already holds more is never trimmed, only closed to new hosts.
const MaxHosts = 65536

// MaxConflictIPs bounds the distinct source IPs tracked for Conflicts (the
// in-memory bindings, or the SQLite ip_macs rows), so a flood of random source
// IPs cannot grow them without limit. A NEW IP past it is not tracked (first
// come, first kept) and Truncated()["conflict-ips"] counts it: a conflict on
// that IP would go unseen, so the report treats the inventory as truncated.
const MaxConflictIPs = MaxHosts

// MaxMACsPerIP bounds the distinct source MACs recorded per source IP for
// Conflicts. Past it a NEW MAC for that IP is not recorded (first come, first
// kept) and Truncated()["ip-macs"] counts it; the IP stays flagged as a
// conflict, since it already holds more than one MAC. A real conflict involves
// two or three MACs; the observation log is bounded separately (MaxObservations).
const MaxMACsPerIP = 16

// MaxObservations bounds the rows of the SQLite observation log, so a flood
// (or just a very long capture) cannot fill the disk, which would also stop the
// fail-closed audit log. The log keeps its FIRST rows: past the cap a new event
// is not appended and Truncated()["observations"] counts it, while everything
// else (hosts, names, facts, the ip_macs bindings, VRRP pairs) keeps updating.
// The windows Conflicts derives from the log (Sequential, Seen) are then no
// longer complete, so Conflicts stops labelling any conflict Sequential once the
// cap has been hit. The in-memory store keeps no log and has no such cap.
const MaxObservations = 2_000_000

// maxHostsLimit, maxMACsPerIP and maxConflictIPs are the limits the stores apply: the exported
// documented values, as variables only so tests can lower them to reach the cap
// without sixty thousand inserts.
var (
	maxHostsLimit  = MaxHosts
	maxMACsPerIP   = MaxMACsPerIP
	maxConflictIPs = MaxConflictIPs
	// maxObservations is MaxObservations, a variable only so tests can lower it.
	maxObservations = MaxObservations
)

// maxOSFamilies and maxOSSignals bound the OS guesses kept per host: distinct
// families, and distinct signals per family. fingerprint.OS accepts any hint
// (every distinct DHCP vendor class is a new signal), so without a cap a host
// could grow them, and the recomputation on each add, without limit. A new
// family or signal over the cap is dropped (first come, first kept); a known
// one still keeps its best confidence. Far above what one real host shows.
const (
	maxOSFamilies = 16
	maxOSSignals  = 16
)

// MaxWantedNames bounds the distinct names queried over LLMNR/NBT-NS, and
// maxQueriersPerName the distinct hosts recorded as asking for one name, so a
// query flood cannot grow memory or the database without limit. A new name or
// querier over the cap is dropped. Well above a real segment.
const (
	MaxWantedNames     = 4096
	maxQueriersPerName = 256 // a corporate segment's hosts all asking for "wpad"
)

// MaxWantedIPs bounds the distinct ARP-requested (who-has) IPs kept, so an ARP
// sweep of a large range cannot grow memory or the database without limit; a
// new IP over the cap is dropped. Covers a full /16, so a legitimate sweep of
// a large range does not crowd out the IPs asked for later.
const MaxWantedIPs = 65536

// MaxARPRequests caps the distinct (MAC, IP, target) pairs kept for
// ARPRequests: a sweep of a whole /16 plus the ordinary traffic. Past it a new
// pair is dropped; a known one still takes an earlier time.
const MaxARPRequests = 131072

// wantedNameCap, querierCap and wantedIPCap are the caps in force; tests
// lower them to exercise the limit without thousands of inserts (each one is
// slow on SQLite under the race detector).
var (
	wantedNameCap = MaxWantedNames
	querierCap    = maxQueriersPerName
	wantedIPCap   = MaxWantedIPs
	arpRequestCap = MaxARPRequests
)

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func addUnique(s []string, v string) []string {
	s, _ = addCapped(s, v)
	return s
}

// addCapped appends v to s unless it is empty or already there; dropped
// reports a NEW value refused because s already holds maxPerHost.
func addCapped(s []string, v string) (out []string, dropped bool) {
	if v == "" {
		return s, false
	}
	for _, x := range s {
		if x == v {
			return s, false
		}
	}
	if len(s) >= maxPerHost {
		return s, true
	}
	return append(s, v), false
}

// ARPRequest is one (requester, target) pair of the ARP who-has traffic: the
// host MAC/IP asked for Target, for the first time at First. It is what the
// report needs to tell a host looking for its neighbours from one sweeping a
// range.
type ARPRequest struct {
	MAC, IP string // the requester
	Target  string
	First   time.Time // earliest request seen, UTC
}
