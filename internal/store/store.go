// Package store persists observations and the derived entity graph. Two
// backends implement Store: an in-memory one and a SQLite one (one file per
// engagement). Everything derives from the append-only observations table.
package store

import (
	"sort"
	"sync"
	"time"

	"silmap/internal/model"
)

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
    ip TEXT, mac TEXT, iface TEXT, vendor TEXT, first_seen TEXT, last_seen TEXT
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
    UNIQUE(host_id, family)
);
CREATE TABLE IF NOT EXISTS domain_rels (
    host_id INTEGER NOT NULL, domain TEXT, role TEXT,
    UNIQUE(host_id, domain, role)
);
CREATE TABLE IF NOT EXISTS wanted_names (
    name TEXT NOT NULL UNIQUE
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
	// AddSource records that a protocol observed this host (corroboration).
	AddSource(hostID int64, proto string) error
	// AddWantedName records a name a host queried for (LLMNR/NBT-NS); these
	// are network-wide intel, not tied to a single host.
	AddWantedName(name string) error
	WantedNames() []string
	Hosts() []model.Host
	Close() error
}

// Memory is an in-memory Store, used when no engagement DB file is given.
type Memory struct {
	mu     sync.Mutex
	obs    []model.Event
	byKey  map[string]*model.Host
	byID   map[int64]*model.Host
	wanted map[string]bool
	nextID int64
}

var _ Store = (*Memory)(nil)

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		byKey:  map[string]*model.Host{},
		byID:   map[int64]*model.Host{},
		wanted: map[string]bool{},
	}
}

// AddWantedName records a queried name.
func (m *Memory) AddWantedName(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if name != "" {
		m.wanted[name] = true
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

// UpsertHost creates or refreshes a host keyed by (IP, MAC).
func (m *Memory) UpsertHost(ip, mac, iface string, ts time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := identityKey(ip, mac)
	if h, ok := m.byKey[k]; ok {
		h.LastSeen = ts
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

// AddOSGuess records an OS family inference; the highest-confidence family
// wins.
func (m *Memory) AddOSGuess(hostID int64, family string, confidence float64, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil && (h.OS == "" || confidence > h.OSConfidence) {
		h.OS = family
		h.OSConfidence = confidence
	}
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

// AddSource records a protocol that observed the host.
func (m *Memory) AddSource(hostID int64, proto string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.byID[hostID]; h != nil {
		h.Sources = addUnique(h.Sources, proto)
	}
	return nil
}

// Hosts returns a snapshot of discovered hosts, sorted by IP.
func (m *Memory) Hosts() []model.Host {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.Host, 0, len(m.byID))
	for _, h := range m.byID {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// Close is a no-op for the in-memory store.
func (m *Memory) Close() error { return nil }

func addUnique(s []string, v string) []string {
	if v == "" {
		return s
	}
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
