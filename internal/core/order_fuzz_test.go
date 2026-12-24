package core

import (
	"encoding/json"
	"sort"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

// FuzzEventOrder feeds the same events (the parity fuzzer's alphabet, with
// duplicate timestamps and backward clock jumps) in arrival order, reversed
// and rotated, and checks the inventory does not depend on the order: one
// engagement's pcaps may be loaded in any order. By design some things do
// depend on arrival: a host keyed by its MAC keeps the first IP to arrive, the
// first non-empty domain, role and device win, hostnames/services/sources
// keep arrival order, and a cap keeps the first N values. So those fields are
// compared only for presence, those lists as sets, and an input that hits any
// cap is skipped.
func FuzzEventOrder(f *testing.F) {
	// Sightings of one IP by two MACs, an hour apart and out of order.
	f.Add([]byte{0, 1, 1, 60, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 0})
	// Equal timestamps with names, services, OS hints, queries and facts.
	f.Add([]byte{2, 2, 6, 9, 0xff, 1, 0x7f, 7, 3, 3, 5, 9, 0x27, 2, 0x80, 7, 1, 2, 6, 9, 0x8d, 4, 0, 7})
	// Routed NetBIOS before its address is bound to another MAC.
	f.Add([]byte{134, 1, 1, 0, 1, 0, 0, 0, 0, 1, 2, 5, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		var events, withRouted []model.Event
		for i := 0; i+parityRecord <= len(data) && len(events) < 64; i += parityRecord {
			e := parityEvent(data[i : i+parityRecord])
			withRouted = append(withRouted, e)
			// Whether a routed event keeps its MAC depends on what is bound
			// when it arrives, by design: only the conflicts must agree then.
			e.Routed = false
			events = append(events, e)
		}
		if len(events) < 2 {
			return
		}
		n := len(events)
		reversed := make([]model.Event, n)
		rotated := make([]model.Event, n)
		for i, e := range events {
			reversed[n-1-i] = e
			rotated[(i+n/2)%n] = e
		}
		backwards := make([]model.Event, n)
		for i, e := range withRouted {
			backwards[n-1-i] = e
		}
		wantC, cappedC := orderConflicts(t, withRouted)
		if gotC, _ := orderConflicts(t, backwards); !cappedC && gotC != wantC {
			t.Fatalf("order changes the conflicts of routed events\narrival: %s\nreversed: %s", wantC, gotC)
		}
		want, capped := orderSnapshot(t, events)
		if capped {
			return // which values a cap keeps depends on arrival, by design
		}
		orders := map[string][]model.Event{"reversed": reversed}
		if n > 2 { // with two events, rotating is reversing
			orders["rotated"] = rotated
		}
		for name, evs := range orders {
			if got, _ := orderSnapshot(t, evs); got != want {
				t.Fatalf("%s order changes the inventory\narrival: %s\n%s: %s", name, want, name, got)
			}
		}
	})
}

// orderConflicts is the conflicts of an in-memory store fed events, and whether
// any cap dropped a value.
func orderConflicts(t *testing.T, events []model.Event) (string, bool) {
	t.Helper()
	s := store.NewMemory()
	feed(t, s, events)
	out, err := json.Marshal(s.Conflicts())
	if err != nil {
		t.Fatal(err)
	}
	return string(out), len(s.Truncated()) > 0
}

// orderSnapshot is paritySnapshot of an in-memory store fed events, with the
// order-dependent-by-design parts listed on FuzzEventOrder reduced, and
// whether any cap dropped a value.
func orderSnapshot(t *testing.T, events []model.Event) (string, bool) {
	t.Helper()
	s := store.NewMemory()
	feed(t, s, events)
	capped := len(s.Truncated()) > 0
	var snap map[string]any
	if err := json.Unmarshal([]byte(paritySnapshot(t, s)), &snap); err != nil {
		t.Fatal(err)
	}
	sortStrings := func(v any) {
		if l, ok := v.([]any); ok {
			sort.Slice(l, func(i, j int) bool { return l[i].(string) < l[j].(string) })
		}
	}
	hosts, _ := snap["Hosts"].([]any)
	for _, h := range hosts {
		m := h.(map[string]any)
		for _, k := range []string{"ips", "hostnames", "services", "sources"} {
			sortStrings(m[k])
		}
		for _, k := range []string{"domain", "role", "device"} {
			m[k] = m[k] != nil
		}
		if mac, _ := m["mac"].(string); mac != "" {
			m["ip"] = m["ip"] != nil // keyed by MAC: the first IP to arrive wins
		}
	}
	// Re-sort by the identity key: the MAC, or the IP of a MAC-less host.
	key := func(h any) string {
		m := h.(map[string]any)
		mac, _ := m["mac"].(string)
		ip, _ := m["ip"].(string) // a string only for a MAC-less host
		return mac + "|" + ip
	}
	sort.Slice(hosts, func(i, j int) bool { return key(hosts[i]) < key(hosts[j]) })
	out, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return string(out), capped
}
