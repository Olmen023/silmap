package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// mergeByMAC checks that a MAC-only sighting (e.g. a DHCP discover, or an STP
// BPDU) and a later IP+MAC sighting of the same machine collapse into one host,
// with the IP filled in. Run against both backends for parity.
func mergeByMAC(t *testing.T, s Store) {
	t.Helper()
	now := time.Now()

	// MAC known, IP not yet assigned.
	id1, err := s.UpsertHost("", "aa:bb:cc:dd:ee:ff", "eth0", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddHostname(id1, "laptop"); err != nil {
		t.Fatal(err)
	}

	// Later ARP: same MAC, now carrying an IP.
	id2, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:dd:ee:ff", "eth0", now)
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("expected the same host id, got %d then %d", id1, id2)
	}

	hs := s.Hosts()
	if len(hs) != 1 {
		t.Fatalf("expected 1 host after merge, got %d", len(hs))
	}
	if hs[0].IP != "10.0.0.5" {
		t.Errorf("IP = %q, want 10.0.0.5 (filled from the ARP sighting)", hs[0].IP)
	}
	if len(hs[0].Hostnames) != 1 || hs[0].Hostnames[0] != "laptop" {
		t.Errorf("Hostnames = %v, want [laptop]", hs[0].Hostnames)
	}
}

func TestMemoryMergesByMAC(t *testing.T) { mergeByMAC(t, NewMemory()) }

// TestMemoryCapsPerHostNames checks that a host flooding distinct hostnames is
// bounded, so it cannot bloat memory or the report.
func TestMemoryCapsPerHostNames(t *testing.T) {
	m := NewMemory()
	id, err := m.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		_ = m.AddHostname(id, fmt.Sprintf("name-%d.local", i))
	}
	if n := len(m.Hosts()[0].Hostnames); n != maxPerHost {
		t.Errorf("hostnames = %d, want capped at %d", n, maxPerHost)
	}
}

// netFactCap checks that a flood of distinct values of one infrastructure-fact
// kind is bounded at maxFactsPerKind, that another kind is unaffected, and that
// re-adding an existing value at the cap is fine. Run against both backends for
// parity.
func netFactCap(t *testing.T, s Store) {
	t.Helper()
	// 300 distinct route facts: far more than the per-kind cap.
	for i := 0; i < 300; i++ {
		v := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		if err := s.AddNetFact("route", v); err != nil {
			t.Fatal(err)
		}
	}
	// A second kind stays unaffected by the route cap.
	for i := 0; i < 5; i++ {
		if err := s.AddNetFact("gateway", fmt.Sprintf("10.9.0.%d", i)); err != nil {
			t.Fatal(err)
		}
	}

	facts := s.NetFacts()
	var routes, gateways int
	for _, f := range facts {
		switch f.Kind {
		case "route":
			routes++
		case "gateway":
			gateways++
		}
	}
	if routes != maxFactsPerKind {
		t.Errorf("route facts = %d, want capped at %d", routes, maxFactsPerKind)
	}
	if gateways != 5 {
		t.Errorf("gateway facts = %d, want 5 (another kind must be unaffected)", gateways)
	}

	// Re-adding an existing value at the cap is fine (dedupe, no error).
	if err := s.AddNetFact("route", "10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	after := s.NetFacts()
	if len(after) != len(facts) {
		t.Errorf("re-adding an existing fact changed the count from %d to %d", len(facts), len(after))
	}
}

func TestMemoryNetFactCap(t *testing.T) { netFactCap(t, NewMemory()) }

func TestSQLiteNetFactCap(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "cap-facts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	netFactCap(t, db)
}

func TestSQLiteMergesByMAC(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mergeByMAC(t, db)
}

// hostsNumericOrder checks Hosts() returns hosts ordered by numeric IP value,
// so 10.0.0.3 precedes 10.0.0.20 (a lexical sort would reverse them). Run
// against both backends for parity.
func hostsNumericOrder(t *testing.T, s Store) {
	t.Helper()
	now := time.Now()
	// Insert deliberately out of numeric order, with values a string sort would
	// mis-rank (.100 < .20 < .3 lexically).
	for i, ip := range []string{"10.0.0.20", "10.0.0.3", "10.0.0.100", "10.0.0.2"} {
		if _, err := s.UpsertHost(ip, fmt.Sprintf("aa:bb:cc:00:00:%02d", i), "eth0", now); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, h := range s.Hosts() {
		got = append(got, h.IP)
	}
	want := []string{"10.0.0.2", "10.0.0.3", "10.0.0.20", "10.0.0.100"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("host order = %v, want numeric %v", got, want)
	}
}

func TestHostsNumericOrder(t *testing.T) {
	t.Run("memory", func(t *testing.T) { hostsNumericOrder(t, NewMemory()) })
	t.Run("sqlite", func(t *testing.T) {
		db, err := OpenSQLite(filepath.Join(t.TempDir(), "ord.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		hostsNumericOrder(t, db)
	})
}
