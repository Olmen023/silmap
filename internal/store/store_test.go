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

func TestSQLiteMergesByMAC(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mergeByMAC(t, db)
}
