package store

import (
	"testing"
	"time"
)

// TestMemoryMergesByMAC checks that a MAC-only sighting and a later IP+MAC
// sighting of the same machine collapse into one host, with the IP filled in.
func TestMemoryMergesByMAC(t *testing.T) {
	m := NewMemory()
	now := time.Now()

	// DHCP discover: MAC known, IP not yet assigned.
	id1, err := m.UpsertHost("", "aa:bb:cc:dd:ee:ff", "eth0", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddHostname(id1, "laptop"); err != nil {
		t.Fatal(err)
	}

	// Later ARP: same MAC, now carrying an IP.
	id2, err := m.UpsertHost("10.0.0.5", "aa:bb:cc:dd:ee:ff", "eth0", now)
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("expected the same host id, got %d then %d", id1, id2)
	}

	hs := m.Hosts()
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
