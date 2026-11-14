package store

import (
	"testing"
	"time"
)

// TestMemorySourcesDedup checks that the protocols that observed a host are
// recorded without duplicates (corroboration).
func TestMemorySourcesDedup(t *testing.T) {
	m := NewMemory()
	id, err := m.UpsertHost("10.0.0.9", "aa:bb:cc:dd:ee:01", "eth0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_ = m.AddSource(id, "arp")
	_ = m.AddSource(id, "mdns")
	_ = m.AddSource(id, "arp") // duplicate, ignored

	h := m.Hosts()[0]
	if len(h.Sources) != 2 {
		t.Fatalf("Sources = %v, want 2 distinct", h.Sources)
	}
}
