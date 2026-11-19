package store

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestMemoryConcurrentAccess hammers the in-memory store from many goroutines
// at once. The store guards all state with a mutex, so this must complete
// without a data race (run under `go test -race`) or a panic, and end with a
// consistent host count.
func TestMemoryConcurrentAccess(t *testing.T) {
	m := NewMemory()
	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	now := time.Now()

	for w := 0; w < workers; w++ {
		go func(w int) {
			defer wg.Done()
			ip := fmt.Sprintf("10.0.0.%d", w+1)
			mac := fmt.Sprintf("aa:bb:cc:00:00:%02d", w+1)
			for i := 0; i < 50; i++ {
				id, err := m.UpsertHost(ip, mac, "eth0", now)
				if err != nil {
					t.Errorf("UpsertHost: %v", err)
					return
				}
				_ = m.AddHostname(id, "host")
				_ = m.AddService(id, "", "afp")
				_ = m.AddOSGuess(id, "Windows", 0.9, "dhcp")
				_ = m.AddNetFact("gateway", ip)
				_ = m.AddWantedName(ip, "BACKUP")
				_ = m.Hosts()     // concurrent read
				_ = m.NetFacts()  // concurrent read
				_ = m.Conflicts() // concurrent read
			}
		}(w)
	}
	wg.Wait()

	// Each worker used a distinct (IP, MAC), so exactly `workers` hosts exist.
	if got := len(m.Hosts()); got != workers {
		t.Errorf("host count = %d, want %d after concurrent upserts", got, workers)
	}
}
