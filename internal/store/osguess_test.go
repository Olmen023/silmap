package store

import (
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// TestMemoryOSGuessHighestConfidenceWins checks that the OS inference with the
// highest confidence wins, regardless of arrival order.
func TestMemoryOSGuessHighestConfidenceWins(t *testing.T) {
	m := NewMemory()
	id, err := m.UpsertHost("10.0.0.5", "aa:bb:cc:dd:ee:ff", "eth0", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	_ = m.AddOSGuess(id, "Device", 0.3, "mdns")  // weak first
	_ = m.AddOSGuess(id, "Windows", 0.9, "dhcp") // strong, should win
	_ = m.AddOSGuess(id, "Linux", 0.7, "dhcp")   // later but weaker, must not override

	h := m.Hosts()[0]
	if h.OS != "Windows" {
		t.Errorf("OS = %q, want Windows", h.OS)
	}
	if h.OSConfidence != 0.9 {
		t.Errorf("OSConfidence = %v, want 0.9", h.OSConfidence)
	}
}

// TestMemoryOSGuessCorroboration checks that two distinct signals that agree on
// a family raise its confidence above either alone (noisy-OR), while a repeated
// sighting of the same signal does not inflate it.
func TestMemoryOSGuessCorroboration(t *testing.T) {
	m := NewMemory()
	id, _ := m.UpsertHost("10.0.0.7", "aa:bb:cc:dd:ee:07", "eth0", time.Now())

	_ = m.AddOSGuess(id, "Windows", 0.9, "dhcp")    // DHCP vendor class
	_ = m.AddOSGuess(id, "Windows", 0.5, "ttl:120") // initial TTL
	_ = m.AddOSGuess(id, "Windows", 0.9, "dhcp")    // repeat: same signal, no inflation

	h := m.Hosts()[0]
	if h.OS != "Windows" {
		t.Fatalf("OS = %q, want Windows", h.OS)
	}
	if h.OSConfidence <= 0.9 || h.OSConfidence >= 1.0 {
		t.Errorf("OSConfidence = %v, want corroborated (>0.9 and <1.0)", h.OSConfidence)
	}
	got := append([]string(nil), h.OSSignals...)
	sort.Strings(got)
	if len(got) != 2 || got[0] != "dhcp" || got[1] != "ttl:120" {
		t.Errorf("OSSignals = %v, want [dhcp ttl:120]", h.OSSignals)
	}
}

// TestSQLiteOSGuessParity checks that the SQLite backend persists every
// (family, signal) pair and projects the same corroborated OS as the in-memory
// store — the old UNIQUE(host_id, family) dropped all but the first signal.
func TestSQLiteOSGuessParity(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	id, err := db.UpsertHost("10.0.0.7", "aa:bb:cc:dd:ee:07", "eth0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddOSGuess(id, "Windows", 0.9, "dhcp"); err != nil {
		t.Fatal(err)
	}
	if err := db.AddOSGuess(id, "Windows", 0.5, "ttl:120"); err != nil {
		t.Fatal(err)
	}

	h := db.Hosts()[0]
	if h.OS != "Windows" {
		t.Fatalf("OS = %q, want Windows", h.OS)
	}
	if h.OSConfidence <= 0.9 || h.OSConfidence >= 1.0 {
		t.Errorf("OSConfidence = %v, want corroborated (>0.9 and <1.0)", h.OSConfidence)
	}
	if len(h.OSSignals) != 2 {
		t.Errorf("OSSignals = %v, want 2 distinct signals persisted", h.OSSignals)
	}
}
