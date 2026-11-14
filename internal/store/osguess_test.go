package store

import (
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

	_ = m.AddOSGuess(id, "Device", 0.3, "mdns")   // weak first
	_ = m.AddOSGuess(id, "Windows", 0.9, "dhcp")  // strong, should win
	_ = m.AddOSGuess(id, "Linux", 0.7, "dhcp")    // later but weaker, must not override

	h := m.Hosts()[0]
	if h.OS != "Windows" {
		t.Errorf("OS = %q, want Windows", h.OS)
	}
	if h.OSConfidence != 0.9 {
		t.Errorf("OSConfidence = %v, want 0.9", h.OSConfidence)
	}
}
