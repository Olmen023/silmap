//go:build !linux || !cgo

package sensor

import "testing"

// TestLiveSourceUnavailable checks that on a non-(linux+cgo) build live capture
// refuses to start and the stub yields nothing, so only offline -pcap works.
func TestLiveSourceUnavailable(t *testing.T) {
	if _, err := NewLiveSource("eth0", DefaultBPF, DefaultSnaplen); err == nil {
		t.Error("NewLiveSource should be unavailable on this build")
	}
	var ls LiveSource
	if ls.Frames() != nil {
		t.Error("stub LiveSource.Frames should be nil")
	}
	if err := ls.Close(); err != nil {
		t.Errorf("stub LiveSource.Close should be a no-op, got %v", err)
	}
}
