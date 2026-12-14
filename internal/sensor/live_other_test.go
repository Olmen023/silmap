//go:build !(linux && cgo) && !(windows && npcap)

package sensor

import (
	"strings"
	"testing"
)

// TestLiveSourceUnavailable checks that on a build without a live capture
// backend, live capture and interface listing refuse to start, so only offline
// -pcap works.
func TestLiveSourceUnavailable(t *testing.T) {
	_, err := NewLiveSource("eth0", DefaultBPF, DefaultSnaplen)
	if err == nil || !strings.Contains(err.Error(), "-tags npcap") {
		t.Errorf("NewLiveSource error = %v, want it to mention the linux+cgo / Windows -tags npcap requirement", err)
	}
	if _, err := ListInterfaces(); err == nil {
		t.Error("ListInterfaces should be unavailable on this build")
	}
}
