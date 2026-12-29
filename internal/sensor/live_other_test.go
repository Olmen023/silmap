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
	_, lerr := ListInterfaces()
	if lerr == nil {
		t.Fatal("ListInterfaces should be unavailable on this build")
	}
	for _, e := range []error{err, lerr} {
		if strings.HasPrefix(e.Error(), "silmap: ") {
			t.Errorf("error %q has the prefix main adds", e)
		}
	}
}
