//go:build windows && npcap

package sensor_test

import (
	"testing"

	"github.com/google/gopacket/pcap"
)

// requirePcap skips the test when Npcap is not installed (the Windows CI job
// builds with -tags npcap on a runner without it).
func requirePcap(t *testing.T) {
	t.Helper()
	if err := pcap.LoadWinPCAP(); err != nil {
		t.Skipf("Npcap not available: %v", err)
	}
}
