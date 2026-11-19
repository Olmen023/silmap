//go:build !(linux && cgo)

package activescan

import "testing"

// TestStubSenderUnavailable checks the no-transmit stub used on every build
// except linux + cgo: it refuses to construct and its methods report the
// capability is unavailable, so the default build never injects packets.
func TestStubSenderUnavailable(t *testing.T) {
	if _, err := NewPcapSender("eth0"); err == nil {
		t.Error("NewPcapSender should be unavailable in a non-(linux+cgo) build")
	}
	var s PcapSender
	if err := s.Send([]byte{0x00}); err == nil {
		t.Error("stub Send should return an error")
	}
	if err := s.Close(); err != nil {
		t.Errorf("stub Close should be a no-op, got %v", err)
	}
}
