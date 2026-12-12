package protocols

import (
	"testing"

	"silmap/internal/sensor"
)

// TestARPZeroProtocolLength: an ARP frame with protocol-address length 0 (a
// crafted frame) must not yield an event: its "address" would be "<nil>",
// which the ROE scope guard cannot evaluate.
func TestARPZeroProtocolLength(t *testing.T) {
	frame := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst
		0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // src
		0x08, 0x06, // ARP
		0x00, 0x01, 0x08, 0x00, // htype Ethernet, ptype IPv4
		0x06, 0x00, // hlen 6, plen 0
		0x00, 0x02, // reply
		0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // sha
		0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // tha
	}
	frame = append(frame, make([]byte, 18)...) // pad to 60 bytes
	if ev, ok := (ARP{}).Parse(sensor.Frame{Iface: "eth0", Data: frame}); ok {
		t.Errorf("ARP with plen 0 parsed: %+v", ev)
	}
}
