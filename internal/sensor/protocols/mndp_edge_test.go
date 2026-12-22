package protocols

import (
	"net"
	"testing"

	"silmap/internal/sensor"
)

// TestMNDPEdgeTLVCap checks the cap of 64 TLVs per announcement: the identity
// in TLV 64 is read; in TLV 65 it is not, and with no other identifying data
// the announcement is dropped.
func TestMNDPEdgeTLVCap(t *testing.T) {
	srcMAC := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x41}
	build := func(fillers int) []byte {
		p := make([]byte, 4)
		for i := 0; i < fillers; i++ {
			p = append(p, mndpTLV(99, nil)...) // unknown type, no value
		}
		return append(p, mndpTLV(5, []byte("rtr-edge"))...)
	}
	parse := func(p []byte) bool {
		_, ok := MNDP{}.Parse(sensor.Frame{Iface: "eth0", Data: mndpFrame(t, srcMAC, net.IP{192, 0, 2, 4}, p)})
		return ok
	}
	if !parse(build(63)) {
		t.Error("the identity in TLV 64 was not read")
	}
	if parse(build(64)) {
		t.Error("the identity in TLV 65 was read (cap of 64 TLVs)")
	}
}
