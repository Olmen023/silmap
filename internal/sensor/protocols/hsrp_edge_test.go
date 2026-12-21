package protocols

import (
	"net"
	"testing"

	"silmap/internal/sensor"
)

// TestHSRPEdgeRejected checks that a hello differing from a valid one in
// exactly one field is rejected.
func TestHSRPEdgeRejected(t *testing.T) {
	pdu := func(ver byte) []byte {
		return []byte{ver, 0x00, 0x10, 0x03, 0x0a, 0x78, 0x0a, 0x00, 'c', 'i', 's', 'c', 'o', 0, 0, 0, 192, 0, 2, 1}
	}
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x32}
	frame := func(p []byte) []byte {
		return udpSeed(t, mac, net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02},
			net.IP{192, 0, 2, 2}, net.IP{224, 0, 0, 2}, 1, 1985, 1985, p)
	}
	if _, ok := (HSRP{}).Parse(sensor.Frame{Iface: "eth0", Data: frame(pdu(0))}); !ok {
		t.Fatal("the base hello is not accepted: the cases below prove nothing")
	}
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"version 1 in the first byte", frame(pdu(1))},
		{"PDU of 19 bytes", frame(pdu(0)[:19])},
	} {
		if ev, ok := (HSRP{}).Parse(sensor.Frame{Iface: "eth0", Data: c.data}); ok {
			t.Errorf("%s: accepted (%+v)", c.name, ev)
		}
	}
}
