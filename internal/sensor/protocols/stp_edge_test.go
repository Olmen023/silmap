package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestSTPEdgeCases checks that BPDUs are rejected when truncated, when the
// protocol or type is invalid, or when the root is 00:00:00:00:00:00, and that
// a 13-byte BPDU is accepted.
func TestSTPEdgeCases(t *testing.T) {
	sender := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x30}
	// bpdu: protocolID(2) version(1) type(1) flags(1) prio(2) rootMAC(6) ...
	bpdu := func(mut func(b []byte)) []byte {
		b := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01,
			0, 0, 0, 0, 0x80, 0x00, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x30, 0x80, 0x01, 0, 0, 0, 0x14, 0, 2, 0, 0x0f}
		if mut != nil {
			mut(b)
		}
		return b
	}
	cases := []struct {
		name     string
		bpdu     []byte
		wantOK   bool
		wantRoot string
	}{
		{"exactly 13 bytes", bpdu(nil)[:13], true, "02:00:5e:00:00:01 (priority 32768)"},
		{"12 bytes", bpdu(nil)[:12], false, ""},
		{"protocolID 0x0100 (first byte non-zero)", bpdu(func(b []byte) { b[0] = 1 }), false, ""},
		{"protocolID 0x0001 (second byte non-zero)", bpdu(func(b []byte) { b[1] = 1 }), false, ""},
		{"type 1 is unknown", bpdu(func(b []byte) { b[3] = 1 }), false, ""},
		{"root 00:00:00:00:00:00", bpdu(func(b []byte) { copy(b[7:13], make([]byte, 6)) }), false, ""},
		{"priority 61440 with a valid root", bpdu(func(b []byte) { b[5], b[6] = 0xf0, 0x00 }), true, "02:00:5e:00:00:01 (priority 61440)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eth := &layers.Ethernet{SrcMAC: sender, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0, 0, 0}, EthernetType: layers.EthernetTypeLLC}
			data := serialize(t, eth, gopacket.Payload(append([]byte{0x42, 0x42, 0x03}, c.bpdu...)))
			ev, ok := (STP{}).Parse(sensor.Frame{Iface: "eth0", Data: data})
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v (ev=%+v)", ok, c.wantOK, ev)
			}
			if !ok {
				if ev != nil {
					t.Errorf("non-nil event with ok=false: %+v", ev)
				}
				return
			}
			if ev.STPRoot != c.wantRoot || ev.SrcMAC != sender.String() || ev.Role != "network-device" {
				t.Errorf("STPRoot / SrcMAC / Role = %q / %q / %q", ev.STPRoot, ev.SrcMAC, ev.Role)
			}
		})
	}
}
