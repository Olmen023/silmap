package protocols

import (
	"net"
	"testing"

	"silmap/internal/sensor"
)

// TestOSPFEdgeCases checks the behaviour with truncated headers, an
// out-of-range AuType and a Hello without a complete body.
func TestOSPFEdgeCases(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x05}
	src := net.IP{192, 0, 2, 9}
	with := func(mut func(b []byte) []byte) []byte {
		return mut(ospfHello(0, nil))
	}
	cases := []struct {
		name        string
		pdu         []byte
		wantOK      bool
		wantService string
		wantSummary string
	}{
		{"header of 23 bytes", ospfHello(0, nil)[:23], false, "", ""},
		{"AuType 3 is unknown", ospfHello(3, nil), true,
			"ospf-area-0.0.0.0/auth-unknown", "ospf hello, router-id 192.0.2.1, area 0.0.0.0, auth unknown"},
		{"header only, 24 bytes (no Hello body)", ospfHello(0, nil)[:24], true,
			"ospf-area-0.0.0.0/auth-none", "ospf hello, router-id 192.0.2.1, area 0.0.0.0, auth none"},
		{"incomplete Hello (43 bytes): no DR shown", with(func(b []byte) []byte {
			copy(b[36:40], []byte{192, 0, 2, 2})
			return b[:43]
		}), true, "ospf-area-0.0.0.0/auth-none", "ospf hello, router-id 192.0.2.1, area 0.0.0.0, auth none"},
		{"non-zero area", with(func(b []byte) []byte {
			copy(b[8:12], []byte{0, 0, 0, 51})
			return b
		}), true, "ospf-area-0.0.0.51/auth-none", "ospf hello, router-id 192.0.2.1, area 0.0.0.51, auth none"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: ospfFrame(t, mac, src, c.pdu)})
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v (ev=%+v)", ok, c.wantOK, ev)
			}
			if !ok {
				if ev != nil {
					t.Errorf("non-nil event with ok=false: %+v", ev)
				}
				return
			}
			if ev.Service != c.wantService || ev.Summary != c.wantSummary {
				t.Errorf("Service/Summary = %q / %q, want %q / %q", ev.Service, ev.Summary, c.wantService, c.wantSummary)
			}
			if ev.SrcIP != "192.0.2.9" || ev.SrcMAC != mac.String() || ev.Role != "network-device" {
				t.Errorf("source/role = %q %q %q", ev.SrcIP, ev.SrcMAC, ev.Role)
			}
		})
	}
}
