package protocols

import (
	"net"
	"testing"

	"silmap/internal/sensor"
)

// TestOSPFEdgeCases fija el comportamiento ante cabeceras recortadas,
// AuType fuera de rango y Hello sin cuerpo completo.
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
		{"cabecera de 23 bytes", ospfHello(0, nil)[:23], false, "", ""},
		{"AuType 3 desconocido", ospfHello(3, nil), true,
			"ospf-area-0.0.0.0/auth-unknown", "ospf hello, router-id 192.0.2.1, area 0.0.0.0, auth unknown"},
		{"solo cabecera de 24 bytes (sin cuerpo Hello)", ospfHello(0, nil)[:24], true,
			"ospf-area-0.0.0.0/auth-none", "ospf hello, router-id 192.0.2.1, area 0.0.0.0, auth none"},
		{"Hello incompleto (43 bytes): no muestra DR", with(func(b []byte) []byte {
			copy(b[36:40], []byte{192, 0, 2, 2})
			return b[:43]
		}), true, "ospf-area-0.0.0.0/auth-none", "ospf hello, router-id 192.0.2.1, area 0.0.0.0, auth none"},
		{"area distinta de cero", with(func(b []byte) []byte {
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
					t.Errorf("evento no nulo con ok=false: %+v", ev)
				}
				return
			}
			if ev.Service != c.wantService || ev.Summary != c.wantSummary {
				t.Errorf("Service/Summary = %q / %q, want %q / %q", ev.Service, ev.Summary, c.wantService, c.wantSummary)
			}
			if ev.SrcIP != "192.0.2.9" || ev.SrcMAC != mac.String() || ev.Role != "network-device" {
				t.Errorf("origen/rol = %q %q %q", ev.SrcIP, ev.SrcMAC, ev.Role)
			}
		})
	}
}
