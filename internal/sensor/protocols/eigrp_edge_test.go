package protocols

import (
	"net"
	"testing"

	"silmap/internal/sensor"
)

// TestEIGRPEdgeCases fija el comportamiento con TLV de autenticacion
// desconocida, Parameters/Software recortados, TLV desconocidos y hold time
// cero.
func TestEIGRPEdgeCases(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x0a}
	src := net.IP{198, 51, 100, 7}
	cases := []struct {
		name        string
		pdu         []byte
		wantOK      bool
		wantService string
		wantSummary string
	}{
		{"solo cabecera", eigrpHello(100), true, "eigrp-as-100/auth-none", "eigrp hello, as 100, auth none"},
		{"auth tipo 1 desconocido", eigrpHello(100, eigrpTLV(0x0002, []byte{0, 1, 0, 0})), true,
			"eigrp-as-100/auth-unknown", "eigrp hello, as 100, auth unknown"},
		{"Parameters de 7 bytes: sin hold", eigrpHello(100, eigrpTLV(0x0001, []byte{1, 0, 1, 0, 0, 0, 0})), true,
			"eigrp-as-100/auth-none", "eigrp hello, as 100, auth none"},
		{"Software de 3 bytes: sin version", eigrpHello(100, eigrpTLV(0x0004, []byte{12, 4, 1})), true,
			"eigrp-as-100/auth-none", "eigrp hello, as 100, auth none"},
		{"TLV de tipo desconocido se salta", eigrpHello(7, eigrpTLV(0x7777, []byte{1, 2, 3}), eigrpParameters(1, 0, 1, 0, 0, 15)), true,
			"eigrp-as-7/auth-none", "eigrp hello, as 7, auth none, hold 15s"},
		{"hold time cero no se anota", eigrpHello(100, eigrpParameters(1, 0, 1, 0, 0, 0)), true,
			"eigrp-as-100/auth-none", "eigrp hello, as 100, auth none"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, mac, src, c.pdu)})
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
			if ev.SrcIP != "198.51.100.7" || ev.SrcMAC != mac.String() || ev.Role != "network-device" {
				t.Errorf("origen/rol = %q %q %q", ev.SrcIP, ev.SrcMAC, ev.Role)
			}
		})
	}
}
