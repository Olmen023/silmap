package protocols

import (
	"net"
	"strings"
	"testing"

	"silmap/internal/sensor"
)

// TestEIGRPTruncatedAuthTLVIsUnknown checks that an authentication TLV too
// short to hold its type still counts as authentication of unknown type. The
// sender did include an auth TLV, so reporting "auth-none" (the
// route-injection finding) would be a false finding.
func TestEIGRPTruncatedAuthTLVIsUnknown(t *testing.T) {
	src := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x40}
	for _, val := range [][]byte{{}, {0x00}} {
		pdu := eigrpHello(100, eigrpTLV(0x0002, val))
		ev, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, src, net.IP{192, 0, 2, 40}, pdu)})
		if !ok {
			t.Fatalf("auth value of %d byte(s): Hello not parsed", len(val))
		}
		if want := "eigrp-as-100/auth-unknown"; ev.Service != want {
			t.Errorf("auth value of %d byte(s): Service = %q, want %q", len(val), ev.Service, want)
		}
		if !strings.Contains(ev.Summary, "auth unknown") {
			t.Errorf("auth value of %d byte(s): Summary = %q, want it to name auth unknown", len(val), ev.Summary)
		}
	}
}
