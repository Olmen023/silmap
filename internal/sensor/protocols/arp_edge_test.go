package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestARPEdgeCases checks that probes (source 0.0.0.0) are filtered out and
// that unusable targets are left out of the "who-has" field.
func TestARPEdgeCases(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x20}
	cases := []struct {
		name       string
		op         uint16
		sender     net.IP
		target     net.IP
		wantOK     bool
		wantSrcIP  string
		wantWanted string
	}{
		{"ACD probe (source 0.0.0.0)", layers.ARPRequest, net.IPv4zero, net.IP{192, 0, 2, 5}, false, "", ""},
		{"who-has with target 0.0.0.0", layers.ARPRequest, net.IP{192, 0, 2, 20}, net.IPv4zero, true, "192.0.2.20", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eth := &layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP}
			arp := &layers.ARP{
				AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
				HwAddressSize: 6, ProtAddressSize: 4, Operation: c.op,
				SourceHwAddress: []byte(mac), SourceProtAddress: c.sender.To4(),
				DstHwAddress: make([]byte, 6), DstProtAddress: c.target.To4(),
			}
			ev, ok := (ARP{}).Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, arp)})
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v (ev=%+v)", ok, c.wantOK, ev)
			}
			if !ok {
				if ev != nil {
					t.Errorf("non-nil event with ok=false: %+v", ev)
				}
				return
			}
			if ev.SrcIP != c.wantSrcIP || ev.SrcMAC != mac.String() {
				t.Errorf("SrcIP/SrcMAC = %q / %q", ev.SrcIP, ev.SrcMAC)
			}
			if ev.WantedIP != c.wantWanted {
				t.Errorf("WantedIP = %q, want %q", ev.WantedIP, c.wantWanted)
			}
		})
	}
}
