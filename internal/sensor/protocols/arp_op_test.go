package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestARPOnlyRequestNamesWantedIP checks that only an ARP request (who-has)
// names a wanted IP. Other operations, such as an InARP reply (op 9, RFC 2390)
// or a RARP reply (op 4), carry a target that nobody is looking for; reading
// it as a who-has would invent silent-host candidates. The sender still
// registers as a host.
func TestARPOnlyRequestNamesWantedIP(t *testing.T) {
	src := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x30}
	eth := &layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP}
	for _, op := range []uint16{0, 4, 9} {
		a := &layers.ARP{
			AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
			HwAddressSize: 6, ProtAddressSize: 4, Operation: op,
			SourceHwAddress: []byte(src), SourceProtAddress: net.IP{192, 0, 2, 30}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{192, 0, 2, 31}.To4(),
		}
		ev, ok := ARP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, a)})
		if !ok {
			t.Fatalf("op %d: not parsed, want the sender kept as a host", op)
		}
		if ev.SrcIP != "192.0.2.30" {
			t.Errorf("op %d: SrcIP = %q, want 192.0.2.30", op, ev.SrcIP)
		}
		if ev.WantedIP != "" {
			t.Errorf("op %d: WantedIP = %q, want empty (only a request is a who-has)", op, ev.WantedIP)
		}
		if ev.Summary == "arp request" || ev.Summary == "arp reply" {
			t.Errorf("op %d: Summary = %q, want it not to claim request or reply", op, ev.Summary)
		}
	}
}
