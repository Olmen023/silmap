package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// routed holds only for a unicast destination and a TTL 1 to 16 below a usual
// initial value.
func TestRouted(t *testing.T) {
	unicast := net.HardwareAddr{0x00, 0x0c, 0x29, 0, 0, 9}
	host := net.IP{10, 0, 0, 9}
	decode := func(dst net.HardwareAddr, dstIP net.IP, ttl uint8) gopacket.Packet {
		buf := gopacket.NewSerializeBuffer()
		err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
			&layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x14, 0x22, 0, 0, 1}, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4},
			&layers.IPv4{Version: 4, TTL: ttl, SrcIP: net.IP{10, 0, 5, 1}, DstIP: dstIP, Protocol: layers.IPProtocolUDP},
			&layers.UDP{SrcPort: 137, DstPort: 137})
		if err != nil {
			t.Fatal(err)
		}
		return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	}
	for ttl, want := range map[uint8]bool{
		47: false, 48: true, 63: true, 64: false, 65: false,
		100: false, 111: false, 112: true, 127: true, 128: false,
		238: false, 239: true, 254: true, 255: false, 1: false,
	} {
		if got := routed(decode(unicast, host, ttl)); got != want {
			t.Errorf("TTL %d: routed = %v, want %v", ttl, got, want)
		}
	}
	for name, pkt := range map[string]gopacket.Packet{
		"broadcast MAC":     decode(net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, host, 127),
		"multicast MAC":     decode(net.HardwareAddr{0x01, 0x00, 0x5e, 0, 0, 1}, host, 127),
		"limited broadcast": decode(unicast, net.IP{255, 255, 255, 255}, 127),
		"multicast IP":      decode(unicast, net.IP{224, 0, 0, 1}, 127),
	} {
		if routed(pkt) {
			t.Errorf("%s: routed", name)
		}
	}
}
