package protocols

import (
	"net"
	"reflect"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// A malformed 802.1 TLV must not cost the neighbour (gopacket's 802.1 decoder
// panics on some) nor the port VLAN that another TLV carries.
func TestLLDPMalformed8021TLV(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	eth := &layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0, 0, 0x0e}, EthernetType: layers.EthernetTypeLinkLayerDiscovery}
	for name, bad := range map[string][]byte{
		"short VLAN name":         {0x00, 0x80, 0xc2, 3, 0, 10},
		"short protocol identity": {0x00, 0x80, 0xc2, 4, 0xaa, 0xbb},
		"empty port VLAN":         {0x00, 0x80, 0xc2, 1},
		"cut OUI":                 {0x00, 0x80},
	} {
		var payload []byte
		for _, tlv := range [][]byte{
			lldpTLV(1, append([]byte{4}, mac...)), lldpTLV(2, append([]byte{3}, mac...)), lldpTLV(3, []byte{0, 120}),
			lldpTLV(127, bad), lldpTLV(8, nil), lldpTLV(5, []byte("switch01")), lldpTLV(7, []byte{0, 4, 0, 4}), lldpTLV(7, []byte{0}),
			lldpTLV(127, []byte{0x00, 0x80, 0xc2, 1, 0, 10}),
			// None of these is a port VLAN: management VID, another OUI, none.
			lldpTLV(127, []byte{0x00, 0x80, 0xc2, 6, 0, 20}), lldpTLV(127, []byte{0x00, 0x12, 0x0f, 1, 0, 30}),
			lldpTLV(127, []byte{0x00, 0x80, 0xc2, 1, 0, 0}), lldpTLV(0, nil),
		} {
			payload = append(payload, tlv...)
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: Parse panicked: %v", name, r)
				}
			}()
			ev, ok := LLDP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, gopacket.Payload(payload))})
			if !ok || ev.Hostname != "switch01" || ev.Role != "network-device" || ev.VLAN != 10 {
				t.Errorf("%s: ok=%v event=%+v, want switch01, a network-device in VLAN 10", name, ok, ev)
			}
		}()
	}
}

// gopacket stops at a TLV it rejects, such as an address list with no address
// (a switch without an IP): the TLVs after it must still count.
func TestCDPRejectedAddressTLV(t *testing.T) {
	for name, addr := range map[string][]byte{
		"none": nil, "no address": {0, 0, 0, 0}, "cut": {0, 0, 0, 1, 1, 1}, "too short": {0},
	} {
		cdp := []byte{2, 180, 0, 0}
		for _, v := range [][]byte{cdpTLV(1, []byte("sw1")), cdpTLV(2, addr), cdpTLV(4, []byte{0, 0, 0, 0x28}), cdpTLV(4, []byte{0}), cdpTLV(0x0a, []byte{0}),
			cdpTLV(6, []byte("cisco WS-C2960")), cdpTLV(0x0a, []byte{0, 10}), cdpTLV(0x14, []byte("sw1.example"))} {
			cdp = append(cdp, v...)
		}
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0x11, 0x22, 0x33, 0x44, 0x55}, DstMAC: net.HardwareAddr{1, 0, 0xc, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC}
		ev, ok := CDP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, gopacket.Payload(append([]byte{0xaa, 0xaa, 3, 0, 0, 0xc, 0x20, 0}, cdp...)))})
		if !ok || ev.Hostname != "sw1.example" || ev.Device != "cisco WS-C2960" || ev.Role != "network-device" || ev.VLAN != 10 {
			t.Errorf("%s: ok=%v event=%+v, want sw1.example, its model, network-device and VLAN 10", name, ok, ev)
		}
	}
}

// chaddr holds 16 bytes: with a longer hlen the "MAC" ran into the server name
// and past the end of the payload. The server's own data must stay, or a rogue
// server could hide behind the length.
func TestDHCPHardwareLengthOver16(t *testing.T) {
	const hlen = 14 + 20 + 8 + 2
	srv := []byte{10, 0, 0, 66}
	for _, msg := range []layers.DHCPMsgType{layers.DHCPMsgTypeOffer, layers.DHCPMsgTypeAck} {
		data := dhcpFrame(t, layers.DHCPOpReply, msg, nil, nil, net.IP{10, 0, 0, 90},
			layers.NewDHCPOption(layers.DHCPOptRouter, srv), layers.NewDHCPOption(layers.DHCPOptDNS, srv), layers.NewDHCPOption(layers.DHCPOptServerID, srv))
		for _, n := range []byte{0, 6, 16, 17, 218, 255} {
			data[hlen] = n
			want := ""
			if n > 0 && n <= 16 {
				want = net.HardwareAddr(data[14+20+8+28:][:n]).String()
			}
			ev, ok := parseDHCP(t, data)
			if !ok || ev.SrcMAC != want || ev.DHCPServer != "10.0.0.66" || len(ev.Routers) != 1 || len(ev.Resolvers) != 1 {
				t.Errorf("%v, hlen %d: ok=%v event=%+v, want MAC %q and server 10.0.0.66", msg, n, ok, ev, want)
			}
		}
	}
}

// Lifetime 0 withdraws a resolver or a search domain (RFC 8106).
func TestNDPWithdrawnDNS(t *testing.T) {
	gone := ndpOpt(25, []byte{0, 0}, []byte{0, 0, 0, 0}, a16("2001:db8:1::53"))
	goneDom := ndpOpt(31, []byte{0, 0}, []byte{0, 0, 0, 0}, dnsName("old", "example"))
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0, 1800, gone, goneDom, rdnssOpt("2001:db8:1::54"), dnsslOpt(dnsName("new", "example"))))))
	if want := []string{"2001:db8:1::54"}; !reflect.DeepEqual(ev.Resolvers, want) {
		t.Errorf("Resolvers = %v, want %v", ev.Resolvers, want)
	}
	if ev.NetDomain != "new.example" {
		t.Errorf("NetDomain = %q, want new.example", ev.NetDomain)
	}
}

// Valid lifetime 0 withdraws a prefix. One without the L flag is still
// advertised: hosts take addresses from it.
func TestNDPWithdrawnPrefix(t *testing.T) {
	pio := func(flags, valid byte, a string) []byte {
		return ndpOpt(3, []byte{64, flags}, []byte{0, 0, 0, valid}, []byte{0, 0, 0, 0}, make([]byte, 4), a16(a))
	}
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0, 0,
		pio(0x40, 100, "2001:db8:1::"), // autonomous only
		pio(0xc0, 0, "2001:db8:2::"),   // withdrawn
		pio(0x80, 100, "2001:db8:3::")))))
	if want := []string{"2001:db8:1::/64", "2001:db8:3::/64"}; !reflect.DeepEqual(ev.Prefixes, want) {
		t.Errorf("Prefixes = %v, want %v", ev.Prefixes, want)
	}
}
