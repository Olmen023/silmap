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
	} {
		var payload []byte
		for _, tlv := range [][]byte{
			lldpTLV(1, append([]byte{4}, mac...)), lldpTLV(2, append([]byte{3}, mac...)), lldpTLV(3, []byte{0, 120}),
			lldpTLV(5, []byte("switch01")), lldpTLV(127, bad), lldpTLV(127, []byte{0x00, 0x80, 0xc2, 1, 0, 10}), lldpTLV(0, nil),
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
			if !ok || ev.Hostname != "switch01" || ev.VLAN != 10 {
				t.Errorf("%s: ok=%v event=%+v, want switch01 in VLAN 10", name, ok, ev)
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
		for _, v := range [][]byte{cdpTLV(1, []byte("sw1")), cdpTLV(2, addr), cdpTLV(4, []byte{0, 0, 0, 0x28}),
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

// chaddr holds 16 bytes: a longer hlen is no DHCP message. Read as one, the
// "MAC" ran into the server name and past the end of the payload.
func TestDHCPHardwareLengthOver16(t *testing.T) {
	data := dhcpFrame(t, layers.DHCPOpReply, layers.DHCPMsgTypeAck, nil, nil, net.IP{10, 0, 0, 90})
	const hlen = 14 + 20 + 8 + 2
	for _, c := range []struct {
		n  byte
		ok bool
	}{{6, true}, {16, true}, {17, false}, {218, false}, {255, false}} {
		data[hlen] = c.n
		if ev, ok := parseDHCP(t, data); ok != c.ok {
			t.Errorf("hlen %d: ok = %v, want %v (event %+v)", c.n, ok, c.ok, ev)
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

// Only a prefix with the L flag and a valid lifetime is on-link (RFC 4861).
func TestNDPPrefixNotOnLink(t *testing.T) {
	pio := func(flags, valid byte, a string) []byte {
		return ndpOpt(3, []byte{64, flags}, []byte{0, 0, 0, valid}, []byte{0, 0, 0, 0}, make([]byte, 4), a16(a))
	}
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0, 1800,
		pio(0x40, 100, "2001:db8:1::"), // autonomous only
		pio(0xc0, 0, "2001:db8:2::"),   // withdrawn
		pio(0x80, 100, "2001:db8:3::")))))
	if want := []string{"2001:db8:3::/64"}; !reflect.DeepEqual(ev.Prefixes, want) {
		t.Errorf("Prefixes = %v, want %v", ev.Prefixes, want)
	}
}
