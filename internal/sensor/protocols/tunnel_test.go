package protocols

import (
	"bytes"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestTunnelledFramesSource checks that every IP parser rejects a seed frame
// whose IP packet is wrapped in an outer IPv6 or IPv4 header (IPv4-in-IPv6,
// next header 4; IPv4-in-IPv4, protocol 4), or whose payload is re-carried in
// an inner IPv6 packet under an outer IPv4 header (IPv6-in-IPv4, protocol 41),
// or sits under an IPv6 header with an IPv4-mapped source (::ffff:a.b.c.d),
// and still accepts the plain seed.
// Otherwise the event would mix the outer source with the inner payload and
// the ROE check, which judges ev.SrcIP, could be passed by an out-of-scope
// inner host under an in-scope outer address.
func TestTunnelledFramesSource(t *testing.T) {
	outerSrc6 := net.ParseIP("2001:db8::99")
	outerSrc4 := net.IP{192, 0, 2, 99}
	tested := map[string]bool{}
	for _, c := range fuzzCases(t) {
		seed := c.seeds[0]
		if len(seed) < 34 || seed[12] != 0x08 || seed[13] != 0x00 {
			continue // not an Ethernet+IPv4 seed
		}
		if c.name == "hsrp" || c.name == "vrrp" {
			// A burned-in MAC: a virtual MAC would hide the IP source (the
			// hello then speaks for the virtual IP).
			seed = bytes.Clone(seed)
			copy(seed[6:12], []byte{0x02, 0, 0, 0, 0, 0x01})
		}
		tested[c.name] = true
		inner := seed[14:]
		// The same transport payload, carried by an IPv6 packet instead.
		ip4 := gopacket.NewPacket(seed, layers.LayerTypeEthernet, gopacket.Default).Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		inner6 := serialize(t,
			&layers.IPv6{Version: 6, NextHeader: ip4.Protocol, HopLimit: 7, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("ff02::5")},
			gopacket.Payload(ip4.Payload))
		eth := func(typ layers.EthernetType) *layers.Ethernet {
			return &layers.Ethernet{DstMAC: seed[0:6], SrcMAC: seed[6:12], EthernetType: typ}
		}
		wrapped := map[string][]byte{
			"plain": seed,
			"ipv4-in-ipv6": serialize(t, eth(layers.EthernetTypeIPv6),
				&layers.IPv6{Version: 6, NextHeader: layers.IPProtocolIPv4, HopLimit: 7, SrcIP: outerSrc6, DstIP: net.ParseIP("ff02::5")},
				gopacket.Payload(inner)),
			"ipv4-in-ipv4": serialize(t, eth(layers.EthernetTypeIPv4),
				&layers.IPv4{Version: 4, TTL: 9, Protocol: layers.IPProtocolIPv4, SrcIP: outerSrc4, DstIP: net.IP{224, 0, 0, 5}},
				gopacket.Payload(inner)),
			"ipv6-in-ipv4": serialize(t, eth(layers.EthernetTypeIPv4),
				&layers.IPv4{Version: 4, TTL: 9, Protocol: layers.IPProtocolIPv6, SrcIP: outerSrc4, DstIP: net.IP{224, 0, 0, 5}},
				gopacket.Payload(inner6)),
		}
		// The transport payload under an IPv6 header whose source is IPv4-mapped
		// (forbidden on the wire): it would read as the IPv4 host 10.0.0.5.
		wrapped["mapped-ipv6"] = serialize(t, eth(layers.EthernetTypeIPv6),
			&layers.IPv6{Version: 6, NextHeader: ip4.Protocol, HopLimit: 255, SrcIP: net.ParseIP("::ffff:10.0.0.5"), DstIP: net.ParseIP("ff02::5")},
			gopacket.Payload(ip4.Payload))
		for _, kind := range []string{"plain", "ipv4-in-ipv6", "ipv4-in-ipv4", "ipv6-in-ipv4", "mapped-ipv6"} {
			_, ok := c.parser.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: wrapped[kind]})
			if want := kind == "plain"; ok != want {
				t.Errorf("%s %s: accepted=%v, want %v", c.name, kind, ok, want)
			}
		}
	}
	// A change of seeds must not silently drop a parser from this check.
	if len(tested) < 13 {
		t.Errorf("only %d parsers tested (%v), want 13", len(tested), tested)
	}
}
