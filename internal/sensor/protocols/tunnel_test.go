package protocols

import (
	"bytes"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestTunnelledFramesSource records, without asserting, what every parser does
// with a seed frame whose IP packet is wrapped in an outer IPv6 or IPv4 header
// (IPv4-in-IPv6, next header 4; IPv4-in-IPv4, protocol 4). The parsers take
// the source address from pkt.NetworkLayer() (the outermost network layer), but
// OSPF, EIGRP and VRRP read the payload of the first IPv4 layer, which is the
// inner one: the log shows which IP a tunnelled frame ends up attributed to.
// Nothing is asserted; run with -v to see it.
func TestTunnelledFramesSource(t *testing.T) {
	outerSrc6 := net.ParseIP("2001:db8::99")
	outerSrc4 := net.IP{192, 0, 2, 99}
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
		inner := seed[14:]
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
		}
		for _, kind := range []string{"plain", "ipv4-in-ipv6", "ipv4-in-ipv4"} {
			ev, ok := c.parser.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: wrapped[kind]})
			if !ok {
				t.Logf("%-7s %-13s rejected", c.name, kind)
				continue
			}
			t.Logf("%-7s %-13s accepted SrcIP=%q TTL=%d Routers=%v", c.name, kind, ev.SrcIP, ev.TTL, ev.Routers)
		}
	}
}
