// Package protocols holds one passive parser per discovery protocol. Each
// parser turns a raw frame into a normalized model.Event and never emits.
package protocols

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// srcAddrs extracts the source MAC (link layer), source IP (network layer) and
// the IP TTL / IPv6 hop limit from a decoded packet, returning empty strings
// and a zero TTL when a layer is absent. The discovery protocols that carry a
// TTL here are link-local multicast/broadcast, so the frame is not routed and
// the observed TTL equals the sender's initial TTL — a clean passive OS hint.
func srcAddrs(pkt gopacket.Packet) (mac, ip string, ttl uint8) {
	if l := pkt.Layer(layers.LayerTypeEthernet); l != nil {
		mac = l.(*layers.Ethernet).SrcMAC.String()
	}
	if n := pkt.NetworkLayer(); n != nil {
		ip = n.NetworkFlow().Src().String()
	}
	switch l := pkt.Layer(layers.LayerTypeIPv4); {
	case l != nil:
		ttl = l.(*layers.IPv4).TTL
	default:
		if l6 := pkt.Layer(layers.LayerTypeIPv6); l6 != nil {
			ttl = l6.(*layers.IPv6).HopLimit
		}
	}
	return mac, ip, ttl
}
