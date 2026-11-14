// Package protocols holds one passive parser per discovery protocol. Each
// parser turns a raw frame into a normalized model.Event and never emits.
package protocols

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// srcAddrs extracts the source MAC (link layer) and source IP (network layer)
// from a decoded packet, returning empty strings when a layer is absent.
func srcAddrs(pkt gopacket.Packet) (mac, ip string) {
	if l := pkt.Layer(layers.LayerTypeEthernet); l != nil {
		mac = l.(*layers.Ethernet).SrcMAC.String()
	}
	if n := pkt.NetworkLayer(); n != nil {
		ip = n.NetworkFlow().Src().String()
	}
	return mac, ip
}
