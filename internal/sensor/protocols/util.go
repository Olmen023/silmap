// Package protocols holds one passive parser per discovery protocol. Each
// parser turns a raw frame into a normalized model.Event and never emits.
package protocols

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// safeDecodeDNS decodes a DNS wire-format payload (mDNS/LLMNR) into d,
// recovering from a panic. gopacket's DNS decoder can panic on malformed
// untrusted input (e.g. a bad name-compression pointer); a crafted packet must
// not crash the sensor. Returns false on an error or a recovered panic.
func safeDecodeDNS(d *layers.DNS, data []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return d.DecodeFromBytes(data, gopacket.NilDecodeFeedback) == nil
}

// srcAddrs extracts the source MAC (link layer), source IP (IPv4 or IPv6
// network layer) and the IP TTL / IPv6 hop limit from a decoded packet,
// returning empty strings and a zero TTL when a layer is absent. It returns the
// raw TTL only; whether that TTL is a usable OS signal is the caller's call.
// Only NBT-NS and Browser, which broadcast with the host's own default TTL,
// pass it on as a signal; the multicast discovery protocols (mDNS, LLMNR, SSDP,
// WS-Discovery) transmit at a protocol-fixed TTL that is not an OS signal and
// discard it (see internal/fingerprint/ttl.go).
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
