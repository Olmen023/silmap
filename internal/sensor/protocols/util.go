// Package protocols holds one passive parser per discovery protocol. Each
// parser turns a raw frame into a normalized model.Event and never emits.
package protocols

import (
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// safeDecodeDNS decodes a DNS wire-format payload (mDNS/LLMNR) into d,
// recovering from a panic. gopacket's DNS decoder can panic on malformed
// untrusted input (e.g. a bad name-compression pointer); a crafted packet must
// not crash the sensor. Returns false on an error or a recovered panic.
//
// The capacity is clipped to the length first: gopacket reads some fields with
// a slice expression that Go bounds by capacity, not length, so a message cut
// inside a question would otherwise be completed from whatever bytes follow it
// in the capture buffer. Whether it decoded would then depend on that buffer.
func safeDecodeDNS(d *layers.DNS, data []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return d.DecodeFromBytes(data[:len(data):len(data)], gopacket.NilDecodeFeedback) == nil
}

// srcAddrs extracts the source MAC (link layer), source IP (IPv4 or IPv6
// network layer) and the IP TTL / IPv6 hop limit from a decoded packet,
// returning empty strings and a zero TTL when a layer is absent. It returns the
// raw TTL only; whether that TTL is a usable OS signal is the caller's call.
// Only NBT-NS and Browser, which broadcast with the host's own default TTL,
// pass it on as a signal; the multicast discovery protocols (mDNS, LLMNR, SSDP,
// WS-Discovery) transmit at a protocol-fixed TTL that is not an OS signal and
// discard it (see internal/fingerprint/ttl.go). An IPv4-mapped IPv6 source
// comes out here as a plain IPv4 string, so parsers that take the IP from here
// reject such frames first with mappedSource.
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

// routed reports whether pkt looks forwarded by a router: destination MAC and
// IPv4 address both unicast, and a TTL a few hops (1 to 16) below a usual
// initial value. See model.Event.Routed.
func routed(pkt gopacket.Packet) bool {
	eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	if !ok || len(eth.DstMAC) != 6 || eth.DstMAC[0]&1 != 0 {
		return false
	}
	ip, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	if !ok || ip.DstIP.IsMulticast() || ip.DstIP.IsUnspecified() || ip.DstIP.Equal(net.IPv4bcast) {
		return false
	}
	for _, initial := range []int{64, 128, 255} {
		if hops := initial - int(ip.TTL); hops >= 1 && hops <= 16 {
			return true
		}
	}
	return false
}

// asciiEqualFold reports whether the two equal-length strings are byte-equal
// except that ASCII letters compare case-insensitively (A-Z == a-z). Every
// other byte — including multi-byte UTF-8 sequences and invalid bytes — must
// match exactly. It is length-preserving by construction: it never case-folds
// a whole string, so no index derived from a folded copy can be reused to slice
// the original at the wrong position.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// hasPrefixFold reports whether s starts with prefix, comparing ASCII letters
// case-insensitively and all other bytes exactly. Unlike
// strings.HasPrefix(strings.ToLower(s), prefix), it does not case-fold a copy,
// so len(prefix) remains a valid byte index into s.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && asciiEqualFold(s[:len(prefix)], prefix)
}

// indexFold returns the byte index of the first occurrence of substr in s,
// comparing ASCII letters case-insensitively and all other bytes exactly. The
// returned index is into s itself and is safe to use to slice s; it returns -1
// when substr is absent. Unlike strings.Index(strings.ToLower(s), substr), the
// index is never computed on a case-folded copy whose byte length may differ.
func indexFold(s, substr string) int {
	if substr == "" {
		return 0
	}
	for i := 0; i+len(substr) <= len(s); i++ {
		if asciiEqualFold(s[i:i+len(substr)], substr) {
			return i
		}
	}
	return -1
}

// tunnelled reports whether the frame carries more than one IP network layer
// (IPv4-in-IPv4, IPv4-in-IPv6, IPv6-in-IPv4 and so on). Every IP parser rejects
// such a frame: the outer header gives one source (srcAddrs, pkt.NetworkLayer())
// while the payload parsers (OSPF, EIGRP, VRRP, the UDP ones) read the inner
// packet, so the event would mix the two senders. The sensor's ROE check judges
// ev.SrcIP, so an inner, possibly out-of-scope host could pass under an
// in-scope outer address. Failing closed means the sender of the parsed payload
// is always the sender of the only IP header.
//
// Layers() forces a full lazy decode of the frame, so each parser calls this
// only after its own cheap match (port or protocol) and before it reads any
// field: frames that are not its own never pay for the decode.
func tunnelled(pkt gopacket.Packet) bool {
	n := 0
	for _, l := range pkt.Layers() {
		switch l.LayerType() {
		case layers.LayerTypeIPv4, layers.LayerTypeIPv6:
			n++
		}
	}
	return n > 1
}
