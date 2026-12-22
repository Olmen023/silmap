package protocols

import (
	"encoding/binary"
	"net"
	"strconv"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ipv6Upper returns the IPv6 header and the raw bytes of the upper-layer
// protocol want (ICMPv6, UDP) of an Ethernet/IPv6 frame whose next-header chain
// resolves to it, or ok=false. It is the shared envelope for the IPv6 protocols
// (NDP, DHCPv6, RIPng and MLD). Only gopacket's Ethernet and fixed IPv6
// header are used; the IPv6 extension-header chain is walked BY HAND with a
// bounds check before every slice, so a crafted length field cannot read past
// the frame. The upper-layer bytes are returned as they are: the caller checks
// their own length fields.
func ipv6Upper(pkt gopacket.Packet, want layers.IPProtocol) (ip6 *layers.IPv6, payload []byte, ok bool) {
	if pkt.Layer(layers.LayerTypeEthernet) == nil {
		return nil, nil, false
	}
	l := pkt.Layer(layers.LayerTypeIPv6)
	if l == nil {
		return nil, nil, false
	}
	ip6 = l.(*layers.IPv6)
	if tunnelled(pkt) {
		return nil, nil, false
	}
	// A zero payload length is a jumbogram (or garbage), which cannot cross a
	// LAN; gopacket then leaves Payload unbounded or half-decoded: reject it.
	if ip6.Length == 0 {
		return nil, nil, false
	}
	nh := ip6.NextHeader
	payload = ip6.Payload
	if hbh := ip6.HopByHop; hbh != nil {
		// gopacket decodes a Hop-by-Hop header itself (bounds-checked) and
		// removes it from Payload, leaving NextHeader at 0; it then cuts
		// Payload at Length, which counts the Hop-by-Hop bytes too, so cut it
		// again. With a Jumbo Payload option gopacket fails before removing
		// the header, so the offsets would be wrong: reject it.
		for _, o := range hbh.Options {
			if o.OptionType == 0xc2 {
				return nil, nil, false
			}
		}
		n := int(ip6.Length) - hbh.ActualLength
		if n < 0 {
			return nil, nil, false
		}
		if n < len(payload) {
			payload = payload[:n]
		}
		nh = hbh.NextHeader
	}
	// Walk at most 8 more extension headers (RFC 8200 leaves the number
	// unbounded, but a real NDP, MLD or DHCPv6 message carries one at most;
	// give up on a longer chain). Hop-by-Hop is only valid first, so a second
	// one ends the walk like any other header.
	for i := 0; i <= 8; i++ {
		if nh == want {
			return ip6, payload, true
		}
		switch nh {
		case layers.IPProtocolIPv6Destination, layers.IPProtocolIPv6Routing:
			// Extension headers carry Next Header at offset 0 and Hdr Ext Len at
			// offset 1; their length is (Hdr Ext Len + 1) * 8 bytes.
			if len(payload) < 2 {
				return nil, nil, false
			}
			next, n := payload[0], (int(payload[1])+1)*8
			if n > len(payload) {
				return nil, nil, false
			}
			nh, payload = layers.IPProtocol(next), payload[n:]
		default:
			// A Fragment header (44), a second Hop-by-Hop, or anything else
			// (ESP, AH, another transport) is not a safely parseable message.
			return nil, nil, false
		}
	}
	return nil, nil, false
}

// icmp6Message returns the IPv6 header and the raw ICMPv6 message bytes (type,
// code, checksum, body) of an Ethernet/IPv6 frame, or ok=false.
func icmp6Message(pkt gopacket.Packet) (ip6 *layers.IPv6, msg []byte, ok bool) {
	ip6, msg, ok = ipv6Upper(pkt, layers.IPProtocolICMPv6)
	if !ok || len(msg) < 4 {
		return nil, nil, false
	}
	return ip6, msg, true
}

// udp6 returns the IPv6 header, the ports and the UDP payload of an
// Ethernet/IPv6 frame, or ok=false. The 8-byte UDP header is read by hand: its
// length field must cover the header and fit in the frame, and the payload is
// cut to it (that drops Ethernet padding). The checksum is not checked.
func udp6(pkt gopacket.Packet) (ip6 *layers.IPv6, srcPort, dstPort uint16, payload []byte, ok bool) {
	ip6, u, ok := ipv6Upper(pkt, layers.IPProtocolUDP)
	if !ok || len(u) < 8 {
		return nil, 0, 0, nil, false
	}
	n := int(binary.BigEndian.Uint16(u[4:6]))
	if n < 8 || n > len(u) {
		return nil, 0, 0, nil, false
	}
	return ip6, binary.BigEndian.Uint16(u[0:2]), binary.BigEndian.Uint16(u[2:4]), u[8:n], true
}

// ndpOption is one NDP option: its type byte and the value bytes after the
// 2-byte type/length header.
type ndpOption struct {
	typ   byte
	value []byte
}

// ndpOptions walks the NDP option region of b. An option's length byte is in
// units of 8 bytes including the 2-byte header; a zero length or a length that
// runs past the end stops parsing (RFC 4861 says discard; here we stop and keep
// what was read before). At most max options are returned.
func ndpOptions(b []byte, max int) []ndpOption {
	var opts []ndpOption
	for i := 0; i < len(b) && len(opts) < max; {
		if i+2 > len(b) {
			break
		}
		n := int(b[i+1])
		if n == 0 {
			break
		}
		total := n * 8
		if total < 2 || i+total > len(b) {
			break
		}
		opts = append(opts, ndpOption{typ: b[i], value: b[i+2 : i+total]})
		i += total
	}
	return opts
}

// mapped6 reports whether a 16-byte address is IPv4-mapped (::ffff:a.b.c.d).
// Go renders it as plain dotted IPv4, so it would read as an IPv4 host to the
// ROE scope check and the inventory; NDP never reports one.
func mapped6(b []byte) bool { return len(b) == net.IPv6len && net.IP(b).To4() != nil }

// mappedSource reports whether the frame's IPv6 header has an IPv4-mapped
// source (::ffff:a.b.c.d), which RFC 4291 section 2.5.5.2 and RFC 5156 forbid
// on the wire. srcAddrs would render it as a plain IPv4 host, so the frame
// would pass the IPv4 scope check without the ROE's ipv6_link_local opt-in and
// be attributed to that IPv4 host. The generic UDP parsers reject it.
func mappedSource(pkt gopacket.Packet) bool {
	l := pkt.Layer(layers.LayerTypeIPv6)
	return l != nil && mapped6(l.(*layers.IPv6).SrcIP)
}

// ipv6String renders a 16-byte address. It is only ever called after the caller
// has bounds-checked that the slice is 16 bytes.
func ipv6String(b []byte) string { return net.IP(b).String() }

// canonicalPrefix6 masks a 16-byte address to its network address for a prefix
// length, returning the "addr/len" string (e.g. "2001:db8:1::/64").
func canonicalPrefix6(addr []byte, plen int) string {
	network := net.IP(addr).Mask(net.CIDRMask(plen, 8*net.IPv6len))
	return network.String() + "/" + strconv.Itoa(plen)
}
