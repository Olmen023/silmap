package protocols

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// NDP parses IPv6 Neighbor Discovery messages (ICMPv6 types 133..137): Router
// Solicitation, Router Advertisement, Neighbor Solicitation, Neighbor
// Advertisement and Redirect. NDP is IPv6's replacement for ARP plus router
// discovery: a Router Advertisement names the default gateway and advertises
// prefixes and DNS servers, and a Neighbor Advertisement is the main
// evidence that binds a MAC to its global and privacy addresses. silmap only
// decodes the received frame; it never speaks NDP.
//
// gopacket's ICMPv6 decoder is not used: it is not length-safe. The ICMPv6
// message and its options are parsed BY HAND with a bounds check before every
// slice, and no length field from the wire is trusted without checking it
// against the remaining bytes.
type NDP struct{}

// Protocol implements sensor.Parser.
func (NDP) Protocol() model.Protocol { return model.ProtoNDP }

// Parse implements sensor.Parser.
func (NDP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()
	ip6, msg, ok := icmp6Message(pkt)
	if !ok {
		return nil, false
	}
	// RFC 4861: the IPv6 hop limit of every NDP message is 255; anything else
	// may have come from off-link and is dropped.
	if ip6.HopLimit != 255 {
		return nil, false
	}
	typ, code := msg[0], msg[1]
	if typ < 133 || typ > 137 || code != 0 {
		return nil, false
	}
	// An IPv4-mapped source (::ffff:a.b.c.d) is printed as plain "a.b.c.d" and
	// would pass for an IPv4 host; no real IPv6 node sends from one.
	if mapped6(ip6.SrcIP) {
		return nil, false
	}
	// A multicast or loopback source is never a sender; the unspecified one is
	// valid only for a Router Solicitation and Duplicate Address Detection. A
	// Router Advertisement and a Redirect must come from a link-local address
	// (RFC 4861 sections 6.1.2 and 8.1).
	if ip6.SrcIP.IsMulticast() || ip6.SrcIP.IsLoopback() ||
		ip6.SrcIP.IsUnspecified() && typ != 133 && typ != 135 ||
		(typ == 134 || typ == 137) && !ip6.SrcIP.IsLinkLocalUnicast() {
		return nil, false
	}

	mac, _, _ := srcAddrs(pkt)
	srcIP := ip6.SrcIP.String()
	body := msg[4:]

	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoNDP,
		Iface:     f.Iface,
		SrcMAC:    mac,
	}

	switch typ {
	case 133: // Router Solicitation
		// A host asking for routers; an unspecified source names no host.
		if ip6.SrcIP.IsUnspecified() {
			ev.SrcIP = ""
		} else {
			ev.SrcIP = srcIP
		}
		ev.Summary = "ndp router solicitation"

	case 134: // Router Advertisement
		if len(body) < 12 {
			return nil, false
		}
		flags := body[1]
		lifetime := binary.BigEndian.Uint16(body[2:4])
		ev.Role = "network-device"
		svc := "ndp-ra"
		if flags&0x80 != 0 { // M: managed address configuration (DHCPv6)
			svc += "/managed"
		}
		if flags&0x40 != 0 { // O: other configuration
			svc += "/other"
		}
		ev.Service = svc
		ev.SrcIP = srcIP
		if lifetime > 0 {
			ev.Routers = []string{srcIP}
		}
		var prefixes []string
		seen := map[string]bool{}
		for _, o := range ndpOptions(body[12:], 32) {
			switch o.typ {
			case 3: // Prefix Information (length 4 = 32 bytes)
				if len(o.value) != 30 {
					continue
				}
				// Valid lifetime 0 withdraws the prefix. The on-link (L) flag is
				// not required: hosts take addresses from a prefix by its A
				// flag alone, so a rogue router could hide one without L.
				if binary.BigEndian.Uint32(o.value[2:6]) == 0 {
					continue
				}
				plen := int(o.value[0])
				if plen < 1 || plen > 128 {
					continue
				}
				if mapped6(o.value[14:30]) {
					continue
				}
				p := canonicalPrefix6(o.value[14:30], plen)
				if !seen[p] && len(prefixes) < 16 {
					seen[p] = true
					prefixes = append(prefixes, p)
				}
			case 25: // RDNSS: 2 reserved + 4 lifetime + N×16 addresses
				// Lifetime 0: these servers must no longer be used (RFC 8106).
				if len(o.value) < 6 || binary.BigEndian.Uint32(o.value[2:6]) == 0 {
					continue
				}
				for i := 6; i+16 <= len(o.value) && len(ev.Resolvers) < 8; i += 16 {
					if !mapped6(o.value[i : i+16]) {
						ev.Resolvers = append(ev.Resolvers, ipv6String(o.value[i:i+16]))
					}
				}
			case 31: // DNSSL: 2 reserved + 4 lifetime + DNS-label names
				if len(o.value) >= 6 && binary.BigEndian.Uint32(o.value[2:6]) != 0 {
					if n := dnsLabelName(o.value[6:]); n != "" && ev.NetDomain == "" {
						ev.NetDomain = n
					}
				}
			}
		}
		ev.Prefixes = prefixes
		// No prefix count: the sensor drops out-of-scope prefixes later, and a
		// count taken here would reveal how many were removed.
		ev.Summary = fmt.Sprintf("ndp router advertisement, lifetime %ds", lifetime)

	case 135: // Neighbor Solicitation
		if len(body) < 20 {
			return nil, false
		}
		target := body[4:20]
		unspec := net.IP(target).IsUnspecified()
		// Multicast or loopback is never a neighbour's own address.
		multicast := target[0] == 0xff || net.IP(target).IsLoopback()
		if ip6.SrcIP.IsUnspecified() {
			// Duplicate Address Detection: the target is the address the sender
			// is about to use, and the Ethernet source is its MAC.
			if unspec || multicast || mapped6(target) {
				return nil, false
			}
			ev.SrcIP = ipv6String(target)
			ev.Summary = "ndp duplicate address detection"
		} else {
			ev.SrcIP = srcIP
			if !unspec && !multicast && !mapped6(target) && !net.IP(target).Equal(ip6.SrcIP) {
				ev.WantedIP = ipv6String(target)
			}
			ev.Summary = "ndp neighbor solicitation"
		}

	case 136: // Neighbor Advertisement
		if len(body) < 20 {
			return nil, false
		}
		flags := body[0]
		target := body[4:20]
		var tlla []byte
		hasTLLA := false
		for _, o := range ndpOptions(body[20:], 32) {
			if o.typ == 2 { // Target Link-Layer Address
				tlla = o.value
				hasTLLA = true
				break
			}
		}
		// A target that is not a unicast host address cannot name the sender.
		if net.IP(target).IsUnspecified() || net.IP(target).IsMulticast() || net.IP(target).IsLoopback() {
			return nil, false
		}
		ethMAC, _ := net.ParseMAC(mac)
		// The target is the sender's own address only when it is backed by the
		// Ethernet source MAC (no TLLA, or one matching it) and it is
		// authoritative (Override set, or the target equals the IPv6 source).
		// Otherwise it is a proxy or a mismatching advertisement: bind nothing.
		useTarget := !mapped6(target) && (!hasTLLA || bytes.Equal(tlla, ethMAC)) &&
			(flags&0x20 != 0 || net.IP(target).Equal(ip6.SrcIP))
		if useTarget {
			ev.SrcIP = ipv6String(target)
		} else {
			ev.SrcIP = srcIP
		}
		if flags&0x80 != 0 { // R: router
			ev.Role = "network-device"
		}
		ev.Summary = "ndp neighbor advertisement"

	case 137: // Redirect
		if len(body) < 36 {
			return nil, false
		}
		target := body[4:20]
		destination := body[20:36]
		ev.Role = "network-device"
		ev.SrcIP = srcIP
		// The other hosts' addresses ride only in the Summary; the sensor scrubs
		// out-of-scope literals there.
		ev.Summary = fmt.Sprintf("ndp redirect %s via %s", ipv6String(destination), ipv6String(target))
	}

	return ev, true
}

// dnsLabelName decodes the first DNS-label-encoded domain name from b (RFC
// 1035: label length ≤ 63, a zero length ends the name, the whole name ≤ 255
// bytes, visible ASCII only (no space)). It returns "" when the encoding is invalid.
func dnsLabelName(b []byte) string {
	labels, ok := dnsLabels(b, false)
	if !ok {
		return ""
	}
	return strings.Join(labels, ".")
}

// dnsLabels decodes the labels of the first DNS-label-encoded name in b under
// the rules of dnsLabelName. With partial set the name may also end where b
// ends, on a label boundary, with no terminating zero (a "partial" name, RFC
// 4704 Client FQDN); a label that runs past the end is invalid either way.
// ok is false for an invalid or empty name.
func dnsLabels(b []byte, partial bool) (labels []string, ok bool) {
	size := 0 // length of the labels joined with dots
	for i := 0; ; {
		if i >= len(b) {
			if !partial {
				return nil, false
			}
			break
		}
		l := int(b[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(b) || size+l+1 > 255 {
			return nil, false
		}
		for _, c := range b[i : i+l] {
			if c <= 0x20 || c > 0x7e {
				return nil, false
			}
		}
		if size > 0 {
			size++
		}
		size += l
		labels = append(labels, string(b[i:i+l]))
		i += l
	}
	if len(labels) == 0 {
		return nil, false
	}
	return labels, true
}
