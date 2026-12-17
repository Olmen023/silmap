package protocols

import (
	"bytes"
	"net"
	"sort"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// RIPng parses RIPng responses (RFC 2080): RIPng is RIP for IPv6, UDP 521 to
// 521, multicast to ff02::9. A RIPng router announces its routing table every
// ~30 s, which reveals a router and the IPv6 PREFIXES it advertises, the
// subnets reachable beyond this segment. silmap only decodes the received
// frame; it never speaks RIPng.
//
// Like RIP, the header and the route table entries (RTEs) are parsed here by
// hand with a bounds check before every slice. Unlike RIP there is no
// authentication to read: RIPng relies on IPsec, and a frame wrapped in AH or
// ESP is not parseable (ipv6Upper stops at it). So every response that becomes
// an event travelled without IPsec, and its Service is "ripng/auth-none", the
// same route-injection finding as RIP without authentication.
//
// A RIPng speaker is trusted only as far as the protocol lets it be: a
// response must be sent from a link-local unicast address with hop limit 255
// (RFC 2080 section 2.4.2), which keeps off-link and spoofed-global senders
// out. Requests are not parsed, as with RIP.
type RIPng struct{}

// Protocol implements sensor.Parser.
func (RIPng) Protocol() model.Protocol { return model.ProtoRIPng }

// RIPng protocol constants and caps.
const (
	ripngPort = 521
	// ripngMaxRTEs bounds the entries read from one packet. RIP's 25 is its
	// 512-byte datagram limit; RIPng entries fill the link MTU instead
	// ((1500-40-8-4)/20 = 72 on Ethernet), so a real router sends up to 72.
	ripngMaxRTEs = 72
)

// Parse implements sensor.Parser.
func (RIPng) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	ip6, sport, dport, p, ok := udp6(pkt)
	if !ok || sport != ripngPort || dport != ripngPort {
		return nil, false
	}
	// A response comes from a link-local unicast address and, as for NDP, with
	// hop limit 255 (a router off the link cannot have sent it). That also
	// rules out multicast, loopback, unspecified and global sources. An
	// IPv4-mapped source is rejected on its own: net.IP reports
	// ::ffff:169.254.x.x as link-local unicast, and it would read as an IPv4
	// host.
	if ip6.HopLimit != 255 || !ip6.SrcIP.IsLinkLocalUnicast() || mapped6(ip6.SrcIP) {
		return nil, false
	}

	// Header: command(1)=2 response, version(1)=1, reserved(2). A request
	// (command 1) is a query, and any other command or version is not RIPng 1.
	// The reserved bytes are ignored, as RIP ignores them.
	if len(p) < 4 || p[0] != 2 || p[1] != 1 {
		return nil, false
	}

	type route struct {
		addr [16]byte // masked network address, the sort key
		plen int
		text string
	}
	var (
		routes []route
		seen   = map[string]bool{}
	)
	// RTEs: 20 bytes each, a trailing partial entry is ignored (as in RIP).
	for n, i := 0, 4; n < ripngMaxRTEs && i+20 <= len(p); n++ {
		e := p[i : i+20]
		i += 20
		plen, metric := int(e[18]), e[19]

		// A next-hop RTE (metric 0xFF) only names the next hop of the routes
		// after it; no host is made from its address, and the range check
		// below skips it. Reachable metrics are 1..15 (16 is unreachable, 0 is
		// invalid).
		if metric < 1 || metric > 15 || plen > 128 {
			continue
		}
		// The default route is not listed (RIP does not list it either). The
		// plen == 0 test is redundant with network.IsUnspecified (a zero-length
		// prefix always masks to ::) and is kept as the explicit default-route
		// guard. An address that cannot be a routed prefix is skipped: unspecified (as
		// announced or once the host bits are cleared, "2001:db8::/1" is
		// "::/1"), loopback, multicast, link-local (RFC 2080 says they must not
		// be advertised) and IPv4-mapped (it would print as plain IPv4).
		addr := net.IP(e[0:16])
		network := addr.Mask(net.CIDRMask(plen, 8*net.IPv6len))
		if plen == 0 || network.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
			addr.IsLinkLocalUnicast() || mapped6(e[0:16]) {
			continue
		}
		text := canonicalPrefix6(e[0:16], plen)
		if seen[text] {
			continue
		}
		seen[text] = true
		r := route{plen: plen, text: text}
		copy(r.addr[:], network)
		routes = append(routes, r)
	}
	sort.Slice(routes, func(i, j int) bool {
		if c := bytes.Compare(routes[i].addr[:], routes[j].addr[:]); c != 0 {
			return c < 0
		}
		return routes[i].plen < routes[j].plen
	})
	var prefixes []string
	for _, r := range routes {
		prefixes = append(prefixes, r.text)
	}

	mac, _, _ := srcAddrs(pkt)
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoRIPng,
		Iface:     f.Iface,
		SrcIP:     ip6.SrcIP.String(),
		SrcMAC:    mac,
		Role:      "network-device", // the speaker is a router
		Service:   "ripng/auth-none",
		// No route count and no mention of a default route: the sensor drops
		// the out-of-scope prefixes later, and either would reveal what was
		// removed (the NDP Router Advertisement lesson). The hop limit is
		// protocol-fixed, so it is not passed on as an OS signal.
		Summary: "ripng response",
		Routes:  prefixes,
	}, true
}
