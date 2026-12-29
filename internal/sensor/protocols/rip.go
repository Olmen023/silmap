package protocols

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// RIP parses RIP v1/v2 routing responses (UDP 520). RIP routers broadcast
// (v1, dst 255.255.255.255) or multicast (v2, dst 224.0.0.9) their routing
// table every ~30 s. That reveals a router, whether RIP authentication is used
// (none/cleartext = a route-injection finding) and the PREFIXES it advertises —
// the subnets reachable beyond this segment, valuable for planning an
// authorized engagement. silmap only decodes the received frame; it never
// speaks RIP.
//
// The 4-byte header and 20-byte route entries are parsed here by hand, with a
// bounds check before every slice. gopacket's RIP layer is deliberately not
// used: silmap must never retain the cleartext password carried by a RIP v2
// simple-auth entry.
type RIP struct{}

// Protocol implements sensor.Parser.
func (RIP) Protocol() model.Protocol { return model.ProtoRIP }

// Parse implements sensor.Parser.
func (RIP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()
	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 520 && u.DstPort != 520 {
		return nil, false
	}
	if tunnelled(pkt) {
		return nil, false
	}
	// RIP v1/v2 exist only over IPv4; the IPv6 variant is RIPng (UDP 521).
	if pkt.Layer(layers.LayerTypeIPv4) == nil {
		return nil, false
	}
	p := u.Payload

	// Header: command(1)=response, version(1)=1|2, reserved(2). Only a response
	// is an announcement; a request (or any other command/version) is a query.
	if len(p) < 4 {
		return nil, false
	}
	if p[0] != 2 { // response
		return nil, false
	}
	ver := p[1]
	if ver != 1 && ver != 2 {
		return nil, false
	}

	auth := "none"
	var (
		routes       []string
		seen         = map[string]bool{}
		defaultRoute bool
	)

	// Route entries: 20 bytes each, at most 25 (RIP's per-packet maximum). A
	// trailing partial entry is ignored. Every slice is bounds-checked.
	for n, i := 0, 4; n < 25 && i+20 <= len(p); n++ {
		e := p[i : i+20]
		i += 20
		af := binary.BigEndian.Uint16(e[0:2])

		// v2 authentication: the FIRST entry with address family 0xFFFF is an
		// auth entry. Only the auth TYPE (e[2:4]) is read; the password/digest
		// in e[4:20] is never read or copied. It is skipped as a route.
		if ver == 2 && n == 0 && af == 0xFFFF {
			switch binary.BigEndian.Uint16(e[2:4]) {
			case 2:
				auth = "simple" // cleartext password in e[4:20]
			case 3:
				auth = "md5" // RFC 2082 keyed MD5
			default:
				auth = "unknown"
			}
			continue
		}

		// A route counts only for IPv4 (address family 2) with a reachable
		// metric (1..15; 16 = unreachable).
		if af != 2 {
			continue
		}
		metric := binary.BigEndian.Uint32(e[16:20])
		if metric < 1 || metric > 15 {
			continue
		}
		var addr, mask [4]byte
		copy(addr[:], e[4:8])
		copy(mask[:], e[8:12])
		prefix, isDefault := ripPrefix(addr, mask, ver)
		if isDefault {
			defaultRoute = true
			continue
		}
		if prefix == "" || seen[prefix] {
			continue
		}
		seen[prefix] = true
		routes = append(routes, prefix)
	}

	sortRoutes(routes)

	summary := fmt.Sprintf("rip v%d response, auth %s, %d routes", ver, auth, len(routes))
	if defaultRoute {
		summary += ", default route"
	}

	// RIP's IP TTL is protocol-fixed (v1/v2 send with a fixed TTL, not the
	// sender's initial TTL), so it is deliberately not passed on as an OS signal.
	mac, srcIP, _ := srcAddrs(pkt)
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoRIP,
		Iface:     f.Iface,
		SrcIP:     srcIP,
		SrcMAC:    mac,
		Role:      "network-device", // the speaker is a router
		// The auth mode rides in the service label (not only the Summary, which
		// no report shows), so "auth-none"/"auth-simple" surfaces as a
		// route-injection finding.
		Service: fmt.Sprintf("rip-v%d/auth-%s", ver, auth),
		Summary: summary,
		Routes:  routes,
	}, true
}

// ripPrefix derives the advertised prefix for one route entry. It returns the
// "a.b.c.d/len" string, or ("", true) for the default route (0.0.0.0/0), or
// ("", false) for an address that should be skipped (classful multicast /
// reserved 224+), and for a v1 address whose mask cannot be known.
func ripPrefix(addr, mask [4]byte, ver byte) (string, bool) {
	if addr == [4]byte{} {
		return "", true // 0.0.0.0 → default route
	}
	var plen int
	switch {
	case ver == 1:
		plen = classfulPrefixLen(addr[0])
		// v1 carries no mask. An address that is exactly a classful network
		// (10.0.0.0, 172.16.0.0, 192.168.1.0) is that network; one with bits
		// set past the class boundary is a subnet or a host whose length only
		// the router's interface knows, so it is left out: reporting its
		// classful network (10.20.1.0 as 10.0.0.0/8) would show a prefix that
		// nobody announced.
		if plen > 0 && net.IP(addr[:]).Mask(net.CIDRMask(plen, 32)).String() != net.IP(addr[:]).String() {
			return "", false
		}
	default: // v2
		if bits, contiguous := maskLen(mask); contiguous && bits > 0 {
			plen = bits
		} else {
			// A zero or non-contiguous mask falls back to the classful default.
			// A 255.255.255.255 host route is already covered by the contiguous
			// branch (32 bits).
			plen = classfulPrefixLen(addr[0])
		}
	}
	if plen < 0 {
		return "", false
	}
	// Canonicalize to the network address, so a host-bit-carrying entry such
	// as 10.20.5.5 with a /16 mask is reported as 10.20.0.0/16.
	network := net.IP(addr[:]).Mask(net.CIDRMask(plen, 32))
	return fmt.Sprintf("%s/%d", network.String(), plen), false
}

// classfulPrefixLen returns the classful prefix length for a first octet, or -1
// to skip the address (224+ multicast / reserved).
func classfulPrefixLen(firstOctet byte) int {
	switch {
	case firstOctet < 128:
		return 8 // 0.x–127.x
	case firstOctet < 192:
		return 16 // 128–191
	case firstOctet < 224:
		return 24 // 192–223
	default:
		return -1 // 224+
	}
}

// maskLen returns the number of leading 1-bits of a subnet mask and whether it
// is contiguous (a valid mask). A non-contiguous mask returns contiguous=false.
func maskLen(m [4]byte) (bits int, contiguous bool) {
	seenZero := false
	for i := 0; i < 4; i++ {
		for j := 7; j >= 0; j-- {
			if m[i]&(1<<uint(j)) != 0 {
				if seenZero {
					return 0, false
				}
				bits++
			} else {
				seenZero = true
			}
		}
	}
	return bits, true
}

// sortRoutes orders route prefixes numerically by address, then by mask length,
// so 10.20.0.0/16 precedes 10.30.5.0/24 and 172.16.0.0/12.
func sortRoutes(routes []string) {
	sort.Slice(routes, func(i, j int) bool {
		ai, am := routeKey(routes[i])
		bi, bm := routeKey(routes[j])
		if ai != bi {
			return ai < bi
		}
		return am < bm
	})
}

// routeKey returns the numeric address and prefix length of a route string.
func routeKey(prefix string) (uint32, int) {
	ip, plen := prefix, 0
	if slash := strings.LastIndexByte(prefix, '/'); slash >= 0 {
		ip = prefix[:slash]
		plen, _ = strconv.Atoi(prefix[slash+1:])
	}
	var addr uint32
	if v4 := net.ParseIP(ip).To4(); v4 != nil {
		addr = binary.BigEndian.Uint32(v4)
	}
	return addr, plen
}
