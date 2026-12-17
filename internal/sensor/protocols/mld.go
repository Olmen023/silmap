package protocols

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// MLD parses Multicast Listener Discovery messages, the IPv6 counterpart of
// IGMP: MLDv1 (RFC 2710) and MLDv2 (RFC 3810), ICMPv6 types 130 (Query), 131
// (v1 Report), 132 (v1 Done) and 143 (v2 Report). Every IPv6 host joins its
// solicited-node group and announces it with a Report, so a Report reveals a
// host (its link-local address and MAC) even when it is otherwise silent, and
// the other groups it joins (mDNS, LLMNR, SSDP, routing protocols...) hint at
// what it runs. A Query names the MLD querier, the elected multicast router
// (or a snooping switch acting as one). silmap only decodes the received frame;
// it never speaks MLD.
//
// Like NDP the message is parsed BY HAND (gopacket's ICMPv6 decoder is not
// length-safe), with a bounds check before every slice. A message is accepted
// only when it has what RFC 2710 section 3 and RFC 3810 section 5 require of
// every MLD message: a link-local unicast source, hop limit 1 and a Router
// Alert option (value 0, "MLD") in a Hop-by-Hop header. That keeps off-link
// and spoofed-global senders out and drops anything that is not real MLD.
// The unspecified source (RFC 3810 lets a Report use it while the node's
// link-local address is still tentative) is dropped as well: it names no host,
// and the same node reports again from its link-local address once DAD ends
// (NDP already reads the DAD itself).
//
// What is NOT taken from a message: the group a Query asks about, the sources
// of a v2 record and the auxiliary data. No host is ever made from an address
// inside the message, and solicited-node groups (ff02::1:ffXX:XXXX) are not
// reported at all (they only repeat the host's own address).
type MLD struct{}

// Protocol implements sensor.Parser.
func (MLD) Protocol() model.Protocol { return model.ProtoMLD }

// MLD message types and caps.
const (
	mldQuery    = 130
	mldReportV1 = 131
	mldDoneV1   = 132
	mldReportV2 = 143

	// mldMaxRecords bounds the multicast address records walked in one v2
	// Report. A real 1500-byte frame holds at most (1500-48-8)/20 = 72; the
	// first 64 records, of any type (skipped unknown ones included), are
	// walked and the rest ignored.
	mldMaxRecords = 64

	// mldRouterAlertType is the Router Alert option of the Hop-by-Hop header
	// (RFC 2711); its 2-byte value 0 means "datagram contains a Multicast
	// Listener Discovery message".
	mldRouterAlertType = 0x05
)

// mldGroups maps the well-known link-local groups (ff02::/16) to a short name.
// A host that joins one of them listens for that protocol's traffic, which is
// a hint and not proof that it offers the service (clients join mDNS and LLMNR
// too). Only these fixed names ever reach an Event, never bytes from the wire.
// Solicited-node groups and ff02::1 (all nodes) are deliberately absent.
var mldGroups = func() map[[16]byte]string {
	m := map[[16]byte]string{}
	for addr, name := range map[string]string{
		"ff02::2":  "all-routers",
		"ff02::5":  "ospf-routers",
		"ff02::6":  "ospf-dr",
		"ff02::9":  "ripng-routers",
		"ff02::a":  "eigrp-routers",
		"ff02::c":  "ssdp",
		"ff02::d":  "pim-routers",
		"ff02::12": "vrrp",
		"ff02::fb": "mdns",
		// All_DHCP_Relay_Agents_and_Servers: joined by servers and relays.
		"ff02::1:2": "dhcpv6-agents",
		"ff02::1:3": "llmnr",
	} {
		m[netip.MustParseAddr(addr).As16()] = name
	}
	return m
}()

// Parse implements sensor.Parser.
func (MLD) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	ip6, msg, ok := icmp6Message(pkt)
	if !ok {
		return nil, false
	}
	typ, code := msg[0], msg[1]
	if (typ != mldQuery && typ != mldReportV1 && typ != mldDoneV1 && typ != mldReportV2) || code != 0 {
		return nil, false
	}
	// Hop limit 1 (it never crosses a router), a link-local unicast source and
	// the Router Alert option. IsLinkLocalUnicast also accepts the IPv4-mapped
	// form of 169.254.0.0/16, which would print as a plain IPv4 address.
	if ip6.HopLimit != 1 || !ip6.SrcIP.IsLinkLocalUnicast() || mapped6(ip6.SrcIP) || !mldRouterAlert(ip6) {
		return nil, false
	}

	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoMLD,
		Iface:     f.Iface,
		SrcIP:     ip6.SrcIP.String(),
	}
	ev.SrcMAC, _, _ = srcAddrs(pkt)

	switch typ {
	case mldQuery:
		// v1: exactly 24 bytes; v2: 28 bytes plus 16 per source. Lengths in
		// between are neither (RFC 3810 section 8.2.1). The group is "::" for
		// a general query, else the multicast group asked about; it and the
		// sources are only checked, never reported.
		var version string
		switch {
		case len(msg) == 24:
			version = "mldv1"
		case len(msg) >= 28 && 28+16*int(binary.BigEndian.Uint16(msg[26:28])) <= len(msg):
			version = "mldv2"
		default:
			return nil, false
		}
		if !mldUnspecified(msg[8:24]) && msg[8] != 0xff {
			return nil, false
		}
		// The querier is the multicast router (or a snooping switch acting as
		// one): network infrastructure.
		ev.Role = "network-device"
		ev.Service = "mld-querier"
		ev.Summary = version + " query"

	case mldReportV1, mldDoneV1:
		if len(msg) < 24 || msg[8] != 0xff {
			return nil, false
		}
		if typ == mldReportV1 {
			ev.Service = mldService([]string{mldGroups[[16]byte(msg[8:24])]})
			ev.Summary = "mldv1 report"
		} else {
			// Done: the host is leaving a group, so it is not listening.
			ev.Summary = "mldv1 done"
		}

	case mldReportV2:
		// type, code, checksum, reserved(2), number of records(2), records.
		if len(msg) < 8 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(msg[6:8]))
		if n == 0 {
			return nil, false
		}
		var names []string
		off := 8
		for i := 0; i < n && i < mldMaxRecords; i++ {
			// record: type(1), aux data length in 32-bit words(1), number of
			// sources(2), multicast address(16), sources, aux data. A record
			// that is truncated or malformed makes the whole message invalid;
			// one of an unknown type (not 1..6) is skipped, as RFC 3810
			// section 5.2.12 requires, once its size is checked.
			if off+20 > len(msg) {
				return nil, false
			}
			rtype := msg[off]
			aux := 4 * int(msg[off+1])
			nsrc := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
			group := msg[off+4 : off+20]
			size := 20 + 16*nsrc + aux
			known := rtype >= 1 && rtype <= 6
			if off+size > len(msg) || known && group[0] != 0xff {
				return nil, false
			}
			// Only EXCLUDE records (IS_EX 2, TO_EX 4) count as a join: they are
			// the ASM joins hosts send for ff02:: groups. INCLUDE and ALLOW
			// records with sources (SSM) are deliberately not counted, and an
			// unknown type is skipped.
			if rtype == 2 || rtype == 4 {
				names = append(names, mldGroups[[16]byte(group)])
			}
			off += size
		}
		ev.Service = mldService(names)
		ev.Summary = "mldv2 report"
	}
	return ev, true
}

// mldUnspecified reports whether a 16-byte address is "::".
func mldUnspecified(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// mldRouterAlert reports whether the packet's Hop-by-Hop header (the only one
// gopacket exposes, and the only valid one) holds a Router Alert option with
// value 0 (MLD).
func mldRouterAlert(ip6 *layers.IPv6) bool {
	if ip6.HopByHop == nil {
		return false
	}
	for _, o := range ip6.HopByHop.Options {
		if o.OptionType == mldRouterAlertType && len(o.OptionData) == 2 && o.OptionData[0] == 0 && o.OptionData[1] == 0 {
			return true
		}
	}
	return false
}

// mldService builds the Service of a host that joined groups: "mld-joined-"
// and the sorted, distinct names of the well-known groups among them joined by
// "+" ("mld-joined-llmnr+mdns"), or "" when none is. Every part comes from the
// fixed mldGroups table, so the label can never take the shape of a routing
// authentication ("<proto>/auth-...") or DTP ("dtp-...") finding.
func mldService(names []string) string {
	var set []string
	for _, n := range names {
		if n == "" {
			continue
		}
		dup := false
		for _, s := range set {
			dup = dup || s == n
		}
		if !dup {
			set = append(set, n)
		}
	}
	if len(set) == 0 {
		return ""
	}
	sort.Strings(set)
	return "mld-joined-" + strings.Join(set, "+")
}
