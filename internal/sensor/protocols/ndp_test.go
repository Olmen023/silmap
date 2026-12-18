package protocols

import (
	"bytes"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// ndpEthSrc is the Ethernet source of every synthetic NDP frame.
const ndpEthSrc = "02:00:00:00:00:01"

// a16 returns the 16-byte form of an IPv6 text address.
func a16(s string) []byte { return net.ParseIP(s).To16() }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// ndpPacket serializes an Ethernet/IPv6 frame with the given source address
// ("::" for the unspecified one), hop limit and IPv6 next header, carrying the
// raw payload as it is (extension headers included).
func ndpPacket(tb testing.TB, src string, hop uint8, nh layers.IPProtocol, payload []byte) []byte {
	tb.Helper()
	mac, _ := net.ParseMAC(ndpEthSrc)
	eth := &layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, NextHeader: nh, HopLimit: hop, SrcIP: net.ParseIP(src), DstIP: net.ParseIP("ff02::1")}
	return serialize(tb, eth, ip, gopacket.Payload(payload))
}

// ndpFrame is a well-formed frame: hop limit 255, ICMPv6 right after the
// IPv6 header.
func ndpFrame(tb testing.TB, src string, msg []byte) []byte {
	return ndpPacket(tb, src, 255, layers.IPProtocolICMPv6, msg)
}

// icmp6 assembles an ICMPv6 message: type, code, a zero checksum (the parser
// does not check it) and the body.
func icmp6(typ, code byte, body ...[]byte) []byte {
	return cat([]byte{typ, code, 0, 0}, cat(body...))
}

func rsBody() []byte { return make([]byte, 4) }

func raBody(flags byte, lifetime uint16, opts ...[]byte) []byte {
	return cat([]byte{64, flags, byte(lifetime >> 8), byte(lifetime)}, make([]byte, 8), cat(opts...))
}

func nsBody(target string, opts ...[]byte) []byte {
	return cat(make([]byte, 4), a16(target), cat(opts...))
}

func naBody(flags byte, target string, opts ...[]byte) []byte {
	return cat([]byte{flags, 0, 0, 0}, a16(target), cat(opts...))
}

func redirectBody(target, dest string) []byte {
	return cat(make([]byte, 4), a16(target), a16(dest))
}

// ndpOpt builds a well-formed option: the value is padded with zeros to a
// multiple of 8 bytes counting the 2-byte header.
func ndpOpt(typ byte, value ...[]byte) []byte {
	v := cat(value...)
	units := (2 + len(v) + 7) / 8
	out := make([]byte, units*8)
	out[0], out[1] = typ, byte(units)
	copy(out[2:], v)
	return out
}

// ndpOptRaw builds an option with an arbitrary length byte and body, for the
// malformed cases.
func ndpOptRaw(typ, units byte, body []byte) []byte {
	return cat([]byte{typ, units}, body)
}

func prefixOpt(plen byte, addr string) []byte {
	// prefix length, L+A flags, valid and preferred lifetimes, reserved, prefix
	return ndpOpt(3, []byte{plen, 0xc0}, []byte{0, 0, 0, 100}, []byte{0, 0, 0, 50}, make([]byte, 4), a16(addr))
}

func rdnssOpt(addrs ...string) []byte {
	v := [][]byte{{0, 0}, {0, 0, 0, 100}}
	for _, a := range addrs {
		v = append(v, a16(a))
	}
	return ndpOpt(25, v...)
}

func dnsslOpt(names []byte) []byte {
	return ndpOpt(31, []byte{0, 0}, []byte{0, 0, 0, 100}, names)
}

// dnsName encodes labels the way DNSSL does, ending with the zero label.
func dnsName(labels ...string) []byte {
	var b []byte
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func llaOpt(typ byte, mac string) []byte {
	m, _ := net.ParseMAC(mac)
	return ndpOpt(typ, m)
}

// ndpParse runs the NDP parser over a frame.
func ndpParse(data []byte) (*model.Event, bool) {
	return NDP{}.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: data})
}

func mustNDP(t *testing.T, data []byte) *model.Event {
	t.Helper()
	ev, ok := ndpParse(data)
	if !ok {
		t.Fatal("frame rejected, want an event")
	}
	if ev.Protocol != model.ProtoNDP || ev.SrcMAC != ndpEthSrc || ev.Iface != "eth0" || !ev.Timestamp.Equal(fuzzTime) {
		t.Errorf("event envelope = %+v, want protocol ndp, MAC %s, iface eth0, the frame time", ev, ndpEthSrc)
	}
	return ev
}

func rejectedNDP(t *testing.T, name string, data []byte) {
	t.Helper()
	if ev, ok := ndpParse(data); ok || ev != nil {
		t.Errorf("%s: accepted (%+v), want rejected", name, ev)
	}
}

// ndpSeeds returns one valid frame per message type, plus a Router
// Advertisement behind a Hop-by-Hop header.
func ndpSeeds(tb testing.TB) [][]byte {
	ra := icmp6(134, 0, raBody(0xc0, 1800,
		llaOpt(1, ndpEthSrc),
		prefixOpt(64, "2001:db8:1::5"),
		rdnssOpt("2001:db8::53", "2001:db8::54"),
		dnsslOpt(dnsName("corp", "example"))))
	hbh := cat([]byte{58, 0, 1, 4, 0, 0, 0, 0}, ra)
	return [][]byte{
		ndpFrame(tb, "fe80::1", icmp6(133, 0, rsBody())),
		ndpFrame(tb, "fe80::1", ra),
		ndpFrame(tb, "fe80::2", icmp6(135, 0, nsBody("2001:db8::3", llaOpt(1, ndpEthSrc)))),
		ndpFrame(tb, "::", icmp6(135, 0, nsBody("fe80::9"))),
		ndpFrame(tb, "fe80::2", icmp6(136, 0, naBody(0xa0, "2001:db8::77", llaOpt(2, ndpEthSrc)))),
		ndpFrame(tb, "fe80::1", icmp6(137, 0, redirectBody("fe80::3", "2001:db8::99"))),
		ndpPacket(tb, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, hbh),
	}
}

func TestNDPRouterSolicitation(t *testing.T) {
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(133, 0, rsBody())))
	if ev.SrcIP != "fe80::1" || ev.Role != "" || ev.Summary != "ndp router solicitation" {
		t.Errorf("RS = %+v, want the source host and no role", ev)
	}
	ev = mustNDP(t, ndpFrame(t, "::", icmp6(133, 0, rsBody())))
	if ev.SrcIP != "" {
		t.Errorf("RS from :: named host %q, want none", ev.SrcIP)
	}
}

func TestNDPRouterAdvertisement(t *testing.T) {
	ra := icmp6(134, 0, raBody(0xc0, 1800,
		llaOpt(1, ndpEthSrc),
		prefixOpt(64, "2001:db8:1::5"), // host bits set
		prefixOpt(64, "2001:db8:2::"),
		prefixOpt(64, "2001:db8:1::"), // same network as the first: deduplicated
		rdnssOpt("2001:db8::53", "2001:db8::54"),
		dnsslOpt(dnsName("corp", "example"))))
	ev := mustNDP(t, ndpFrame(t, "fe80::1", ra))
	if ev.Service != "ndp-ra/managed/other" || ev.Role != "network-device" || ev.SrcIP != "fe80::1" {
		t.Errorf("RA = %+v", ev)
	}
	if !reflect.DeepEqual(ev.Routers, []string{"fe80::1"}) {
		t.Errorf("Routers = %v, want the source", ev.Routers)
	}
	if want := []string{"2001:db8:1::/64", "2001:db8:2::/64"}; !reflect.DeepEqual(ev.Prefixes, want) {
		t.Errorf("Prefixes = %v, want %v", ev.Prefixes, want)
	}
	if want := []string{"2001:db8::53", "2001:db8::54"}; !reflect.DeepEqual(ev.Resolvers, want) {
		t.Errorf("Resolvers = %v, want %v", ev.Resolvers, want)
	}
	if ev.NetDomain != "corp.example" {
		t.Errorf("NetDomain = %q, want corp.example", ev.NetDomain)
	}
	if want := "ndp router advertisement, lifetime 1800s"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

func TestNDPRouterAdvertisementFlagsAndLifetime(t *testing.T) {
	cases := []struct {
		name         string
		flags        byte
		lifetime     uint16
		service      string
		wantRouters  []string
		wantSummary  string
		wantNoRouter bool
	}{
		{"lifetime 0 is not a default router", 0xc0, 0, "ndp-ra/managed/other", nil, "lifetime 0s", true},
		{"M only", 0x80, 30, "ndp-ra/managed", []string{"fe80::1"}, "lifetime 30s", false},
		{"O only", 0x40, 30, "ndp-ra/other", []string{"fe80::1"}, "lifetime 30s", false},
		{"no flags", 0x00, 65535, "ndp-ra", []string{"fe80::1"}, "lifetime 65535s", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(c.flags, c.lifetime))))
			if ev.Service != c.service || ev.Role != "network-device" || !strings.Contains(ev.Summary, c.wantSummary) {
				t.Errorf("RA = %+v, want service %q and %q in the summary", ev, c.service, c.wantSummary)
			}
			if !reflect.DeepEqual(ev.Routers, c.wantRouters) {
				t.Errorf("Routers = %v, want %v", ev.Routers, c.wantRouters)
			}
		})
	}
}

func TestNDPNeighborSolicitation(t *testing.T) {
	// A normal solicitation: the sender is the host, the target the wanted one.
	ev := mustNDP(t, ndpFrame(t, "2001:db8::2", icmp6(135, 0, nsBody("2001:db8::3", llaOpt(1, ndpEthSrc)))))
	if ev.SrcIP != "2001:db8::2" || ev.WantedIP != "2001:db8::3" || ev.Role != "" {
		t.Errorf("NS = %+v, want source 2001:db8::2 wanting 2001:db8::3", ev)
	}
	// Soliciting itself names no other host.
	ev = mustNDP(t, ndpFrame(t, "2001:db8::2", icmp6(135, 0, nsBody("2001:db8::2"))))
	if ev.SrcIP != "2001:db8::2" || ev.WantedIP != "" {
		t.Errorf("NS for itself = %+v, want no WantedIP", ev)
	}
	// A multicast or unspecified target is no host either.
	for _, target := range []string{"ff02::1", "::"} {
		ev = mustNDP(t, ndpFrame(t, "2001:db8::2", icmp6(135, 0, nsBody(target))))
		if ev.SrcIP != "2001:db8::2" || ev.WantedIP != "" {
			t.Errorf("NS for %s = %+v, want no WantedIP", target, ev)
		}
	}
}

func TestNDPDuplicateAddressDetection(t *testing.T) {
	// Source ::, target is the address the sender is about to take.
	ev := mustNDP(t, ndpFrame(t, "::", icmp6(135, 0, nsBody("fe80::9"))))
	if ev.SrcIP != "fe80::9" || ev.WantedIP != "" || ev.SrcMAC != ndpEthSrc || ev.Summary != "ndp duplicate address detection" {
		t.Errorf("DAD = %+v, want fe80::9 bound to the Ethernet source", ev)
	}
	rejectedNDP(t, "DAD multicast target", ndpFrame(t, "::", icmp6(135, 0, nsBody("ff02::1:ff00:9"))))
	rejectedNDP(t, "DAD unspecified target", ndpFrame(t, "::", icmp6(135, 0, nsBody("::"))))
	rejectedNDP(t, "DAD loopback target", ndpFrame(t, "::", icmp6(135, 0, nsBody("::1"))))
	// A normal solicitation for loopback names no neighbour: no WantedIP.
	if ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(135, 0, nsBody("::1")))); ev.WantedIP != "" {
		t.Errorf("NS for ::1: WantedIP = %q, want none", ev.WantedIP)
	}
}

func TestNDPNeighborAdvertisement(t *testing.T) {
	const (
		global   = "2001:db8::77"
		linkSrc  = "fe80::1"
		otherMAC = "02:00:00:00:00:99"
	)
	cases := []struct {
		name    string
		src     string
		flags   byte
		target  string
		opts    [][]byte
		wantIP  string
		wantRol string
	}{
		{"O flag, TLLA equal to the Ethernet source", linkSrc, 0x20, global, [][]byte{llaOpt(2, ndpEthSrc)}, global, ""},
		{"O flag, no TLLA", linkSrc, 0x20, global, nil, global, ""},
		{"TLLA differs from the Ethernet source", linkSrc, 0x20, global, [][]byte{llaOpt(2, otherMAC)}, linkSrc, ""},
		{"no O flag, target is not the source", linkSrc, 0x00, global, nil, linkSrc, ""},
		{"no O flag, target is the source", global, 0x00, global, nil, global, ""},
		{"solicited flag only, target is not the source", linkSrc, 0x40, global, [][]byte{llaOpt(2, ndpEthSrc)}, linkSrc, ""},
		{"R flag", linkSrc, 0xa0, global, [][]byte{llaOpt(2, ndpEthSrc)}, global, "network-device"},
		{"R flag, proxy (no O flag)", linkSrc, 0x80, global, nil, linkSrc, "network-device"},
		{"a SLLA is not the target link-layer address", linkSrc, 0x20, global, [][]byte{llaOpt(1, otherMAC)}, global, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := mustNDP(t, ndpFrame(t, c.src, icmp6(136, 0, naBody(c.flags, c.target, c.opts...))))
			if ev.SrcIP != c.wantIP || ev.Role != c.wantRol || ev.Summary != "ndp neighbor advertisement" {
				t.Errorf("NA = %+v, want SrcIP %q role %q", ev, c.wantIP, c.wantRol)
			}
			if ev.WantedIP != "" {
				t.Errorf("NA names wanted IP %q", ev.WantedIP)
			}
		})
	}
}

func TestNDPRedirect(t *testing.T) {
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(137, 0, redirectBody("fe80::3", "2001:db8::99"))))
	if ev.Role != "network-device" || ev.SrcIP != "fe80::1" || ev.WantedIP != "" || len(ev.Routers) != 0 {
		t.Errorf("Redirect = %+v, want the sender as a network device and nothing else", ev)
	}
	if !strings.Contains(ev.Summary, "2001:db8::99") || !strings.Contains(ev.Summary, "fe80::3") {
		t.Errorf("Summary = %q, want the destination and the target", ev.Summary)
	}
}

func TestNDPExtensionHeaders(t *testing.T) {
	ra := icmp6(134, 0, raBody(0x80, 1800, prefixOpt(64, "2001:db8:1::")))
	pad := []byte{1, 4, 0, 0, 0, 0} // a 4-byte PadN option
	hdr := func(next byte) []byte { return cat([]byte{next, 0}, pad) }

	check := func(name string, ev *model.Event) {
		t.Helper()
		if ev.Service != "ndp-ra/managed" || !reflect.DeepEqual(ev.Prefixes, []string{"2001:db8:1::/64"}) ||
			!reflect.DeepEqual(ev.Routers, []string{"fe80::1"}) {
			t.Errorf("%s: event = %+v, want the RA content", name, ev)
		}
	}
	// gopacket decodes the Hop-by-Hop header itself and leaves NextHeader at 0.
	check("hop-by-hop", mustNDP(t, ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, cat(hdr(58), ra))))
	check("destination options", mustNDP(t, ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Destination, cat(hdr(58), ra))))
	check("hop-by-hop then destination options", mustNDP(t,
		ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, cat(hdr(60), hdr(58), ra))))
	// A routing header (type 0 with no segments left is just 8 bytes of padding
	// to this parser).
	check("routing", mustNDP(t, ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Routing, cat(hdr(58), ra))))
	// A 16-byte Destination Options header (Hdr Ext Len 1).
	long := cat([]byte{58, 1}, make([]byte, 14))
	check("16-byte destination options", mustNDP(t, ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Destination, cat(long, ra))))

	// Eight chained Destination Options headers are walked, nine are not.
	chain := func(n int) []byte {
		var b []byte
		for i := 0; i < n; i++ {
			next := byte(60)
			if i == n-1 {
				next = 58
			}
			b = append(b, hdr(next)...)
		}
		return cat(b, ra)
	}
	check("8 destination options", mustNDP(t, ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Destination, chain(8))))
	rejectedNDP(t, "9 destination options", ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Destination, chain(9)))
}

func TestNDPRejectedEnvelopes(t *testing.T) {
	ra := icmp6(134, 0, raBody(0x80, 1800))
	pad := []byte{1, 4, 0, 0, 0, 0}
	cases := map[string][]byte{
		"hop limit 254":     ndpPacket(t, "fe80::1", 254, layers.IPProtocolICMPv6, ra),
		"hop limit 0":       ndpPacket(t, "fe80::1", 0, layers.IPProtocolICMPv6, ra),
		"non-zero code":     ndpFrame(t, "fe80::1", icmp6(134, 1, raBody(0x80, 1800))),
		"echo request":      ndpFrame(t, "fe80::1", icmp6(128, 0, make([]byte, 8))),
		"type 132":          ndpFrame(t, "fe80::1", icmp6(132, 0, rsBody())),
		"type 138":          ndpFrame(t, "fe80::1", icmp6(138, 0, rsBody())),
		"next header TCP":   ndpPacket(t, "fe80::1", 255, layers.IPProtocolTCP, ra),
		"next header UDP":   ndpPacket(t, "fe80::1", 255, layers.IPProtocolUDP, ra),
		"empty payload":     ndpPacket(t, "fe80::1", 255, layers.IPProtocolICMPv6, nil),
		"3-byte ICMPv6":     ndpPacket(t, "fe80::1", 255, layers.IPProtocolICMPv6, []byte{134, 0, 0}),
		"fragment header":   ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Fragment, cat([]byte{58, 0, 0, 0, 0, 0, 0, 1}, ra)),
		"two hop-by-hops":   ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, cat([]byte{0, 0}, pad, []byte{58, 0}, pad, ra)),
		"hop-by-hop jumbo":  ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, cat([]byte{58, 0, 0xc2, 4, 0, 0, 0, 0}, ra)),
		"AH header":         ndpPacket(t, "fe80::1", 255, layers.IPProtocolAH, cat([]byte{58, 0, 0, 0, 0, 0, 0, 0}, ra)),
		"destination, TCP":  ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Destination, cat([]byte{6, 0}, pad, ra)),
		"DO runs past end":  ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Destination, []byte{58, 5, 1, 4, 0, 0, 0, 0}),
		"DO header 1 byte":  ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6Destination, []byte{58}),
		"hop-by-hop only":   ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, cat([]byte{58, 0}, pad)),
		"truncated hop-hop": ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, []byte{58, 3, 0, 0}),
	}
	// Sources that cannot send each message type, and unusable NA targets.
	raMsg := icmp6(134, 0, raBody(0x80, 1800))
	rdMsg := icmp6(137, 0, redirectBody("fe80::3", "2001:db8::99"))
	nsMsg := icmp6(135, 0, nsBody("2001:db8::3"))
	for _, src := range []string{"::", "::1", "ff02::1", "2001:db8::1", "fc00::1"} {
		cases["RA from "+src] = ndpFrame(t, src, raMsg)
		cases["Redirect from "+src] = ndpFrame(t, src, rdMsg)
	}
	for _, src := range []string{"::", "::1", "ff02::1"} {
		cases["NA from "+src] = ndpFrame(t, src, icmp6(136, 0, naBody(0x20, "2001:db8::77")))
	}
	for _, src := range []string{"::1", "ff02::1"} {
		cases["NS from "+src] = ndpFrame(t, src, nsMsg)
		cases["RS from "+src] = ndpFrame(t, src, icmp6(133, 0, rsBody()))
	}
	for _, target := range []string{"::", "::1", "ff02::1"} {
		cases["NA target "+target] = ndpFrame(t, "fe80::1", icmp6(136, 0, naBody(0x20, target)))
	}
	// IPv6 Length smaller than the Hop-by-Hop header, and a zero Length
	// without a jumbogram option.
	setLen := func(frame []byte, n uint16) []byte {
		f := bytes.Clone(frame)
		f[14+4], f[14+5] = byte(n>>8), byte(n)
		return f
	}
	hbh := cat([]byte{58, 0, 1, 4, 0, 0, 0, 0}, icmp6(136, 0, naBody(0x20, "2001:db8::77")))
	cases["hop-by-hop, Length 4"] = setLen(ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, hbh), 4)
	cases["RA, Length 0"] = setLen(ndpFrame(t, "fe80::1", ra), 0)
	for name, data := range cases {
		rejectedNDP(t, name, data)
	}
	// Unicast sources that are allowed.
	mustNDP(t, ndpFrame(t, "::", icmp6(133, 0, rsBody())))
	mustNDP(t, ndpFrame(t, "::", icmp6(135, 0, nsBody("fe80::9"))))
}

// TestNDPHopByHopIgnoresEthernetPadding: gopacket cuts the payload at the IPv6
// Length, which counts the Hop-by-Hop bytes too; the parser trims it again, so
// bytes after the message (Ethernet padding) are never read as options. Here
// the padding looks like a TLLA of another MAC, which would stop the target
// from being bound.
func TestNDPHopByHopIgnoresEthernetPadding(t *testing.T) {
	hbh := cat([]byte{58, 0, 1, 4, 0, 0, 0, 0}, icmp6(136, 0, naBody(0x20, "2001:db8::77")))
	frame := ndpPacket(t, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, hbh)
	padded := append(bytes.Clone(frame), 0x02, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x99)
	for name, f := range map[string][]byte{"unpadded": frame, "padded": padded} {
		if ev := mustNDP(t, f); ev.SrcIP != "2001:db8::77" {
			t.Errorf("%s: SrcIP = %q, want the NA target", name, ev.SrcIP)
		}
	}
}

func TestNDPRejectsOtherFrames(t *testing.T) {
	ra := icmp6(134, 0, raBody(0x80, 1800))
	// The same message tunnelled in IPv4 (protocol 41) is not trusted: the
	// outer and inner senders could differ.
	inner := serialize(t,
		&layers.IPv6{Version: 6, NextHeader: layers.IPProtocolICMPv6, HopLimit: 255, SrcIP: net.ParseIP("fe80::1"), DstIP: net.ParseIP("ff02::1")},
		gopacket.Payload(ra))
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, EthernetType: layers.EthernetTypeIPv4}
	tunnel := serialize(t, eth,
		&layers.IPv4{Version: 4, TTL: 255, Protocol: layers.IPProtocolIPv6, SrcIP: net.IP{10, 0, 0, 9}, DstIP: net.IP{10, 0, 0, 10}},
		gopacket.Payload(inner))
	rejectedNDP(t, "IPv6-in-IPv4", tunnel)
	// The very same inner packet, unwrapped, is accepted: the tunnel alone is
	// what is refused.
	mustNDP(t, ndpFrame(t, "fe80::1", ra))

	rejectedNDP(t, "IPv4 frame", udpSeed(t, net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}, 64, 5000, 5001, ra))
	for _, s := range arpSeeds(t) {
		rejectedNDP(t, "ARP frame", s)
	}
	rejectedNDP(t, "nil", nil)
	rejectedNDP(t, "short", []byte{1, 2, 3})
}

// TestNDPTruncatedMessages cuts every message type at every length: it must
// never panic, accept exactly from its minimal length, and reject below it.
func TestNDPTruncatedMessages(t *testing.T) {
	msgs := map[byte][]byte{
		133: icmp6(133, 0, rsBody()),
		134: icmp6(134, 0, raBody(0xc0, 1800, prefixOpt(64, "2001:db8:1::"), rdnssOpt("2001:db8::53"), dnsslOpt(dnsName("corp", "example")))),
		135: icmp6(135, 0, nsBody("2001:db8::3", llaOpt(1, ndpEthSrc))),
		136: icmp6(136, 0, naBody(0xa0, "2001:db8::77", llaOpt(2, ndpEthSrc))),
		137: icmp6(137, 0, redirectBody("fe80::3", "2001:db8::99")),
	}
	minLen := map[byte]int{133: 4, 134: 16, 135: 24, 136: 24, 137: 40}
	for typ, msg := range msgs {
		for n := 0; n <= len(msg); n++ {
			ev, ok := ndpParse(ndpFrame(t, "fe80::1", msg[:n]))
			if want := n >= minLen[typ]; ok != want {
				t.Errorf("type %d cut at %d bytes: accepted=%v, want %v", typ, n, ok, want)
			}
			if !ok && ev != nil {
				t.Errorf("type %d cut at %d bytes: rejected with an event", typ, n)
			}
		}
		// And the frame itself cut anywhere: only the absence of a panic is asserted.
		frame := ndpFrame(t, "fe80::1", msg)
		for n := 0; n <= len(frame); n++ {
			ndpParse(frame[:n])
		}
	}
}

func TestNDPOptionLengthEdges(t *testing.T) {
	good := prefixOpt(64, "2001:db8:1::")
	later := prefixOpt(64, "2001:db8:9::")
	cases := []struct {
		name string
		opts [][]byte
		want []string
	}{
		{"zero length stops parsing", [][]byte{good, ndpOptRaw(1, 0, make([]byte, 6)), later}, []string{"2001:db8:1::/64"}},
		{"length past the end stops parsing", [][]byte{good, ndpOptRaw(1, 200, make([]byte, 6)), later}, []string{"2001:db8:1::/64"}},
		{"truncated option header", [][]byte{good, {3}}, []string{"2001:db8:1::/64"}},
		{"truncated last option", [][]byte{good, later[:20]}, []string{"2001:db8:1::/64"}},
		{"an option of length 0 first", [][]byte{ndpOptRaw(3, 0, make([]byte, 6)), good}, nil},
		{"well-formed options all read", [][]byte{good, later}, []string{"2001:db8:1::/64", "2001:db8:9::/64"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800, c.opts...))))
			if !reflect.DeepEqual(ev.Prefixes, c.want) {
				t.Errorf("Prefixes = %v, want %v", ev.Prefixes, c.want)
			}
			if ev.Service != "ndp-ra/managed" {
				t.Errorf("Service = %q, the event must survive a bad option", ev.Service)
			}
		})
	}
}

func TestNDPOptionsCap(t *testing.T) {
	var opts []byte
	for i := 0; i < 1000; i++ {
		opts = append(opts, ndpOpt(99, []byte{1, 2, 3, 4, 5, 6})...)
	}
	got := ndpOptions(opts, 32)
	if len(got) != 32 {
		t.Errorf("ndpOptions returned %d options, want 32", len(got))
	}
	for _, o := range got {
		if o.typ != 99 || len(o.value) != 6 {
			t.Errorf("option = %+v, want type 99 with 6 value bytes", o)
		}
	}
	if got := ndpOptions(opts, 3); len(got) != 3 {
		t.Errorf("ndpOptions(max 3) returned %d options", len(got))
	}
	if got := ndpOptions(nil, 32); len(got) != 0 {
		t.Errorf("ndpOptions(nil) = %v", got)
	}
	if got := ndpOptions([]byte{1}, 32); len(got) != 0 {
		t.Errorf("ndpOptions(1 byte) = %v", got)
	}
	if got := ndpOptions([]byte{5, 1, 9, 9, 9, 9, 9, 9}, 32); len(got) != 1 || got[0].typ != 5 || !bytes.Equal(got[0].value, []byte{9, 9, 9, 9, 9, 9}) {
		t.Errorf("ndpOptions(one option) = %+v", got)
	}

	// Through the parser: 32 junk options exhaust the budget, so a prefix after
	// them is never read; with 31 it is.
	junk := func(n int) [][]byte {
		var o [][]byte
		for i := 0; i < n; i++ {
			o = append(o, ndpOpt(99, []byte{1, 2, 3, 4, 5, 6}))
		}
		return append(o, prefixOpt(64, "2001:db8:1::"))
	}
	for n, want := range map[int][]string{31: {"2001:db8:1::/64"}, 32: nil, 1000: nil} {
		ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800, junk(n)...))))
		if !reflect.DeepEqual(ev.Prefixes, want) {
			t.Errorf("%d junk options then a prefix: Prefixes = %v, want %v", n, ev.Prefixes, want)
		}
	}
	// The same cap applies to the Neighbor Advertisement TLLA search.
	var naOpts [][]byte
	for i := 0; i < 32; i++ {
		naOpts = append(naOpts, ndpOpt(99, []byte{1}))
	}
	naOpts = append(naOpts, llaOpt(2, "02:00:00:00:00:99"))
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(136, 0, naBody(0x20, "2001:db8::77", naOpts...))))
	if ev.SrcIP != "2001:db8::77" {
		t.Errorf("NA with a TLLA past the option cap: SrcIP = %q, want the unread TLLA ignored", ev.SrcIP)
	}
}

func TestNDPPrefixInformationLimits(t *testing.T) {
	// Length byte other than 4 (32 bytes): ignored.
	short := ndpOpt(3, []byte{64, 0xc0}, make([]byte, 8), make([]byte, 4)) // 16 bytes in all
	long := cat(ndpOpt(3, []byte{64, 0xc0}, make([]byte, 8), make([]byte, 4), a16("2001:db8:5::"), make([]byte, 8)))
	if len(short) != 16 || len(long) != 40 {
		t.Fatalf("test options are %d and %d bytes, want 16 and 40", len(short), len(long))
	}
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800,
		short, long,
		prefixOpt(0, "2001:db8:6::"),   // length 0
		prefixOpt(129, "2001:db8:7::"), // length 129
		prefixOpt(255, "2001:db8:8::"),
		prefixOpt(128, "2001:db8:9::1"), // 128 is valid
		prefixOpt(1, "8000::"),          // so is 1
	))))
	if want := []string{"2001:db8:9::1/128", "8000::/1"}; !reflect.DeepEqual(ev.Prefixes, want) {
		t.Errorf("Prefixes = %v, want %v", ev.Prefixes, want)
	}

	// Twenty distinct prefixes: at most 16, in order.
	var opts [][]byte
	var want []string
	for i := 1; i <= 20; i++ {
		opts = append(opts, prefixOpt(64, fmt.Sprintf("2001:db8:%x::", i)))
		if i <= 16 {
			want = append(want, fmt.Sprintf("2001:db8:%x::/64", i))
		}
	}
	ev = mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800, opts...))))
	if !reflect.DeepEqual(ev.Prefixes, want) || len(ev.Prefixes) != 16 {
		t.Errorf("Prefixes = %v (%d), want the first 16", ev.Prefixes, len(ev.Prefixes))
	}
	// The summary must not count prefixes: the sensor filters them by scope
	// later and a count would reveal how many were removed.
	if ev.Summary != "ndp router advertisement, lifetime 1800s" {
		t.Errorf("Summary = %q, want no prefix count", ev.Summary)
	}
}

func TestNDPResolverLimits(t *testing.T) {
	var addrs []string
	for i := 1; i <= 10; i++ {
		addrs = append(addrs, fmt.Sprintf("2001:db8::%x", i))
	}
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800, rdnssOpt(addrs...)))))
	if len(ev.Resolvers) != 8 || ev.Resolvers[0] != "2001:db8::1" || ev.Resolvers[7] != "2001:db8::8" {
		t.Errorf("Resolvers = %v, want the first 8", ev.Resolvers)
	}
	// Two RDNSS options together still stay under the cap.
	ev = mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800, rdnssOpt(addrs[:5]...), rdnssOpt(addrs[5:]...)))))
	if len(ev.Resolvers) != 8 {
		t.Errorf("Resolvers = %v, want 8 across two options", ev.Resolvers)
	}
	// An RDNSS with no address, and one cut inside an address, add nothing.
	empty := ndpOpt(25, []byte{0, 0}, []byte{0, 0, 0, 100})
	partial := ndpOptRaw(25, 2, make([]byte, 14))
	ev = mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800, empty, partial))))
	if len(ev.Resolvers) != 0 {
		t.Errorf("Resolvers = %v, want none", ev.Resolvers)
	}
}

func TestNDPDNSSL(t *testing.T) {
	long := strings.Repeat("a", 63)
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"two labels", dnsName("corp", "example"), "corp.example"},
		{"one label", dnsName("lan"), "lan"},
		{"first name only", append(dnsName("corp", "example"), dnsName("other", "test")...), "corp.example"},
		{"trailing padding after the name", append(dnsName("corp", "example"), 0, 0, 0), "corp.example"},
		{"63-byte label", dnsName(long), long},
		{"64-byte label", append([]byte{64}, append([]byte(strings.Repeat("a", 64)), 0)...), ""},
		{"255-byte name", dnsName(long, long, long, strings.Repeat("c", 61), "x"), long + "." + long + "." + long + "." + strings.Repeat("c", 61) + ".x"},
		{"256-byte name", dnsName(long, long, long, strings.Repeat("c", 62), "x"), ""},
		{"label starting with a space", dnsName(" corp", "example"), ""},
		{"space inside a label", dnsName("co rp"), ""},
		{"name over 255 bytes", dnsName(long, long, long, long, long), ""},
		{"254-byte name", dnsName(long, long, long, strings.Repeat("b", 62)), long + "." + long + "." + long + "." + strings.Repeat("b", 62)},
		{"non-printable byte", dnsName("co\x01rp", "example"), ""},
		{"DEL byte", dnsName("co\x7frp"), ""},
		{"high byte", dnsName("co\xc3\xa9rp"), ""},
		{"missing terminator", []byte{3, 'a', 'b', 'c'}, ""},
		{"label past the end", []byte{9, 'a', 'b'}, ""},
		{"empty name", []byte{0}, ""},
		{"nothing", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := dnsLabelName(c.in); got != c.want {
				t.Errorf("dnsLabelName(% x) = %q, want %q", c.in, got, c.want)
			}
		})
	}
	// Through an RA, with an option that has no terminator because it is cut
	// by its length byte, and one with a bad label.
	noTerm := ndpOptRaw(31, 2, cat(make([]byte, 6), []byte{7, 'a', 'b', 'c', 'd', 'e', 'f', 'g'}))
	for name, opt := range map[string][]byte{"missing terminator": noTerm, "64-byte label": dnsslOpt(append([]byte{64}, bytes.Repeat([]byte("a"), 65)...)),
		"non-printable": dnsslOpt(dnsName("a\x00b")), "too short": ndpOptRaw(31, 1, []byte{0, 0, 0, 0, 0, 0})} {
		ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800, opt))))
		if ev.NetDomain != "" {
			t.Errorf("%s: NetDomain = %q, want empty", name, ev.NetDomain)
		}
	}
	// The first valid name wins over a later one.
	ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800,
		dnsslOpt(dnsName("bad\x01")), dnsslOpt(dnsName("first", "test")), dnsslOpt(dnsName("second", "test"))))))
	if ev.NetDomain != "first.test" {
		t.Errorf("NetDomain = %q, want first.test", ev.NetDomain)
	}
}

// TestNDPIPv4MappedAddresses: an IPv4-mapped IPv6 address (::ffff:a.b.c.d) is
// printed by Go as plain "a.b.c.d", so one carried in an NA target or an RA
// option would name an IPv4 host and could pass the ROE scope as such. NDP
// never reports one.
func TestNDPIPv4MappedAddresses(t *testing.T) {
	const mapped = "::ffff:10.0.0.5"
	rejectedNDP(t, "mapped source", ndpFrame(t, mapped, icmp6(133, 0, rsBody())))
	rejectedNDP(t, "mapped DAD target", ndpFrame(t, "::", icmp6(135, 0, nsBody(mapped))))

	check := func(name string, ev *model.Event) {
		t.Helper()
		all := append(append([]string{ev.SrcIP, ev.WantedIP}, ev.Routers...), ev.Resolvers...)
		all = append(all, ev.Prefixes...)
		for _, v := range all {
			if v != "" && !strings.Contains(v, ":") {
				t.Errorf("%s: reported %q, which reads as an IPv4 address (%+v)", name, v, ev)
			}
		}
	}
	check("NA", mustNDP(t, ndpFrame(t, "fe80::1", icmp6(136, 0, naBody(0x20, mapped)))))
	check("NS", mustNDP(t, ndpFrame(t, "fe80::1", icmp6(135, 0, nsBody(mapped)))))
	check("RA", mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800,
		prefixOpt(120, mapped), rdnssOpt(mapped, "2001:db8::53"))))))
	if ev := mustNDP(t, ndpFrame(t, "fe80::1", icmp6(134, 0, raBody(0x80, 1800, rdnssOpt(mapped, "2001:db8::53"))))); !reflect.DeepEqual(ev.Resolvers, []string{"2001:db8::53"}) {
		t.Errorf("Resolvers = %v, want only the real IPv6 resolver", ev.Resolvers)
	}
}
