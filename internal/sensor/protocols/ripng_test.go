package protocols

import (
	"net"
	"reflect"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// rteEntry builds one RIPng route table entry (20 bytes): the prefix, a route
// tag of 0, the prefix length and the metric.
func rteEntry(prefix string, plen, metric byte) []byte {
	return cat(a16(prefix), []byte{0, 0, plen, metric})
}

// ripngPDU builds a RIPng header (command, version 1, reserved zero) followed
// by the entries.
func ripngPDU(cmd, ver byte, entries ...[]byte) []byte {
	return cat([]byte{cmd, ver, 0, 0}, cat(entries...))
}

// ripngResponse is a version 1 response.
func ripngResponse(entries ...[]byte) []byte { return ripngPDU(2, 1, entries...) }

// ripngFrame is a well-formed RIPng frame: UDP 521 to 521 from src with hop
// limit 255.
func ripngFrame(tb testing.TB, src string, pdu []byte) []byte {
	return ripngFrameWith(tb, src, 255, 521, 521, pdu)
}

func ripngFrameWith(tb testing.TB, src string, hop uint8, sport, dport uint16, pdu []byte) []byte {
	return ndpPacket(tb, src, hop, layers.IPProtocolUDP, d6UDP(sport, dport, pdu))
}

func ripngParse(data []byte) (*model.Event, bool) {
	return RIPng{}.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: data})
}

func mustRIPng(t *testing.T, data []byte) *model.Event {
	t.Helper()
	ev, ok := ripngParse(data)
	if !ok {
		t.Fatal("frame rejected, want an event")
	}
	return ev
}

func rejectedRIPng(t *testing.T, name string, data []byte) {
	t.Helper()
	if ev, ok := ripngParse(data); ok || ev != nil {
		t.Errorf("%s: accepted (%+v), want rejected", name, ev)
	}
}

// ripngSeeds returns valid frames: a response with several prefixes (one with
// host bits, a duplicate, a next-hop RTE and an unreachable one), a response
// behind a Hop-by-Hop header, and an empty response.
func ripngSeeds(tb testing.TB) [][]byte {
	pdu := ripngResponse(
		rteEntry("fe80::2", 0, 0xff),
		rteEntry("2001:db8:2::", 64, 1),
		rteEntry("2001:db8:1::1", 64, 2),
		rteEntry("2001:db8:1::", 64, 3),
		rteEntry("2001:db8:3::", 48, 16),
		rteEntry("2001:db8:ff::", 128, 1),
	)
	hbh := cat([]byte{17, 0, 1, 4, 0, 0, 0, 0}, d6UDP(521, 521, pdu))
	return [][]byte{
		ripngFrame(tb, "fe80::1", pdu),
		ndpPacket(tb, "fe80::1", 255, layers.IPProtocolIPv6HopByHop, hbh),
		ripngFrame(tb, "fe80::1", ripngResponse()),
	}
}

// TestRIPngResponse: a response yields a router with its prefixes, host bits
// masked, duplicates merged and the list sorted numerically then by length; the
// next-hop RTE, the unreachable route and the default route add nothing.
func TestRIPngResponse(t *testing.T) {
	pdu := ripngResponse(
		rteEntry("fe80::2", 0, 0xff), // next hop: names no host and no route
		rteEntry("2001:db8:2::", 64, 1),
		rteEntry("2001:db8:1::1", 64, 2), // host bits set: masked
		rteEntry("2001:db8:1::", 64, 3),  // the same prefix again
		rteEntry("2001:db8:1::", 48, 1),  // shorter prefix, same address: first
		rteEntry("2001:db8:3::", 48, 16), // unreachable
		rteEntry("::", 0, 1),             // default route
		rteEntry("2001:db8:ff::", 128, 15),
	)
	ev := mustRIPng(t, ripngFrame(t, "fe80::1", pdu))
	if ev.Protocol != model.ProtoRIPng || ev.Iface != "eth0" || !ev.Timestamp.Equal(fuzzTime) {
		t.Errorf("envelope = %+v", ev)
	}
	if ev.SrcIP != "fe80::1" || ev.SrcMAC != ndpEthSrc {
		t.Errorf("SrcIP %q SrcMAC %q, want fe80::1 and %s", ev.SrcIP, ev.SrcMAC, ndpEthSrc)
	}
	if ev.Role != "network-device" || ev.Service != "ripng/auth-none" || ev.Summary != "ripng response" || ev.TTL != 0 {
		t.Errorf("Role %q Service %q Summary %q TTL %d", ev.Role, ev.Service, ev.Summary, ev.TTL)
	}
	want := []string{"2001:db8:1::/48", "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:ff::/128"}
	if !reflect.DeepEqual(ev.Routes, want) {
		t.Errorf("Routes = %v, want %v", ev.Routes, want)
	}
	if len(ev.Routers) > 0 || len(ev.Prefixes) > 0 {
		t.Errorf("event sets Routers %v / Prefixes %v", ev.Routers, ev.Prefixes)
	}
}

// TestRIPngSortIsNumeric: the sort compares all 16 bytes of the address, so
// prefixes that differ only late in the address, and a short prefix that sorts
// after a longer one by address, come out in numeric order.
func TestRIPngSortIsNumeric(t *testing.T) {
	ev := mustRIPng(t, ripngFrame(t, "fe80::1", ripngResponse(
		rteEntry("2001:db8::9:0", 112, 1),
		rteEntry("2001:db8::10:0", 112, 1),
		rteEntry("2001:db8::2:0", 112, 1),
		rteEntry("fd00::", 8, 1),
		rteEntry("2001:db8::", 32, 1),
	)))
	want := []string{"2001:db8::/32", "2001:db8::2:0/112", "2001:db8::9:0/112", "2001:db8::10:0/112", "fd00::/8"}
	if !reflect.DeepEqual(ev.Routes, want) {
		t.Errorf("Routes = %v, want %v", ev.Routes, want)
	}
}

// TestRIPngRTELimits: every RTE guard on its own, each next to an RTE that
// must still come through.
func TestRIPngRTELimits(t *testing.T) {
	good := rteEntry("2001:db8:1::", 64, 1)
	for name, bad := range map[string][]byte{
		"metric 0":          rteEntry("2001:db8:9::", 64, 0),
		"metric 16":         rteEntry("2001:db8:9::", 64, 16),
		"next hop 0xff":     rteEntry("2001:db8:9::", 64, 0xff),
		"prefix length 129": rteEntry("2001:db8:9::", 129, 1),
		"default route":     rteEntry("::", 0, 1),
		"unspecified /64":   rteEntry("::", 64, 1),
		"masks to ::":       rteEntry("2001:db8::", 1, 1),
		"loopback":          rteEntry("::1", 128, 1),
		"multicast":         rteEntry("ff02::", 16, 1),
		"link-local":        rteEntry("fe80::", 64, 1),
		"link-local /8":     rteEntry("fe80::", 8, 1), // the masked network, fe00::, is not link-local
		"multicast /4":      rteEntry("ff02::", 4, 1), // the masked network, f000::, is not multicast
		"IPv4-mapped":       rteEntry("::ffff:10.0.0.0", 104, 1),
	} {
		ev := mustRIPng(t, ripngFrame(t, "fe80::1", ripngResponse(bad, good)))
		if want := []string{"2001:db8:1::/64"}; !reflect.DeepEqual(ev.Routes, want) {
			t.Errorf("%s: Routes = %v, want %v", name, ev.Routes, want)
		}
	}
	// Edges that are valid: metric 1 and 15, prefix length 1 and 128.
	ev := mustRIPng(t, ripngFrame(t, "fe80::1", ripngResponse(
		rteEntry("2001:db8:a::", 64, 1), rteEntry("2001:db8:b::", 64, 15),
		rteEntry("8000::", 1, 1), rteEntry("2001:db8:c::1", 128, 1))))
	want := []string{"2001:db8:a::/64", "2001:db8:b::/64", "2001:db8:c::1/128", "8000::/1"}
	if !reflect.DeepEqual(ev.Routes, want) {
		t.Errorf("Routes = %v, want %v", ev.Routes, want)
	}
}

// TestRIPngCanonicalPrefix: host bits beyond the prefix length are cleared,
// and the route tag is ignored.
func TestRIPngCanonicalPrefix(t *testing.T) {
	tagged := cat(a16("2001:db8:1::1"), []byte{0xab, 0xcd, 64, 1})
	ev := mustRIPng(t, ripngFrame(t, "fe80::1", ripngResponse(
		tagged, rteEntry("2001:db8:5:0:1::7", 60, 1),
		// The sort key is the masked address: 2001:db8:7::5/64 is 2001:db8:7::/64,
		// which sorts before 2001:db8:7::/65, not after it.
		rteEntry("2001:db8:7::", 65, 1), rteEntry("2001:db8:7::5", 64, 1))))
	want := []string{"2001:db8:1::/64", "2001:db8:5::/60", "2001:db8:7::/64", "2001:db8:7::/65"}
	if !reflect.DeepEqual(ev.Routes, want) {
		t.Errorf("Routes = %v, want %v", ev.Routes, want)
	}
}

// TestRIPngEmptyResponse: a response with no usable route still names the
// router (a response with no RTE is a valid, if idle, announcement).
func TestRIPngEmptyResponse(t *testing.T) {
	for name, pdu := range map[string][]byte{
		"no RTE":        ripngResponse(),
		"only unusable": ripngResponse(rteEntry("2001:db8::", 64, 16), rteEntry("fe80::1", 0, 0xff)),
	} {
		ev := mustRIPng(t, ripngFrame(t, "fe80::1", pdu))
		if ev.SrcIP != "fe80::1" || len(ev.Routes) != 0 {
			t.Errorf("%s: SrcIP %q Routes %v", name, ev.SrcIP, ev.Routes)
		}
	}
}

// TestRIPngRTECap: at most 72 entries (the literal pins ripngMaxRTEs) are read from a packet; the
// entries past the cap are ignored.
func TestRIPngRTECap(t *testing.T) {
	var entries [][]byte
	for i := 0; i < 71; i++ {
		entries = append(entries, rteEntry("2001:db8:1::", 64, 16)) // unreachable filler
	}
	last := rteEntry("2001:db8:2::", 64, 1) // entry 72: read
	over := rteEntry("2001:db8:3::", 64, 1) // entry 73: ignored
	entries = append(entries, last, over)
	ev := mustRIPng(t, ripngFrame(t, "fe80::1", ripngResponse(entries...)))
	if want := []string{"2001:db8:2::/64"}; !reflect.DeepEqual(ev.Routes, want) {
		t.Errorf("Routes = %v, want %v (entry 72 read, entry 73 ignored)", ev.Routes, want)
	}
}

// TestRIPngTruncated: a trailing partial RTE is ignored (as RIP does) and the
// whole entries before it are kept; shorter than the header is rejected.
func TestRIPngTruncated(t *testing.T) {
	whole := ripngResponse(rteEntry("2001:db8:1::", 64, 1))
	for _, extra := range []int{1, 8, 19} {
		pdu := cat(whole, make([]byte, extra))
		ev := mustRIPng(t, ripngFrame(t, "fe80::1", pdu))
		if want := []string{"2001:db8:1::/64"}; !reflect.DeepEqual(ev.Routes, want) {
			t.Errorf("%d trailing bytes: Routes = %v, want %v", extra, ev.Routes, want)
		}
	}
	// A partial entry that would be a route if it were whole is not read.
	partial := cat(ripngResponse(), rteEntry("2001:db8:9::", 64, 1)[:19])
	if ev := mustRIPng(t, ripngFrame(t, "fe80::1", partial)); len(ev.Routes) != 0 {
		t.Errorf("19-byte entry gave Routes %v", ev.Routes)
	}
	for n := 0; n < 4; n++ {
		rejectedRIPng(t, "short header", ripngFrame(t, "fe80::1", whole[:n]))
	}
}

// TestRIPngRejected: each envelope and header guard, alone, against the
// well-formed frame it came from.
func TestRIPngRejected(t *testing.T) {
	pdu := ripngResponse(rteEntry("2001:db8:1::", 64, 1))
	mustRIPng(t, ripngFrame(t, "fe80::1", pdu)) // the baseline is accepted
	cases := map[string][]byte{
		"hop limit 254":        ripngFrameWith(t, "fe80::1", 254, 521, 521, pdu),
		"source port 520":      ripngFrameWith(t, "fe80::1", 255, 520, 521, pdu),
		"destination port 520": ripngFrameWith(t, "fe80::1", 255, 521, 520, pdu),
		"request":              ripngFrame(t, "fe80::1", ripngPDU(1, 1, rteEntry("::", 0, 16))),
		"version 2":            ripngFrame(t, "fe80::1", ripngPDU(2, 2)),
		"empty payload":        ripngFrame(t, "fe80::1", nil),
		"ESP header":           ndpPacket(t, "fe80::1", 255, layers.IPProtocolESP, cat([]byte{0, 0, 0, 1, 0, 0, 0, 1}, d6UDP(521, 521, pdu))),
		"AH header":            ndpPacket(t, "fe80::1", 255, layers.IPProtocolAH, cat([]byte{17, 0, 0, 0, 0, 0, 0, 0}, d6UDP(521, 521, pdu))),
	}
	// Sources a response cannot come from: only a link-local unicast address.
	for _, src := range []string{"2001:db8::1", "fd00::1", "::", "::1", "ff02::9", "ff02::1", "::ffff:10.0.0.1", "::ffff:169.254.0.1", "fec0::1"} {
		cases["source "+src] = ripngFrame(t, src, pdu)
	}
	for name, data := range cases {
		rejectedRIPng(t, name, data)
	}
	// Both ends of fe80::/10 are link-local.
	for _, src := range []string{"fe80::1", "febf:ffff::1"} {
		mustRIPng(t, ripngFrame(t, src, pdu))
	}
}

// TestRIPngRejectsOtherFrames: no IPv6, IPv4 UDP 521 and garbage are not
// RIPng.
func TestRIPngRejectsOtherFrames(t *testing.T) {
	rejectedRIPng(t, "nil", nil)
	rejectedRIPng(t, "short", []byte{1, 2, 3})
	rejectedRIPng(t, "ipv4 rip", ripFrame(t, net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.IP{10, 0, 0, 1}, ripV2Response(ripEntry(2, net.IP{10, 1, 0, 0}, net.IP{255, 255, 0, 0}, 1))))
	// RIPng never takes a RIP frame, and RIP never takes a RIPng one.
	if _, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripngFrame(t, "fe80::1", ripngResponse(rteEntry("2001:db8::", 64, 1)))}); ok {
		t.Error("RIP parsed a RIPng frame")
	}
}

// TestRIPngAddsNothingElse: the response names no host but its sender, and no
// network fact other than the routes.
func TestRIPngAddsNothingElse(t *testing.T) {
	ev := mustRIPng(t, ripngFrame(t, "fe80::1", ripngResponse(
		rteEntry("fe80::99", 0, 0xff), rteEntry("2001:db8:1::", 64, 1))))
	empty := model.Event{
		Timestamp: ev.Timestamp, Protocol: ev.Protocol, Iface: ev.Iface, SrcIP: ev.SrcIP, SrcMAC: ev.SrcMAC,
		Role: ev.Role, Service: ev.Service, Summary: ev.Summary, Routes: ev.Routes,
	}
	if !reflect.DeepEqual(*ev, empty) {
		t.Errorf("event has fields beyond the router and its routes: %+v", ev)
	}
}
