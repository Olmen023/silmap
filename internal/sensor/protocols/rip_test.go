package protocols

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"

	"silmap/internal/sensor"
)

// ripEntry builds one RIP route entry (20 bytes): address family, route tag 0,
// the IPv4 address, subnet mask, zero next hop, then the metric.
func ripEntry(af uint16, addr, mask net.IP, metric uint32) []byte {
	e := make([]byte, 20)
	binary.BigEndian.PutUint16(e[0:2], af)
	copy(e[4:8], addr.To4())
	copy(e[8:12], mask.To4())
	binary.BigEndian.PutUint32(e[16:20], metric)
	return e
}

// ripAuthEntry builds a RIP v2 authentication entry (address family 0xFFFF)
// with the given auth type and the cleartext password in e[4:20].
func ripAuthEntry(authType uint16, password []byte) []byte {
	e := make([]byte, 20)
	binary.BigEndian.PutUint16(e[0:2], 0xFFFF)
	binary.BigEndian.PutUint16(e[2:4], authType)
	copy(e[4:20], password)
	return e
}

// ripV2Response builds a RIP v2 response header followed by the given entries.
func ripV2Response(entries ...[]byte) []byte {
	b := []byte{2, 2, 0, 0} // command response, version 2, reserved zero
	for _, e := range entries {
		b = append(b, e...)
	}
	return b
}

// ripV1Response builds a RIP v1 response header followed by the given entries.
func ripV1Response(entries ...[]byte) []byte {
	b := []byte{2, 1, 0, 0} // command response, version 1, reserved zero
	for _, e := range entries {
		b = append(b, e...)
	}
	return b
}

// ripFrame wraps a RIP PDU in Ethernet/IPv4/UDP with source and destination
// port 520 (multicast 224.0.0.9) and the protocol-fixed TTL of 2.
func ripFrame(tb testing.TB, srcMAC net.HardwareAddr, srcIP net.IP, pdu []byte) []byte {
	tb.Helper()
	return udpSeed(tb, srcMAC, net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x09},
		srcIP, net.IP{224, 0, 0, 9}, 2, 520, 520, pdu)
}

// TestRIPV2NoAuth checks a v2 response with no authentication entry: the router
// is identified, the auth mode is none, and the advertised prefixes are
// recovered, deduplicated and sorted.
func TestRIPV2NoAuth(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := ripV2Response(
		ripEntry(2, net.IP{172, 16, 0, 0}, net.IP{255, 240, 0, 0}, 4),
		ripEntry(2, net.IP{10, 30, 5, 0}, net.IP{255, 255, 255, 0}, 3),
		ripEntry(2, net.IP{10, 20, 0, 0}, net.IP{255, 255, 0, 0}, 2),
	)
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)})
	if !ok {
		t.Fatal("RIP v2 response not parsed")
	}
	if ev.Protocol != "rip" {
		t.Errorf("Protocol = %q, want rip", ev.Protocol)
	}
	if ev.SrcIP != "10.0.1.2" {
		t.Errorf("SrcIP = %q, want 10.0.1.2", ev.SrcIP)
	}
	if ev.SrcMAC != "52:54:00:00:01:02" {
		t.Errorf("SrcMAC = %q, want 52:54:00:00:01:02", ev.SrcMAC)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	if want := "rip-v2/auth-none"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	if !strings.Contains(ev.Summary, "rip v2 response, auth none, 3 routes") {
		t.Errorf("Summary = %q, want it to name rip v2 response, auth none, 3 routes", ev.Summary)
	}
	want := []string{"10.20.0.0/16", "10.30.5.0/24", "172.16.0.0/12"}
	if fmt.Sprint(ev.Routes) != fmt.Sprint(want) {
		t.Errorf("Routes = %v, want %v", ev.Routes, want)
	}
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (RIP TTL is protocol-fixed, not an OS signal)", ev.TTL)
	}
}

// TestRIPV2SimpleAuthDoesNotLeakPassword proves a RIP v2 simple-auth password
// never reaches the event: only the auth TYPE is recorded, and the auth entry
// is not counted as a route.
func TestRIPV2SimpleAuthDoesNotLeakPassword(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := ripV2Response(
		ripAuthEntry(2, []byte("s3cr3tpassword!!")),
		ripEntry(2, net.IP{10, 20, 0, 0}, net.IP{255, 255, 0, 0}, 2),
	)
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)})
	if !ok {
		t.Fatal("RIP v2 response not parsed")
	}
	if want := "rip-v2/auth-simple"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	if s := fmt.Sprintf("%+v", ev); strings.Contains(s, "s3cr3t") {
		t.Errorf("event leaks the RIP auth password: %s", s)
	}
	if len(ev.Routes) != 1 || ev.Routes[0] != "10.20.0.0/16" {
		t.Errorf("Routes = %v, want exactly [10.20.0.0/16] (auth entry not a route)", ev.Routes)
	}
}

// TestRIPV2MD5Auth checks the MD5 auth type is recorded distinctly.
func TestRIPV2MD5Auth(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := ripV2Response(ripAuthEntry(3, make([]byte, 16)))
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)})
	if !ok {
		t.Fatal("RIP v2 response not parsed")
	}
	if want := "rip-v2/auth-md5"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
}

// TestRIPV1Classful checks a v1 response derives classful prefixes from the
// advertised addresses (there is no subnet mask in v1) and auth is none. An
// address with bits past its class boundary (a subnet or host whose mask v1
// does not carry) is left out, not shown as the classful network nobody
// announced.
func TestRIPV1Classful(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := ripV1Response(
		ripEntry(2, net.IP{10, 0, 0, 0}, net.IPv4zero, 2),
		ripEntry(2, net.IP{172, 16, 0, 0}, net.IPv4zero, 2),
		ripEntry(2, net.IP{192, 168, 0, 0}, net.IPv4zero, 2),
		ripEntry(2, net.IP{10, 20, 1, 0}, net.IPv4zero, 2),
		ripEntry(2, net.IP{10, 20, 2, 0}, net.IPv4zero, 2),
		ripEntry(2, net.IP{172, 16, 9, 1}, net.IPv4zero, 2),
	)
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)})
	if !ok {
		t.Fatal("RIP v1 response not parsed")
	}
	if want := "rip-v1/auth-none"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	want := []string{"10.0.0.0/8", "172.16.0.0/16", "192.168.0.0/24"} // canonical network prefixes
	if fmt.Sprint(ev.Routes) != fmt.Sprint(want) {
		t.Errorf("Routes = %v, want classful %v", ev.Routes, want)
	}
}

// A v1 router advertising only subnets (10.20.1.0, 10.20.2.0) must not be
// reported as advertising 10.0.0.0/8: the mask is unknown, so no route is
// listed, but the router and its (absent) authentication still are.
func TestRIPV1OnlySubnetsListNoRoute(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := ripV1Response(
		ripEntry(2, net.IP{10, 20, 1, 0}, net.IPv4zero, 1),
		ripEntry(2, net.IP{10, 20, 2, 0}, net.IPv4zero, 1),
	)
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)})
	if !ok {
		t.Fatal("RIP v1 response not parsed")
	}
	if len(ev.Routes) != 0 {
		t.Errorf("Routes = %v, want none (the mask of a v1 subnet is unknown)", ev.Routes)
	}
	if ev.Service != "rip-v1/auth-none" || ev.Role != "network-device" {
		t.Errorf("Service %q, Role %q: the router and its auth must still be reported", ev.Service, ev.Role)
	}
}

// TestRIPRejectsRequest checks a RIP request (command 1) is not an
// announcement.
func TestRIPRejectsRequest(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := []byte{1, 2, 0, 0} // command 1 = request
	if _, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)}); ok {
		t.Error("RIP request (command 1) should be rejected")
	}
}

// TestRIPSkipsUnreachable checks a metric-16 (unreachable) route is skipped
// while a reachable route in the same response is kept.
func TestRIPSkipsUnreachable(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := ripV2Response(
		ripEntry(2, net.IP{10, 20, 0, 0}, net.IP{255, 255, 0, 0}, 2),
		ripEntry(2, net.IP{10, 99, 0, 0}, net.IP{255, 255, 0, 0}, 16), // unreachable
	)
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)})
	if !ok {
		t.Fatal("RIP v2 response not parsed")
	}
	if len(ev.Routes) != 1 || ev.Routes[0] != "10.20.0.0/16" {
		t.Errorf("Routes = %v, want only [10.20.0.0/16] (metric-16 skipped)", ev.Routes)
	}
}

// TestRIPCapsAt25Entries checks that at most 25 route entries are considered,
// even when the payload carries more.
func TestRIPCapsAt25Entries(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	var entries [][]byte
	for i := 0; i < 30; i++ {
		entries = append(entries, ripEntry(2, net.IP{10, 0, byte(i), 0}, net.IP{255, 255, 255, 0}, 2))
	}
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, ripV2Response(entries...))})
	if !ok {
		t.Fatal("RIP v2 response not parsed")
	}
	if len(ev.Routes) != 25 {
		t.Errorf("Routes = %d, want 25 (per-packet maximum)", len(ev.Routes))
	}
	joined := strings.Join(ev.Routes, " ")
	if strings.Contains(joined, "10.0.25.0/24") {
		t.Errorf("Routes include the 26th entry (10.0.25.0/24), which must be ignored")
	}
	if !strings.Contains(joined, "10.0.24.0/24") {
		t.Errorf("Routes missing the 25th entry (10.0.24.0/24)")
	}
}

// TestRIPTruncatedEntry checks a trailing partial entry is ignored without
// panicking.
func TestRIPTruncatedEntry(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := append(ripV2Response(ripEntry(2, net.IP{10, 20, 0, 0}, net.IP{255, 255, 0, 0}, 2)), 0x00, 0x02, 0x00, 0x00)
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)})
	if !ok {
		t.Fatal("RIP response with a trailing partial entry should still parse")
	}
	if len(ev.Routes) != 1 {
		t.Errorf("Routes = %v, want the one complete entry (partial entry ignored)", ev.Routes)
	}
}

// TestRIPRejectsNon520 checks a UDP frame not on port 520 is rejected.
func TestRIPRejectsNon520(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	data := udpSeed(t, srcMAC, net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x09},
		net.IP{10, 0, 1, 2}, net.IP{224, 0, 0, 9}, 2, 1985, 1985, []byte{2, 2, 0, 0})
	if _, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: data}); ok {
		t.Error("non-520 UDP frame should be rejected")
	}
}

// TestRIPRejectsGarbage checks arbitrary bytes do not parse as RIP.
func TestRIPRejectsGarbage(t *testing.T) {
	for _, in := range [][]byte{nil, {}, {0xff}, []byte("not rip")} {
		if _, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: in}); ok {
			t.Errorf("garbage input %v should be rejected", in)
		}
	}
}

// TestRIPDefaultRouteNotedNotListed checks the default route (0.0.0.0/0) is
// noted in the Summary but excluded from Routes.
func TestRIPDefaultRouteNotedNotListed(t *testing.T) {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	pdu := ripV2Response(
		ripEntry(2, net.IP{0, 0, 0, 0}, net.IP{0, 0, 0, 0}, 1), // default route
		ripEntry(2, net.IP{10, 20, 0, 0}, net.IP{255, 255, 0, 0}, 2),
	)
	ev, ok := (RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: ripFrame(t, srcMAC, net.IP{10, 0, 1, 2}, pdu)})
	if !ok {
		t.Fatal("RIP v2 response not parsed")
	}
	if !strings.Contains(ev.Summary, ", default route") {
		t.Errorf("Summary = %q, want it to note the default route", ev.Summary)
	}
	if strings.Contains(strings.Join(ev.Routes, " "), "0.0.0.0") {
		t.Errorf("Routes = %v, must not include the default route", ev.Routes)
	}
	if len(ev.Routes) != 1 || ev.Routes[0] != "10.20.0.0/16" {
		t.Errorf("Routes = %v, want [10.20.0.0/16]", ev.Routes)
	}
}

// TestRIPPrefixCanonical checks that an entry carrying host bits is reported
// as its network prefix (10.20.5.5 mask /16 → 10.20.0.0/16), for a v2 mask and
// the v2 classful default; a v1 address with host bits has no known mask and
// is skipped (want "").
func TestRIPPrefixCanonical(t *testing.T) {
	cases := []struct {
		addr, mask [4]byte
		ver        byte
		want       string
	}{
		{[4]byte{10, 20, 5, 5}, [4]byte{255, 255, 0, 0}, 2, "10.20.0.0/16"},
		{[4]byte{172, 16, 9, 1}, [4]byte{}, 1, ""},
		{[4]byte{10, 20, 1, 0}, [4]byte{}, 1, ""},
		{[4]byte{10, 0, 0, 0}, [4]byte{}, 1, "10.0.0.0/8"},
		{[4]byte{192, 168, 1, 0}, [4]byte{}, 1, "192.168.1.0/24"},
		{[4]byte{192, 168, 1, 77}, [4]byte{}, 2, "192.168.1.0/24"},
		{[4]byte{10, 0, 0, 9}, [4]byte{255, 255, 255, 255}, 2, "10.0.0.9/32"},
	}
	for _, c := range cases {
		got, isDefault := ripPrefix(c.addr, c.mask, c.ver)
		if isDefault || got != c.want {
			t.Errorf("ripPrefix(%v, %v, v%d) = %q, %v; want %q", c.addr, c.mask, c.ver, got, isDefault, c.want)
		}
	}
}
