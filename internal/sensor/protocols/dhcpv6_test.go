package protocols

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// udpHeader is a raw UDP header with the given ports and length field; the
// checksum is zero (the parser does not check it).
func udpHeader(sport, dport, length uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], length)
	return b
}

// d6UDP wraps a DHCPv6 message in a UDP header whose length covers it.
func d6UDP(sport, dport uint16, msg []byte) []byte {
	return cat(udpHeader(sport, dport, uint16(8+len(msg))), msg)
}

// d6Frame is an Ethernet/IPv6/UDP frame from src with the given ports.
func d6Frame(tb testing.TB, src string, sport, dport uint16, msg []byte) []byte {
	return ndpPacket(tb, src, 64, layers.IPProtocolUDP, d6UDP(sport, dport, msg))
}

func d6Client(tb testing.TB, src string, msg []byte) []byte { return d6Frame(tb, src, 546, 547, msg) }
func d6Server(tb testing.TB, src string, msg []byte) []byte { return d6Frame(tb, src, 547, 546, msg) }

// d6Msg is a DHCPv6 message: type, transaction id and options.
func d6Msg(typ byte, opts ...[]byte) []byte {
	return cat([]byte{typ, 0x12, 0x34, 0x56}, cat(opts...))
}

func d6Opt(code uint16, value ...[]byte) []byte {
	v := cat(value...)
	b := make([]byte, 4, 4+len(v))
	binary.BigEndian.PutUint16(b[0:], code)
	binary.BigEndian.PutUint16(b[2:], uint16(len(v)))
	return append(b, v...)
}

// d6DUIDLLT is a DUID-LLT: type 1, hardware type 1, time, link-layer address.
func d6DUIDLLT(mac string) []byte {
	m, _ := net.ParseMAC(mac)
	return cat([]byte{0, 1, 0, 1, 0x26, 0x01, 0x02, 0x03}, m)
}

func d6ClientID(duid []byte) []byte { return d6Opt(1, duid) }
func d6ServerID(duid []byte) []byte { return d6Opt(2, duid) }

// d6FQDN is a Client FQDN option: a flags byte and a name; labels are encoded
// as in DNS and the name is terminated with a zero label unless partial.
func d6FQDN(partial bool, labels ...string) []byte {
	b := []byte{0}
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	if !partial {
		b = append(b, 0)
	}
	return d6Opt(39, b)
}

// d6Vendor is a Vendor Class option: an enterprise number and data items.
func d6Vendor(ent uint32, items ...string) []byte {
	b := binary.BigEndian.AppendUint32(nil, ent)
	for _, it := range items {
		b = binary.BigEndian.AppendUint16(b, uint16(len(it)))
		b = append(b, it...)
	}
	return d6Opt(16, b)
}

func d6DNS(addrs ...string) []byte {
	var b []byte
	for _, a := range addrs {
		b = append(b, a16(a)...)
	}
	return d6Opt(23, b)
}

func d6DomainList(names ...[]byte) []byte { return d6Opt(24, cat(names...)) }

// d6IANA is an IA_NA option holding one IA Address option.
func d6IANA(addr string) []byte {
	ia := d6Opt(5, a16(addr), []byte{0, 0, 0, 100}, []byte{0, 0, 0, 200})
	return d6Opt(3, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 50}, []byte{0, 0, 0, 80}, ia)
}

func d6Parse(data []byte) (*model.Event, bool) {
	return DHCPv6{}.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: data})
}

func mustD6(t *testing.T, name string, data []byte) *model.Event {
	t.Helper()
	ev, ok := d6Parse(data)
	if !ok {
		t.Fatalf("%s: frame rejected, want an event", name)
	}
	// Event.Domain is the NetBIOS domain and DHCPServer a DHCP server proper: a
	// DHCPv6 sender is neither (a DNS suffix, or a server that may be a relay).
	if ev.Domain != "" || ev.DHCPServer != "" {
		t.Errorf("%s: sets Domain %q or DHCPServer %q, which DHCPv6 must not", name, ev.Domain, ev.DHCPServer)
	}
	if ev.Protocol != model.ProtoDHCPv6 || ev.SrcMAC != ndpEthSrc || ev.Iface != "eth0" ||
		!ev.Timestamp.Equal(fuzzTime) || ev.TTL != 0 {
		t.Errorf("%s: event envelope = %+v, want protocol dhcpv6, MAC %s, iface eth0, the frame time, no TTL", name, ev, ndpEthSrc)
	}
	return ev
}

func rejectedD6(t *testing.T, name string, data []byte) {
	t.Helper()
	if ev, ok := d6Parse(data); ok || ev != nil {
		t.Errorf("%s: accepted (%+v), want rejected", name, ev)
	}
}

// d6Seeds returns valid frames for the fuzz corpus: a Solicit, a Request, an
// Advertise, a Reply and a Solicit behind a Hop-by-Hop header.
func d6Seeds(tb testing.TB) [][]byte {
	solicit := d6Msg(1,
		d6ClientID(d6DUIDLLT("02:00:00:00:00:77")),
		d6FQDN(false, "pc1", "corp", "example"),
		d6Vendor(311, "MSFT 5.0"))
	server := func(typ byte) []byte {
		return d6Msg(typ,
			d6ServerID(d6DUIDLLT("02:00:00:00:00:fe")),
			d6IANA("2001:db8::99"),
			d6DNS("2001:db8::53", "2001:db8::54"),
			d6DomainList(dnsName("corp", "example")))
	}
	hbh := cat([]byte{17, 0, 1, 4, 0, 0, 0, 0}, d6UDP(546, 547, solicit))
	return [][]byte{
		d6Client(tb, "fe80::1", solicit),
		d6Client(tb, "fe80::1", d6Msg(3, d6ClientID(d6DUIDLLT("02:00:00:00:00:77")), d6FQDN(true, "pc1", "corp"))),
		d6Server(tb, "fe80::fe", server(2)),
		d6Server(tb, "fe80::fe", server(7)),
		ndpPacket(tb, "fe80::1", 64, layers.IPProtocolIPv6HopByHop, hbh),
	}
}

func TestDHCPv6Solicit(t *testing.T) {
	const duidMAC = "02:00:00:00:00:77" // differs from the Ethernet source on purpose
	duid := d6DUIDLLT(duidMAC)
	frame := d6Client(t, "fe80::1", d6Msg(1,
		d6ClientID(duid),
		d6FQDN(false, "pc1", "corp", "example"),
		d6Vendor(311, "MSFT 5.0"),
		// Server-only options in a client message: nothing is taken from them.
		d6DNS("2001:db8::53"),
		d6DomainList(dnsName("evil", "example"))))
	ev := mustD6(t, "solicit", frame)
	if ev.SrcIP != "fe80::1" || ev.Hostname != "pc1.corp.example" || ev.OSHint != "MSFT 5.0" {
		t.Errorf("Solicit = %+v, want host pc1.corp.example, OS MSFT 5.0 at fe80::1", ev)
	}
	// The MAC is the Ethernet source; the one inside the DUID binds to nothing.
	if ev.SrcMAC != ndpEthSrc || strings.Contains(fmt.Sprintf("%+v", ev), duidMAC) {
		t.Errorf("Solicit binds the DUID MAC: %+v", ev)
	}
	if want := "dhcpv6 solicit, duid-llt " + hex.EncodeToString(duid); ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	if strings.Contains(ev.Summary, ":") {
		t.Errorf("Summary %q has a colon: the scrubber could read the DUID as an IPv6 address", ev.Summary)
	}
	if len(ev.Resolvers) != 0 || ev.NetDomain != "" || ev.Service != "" || ev.Role != "" {
		t.Errorf("a client message set network infrastructure: %+v", ev)
	}
}

func TestDHCPv6ClientMessages(t *testing.T) {
	for typ, name := range map[byte]string{3: "request", 4: "confirm", 5: "renew", 6: "rebind", 8: "release", 9: "decline", 11: "information-request"} {
		ev := mustD6(t, name, d6Client(t, "2001:db8::2", d6Msg(typ, d6FQDN(false, "pc2"), d6Vendor(311, "MSFT 5.0"))))
		if ev.Summary != "dhcpv6 "+name || ev.SrcIP != "2001:db8::2" || ev.Hostname != "pc2" || ev.OSHint != "MSFT 5.0" {
			t.Errorf("%s = %+v", name, ev)
		}
	}
}

func TestDHCPv6ServerMessages(t *testing.T) {
	duid := d6DUIDLLT("02:00:00:00:00:fe")
	opts := cat(
		d6ServerID(duid),
		d6IANA("2001:db8::99"),
		d6Opt(4, []byte{0, 0, 0, 1}, d6Opt(5, a16("2001:db8::98"), make([]byte, 8))), // IA_TA
		d6DNS("2001:db8::53", "2001:db8::54"),
		d6DomainList(dnsName("corp", "example"), dnsName("other", "example")),
		// Identity options in a server message belong to nobody.
		d6FQDN(false, "srv", "corp"),
		d6Vendor(311, "MSFT 5.0"))
	for typ, name := range map[byte]string{2: "advertise", 7: "reply"} {
		ev := mustD6(t, name, d6Server(t, "fe80::fe", cat([]byte{typ, 1, 2, 3}, opts)))
		if ev.SrcIP != "fe80::fe" || ev.Service != "dhcpv6-server-or-relay" || ev.Role != "" {
			t.Errorf("%s = %+v, want the sender as server or relay with no role", name, ev)
		}
		if want := []string{"2001:db8::53", "2001:db8::54"}; !reflect.DeepEqual(ev.Resolvers, want) {
			t.Errorf("%s Resolvers = %v, want %v", name, ev.Resolvers, want)
		}
		if ev.NetDomain != "corp.example" {
			t.Errorf("%s NetDomain = %q, want the first name", name, ev.NetDomain)
		}
		if ev.Hostname != "" || ev.OSHint != "" {
			t.Errorf("%s took client identity from a server message: %+v", name, ev)
		}
		if want := "dhcpv6 " + name + ", duid-llt " + hex.EncodeToString(duid); ev.Summary != want {
			t.Errorf("%s Summary = %q, want %q", name, ev.Summary, want)
		}
		// The assigned addresses name no host: they appear in no field.
		if s := fmt.Sprintf("%+v", ev); strings.Contains(s, "2001:db8::99") || strings.Contains(s, "2001:db8::98") {
			t.Errorf("%s reports an assigned address: %s", name, s)
		}
	}
	// A Reconfigure is summary only.
	ev := mustD6(t, "reconfigure", d6Server(t, "fe80::fe", d6Msg(10, d6ServerID(duid), d6DNS("2001:db8::53"), d6DomainList(dnsName("corp")))))
	if ev.Summary != "dhcpv6 reconfigure" || ev.Service != "" || len(ev.Resolvers) != 0 || ev.NetDomain != "" {
		t.Errorf("Reconfigure = %+v, want the summary only", ev)
	}
}

// TestDHCPv6DUIDDirection: the client DUID is option 1 and the server DUID
// option 2; a DUID in the other option, a 1-byte one, and a long one (hex cut
// to 32 bytes) are handled.
func TestDHCPv6DUIDDirection(t *testing.T) {
	duid := d6DUIDLLT("02:00:00:00:00:77")
	long := cat([]byte{0, 2}, bytes.Repeat([]byte{0xab}, 38)) // 40 bytes
	for _, c := range []struct {
		name  string
		frame []byte
		want  string
	}{
		{"client with a server DUID", d6Client(t, "fe80::1", d6Msg(1, d6ServerID(duid))), "dhcpv6 solicit"},
		{"server with a client DUID", d6Server(t, "fe80::fe", d6Msg(2, d6ClientID(duid))), "dhcpv6 advertise"},
		{"1-byte DUID", d6Client(t, "fe80::1", d6Msg(1, d6ClientID([]byte{0}))), "dhcpv6 solicit"},
		{"unknown type", d6Client(t, "fe80::1", d6Msg(1, d6ClientID([]byte{0, 9, 1}))), "dhcpv6 solicit, duid-other 000901"},
		{"uuid type", d6Client(t, "fe80::1", d6Msg(1, d6ClientID([]byte{0, 4, 1}))), "dhcpv6 solicit, duid-uuid 000401"},
		{"first DUID wins", d6Client(t, "fe80::1", d6Msg(1, d6ClientID([]byte{0, 3, 1}), d6ClientID(duid))), "dhcpv6 solicit, duid-ll 000301"},
		{"hex cut to 32 bytes", d6Client(t, "fe80::1", d6Msg(1, d6ClientID(long))), "dhcpv6 solicit, duid-en 0002" + strings.Repeat("ab", 30)},
	} {
		if ev := mustD6(t, c.name, c.frame); ev.Summary != c.want {
			t.Errorf("%s: Summary = %q, want %q", c.name, ev.Summary, c.want)
		}
	}
}

// TestDHCPv6RejectedEnvelopes: ports, message types, sources and IPv6 headers
// that are not a client or server message.
func TestDHCPv6RejectedEnvelopes(t *testing.T) {
	solicit := d6Msg(1, d6FQDN(false, "pc1"))
	advert := d6Msg(2, d6DNS("2001:db8::53"))
	cases := map[string][]byte{
		"546 to 546":                 d6Frame(t, "fe80::1", 546, 546, solicit),
		"547 to 547 (relay)":         d6Frame(t, "fe80::1", 547, 547, solicit),
		"53 to 547":                  d6Frame(t, "fe80::1", 53, 547, solicit),
		"53 to 546 (server type)":    d6Frame(t, "fe80::fe", 53, 546, advert),
		"547 to 53 (server type)":    d6Frame(t, "fe80::fe", 547, 53, advert),
		"546 to 53":                  d6Frame(t, "fe80::1", 546, 53, solicit),
		"67 to 68":                   d6Frame(t, "fe80::1", 67, 68, solicit),
		"server type on client port": d6Client(t, "fe80::1", advert),
		"client type on server port": d6Server(t, "fe80::fe", solicit),
		"reconfigure on client port": d6Client(t, "fe80::1", d6Msg(10)),
		"empty":                      d6Client(t, "fe80::1", nil),
		"2-byte message":             d6Client(t, "fe80::1", []byte{1, 2}),
		"3-byte message":             d6Client(t, "fe80::1", []byte{1, 2, 3}),
	}
	for _, typ := range []byte{0, 12, 13, 14, 255} {
		cases[fmt.Sprintf("type %d from the client", typ)] = d6Client(t, "fe80::1", d6Msg(typ, d6FQDN(false, "pc1")))
		cases[fmt.Sprintf("type %d from the server", typ)] = d6Server(t, "fe80::fe", d6Msg(typ, d6DNS("2001:db8::53")))
	}
	for _, src := range []string{"ff02::1:2", "::1", "::", "::ffff:10.0.0.1"} {
		cases["client from "+src] = d6Client(t, src, solicit)
	}
	for name, data := range cases {
		rejectedD6(t, name, data)
	}
	// The same messages from ordinary sources are accepted.
	mustD6(t, "solicit", d6Client(t, "fe80::1", solicit))
	mustD6(t, "advertise", d6Server(t, "fe80::fe", advert))
	mustD6(t, "4-byte message", d6Client(t, "fe80::1", d6Msg(1)))
}

// TestDHCPv6TruncatedMessages cuts a message at every length: nothing below
// the 4-byte header is accepted and nothing panics.
func TestDHCPv6TruncatedMessages(t *testing.T) {
	msg := d6Msg(1, d6ClientID(d6DUIDLLT("02:00:00:00:00:77")), d6FQDN(false, "pc1", "corp"), d6Vendor(311, "MSFT 5.0"))
	for n := 0; n <= len(msg); n++ {
		ev, ok := d6Parse(d6Client(t, "fe80::1", msg[:n]))
		if want := n >= 4; ok != want {
			t.Errorf("cut at %d bytes: accepted=%v, want %v", n, ok, want)
		}
		if !ok && ev != nil {
			t.Errorf("cut at %d bytes: rejected with an event", n)
		}
	}
}

func TestDHCPv6HostileOptions(t *testing.T) {
	good := d6FQDN(false, "pc1")
	// An option whose length runs past the end stops the walk and keeps what
	// was read before it.
	overrun := []byte{0, 16, 0xff, 0xff, 1, 2}
	if ev := mustD6(t, "overrun after", d6Client(t, "fe80::1", d6Msg(1, good, overrun))); ev.Hostname != "pc1" {
		t.Errorf("an option read before the overrun was lost: %+v", ev)
	}
	if ev := mustD6(t, "overrun before", d6Client(t, "fe80::1", d6Msg(1, overrun, good))); ev.Hostname != "" {
		t.Errorf("an option after the overrun was read: %+v", ev)
	}
	// A 3-byte tail is no option header.
	if ev := mustD6(t, "short tail", d6Client(t, "fe80::1", d6Msg(1, good, []byte{0, 16, 0}))); ev.Hostname != "pc1" {
		t.Errorf("short tail: %+v", ev)
	}
	// A zero-length option is skipped, the walk goes on.
	ev := mustD6(t, "empty options", d6Client(t, "fe80::1", d6Msg(1, d6Opt(1), d6Opt(39), d6Opt(16), good)))
	if ev.Hostname != "pc1" || ev.Summary != "dhcpv6 solicit" {
		t.Errorf("empty options: %+v", ev)
	}
	// At most 64 options are read: the 64th counts, the 65th does not.
	filler := func(n int) [][]byte {
		var f [][]byte
		for i := 0; i < n; i++ {
			f = append(f, d6Opt(99))
		}
		return f
	}
	if ev := mustD6(t, "option 64", d6Client(t, "fe80::1", d6Msg(1, cat(cat(filler(63)...), good)))); ev.Hostname != "pc1" {
		t.Errorf("the 64th option was not read: %+v", ev)
	}
	if ev := mustD6(t, "option 65", d6Client(t, "fe80::1", d6Msg(1, cat(cat(filler(64)...), good)))); ev.Hostname != "" {
		t.Errorf("the 65th option was read: %+v", ev)
	}
	mustD6(t, "1000 options", d6Client(t, "fe80::1", d6Msg(1, cat(filler(1000)...))))
}

func TestDHCPv6DNSServers(t *testing.T) {
	// A length that is not a multiple of 16 ignores the whole option; a later
	// well-formed one still counts.
	bad := d6Opt(23, a16("2001:db8::53"), []byte{0})
	ev := mustD6(t, "17 bytes", d6Server(t, "fe80::fe", d6Msg(2, bad)))
	if len(ev.Resolvers) != 0 {
		t.Errorf("a 17-byte option 23 gave %v", ev.Resolvers)
	}
	ev = mustD6(t, "17 bytes then good", d6Server(t, "fe80::fe", d6Msg(2, bad, d6DNS("2001:db8::54"))))
	if want := []string{"2001:db8::54"}; !reflect.DeepEqual(ev.Resolvers, want) {
		t.Errorf("Resolvers = %v, want %v", ev.Resolvers, want)
	}
	// 20 addresses, four of them no resolver: the others fill the cap of 8, and
	// the skipped ones do not use it up.
	addrs := []string{"ff02::1", "::1", "::", "::ffff:10.0.0.1"}
	var want []string
	for i := 1; i <= 16; i++ {
		a := fmt.Sprintf("2001:db8::%x", i)
		addrs = append(addrs, a)
		if len(want) < 8 {
			want = append(want, a)
		}
	}
	ev = mustD6(t, "20 servers", d6Server(t, "fe80::fe", d6Msg(2, d6DNS(addrs...))))
	if !reflect.DeepEqual(ev.Resolvers, want) {
		t.Errorf("Resolvers = %v, want %v", ev.Resolvers, want)
	}
	// The cap holds across several options too.
	ev = mustD6(t, "two options", d6Server(t, "fe80::fe", d6Msg(2, d6DNS(addrs[4:10]...), d6DNS(addrs[10:]...))))
	if !reflect.DeepEqual(ev.Resolvers, want) {
		t.Errorf("Resolvers across options = %v, want %v", ev.Resolvers, want)
	}
}

func TestDHCPv6DomainSearchList(t *testing.T) {
	cases := []struct {
		name string
		opt  []byte
		want string
	}{
		{"first name only", d6DomainList(dnsName("corp", "example"), dnsName("other")), "corp.example"},
		{"no terminator", d6Opt(24, []byte{4, 'c', 'o', 'r', 'p'}), ""},
		{"label past the end", d6Opt(24, []byte{9, 'c', 'o'}), ""},
		{"space in a label", d6DomainList(dnsName("co rp")), ""},
		{"empty", d6Opt(24), ""},
	}
	for _, c := range cases {
		if ev := mustD6(t, c.name, d6Server(t, "fe80::fe", d6Msg(7, c.opt))); ev.NetDomain != c.want {
			t.Errorf("%s: NetDomain = %q, want %q", c.name, ev.NetDomain, c.want)
		}
	}
}

// TestDHCPv6FQDN: the whole decoded name goes to Hostname (never to Domain,
// which is the NetBIOS domain). The label limits and character rules are the
// shared dnsLabels ones, pinned by the NDP DNSSL tests.
func TestDHCPv6FQDN(t *testing.T) {
	raw := func(b ...byte) []byte { return d6Opt(39, b) }
	cases := []struct {
		name string
		opt  []byte
		want string
	}{
		{"fully qualified", d6FQDN(false, "pc1", "corp", "example"), "pc1.corp.example"},
		{"partial name", d6FQDN(true, "pc1", "corp"), "pc1.corp"},
		{"single partial label", d6FQDN(true, "pc1"), "pc1"},
		{"dot inside a label", d6FQDN(false, "pc1.x", "corp"), ""},
		{"label past the end", raw(0, 9, 'p', 'c'), ""},
		{"label past the end, after a good one", raw(0, 3, 'p', 'c', '1', 9, 'c'), ""},
		{"flags only", raw(0), ""},
		{"empty", raw(), ""},
		{"terminator only", raw(0, 0), ""},
	}
	for _, c := range cases {
		if ev := mustD6(t, c.name, d6Client(t, "fe80::1", d6Msg(1, c.opt))); ev.Hostname != c.want {
			t.Errorf("%s: Hostname = %q, want %q", c.name, ev.Hostname, c.want)
		}
	}
}

func TestDHCPv6VendorClass(t *testing.T) {
	// Items: 4-byte enterprise, then 2-byte length + data.
	trunc := d6Opt(16, binary.BigEndian.AppendUint32(nil, 311), []byte{0, 9}, []byte("MSFT"))
	cases := []struct {
		name string
		opt  []byte
		want string
	}{
		{"windows", d6Vendor(311, "MSFT 5.0"), "MSFT 5.0"},
		{"first item only", d6Vendor(311, "MSFT 5.0", "other"), "MSFT 5.0"},
		{"trimmed", d6Vendor(311, "  MSFT 5.0  "), "MSFT 5.0"},
		{"item past the end", trunc, ""},
		{"enterprise only", d6Opt(16, []byte{0, 0, 1, 55}), ""},
		{"5 bytes", d6Opt(16, []byte{0, 0, 1, 55, 0}), ""},
		{"empty first item", d6Vendor(311, "", "MSFT 5.0"), ""},
		{"control byte", d6Vendor(311, "MS\x01FT"), ""},
		{"DEL", d6Vendor(311, "MS\x7f"), ""},
		{"100 bytes cut to 64", d6Vendor(311, strings.Repeat("A", 100)), strings.Repeat("A", 64)},
	}
	for _, c := range cases {
		if ev := mustD6(t, c.name, d6Client(t, "fe80::1", d6Msg(1, c.opt))); ev.OSHint != c.want {
			t.Errorf("%s: OSHint = %q, want %q", c.name, ev.OSHint, c.want)
		}
	}
}

func TestDHCPv6UDPLengths(t *testing.T) {
	solicit := d6Msg(1, d6FQDN(false, "pc1"))
	withLen := func(length uint16, tail ...byte) []byte {
		return ndpPacket(t, "fe80::1", 64, layers.IPProtocolUDP, cat(udpHeader(546, 547, length), solicit, tail))
	}
	n := uint16(8 + len(solicit))
	mustD6(t, "exact", withLen(n))
	for name, l := range map[string]uint16{"0": 0, "7": 7, "one too long": n + 1, "65535": 65535} {
		rejectedD6(t, "UDP length "+name, withLen(l))
	}
	rejectedD6(t, "UDP header only, 7 bytes", ndpPacket(t, "fe80::1", 64, layers.IPProtocolUDP, udpHeader(546, 547, 8)[:7]))
	for _, n := range []int{1, 3, 5, 6} {
		rejectedD6(t, fmt.Sprintf("UDP header cut at %d bytes", n), ndpPacket(t, "fe80::1", 64, layers.IPProtocolUDP, udpHeader(546, 547, 8)[:n]))
	}
	// UDP length 8 is an empty message: below the 4-byte DHCPv6 header.
	rejectedD6(t, "UDP length 8", ndpPacket(t, "fe80::1", 64, layers.IPProtocolUDP, udpHeader(546, 547, 8)))

	// Bytes after the UDP length (padding, or a second message pasted behind
	// the first) are not read: here they look like a Vendor Class option.
	evil := d6Vendor(311, "EVIL")
	if ev := mustD6(t, "tail after the UDP length", withLen(n, evil...)); ev.OSHint != "" || ev.Hostname != "pc1" {
		t.Errorf("bytes after the UDP length were parsed: %+v", ev)
	}
	// The same behind the IPv6 payload (Ethernet padding).
	padded := append(bytes.Clone(withLen(n)), evil...)
	if ev := mustD6(t, "Ethernet padding", padded); ev.OSHint != "" || ev.Hostname != "pc1" {
		t.Errorf("Ethernet padding was parsed: %+v", ev)
	}
}

func TestDHCPv6ExtensionHeaders(t *testing.T) {
	solicit := d6Msg(1, d6FQDN(false, "pc1"))
	udp := d6UDP(546, 547, solicit)
	pad := []byte{1, 4, 0, 0, 0, 0}
	check := func(name string, data []byte) {
		t.Helper()
		if ev := mustD6(t, name, data); ev.Hostname != "pc1" || ev.SrcIP != "fe80::1" {
			t.Errorf("%s: %+v", name, ev)
		}
	}
	check("hop-by-hop", ndpPacket(t, "fe80::1", 64, layers.IPProtocolIPv6HopByHop, cat([]byte{17, 0}, pad, udp)))
	check("destination options", ndpPacket(t, "fe80::1", 64, layers.IPProtocolIPv6Destination, cat([]byte{17, 0}, pad, udp)))
	check("hop-by-hop then destination", ndpPacket(t, "fe80::1", 64, layers.IPProtocolIPv6HopByHop, cat([]byte{60, 0}, pad, []byte{17, 0}, pad, udp)))
	// Ethernet padding behind a Hop-by-Hop frame is not part of the message.
	hbh := ndpPacket(t, "fe80::1", 64, layers.IPProtocolIPv6HopByHop, cat([]byte{17, 0}, pad, udp))
	if ev := mustD6(t, "hop-by-hop padded", append(bytes.Clone(hbh), d6Vendor(311, "EVIL")...)); ev.OSHint != "" {
		t.Errorf("padding behind a hop-by-hop frame was parsed: %+v", ev)
	}
	rejectedD6(t, "ICMPv6", ndpPacket(t, "fe80::1", 64, layers.IPProtocolICMPv6, udp))
}

// TestDHCPv6OtherFrames: the IPv6 and IPv4 DHCP parsers do not read each
// other's frames.
func TestDHCPv6OtherFrames(t *testing.T) {
	solicit := d6Msg(1, d6FQDN(false, "pc1"))
	frame := d6Client(t, "fe80::1", solicit)

	// An IPv4 DHCP frame, and an IPv4 frame on the DHCPv6 ports.
	for _, s := range dhcpSeeds(t) {
		rejectedD6(t, "IPv4 DHCP seed", s)
	}
	srcMAC, dstMAC := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	rejectedD6(t, "IPv4 546 to 547", udpSeed(t, srcMAC, dstMAC, net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}, 64, 546, 547, solicit))
	for _, s := range arpSeeds(t) {
		rejectedD6(t, "ARP frame", s)
	}
	rejectedD6(t, "nil", nil)
	rejectedD6(t, "short", []byte{1, 2, 3})

	// The IPv4 DHCP parser does not read an IPv6 frame on 546/547 (it only
	// looks at UDP ports 67/68), nor does it read DHCPv6 as a lease.
	if ev, ok := (DHCP{}).Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: frame}); ok || ev != nil {
		t.Errorf("the DHCPv4 parser accepted a DHCPv6 frame: %+v", ev)
	}

}
