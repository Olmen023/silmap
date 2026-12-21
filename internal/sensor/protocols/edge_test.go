package protocols

// Edge-case tests for the passive parsers: truncated frames, lengths that run
// past the buffer, case variants, boundary values and hostile input. They
// found defects that are now fixed: WSD <Types> with attributes, the WSD
// action read from the whole body, NBT-NS opcodes 9/15 and 6 (release), and
// DHCP infrastructure options taken from client messages.

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

var (
	edgeSrcMAC = net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01}
	edgeBcast  = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

// edgeUDP wraps payload in Ethernet/IPv4/UDP from 10.9.0.5 (TTL 128).
func edgeUDP(t *testing.T, sport, dport int, payload []byte) []byte {
	t.Helper()
	return udpSeed(t, edgeSrcMAC, edgeBcast, net.IP{10, 9, 0, 5}, net.IP{10, 9, 0, 255}, 128, sport, dport, payload)
}

// edgeIPv6UDP wraps payload in Ethernet/IPv6/UDP from fe80::1 (hop limit 1).
func edgeIPv6UDP(t *testing.T, sport, dport int, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: edgeSrcMAC, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0x0c}, EthernetType: layers.EthernetTypeIPv6}
	ip6 := &layers.IPv6{Version: 6, HopLimit: 1, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("fe80::1"), DstIP: net.ParseIP("ff02::c")}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	if err := udp.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}
	return serialize(t, eth, ip6, udp, gopacket.Payload(payload))
}

// edgeRawEther is an Ethernet frame with an unknown EtherType (no IP/UDP).
func edgeRawEther() []byte {
	b := append([]byte{}, edgeBcast...)
	b = append(b, edgeSrcMAC...)
	b = append(b, 0x88, 0xb5)
	return append(b, make([]byte, 46)...)
}

func edgeParse(p sensor.Parser, data []byte) (*model.Event, bool) {
	return p.Parse(sensor.Frame{Iface: "eth0", Data: data})
}

func edgeSameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- DHCP

func TestEdgeDHCPMsgTypeValues(t *testing.T) {
	names := map[byte]string{
		1: "discover", 2: "offer", 3: "request", 4: "decline",
		5: "ack", 6: "nak", 7: "release", 8: "inform",
		0: "msg", 9: "msg", 18: "msg", 255: "msg",
	}
	for v, want := range names {
		d := &layers.DHCPv4{Options: layers.DHCPOptions{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{v})}}
		if got := dhcpMsgType(d); got != want {
			t.Errorf("dhcpMsgType(%d) = %q, want %q", v, got, want)
		}
	}
}

func TestEdgeDHCPMsgTypeMalformed(t *testing.T) {
	cases := map[string]layers.DHCPOptions{
		"no options":     nil,
		"empty value":    {layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{})},
		"two-byte value": {layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{5, 5})},
		"other option":   {layers.NewDHCPOption(layers.DHCPOptHostname, []byte{5})},
	}
	for name, opts := range cases {
		if got := dhcpMsgType(&layers.DHCPv4{Options: opts}); got != "msg" {
			t.Errorf("%s: dhcpMsgType = %q, want msg", name, got)
		}
	}
	// A malformed first option-53 does not hide a well-formed later one.
	d := &layers.DHCPv4{Options: layers.DHCPOptions{
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{5, 5}),
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{2}),
	}}
	if got := dhcpMsgType(d); got != "offer" {
		t.Errorf("dhcpMsgType(bad, offer) = %q, want offer", got)
	}
}

func edgeDHCP(t *testing.T, op layers.DHCPOp, sport, dport int, opts ...layers.DHCPOption) []byte {
	t.Helper()
	clientMAC := net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x99}
	eth := &layers.Ethernet{SrcMAC: edgeSrcMAC, DstMAC: edgeBcast, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 9, 0, 1}, DstIP: net.IP{10, 9, 0, 99}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	d := &layers.DHCPv4{
		Operation: op, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x99,
		YourClientIP: net.IP{10, 9, 0, 99}.To4(), ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions(opts),
	}
	return serialize(t, eth, ip, udp, d)
}

// TestEdgeDHCPOfferTrustsInfra: an OFFER is a server reply, so its gateway,
// DNS, domain and server id are taken.
func TestEdgeDHCPOfferTrustsInfra(t *testing.T) {
	ev, ok := edgeParse(DHCP{}, edgeDHCP(t, layers.DHCPOpReply, 67, 68,
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{2}),
		layers.NewDHCPOption(layers.DHCPOptRouter, net.IP{10, 9, 0, 1}.To4()),
		layers.NewDHCPOption(layers.DHCPOptDNS, net.IP{10, 9, 0, 2}.To4()),
		layers.NewDHCPOption(layers.DHCPOptDomainName, []byte("lab.local")),
		// Two server ids: only the first is reported.
		layers.NewDHCPOption(layers.DHCPOptServerID, []byte{10, 9, 0, 1, 10, 9, 0, 3}),
	))
	if !ok {
		t.Fatal("DHCP offer not parsed")
	}
	if ev.Summary != "dhcp offer" {
		t.Errorf("Summary = %q, want dhcp offer", ev.Summary)
	}
	if !edgeSameStrings(ev.Routers, []string{"10.9.0.1"}) || !edgeSameStrings(ev.Resolvers, []string{"10.9.0.2"}) {
		t.Errorf("Routers/Resolvers = %v/%v, want [10.9.0.1]/[10.9.0.2]", ev.Routers, ev.Resolvers)
	}
	if ev.NetDomain != "lab.local" || ev.DHCPServer != "10.9.0.1" {
		t.Errorf("NetDomain/DHCPServer = %q/%q, want lab.local/10.9.0.1", ev.NetDomain, ev.DHCPServer)
	}
}

// TestEdgeDHCPInfraNotTrustedOutsideOfferAck: a NAK, a malformed option 53 and
// a missing option 53 must not surface infrastructure options.
func TestEdgeDHCPInfraNotTrustedOutsideOfferAck(t *testing.T) {
	cases := []struct {
		name    string
		msg     []layers.DHCPOption
		summary string
	}{
		{"nak", []layers.DHCPOption{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{6})}, "dhcp nak"},
		{"two-byte ack", []layers.DHCPOption{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{5, 5})}, "dhcp msg"},
		{"empty type", []layers.DHCPOption{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{})}, "dhcp msg"},
		{"no type", nil, "dhcp msg"},
	}
	for _, c := range cases {
		opts := append([]layers.DHCPOption{}, c.msg...)
		opts = append(opts,
			layers.NewDHCPOption(layers.DHCPOptRouter, net.IP{6, 6, 6, 6}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDNS, net.IP{6, 6, 6, 6}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDomainName, []byte("evil.corp")),
			layers.NewDHCPOption(layers.DHCPOptServerID, net.IP{6, 6, 6, 6}.To4()),
		)
		ev, ok := edgeParse(DHCP{}, edgeDHCP(t, layers.DHCPOpReply, 67, 68, opts...))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if ev.Summary != c.summary {
			t.Errorf("%s: Summary = %q, want %q", c.name, ev.Summary, c.summary)
		}
		if len(ev.Routers) != 0 || len(ev.Resolvers) != 0 || ev.NetDomain != "" || ev.DHCPServer != "" {
			t.Errorf("%s: infrastructure trusted: %v %v %q %q", c.name, ev.Routers, ev.Resolvers, ev.NetDomain, ev.DHCPServer)
		}
	}
}

// TestEdgeDHCPClientClaimingReply: a client BOOTREQUEST (op=1, 68->67) whose
// option 53 says OFFER or ACK is not a server reply, so its gateway, DNS,
// domain and server id are not trusted; what the client says about itself
// (hostname, vendor class) is still taken.
func TestEdgeDHCPClientClaimingReply(t *testing.T) {
	for _, mt := range []byte{2, 5} {
		ev, ok := edgeParse(DHCP{}, edgeDHCP(t, layers.DHCPOpRequest, 68, 67,
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{mt}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("client7")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
			layers.NewDHCPOption(layers.DHCPOptRouter, net.IP{6, 6, 6, 6}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDNS, net.IP{6, 6, 6, 6}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDomainName, []byte("evil.corp")),
			layers.NewDHCPOption(layers.DHCPOptServerID, net.IP{6, 6, 6, 6}.To4()),
		))
		if !ok {
			t.Errorf("type %d: not parsed", mt)
			continue
		}
		if len(ev.Routers) != 0 || len(ev.Resolvers) != 0 || ev.NetDomain != "" || ev.DHCPServer != "" {
			t.Errorf("type %d: infrastructure from a BOOTREQUEST trusted: %v %v %q %q", mt, ev.Routers, ev.Resolvers, ev.NetDomain, ev.DHCPServer)
		}
		if ev.Hostname != "client7" || ev.OSHint != "MSFT 5.0" || ev.SrcMAC != "de:ad:be:ef:00:99" {
			t.Errorf("type %d: client identity = %q/%q/%q, want client7/MSFT 5.0/de:ad:be:ef:00:99", mt, ev.Hostname, ev.OSHint, ev.SrcMAC)
		}
	}
	// The same ACK as a BOOTREPLY is trusted.
	ev, ok := edgeParse(DHCP{}, edgeDHCP(t, layers.DHCPOpReply, 67, 68,
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{5}),
		layers.NewDHCPOption(layers.DHCPOptRouter, net.IP{10, 9, 0, 1}.To4()),
	))
	if !ok {
		t.Fatal("BOOTREPLY ack not parsed")
	}
	if !edgeSameStrings(ev.Routers, []string{"10.9.0.1"}) {
		t.Errorf("BOOTREPLY ack: routers=%v, want [10.9.0.1]", ev.Routers)
	}
}

// TestEdgeDHCPIPListLengths: an address-list option whose length is zero or not
// a multiple of 4 is dropped instead of yielding a partial address.
func TestEdgeDHCPIPListLengths(t *testing.T) {
	ev, ok := edgeParse(DHCP{}, edgeDHCP(t, layers.DHCPOpReply, 67, 68,
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{5}),
		layers.NewDHCPOption(layers.DHCPOptRouter, []byte{10, 9, 0, 1, 10}),
		layers.NewDHCPOption(layers.DHCPOptDNS, []byte{}),
		layers.NewDHCPOption(layers.DHCPOptServerID, []byte{10, 9, 0}),
	))
	if !ok {
		t.Fatal("DHCP ack not parsed")
	}
	if len(ev.Routers) != 0 || len(ev.Resolvers) != 0 || ev.DHCPServer != "" {
		t.Errorf("malformed lists decoded: routers=%v dns=%v server=%q", ev.Routers, ev.Resolvers, ev.DHCPServer)
	}
}

func TestEdgeDHCPRejects(t *testing.T) {
	if _, ok := edgeParse(DHCP{}, edgeRawEther()); ok {
		t.Error("non-UDP frame accepted")
	}
	// Valid DHCP payload on a non-DHCP port.
	if _, ok := edgeParse(DHCP{}, edgeDHCP(t, layers.DHCPOpReply, 5000, 5001,
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{5}))); ok {
		t.Error("DHCP on ports 5000/5001 accepted")
	}
	// Truncated BOOTP (< 240 bytes) on port 67.
	if _, ok := edgeParse(DHCP{}, edgeUDP(t, 68, 67, make([]byte, 239))); ok {
		t.Error("truncated BOOTP accepted")
	}
}

// ---------------------------------------------------------------- util

// TestEdgeSafeDecodeRecoverPath drives the recover branch of both guards: a nil
// destination makes the gopacket decoder dereference nil and panic, which must
// be reported as false rather than crash.
func TestEdgeSafeDecodeRecoverPath(t *testing.T) {
	if safeDecodeDNS(nil, make([]byte, 64)) {
		t.Error("safeDecodeDNS(nil) = true, want false (recovered panic)")
	}
	if safeDecodeDHCP(nil, make([]byte, 300)) {
		t.Error("safeDecodeDHCP(nil) = true, want false (recovered panic)")
	}
}

func TestEdgeSafeDecodeDNSBounds(t *testing.T) {
	var d layers.DNS
	if safeDecodeDNS(&d, make([]byte, 11)) {
		t.Error("11-byte DNS header accepted")
	}
	if !safeDecodeDNS(&d, make([]byte, 12)) {
		t.Error("empty 12-byte DNS header rejected")
	}
	// One question whose name is a compression pointer to itself (offset 12):
	// an infinite loop if not bounded.
	loop := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1}
	if safeDecodeDNS(&d, loop) {
		t.Error("self-referencing compression pointer accepted")
	}
	// A pointer past the end of the message.
	past := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0xff, 0, 1, 0, 1}
	if safeDecodeDNS(&d, past) {
		t.Error("out-of-range compression pointer accepted")
	}
}

func TestEdgeSrcAddrsIPv6(t *testing.T) {
	pkt := gopacket.NewPacket(edgeIPv6UDP(t, 1900, 1900, []byte("x")), layers.LayerTypeEthernet, gopacket.Default)
	mac, ip, ttl := srcAddrs(pkt)
	if mac != edgeSrcMAC.String() || ip != "fe80::1" || ttl != 1 {
		t.Errorf("srcAddrs(IPv6) = %q %q %d, want %q fe80::1 1", mac, ip, ttl, edgeSrcMAC.String())
	}
}

func TestEdgeSrcAddrsMissingLayers(t *testing.T) {
	// No network layer: MAC only, empty IP, zero TTL.
	pkt := gopacket.NewPacket(edgeRawEther(), layers.LayerTypeEthernet, gopacket.Default)
	if mac, ip, ttl := srcAddrs(pkt); mac != edgeSrcMAC.String() || ip != "" || ttl != 0 {
		t.Errorf("srcAddrs(no IP) = %q %q %d", mac, ip, ttl)
	}
	// No link layer: IP and TTL only.
	ip4 := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 9, 0, 7}, DstIP: net.IP{10, 9, 0, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 137, DstPort: 137}
	if err := udp.SetNetworkLayerForChecksum(ip4); err != nil {
		t.Fatal(err)
	}
	raw := serialize(t, ip4, udp, gopacket.Payload([]byte("x")))
	pkt = gopacket.NewPacket(raw, layers.LayerTypeIPv4, gopacket.Default)
	if mac, ip, ttl := srcAddrs(pkt); mac != "" || ip != "10.9.0.7" || ttl != 64 {
		t.Errorf("srcAddrs(no Ethernet) = %q %q %d, want \"\" 10.9.0.7 64", mac, ip, ttl)
	}
	// Empty frame: everything zero.
	pkt = gopacket.NewPacket(nil, layers.LayerTypeEthernet, gopacket.Default)
	if mac, ip, ttl := srcAddrs(pkt); mac != "" || ip != "" || ttl != 0 {
		t.Errorf("srcAddrs(empty) = %q %q %d", mac, ip, ttl)
	}
}

// ---------------------------------------------------------------- CDP

// ---------------------------------------------------------------- Browser

func TestEdgeIndexCI(t *testing.T) {
	cases := []struct {
		hay, needle string
		want        int
	}{
		{"abc", "", -1},
		{"ab", "abc", -1},
		{"", "a", -1},
		{"ABC", "abc", 0},
		{"xx\\mailslot\\Browse", "\\MAILSLOT\\BROWSE", 2},
		// Partial match then real match; match flush with the end.
		{"aaab", "aab", 1},
		{"zzzABC", "abc", 3},
		// Only a-z fold: '{' != '[', '`' != '@', high bytes compare exactly.
		{"{|}", "[\\]", -1},
		{"`", "@", -1},
		{"\xe1\xc1", "\xc1\xe1", -1},
	}
	for _, c := range cases {
		if got := indexCI([]byte(c.hay), c.needle); got != c.want {
			t.Errorf("indexCI(%q, %q) = %d, want %d", c.hay, c.needle, got, c.want)
		}
	}
}

// edgeBrowseBody is a 28-byte browse announcement: opcode, update, periodicity,
// 16-byte server name, OS major/minor, then the LE ServerType flags.
func edgeBrowseBody(opcode, major, minor byte, serverType uint32) []byte {
	b := []byte{opcode, 0, 0, 0, 0, 0}
	name := make([]byte, 16)
	copy(name, "HOST")
	b = append(b, name...)
	b = append(b, major, minor, 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(b[24:28], serverType)
	return b
}

func TestEdgeBrowseRole(t *testing.T) {
	const slot = "\\MAILSLOT\\BROWSE\x00"
	cat := func(a string, b []byte) []byte { return append([]byte(a), b...) }
	cases := []struct {
		name             string
		p                []byte
		role, op, osHint string
	}{
		{"no mailslot", []byte("nothing here"), "", "", ""},
		{"truncated mailslot", []byte("\\MAILSLOT\\BROWS"), "", "", ""},
		{"mailslot at end", []byte("\\MAILSLOT\\BROWSE"), "", "", ""},
		{"only padding", []byte(slot + "\x00\x00"), "", "", ""},
		{"election", cat(slot, []byte{0x08}), "", "election", ""},
		{"master announce", cat(slot, edgeBrowseBody(0x0d, 6, 1, 0x10)), "", "master-announce", ""},
		{"host full", cat(slot, edgeBrowseBody(0x01, 6, 1, 0x10)), "dc", "host-announce", "Windows 7 / Server 2008 R2"},
		{"lowercase mailslot", cat("\\mailslot\\browse\x00", edgeBrowseBody(0x01, 5, 1, 0x02)), "server", "host-announce", "Windows XP"},
		{"domain announce", cat(slot, edgeBrowseBody(0x0c, 10, 0, 0x01)), "workstation", "domain-announce", "Windows 10/11 / Server 2016+"},
		{"local master", cat(slot, edgeBrowseBody(0x0f, 5, 2, 0x08)), "dc", "local-master-announce", "Windows Server 2003"},
		// Truncated announcements: 23 bytes lack the OS version, 24..27 lack the
		// ServerType flags. No read past the end.
		{"cut at 23", cat(slot, edgeBrowseBody(0x01, 6, 1, 0x10)[:23]), "", "host-announce", ""},
		{"cut at 24", cat(slot, edgeBrowseBody(0x01, 6, 1, 0x10)[:24]), "", "host-announce", "Windows 7 / Server 2008 R2"},
		{"cut at 27", cat(slot, edgeBrowseBody(0x01, 6, 1, 0x10)[:27]), "", "host-announce", "Windows 7 / Server 2008 R2"},
		{"opcode only", cat(slot, []byte{0x01}), "", "host-announce", ""},
	}
	for _, c := range cases {
		role, op, osHint := browseRole(c.p)
		if role != c.role || op != c.op || osHint != c.osHint {
			t.Errorf("%s: browseRole = (%q, %q, %q), want (%q, %q, %q)", c.name, role, op, osHint, c.role, c.op, c.osHint)
		}
	}
}

func TestEdgeBrowserParseTruncated(t *testing.T) {
	// Header + source name only (47 bytes): no destination name, no mailslot.
	p := make([]byte, 14)
	p[0] = 0x10
	p = append(p, 0x20)
	p = append(p, encodeNB("SHORTPC", 0x00)...)
	ev, ok := edgeParse(Browser{}, edgeUDP(t, 138, 138, p))
	if !ok {
		t.Fatal("header + source name not parsed")
	}
	if ev.Hostname != "SHORTPC" || ev.Domain != "" || ev.Role != "" || ev.Summary != "browser" {
		t.Errorf("got host=%q domain=%q role=%q summary=%q", ev.Hostname, ev.Domain, ev.Role, ev.Summary)
	}

	// Invalid destination name (lowercase encoding): event kept, domain empty.
	q := append(append([]byte{}, p...), 0x00, 0x20)
	bad := encodeNB("WORKGROUP", 0x1d)
	bad[0] = 'a'
	q = append(q, bad...)
	ev, ok = edgeParse(Browser{}, edgeUDP(t, 138, 138, q))
	if !ok {
		t.Error("bad destination name: frame rejected, want event without domain")
	} else if ev.Domain != "" {
		t.Errorf("bad destination name: domain=%q, want \"\"", ev.Domain)
	}

	rejects := map[string][]byte{
		"14 bytes":         make([]byte, 14),
		"msg type 0x13":    append([]byte{0x13}, p[1:]...),
		"msg type 0x0f":    append([]byte{0x0f}, p[1:]...),
		"bad source name":  append(append([]byte{0x10}, make([]byte, 13)...), 0x21),
		"source cut short": p[:40],
	}
	for name, payload := range rejects {
		if _, ok := edgeParse(Browser{}, edgeUDP(t, 138, 138, payload)); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := edgeParse(Browser{}, edgeUDP(t, 137, 137, p)); ok {
		t.Error("port 137 accepted by Browser")
	}
	if _, ok := edgeParse(Browser{}, edgeRawEther()); ok {
		t.Error("non-UDP frame accepted by Browser")
	}
}

// ---------------------------------------------------------------- NBT-NS

// edgeNBRaw first-level-encodes 16 raw bytes into a length-prefixed name field.
func edgeNBRaw(raw [16]byte) []byte {
	out := []byte{0x20}
	for _, b := range raw {
		out = append(out, (b>>4)+'A', (b&0xF)+'A')
	}
	return out
}

func TestEdgeDecodeNBName(t *testing.T) {
	valid := append([]byte{0x20}, encodeNB("HOST", 0x20)...)

	bad := map[string][]byte{
		"nil":            nil,
		"length only":    {0x20},
		"one short":      valid[:32],
		"length 0":       append([]byte{0x00}, valid[1:]...),
		"length 31":      append([]byte{0x1f}, valid[1:]...),
		"length 33":      append(append([]byte{0x21}, valid[1:]...), 'A'),
		"length 0xff":    append([]byte{0xff}, valid[1:]...),
		"lowercase char": append([]byte{0x20, 'e'}, valid[2:]...),
		"Q (16)":         append([]byte{0x20, 'Q'}, valid[2:]...),
		"@ (underflow)":  append([]byte{0x20, '@'}, valid[2:]...),
		"low nibble bad": append([]byte{0x20, 'A', 'Z'}, valid[3:]...),
	}
	for name, in := range bad {
		if _, _, ok := decodeNBName(in); ok {
			t.Errorf("%s: decodeNBName accepted", name)
		}
	}

	if name, sfx, ok := decodeNBName(append(valid, 0x00, 0xff, 0xff)); !ok || name != "HOST" || sfx != 0x20 {
		t.Errorf("trailing bytes: got %q %#x %v, want HOST 0x20 true", name, sfx, ok)
	}

	var nul [16]byte
	copy(nul[:], "AB")
	nul[15] = 0x03
	if name, sfx, ok := decodeNBName(edgeNBRaw(nul)); !ok || name != "AB" || sfx != 0x03 {
		t.Errorf("NUL padding: got %q %#x %v, want AB 0x03 true", name, sfx, ok)
	}

	var inner [16]byte
	copy(inner[:], "MY PC          ")
	if name, _, ok := decodeNBName(edgeNBRaw(inner)); !ok || name != "MY PC" {
		t.Errorf("inner space: got %q %v, want \"MY PC\" true", name, ok)
	}

	var ff [16]byte
	for i := range ff {
		ff[i] = 0xff
	}
	if name, sfx, ok := decodeNBName(edgeNBRaw(ff)); !ok || len(name) != 15 || sfx != 0xff {
		t.Errorf("all 0xff: got len=%d %#x %v, want 15 0xff true", len(name), sfx, ok)
	}
}

// edgeNBNS builds an NBT-NS packet for name+suffix with the given header flags.
func edgeNBNS(flags uint16, name string, suffix byte) []byte {
	p := nbnsAnnounce(name, suffix)
	binary.BigEndian.PutUint16(p[2:4], flags)
	return p
}

func TestEdgeNBTNSParseBranches(t *testing.T) {
	cases := []struct {
		name                           string
		flags                          uint16
		nb                             string
		suffix                         byte
		host, domain, query, role, sum string
	}{
		{"query", 0x0110, "WPAD", 0x00, "", "", "WPAD", "", "nbt-ns query for WPAD<00>"},
		{"refresh 8", 8 << 11, "PC1", 0x00, "PC1", "", "", "", "nbt-ns announce PC1<00>"},
		// A response without an answer naming the sender is not the owner's.
		{"response 1d, no answer", 0x8500, "WORKGROUP", 0x1d, "", "", "", "", "nbt-ns response WORKGROUP<1d>"},
		{"register 1b", 5 << 11, "CORP", 0x1b, "", "CORP", "", "dc", "nbt-ns announce CORP<1b> (dc)"},
		{"register 1e", 5 << 11, "WORKGROUP", 0x1e, "", "WORKGROUP", "", "", "nbt-ns announce WORKGROUP<1e>"},
		{"register 03", 5 << 11, "PC2", 0x03, "PC2", "", "", "", "nbt-ns announce PC2<03>"},
	}
	for _, c := range cases {
		ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, edgeNBNS(c.flags, c.nb, c.suffix)))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if ev.Hostname != c.host || ev.Domain != c.domain || ev.Query != c.query || ev.Role != c.role || ev.Summary != c.sum {
			t.Errorf("%s: got host=%q domain=%q query=%q role=%q summary=%q", c.name, ev.Hostname, ev.Domain, ev.Query, ev.Role, ev.Summary)
		}
		if ev.TTL != 128 || ev.SrcIP != "10.9.0.5" {
			t.Errorf("%s: TTL/SrcIP = %d/%q, want 128/10.9.0.5", c.name, ev.TTL, ev.SrcIP)
		}
	}
	// A node-status query looks up no name that could be poisoned: it sets no
	// Query, whichever of the two conditions (wildcard name, NBSTAT question
	// type) identifies it.
	for _, c := range []struct {
		name  string
		nb    string
		qtype byte
	}{
		{"named host, NBSTAT", "PC9", 0x21},
		{"wildcard, NB qtype", "*", 0x20},
	} {
		p := edgeNBNS(0x0110, c.nb, 0x00)
		p[47] = c.qtype
		ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, p))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if ev.Query != "" || ev.Summary != "nbt-ns node-status query" {
			t.Errorf("%s: query=%q summary=%q, want no query and the node-status summary", c.name, ev.Query, ev.Summary)
		}
	}
	// Only one side on port 137 is enough.
	if _, ok := edgeParse(NBTNS{}, edgeUDP(t, 50000, 137, nbnsAnnounce("PC3", 0x00))); !ok {
		t.Error("announcement to port 137 from an ephemeral port rejected")
	}
}

func TestEdgeNBTNSRejects(t *testing.T) {
	good := nbnsAnnounce("PC", 0x00)
	rejects := map[string][]byte{
		"empty":            nil,
		"12-byte header":   good[:12],
		"13 bytes":         good[:13],
		"name cut":         good[:40],
		"length byte 0x21": append(append(append([]byte{}, good[:12]...), 0x21), good[13:]...),
		"lowercase name":   append(append(append([]byte{}, good[:13]...), 'f'), good[14:]...),
	}
	for name, p := range rejects {
		if _, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, p)); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := edgeParse(NBTNS{}, edgeUDP(t, 138, 138, good)); ok {
		t.Error("port 138 accepted by NBT-NS")
	}
	if _, ok := edgeParse(NBTNS{}, edgeRawEther()); ok {
		t.Error("non-UDP frame accepted by NBT-NS")
	}
}

// TestEdgeNBTNSAlternateRegistrationOpcodes: RFC 1002 / Windows also use opcode
// 9 (refresh, alternate code) and 15 (multi-homed name registration). Both are
// sent by the owner of the name, exactly like opcodes 5 and 8. Regression:
// Parse used to recognise only 5 and 8, so the host's OWN name ended up as a
// Query ("query for") and its Hostname was lost.
func TestEdgeNBTNSAlternateRegistrationOpcodes(t *testing.T) {
	for _, op := range []uint16{9, 15} {
		ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, edgeNBNS(op<<11, "MULTIPC", 0x00)))
		if !ok {
			t.Errorf("opcode %d: not parsed", op)
			continue
		}
		if ev.Hostname != "MULTIPC" || ev.Query != "" {
			t.Errorf("opcode %d: host=%q query=%q, want MULTIPC \"\"", op, ev.Hostname, ev.Query)
		}
	}
}

// TestEdgeNBTNSReleaseNotQuery: opcode 6 (name release, RFC 1002), request or
// response, is neither a query nor a name the sender still holds. The host stays
// live (IP/MAC) but no Query, Hostname, Domain, Service or Role is attributed.
func TestEdgeNBTNSReleaseNotQuery(t *testing.T) {
	for _, flags := range []uint16{6 << 11, 0x8000 | 6<<11} {
		for _, suffix := range []byte{0x00, 0x20, 0x1c} {
			ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, edgeNBNS(flags, "OLDPC", suffix)))
			if !ok {
				t.Errorf("flags %#04x suffix %#02x: not parsed", flags, suffix)
				continue
			}
			if ev.Query != "" || ev.Hostname != "" || ev.Domain != "" || ev.Service != "" || ev.Role != "" {
				t.Errorf("flags %#04x suffix %#02x: query=%q host=%q domain=%q service=%q role=%q, want all empty",
					flags, suffix, ev.Query, ev.Hostname, ev.Domain, ev.Service, ev.Role)
			}
			if ev.SrcIP != "10.9.0.5" || ev.SrcMAC != edgeSrcMAC.String() {
				t.Errorf("flags %#04x suffix %#02x: SrcIP/SrcMAC = %q/%q, want 10.9.0.5/%s", flags, suffix, ev.SrcIP, ev.SrcMAC, edgeSrcMAC)
			}
			if want := "nbt-ns release OLDPC<" + map[byte]string{0x00: "00", 0x20: "20", 0x1c: "1c"}[suffix] + ">"; ev.Summary != want {
				t.Errorf("flags %#04x: Summary = %q, want %q", flags, ev.Summary, want)
			}
		}
	}
}

// ---------------------------------------------------------------- RIP

func TestEdgeClassfulPrefixLen(t *testing.T) {
	cases := map[byte]int{0: 8, 1: 8, 127: 8, 128: 16, 191: 16, 192: 24, 223: 24, 224: -1, 239: -1, 240: -1, 255: -1}
	for o, want := range cases {
		if got := classfulPrefixLen(o); got != want {
			t.Errorf("classfulPrefixLen(%d) = %d, want %d", o, got, want)
		}
	}
}

func TestEdgeSortRoutes(t *testing.T) {
	r := []string{"10.0.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "9.255.0.0/16", "bogus", "10.0.0.0/24"}
	sortRoutes(r)
	want := []string{"bogus", "9.255.0.0/16", "10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24", "172.16.0.0/12"}
	if !edgeSameStrings(r, want) {
		t.Errorf("sortRoutes = %v, want %v", r, want)
	}
	sortRoutes(nil) // must not panic

	// Malformed keys parse to zeros rather than panicking.
	for _, s := range []string{"", "/", "10.0.0.0/", "10.0.0.0/x", "::1/64", "1.2.3.4"} {
		routeKey(s)
	}
	if a, l := routeKey("1.2.3.4"); a != 0x01020304 || l != 0 {
		t.Errorf("routeKey(no slash) = %#x/%d, want 0x1020304/0", a, l)
	}
}

func edgeRIP(t *testing.T, pdu []byte) (*model.Event, bool) {
	t.Helper()
	return edgeParse(RIP{}, ripFrame(t, edgeSrcMAC, net.IP{10, 9, 0, 1}, pdu))
}

func TestEdgeRIPV1SkipsClassDE(t *testing.T) {
	ev, ok := edgeRIP(t, ripV1Response(
		ripEntry(2, net.IP{224, 0, 0, 5}, nil, 1),
		ripEntry(2, net.IP{240, 1, 0, 0}, nil, 1),
		ripEntry(2, net.IP{223, 1, 2, 0}, nil, 1),
	))
	if !ok {
		t.Fatal("RIP v1 not parsed")
	}
	if !edgeSameStrings(ev.Routes, []string{"223.1.2.0/24"}) {
		t.Errorf("Routes = %v, want [223.1.2.0/24]", ev.Routes)
	}
}

func TestEdgeRIPV2Masks(t *testing.T) {
	ev, ok := edgeRIP(t, ripV2Response(
		ripEntry(2, net.IP{10, 0, 0, 0}, net.IP{255, 255, 0, 0}, 1),
		ripEntry(2, net.IP{10, 0, 0, 0}, net.IP{255, 0, 0, 0}, 1),
		ripEntry(2, net.IP{10, 1, 2, 3}, net.IP{255, 0, 255, 0}, 1),     // non-contiguous -> classful /8 (dup)
		ripEntry(2, net.IP{10, 1, 2, 3}, net.IP{255, 255, 255, 255}, 1), // host route
		ripEntry(2, net.IP{230, 0, 0, 0}, net.IP{0, 0, 0, 0}, 1),        // zero mask, class D -> skipped
		ripEntry(2, net.IP{150, 1, 9, 9}, net.IP{0, 0, 0, 0}, 1),        // zero mask -> classful /16
	))
	if !ok {
		t.Fatal("RIP v2 not parsed")
	}
	want := []string{"10.0.0.0/8", "10.0.0.0/16", "10.1.2.3/32", "150.1.0.0/16"}
	if !edgeSameStrings(ev.Routes, want) {
		t.Errorf("Routes = %v, want %v", ev.Routes, want)
	}
}

func TestEdgeRIPMetricBounds(t *testing.T) {
	ev, ok := edgeRIP(t, ripV2Response(
		ripEntry(2, net.IP{10, 1, 0, 0}, net.IP{255, 255, 0, 0}, 0),
		ripEntry(2, net.IP{10, 2, 0, 0}, net.IP{255, 255, 0, 0}, 1),
		ripEntry(2, net.IP{10, 3, 0, 0}, net.IP{255, 255, 0, 0}, 15),
		ripEntry(2, net.IP{10, 4, 0, 0}, net.IP{255, 255, 0, 0}, 16),
		ripEntry(2, net.IP{10, 5, 0, 0}, net.IP{255, 255, 0, 0}, 0xffffffff),
		ripEntry(10, net.IP{10, 6, 0, 0}, net.IP{255, 255, 0, 0}, 1), // not AF_INET
	))
	if !ok {
		t.Fatal("RIP v2 not parsed")
	}
	if !edgeSameStrings(ev.Routes, []string{"10.2.0.0/16", "10.3.0.0/16"}) {
		t.Errorf("Routes = %v, want [10.2.0.0/16 10.3.0.0/16]", ev.Routes)
	}
}

func TestEdgeRIPAuthPlacement(t *testing.T) {
	route := ripEntry(2, net.IP{10, 7, 0, 0}, net.IP{255, 255, 0, 0}, 1)
	cases := []struct {
		name    string
		pdu     []byte
		service string
	}{
		// An auth entry that is not the first entry is not authentication.
		{"v2 auth second", ripV2Response(route, ripAuthEntry(2, []byte("secret"))), "rip-v2/auth-none"},
		// RIP v1 has no authentication.
		{"v1 auth first", ripV1Response(ripAuthEntry(2, []byte("secret")), route), "rip-v1/auth-none"},
		{"v2 auth type 0", ripV2Response(ripAuthEntry(0, nil), route), "rip-v2/auth-unknown"},
		{"v2 auth type 0xffff", ripV2Response(ripAuthEntry(0xffff, nil), route), "rip-v2/auth-unknown"},
	}
	for _, c := range cases {
		ev, ok := edgeRIP(t, c.pdu)
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if ev.Service != c.service {
			t.Errorf("%s: Service = %q, want %q", c.name, ev.Service, c.service)
		}
	}
}

func TestEdgeRIPHeaderBounds(t *testing.T) {
	ev, ok := edgeRIP(t, []byte{2, 2, 0, 0})
	if !ok {
		t.Error("header-only response rejected")
	} else if len(ev.Routes) != 0 || ev.Summary != "rip v2 response, auth none, 0 routes" {
		t.Errorf("header-only response: routes=%v summary=%q", ev.Routes, ev.Summary)
	}
	// A 19-byte trailing fragment is not an entry.
	ev, ok = edgeRIP(t, append([]byte{2, 2, 0, 0}, ripEntry(2, net.IP{10, 8, 0, 0}, net.IP{255, 255, 0, 0}, 1)[:19]...))
	if !ok {
		t.Error("response with a partial entry rejected")
	} else if len(ev.Routes) != 0 {
		t.Errorf("partial entry: routes=%v, want none", ev.Routes)
	}
	for name, pdu := range map[string][]byte{
		"3 bytes":   {2, 2, 0},
		"version 0": {2, 0, 0, 0},
		"version 3": {2, 3, 0, 0},
		"command 0": {0, 2, 0, 0},
		"command 3": {3, 2, 0, 0},
	} {
		if _, ok := edgeRIP(t, pdu); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := edgeParse(RIP{}, edgeRawEther()); ok {
		t.Error("non-UDP frame accepted by RIP")
	}
}

// ---------------------------------------------------------------- WSD

func edgeWSD(action, body string) []byte {
	return []byte(`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">` +
		`<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/` + action + `</wsa:Action></soap:Header>` +
		`<soap:Body>` + body + `</soap:Body></soap:Envelope>`)
}

func TestEdgeWSDTypes(t *testing.T) {
	cases := map[string]string{
		"":                                       "",
		"<wsd:Hello></wsd:Hello>":                "",
		"<wsd:Types>  pub:Computer  ":            "pub:Computer", // truncated, no closing tag
		"<wsd:Types>":                            "",
		"<WSD:TYPES>X:Y</WSD:TYPES>":             "X:Y",
		"<Types>a b</Types>":                     "a b",
		"<wsd:Types></wsd:Types>":                "",
		"<d:Types>\r\n\tp:Printer\r\n</d:Types>": "p:Printer",
	}
	for in, want := range cases {
		if got := wsdTypes(in); got != want {
			t.Errorf("wsdTypes(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEdgeWSDAction(t *testing.T) {
	cases := map[string]string{
		"x/discovery/probe":          "probe",
		"x/discovery/resolve":        "resolve",
		"x/discovery/probematches":   "probematch",
		"x/discovery/resolvematches": "resolvematch",
		"x/discovery/hello":          "hello",
		"x/discovery/bye":            "bye",
		"probe":                      "", // no slash: not an action URI
		"":                           "",
	}
	for in, want := range cases {
		if got := wsdAction(in); got != want {
			t.Errorf("wsdAction(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEdgeWSDParseActions(t *testing.T) {
	cases := []struct {
		name, action, body, service, summary string
	}{
		{"bye", "Bye", `<wsd:Bye></wsd:Bye>`, "", "wsd bye"},
		{"resolvematch", "ResolveMatches", `<wsd:ResolveMatches><wsd:Types>dn:NetworkVideoTransmitter</wsd:Types></wsd:ResolveMatches>`, "camera", "wsd resolvematch"},
		{"probematch", "ProbeMatches", `<wsd:ProbeMatches><wsd:Types>scan:ScanDeviceType</wsd:Types></wsd:ProbeMatches>`, "scanner", "wsd probematch"},
		{"resolve is query", "Resolve", `<wsd:Resolve><wsd:Types>wprt:PrintDeviceType</wsd:Types></wsd:Resolve>`, "", "wsd resolve"},
		{"hello no types", "Hello", `<wsd:Hello></wsd:Hello>`, "", "wsd hello"},
		{"unknown action", "Other", `<x/>`, "", "wsd"},
	}
	for _, c := range cases {
		ev, ok := edgeParse(WSD{}, edgeUDP(t, 3702, 3702, edgeWSD(c.action, c.body)))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if ev.Service != c.service || ev.Summary != c.summary {
			t.Errorf("%s: service=%q summary=%q, want %q %q", c.name, ev.Service, ev.Summary, c.service, c.summary)
		}
	}
	// The envelope check is case-insensitive.
	if _, ok := edgeParse(WSD{}, edgeUDP(t, 50000, 3702, []byte("<S:ENVELOPE/>"))); !ok {
		t.Error("upper-case ENVELOPE rejected")
	}
	if _, ok := edgeParse(WSD{}, edgeUDP(t, 3703, 3703, edgeWSD("Hello", ""))); ok {
		t.Error("port 3703 accepted by WSD")
	}
	if _, ok := edgeParse(WSD{}, edgeRawEther()); ok {
		t.Error("non-UDP frame accepted by WSD")
	}
	if _, ok := edgeParse(WSD{}, edgeUDP(t, 3702, 3702, nil)); ok {
		t.Error("empty payload accepted by WSD")
	}
}

// TestEdgeWSDTypesWithAttributes: a <Types> start tag carrying an attribute
// (typically an inline namespace declaration) or whitespace before '>' does not
// end in "types>", so indexFold used to match the CLOSING tag instead, and wsdTypes
// returns the empty text that follows it. The device type is silently lost.
func TestEdgeWSDTypesWithAttributes(t *testing.T) {
	direct := map[string]string{
		`<wsd:Types xmlns:a="urn:x">a:Printer</wsd:Types><wsd:XAddrs>u</wsd:XAddrs>`: "a:Printer",
		`<wsd:Types >pub:Computer</wsd:Types><wsd:XAddrs>u</wsd:XAddrs>`:             "pub:Computer",
	}
	for in, want := range direct {
		if got := wsdTypes(in); got != want {
			t.Errorf("wsdTypes(%q) = %q, want %q", in, got, want)
		}
	}
	body := `<wsd:Hello><wsd:Types xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">wprt:PrintDeviceType</wsd:Types>` +
		`<wsd:XAddrs>http://10.9.0.5:80/wsd</wsd:XAddrs></wsd:Hello>`
	ev, ok := edgeParse(WSD{}, edgeUDP(t, 3702, 3702, edgeWSD("Hello", body)))
	if !ok {
		t.Fatal("WSD hello not parsed")
	}
	if ev.Service != "printer" {
		t.Errorf("Service = %q, want printer", ev.Service)
	}
}

// TestEdgeWSDActionFromHeaderOnly: the action is read only from the SOAP
// <Action> header element. A Probe whose Scopes / XAddrs carry "/hello" or
// "/bye" stays a Probe, so its searched-for type is not offered as a service.
func TestEdgeWSDActionFromHeaderOnly(t *testing.T) {
	probe := `<wsd:Probe><wsd:Types>wprt:PrintDeviceType</wsd:Types>` +
		`<wsd:Scopes>http://example.org/hello http://example.org/bye</wsd:Scopes>` +
		`<wsd:XAddrs>http://10.9.0.5/hello</wsd:XAddrs></wsd:Probe>`
	ev, ok := edgeParse(WSD{}, edgeUDP(t, 50000, 3702, edgeWSD("Probe", probe)))
	if !ok {
		t.Fatal("WSD probe not parsed")
	}
	if ev.Summary != "wsd probe" || ev.Service != "" {
		t.Errorf("probe with /hello in scope: summary=%q service=%q, want \"wsd probe\" \"\"", ev.Summary, ev.Service)
	}

	// An Action start tag with attributes (SOAP mustUnderstand) still counts.
	withAttr := `<soap:Envelope><soap:Header><wsa:Action soap:mustUnderstand="1">` +
		`http://schemas.xmlsoap.org/ws/2005/04/discovery/Resolve</wsa:Action></soap:Header>` +
		`<soap:Body><wsd:Resolve><wsd:Types>wprt:PrintDeviceType</wsd:Types>` +
		`<wsd:XAddrs>http://x/hello</wsd:XAddrs></wsd:Resolve></soap:Body></soap:Envelope>`
	ev, ok = edgeParse(WSD{}, edgeUDP(t, 50000, 3702, []byte(withAttr)))
	if !ok {
		t.Fatal("WSD resolve not parsed")
	}
	if ev.Summary != "wsd resolve" || ev.Service != "" {
		t.Errorf("resolve with attributes: summary=%q service=%q, want \"wsd resolve\" \"\"", ev.Summary, ev.Service)
	}

	// No <Action> element: the action is unknown, not guessed from the body.
	noAction := `<soap:Envelope><soap:Body><wsd:Hello><wsd:Types>pub:Computer</wsd:Types>` +
		`<wsd:XAddrs>http://x/probe</wsd:XAddrs></wsd:Hello></soap:Body></soap:Envelope>`
	ev, ok = edgeParse(WSD{}, edgeUDP(t, 3702, 3702, []byte(noAction)))
	if !ok {
		t.Fatal("WSD without Action not parsed")
	}
	if ev.Summary != "wsd" || ev.Service != "wsd-computer" {
		t.Errorf("no Action: summary=%q service=%q, want \"wsd\" wsd-computer", ev.Summary, ev.Service)
	}

	// wsdElement matches the local name only, not a longer name that ends in it.
	elems := []struct {
		in, name, want string
		found          bool
	}{
		{`<wsa:Action>u/hello</wsa:Action>`, "action", "u/hello", true},
		{`<Action >u/bye</Action>`, "action", "u/bye", true},
		{`<wsa:ReplyAction>u/hello</wsa:ReplyAction>`, "action", "", false},
		{`<wsa:ActionX>u/hello</wsa:ActionX>`, "action", "", false},
		{`</wsa:Action>`, "action", "", false},
		{`no tags here`, "action", "", false},
		// Payload cut inside the start tag: name in the last byte, and no closing ">".
		{`<d:Types`, "types", "", false},
		{`<d:Types xmlns:d="urn:x"`, "types", "", true},
	}
	for _, c := range elems {
		if got, found := wsdElement(c.in, c.name); got != c.want || found != c.found {
			t.Errorf("wsdElement(%q, %q) = %q,%v, want %q,%v", c.in, c.name, got, found, c.want, c.found)
		}
	}
}

// ---------------------------------------------------------------- SSDP

func TestEdgeSSDPResponseLowercaseHeaders(t *testing.T) {
	resp := "HTTP/1.1 200 OK\r\n" +
		"cache-control: max-age=1800\r\n" +
		"server: Linux/4.9 UPnP/1.0 Roku/9.4\r\n" +
		"st: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
	ev, ok := edgeParse(SSDP{}, edgeUDP(t, 1900, 50000, []byte(resp)))
	if !ok {
		t.Fatal("SSDP response not parsed")
	}
	if ev.OSHint != "Linux/4.9 UPnP/1.0 Roku/9.4" || ev.Service != "dlna-renderer" {
		t.Errorf("OSHint/Service = %q/%q", ev.OSHint, ev.Service)
	}
	if ev.Summary != "ssdp response urn:schemas-upnp-org:device:MediaRenderer:1" {
		t.Errorf("Summary = %q", ev.Summary)
	}
}

func TestEdgeSSDPNTSNotNT(t *testing.T) {
	// NTS precedes NT; "NTS:" must not be read as "NT:". Bare LF line endings.
	n := "NOTIFY * HTTP/1.1\nNTS: ssdp:alive\nNT: upnp:rootdevice\n\n"
	ev, ok := edgeParse(SSDP{}, edgeUDP(t, 1900, 1900, []byte(n)))
	if !ok {
		t.Fatal("NOTIFY not parsed")
	}
	if ev.Service != "upnp" || ev.Summary != "ssdp notify upnp:rootdevice" {
		t.Errorf("Service/Summary = %q/%q", ev.Service, ev.Summary)
	}
	// Only NTS present: no device type at all.
	ev, ok = edgeParse(SSDP{}, edgeUDP(t, 1900, 1900, []byte("NOTIFY * HTTP/1.1\r\nNTS: ssdp:byebye\r\nSERVER:\r\n\r\n")))
	if !ok {
		t.Error("NTS-only NOTIFY rejected")
	} else if ev.Service != "" || ev.OSHint != "" || ev.Summary != "ssdp notify" {
		t.Errorf("NTS only: service=%q os=%q summary=%q", ev.Service, ev.OSHint, ev.Summary)
	}
}

func TestEdgeSSDPBareMethod(t *testing.T) {
	ev, ok := edgeParse(SSDP{}, edgeUDP(t, 1900, 1900, []byte("NOTIFY")))
	if !ok {
		t.Error("bare NOTIFY rejected")
	} else if ev.Service != "" || ev.Summary != "ssdp notify" {
		t.Errorf("bare NOTIFY: service=%q summary=%q", ev.Service, ev.Summary)
	}
	// An M-SEARCH with an ST still yields no service (it is a query).
	ev, ok = edgeParse(SSDP{}, edgeUDP(t, 50000, 1900, []byte("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n")))
	if !ok {
		t.Error("M-SEARCH rejected")
	} else if ev.Service != "" || ev.Summary != "ssdp m-search" {
		t.Errorf("M-SEARCH: service=%q summary=%q", ev.Service, ev.Summary)
	}
}

func TestEdgeSSDPRejects(t *testing.T) {
	rejects := map[string][]byte{
		"empty":            nil,
		"lowercase notify": []byte("notify * HTTP/1.1\r\nNT: upnp:rootdevice\r\n\r\n"),
		"leading space":    []byte(" NOTIFY * HTTP/1.1\r\n\r\n"),
		"GET":              []byte("GET / HTTP/1.1\r\n\r\n"),
		"NOTIF":            []byte("NOTIF"),
	}
	for name, p := range rejects {
		if _, ok := edgeParse(SSDP{}, edgeUDP(t, 1900, 1900, p)); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := edgeParse(SSDP{}, edgeUDP(t, 1901, 1901, []byte("NOTIFY * HTTP/1.1\r\n\r\n"))); ok {
		t.Error("port 1901 accepted by SSDP")
	}
	if _, ok := edgeParse(SSDP{}, edgeRawEther()); ok {
		t.Error("non-UDP frame accepted by SSDP")
	}
}

func TestEdgeSSDPOverIPv6(t *testing.T) {
	n := "NOTIFY * HTTP/1.1\r\nNT: urn:schemas-upnp-org:device:Printer:1\r\n\r\n"
	ev, ok := edgeParse(SSDP{}, edgeIPv6UDP(t, 1900, 1900, []byte(n)))
	if !ok {
		t.Fatal("SSDP over IPv6 not parsed")
	}
	if ev.SrcIP != "fe80::1" || ev.SrcMAC != edgeSrcMAC.String() || ev.Service != "printer" {
		t.Errorf("SrcIP/SrcMAC/Service = %q/%q/%q", ev.SrcIP, ev.SrcMAC, ev.Service)
	}
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (SSDP hop limit is not an OS signal)", ev.TTL)
	}
}

// TestEdgeWSDElementHostile covers the review's wsdElement cases: a
// self-closing <a:Types /> has no content, a tab or newline cannot stand in
// for the prefix, and a long chain of "x:" before the name stays fast.
func TestEdgeWSDElementHostile(t *testing.T) {
	if got, ok := wsdElement(`<a:Types />printer<b/>`, "Types"); !ok || got != "" {
		t.Errorf("self-closing: got (%q, %v), want (\"\", true)", got, ok)
	}
	if got, _ := wsdElement("<a\nTypes>x</a\nTypes>", "Types"); got != "" {
		t.Errorf("newline before name: got %q, want \"\"", got)
	}
	// A prefix longer than wsdMaxPrefix is refused rather than walked.
	hostile := "<" + strings.Repeat("x:", 30000) + "Types >v</x:Types>"
	start := time.Now()
	got, found := wsdElement(strings.Repeat("x:Types\t", 8000)+hostile, "Types")
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("hostile prefix chain took %v", el)
	}
	if got != "" || found {
		t.Errorf("over-long prefix: got (%q, %v), want (\"\", false)", got, found)
	}
	if got, ok := wsdElement(`<a:Types/>printer<b/>`, "Types"); !ok || got != "" {
		t.Errorf("self-closing without space: got (%q, %v), want (\"\", true)", got, ok)
	}
}

// edgeNBNSAnswer builds a positive NBT-NS name-query response (opcode 0,
// R=1, AA) for name+suffix with one answer record of type rrType whose NB
// RDATA lists ips.
func edgeNBNSAnswer(name string, suffix byte, rrType uint16, ips ...net.IP) []byte {
	p := []byte{0x00, 0x01, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	p = append(p, 0x20)
	p = append(p, encodeNB(name, suffix)...)
	p = append(p, 0x00)
	p = binary.BigEndian.AppendUint16(p, rrType)
	p = append(p, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10) // class IN, TTL 3600
	rd := []byte{}
	for _, ip := range ips {
		rd = append(rd, 0x00, 0x00)
		rd = append(rd, ip.To4()...)
	}
	p = binary.BigEndian.AppendUint16(p, uint16(len(rd)))
	return append(p, rd...)
}

// TestEdgeNBTNSResponseOwnership: only an answer the owner gives about itself
// attributes the name to the sender (edge frames come from 10.9.0.5). A WINS
// server answering for another host, a registration response or a negative
// answer must not make the server that host.
func TestEdgeNBTNSResponseOwnership(t *testing.T) {
	self := net.IP{10, 9, 0, 5}
	other := net.IP{10, 9, 0, 77}
	neg := edgeNBNSAnswer("PC9", 0x00, 0x0020, self) // own IP: only RCODE rejects it
	neg[3] |= 0x03                                   // RCODE NAM_ERR
	cases := []struct {
		name    string
		payload []byte
		host    string
		sum     string
	}{
		{"owner answers for itself", edgeNBNSAnswer("PC9", 0x00, 0x0020, self), "PC9", "nbt-ns announce PC9<00>"},
		{"multi-homed owner", edgeNBNSAnswer("PC9", 0x20, 0x0020, other, self), "PC9", "nbt-ns announce PC9<20>"},
		{"WINS answers for another host", edgeNBNSAnswer("PC9", 0x00, 0x0020, other), "", "nbt-ns response PC9<00>"},
		// nbtstat -A: the wildcard "*" is queried; the name comes from the table.
		{"node status from the host", edgeNBStat("*", edgeNBStatEntry("CORP", 0x00, 0x8000), edgeNBStatEntry("SRV", 0x20, 0), edgeNBStatEntry("OLD", 0x00, 0x0800), edgeNBStatEntry("PC9", 0x00, 0)), "PC9", "nbt-ns announce PC9<00>"},
		{"node status without a unique <00>", edgeNBStat("*", edgeNBStatEntry("CORP", 0x00, 0x8000)), "", "nbt-ns response *<00>"},
		{"answer with a NetBIOS scope", edgeNBNSScoped("PC9", self), "PC9", "nbt-ns announce PC9<00>"},
		{"negative answer", neg, "", "nbt-ns response PC9<00>"},
		{"registration response", edgeNBNS(0x8000|5<<11, "PC9", 0x00), "", "nbt-ns response PC9<00>"},
		{"truncated answer", edgeNBNSAnswer("PC9", 0x00, 0x0020, self)[:50], "", "nbt-ns response PC9<00>"},
	}
	for _, c := range cases {
		ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, c.payload))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if ev.Hostname != c.host || ev.Summary != c.sum || ev.Query != "" {
			t.Errorf("%s: host=%q query=%q summary=%q, want host=%q summary=%q", c.name, ev.Hostname, ev.Query, ev.Summary, c.host, c.sum)
		}
		if c.host == "" && (ev.Domain != "" || ev.Role != "" || ev.Service != "") {
			t.Errorf("%s: non-owner got domain=%q role=%q service=%q", c.name, ev.Domain, ev.Role, ev.Service)
		}
	}
}

// edgeNBStatEntry is one 18-byte NBSTAT node-name-table entry.
func edgeNBStatEntry(name string, suffix byte, flags uint16) []byte {
	e := make([]byte, 18)
	copy(e, []byte(fmt.Sprintf("%-15s", name)))
	e[15] = suffix
	binary.BigEndian.PutUint16(e[16:], flags)
	return e
}

// edgeNBStat builds a node-status (NBSTAT) answer for the queried name q
// whose RDATA is the given name-table entries.
func edgeNBStat(q string, entries ...[]byte) []byte {
	p := edgeNBNSAnswer(q, 0x00, 0x0021)
	p = p[:len(p)-2] // drop the empty RDLENGTH; rebuild with the table
	rd := []byte{byte(len(entries))}
	for _, e := range entries {
		rd = append(rd, e...)
	}
	p = binary.BigEndian.AppendUint16(p, uint16(len(rd)))
	return append(p, rd...)
}

// edgeNBNSScoped is a positive answer for name<00> listing ip, with the
// NetBIOS scope "corp" after the encoded name.
func edgeNBNSScoped(name string, ip net.IP) []byte {
	p := []byte{0x00, 0x01, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	p = append(p, 0x20)
	p = append(p, encodeNB(name, 0x00)...)
	p = append(p, 4, 'c', 'o', 'r', 'p', 0x00)
	p = append(p, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x06, 0x00, 0x00)
	return append(p, ip.To4()...)
}

// TestEdgeNBStatHostile feeds node-status answers whose counts and lengths lie:
// nothing may panic, and a table with no complete usable entry is not
// attributed.
func TestEdgeNBStatHostile(t *testing.T) {
	full := edgeNBStat("*", edgeNBStatEntry("PC9", 0x00, 0))
	lyingCount := append([]byte{}, full...)
	lyingCount[len(lyingCount)-19] = 200 // NUM_NAMES far beyond the entries
	bigRdlen := append([]byte{}, full...)
	binary.BigEndian.PutUint16(bigRdlen[len(bigRdlen)-21:], 0xffff)
	cases := map[string][]byte{
		"NUM_NAMES too large":    lyingCount,
		"RDLENGTH past the end":  bigRdlen,
		"table cut mid-entry":    full[:len(full)-5],
		"scope label overruns":   append(edgeNBNSAnswer("PC9", 0x00, 0x0021)[:45], 60, 'x'),
		"compressed answer name": append(edgeNBNSAnswer("PC9", 0x00, 0x0021)[:45], 0xc0, 0x0c, 0, 0x21),
	}
	for name, p := range cases {
		ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, p))
		if !ok {
			continue
		}
		if name != "NUM_NAMES too large" && name != "RDLENGTH past the end" && ev.Hostname != "" {
			t.Errorf("%s: Hostname = %q, want none", name, ev.Hostname)
		}
	}
}
