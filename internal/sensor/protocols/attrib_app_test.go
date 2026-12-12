package protocols

// Attribution tests for the application-layer parsers: data a host relays,
// proxies or offers for ANOTHER host must not land on the sender (whose MAC is
// its identity). Edge frames come from 10.9.0.5.

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket/layers"
)

// ---------------------------------------------------------------- mDNS

// attribMDNS serializes an mDNS response with the given answers and
// additionals and wraps it in an edge frame from 10.9.0.5.
func attribMDNS(t *testing.T, answers, additionals []layers.DNSResourceRecord) []byte {
	t.Helper()
	d := &layers.DNS{QR: true, AA: true, Answers: answers, Additionals: additionals}
	return edgeUDP(t, 5353, 5353, serialize(t, d))
}

func aRec(name string, ip net.IP) layers.DNSResourceRecord {
	return layers.DNSResourceRecord{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: ip.To4()}
}

func TestAttribMDNSSleepProxy(t *testing.T) {
	smb := layers.DNSResourceRecord{Name: []byte("_smb._tcp.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120, PTR: []byte("MacBook._smb._tcp.local")}
	txt := layers.DNSResourceRecord{Name: []byte("MacBook._device-info._tcp.local"), Type: layers.DNSTypeTXT, Class: layers.DNSClassIN, TTL: 120, TXTs: [][]byte{[]byte("model=MacBookPro18,1")}}
	mac := aRec("MacBook.local", net.IP{192, 168, 1, 20})

	// Apple TV (10.9.0.5) answering for a sleeping Mac at 192.168.1.20.
	for name, data := range map[string][]byte{
		"A in answers":     attribMDNS(t, []layers.DNSResourceRecord{mac, smb, txt}, nil),
		"A in additionals": attribMDNS(t, []layers.DNSResourceRecord{smb, txt}, []layers.DNSResourceRecord{mac}),
	} {
		ev, ok := edgeParse(MDNS{}, data)
		if !ok {
			t.Fatalf("%s: not parsed", name)
		}
		if ev.Hostname != "" || ev.Service != "" || ev.Device != "" || ev.OSHint != "" {
			t.Errorf("%s: proxy got host=%q service=%q device=%q os=%q, want none", name, ev.Hostname, ev.Service, ev.Device, ev.OSHint)
		}
		if ev.SrcIP != "10.9.0.5" || ev.SrcMAC != edgeSrcMAC.String() {
			t.Errorf("%s: live host lost: %q/%q", name, ev.SrcIP, ev.SrcMAC)
		}
	}

	// The sender's own A record is the hostname, even after another host's;
	// with both in one response, services and model are not attributed.
	ev, ok := edgeParse(MDNS{}, attribMDNS(t, []layers.DNSResourceRecord{mac, aRec("appletv.local", net.IP{10, 9, 0, 5}), smb, txt}, nil))
	if !ok {
		t.Fatal("own A record: not parsed")
	}
	if ev.Hostname != "appletv.local" || ev.Service != "" || ev.Device != "" {
		t.Errorf("mixed records: host=%q service=%q device=%q, want appletv.local and no service/model", ev.Hostname, ev.Service, ev.Device)
	}

	// Only the sender's own A record: full attribution.
	ev, ok = edgeParse(MDNS{}, attribMDNS(t, []layers.DNSResourceRecord{aRec("appletv.local", net.IP{10, 9, 0, 5}), smb, txt}, nil))
	if !ok {
		t.Fatal("own A only: not parsed")
	}
	if ev.Hostname != "appletv.local" || ev.Service != "smb" || ev.Device != "MacBookPro18,1" {
		t.Errorf("own A only: host=%q service=%q device=%q, want appletv.local/smb/MacBookPro18,1", ev.Hostname, ev.Service, ev.Device)
	}

	// No address record at all: attribution unchanged.
	ev, ok = edgeParse(MDNS{}, attribMDNS(t, []layers.DNSResourceRecord{smb, txt}, nil))
	if !ok {
		t.Fatal("no A/AAAA: not parsed")
	}
	if ev.Service != "smb" || ev.Device != "MacBookPro18,1" {
		t.Errorf("no A/AAAA: service=%q device=%q, want smb/MacBookPro18,1", ev.Service, ev.Device)
	}

	// An IPv4 sender listing only an AAAA record is not judged a proxy: the
	// address family does not match, so nothing can be compared.
	aaaa := layers.DNSResourceRecord{Name: []byte("nas.local"), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN, TTL: 120, IP: net.ParseIP("fe80::99")}
	ev, ok = edgeParse(MDNS{}, attribMDNS(t, []layers.DNSResourceRecord{aaaa, smb}, nil))
	if !ok {
		t.Fatal("AAAA only: not parsed")
	}
	if ev.Hostname != "nas.local" || ev.Service != "smb" {
		t.Errorf("AAAA only: host=%q service=%q, want nas.local/smb", ev.Hostname, ev.Service)
	}
}

// ---------------------------------------------------------------- NBT-NS

// attribNBNSReg is a registration request for name+suffix carrying the NB
// additional record with nbFlags. compressed selects a 0xC00C name pointer
// instead of the name written out in full.
func attribNBNSReg(name string, suffix byte, nbFlags uint16, compressed bool) []byte {
	p := nbnsAnnounce(name, suffix) // QDCOUNT 1, ARCOUNT 1, question only
	if compressed {
		p = append(p, 0xc0, 0x0c)
	} else {
		p = append(p, 0x20)
		p = append(p, encodeNB(name, suffix)...)
		p = append(p, 0x00)
	}
	p = append(p, 0x00, 0x20, 0x00, 0x01, 0x00, 0x04, 0x93, 0xe0, 0x00, 0x06) // NB, IN, TTL, RDLENGTH 6
	p = binary.BigEndian.AppendUint16(p, nbFlags)
	return append(p, 10, 9, 0, 5)
}

func TestAttribNBTNSGroupNames(t *testing.T) {
	groupAnswer := edgeNBNSAnswer("WORKGROUP", 0x00, 0x0020, net.IP{10, 9, 0, 5})
	groupAnswer[len(groupAnswer)-6] = 0x80 // NB_FLAGS G bit of the only entry

	cases := []struct {
		name         string
		payload      []byte
		host, domain string
	}{
		{"group, compressed name", attribNBNSReg("WORKGROUP", 0x00, 0x8000, true), "", "WORKGROUP"},
		{"group, full name", attribNBNSReg("WORKGROUP", 0x00, 0x8000, false), "", "WORKGROUP"},
		{"unique, compressed name", attribNBNSReg("PC7", 0x00, 0x0000, true), "PC7", ""},
		{"unique, full name", attribNBNSReg("PC7", 0x20, 0x6000, false), "PC7", ""},
		{"no additional record", nbnsAnnounce("PC7", 0x00), "PC7", ""},
		{"owner answer, group", groupAnswer, "", "WORKGROUP"},
		{"owner answer, unique", edgeNBNSAnswer("PC7", 0x00, 0x0020, net.IP{10, 9, 0, 5}), "PC7", ""},
		// Packet truncated inside the RDATA: G bit not readable, name stays the host's.
		{"short RDATA", attribNBNSReg("PC7", 0x00, 0x8000, true)[:len(attribNBNSReg("PC7", 0x00, 0x8000, true))-1], "PC7", ""},
	}
	for _, c := range cases {
		ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, c.payload))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if ev.Hostname != c.host || ev.Domain != c.domain || ev.Query != "" {
			t.Errorf("%s: host=%q domain=%q query=%q, want host=%q domain=%q", c.name, ev.Hostname, ev.Domain, ev.Query, c.host, c.domain)
		}
		if c.host == "" && (ev.Service != "" || ev.Role != "") {
			t.Errorf("%s: group got service=%q role=%q", c.name, ev.Service, ev.Role)
		}
	}
}

func TestAttribNBTNSMSBrowse(t *testing.T) {
	const msb = "\x01\x02__MSBROWSE__\x02"
	cases := map[string][]byte{
		"registration, group": attribNBNSReg(msb, 0x01, 0x8000, true),
		"registration, bare":  nbnsAnnounce(msb, 0x01),
		"query":               edgeNBNS(0x0110, msb, 0x01),
		"owner answer":        edgeNBNSAnswer(msb, 0x01, 0x0020, net.IP{10, 9, 0, 5}),
	}
	for name, p := range cases {
		ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, p))
		if !ok {
			t.Errorf("%s: not parsed", name)
			continue
		}
		if ev.Hostname != "" || ev.Domain != "" || ev.Query != "" || ev.Service != "" || ev.Role != "" {
			t.Errorf("%s: host=%q domain=%q query=%q service=%q role=%q, want all empty", name, ev.Hostname, ev.Domain, ev.Query, ev.Service, ev.Role)
		}
		if ev.Summary != "nbt-ns __MSBROWSE__<01>" || ev.SrcIP != "10.9.0.5" {
			t.Errorf("%s: summary=%q srcIP=%q", name, ev.Summary, ev.SrcIP)
		}
	}
}

func TestAttribNBNSSkipNameHostile(t *testing.T) {
	cases := map[string][]byte{
		"empty":          nil,
		"label overruns": {5, 'a'},
		"cut pointer":    {0xc0},
		"reserved label": {0x40, 0x00},
		"no terminator":  {1, 'a', 1, 'b'},
	}
	for name, p := range cases {
		if _, ok := nbnsSkipName(p, 0); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if off, ok := nbnsSkipName([]byte{1, 'a', 0xc0, 0x0c, 0xff}, 0); !ok || off != 4 {
		t.Errorf("label + pointer: off=%d ok=%v, want 4 true", off, ok)
	}
	if nbnsGroupFlag([]byte{0, 1}, false) || nbnsGroupFlag(nil, true) {
		t.Error("short packet reported as group")
	}
}

// ---------------------------------------------------------------- DHCP

func TestAttribDHCPYiaddrOnlyFromAck(t *testing.T) {
	cases := []struct {
		name string
		op   layers.DHCPOp
		mt   byte
		ip   string
	}{
		{"offer", layers.DHCPOpReply, 2, ""},
		{"ack", layers.DHCPOpReply, 5, "10.9.0.99"},
		{"nak", layers.DHCPOpReply, 6, ""},
		{"client claiming ack", layers.DHCPOpRequest, 5, ""},
		{"plain BOOTP reply", layers.DHCPOpReply, 0, "10.9.0.99"},
	}
	for _, c := range cases {
		var opts []layers.DHCPOption
		if c.mt != 0 {
			opts = append(opts, layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{c.mt}))
		}
		ev, ok := edgeParse(DHCP{}, edgeDHCP(t, c.op, 67, 68, opts...))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if ev.SrcIP != c.ip || ev.SrcMAC != "de:ad:be:ef:00:99" {
			t.Errorf("%s: SrcIP/SrcMAC = %q/%q, want %q/de:ad:be:ef:00:99", c.name, ev.SrcIP, ev.SrcMAC, c.ip)
		}
	}

	// ciaddr still identifies the client in any message (here a renewing REQUEST).
	clientMAC := net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x98}
	d := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		ClientIP: net.IP{10, 9, 0, 98}.To4(), ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{3})},
	}
	ev, ok := edgeParse(DHCP{}, edgeUDP(t, 68, 67, serialize(t, d)))
	if !ok {
		t.Fatal("request with ciaddr: not parsed")
	}
	if ev.SrcIP != "10.9.0.98" {
		t.Errorf("request with ciaddr: SrcIP = %q, want 10.9.0.98", ev.SrcIP)
	}
}

// ---------------------------------------------------------------- SSDP

func TestAttribSSDPRelayedLocation(t *testing.T) {
	notify := func(loc string) []byte {
		s := "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
		if loc != "" {
			s += "LOCATION: " + loc + "\r\n"
		}
		return []byte(s + "SERVER: Linux/4.4 UPnP/1.0 Sonos/70\r\nNT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n")
	}
	cases := []struct {
		name    string
		loc     string
		relayed bool
	}{
		{"other IP literal", "http://10.9.0.77:1400/xml/device_description.xml", true},
		// An IPv4 sender pointing at IPv6 (or the reverse) is not compared.
		{"other-family IPv6 literal", "http://[fe80::77%25eth0]:1400/desc.xml", false},
		{"loopback", "http://127.0.0.1:1400/desc.xml", false},
		{"unspecified", "http://0.0.0.0:1400/desc.xml", false},
		{"own IP", "http://10.9.0.5:1400/xml/device_description.xml", false},
		{"host name", "http://sonos.local:1400/desc.xml", false},
		{"no LOCATION", "", false},
		{"unparsable", "http://[::1", false},
	}
	for _, c := range cases {
		ev, ok := edgeParse(SSDP{}, edgeUDP(t, 1900, 1900, notify(c.loc)))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if c.relayed {
			if ev.Service != "" || ev.OSHint != "" {
				t.Errorf("%s: relay got service=%q os=%q, want none", c.name, ev.Service, ev.OSHint)
			}
		} else if ev.Service != "dlna-renderer" || ev.OSHint != "Linux/4.4 UPnP/1.0 Sonos/70" {
			t.Errorf("%s: service=%q os=%q, want dlna-renderer + SERVER", c.name, ev.Service, ev.OSHint)
		}
		if ev.SrcIP != "10.9.0.5" {
			t.Errorf("%s: SrcIP = %q", c.name, ev.SrcIP)
		}
	}
}

// ---------------------------------------------------------------- Browser

// attribDomainAnnounce is a DomainAnnouncement (opcode 0x0c) from host to
// __MSBROWSE__<01> announcing domain in the ServerName field.
func attribDomainAnnounce(host, domain string) []byte {
	p := make([]byte, 14)
	p[0] = 0x11
	p = append(p, 0x20)
	p = append(p, encodeNB(host, 0x00)...)
	p = append(p, 0x00, 0x20)
	p = append(p, encodeNB("\x01\x02__MSBROWSE__\x02", 0x01)...)
	p = append(p, 0x00)
	p = append(p, []byte("\\MAILSLOT\\BROWSE\x00")...)
	return append(p, edgeBrowseBodyNamed(0x0c, domain)...)
}

// edgeBrowseBodyNamed is edgeBrowseBody with the given ServerName.
func edgeBrowseBodyNamed(opcode byte, serverName string) []byte {
	b := edgeBrowseBody(opcode, 10, 0, 0x80001000)
	sn := make([]byte, 16)
	copy(sn, serverName)
	copy(b[6:22], sn)
	return b
}

func TestAttribBrowserDomainAnnouncement(t *testing.T) {
	ev, ok := edgeParse(Browser{}, edgeUDP(t, 138, 138, attribDomainAnnounce("MASTERPC", "CORPDOM")))
	if !ok {
		t.Fatal("domain announcement not parsed")
	}
	if ev.Domain != "CORPDOM" || ev.Hostname != "MASTERPC" {
		t.Errorf("domain/host = %q/%q, want CORPDOM/MASTERPC", ev.Domain, ev.Hostname)
	}

	// Cut before the ServerName ends: the domain is unknown, never __MSBROWSE__.
	full := attribDomainAnnounce("MASTERPC", "CORPDOM")
	ev, ok = edgeParse(Browser{}, edgeUDP(t, 138, 138, full[:len(full)-10]))
	if !ok {
		t.Fatal("truncated domain announcement not parsed")
	}
	if ev.Domain != "" {
		t.Errorf("truncated: Domain = %q, want empty", ev.Domain)
	}

	// Any other datagram to __MSBROWSE__ does not take it as the domain.
	other := attribDomainAnnounce("MASTERPC", "CORPDOM")
	other[len(other)-28] = 0x01 // host announcement
	ev, ok = edgeParse(Browser{}, edgeUDP(t, 138, 138, other))
	if !ok {
		t.Fatal("host announcement to __MSBROWSE__ not parsed")
	}
	if ev.Domain != "" {
		t.Errorf("host announcement to __MSBROWSE__: Domain = %q, want empty", ev.Domain)
	}
}

// TestAttribMDNSIPv6LinkLocal: an IPv6 link-local sender whose AAAA records
// list only global/ULA addresses is not judged a proxy, but one listing another
// link-local address is.
func TestAttribMDNSIPv6LinkLocal(t *testing.T) {
	aaaa := func(name, ip string) layers.DNSResourceRecord {
		return layers.DNSResourceRecord{Name: []byte(name), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN, TTL: 120, IP: net.ParseIP(ip)}
	}
	build := func(answers ...layers.DNSResourceRecord) []byte {
		eth := &layers.Ethernet{SrcMAC: edgeSrcMAC, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0xfb}, EthernetType: layers.EthernetTypeIPv6}
		ip6 := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("fe80::5"), DstIP: net.ParseIP("ff02::fb")}
		udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
		if err := udp.SetNetworkLayerForChecksum(ip6); err != nil {
			t.Fatal(err)
		}
		dns := &layers.DNS{QR: true, AA: true, Answers: answers, ANCount: uint16(len(answers))}
		return serialize(t, eth, ip6, udp, dns)
	}
	ev, ok := edgeParse(MDNS{}, build(aaaa("tv.local", "2001:db8::5")))
	if !ok || ev.Hostname != "tv.local" {
		t.Errorf("global AAAA only: ok=%v host=%q, want tv.local", ok, ev.Hostname)
	}
	ev, ok = edgeParse(MDNS{}, build(aaaa("mac.local", "fe80::77")))
	if !ok || ev.Hostname != "" {
		t.Errorf("other link-local AAAA: ok=%v host=%q, want none", ok, ev.Hostname)
	}
}
