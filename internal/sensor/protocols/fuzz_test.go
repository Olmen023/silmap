package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// fuzzCase pairs a parser with the valid seed frames its fuzzer starts from.
// Seeding with real, parseable frames lets the fuzzer mutate valid protocol
// traffic instead of starting from zero/garbage bytes.
type fuzzCase struct {
	name   string
	parser sensor.Parser
	seeds  [][]byte
}

// fuzzCases builds the seed corpus for every parser. Each seed is a frame the
// parser accepts, mirroring the construction in the parser's own *_test.go.
func fuzzCases(tb testing.TB) []fuzzCase {
	return []fuzzCase{
		{name: "arp", parser: ARP{}, seeds: arpSeeds(tb)},
		{name: "mdns", parser: MDNS{}, seeds: mdnsSeeds(tb)},
		{name: "llmnr", parser: LLMNR{}, seeds: llmnrSeeds(tb)},
		{name: "nbtns", parser: NBTNS{}, seeds: nbtnsSeeds(tb)},
		{name: "dhcp", parser: DHCP{}, seeds: dhcpSeeds(tb)},
		{name: "browser", parser: Browser{}, seeds: browserSeeds(tb)},
		{name: "ssdp", parser: SSDP{}, seeds: ssdpSeeds(tb)},
		{name: "wsd", parser: WSD{}, seeds: wsdSeeds(tb)},
		{name: "lldp", parser: LLDP{}, seeds: lldpSeeds(tb)},
		{name: "cdp", parser: CDP{}, seeds: cdpSeeds(tb)},
		{name: "hsrp", parser: HSRP{}, seeds: hsrpSeeds(tb)},
		{name: "vrrp", parser: VRRP{}, seeds: vrrpSeeds(tb)},
		{name: "stp", parser: STP{}, seeds: stpSeeds(tb)},
		{name: "ospf", parser: OSPF{}, seeds: ospfSeeds(tb)},
		{name: "eigrp", parser: EIGRP{}, seeds: eigrpSeeds(tb)},
		{name: "mndp", parser: MNDP{}, seeds: mndpSeeds(tb)},
		{name: "rip", parser: RIP{}, seeds: ripSeeds(tb)},
		{name: "dtp", parser: DTP{}, seeds: dtpSeeds(tb)},
		{name: "vtp", parser: VTP{}, seeds: vtpSeeds(tb)},
	}
}

// udpSeed wraps payload in an Ethernet/IPv4/UDP frame with the given source
// identity, ports and TTL, computing the UDP checksum. It is the shared
// envelope for the many IPv4/UDP discovery protocols.
func udpSeed(tb testing.TB, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, ttl uint8, sport, dport int, payload []byte) []byte {
	tb.Helper()
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: ttl, SrcIP: srcIP, DstIP: dstIP, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		tb.Fatalf("udp checksum setup: %v", err)
	}
	return serialize(tb, eth, ip, udp, gopacket.Payload(payload))
}

func arpSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP}
	reply := &layers.ARP{
		AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
		HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPReply,
		SourceHwAddress: []byte(srcMAC), SourceProtAddress: net.IP{10, 0, 0, 20}.To4(),
		DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 1}.To4(),
	}
	req := &layers.ARP{
		AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
		HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
		SourceHwAddress: []byte(srcMAC), SourceProtAddress: net.IP{10, 0, 0, 20}.To4(),
		DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 99}.To4(),
	}
	return [][]byte{serialize(tb, eth, reply), serialize(tb, eth, req)}
}

func mdnsSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:66")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 50}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		tb.Fatalf("mdns checksum setup: %v", err)
	}
	resp := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte("mac-mini.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: net.IP{10, 0, 0, 50}.To4(),
	}}}
	query := &layers.DNS{QR: false, Questions: []layers.DNSQuestion{{Name: []byte("_afpovertcp._tcp.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN}}}
	return [][]byte{serialize(tb, eth, ip, udp, resp), serialize(tb, eth, ip, udp, query)}
}

func llmnrSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("22:33:44:55:66:77")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfc}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 30}, DstIP: net.IP{224, 0, 0, 252}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5355, DstPort: 5355}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		tb.Fatalf("llmnr checksum setup: %v", err)
	}
	resp := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte("WORKSTATION1"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 30, IP: net.IP{10, 0, 0, 30}.To4(),
	}}}
	query := &layers.DNS{QR: false, Questions: []layers.DNSQuestion{{Name: []byte("WPAD"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	return [][]byte{serialize(tb, eth, ip, udp, resp), serialize(tb, eth, ip, udp, query)}
}

func nbtnsSeeds(tb testing.TB) [][]byte {
	return [][]byte{
		udpSeed(tb,
			net.HardwareAddr{0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
			net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			net.IP{10, 0, 0, 40}, net.IP{10, 0, 0, 255}, 128, 137, 137,
			nbnsAnnounce("TESTPC", 0x00)),
		udpSeed(tb,
			net.HardwareAddr{0x33, 0x44, 0x55, 0x66, 0x77, 0x99},
			net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			net.IP{10, 0, 0, 41}, net.IP{10, 0, 0, 255}, 128, 137, 137,
			nbnsAnnounce("FILESERV", 0x20)),
	}
}

func dhcpSeeds(tb testing.TB) [][]byte {
	clientMAC, _ := net.ParseMAC("de:ad:be:ef:00:70")
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, DstMAC: clientMAC, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 70}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 67, DstPort: 68}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		tb.Fatalf("dhcp checksum setup: %v", err)
	}
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x1234,
		YourClientIP: net.IP{10, 0, 0, 70}.To4(), ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("laptop01")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
			layers.NewDHCPOption(layers.DHCPOptRouter, net.IP{10, 0, 0, 1}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDNS, net.IP{10, 0, 0, 2}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDomainName, []byte("corp.local")),
			layers.NewDHCPOption(layers.DHCPOptServerID, net.IP{10, 0, 0, 1}.To4()),
		},
	}
	return [][]byte{serialize(tb, eth, ip, udp, dhcp)}
}

func browserSeeds(tb testing.TB) [][]byte {
	return [][]byte{udpSeed(tb,
		net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x60},
		net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		net.IP{10, 0, 0, 60}, net.IP{10, 0, 0, 255}, 128, 138, 138,
		buildBrowseDatagram("FILESERV", 0x00000002))}
}

func ssdpSeeds(tb testing.TB) [][]byte {
	notify := "NOTIFY * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"SERVER: Linux/3.14 UPnP/1.0 MiniDLNA/1.2\r\n" +
		"NT: urn:schemas-upnp-org:device:MediaServer:1\r\n" +
		"USN: uuid:abcd\r\n\r\n"
	search := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"ST: urn:schemas-upnp-org:device:MediaServer:1\r\n\r\n"
	return [][]byte{
		udpSeed(tb, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x90}, net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa},
			net.IP{10, 0, 0, 90}, net.IP{239, 255, 255, 250}, 4, 1900, 1900, []byte(notify)),
		udpSeed(tb, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x91}, net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa},
			net.IP{10, 0, 0, 91}, net.IP{239, 255, 255, 250}, 1, 50000, 1900, []byte(search)),
	}
}

func wsdSeeds(tb testing.TB) [][]byte {
	hello := `<?xml version="1.0"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">` +
		`<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action></soap:Header>` +
		`<soap:Body><wsd:Hello><wsd:Types>pub:Computer wsdp:Device</wsd:Types>` +
		`<wsd:XAddrs>http://10.0.0.35:5357/abcd/</wsd:XAddrs></wsd:Hello></soap:Body></soap:Envelope>`
	probe := `<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">` +
		`<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action></soap:Header>` +
		`<soap:Body><wsd:Probe><wsd:Types>wprt:PrintDeviceType</wsd:Types></wsd:Probe></soap:Body></soap:Envelope>`
	return [][]byte{
		udpSeed(tb, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x35}, net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa},
			net.IP{10, 0, 0, 35}, net.IP{239, 255, 255, 250}, 1, 3702, 3702, []byte(hello)),
		udpSeed(tb, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x38}, net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa},
			net.IP{10, 0, 0, 38}, net.IP{239, 255, 255, 250}, 1, 50000, 3702, []byte(probe)),
	}
}

func lldpSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	chassis := lldpTLV(1, append([]byte{4}, srcMAC...))
	port := lldpTLV(2, append([]byte{3}, srcMAC...))
	ttl := lldpTLV(3, []byte{0x00, 0x78})
	sysName := lldpTLV(5, []byte("switch01"))
	caps := lldpTLV(7, []byte{0x00, 0x14, 0x00, 0x14})
	mgmt := lldpTLV(8, []byte{0x05, 0x01, 10, 0, 0, 2, 0x02, 0, 0, 0, 1, 0x00})
	vlanTLV := lldpTLV(127, []byte{0x00, 0x80, 0xc2, 0x01, 0x00, 0x0a})
	end := lldpTLV(0, nil)
	var payload []byte
	for _, tlv := range [][]byte{chassis, port, ttl, sysName, caps, mgmt, vlanTLV, end} {
		payload = append(payload, tlv...)
	}
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, EthernetType: layers.EthernetTypeLinkLayerDiscovery}
	return [][]byte{serialize(tb, eth, gopacket.Payload(payload))}
}

func cdpSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	deviceID := cdpTLV(0x0001, []byte("switch01"))
	addrVal := []byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x04, 10, 0, 0, 3}
	addresses := cdpTLV(0x0002, addrVal)
	capabilities := cdpTLV(0x0004, []byte{0x00, 0x00, 0x00, 0x08})
	platform := cdpTLV(0x0006, []byte("cisco WS-C2960"))
	nativeVLAN := cdpTLV(0x000a, []byte{0x00, 0x0a})
	cdp := []byte{0x02, 0xB4, 0x00, 0x00}
	for _, tlv := range [][]byte{deviceID, addresses, capabilities, platform, nativeVLAN} {
		cdp = append(cdp, tlv...)
	}
	llcSnap := []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00}
	payload := append(llcSnap, cdp...)
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC}
	return [][]byte{serialize(tb, eth, gopacket.Payload(payload))}
}

func hsrpSeeds(tb testing.TB) [][]byte {
	hsrp := []byte{0x00, 0x00, 0x10, 0x03, 0x0a, 0x78, 0x0a, 0x00}
	hsrp = append(hsrp, []byte("cisco\x00\x00\x00")...)
	hsrp = append(hsrp, 10, 0, 0, 1) // virtual IP 10.0.0.1
	return [][]byte{udpSeed(tb,
		net.HardwareAddr{0x00, 0x00, 0x0c, 0x07, 0xac, 0x0a},
		net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02},
		net.IP{10, 0, 0, 2}, net.IP{224, 0, 0, 2}, 1, 1985, 1985, hsrp)}
}

func vrrpSeeds(tb testing.TB) [][]byte {
	vrrp := []byte{0x21, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 10, 0, 0, 1}
	cs := vrrpChecksum(vrrp)
	vrrp[6] = byte(cs >> 8)
	vrrp[7] = byte(cs)
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x01, 0x01}, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x12}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 2}, DstIP: net.IP{224, 0, 0, 18}, Protocol: layers.IPProtocol(112)}
	return [][]byte{serialize(tb, eth, ip, gopacket.Payload(vrrp))}
}

func ospfSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("00:1c:73:00:00:05")
	return [][]byte{
		ospfFrame(tb, srcMAC, net.IP{10, 0, 0, 2}, ospfHello(0, nil)),
		ospfFrame(tb, srcMAC, net.IP{10, 0, 0, 3}, ospfHello(1, []byte("s3cr3t!!"))),
	}
}

func eigrpSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("00:1b:0d:00:00:03")
	return [][]byte{
		eigrpFrame(tb, srcMAC, net.IP{10, 0, 0, 3},
			eigrpHello(100, eigrpParameters(1, 0, 1, 0, 0, 15), eigrpSoftware(15, 2, 2, 0))),
	}
}

func mndpSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	return [][]byte{
		mndpFrame(tb, srcMAC, net.IP{10, 0, 0, 4}, mndpPayload("edge-rtr", "6.49.10 (long-term)", "RB951Ui-2HnD")),
	}
}

func ripSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("52:54:00:00:01:02")
	return [][]byte{
		ripFrame(tb, srcMAC, net.IP{10, 0, 1, 2}, ripV2Response(
			ripEntry(2, net.IP{10, 20, 0, 0}, net.IP{255, 255, 0, 0}, 2),
			ripEntry(2, net.IP{172, 16, 0, 0}, net.IP{255, 240, 0, 0}, 4),
		)),
	}
}

func dtpSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("00:1b:0d:00:00:03")
	full := dtpBody(
		cdpTLV(0x0001, []byte("LAB")),
		cdpTLV(0x0002, []byte{0x03}),
		cdpTLV(0x0003, []byte{0xa5}),
		cdpTLV(0x0004, srcMAC),
	)
	trunk := dtpBody(
		cdpTLV(0x0001, []byte("LAB\x00\x00\x00\x00\x00")),
		cdpTLV(0x0002, []byte{0x81}),
	)
	return [][]byte{
		dtpFrame(tb, srcMAC, 0x2004, full),
		dtpFrame(tb, srcMAC, 0x2004, trunk),
	}
}

func vtpSeeds(tb testing.TB) [][]byte {
	summary := vtpSummaryBody(2, "LAB", 42, net.IP{10, 0, 0, 3}, "251211093000", "0123456789abcdef")
	subset := vtpSubsetBody(2, "LAB", 42,
		vtpEntry(1, "default"), vtpEntry(10, "USERS"), vtpEntry(20, "VOICE"), vtpEntry(99, "MGMT"))
	return [][]byte{
		vtpFrame(tb, summary),
		vtpFrame(tb, subset),
	}
}

func stpSeeds(tb testing.TB) [][]byte {
	rootMAC, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	sendMAC, _ := net.ParseMAC("aa:bb:cc:00:00:02")
	// Legacy configuration BPDU (type 0x00).
	bpdu := []byte{0x00, 0x00, 0x00, 0x00, 0x00}
	bpdu = append(bpdu, 0x80, 0x00)
	bpdu = append(bpdu, rootMAC...)
	bpdu = append(bpdu, 0, 0, 0, 0)
	bpdu = append(bpdu, 0x80, 0x00)
	bpdu = append(bpdu, sendMAC...)
	bpdu = append(bpdu, 0x80, 0x01)
	bpdu = append(bpdu, 0, 0, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0f)
	// RSTP BPDU (version 2, type 0x02): root ID at the same offset.
	rstp := []byte{0x00, 0x00, 0x02, 0x02, 0x7c}
	rstp = append(rstp, 0x80, 0x00)
	rstp = append(rstp, rootMAC...)
	rstp = append(rstp, 0, 0, 0, 0)
	rstp = append(rstp, 0x80, 0x00)
	rstp = append(rstp, sendMAC...)
	rstp = append(rstp, 0x80, 0x01)
	rstp = append(rstp, 0, 0, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0f, 0x00)
	eth := &layers.Ethernet{SrcMAC: sendMAC, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}, EthernetType: layers.EthernetTypeLLC}
	return [][]byte{
		serialize(tb, eth, gopacket.Payload(append([]byte{0x42, 0x42, 0x03}, bpdu...))),
		serialize(tb, eth, gopacket.Payload(append([]byte{0x42, 0x42, 0x03}, rstp...))),
	}
}

// checkEvent asserts the invariants every parser guarantees on a matched frame:
// a non-nil event whose Protocol matches the parser's own protocol.
func checkEvent(t *testing.T, p sensor.Parser, ev *model.Event, ok bool) {
	t.Helper()
	if !ok {
		return
	}
	if ev == nil {
		t.Fatalf("%T returned ok=true with a nil event", p)
	}
	if ev.Protocol != p.Protocol() {
		t.Errorf("%T: event Protocol = %q, want %q", p, ev.Protocol, p.Protocol())
	}
	// Address fields are empty or a real IP. The sensor checks SrcIP and
	// MgmtIP against the ROE scope (an unparsable one is dropped); the others
	// end up in the report as network facts.
	for name, v := range map[string]string{"SrcIP": ev.SrcIP, "MgmtIP": ev.MgmtIP, "WantedIP": ev.WantedIP, "DHCPServer": ev.DHCPServer} {
		if v != "" && net.ParseIP(v) == nil {
			t.Errorf("%T: %s = %q is not an IP address", p, name, v)
		}
	}
}

// fuzzOne is the shared body behind every per-parser FuzzX target: it seeds the
// corpus with the parser's valid frames and fuzzes only that parser.
func fuzzOne(f *testing.F, name string) {
	var c fuzzCase
	for _, x := range fuzzCases(f) {
		if x.name == name {
			c = x
			break
		}
	}
	if c.parser == nil {
		f.Fatalf("no fuzz case named %q", name)
	}
	for _, s := range c.seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		ev, ok := c.parser.Parse(sensor.Frame{Iface: "eth0", Data: data})
		checkEvent(t, c.parser, ev, ok)
	})
}

// TestSeedFramesParse proves every seed frame is realistic: its own parser
// accepts it (Parse returns ok == true) with a protocol-consistent event.
func TestSeedFramesParse(t *testing.T) {
	for _, c := range fuzzCases(t) {
		for i, s := range c.seeds {
			ev, ok := c.parser.Parse(sensor.Frame{Iface: "eth0", Data: s})
			if !ok {
				t.Errorf("%s seed #%d not parsed", c.name, i)
				continue
			}
			checkEvent(t, c.parser, ev, ok)
		}
	}
}

func FuzzARP(f *testing.F)     { fuzzOne(f, "arp") }
func FuzzMDNS(f *testing.F)    { fuzzOne(f, "mdns") }
func FuzzLLMNR(f *testing.F)   { fuzzOne(f, "llmnr") }
func FuzzNBTNS(f *testing.F)   { fuzzOne(f, "nbtns") }
func FuzzDHCP(f *testing.F)    { fuzzOne(f, "dhcp") }
func FuzzBrowser(f *testing.F) { fuzzOne(f, "browser") }
func FuzzSSDP(f *testing.F)    { fuzzOne(f, "ssdp") }
func FuzzWSD(f *testing.F)     { fuzzOne(f, "wsd") }
func FuzzLLDP(f *testing.F)    { fuzzOne(f, "lldp") }
func FuzzCDP(f *testing.F)     { fuzzOne(f, "cdp") }
func FuzzHSRP(f *testing.F)    { fuzzOne(f, "hsrp") }
func FuzzVRRP(f *testing.F)    { fuzzOne(f, "vrrp") }
func FuzzSTP(f *testing.F)     { fuzzOne(f, "stp") }
func FuzzOSPF(f *testing.F)    { fuzzOne(f, "ospf") }
func FuzzEIGRP(f *testing.F)   { fuzzOne(f, "eigrp") }
func FuzzMNDP(f *testing.F)    { fuzzOne(f, "mndp") }
func FuzzRIP(f *testing.F)     { fuzzOne(f, "rip") }
func FuzzDTP(f *testing.F)     { fuzzOne(f, "dtp") }
func FuzzVTP(f *testing.F)     { fuzzOne(f, "vtp") }
