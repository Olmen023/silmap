package protocols

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/fingerprint"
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
		{name: "ndp", parser: NDP{}, seeds: ndpSeeds(tb)},
		{name: "dhcpv6", parser: DHCPv6{}, seeds: d6Seeds(tb)},
		{name: "ripng", parser: RIPng{}, seeds: ripngSeeds(tb)},
		{name: "mld", parser: MLD{}, seeds: mldSeeds(tb)},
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
	// A response whose address record names another host (a Sleep Proxy or a
	// reflector) and a query for a specific .local host name.
	foreign := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte("sleeping-mac.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: net.IP{10, 0, 0, 99}.To4(),
	}}}
	nameQuery := &layers.DNS{QR: false, Questions: []layers.DNSQuestion{{Name: []byte("printer.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	return [][]byte{serialize(tb, eth, ip, udp, resp), serialize(tb, eth, ip, udp, query),
		serialize(tb, eth, ip, udp, foreign), serialize(tb, eth, ip, udp, nameQuery)}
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
	// A reverse lookup (".arpa" is never a host name nor a poisoning candidate).
	reverse := &layers.DNS{QR: false, Questions: []layers.DNSQuestion{{Name: []byte("30.0.0.10.in-addr.arpa"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN}}}
	// A uniqueness probe (type ANY for the sender's own name) is no lookup.
	probe := &layers.DNS{QR: false, Questions: []layers.DNSQuestion{{Name: []byte("WORKSTATION1"), Type: llmnrTypeANY, Class: layers.DNSClassIN}}}
	return [][]byte{serialize(tb, eth, ip, udp, resp), serialize(tb, eth, ip, udp, query),
		serialize(tb, eth, ip, udp, reverse), serialize(tb, eth, ip, udp, probe)}
}

func nbtnsSeeds(tb testing.TB) [][]byte {
	// Flags 0x0110 is a broadcast name query; 0x3000 is a name release.
	withFlags := func(flags uint16, srcLast byte) []byte {
		p := nbnsAnnounce("LOOKEDUP", 0x00)
		p[2], p[3] = byte(flags>>8), byte(flags)
		return udpSeed(tb,
			net.HardwareAddr{0x33, 0x44, 0x55, 0x66, 0x77, srcLast},
			net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			net.IP{10, 0, 0, srcLast}, net.IP{10, 0, 0, 255}, 128, 137, 137, p)
	}
	return [][]byte{
		withFlags(0x0110, 0x42),
		withFlags(0x3000, 0x43),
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
	// A client DISCOVER that carries server-only options, and a server OFFER:
	// infrastructure facts are trusted from the second only.
	discoverEth := &layers.Ethernet{SrcMAC: clientMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
	discoverIP := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{0, 0, 0, 0}, DstIP: net.IP{255, 255, 255, 255}, Protocol: layers.IPProtocolUDP}
	discoverUDP := &layers.UDP{SrcPort: 68, DstPort: 67}
	if err := discoverUDP.SetNetworkLayerForChecksum(discoverIP); err != nil {
		tb.Fatalf("dhcp checksum setup: %v", err)
	}
	discover := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x77, ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("laptop01")),
			layers.NewDHCPOption(layers.DHCPOptRouter, net.IP{10, 66, 0, 1}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDNS, net.IP{10, 66, 0, 2}.To4()),
			layers.NewDHCPOption(layers.DHCPOptServerID, net.IP{10, 66, 0, 3}.To4()),
		},
	}
	offer := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x78,
		YourClientIP: net.IP{10, 0, 0, 71}.To4(), ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeOffer)}),
			layers.NewDHCPOption(layers.DHCPOptRouter, append(net.IP{10, 0, 0, 1}.To4(), net.IP{10, 0, 0, 254}.To4()...)),
			layers.NewDHCPOption(layers.DHCPOptDNS, net.IP{10, 0, 0, 2}.To4()),
			layers.NewDHCPOption(layers.DHCPOptServerID, net.IP{10, 0, 0, 1}.To4()),
		},
	}
	// An ACK whose message type and router are in `file` (option overload).
	overload := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x79,
		YourClientIP: net.IP{10, 0, 0, 72}.To4(), ClientHWAddr: clientMAC, File: []byte{53, 1, 5, 3, 4, 10, 0, 0, 1, 255},
		Options: layers.DHCPOptions{layers.NewDHCPOption(52, []byte{1})},
	}
	return [][]byte{serialize(tb, eth, ip, udp, dhcp),
		serialize(tb, discoverEth, discoverIP, discoverUDP, discover),
		serialize(tb, eth, ip, udp, offer),
		serialize(tb, eth, ip, udp, overload)}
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
	// A relay repeating another device's announcement (LOCATION names another
	// host) and an M-SEARCH reply.
	relayed := "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nSERVER: Linux UPnP/1.0\r\n" +
		"NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://10.0.0.7:5000/d.xml\r\n\r\n"
	reply := "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nSERVER: Linux UPnP/1.0\r\n\r\n"
	return [][]byte{
		udpSeed(tb, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x92}, net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa},
			net.IP{10, 0, 0, 92}, net.IP{239, 255, 255, 250}, 4, 1900, 1900, []byte(relayed)),
		udpSeed(tb, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x93}, net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa},
			net.IP{10, 0, 0, 93}, net.IP{10, 0, 0, 91}, 64, 1900, 50000, []byte(reply)),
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
	vrrp := []byte{0x21, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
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
		ospfFrame(tb, srcMAC, net.IP{10, 0, 0, 4}, ospfHello(2, []byte("digest!!"))),
		ospfFrame(tb, srcMAC, net.IP{10, 0, 0, 2}, ospfHello(0, nil)),
		ospfFrame(tb, srcMAC, net.IP{10, 0, 0, 3}, ospfHello(1, []byte("s3cr3t!!"))),
	}
}

func eigrpSeeds(tb testing.TB) [][]byte {
	srcMAC, _ := net.ParseMAC("00:1b:0d:00:00:03")
	return [][]byte{
		eigrpFrame(tb, srcMAC, net.IP{10, 0, 0, 3},
			eigrpHello(100, eigrpParameters(1, 0, 1, 0, 0, 15), eigrpSoftware(15, 2, 2, 0))),
		// An MD5 authentication TLV (type 2, key size 16, key id 1, 12 bytes
		// of padding, then the digest): the secret-oracle seed for EIGRP.
		eigrpFrame(tb, srcMAC, net.IP{10, 0, 0, 5},
			eigrpHello(100, eigrpTLV(0x0002, append(append([]byte{0, 2, 0, 16, 0, 0, 0, 1},
				make([]byte, 12)...), "Dg!st#MD5%key&16"...)), eigrpParameters(1, 0, 1, 0, 0, 15))),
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
		// v1 (classful, no mask), a default route and a v2 cleartext auth entry.
		ripFrame(tb, srcMAC, net.IP{10, 0, 1, 3}, ripV1Response(
			ripEntry(2, net.IP{10, 5, 5, 5}, nil, 1),
			ripEntry(2, net.IP{0, 0, 0, 0}, nil, 1),
			ripEntry(2, net.IP{192, 168, 7, 0}, nil, 16),
		)),
		ripFrame(tb, srcMAC, net.IP{10, 0, 1, 4}, ripV2Response(
			ripAuthEntry(2, []byte("hunt!er2")),
			ripEntry(2, net.IP{10, 99, 0, 0}, net.IP{255, 255, 0, 0}, 1),
		)),
		ripFrame(tb, srcMAC, net.IP{10, 0, 1, 2}, ripV2Response(
			ripEntry(2, net.IP{10, 20, 0, 0}, net.IP{255, 255, 0, 0}, 2),
			ripEntry(2, net.IP{172, 16, 0, 0}, net.IP{255, 240, 0, 0}, 4),
		)),
		// RFC 2082 keyed MD5: the auth entry points (offset 44, key id 1,
		// data length 16, sequence 1) at a trailer entry holding the digest.
		ripFrame(tb, srcMAC, net.IP{10, 0, 1, 5}, ripV2Response(
			ripAuthEntry(3, []byte{0, 44, 1, 16, 0, 0, 0, 1}),
			ripEntry(2, net.IP{10, 30, 0, 0}, net.IP{255, 255, 0, 0}, 3),
			ripAuthEntry(1, []byte("Dg!st#MD5%key&16")),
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
	// VTPv3 Summary uses another layout and yields a minimal event.
	v3 := vtpFrame(tb, vtpHeader(3, vtpSummary, 0, "LAB"))
	return [][]byte{
		v3,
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

// fuzzTime is the capture time every fuzz frame carries, so an event that
// does not take its Timestamp from the frame is caught.
var fuzzTime = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

var (
	macRe       = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2})*$`)
	mac6Re      = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	serviceRe   = regexp.MustCompile(`^[a-z0-9_-]{1,63}$`)
	stpRootRe   = regexp.MustCompile(`^([0-9a-f]{2}(?::[0-9a-f]{2}){5}) \(priority ([0-9]{1,5})\)$`)
	dtpLabelRe  = regexp.MustCompile(`^dtp-(on|off|desirable|auto|nonegotiate|unknown)/(access|trunk)$`)
	vtpDomainRe = regexp.MustCompile(`^([ -~]*) \(revision [0-9]+\)$`)
	ospfSvcRe   = regexp.MustCompile(`^ospf-area-([0-9.]+)/auth-(none|simple|crypto|unknown)$`)
	eigrpSvcRe  = regexp.MustCompile(`^eigrp-as-([0-9]+)/auth-(none|md5|sha256|unknown)$`)
	ripSvcRe    = regexp.MustCompile(`^rip-v([12])/auth-(none|simple|md5|unknown)$`)
	vtpSvcRe    = regexp.MustCompile(`^vtp-v([123])$`)
	nbLabelTail = regexp.MustCompile(`<[0-9a-f]{2}>$`)
)

// decodeFrame decodes a frame the way the parsers do.
func decodeFrame(data []byte) gopacket.Packet {
	return gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Lazy)
}

// udpPayload returns the UDP payload of data, or nil when it has no UDP layer.
func udpPayload(data []byte) []byte {
	if l := decodeFrame(data).Layer(layers.LayerTypeUDP); l != nil {
		return l.(*layers.UDP).Payload
	}
	return nil
}

// ipv4Payload returns the payload of the IPv4 layer of data, or nil.
func ipv4Payload(data []byte) []byte {
	if l := decodeFrame(data).Layer(layers.LayerTypeIPv4); l != nil {
		return l.(*layers.IPv4).Payload
	}
	return nil
}

// ipSrcAndTTL returns the packet's source IP and TTL (hop limit), or "" and 0
// when there is none. The source is the outermost network layer's, which is
// what the parsers report (srcAddrs uses pkt.NetworkLayer()); the TTL is the
// first IPv4 layer's, else the first IPv6 layer's. A tunnelled frame (more than
// one IP layer) is never accepted, so the outermost and first layers coincide.
func ipSrcAndTTL(data []byte) (string, uint8) {
	pkt := decodeFrame(data)
	src := ""
	if n := pkt.NetworkLayer(); n != nil {
		src = n.NetworkFlow().Src().String()
	}
	if l := pkt.Layer(layers.LayerTypeIPv4); l != nil {
		return src, l.(*layers.IPv4).TTL
	}
	if l := pkt.Layer(layers.LayerTypeIPv6); l != nil {
		return src, l.(*layers.IPv6).HopLimit
	}
	return src, 0
}

// isIPText reports whether v parses as an IP address (IPv4 only when v4).
func isIPText(v string, v4 bool) bool {
	ip := net.ParseIP(v)
	return ip != nil && (!v4 || (ip.To4() != nil && !strings.Contains(v, ":")))
}

// isCanonicalPrefix reports whether v is an IPv4 "a.b.c.d/len" prefix whose
// address is the network address (no host bits) and len is 1..32.
func isCanonicalPrefix(v string) bool {
	ip, n, err := net.ParseCIDR(v)
	if err != nil || ip.To4() == nil {
		return false
	}
	ones, _ := n.Mask.Size()
	return ones >= 1 && ip.Equal(n.IP) && n.String() == v
}

// secretRuns returns the maximal runs of at least four printable ASCII bytes
// in b that contain a punctuation byte no event template uses. Only such runs
// are treated as key material, so a key made of digits, dots or words cannot
// coincide with text the parser legitimately writes (an address, "none").
func secretRuns(b []byte) []string {
	var runs []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= 4 && bytes.ContainsAny(b[start:end], "!@#$%^&*+=[]{}<>?|~;'\"`_\\") {
			runs = append(runs, string(b[start:end]))
		}
		start = -1
	}
	for i, c := range b {
		if c >= 0x20 && c < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(b))
	return runs
}

// checkNoSecret asserts that no text field of the event contains a secret run
// of b: the OSPF/RIP cleartext key and the EIGRP digest are documented as
// never read, copied or retained. It only sees printable copies and can be
// fooled by text the parser legitimately writes; checkSecretIgnored is the
// stronger, exact check for a known secret region.
func checkNoSecret(t *testing.T, name string, ev *model.Event, b []byte) {
	t.Helper()
	text := strings.Join([]string{ev.Hostname, ev.Service, ev.Device, ev.Domain, ev.Role, ev.OSHint,
		ev.Query, ev.VTPDomain, ev.VTPUpdater, ev.STPRoot, ev.NetDomain, ev.Summary,
		strings.Join(ev.Routes, " "), strings.Join(ev.Routers, " ")}, "\x00")
	for _, run := range secretRuns(b) {
		if strings.Contains(text, run) {
			t.Errorf("%s: the event retains authentication bytes %q: %+v", name, run, ev)
		}
	}
}

// secretProbe is the printable, punctuated filler for one oracle variant.
const secretProbe = "Zq!xY7#kWp%vRt&m"

// secretVariants returns copies of data whose bytes [lo:hi) are replaced in
// turn by zeros, 0xff, a printable probe with punctuation, and the original
// bytes inverted. The names label them in error messages.
func secretVariants(data []byte, lo, hi int) (names []string, frames [][]byte) {
	fill := func(name string, f func(i int, orig byte) byte) {
		v := bytes.Clone(data)
		for i := lo; i < hi; i++ {
			v[i] = f(i-lo, data[i])
		}
		names = append(names, name)
		frames = append(frames, v)
	}
	fill("zeros", func(int, byte) byte { return 0x00 })
	fill("0xff", func(int, byte) byte { return 0xff })
	fill("printable probe", func(i int, _ byte) byte { return secretProbe[i%len(secretProbe)] })
	fill("inverted", func(_ int, o byte) byte { return o ^ 0xff })
	return names, frames
}

// secretDependence parses variants of data with the bytes [lo:hi) replaced and
// returns an error describing the first one the parser treats differently from
// the original (rejected, or a different event). Those bytes are authentication
// material the parser documents as never read, so no content may change the
// outcome. None of the checked protocols validate a checksum over the region
// (the parsers do not check them and gopacket does not either), so the
// variants need no recomputed sums.
func secretDependence(name string, p sensor.Parser, data []byte, ev *model.Event, lo, hi int) error {
	if lo < 0 || hi > len(data) || lo >= hi {
		return fmt.Errorf("%s: bad secret region [%d:%d) in a %d-byte frame", name, lo, hi, len(data))
	}
	names, frames := secretVariants(data, lo, hi)
	for i, v := range frames {
		got, ok := p.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: v})
		if !ok {
			return fmt.Errorf("%s: the frame is rejected when bytes [%d:%d) are %s", name, lo, hi, names[i])
		}
		if !reflect.DeepEqual(ev, got) {
			return fmt.Errorf("%s: the event depends on bytes [%d:%d) (%s):\n original %+v\n variant  %+v", name, lo, hi, names[i], ev, got)
		}
	}
	return nil
}

// checkSecretIgnored asserts that the parser's outcome for data does not
// depend on the bytes [lo:hi) (absolute frame offsets): the differential
// oracle for the authentication bytes the parsers must never read or retain.
func checkSecretIgnored(t *testing.T, name string, p sensor.Parser, data []byte, ev *model.Event, lo, hi int) {
	t.Helper()
	if err := secretDependence(name, p, data, ev, lo, hi); err != nil {
		t.Error(err)
	}
}

// layerEnd returns the absolute offset in data just past the contents of layer
// lt (and of every layer before it), i.e. where that layer's payload starts, or
// -1 when the frame has no such layer.
func layerEnd(data []byte, lt gopacket.LayerType) int {
	off := 0
	for _, l := range decodeFrame(data).Layers() {
		off += len(l.LayerContents())
		if l.LayerType() == lt {
			return off
		}
	}
	return -1
}

// routingShape reports whether a Service label has the exact form the report
// turns into a routing-authentication finding ("ospf-area-<ipv4>/auth-<a>",
// "eigrp-as-<n>/auth-<a>", "rip-v<n>/auth-<a>", "ripng/auth-<a>"). Services
// are pooled per host whatever protocol reported them, so only OSPF, EIGRP,
// RIP and RIPng may emit one (see report.routingService).
func routingShape(svc string) bool {
	head, auth, ok := strings.Cut(svc, "/auth-")
	if !ok {
		return false
	}
	switch auth {
	case "none", "simple", "crypto", "md5", "sha256", "unknown":
	default:
		return false
	}
	return strings.HasPrefix(head, "ospf-area-") || strings.HasPrefix(head, "eigrp-as-") || strings.HasPrefix(head, "rip-v") || (head == "ripng" && auth == "none")
}

// checkEventCommon asserts what every parser guarantees on a matched frame,
// from the Event and Frame contracts and the model documentation: protocol,
// iface and time come from the parser and frame; addresses are real IPs (the
// sensor checks SrcIP and MgmtIP against the ROE scope and an unparsable one
// is dropped, while the others end up in the report as network facts); MACs
// are hex octets; the network-wide fields are only set by their own protocols.
func checkEventCommon(t *testing.T, name string, p sensor.Parser, data []byte, ev *model.Event) {
	t.Helper()
	if ev == nil {
		t.Fatalf("%s: ok=true with a nil event", name)
	}
	if ev.Protocol != p.Protocol() {
		t.Errorf("%s: event Protocol = %q, want %q", name, ev.Protocol, p.Protocol())
	}
	if ev.Iface != "eth0" {
		t.Errorf("%s: Iface = %q, want the frame's eth0", name, ev.Iface)
	}
	if tunnelled(decodeFrame(data)) {
		t.Errorf("%s: accepted a frame with more than one IP layer", name)
	}
	if !ev.Timestamp.Equal(fuzzTime) {
		t.Errorf("%s: Timestamp = %v, want the frame's time", name, ev.Timestamp)
	}
	if strings.TrimSpace(ev.Summary) == "" {
		t.Errorf("%s: empty Summary", name)
	}
	// Address fields are empty or a real IP.
	for field, v := range map[string]string{"SrcIP": ev.SrcIP, "MgmtIP": ev.MgmtIP, "WantedIP": ev.WantedIP, "DHCPServer": ev.DHCPServer, "VTPUpdater": ev.VTPUpdater} {
		if v != "" && net.ParseIP(v) == nil {
			t.Errorf("%s: %s = %q is not an IP address", name, field, v)
		}
	}
	for field, vs := range map[string][]string{"Routers": ev.Routers, "Resolvers": ev.Resolvers} {
		for _, v := range vs {
			if net.ParseIP(v) == nil {
				t.Errorf("%s: %s entry %q is not an IP address", name, field, v)
			}
		}
	}
	for _, v := range ev.Routes {
		if name == "ripng" {
			continue // IPv6 prefixes, checked by propRIPng
		}
		if !isCanonicalPrefix(v) {
			t.Errorf("%s: route %q is not a canonical IPv4 prefix", name, v)
		}
	}
	// A MAC is colon-separated lower-case hex octets; every parser but DHCP
	// (whose hardware address has the client's own length) reports six.
	if ev.SrcMAC != "" {
		re := mac6Re
		if name == "dhcp" {
			re = macRe
		}
		if !re.MatchString(ev.SrcMAC) {
			t.Errorf("%s: SrcMAC = %q is not a MAC address", name, ev.SrcMAC)
		}
	}
	switch ev.Role {
	case "", "network-device", "dc", "server", "workstation", "phone", "wifi-ap":
	default:
		t.Errorf("%s: Role = %q is not a documented role", name, ev.Role)
	}
	// Network-wide and protocol-specific fields belong to their protocol.
	owner := func(field string, set bool, owners ...string) {
		if !set {
			return
		}
		for _, o := range owners {
			if name == o {
				return
			}
		}
		t.Errorf("%s: sets %s, which only %v report", name, field, owners)
	}
	owner("VLAN", ev.VLAN != 0, "cdp", "lldp")
	owner("VLANs", len(ev.VLANs) > 0, "vtp")
	owner("VTPDomain", ev.VTPDomain != "", "vtp")
	owner("VTPUpdater", ev.VTPUpdater != "", "vtp")
	owner("Routers", len(ev.Routers) > 0, "hsrp", "vrrp", "dhcp", "ndp")
	owner("Routes", len(ev.Routes) > 0, "rip", "ripng")
	owner("Resolvers", len(ev.Resolvers) > 0, "dhcp", "ndp", "dhcpv6")
	owner("NetDomain", ev.NetDomain != "", "dhcp", "ndp", "dhcpv6")
	owner("DHCPServer", ev.DHCPServer != "", "dhcp")
	owner("STPRoot", ev.STPRoot != "", "stp")
	owner("MgmtIP", ev.MgmtIP != "", "cdp", "lldp")
	owner("WantedIP", ev.WantedIP != "", "arp", "ndp")
	owner("Prefixes", len(ev.Prefixes) > 0, "ndp")
	owner("Query", ev.Query != "", "llmnr", "nbtns", "mdns")
	owner("Domain", ev.Domain != "", "nbtns", "browser")
	// A routing or DTP service label drives a finding: no other protocol may
	// emit that shape.
	if routingShape(ev.Service) && name != "ospf" && name != "eigrp" && name != "rip" && name != "ripng" {
		t.Errorf("%s: Service %q has the shape of a routing-authentication label", name, ev.Service)
	}
	if dtpLabelRe.MatchString(ev.Service) && name != "dtp" {
		t.Errorf("%s: Service %q has the shape of a DTP label", name, ev.Service)
	}
	// Only NBT-NS and Browser broadcast with the host's own default TTL and
	// pass it on; every other parser leaves it zero (see srcAddrs).
	wantTTL := uint8(0)
	if name == "nbtns" || name == "browser" {
		_, wantTTL = ipSrcAndTTL(data)
	}
	if ev.TTL != wantTTL {
		t.Errorf("%s: TTL = %d, want %d", name, ev.TTL, wantTTL)
	}
}

// checkParse runs one frame through a parser and asserts the invariants that
// hold for every input: Parse never modifies the frame; a rejected frame
// yields no event; and the same bytes yield the same event. An accepted frame
// is then checked against the protocol's own documented properties. It
// reports whether the frame was accepted.
func checkParse(t *testing.T, c fuzzCase, data []byte) bool {
	t.Helper()
	orig := bytes.Clone(data)
	work := bytes.Clone(data)
	ev, ok := c.parser.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: work})
	if !bytes.Equal(work, orig) {
		t.Fatalf("%s: Parse modified the frame it was given", c.name)
	}
	if !ok {
		if ev != nil {
			t.Fatalf("%s: ok=false with a non-nil event %+v", c.name, ev)
		}
		return false
	}
	// Determinism: a second parse of the same bytes gives an equal event.
	ev2, ok2 := c.parser.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: bytes.Clone(orig)})
	if !ok2 || !reflect.DeepEqual(ev, ev2) {
		t.Fatalf("%s: parsing the same frame twice differs:\n first  %+v\n second %+v (ok=%v)", c.name, ev, ev2, ok2)
	}
	checkEventCommon(t, c.name, c.parser, orig, ev)
	if prop := fuzzProps[c.name]; prop != nil {
		prop(t, orig, ev)
	}
	return true
}

// fuzzProps holds the per-parser properties, each taken from what the parser
// documents or the protocol requires, not from its control flow.
var fuzzProps = map[string]func(t *testing.T, data []byte, ev *model.Event){
	"arp":     propARP,
	"mdns":    propMDNS,
	"llmnr":   propLLMNR,
	"nbtns":   propNBTNS,
	"dhcp":    propDHCP,
	"browser": propBrowser,
	"ssdp":    propSSDP,
	"wsd":     propWSD,
	"lldp":    propLLDP,
	"cdp":     propCDP,
	"hsrp":    propHSRP,
	"vrrp":    propVRRP,
	"stp":     propSTP,
	"ospf":    propOSPF,
	"eigrp":   propEIGRP,
	"mndp":    propMNDP,
	"rip":     propRIP,
	"dtp":     propDTP,
	"vtp":     propVTP,
	"ndp":     propNDP,
	"dhcpv6":  propDHCPv6,
	"ripng":   propRIPng,
	"mld":     propMLD,
}

// arpName reports whether name lies under the ".arpa" reverse-mapping tree.
func arpName(name string) bool {
	s := strings.ToLower(strings.TrimSuffix(name, "."))
	return s == "arpa" || strings.HasSuffix(s, ".arpa")
}

// netbiosName reports whether v could be a NetBIOS name: at most 15 bytes,
// with the space/NUL padding trimmed.
func netbiosName(v string) bool {
	return len(v) <= 15 && v == strings.TrimRight(v, " \x00")
}

func propARP(t *testing.T, data []byte, ev *model.Event) {
	// Only ARP for IPv4 names a host; a probe from 0.0.0.0 names none.
	if !isIPText(ev.SrcIP, true) || ev.SrcIP == "0.0.0.0" || ev.SrcMAC == "" {
		t.Errorf("arp: SrcIP %q / SrcMAC %q is no host identity", ev.SrcIP, ev.SrcMAC)
	}
	// A who-has target is an IPv4 other than the sender (a gratuitous ARP asks
	// for itself and names no wanted host), and only a request names one.
	if ev.WantedIP != "" {
		if !isIPText(ev.WantedIP, true) || ev.WantedIP == "0.0.0.0" || ev.WantedIP == ev.SrcIP {
			t.Errorf("arp: WantedIP %q is not a who-has target", ev.WantedIP)
		}
		if l := decodeFrame(data).Layer(layers.LayerTypeARP); l == nil || l.(*layers.ARP).Operation != layers.ARPRequest {
			t.Errorf("arp: a non-request (or non-ARP frame) names wanted IP %q", ev.WantedIP)
		}
	}
}

// dhcpMessageType returns the first message type (1..8, RFC 2132 option 53:
// DISCOVER..INFORM) a one-byte option 53 carries, or 0.
func dhcpMessageType(d *layers.DHCPv4) byte {
	for _, o := range d.Options {
		if o.Type == layers.DHCPOptMessageType && len(o.Data) == 1 && o.Data[0] >= 1 && o.Data[0] <= 8 {
			return o.Data[0]
		}
	}
	return 0
}

func propMDNS(t *testing.T, data []byte, ev *model.Event) {
	var dns layers.DNS
	if !safeDecodeDNS(&dns, udpPayload(data)) {
		t.Fatal("mdns: event for a payload that is not DNS")
	}
	// A ".arpa" name is never a hostname nor a looked-up name.
	if arpName(ev.Hostname) || arpName(ev.Query) {
		t.Errorf("mdns: .arpa name taken as host/query: %+v", ev)
	}
	if ev.Service != "" && !serviceRe.MatchString(ev.Service) {
		t.Errorf("mdns: Service = %q is not a service label (no '/', lower-case)", ev.Service)
	}
	if ev.Device != strings.TrimSpace(ev.Device) {
		t.Errorf("mdns: Device = %q is untrimmed", ev.Device)
	}
	if !dns.QR {
		// A query's names are what the sender LOOKS FOR, never its own.
		if ev.Hostname != "" || ev.Service != "" || ev.Device != "" {
			t.Errorf("mdns: a query is attributed host/service/device: %+v", ev)
		}
		if strings.HasPrefix(ev.Query, "_") {
			t.Errorf("mdns: Query = %q is a service browse, not a host lookup", ev.Query)
		}
		return
	}
	if ev.Query != "" {
		t.Errorf("mdns: a response carries Query %q", ev.Query)
	}
}
func propLLMNR(t *testing.T, data []byte, ev *model.Event) {
	var dns layers.DNS
	if !safeDecodeDNS(&dns, udpPayload(data)) {
		t.Fatal("llmnr: event for a payload that is not DNS")
	}
	// A ".arpa" name is never a hostname nor a looked-up name.
	if arpName(ev.Hostname) || arpName(ev.Query) {
		t.Errorf("llmnr: Hostname %q / Query %q is a reverse name", ev.Hostname, ev.Query)
	}
	if dns.QR {
		if ev.Query != "" {
			t.Errorf("llmnr: a response carries Query %q", ev.Query)
		}
		if ev.Hostname != "" && len(dns.Answers) == 0 {
			t.Errorf("llmnr: Hostname %q from a response without answers", ev.Hostname)
		}
		return
	}
	// A query names what the sender looks for, never itself.
	if ev.Hostname != "" {
		t.Errorf("llmnr: a query is attributed Hostname %q", ev.Hostname)
	}
	switch {
	case len(dns.Questions) == 0:
		if ev.Query != "" || ev.Summary != "llmnr" {
			t.Errorf("llmnr: no question but Query %q Summary %q", ev.Query, ev.Summary)
		}
	case arpName(string(dns.Questions[0].Name)):
		if ev.Query != "" {
			t.Errorf("llmnr: a reverse query names poisoning candidate %q", ev.Query)
		}
	case dns.Questions[0].Type == llmnrTypeANY:
		if ev.Query != "" {
			t.Errorf("llmnr: a type-ANY uniqueness probe names poisoning candidate %q", ev.Query)
		}
	default:
		if ev.Query != string(dns.Questions[0].Name) {
			t.Errorf("llmnr: Query = %q, want the first question %q", ev.Query, dns.Questions[0].Name)
		}
	}
}

func propNBTNS(t *testing.T, data []byte, ev *model.Event) {
	p := udpPayload(data)
	if len(p) < 13 {
		t.Fatalf("nbtns: event for a %d-byte payload", len(p))
	}
	flags := uint16(p[2])<<8 | uint16(p[3])
	response, opcode := flags&0x8000 != 0, (flags>>11)&0xf
	for field, v := range map[string]string{"Hostname": ev.Hostname, "Domain": ev.Domain, "Query": ev.Query} {
		if !netbiosName(v) {
			t.Errorf("nbtns: %s = %q is not a NetBIOS name (15 bytes, unpadded)", field, v)
		}
	}
	// A release gives the name up: it is neither held nor looked up.
	if opcode == 6 && (ev.Hostname != "" || ev.Domain != "" || ev.Query != "" || ev.Service != "" || ev.Role != "") {
		t.Errorf("nbtns: a name release attributes names: %+v", ev)
	}
	if ev.Query != "" {
		// A lookup names the host being looked for, not the sender.
		if response || opcode == 5 || opcode == 6 || opcode == 8 || opcode == 9 || opcode == 15 {
			t.Errorf("nbtns: Query %q from a response/registration (flags %#04x)", ev.Query, flags)
		}
		if ev.Hostname != "" || ev.Domain != "" || ev.Service != "" || ev.Role != "" {
			t.Errorf("nbtns: a query is attributed to the sender: %+v", ev)
		}
	}
	// The host's own name and its service label come together: "NAME<xx>".
	if ev.Hostname != "" && ev.Service == "" {
		t.Errorf("nbtns: Hostname %q without its service label", ev.Hostname)
	}
	if ev.Service != "" && (!nbLabelTail.MatchString(ev.Service) || ev.Service[:len(ev.Service)-4] != ev.Hostname) {
		t.Errorf("nbtns: Service %q is not %q<xx>", ev.Service, ev.Hostname)
	}
	if ev.Hostname != "" && ev.Domain != "" {
		t.Errorf("nbtns: one name is both host %q and domain %q", ev.Hostname, ev.Domain)
	}
	switch ev.Role {
	case "", "dc":
	default:
		t.Errorf("nbtns: Role = %q", ev.Role)
	}
	if ev.Role == "dc" && ev.Hostname != "" {
		t.Errorf("nbtns: a domain controller announcement names host %q", ev.Hostname)
	}
	if !strings.HasPrefix(ev.Summary, "nbt-ns ") {
		t.Errorf("nbtns: Summary = %q", ev.Summary)
	}
}

func propDHCP(t *testing.T, data []byte, ev *model.Event) {
	var d layers.DHCPv4
	if !safeDecodeDHCP(&d, udpPayload(data)) {
		t.Fatal("dhcp: event for a payload that is not DHCP")
	}
	dhcpOverload(&d) // as the parser: the options may be in file and sname
	code := dhcpMessageType(&d)
	// Gateway, DNS, domain and server are authoritative only in a server
	// reply: a client BOOTREQUEST claiming OFFER/ACK, or any client message,
	// must not inject them.
	if len(ev.Routers)+len(ev.Resolvers) > 0 || ev.NetDomain != "" || ev.DHCPServer != "" {
		if d.Operation != layers.DHCPOpReply || (code != 2 && code != 5) {
			t.Errorf("dhcp: infrastructure %v %v %q %q from op=%v type=%d", ev.Routers, ev.Resolvers, ev.NetDomain, ev.DHCPServer, d.Operation, code)
		}
	}
	for _, v := range append(append([]string{}, ev.Routers...), ev.Resolvers...) {
		if !isIPText(v, true) {
			t.Errorf("dhcp: %q is not an IPv4 address (options hold 4-byte addresses)", v)
		}
	}
	if ev.DHCPServer != "" && !isIPText(ev.DHCPServer, true) {
		t.Errorf("dhcp: DHCPServer %q is not IPv4", ev.DHCPServer)
	}
	// An address from yiaddr (the client has none of its own) comes only from
	// a server reply, and never from an OFFER the client may still decline.
	if ev.SrcIP != "" && !dhcpHostAddr(d.ClientIP) && (d.Operation != layers.DHCPOpReply || code == 2) {
		t.Errorf("dhcp: SrcIP %q from yiaddr of op=%v type=%d", ev.SrcIP, d.Operation, code)
	}
	if ev.SrcIP == "" && ev.SrcMAC == "" && len(ev.Routers)+len(ev.Resolvers) == 0 && ev.NetDomain == "" && ev.DHCPServer == "" {
		t.Errorf("dhcp: event without a MAC, an IP or infrastructure")
	}
	if n := len(strings.ReplaceAll(ev.SrcMAC, ":", "")); n > 32 {
		t.Errorf("dhcp: MAC %q is longer than the 16-byte chaddr", ev.SrcMAC)
	}
	// An event never comes from a frame the relay rule drops.
	if dhcpRelayDropped(&d, udpDstPort(data)) {
		t.Errorf("dhcp: event from a relayed message (giaddr %v)", d.RelayAgentIP)
	}
}
func propBrowser(t *testing.T, data []byte, ev *model.Event) {
	p := udpPayload(data)
	if len(p) < 15 || p[0] < 0x10 || p[0] > 0x12 {
		t.Fatalf("browser: event for a non-datagram payload (%d bytes)", len(p))
	}
	if !netbiosName(ev.Hostname) {
		t.Errorf("browser: Hostname = %q is not a NetBIOS name", ev.Hostname)
	}
	// The announced domain is a NetBIOS name or the 16-byte ServerName field.
	if len(ev.Domain) > 16 {
		t.Errorf("browser: Domain = %q is longer than the 16-byte field", ev.Domain)
	}
	// Outside a DomainAnnouncement the domain is the destination NetBIOS name,
	// and only when that names a group or domain: <1b>-<1e>, or <00> for a
	// group/broadcast datagram.
	if ev.Domain != "" && !strings.HasPrefix(ev.Summary, "browser domain-announce") {
		if len(p) < 14+34 {
			t.Errorf("browser: Domain = %q from a %d-byte datagram with no destination name", ev.Domain, len(p))
			return
		}
		dn, suf, ok := decodeNBName(p[14+34:])
		group := suf >= 0x1b && suf <= 0x1e || suf == 0x00 && (p[0] == 0x11 || p[0] == 0x12)
		if !ok || dn != ev.Domain || !group {
			t.Errorf("browser: Domain = %q from destination %q<%02x> of datagram type %#x", ev.Domain, dn, suf, p[0])
		}
	}
	switch ev.Role {
	case "", "dc", "server", "workstation":
	default:
		t.Errorf("browser: Role = %q", ev.Role)
	}
	// Any Browser OS hint names a Windows version (non-Windows announcers get none).
	if ev.OSHint != "" && !strings.HasPrefix(ev.OSHint, "Windows") {
		t.Errorf("browser: OSHint = %q is not a Windows version", ev.OSHint)
	}
	if !strings.HasPrefix(ev.Summary, "browser") {
		t.Errorf("browser: Summary = %q", ev.Summary)
	}
}

func propSSDP(t *testing.T, data []byte, ev *model.Event) {
	payload := string(udpPayload(data))
	var want string
	switch {
	case strings.HasPrefix(payload, "NOTIFY"):
		want = "ssdp notify"
	case strings.HasPrefix(payload, "HTTP/"):
		want = "ssdp response"
	case strings.HasPrefix(payload, "M-SEARCH"):
		want = "ssdp m-search"
		// An M-SEARCH request's ST is what the sender looks for, not offers.
		if ev.Service != "" {
			t.Errorf("ssdp: an M-SEARCH is recorded as service %q", ev.Service)
		}
	default:
		t.Fatalf("ssdp: event for payload %q", payload)
	}
	if !strings.HasPrefix(ev.Summary, want) {
		t.Errorf("ssdp: Summary = %q, want prefix %q", ev.Summary, want)
	}
	switch ev.Service {
	case "", "dlna-mediaserver", "dlna-renderer", "igd-router", "printer", "upnp":
	default:
		t.Errorf("ssdp: Service = %q", ev.Service)
	}
}

func propWSD(t *testing.T, data []byte, ev *model.Event) {
	if !strings.Contains(strings.ToLower(string(udpPayload(data))), "envelope") {
		t.Error("wsd: event for a payload without a SOAP envelope")
	}
	if !strings.HasPrefix(ev.Summary, "wsd") {
		t.Errorf("wsd: Summary = %q", ev.Summary)
	}
	switch ev.Service {
	case "", "printer", "scanner", "camera", "wsd-computer", "wsd-device":
	default:
		t.Errorf("wsd: Service = %q", ev.Service)
	}
}

func propLLDP(t *testing.T, data []byte, ev *model.Event) {
	// The management address is MgmtIP, never SrcIP.
	if ev.SrcIP != "" {
		t.Errorf("lldp: SrcIP = %q (management address belongs in MgmtIP)", ev.SrcIP)
	}
	if !strings.HasPrefix(ev.Summary, "lldp") {
		t.Errorf("lldp: Summary = %q", ev.Summary)
	}
	switch ev.Role {
	case "", "network-device", "wifi-ap", "phone", "workstation":
	default:
		t.Errorf("lldp: Role = %q", ev.Role)
	}
	if ev.SrcMAC == "" && ev.MgmtIP == "" && ev.Hostname == "" {
		t.Error("lldp: event with no identity")
	}
}

func propCDP(t *testing.T, data []byte, ev *model.Event) {
	if ev.SrcIP != "" {
		t.Errorf("cdp: SrcIP = %q (management address belongs in MgmtIP)", ev.SrcIP)
	}
	if ev.MgmtIP != "" && !isIPText(ev.MgmtIP, true) {
		t.Errorf("cdp: MgmtIP = %q is not IPv4", ev.MgmtIP)
	}
	if !strings.HasPrefix(ev.Summary, "cdp") {
		t.Errorf("cdp: Summary = %q", ev.Summary)
	}
	if ev.Device != strings.TrimSpace(ev.Device) {
		t.Errorf("cdp: Device = %q is untrimmed", ev.Device)
	}
	switch ev.Role {
	case "", "network-device", "phone", "workstation":
	default:
		t.Errorf("cdp: Role = %q", ev.Role)
	}
}

func checkFHRP(t *testing.T, name string, data []byte, ev *model.Event) {
	t.Helper()
	if ev.Role != "network-device" || len(ev.Routers) == 0 {
		t.Fatalf("%s: Role %q Routers %v", name, ev.Role, ev.Routers)
	}
	for _, r := range ev.Routers {
		if !isIPText(r, true) || r == "0.0.0.0" {
			t.Errorf("%s: router %q is not a usable virtual IPv4", name, r)
		}
	}
	if !strings.HasPrefix(ev.Summary, name) {
		t.Errorf("%s: Summary = %q", name, ev.Summary)
	}
	if _, virtual := fingerprint.FHRPVirtual(ev.SrcMAC); virtual {
		if ev.SrcIP != ev.Routers[0] {
			t.Errorf("%s: virtual-MAC hello attributed to %q, want the virtual IP %q", name, ev.SrcIP, ev.Routers[0])
		}
		// The real source address is not kept anywhere, summary included.
		real, _ := ipSrcAndTTL(data)
		for _, w := range strings.FieldsFunc(ev.Summary, func(r rune) bool {
			return !(r >= '0' && r <= '9' || r == '.' || r == ':' || r >= 'a' && r <= 'f')
		}) {
			if real != "" && w == real && real != ev.Routers[0] {
				t.Errorf("%s: Summary %q leaks the real source %q", name, ev.Summary, real)
			}
		}
	}
}
func propHSRP(t *testing.T, data []byte, ev *model.Event) {
	checkFHRP(t, "hsrp", data, ev)
	// HSRPv1 is a fixed PDU of at least 20 bytes: version 0, the virtual IP
	// in its last four bytes.
	p := udpPayload(data)
	if len(ev.Routers) != 1 || len(p) < 20 || p[0] != 0 || net.IP(p[16:20]).String() != ev.Routers[0] {
		t.Errorf("hsrp: Routers %v do not match the PDU's virtual IP", ev.Routers)
	}
}

func propVRRP(t *testing.T, data []byte, ev *model.Event) {
	checkFHRP(t, "vrrp", data, ev)
	// Only IPv4 VRRP is parsed.
	if !decodeFrameHas(data, layers.LayerTypeIPv4) || (ev.SrcIP != "" && !isIPText(ev.SrcIP, true)) {
		t.Errorf("vrrp: event for a non-IPv4 advertisement (SrcIP %q)", ev.SrcIP)
	}
}

func decodeFrameHas(data []byte, lt gopacket.LayerType) bool {
	return decodeFrame(data).Layer(lt) != nil
}

func propSTP(t *testing.T, data []byte, ev *model.Event) {
	m := stpRootRe.FindStringSubmatch(ev.STPRoot)
	if m == nil {
		t.Fatalf("stp: STPRoot = %q", ev.STPRoot)
	}
	if m[1] == "00:00:00:00:00:00" {
		t.Errorf("stp: all-zero root bridge reported")
	}
	if !strings.HasPrefix(ev.Summary, "stp") || ev.Role != "network-device" || ev.SrcIP != "" {
		t.Errorf("stp: Summary %q Role %q SrcIP %q", ev.Summary, ev.Role, ev.SrcIP)
	}
}

func propOSPF(t *testing.T, data []byte, ev *model.Event) {
	b := ipv4Payload(data)
	if len(b) < 24 || b[0] != 2 || b[1] != 1 {
		t.Fatalf("ospf: event for a non-Hello payload (%d bytes)", len(b))
	}
	src, _ := ipSrcAndTTL(data)
	if ev.SrcIP != src {
		t.Errorf("ospf: SrcIP = %q, packet source %q", ev.SrcIP, src)
	}
	// The label the report turns into a finding: area is a canonical IPv4.
	m := ospfSvcRe.FindStringSubmatch(ev.Service)
	if m == nil || net.ParseIP(m[1]).To4() == nil || net.ParseIP(m[1]).String() != m[1] {
		t.Errorf("ospf: Service = %q", ev.Service)
	}
	if !strings.HasPrefix(ev.Summary, "ospf") {
		t.Errorf("ospf: Summary = %q", ev.Summary)
	}
	// Only the authentication TYPE is recorded, never the 8 key bytes.
	checkNoSecret(t, "ospf", ev, b[16:24])
	// RFC 2328 A.3.1: Authentication is b[16:24] of the OSPF header (a cleartext
	// key for AuType 1, key ID/length/sequence for AuType 2). The differential
	// check subsumes the text one (any copy, printable or not, changes the
	// event); the text check stays as a cheap second view.
	if off := layerEnd(data, layers.LayerTypeIPv4); off >= 0 {
		checkSecretIgnored(t, "ospf", OSPF{}, data, ev, off+16, off+24)
	}
}

func propEIGRP(t *testing.T, data []byte, ev *model.Event) {
	b := ipv4Payload(data)
	if len(b) < 20 || b[0] != 2 || b[1] != 5 {
		t.Fatalf("eigrp: event for a non-Hello payload (%d bytes)", len(b))
	}
	src, _ := ipSrcAndTTL(data)
	if ev.SrcIP != src {
		t.Errorf("eigrp: SrcIP = %q, packet source %q", ev.SrcIP, src)
	}
	m := eigrpSvcRe.FindStringSubmatch(ev.Service)
	noTLV := len(b) < 24 || int(b[22])<<8|int(b[23]) < 4 || 20+(int(b[22])<<8|int(b[23])) > len(b)
	if ev.Service == "" && noTLV && !bytes.Equal(b[12:16], make([]byte, 4)) {
		// An ACK, no TLV, carries no auth mode (RFC 7868 section 6).
	} else if m == nil {
		t.Errorf("eigrp: Service = %q", ev.Service)
	} else if asn, err := strconv.ParseUint(m[1], 10, 16); err != nil || strconv.FormatUint(asn, 10) != m[1] {
		t.Errorf("eigrp: Service = %q has a non-canonical AS", ev.Service)
	}
	if !strings.HasPrefix(ev.Summary, "eigrp") {
		t.Errorf("eigrp: Summary = %q", ev.Summary)
	}
	// The TLVs carry the key ID and digest, which must never be retained.
	checkNoSecret(t, "eigrp", ev, b[20:])
	// Authentication TLV (type 0x0002, length includes the 4-byte header): the
	// first two value bytes are the auth type the parser reads; the rest (key
	// ID, sequence, digest) is secret. The TLV walk follows the wire format.
	if base := layerEnd(data, layers.LayerTypeIPv4); base >= 0 {
		for i := 20; i+4 <= len(b); {
			typ := int(b[i])<<8 | int(b[i+1])
			n := int(b[i+2])<<8 | int(b[i+3])
			if n < 4 || i+n > len(b) {
				break
			}
			if typ == 0x0002 && n > 6 {
				checkSecretIgnored(t, "eigrp", EIGRP{}, data, ev, base+i+6, base+i+n)
			}
			i += n
		}
	}
}

func propMNDP(t *testing.T, data []byte, ev *model.Event) {
	// An announcement leaks at least one identifying field; a bare 4-byte
	// request is a query.
	if ev.Hostname == "" && ev.Device == "" && ev.OSHint == "" {
		t.Error("mndp: announcement with no identity")
	}
	if p := udpPayload(data); len(p) == 4 {
		t.Error("mndp: event for a bare 4-byte request")
	}
	if ev.OSHint != "" && !strings.HasPrefix(ev.OSHint, "RouterOS ") {
		t.Errorf("mndp: OSHint = %q", ev.OSHint)
	}
	// The service label is the version's first token; no version, no label.
	if ev.Service != "" && (ev.OSHint == "" || !strings.HasPrefix(ev.Service, "routeros-")) {
		t.Errorf("mndp: Service = %q with OSHint %q", ev.Service, ev.OSHint)
	}
	if !strings.HasPrefix(ev.Summary, "mndp") || ev.Role != "network-device" {
		t.Errorf("mndp: Summary %q Role %q", ev.Summary, ev.Role)
	}
}

func propRIP(t *testing.T, data []byte, ev *model.Event) {
	p := udpPayload(data)
	if len(p) < 4 || p[0] != 2 || (p[1] != 1 && p[1] != 2) {
		t.Fatalf("rip: event for a non-response payload % x", p[:min(4, len(p))])
	}
	ver := int(p[1])
	m := ripSvcRe.FindStringSubmatch(ev.Service)
	if m == nil || m[1] != strconv.Itoa(ver) {
		t.Fatalf("rip: Service = %q for a v%d response", ev.Service, ver)
	}
	// Only v2 carries an authentication entry.
	if ver == 1 && m[2] != "none" {
		t.Errorf("rip: v1 response with auth %q", m[2])
	}
	// At most 25 entries per packet; the prefixes are distinct, sorted by
	// address then length, and never the default route (reported apart).
	if len(ev.Routes) > 25 {
		t.Errorf("rip: %d routes from one packet (maximum 25)", len(ev.Routes))
	}
	type key struct {
		addr uint32
		plen int
	}
	var prev *key
	for _, r := range ev.Routes {
		ip, n, err := net.ParseCIDR(r)
		if err != nil {
			t.Errorf("rip: route %q", r)
			continue
		}
		ones, _ := n.Mask.Size()
		k := key{uint32(ip.To4()[0])<<24 | uint32(ip.To4()[1])<<16 | uint32(ip.To4()[2])<<8 | uint32(ip.To4()[3]), ones}
		if prev != nil && (k.addr < prev.addr || (k.addr == prev.addr && k.plen <= prev.plen)) {
			t.Errorf("rip: routes %v are not strictly sorted/unique", ev.Routes)
			break
		}
		prev = &k
	}
	if !strings.HasPrefix(ev.Summary, "rip") {
		t.Errorf("rip: Summary = %q", ev.Summary)
	}
	// A v2 simple-auth entry carries a cleartext password: never retained.
	checkNoSecret(t, "rip", ev, p[4:])
	// RFC 2453 5.1: an authentication entry (AFI 0xFFFF) is the first entry of
	// a v2 packet; its type is e[2:4] and the parser reads nothing past it.
	// Type 2 (RFC 2453): 16-byte cleartext password at e[4:20]. Type 3 (RFC
	// 2082): e[4:6] is the offset of the trailer, a 0xFFFF entry whose bytes
	// [4:20] are the keyed-MD5 digest. Only the 16-byte RFC 2082 digest is
	// covered: an RFC 4822 HMAC-SHA trailer (4+L bytes, L up to 64) runs past
	// it into what the parser would walk as further entries.
	if base := layerEnd(data, layers.LayerTypeUDP); base >= 0 && ver == 2 && len(p) >= 24 && p[4] == 0xff && p[5] == 0xff {
		switch int(p[6])<<8 | int(p[7]) {
		case 2:
			checkSecretIgnored(t, "rip", RIP{}, data, ev, base+8, base+24)
		case 3:
			// Only a trailer that sits on an entry boundary after the auth
			// entry and is itself an AFI 0xFFFF entry is a skipped entry.
			if off := int(p[8])<<8 | int(p[9]); off >= 24 && off%20 == 4 && off+20 <= len(p) && p[off] == 0xff && p[off+1] == 0xff {
				checkSecretIgnored(t, "rip", RIP{}, data, ev, base+off+4, base+off+20)
			}
		}
	}
}

// ndpMessage returns the IPv6 header and the ICMPv6 message of data as the
// NDP parser reads them, or ok=false.
func ndpMessage(data []byte) (ip6 *layers.IPv6, msg []byte, ok bool) {
	return icmp6Message(decodeFrame(data))
}

func propNDP(t *testing.T, data []byte, ev *model.Event) {
	ip6, msg, ok := ndpMessage(data)
	if !ok || ip6.HopLimit != 255 || msg[1] != 0 || msg[0] < 133 || msg[0] > 137 {
		t.Fatalf("ndp: event for a frame that is no NDP message (ok=%v)", ok)
	}
	typ, body := msg[0], msg[4:]
	isV6 := func(v string) bool { return strings.Contains(v, ":") && net.ParseIP(v) != nil }
	if ev.SrcIP != "" && !isV6(ev.SrcIP) {
		t.Errorf("ndp: SrcIP = %q is not an IPv6 address", ev.SrcIP)
	}
	if ev.WantedIP != "" {
		if typ != 135 || !isV6(ev.WantedIP) || ev.WantedIP == ev.SrcIP {
			t.Errorf("ndp: WantedIP %q from a type-%d message (SrcIP %q)", ev.WantedIP, typ, ev.SrcIP)
		}
	}
	if !strings.HasPrefix(ev.Summary, "ndp ") {
		t.Errorf("ndp: Summary = %q", ev.Summary)
	}
	if ev.Role != "" && ev.Role != "network-device" {
		t.Errorf("ndp: Role = %q", ev.Role)
	}
	// The sender's MAC is the Ethernet source.
	if eth := decodeFrame(data).Layer(layers.LayerTypeEthernet); eth == nil || ev.SrcMAC != eth.(*layers.Ethernet).SrcMAC.String() {
		t.Errorf("ndp: SrcMAC = %q is not the Ethernet source", ev.SrcMAC)
	}
	// Only a Router Advertisement carries network-wide facts.
	if typ != 134 && (len(ev.Routers) > 0 || len(ev.Prefixes) > 0 || len(ev.Resolvers) > 0 || ev.NetDomain != "" || ev.Service != "") {
		t.Errorf("ndp: type %d carries router advertisement facts: %+v", typ, ev)
	}
	// An unspecified source (RS, DAD) is no host; any other event from it is
	// about a target address only in DAD.
	if ip6.SrcIP.IsUnspecified() && typ != 135 && ev.SrcIP != "" {
		t.Errorf("ndp: type %d from :: attributed to %q", typ, ev.SrcIP)
	}
	switch typ {
	case 134:
		if len(body) < 12 {
			t.Fatalf("ndp: RA event for a %d-byte body", len(body))
		}
		if ev.Role != "network-device" || ev.SrcIP != ip6.SrcIP.String() {
			t.Errorf("ndp: RA Role %q SrcIP %q, want the sender as a network device", ev.Role, ev.SrcIP)
		}
		want := "ndp-ra"
		if body[1]&0x80 != 0 {
			want += "/managed"
		}
		if body[1]&0x40 != 0 {
			want += "/other"
		}
		if ev.Service != want {
			t.Errorf("ndp: RA Service = %q, want %q", ev.Service, want)
		}
		// A router (lifetime > 0) is only ever the IPv6 source.
		if lifetime := int(body[2])<<8 | int(body[3]); lifetime > 0 {
			if !reflect.DeepEqual(ev.Routers, []string{ip6.SrcIP.String()}) {
				t.Errorf("ndp: RA lifetime %d, Routers = %v, want the IPv6 source", lifetime, ev.Routers)
			}
		} else if len(ev.Routers) != 0 {
			t.Errorf("ndp: RA lifetime 0 names routers %v", ev.Routers)
		}
		if len(ev.Prefixes) > 16 || len(ev.Resolvers) > 8 {
			t.Errorf("ndp: %d prefixes, %d resolvers (maximum 16 and 8)", len(ev.Prefixes), len(ev.Resolvers))
		}
		seen := map[string]bool{}
		for _, p := range ev.Prefixes {
			ip, n, err := net.ParseCIDR(p)
			ones, _ := n.Mask.Size()
			if err != nil || !strings.Contains(p, ":") || ip.Equal(net.IPv6zero) && ones == 0 || !ip.Equal(n.IP) || n.String() != p || ones < 1 || seen[p] {
				t.Errorf("ndp: prefix %q is not a distinct canonical IPv6 prefix of length 1..128", p)
			}
			seen[p] = true
		}
		for _, r := range ev.Resolvers {
			if !isV6(r) {
				t.Errorf("ndp: resolver %q is not an IPv6 address", r)
			}
		}
		if len(ev.NetDomain) > 255 || ev.NetDomain != strings.TrimSpace(ev.NetDomain) {
			t.Errorf("ndp: NetDomain = %q", ev.NetDomain)
		}
		for _, c := range []byte(ev.NetDomain) {
			if c < 0x20 || c > 0x7e {
				t.Errorf("ndp: NetDomain = %q holds a non-printable byte", ev.NetDomain)
				break
			}
		}
	case 136:
		// The advertised target only becomes the host when the sender is that
		// host; otherwise the host is the IPv6 source.
		if ev.SrcIP != ip6.SrcIP.String() && (len(body) < 20 || ev.SrcIP != net.IP(body[4:20]).String()) {
			t.Errorf("ndp: NA SrcIP = %q is neither the source nor the target", ev.SrcIP)
		}
		if (body[0]&0x80 != 0) != (ev.Role == "network-device") {
			t.Errorf("ndp: NA flags %#02x with Role %q", body[0], ev.Role)
		}
	case 137:
		if ev.Role != "network-device" || ev.SrcIP != ip6.SrcIP.String() {
			t.Errorf("ndp: Redirect Role %q SrcIP %q", ev.Role, ev.SrcIP)
		}
	default:
		if ev.Role != "" {
			t.Errorf("ndp: type %d has Role %q", typ, ev.Role)
		}
	}
}

func propDTP(t *testing.T, data []byte, ev *model.Event) {
	m := dtpLabelRe.FindStringSubmatch(ev.Service)
	if m == nil {
		t.Fatalf("dtp: Service = %q", ev.Service)
	}
	if !strings.HasPrefix(ev.Summary, "dtp") {
		t.Errorf("dtp: Summary = %q", ev.Summary)
	}
	// The VTP domain copied into the summary is capped at 64 bytes: the whole
	// summary is the fixed text, that domain and a "type 0xNN" tail.
	if limit := len("dtp, mode nonegotiate, access") + len(", vtp domain ") + 64 + len(", type 0x00"); len(ev.Summary) > limit {
		t.Errorf("dtp: %d-byte Summary exceeds the %d bytes the domain cap allows", len(ev.Summary), limit)
	}
	if ev.SrcIP != "" || ev.Role != "network-device" {
		t.Errorf("dtp: SrcIP %q Role %q", ev.SrcIP, ev.Role)
	}
}

func propVTP(t *testing.T, data []byte, ev *model.Event) {
	m := vtpSvcRe.FindStringSubmatch(ev.Service)
	if m == nil || !strings.HasPrefix(ev.Summary, "vtp v") {
		t.Fatalf("vtp: Service %q Summary %q", ev.Service, ev.Summary)
	}
	if ev.SrcIP != "" || ev.Role != "network-device" {
		t.Errorf("vtp: SrcIP %q Role %q", ev.SrcIP, ev.Role)
	}
	// VLAN IDs are 1..4094, distinct and sorted; a Subset has at most 1024
	// entries to walk.
	if len(ev.VLANs) > 1024 {
		t.Errorf("vtp: %d VLANs from one subset", len(ev.VLANs))
	}
	for i, v := range ev.VLANs {
		if v < 1 || v > 4094 || (i > 0 && v <= ev.VLANs[i-1]) {
			t.Errorf("vtp: VLANs %v are not distinct, sorted IDs in 1..4094", ev.VLANs)
			break
		}
	}
	// The v1/v2 Summary's 16-byte MD5 digest (payload offsets 56..72, after the
	// 12-byte update timestamp) is never read or copied. The differential
	// check is exact; comparing text would flag digest bytes that coincide with
	// text the parser writes from the header (the domain, or the fixed summary
	// text next to it).
	if l := decodeFrame(data).Layer(layers.LayerTypeSNAP); l != nil {
		if p := l.(*layers.SNAP).Payload; len(p) >= 72 && p[1] == 1 && p[0] != 3 {
			if base := layerEnd(data, layers.LayerTypeSNAP); base >= 0 {
				checkSecretIgnored(t, "vtp", VTP{}, data, ev, base+56, base+72)
			}
		}
	}
	// A v3 Summary/Subset is not decoded: a minimal event only.
	if m[1] == "3" && (len(ev.VLANs) > 0 || ev.VTPDomain != "" || ev.VTPUpdater != "") {
		t.Errorf("vtp: v3 event decodes fields: %+v", ev)
	}
	// The domain line is "<name> (revision N)" with a printable-ASCII name of
	// at most 32 bytes; the updater is only reported as part of it.
	if ev.VTPDomain == "" {
		if ev.VTPUpdater != "" {
			t.Errorf("vtp: updater %q without a domain", ev.VTPUpdater)
		}
		return
	}
	d := vtpDomainRe.FindStringSubmatch(ev.VTPDomain)
	if d == nil || d[1] == "" || len(d[1]) > 32 {
		t.Errorf("vtp: VTPDomain = %q", ev.VTPDomain)
	}
}

// leakyParser is a deliberately broken parser: it copies data[lo:hi) into the
// Summary, like a parser that retained an authentication key or digest.
type leakyParser struct {
	lo, hi int
	leak   bool
}

func (leakyParser) Protocol() model.Protocol { return model.ProtoOSPF }

func (p leakyParser) Parse(f sensor.Frame) (*model.Event, bool) {
	if len(f.Data) < p.hi {
		return nil, false
	}
	s := "frame"
	if p.leak {
		s += " " + string(f.Data[p.lo:p.hi])
	}
	return &model.Event{Timestamp: f.Time, Protocol: model.ProtoOSPF, Iface: f.Iface, Summary: s}, true
}

// TestSecretOracleCatchesLeak shows that the differential oracle flags a
// parser that retains the secret region (even a non-printable one), accepts one
// that ignores it, and reports a rejected variant and a bad region.
func TestSecretOracleCatchesLeak(t *testing.T) {
	data := []byte("0123456789abcdef\x01\x02\x03\x04\x05\x06\x07\x08tail")
	lo, hi := 16, 24
	for _, leak := range []bool{true, false} {
		p := leakyParser{lo: lo, hi: hi, leak: leak}
		ev, ok := p.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: data})
		if !ok {
			t.Fatal("the fake parser rejected its own frame")
		}
		err := secretDependence("fake", p, data, ev, lo, hi)
		if leak && err == nil {
			t.Error("the oracle missed a parser that copies the secret bytes into the event")
		}
		if !leak && err != nil {
			t.Errorf("the oracle flagged a parser that ignores the secret bytes: %v", err)
		}
	}
	if err := secretDependence("fake", leakyParser{}, data, &model.Event{}, 20, len(data)+1); err == nil {
		t.Error("a region outside the frame was accepted")
	}
	// A parser that rejects the variants is also a dependence.
	picky := leakyParser{hi: len(data) + 1}
	if err := secretDependence("fake", picky, data, &model.Event{}, lo, hi); err == nil {
		t.Error("a rejected variant was not reported")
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
		checkParse(t, c, data)
	})
}

// TestSeedFramesParse proves every seed frame is realistic: its own parser
// accepts it (Parse returns ok == true) with an event that meets the
// protocol's invariants.
func TestSeedFramesParse(t *testing.T) {
	for _, c := range fuzzCases(t) {
		for i, s := range c.seeds {
			if !checkParse(t, c, s) {
				t.Errorf("%s seed #%d not parsed", c.name, i)
			}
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
func FuzzNDP(f *testing.F)     { fuzzOne(f, "ndp") }
func FuzzDHCPv6(f *testing.F)  { fuzzOne(f, "dhcpv6") }
func FuzzRIPng(f *testing.F)   { fuzzOne(f, "ripng") }
func FuzzMLD(f *testing.F)     { fuzzOne(f, "mld") }

// propDHCPv6 holds what every DHCPv6 event guarantees: it comes from a
// client or a server message on the right ports; network facts only from a
// server's Advertise or Reply; identity only from a client; and nothing is
// derived from a DUID or an assigned address.
func propDHCPv6(t *testing.T, data []byte, ev *model.Event) {
	ip6, sport, dport, msg, ok := udp6(decodeFrame(data))
	if !ok || len(msg) < 4 {
		t.Fatalf("dhcpv6: event for a frame that is no DHCPv6 message (ok=%v)", ok)
	}
	fromClient := sport == 546 && dport == 547
	if !fromClient && !(sport == 547 && dport == 546) {
		t.Fatalf("dhcpv6: event for ports %d to %d", sport, dport)
	}
	typ := msg[0]
	if fromClient != dhcp6FromClient(typ) || !fromClient && !dhcp6FromServer(typ) {
		t.Errorf("dhcpv6: message type %d on ports %d to %d", typ, sport, dport)
	}
	if ip6.SrcIP.IsMulticast() || ip6.SrcIP.IsUnspecified() || ip6.SrcIP.IsLoopback() || ip6.SrcIP.To4() != nil {
		t.Errorf("dhcpv6: event from source %v", ip6.SrcIP)
	}
	if ev.SrcIP != ip6.SrcIP.String() || !strings.Contains(ev.SrcIP, ":") {
		t.Errorf("dhcpv6: SrcIP = %q, want the IPv6 source %v", ev.SrcIP, ip6.SrcIP)
	}
	if eth := decodeFrame(data).Layer(layers.LayerTypeEthernet); eth == nil || ev.SrcMAC != eth.(*layers.Ethernet).SrcMAC.String() {
		t.Errorf("dhcpv6: SrcMAC = %q is not the Ethernet source", ev.SrcMAC)
	}
	if ev.Role != "" || ev.TTL != 0 || len(ev.Routers) > 0 || len(ev.Prefixes) > 0 || ev.WantedIP != "" {
		t.Errorf("dhcpv6: event sets role, TTL or routing facts: %+v", ev)
	}
	// The Summary is a fixed name and a hex DUID: no address and no colon for
	// the sensor's scrubber to read as one.
	if !strings.HasPrefix(ev.Summary, "dhcpv6 ") || strings.ContainsAny(ev.Summary, ":.") {
		t.Errorf("dhcpv6: Summary = %q", ev.Summary)
	}
	printable := func(field, v string, max int) {
		if len(v) > max || v != strings.TrimSpace(v) {
			t.Errorf("dhcpv6: %s = %q (maximum %d bytes, trimmed)", field, v, max)
		}
		for _, c := range []byte(v) {
			if c < 0x20 || c > 0x7e {
				t.Errorf("dhcpv6: %s = %q holds a non-printable byte", field, v)
				break
			}
		}
	}
	printable("Hostname", ev.Hostname, 255)
	printable("OSHint", ev.OSHint, 64)
	printable("NetDomain", ev.NetDomain, 255)
	if strings.ContainsAny(ev.Hostname, " ") || strings.HasPrefix(ev.Hostname, ".") || strings.HasSuffix(ev.Hostname, ".") || strings.Contains(ev.Hostname, "..") {
		t.Errorf("dhcpv6: Hostname = %q is not a dotted list of labels", ev.Hostname)
	}
	if ev.Domain != "" || ev.DHCPServer != "" {
		t.Errorf("dhcpv6: sets Domain %q or DHCPServer %q", ev.Domain, ev.DHCPServer)
	}
	if fromClient {
		if len(ev.Resolvers) > 0 || ev.NetDomain != "" || ev.Service != "" {
			t.Errorf("dhcpv6: a client message sets network facts: %+v", ev)
		}
		return
	}
	if ev.Hostname != "" || ev.OSHint != "" {
		t.Errorf("dhcpv6: a server message sets client identity: %+v", ev)
	}
	if typ == 10 {
		if ev.Service != "" || len(ev.Resolvers) > 0 || ev.NetDomain != "" {
			t.Errorf("dhcpv6: a Reconfigure sets more than the summary: %+v", ev)
		}
		return
	}
	if ev.Service != "dhcpv6-server-or-relay" {
		t.Errorf("dhcpv6: server Service %q, want dhcpv6-server-or-relay", ev.Service)
	}
	if len(ev.Resolvers) > 8 {
		t.Errorf("dhcpv6: %d resolvers (maximum 8)", len(ev.Resolvers))
	}
	for _, r := range ev.Resolvers {
		ip := net.ParseIP(r)
		if ip == nil || !strings.Contains(r, ":") || ip.IsMulticast() || ip.IsLoopback() || ip.IsUnspecified() || ip.To4() != nil {
			t.Errorf("dhcpv6: resolver %q is not a host IPv6 address", r)
		}
	}
}

// propRIPng holds what every RIPng event guarantees: it comes from a response
// sent from a link-local unicast address with hop limit 255, UDP 521 to 521;
// the routes are distinct canonical IPv6 prefixes, sorted by address then
// length, none of them the default, loopback, multicast, link-local or
// IPv4-mapped; and the event carries nothing else (no count in the Summary,
// since the sensor drops out-of-scope routes later).
func propRIPng(t *testing.T, data []byte, ev *model.Event) {
	ip6, sport, dport, p, ok := udp6(decodeFrame(data))
	if !ok || sport != 521 || dport != 521 || len(p) < 4 || p[0] != 2 || p[1] != 1 {
		t.Fatalf("ripng: event for a frame that is no RIPng response (ok=%v, ports %d to %d)", ok, sport, dport)
	}
	if ip6.HopLimit != 255 || !ip6.SrcIP.IsLinkLocalUnicast() {
		t.Errorf("ripng: event from %v with hop limit %d", ip6.SrcIP, ip6.HopLimit)
	}
	if ev.SrcIP != ip6.SrcIP.String() || !strings.Contains(ev.SrcIP, ":") {
		t.Errorf("ripng: SrcIP = %q, want the IPv6 source %v", ev.SrcIP, ip6.SrcIP)
	}
	if eth := decodeFrame(data).Layer(layers.LayerTypeEthernet); eth == nil || ev.SrcMAC != eth.(*layers.Ethernet).SrcMAC.String() {
		t.Errorf("ripng: SrcMAC = %q is not the Ethernet source", ev.SrcMAC)
	}
	if ev.Role != "network-device" || ev.Service != "ripng/auth-none" || ev.Summary != "ripng response" {
		t.Errorf("ripng: Role %q Service %q Summary %q", ev.Role, ev.Service, ev.Summary)
	}
	if len(ev.Routers) > 0 || len(ev.Prefixes) > 0 || len(ev.Resolvers) > 0 || ev.WantedIP != "" || ev.DHCPServer != "" {
		t.Errorf("ripng: event sets facts beyond its routes: %+v", ev)
	}
	if len(ev.Routes) > ripngMaxRTEs || len(ev.Routes) > (len(p)-4)/20 {
		t.Errorf("ripng: %d routes from %d entries (maximum %d)", len(ev.Routes), (len(p)-4)/20, ripngMaxRTEs)
	}
	var prev netip.Prefix
	for i, r := range ev.Routes {
		pf, err := netip.ParsePrefix(r)
		if err != nil || !pf.Addr().Is6() || pf.Addr().Is4In6() || pf.Masked() != pf || pf.String() != r ||
			pf.Bits() < 1 || pf.Addr().IsUnspecified() || pf.Addr().IsLoopback() || pf.Addr().IsMulticast() ||
			pf.Addr().IsLinkLocalUnicast() {
			t.Errorf("ripng: route %q is not a canonical routable IPv6 prefix", r)
			continue
		}
		if i > 0 && (pf.Addr().Less(prev.Addr()) || pf.Addr() == prev.Addr() && pf.Bits() <= prev.Bits()) {
			t.Errorf("ripng: routes %v are not strictly sorted/unique", ev.Routes)
			break
		}
		prev = pf
	}
}

// propMLD holds what every MLD event guarantees: it comes from one of the four
// MLD message types with code 0, hop limit 1, a link-local unicast source that
// is no IPv4-mapped address and a Router Alert (value 0) in the Hop-by-Hop
// header; the event names that sender and nothing else (no address of the
// message, no TTL); only a Query sets a role, and the Service is the fixed
// querier label or a sorted, distinct list of the well-known groups the
// message really holds.
func propMLD(t *testing.T, data []byte, ev *model.Event) {
	pkt := decodeFrame(data)
	ip6, msg, ok := icmp6Message(pkt)
	if !ok || msg[1] != 0 || (msg[0] != 130 && msg[0] != 131 && msg[0] != 132 && msg[0] != 143) {
		t.Fatalf("mld: event for a frame that is no MLD message (ok=%v)", ok)
	}
	typ := msg[0]
	if ip6.HopLimit != 1 || !ip6.SrcIP.IsLinkLocalUnicast() || ip6.SrcIP.To4() != nil {
		t.Errorf("mld: event from %v with hop limit %d", ip6.SrcIP, ip6.HopLimit)
	}
	alert := false
	if ip6.HopByHop != nil {
		for _, o := range ip6.HopByHop.Options {
			alert = alert || o.OptionType == 5 && bytes.Equal(o.OptionData, []byte{0, 0})
		}
	}
	if !alert {
		t.Error("mld: event for a message without a Router Alert (value 0)")
	}
	if ev.SrcIP != ip6.SrcIP.String() || !strings.Contains(ev.SrcIP, ":") {
		t.Errorf("mld: SrcIP = %q, want the IPv6 source %v", ev.SrcIP, ip6.SrcIP)
	}
	if eth := pkt.Layer(layers.LayerTypeEthernet); eth == nil || ev.SrcMAC != eth.(*layers.Ethernet).SrcMAC.String() {
		t.Errorf("mld: SrcMAC = %q is not the Ethernet source", ev.SrcMAC)
	}
	// Nothing but the sender and the fixed labels: no address read from the
	// message (group, sources), no TTL, no name.
	rest := *ev
	rest.Timestamp, rest.Protocol, rest.Iface = model.Event{}.Timestamp, "", ""
	rest.SrcIP, rest.SrcMAC, rest.Role, rest.Service, rest.Summary = "", "", "", "", ""
	if !reflect.DeepEqual(rest, model.Event{}) {
		t.Errorf("mld: event sets more than the sender, role, service and summary: %+v", ev)
	}
	switch typ {
	case 130:
		wantSummary := "mldv2 query"
		if len(msg) == 24 {
			wantSummary = "mldv1 query"
		}
		if ev.Role != "network-device" || ev.Service != "mld-querier" || ev.Summary != wantSummary {
			t.Errorf("mld: query Role %q Service %q Summary %q", ev.Role, ev.Service, ev.Summary)
		}
		return
	case 131:
		if ev.Summary != "mldv1 report" {
			t.Errorf("mld: Summary = %q", ev.Summary)
		}
	case 132:
		if ev.Summary != "mldv1 done" || ev.Service != "" {
			t.Errorf("mld: done Summary %q Service %q", ev.Summary, ev.Service)
		}
	case 143:
		if ev.Summary != "mldv2 report" {
			t.Errorf("mld: Summary = %q", ev.Summary)
		}
	}
	if ev.Role != "" {
		t.Errorf("mld: a non-query sets Role %q", ev.Role)
	}
	if ev.Service == "" {
		return
	}
	names, found := strings.CutPrefix(ev.Service, "mld-joined-")
	if !found {
		t.Fatalf("mld: Service = %q", ev.Service)
	}
	parts := strings.Split(names, "+")
	if len(parts) > len(mldGroups) || !sort.StringsAreSorted(parts) {
		t.Errorf("mld: Service %q is not a sorted list of groups", ev.Service)
	}
	for i, name := range parts {
		if i > 0 && parts[i-1] == name {
			t.Errorf("mld: Service %q repeats %q", ev.Service, name)
		}
		// Every name is a well-known group that the message really holds.
		held := false
		for g, n := range mldGroups {
			held = held || n == name && bytes.Contains(msg, g[:])
		}
		if !held {
			t.Errorf("mld: Service %q names %q, which the message does not hold", ev.Service, name)
		}
	}
}
