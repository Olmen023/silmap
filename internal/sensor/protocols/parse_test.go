package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

func serialize(tb testing.TB, ls ...gopacket.SerializableLayer) []byte {
	tb.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		tb.Fatalf("serialize: %v", err)
	}
	return buf.Bytes()
}

func TestARPParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPReply,
		SourceHwAddress:   []byte(srcMAC),
		SourceProtAddress: net.IP{10, 0, 0, 20}.To4(),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    net.IP{10, 0, 0, 1}.To4(),
	}
	data := serialize(t, eth, arp)

	ev, ok := ARP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("ARP frame not parsed")
	}
	if ev.SrcIP != "10.0.0.20" {
		t.Errorf("SrcIP = %q, want 10.0.0.20", ev.SrcIP)
	}
	if ev.SrcMAC != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("SrcMAC = %q, want aa:bb:cc:dd:ee:ff", ev.SrcMAC)
	}
}

// TestARPRejectsNonEthernetIPv4 checks an ARP frame whose header does not
// describe IPv4 over 6-byte MACs is ignored, while IEEE 802 hardware type
// ARP (accepted by Linux on Ethernet) still parses. With a protocol size other than 4 the
// sender "IP" decodes to a slice that is not an address ("<nil>" when empty),
// which must not become a host.
func TestARPRejectsNonEthernetIPv4(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	good := serialize(t,
		&layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(srcMAC), SourceProtAddress: net.IP{10, 0, 0, 20}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 1}.To4()})
	// The ARP header follows the 14-byte Ethernet header: hardware type (2),
	// protocol type (2), hardware size (1), protocol size (1).
	for name, edit := range map[string]func(b []byte){
		"protocol size 0": func(b []byte) { b[19] = 0 },
		"protocol not IP": func(b []byte) { b[16], b[17] = 0x30, 0x30 },
		"hardware size 8": func(b []byte) { b[18] = 8 },
	} {
		b := append([]byte(nil), good...)
		edit(b)
		if ev, ok := (ARP{}).Parse(sensor.Frame{Iface: "eth0", Data: b}); ok {
			t.Errorf("%s: parsed as %+v, want ignored", name, ev)
		}
	}
	ieee := append([]byte(nil), good...)
	ieee[14], ieee[15] = 0, 6
	if ev, ok := (ARP{}).Parse(sensor.Frame{Iface: "eth0", Data: ieee}); !ok || ev.SrcIP != "10.0.0.20" {
		t.Errorf("IEEE 802 hardware type: got %+v, %v; want parsed with SrcIP 10.0.0.20", ev, ok)
	}
}

// TestARPRequestTarget checks that an ARP request records the who-has target
// as a wanted IP (a candidate silent host), while a reply does not.
func TestARPRequestTarget(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	req := &layers.ARP{
		AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
		HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
		SourceHwAddress: []byte(srcMAC), SourceProtAddress: net.IP{10, 0, 0, 10}.To4(),
		DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 99}.To4(),
	}
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP}
	ev, ok := ARP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, req)})
	if !ok {
		t.Fatal("ARP request not parsed")
	}
	if ev.SrcIP != "10.0.0.10" {
		t.Errorf("SrcIP = %q, want 10.0.0.10 (the sender)", ev.SrcIP)
	}
	if ev.WantedIP != "10.0.0.99" {
		t.Errorf("WantedIP = %q, want 10.0.0.99 (the who-has target)", ev.WantedIP)
	}

	// A reply has no who-has target.
	req.Operation = layers.ARPReply
	ev2, _ := ARP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, req)})
	if ev2.WantedIP != "" {
		t.Errorf("reply WantedIP = %q, want empty", ev2.WantedIP)
	}

	// A gratuitous ARP request (target == sender) is an announcement, not a
	// who-has: the sender still registers as a host, but names no wanted IP —
	// otherwise a host's own address would look like a silent-host candidate.
	grat := &layers.ARP{
		AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
		HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
		SourceHwAddress: []byte(srcMAC), SourceProtAddress: net.IP{10, 0, 0, 10}.To4(),
		DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 10}.To4(),
	}
	ev3, ok := ARP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, grat)})
	if !ok || ev3.SrcIP != "10.0.0.10" {
		t.Fatalf("gratuitous ARP = %+v, want it parsed with SrcIP 10.0.0.10", ev3)
	}
	if ev3.WantedIP != "" {
		t.Errorf("gratuitous ARP WantedIP = %q, want empty (announcement, not a query)", ev3.WantedIP)
	}
}

func TestMDNSParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:66")
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      255,
		SrcIP:    net.IP{10, 0, 0, 50},
		DstIP:    net.IP{224, 0, 0, 251},
		Protocol: layers.IPProtocolUDP,
	}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("checksum setup: %v", err)
	}
	dns := &layers.DNS{
		QR: true,
		Answers: []layers.DNSResourceRecord{{
			Name:  []byte("mac-mini.local"),
			Type:  layers.DNSTypeA,
			Class: layers.DNSClassIN,
			TTL:   120,
			IP:    net.IP{10, 0, 0, 50}.To4(),
		}},
	}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("mDNS frame not parsed")
	}
	if ev.Hostname != "mac-mini.local" {
		t.Errorf("Hostname = %q, want mac-mini.local", ev.Hostname)
	}
	if ev.SrcIP != "10.0.0.50" {
		t.Errorf("SrcIP = %q, want 10.0.0.50", ev.SrcIP)
	}
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (mDNS TTL is protocol-fixed, not an OS signal)", ev.TTL)
	}
}

// TestMDNSQueryNotAttributed checks that an mDNS browse query records the live
// host but attributes neither the queried hostname nor the browsed service to
// it — otherwise every host that browses the network would be mislabeled.
func TestMDNSQueryNotAttributed(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:77")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 51}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("checksum setup: %v", err)
	}
	// QR=false: a browse query for AFP servers.
	dns := &layers.DNS{QR: false, Questions: []layers.DNSQuestion{
		{Name: []byte("_afpovertcp._tcp.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN},
	}}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("mDNS query not parsed")
	}
	if ev.SrcIP != "10.0.0.51" {
		t.Errorf("SrcIP = %q, want 10.0.0.51 (the browsing host is still live)", ev.SrcIP)
	}
	if ev.Hostname != "" {
		t.Errorf("Hostname = %q, want empty (a browsed name is not the querier's)", ev.Hostname)
	}
	if ev.Service != "" {
		t.Errorf("Service = %q, want empty (a browsed service is not offered)", ev.Service)
	}
	if ev.Query != "" {
		t.Errorf("Query = %q, want empty (a service browse is not a name lookup)", ev.Query)
	}
}

// TestMDNSNameQuery checks that an A-record query for a specific .local host is
// recorded as a name lookup (an mDNS-spoofing / poisoning candidate).
func TestMDNSNameQuery(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:78")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 53}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("checksum setup: %v", err)
	}
	dns := &layers.DNS{QR: false, Questions: []layers.DNSQuestion{
		{Name: []byte("printer.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN},
	}}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("mDNS name query not parsed")
	}
	if ev.Query != "printer.local" {
		t.Errorf("Query = %q, want printer.local", ev.Query)
	}
	if ev.Hostname != "" {
		t.Errorf("Hostname = %q, want empty (a queried name is not the querier's)", ev.Hostname)
	}
}
