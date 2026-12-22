package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

func TestLLMNRParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("22:33:44:55:66:77")
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfc},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 30}, DstIP: net.IP{224, 0, 0, 252}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5355, DstPort: 5355}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dns := &layers.DNS{
		QR: true,
		Answers: []layers.DNSResourceRecord{{
			Name: []byte("WORKSTATION1"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 30, IP: net.IP{10, 0, 0, 30}.To4(),
		}},
	}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := LLMNR{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("LLMNR frame not parsed")
	}
	if ev.Hostname != "WORKSTATION1" {
		t.Errorf("Hostname = %q, want WORKSTATION1", ev.Hostname)
	}
	if ev.SrcIP != "10.0.0.30" {
		t.Errorf("SrcIP = %q, want 10.0.0.30", ev.SrcIP)
	}
	// LLMNR's TTL is protocol-fixed at 255, not an OS signal, so it is not
	// propagated to the event (unlike NBT-NS below).
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (LLMNR TTL is protocol-fixed, not an OS signal)", ev.TTL)
	}
}

// TestLLMNRQuery checks that an LLMNR query records the queried name as a
// signal (a poisoning candidate), not as the source host's own hostname.
func TestLLMNRQuery(t *testing.T) {
	srcMAC, _ := net.ParseMAC("22:33:44:55:66:88")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfc}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 31}, DstIP: net.IP{224, 0, 0, 252}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 50001, DstPort: 5355}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dns := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte("WPAD"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := LLMNR{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("LLMNR query not parsed")
	}
	if ev.Query != "WPAD" {
		t.Errorf("Query = %q, want WPAD (the looked-up name)", ev.Query)
	}
	if ev.Hostname != "" {
		t.Errorf("Hostname = %q, want empty (a query is not the source's own name)", ev.Hostname)
	}
}

// TestLLMNRNegativeResponseNotQuery checks that a response (QR=1) with no
// answer that echoes its question is not mistaken for the responder querying
// that name — which would invent a poisoning candidate.
func TestLLMNRNegativeResponseNotQuery(t *testing.T) {
	srcMAC, _ := net.ParseMAC("22:33:44:55:66:99")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfc}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 32}, DstIP: net.IP{224, 0, 0, 252}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5355, DstPort: 50002}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	// QR=1 (response) but no answers, echoing the question.
	dns := &layers.DNS{QR: true, Questions: []layers.DNSQuestion{{Name: []byte("WPAD"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	ev, ok := LLMNR{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, ip, udp, dns)})
	if !ok {
		t.Fatal("LLMNR negative response not parsed")
	}
	if ev.Query != "" {
		t.Errorf("Query = %q, want empty (a negative response is not a query)", ev.Query)
	}
}

// encodeNB produces a first-level-encoded 32-byte NetBIOS name field body
// (without the leading length byte) for a 15-char name plus a suffix.
func encodeNB(name string, suffix byte) []byte {
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = ' '
	}
	copy(raw, []byte(name))
	raw[15] = suffix
	enc := make([]byte, 32)
	for i, b := range raw {
		enc[2*i] = (b >> 4) + 'A'
		enc[2*i+1] = (b & 0xF) + 'A'
	}
	return enc
}

func TestNBTNSParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("33:44:55:66:77:88")
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, TTL: 128, SrcIP: net.IP{10, 0, 0, 40}, DstIP: net.IP{10, 0, 0, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 137, DstPort: 137}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}

	// NBNS name-registration request (opcode 5) for TESTPC<00>.
	nbns := []byte{0x00, 0x01, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	nbns = append(nbns, 0x20) // name length (32)
	nbns = append(nbns, encodeNB("TESTPC", 0x00)...)
	nbns = append(nbns, 0x00)                   // scope terminator
	nbns = append(nbns, 0x00, 0x20, 0x00, 0x01) // qtype NB, qclass IN

	data := serialize(t, eth, ip, udp, gopacket.Payload(nbns))

	ev, ok := NBTNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("NBT-NS frame not parsed")
	}
	if ev.Hostname != "TESTPC" {
		t.Errorf("Hostname = %q, want TESTPC", ev.Hostname)
	}
	if ev.SrcIP != "10.0.0.40" {
		t.Errorf("SrcIP = %q, want 10.0.0.40", ev.SrcIP)
	}
	// NBT-NS is one of the two protocols that broadcast with the host's own
	// default TTL, so the observed 128 is a real OS signal and is propagated.
	if ev.TTL != 128 {
		t.Errorf("TTL = %d, want 128 (NBT-NS carries the host's real default TTL)", ev.TTL)
	}
}

// nbnsAnnounce builds an NBT-NS registration (opcode 5) payload for name+suffix.
func nbnsAnnounce(name string, suffix byte) []byte {
	p := []byte{0x00, 0x01, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	p = append(p, 0x20) // name length (32)
	p = append(p, encodeNB(name, suffix)...)
	p = append(p, 0x00)                   // scope terminator
	p = append(p, 0x00, 0x20, 0x00, 0x01) // qtype NB, qclass IN
	return p
}

func nbnsEvent(t *testing.T, name string, suffix byte, srcIP net.IP) *model.Event {
	t.Helper()
	srcMAC, _ := net.ParseMAC("33:44:55:66:77:99")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 128, SrcIP: srcIP, DstIP: net.IP{10, 0, 0, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 137, DstPort: 137}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	data := serialize(t, eth, ip, udp, gopacket.Payload(nbnsAnnounce(name, suffix)))
	ev, ok := NBTNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("NBT-NS frame not parsed")
	}
	return ev
}

// TestNBTNSSuffixRoles checks that the service suffix classifies a domain
// controller (1c, name is the domain) and that 20 (name is the host) gives the
// host name and service label but no role.
func TestNBTNSSuffixRoles(t *testing.T) {
	dc := nbnsEvent(t, "CORP", 0x1c, net.IP{10, 0, 0, 10})
	if dc.Role != "dc" || dc.Domain != "CORP" || dc.Hostname != "" {
		t.Errorf("1c announce = {role:%q domain:%q host:%q}, want {dc CORP \"\"}", dc.Role, dc.Domain, dc.Hostname)
	}

	srv := nbnsEvent(t, "FILESERV", 0x20, net.IP{10, 0, 0, 11})
	// <20> is registered by every Windows desktop too: no role, but the host
	// name and the service label are kept.
	if srv.Role != "" || srv.Hostname != "FILESERV" || srv.Service != "FILESERV<20>" {
		t.Errorf("20 announce = {role:%q host:%q svc:%q}, want {\"\" FILESERV FILESERV<20>}", srv.Role, srv.Hostname, srv.Service)
	}
}
