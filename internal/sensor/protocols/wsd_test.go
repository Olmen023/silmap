package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

func TestWSDParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:00:00:35")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 1, SrcIP: net.IP{10, 0, 0, 35}, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 3702, DstPort: 3702}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	// A minimal WS-Discovery Hello for a Windows computer.
	body := `<?xml version="1.0"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">` +
		`<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action></soap:Header>` +
		`<soap:Body><wsd:Hello><wsd:Types>pub:Computer wsdp:Device</wsd:Types>` +
		`<wsd:XAddrs>http://10.0.0.35:5357/abcd/</wsd:XAddrs></wsd:Hello></soap:Body></soap:Envelope>`
	data := serialize(t, eth, ip, udp, gopacket.Payload([]byte(body)))

	ev, ok := WSD{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("WSD frame not parsed")
	}
	if ev.Service != "wsd-computer" {
		t.Errorf("Service = %q, want wsd-computer", ev.Service)
	}
	if ev.SrcIP != "10.0.0.35" {
		t.Errorf("SrcIP = %q, want 10.0.0.35", ev.SrcIP)
	}
	if ev.Summary != "wsd hello" {
		t.Errorf("Summary = %q, want \"wsd hello\"", ev.Summary)
	}
	// WS-Discovery's small multicast TTL is protocol scope, not the host's
	// stack, so it is not propagated as an OS signal.
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (WSD TTL is multicast scope, not an OS signal)", ev.TTL)
	}
}

func TestWSDPrinter(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:00:00:36")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 0, 0, 36}, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 3702, DstPort: 3702}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	body := `<soap:Envelope><wsd:Types>wprt:PrintDeviceType</wsd:Types></soap:Envelope>`
	data := serialize(t, eth, ip, udp, gopacket.Payload([]byte(body)))

	ev, ok := WSD{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("WSD printer frame not parsed")
	}
	if ev.Service != "printer" {
		t.Errorf("Service = %q, want printer", ev.Service)
	}
}

// TestWSDProbeNotAttributed checks that a WS-Discovery Probe (a search) does
// not attribute the searched-for device type to the sender as an offered
// service — the host is live, but it is looking for a printer, not being one.
func TestWSDProbeNotAttributed(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:00:00:38")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 1, SrcIP: net.IP{10, 0, 0, 38}, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 50000, DstPort: 3702}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	body := `<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">` +
		`<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action></soap:Header>` +
		`<soap:Body><wsd:Probe><wsd:Types>wprt:PrintDeviceType</wsd:Types></wsd:Probe></soap:Body></soap:Envelope>`
	data := serialize(t, eth, ip, udp, gopacket.Payload([]byte(body)))

	ev, ok := WSD{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("WSD probe not parsed")
	}
	if ev.SrcIP != "10.0.0.38" {
		t.Errorf("SrcIP = %q, want 10.0.0.38 (the searching host is still live)", ev.SrcIP)
	}
	if ev.Service != "" {
		t.Errorf("Service = %q, want empty (a probed-for type is not offered)", ev.Service)
	}
	if ev.Summary != "wsd probe" {
		t.Errorf("Summary = %q, want \"wsd probe\"", ev.Summary)
	}
}

// TestWSDNonSOAPIgnored checks that non-WSD traffic on port 3702 is skipped.
func TestWSDNonSOAPIgnored(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:00:00:37")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 0, 0, 37}, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 3702, DstPort: 3702}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	data := serialize(t, eth, ip, udp, gopacket.Payload([]byte("plain text, not xml")))

	if _, ok := (WSD{}).Parse(sensor.Frame{Iface: "eth0", Data: data}); ok {
		t.Error("non-SOAP payload on UDP 3702 should not parse as WSD")
	}
}
