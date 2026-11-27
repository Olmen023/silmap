package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

func TestMDNSServiceExtraction(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:66")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 51}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dns := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte("_afpovertcp._tcp.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120,
		PTR: []byte("mb._afpovertcp._tcp.local"),
	}}}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("mDNS frame not parsed")
	}
	if ev.Service != "afp" {
		t.Errorf("Service = %q, want afp", ev.Service)
	}
	// mDNS transmits at a protocol-fixed TTL of 255 (see the IP TTL above); it
	// must never surface as an OS signal, so the event TTL stays 0.
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (mDNS TTL is protocol-fixed, not an OS signal)", ev.TTL)
	}
	// A PTR-only advertisement carries no A record, so the host's own name is
	// unknown — the service type must not be recorded as the hostname.
	if ev.Hostname != "" {
		t.Errorf("Hostname = %q, want empty (a service type is not a hostname)", ev.Hostname)
	}
}

func TestMDNSDeviceModel(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:66")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 52}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	// A _device-info._tcp TXT record carrying the hardware model.
	dns := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name:  []byte("mb._device-info._tcp.local"),
		Type:  layers.DNSTypeTXT,
		Class: layers.DNSClassIN,
		TTL:   120,
		TXTs:  [][]byte{[]byte("model=Macmini8,1"), []byte("osxvers=22")},
	}}}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("mDNS frame not parsed")
	}
	if ev.Device != "Macmini8,1" {
		t.Errorf("Device = %q, want Macmini8,1", ev.Device)
	}
}
