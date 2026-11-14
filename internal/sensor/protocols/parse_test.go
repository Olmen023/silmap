package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

func serialize(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		t.Fatalf("serialize: %v", err)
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
	if ev.TTL != 255 {
		t.Errorf("TTL = %d, want 255 (copied from the IPv4 header)", ev.TTL)
	}
}
