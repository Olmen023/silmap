package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestHSRPParse builds an HSRPv1 Hello from an active router (real IP 10.0.0.2)
// announcing the virtual gateway 10.0.0.1, and checks the parser recovers the
// virtual IP as a gateway and marks the speaker a network device. The hello
// comes from the virtual MAC, so it speaks for the virtual IP, not the real one.
func TestHSRPParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:00:0c:07:ac:0a") // HSRP virtual MAC range
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 1, SrcIP: net.IP{10, 0, 0, 2}, DstIP: net.IP{224, 0, 0, 2}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 1985, DstPort: 1985}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	// HSRPv1 PDU: version 0, op Hello, state Active(16), hello/hold, priority
	// 120, group 10, reserved, 8-byte auth ("cisco\0\0\0"), virtual IP.
	hsrp := []byte{0x00, 0x00, 0x10, 0x03, 0x0a, 0x78, 0x0a, 0x00}
	hsrp = append(hsrp, []byte("cisco\x00\x00\x00")...)
	hsrp = append(hsrp, 10, 0, 0, 1) // virtual IP 10.0.0.1
	data := serialize(t, eth, ip, udp, gopacket.Payload(hsrp))

	ev, ok := HSRP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("HSRP frame not parsed")
	}
	if ev.SrcIP != "10.0.0.1" {
		t.Errorf("SrcIP = %q, want 10.0.0.1 (the VIP the virtual MAC answers for)", ev.SrcIP)
	}
	if len(ev.Routers) != 1 || ev.Routers[0] != "10.0.0.1" {
		t.Errorf("Routers = %v, want [10.0.0.1] (virtual gateway)", ev.Routers)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	// HSRP's TTL is protocol-fixed at 1, not an initial-TTL OS signal, so it
	// must not be passed on.
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (HSRP TTL is not an OS signal)", ev.TTL)
	}
}

// TestHSRPRejectsNonHSRP rejects a short/zero-VIP payload on the port.
func TestHSRPRejectsEmptyVIP(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:00:0c:07:ac:0a")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 1, SrcIP: net.IP{10, 0, 0, 2}, DstIP: net.IP{224, 0, 0, 2}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 1985, DstPort: 1985}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	hsrp := make([]byte, 20) // version 0 but all-zero virtual IP
	data := serialize(t, eth, ip, udp, gopacket.Payload(hsrp))
	if _, ok := (HSRP{}).Parse(sensor.Frame{Iface: "eth0", Data: data}); ok {
		t.Error("HSRP with a zero virtual IP should be rejected")
	}
}
