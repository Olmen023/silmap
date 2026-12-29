package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// vrrpChecksum is the standard 16-bit ones-complement checksum over the VRRP
// message (with the checksum field zeroed).
func vrrpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// TestVRRPParse builds a VRRPv2 advertisement (IP proto 112) from a master
// router (real IP 10.0.0.2) announcing the virtual gateway 10.0.0.1.
func TestVRRPParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:00:5e:00:01:01") // VRRP virtual MAC range
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x12}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 2}, DstIP: net.IP{224, 0, 0, 18}, Protocol: layers.IPProtocol(112)}

	// VRRPv2 advertisement: ver 2/type 1, VRID 1, priority 100, 1 IP, no auth,
	// advert 1s, checksum, then the virtual IP.
	vrrp := []byte{0x21, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	cs := vrrpChecksum(vrrp)
	vrrp[6] = byte(cs >> 8)
	vrrp[7] = byte(cs)
	data := serialize(t, eth, ip, gopacket.Payload(vrrp))

	ev, ok := VRRP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("VRRP frame not parsed")
	}
	// Sent from the virtual MAC: the hello speaks for the VIP, not the master's
	// real IP (which would otherwise be bound to the virtual MAC).
	if ev.SrcIP != "10.0.0.1" {
		t.Errorf("SrcIP = %q, want 10.0.0.1 (the VIP the virtual MAC answers for)", ev.SrcIP)
	}
	if len(ev.Routers) != 1 || ev.Routers[0] != "10.0.0.1" {
		t.Errorf("Routers = %v, want [10.0.0.1] (virtual gateway)", ev.Routers)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (VRRP TTL is not an OS signal)", ev.TTL)
	}
}
