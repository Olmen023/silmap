package protocols

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// cdpTLV encodes one CDP TLV: 2-byte type, 2-byte length (incl. the 4-byte
// header), then the value.
func cdpTLV(typ uint16, val []byte) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint16(out[0:], typ)
	binary.BigEndian.PutUint16(out[2:], uint16(4+len(val)))
	return append(out, val...)
}

// TestCDPParse builds an 802.3/LLC/SNAP CDP frame from a Cisco switch
// advertising its device ID, an IPv4 address, the L2-switch capability and a
// platform string, and checks the parser recovers all of them.
func TestCDPParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:11:22:33:44:55")

	deviceID := cdpTLV(0x0001, []byte("switch01"))
	// Address TLV: 1 address, NLPID protocol 0xcc (IP), 4-byte address 10.0.0.3.
	addrVal := []byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x04, 10, 0, 0, 3}
	addresses := cdpTLV(0x0002, addrVal)
	capabilities := cdpTLV(0x0004, []byte{0x00, 0x00, 0x00, 0x08}) // L2 switch
	platform := cdpTLV(0x0006, []byte("cisco WS-C2960"))
	nativeVLAN := cdpTLV(0x000a, []byte{0x00, 0x0a}) // native VLAN 10

	cdp := []byte{0x02, 0xB4, 0x00, 0x00} // version 2, TTL 180, checksum 0
	for _, tlv := range [][]byte{deviceID, addresses, capabilities, platform, nativeVLAN} {
		cdp = append(cdp, tlv...)
	}
	// LLC/SNAP header: AA AA 03 (SNAP) + OUI 00:00:0c + protocol 0x2000 (CDP).
	llcSnap := []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00}
	payload := append(llcSnap, cdp...)

	// 802.3 framing: EthernetTypeLLC makes the type field a length; FixLengths
	// fills it from the payload size.
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc},
		EthernetType: layers.EthernetTypeLLC,
	}
	data := serialize(t, eth, gopacket.Payload(payload))

	ev, ok := CDP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("CDP frame not parsed")
	}
	if ev.SrcMAC != "00:11:22:33:44:55" {
		t.Errorf("SrcMAC = %q, want 00:11:22:33:44:55", ev.SrcMAC)
	}
	if ev.Hostname != "switch01" {
		t.Errorf("Hostname = %q, want switch01", ev.Hostname)
	}
	if ev.MgmtIP != "10.0.0.3" {
		t.Errorf("MgmtIP = %q, want 10.0.0.3", ev.MgmtIP)
	}
	if ev.SrcIP != "" {
		t.Errorf("SrcIP = %q, want empty (the advertised address is not the port's)", ev.SrcIP)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device (L2-switch cap)", ev.Role)
	}
	if ev.Device != "cisco WS-C2960" {
		t.Errorf("Device = %q, want cisco WS-C2960 (platform)", ev.Device)
	}
	if ev.VLAN != 10 {
		t.Errorf("VLAN = %d, want 10 (native VLAN)", ev.VLAN)
	}
}

// TestCDPIgnoresNonCDP rejects a plain ARP frame.
func TestCDPIgnoresNonCDP(t *testing.T) {
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{1, 2, 3, 4, 5, 6},
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	data := serialize(t, eth, gopacket.Payload([]byte{0xde, 0xad}))
	if _, ok := (CDP{}).Parse(sensor.Frame{Iface: "eth0", Data: data}); ok {
		t.Error("non-CDP frame should not be parsed as CDP")
	}
}
