package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// cdpUnspecifiedEvent parses a CDP frame like TestCDPParse's, carrying the
// given address TLV value.
func cdpUnspecifiedEvent(t *testing.T, addrVal []byte) *model.Event {
	t.Helper()
	srcMAC, _ := net.ParseMAC("02:00:00:00:0c:01")
	cdp := []byte{0x02, 0xB4, 0x00, 0x00} // version 2, TTL 180, checksum 0
	for _, tlv := range [][]byte{
		cdpTLV(0x0001, []byte("switch01")),
		cdpTLV(0x0002, addrVal),
		cdpTLV(0x0004, []byte{0x00, 0x00, 0x00, 0x08}), // L2 switch
		cdpTLV(0x0006, []byte("cisco WS-C2960")),
		cdpTLV(0x000a, []byte{0x00, 0x0a}), // native VLAN 10
	} {
		cdp = append(cdp, tlv...)
	}
	llcSnap := []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00}
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc},
		EthernetType: layers.EthernetTypeLLC,
	}
	data := serialize(t, eth, gopacket.Payload(append(llcSnap, cdp...)))
	ev, ok := CDP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("CDP frame not parsed")
	}
	return ev
}

// TestCDPUnspecifiedAddressKeepsDevice: a CDP device advertising 0.0.0.0 (no
// address yet) is kept by MAC with every other field, not given MgmtIP
// "0.0.0.0" (which the scope filter would drop).
func TestCDPUnspecifiedAddressKeepsDevice(t *testing.T) {
	ev := cdpUnspecifiedEvent(t, []byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x04, 0, 0, 0, 0})
	if ev.MgmtIP != "" {
		t.Errorf("MgmtIP = %q, want empty (0.0.0.0 is no address)", ev.MgmtIP)
	}
	if ev.SrcIP != "" {
		t.Errorf("SrcIP = %q, want empty", ev.SrcIP)
	}
	if ev.SrcMAC != "02:00:00:00:0c:01" {
		t.Errorf("SrcMAC = %q, want 02:00:00:00:0c:01", ev.SrcMAC)
	}
	if ev.Hostname != "switch01" {
		t.Errorf("Hostname = %q, want switch01", ev.Hostname)
	}
	if ev.Device != "cisco WS-C2960" {
		t.Errorf("Device = %q, want cisco WS-C2960", ev.Device)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	if ev.VLAN != 10 {
		t.Errorf("VLAN = %d, want 10", ev.VLAN)
	}
}

// TestCDPSkipsUnspecifiedAddress: a leading 0.0.0.0 entry is skipped and the
// next real address is the management IP.
func TestCDPSkipsUnspecifiedAddress(t *testing.T) {
	ev := cdpUnspecifiedEvent(t, []byte{
		0, 0, 0, 2,
		0x01, 0x01, 0xcc, 0x00, 0x04, 0, 0, 0, 0,
		0x01, 0x01, 0xcc, 0x00, 0x04, 10, 0, 0, 3,
	})
	if ev.MgmtIP != "10.0.0.3" {
		t.Errorf("MgmtIP = %q, want 10.0.0.3 (0.0.0.0 skipped)", ev.MgmtIP)
	}
}

// TestLLDPUnspecifiedMgmtAddress: an LLDP management address of 0.0.0.0 is no
// address; the device is kept by MAC with its name, role and VLAN.
func TestLLDPUnspecifiedMgmtAddress(t *testing.T) {
	checkLLDPKeptByMAC(t, []byte{0x05, 0x01, 0, 0, 0, 0, 0x02, 0, 0, 0, 1, 0x00})
}

// TestLLDPUnspecifiedIPv6MgmtAddress: an IPv6 management address of :: is no
// address either.
func TestLLDPUnspecifiedIPv6MgmtAddress(t *testing.T) {
	// Address string length 17 (subtype IPv6 + 16 bytes), then :: itself,
	// then interface subtype ifIndex, interface 1 and no OID.
	mgmt := []byte{0x11, 0x02}
	mgmt = append(mgmt, make([]byte, 16)...)
	mgmt = append(mgmt, 0x02, 0, 0, 0, 1, 0x00)
	checkLLDPKeptByMAC(t, mgmt)
}

// checkLLDPKeptByMAC parses an LLDP frame whose management address TLV (type
// 8) carries mgmt, and checks the device is kept by MAC with its name, role
// and VLAN but no management IP.
func checkLLDPKeptByMAC(t *testing.T, mgmt []byte) {
	t.Helper()
	srcMAC, _ := net.ParseMAC("02:00:00:00:0c:01")
	var payload []byte
	for _, tlv := range [][]byte{
		lldpTLV(1, append([]byte{4}, srcMAC...)),
		lldpTLV(2, append([]byte{3}, srcMAC...)),
		lldpTLV(3, []byte{0x00, 0x78}),
		lldpTLV(5, []byte("switch01")),
		lldpTLV(7, []byte{0x00, 0x14, 0x00, 0x14}),
		lldpTLV(8, mgmt),
		lldpTLV(127, []byte{0x00, 0x80, 0xc2, 0x01, 0x00, 0x0a}),
		lldpTLV(0, nil),
	} {
		payload = append(payload, tlv...)
	}
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e},
		EthernetType: layers.EthernetTypeLinkLayerDiscovery,
	}
	data := serialize(t, eth, gopacket.Payload(payload))
	ev, ok := LLDP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("LLDP frame not parsed")
	}
	if ev.MgmtIP != "" {
		t.Errorf("MgmtIP = %q, want empty (unspecified is no address)", ev.MgmtIP)
	}
	if ev.SrcMAC != "02:00:00:00:0c:01" {
		t.Errorf("SrcMAC = %q, want 02:00:00:00:0c:01", ev.SrcMAC)
	}
	if ev.Hostname != "switch01" {
		t.Errorf("Hostname = %q, want switch01", ev.Hostname)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	if ev.VLAN != 10 {
		t.Errorf("VLAN = %d, want 10", ev.VLAN)
	}
}

// checkMNDPKeptByMAC checks an MNDP announcement from 0.0.0.0 is kept by MAC
// with its identity, not attributed to host "0.0.0.0".
func checkMNDPKeptByMAC(t *testing.T, payload []byte) {
	t.Helper()
	srcMAC, _ := net.ParseMAC("02:00:00:00:0c:01")
	ev, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: mndpFrame(t, srcMAC, net.IP{0, 0, 0, 0}, payload)})
	if !ok {
		t.Fatal("MNDP announcement not parsed")
	}
	if ev.SrcIP != "" {
		t.Errorf("SrcIP = %q, want empty (0.0.0.0 is no address)", ev.SrcIP)
	}
	if ev.SrcMAC != "02:00:00:00:0c:01" {
		t.Errorf("SrcMAC = %q, want 02:00:00:00:0c:01", ev.SrcMAC)
	}
	if ev.Hostname != "edge-rtr" {
		t.Errorf("Hostname = %q, want edge-rtr", ev.Hostname)
	}
	if ev.Device != "RB951Ui-2HnD" {
		t.Errorf("Device = %q, want RB951Ui-2HnD", ev.Device)
	}
	if ev.Service != "routeros-6.49.10" {
		t.Errorf("Service = %q, want routeros-6.49.10", ev.Service)
	}
	if want := "mndp edge-rtr, board RB951Ui-2HnD, routeros 6.49.10"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

// TestMNDPUnspecifiedSourceNoTLV: source 0.0.0.0 and no IPv4 TLV.
func TestMNDPUnspecifiedSourceNoTLV(t *testing.T) {
	checkMNDPKeptByMAC(t, mndpPayload("edge-rtr", "6.49.10", "RB951Ui-2HnD"))
}

// TestMNDPUnspecifiedTLVAddress: source 0.0.0.0 and an IPv4 TLV of 0.0.0.0.
func TestMNDPUnspecifiedTLVAddress(t *testing.T) {
	payload := mndpPayload("edge-rtr", "6.49.10", "RB951Ui-2HnD")
	payload = append(payload, mndpTLV(17, []byte{0, 0, 0, 0})...)
	checkMNDPKeptByMAC(t, payload)
}
