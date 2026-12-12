package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// lldpTLV encodes one LLDP TLV: a 7-bit type and 9-bit length, then the value.
func lldpTLV(typ byte, val []byte) []byte {
	n := len(val)
	out := []byte{(typ << 1) | byte(n>>8&0x01), byte(n & 0xff)}
	return append(out, val...)
}

// TestLLDPParse builds a minimal LLDP frame from a switch advertising a system
// name, bridge+router capabilities and an IPv4 management address, and checks
// the parser recovers all three plus the source MAC.
func TestLLDPParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")

	chassis := lldpTLV(1, append([]byte{4}, srcMAC...)) // subtype 4 = MAC address
	port := lldpTLV(2, append([]byte{3}, srcMAC...))    // subtype 3 = MAC address
	ttl := lldpTLV(3, []byte{0x00, 0x78})               // 120s
	sysName := lldpTLV(5, []byte("switch01"))
	// Capabilities TLV: 2 bytes system + 2 bytes enabled. Bridge (1<<2) and
	// Router (1<<4) => 0x14, both advertised and enabled.
	caps := lldpTLV(7, []byte{0x00, 0x14, 0x00, 0x14})
	// Management address TLV: addr-str-len(=1+4), family(1=IPv4), 10.0.0.2,
	// interface subtype(2), interface number(1), OID length(0).
	mgmt := lldpTLV(8, []byte{0x05, 0x01, 10, 0, 0, 2, 0x02, 0, 0, 0, 1, 0x00})
	// 802.1 organizationally-specific TLV (type 127): OUI 00:80:c2, subtype 1
	// (Port VLAN ID), value = VLAN 10.
	vlanTLV := lldpTLV(127, []byte{0x00, 0x80, 0xc2, 0x01, 0x00, 0x0a})
	end := lldpTLV(0, nil)

	var payload []byte
	for _, tlv := range [][]byte{chassis, port, ttl, sysName, caps, mgmt, vlanTLV, end} {
		payload = append(payload, tlv...)
	}

	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, // LLDP multicast
		EthernetType: layers.EthernetTypeLinkLayerDiscovery,
	}
	data := serialize(t, eth, gopacket.Payload(payload))

	ev, ok := LLDP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("LLDP frame not parsed")
	}
	if ev.SrcMAC != "aa:bb:cc:dd:ee:01" {
		t.Errorf("SrcMAC = %q, want aa:bb:cc:dd:ee:01", ev.SrcMAC)
	}
	if ev.Hostname != "switch01" {
		t.Errorf("Hostname = %q, want switch01", ev.Hostname)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device (bridge/router caps)", ev.Role)
	}
	if ev.MgmtIP != "10.0.0.2" {
		t.Errorf("MgmtIP = %q, want 10.0.0.2 (management address)", ev.MgmtIP)
	}
	if ev.SrcIP != "" {
		t.Errorf("SrcIP = %q, want empty (the management address is not the port's)", ev.SrcIP)
	}
	if ev.VLAN != 10 {
		t.Errorf("VLAN = %d, want 10 (802.1 port VLAN ID)", ev.VLAN)
	}
}

// TestLLDPIgnoresNonLLDP rejects a frame that is not LLDP.
func TestLLDPIgnoresNonLLDP(t *testing.T) {
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{1, 2, 3, 4, 5, 6},
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	data := serialize(t, eth, gopacket.Payload([]byte{0xde, 0xad}))
	if _, ok := (LLDP{}).Parse(sensor.Frame{Iface: "eth0", Data: data}); ok {
		t.Error("non-LLDP frame should not be parsed as LLDP")
	}
}
