package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestSTPParse builds a configuration BPDU (802.3/LLC) from a switch and checks
// the parser recovers the root bridge ID and marks the sender a network device.
func TestSTPParse(t *testing.T) {
	rootMAC, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	sendMAC, _ := net.ParseMAC("aa:bb:cc:00:00:02")

	bpdu := []byte{0x00, 0x00, 0x00, 0x00, 0x00}                  // protocolID, version, type(config), flags
	bpdu = append(bpdu, 0x80, 0x00)                               // root priority 32768
	bpdu = append(bpdu, rootMAC...)                               // root MAC
	bpdu = append(bpdu, 0, 0, 0, 0)                               // root path cost
	bpdu = append(bpdu, 0x80, 0x00)                               // bridge priority
	bpdu = append(bpdu, sendMAC...)                               // bridge MAC
	bpdu = append(bpdu, 0x80, 0x01)                               // port ID
	bpdu = append(bpdu, 0, 0, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0f) // msg/max age, hello, fwd delay

	// 802.3/LLC: SNAP-less LLC with DSAP=SSAP=0x42 (STP), control 0x03.
	payload := append([]byte{0x42, 0x42, 0x03}, bpdu...)
	eth := &layers.Ethernet{
		SrcMAC:       sendMAC,
		DstMAC:       net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00},
		EthernetType: layers.EthernetTypeLLC,
	}
	data := serialize(t, eth, gopacket.Payload(payload))

	ev, ok := STP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("STP BPDU not parsed")
	}
	if ev.SrcMAC != "aa:bb:cc:00:00:02" {
		t.Errorf("SrcMAC = %q, want aa:bb:cc:00:00:02 (sending bridge)", ev.SrcMAC)
	}
	if ev.STPRoot != "aa:bb:cc:00:00:01 (priority 32768)" {
		t.Errorf("STPRoot = %q, want aa:bb:cc:00:00:01 (priority 32768)", ev.STPRoot)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
}

// TestSTPParsesRSTP checks the parser recovers the root bridge from a modern
// RSTP BPDU (version 2, type 0x02), which most live switches send instead of
// legacy Config BPDUs; its root ID is at the same offset.
func TestSTPParsesRSTP(t *testing.T) {
	rootMAC, _ := net.ParseMAC("aa:bb:cc:00:00:0a")
	sendMAC, _ := net.ParseMAC("aa:bb:cc:00:00:0b")

	bpdu := []byte{0x00, 0x00, 0x02, 0x02, 0x7c}                        // protocolID, version 2 (RSTP), type 0x02, RSTP flags
	bpdu = append(bpdu, 0x80, 0x00)                                     // root priority 32768
	bpdu = append(bpdu, rootMAC...)                                     // root MAC
	bpdu = append(bpdu, 0, 0, 0, 0)                                     // root path cost
	bpdu = append(bpdu, 0x80, 0x00)                                     // bridge priority
	bpdu = append(bpdu, sendMAC...)                                     // bridge MAC
	bpdu = append(bpdu, 0x80, 0x01)                                     // port ID
	bpdu = append(bpdu, 0, 0, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0f, 0x00) // timers + version1 length

	payload := append([]byte{0x42, 0x42, 0x03}, bpdu...)
	eth := &layers.Ethernet{SrcMAC: sendMAC, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}, EthernetType: layers.EthernetTypeLLC}
	data := serialize(t, eth, gopacket.Payload(payload))

	ev, ok := STP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("RSTP BPDU not parsed")
	}
	if ev.STPRoot != "aa:bb:cc:00:00:0a (priority 32768)" {
		t.Errorf("STPRoot = %q, want aa:bb:cc:00:00:0a (priority 32768)", ev.STPRoot)
	}
}

// TestSTPIgnoresTCN rejects a topology-change notification BPDU (type 0x80),
// which carries no root bridge information.
func TestSTPIgnoresTCN(t *testing.T) {
	sendMAC, _ := net.ParseMAC("aa:bb:cc:00:00:02")
	// TCN BPDU: protocolID 0, version 0, type 0x80 — only 4 bytes.
	payload := append([]byte{0x42, 0x42, 0x03}, 0x00, 0x00, 0x00, 0x80)
	eth := &layers.Ethernet{SrcMAC: sendMAC, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}, EthernetType: layers.EthernetTypeLLC}
	data := serialize(t, eth, gopacket.Payload(payload))
	if _, ok := (STP{}).Parse(sensor.Frame{Iface: "eth0", Data: data}); ok {
		t.Error("a TCN BPDU (no root info) should not be parsed")
	}
}
