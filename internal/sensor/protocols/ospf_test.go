package protocols

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// ospfHello builds a 44-byte OSPFv2 Hello PDU from router-id 192.0.2.1 in area
// 0.0.0.0, with the given AuType and 8-byte authentication field. The checksum
// is left zero because the parser does not verify it.
func ospfHello(autype uint16, auth []byte) []byte {
	b := make([]byte, 44)
	b[0] = 2                               // OSPF version 2
	b[1] = 1                               // type Hello
	binary.BigEndian.PutUint16(b[2:4], 44) // packet length
	copy(b[4:8], []byte{192, 0, 2, 1})     // router ID
	copy(b[8:12], []byte{0, 0, 0, 0})      // area 0.0.0.0
	binary.BigEndian.PutUint16(b[14:16], autype)
	if len(auth) > 8 {
		auth = auth[:8]
	}
	copy(b[16:24], auth)                     // auth data (never parsed/retained)
	copy(b[24:28], []byte{255, 255, 255, 0}) // network mask
	binary.BigEndian.PutUint16(b[28:30], 10) // hello interval
	b[30] = 0x02                             // options (E bit)
	b[31] = 1                                // router priority
	binary.BigEndian.PutUint32(b[32:36], 40) // dead interval
	// DR (36:40) and BDR (40:44) left zero by default.
	return b
}

// ospfFrame wraps an OSPF PDU in Ethernet + IPv4 (protocol 89) to 224.0.0.5.
func ospfFrame(tb testing.TB, srcMAC net.HardwareAddr, srcIP net.IP, pdu []byte) []byte {
	tb.Helper()
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x05}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 1, SrcIP: srcIP, DstIP: net.IP{224, 0, 0, 5}, Protocol: layers.IPProtocolOSPF}
	return serialize(tb, eth, ip, gopacket.Payload(pdu))
}

// TestOSPFParse builds OSPFv2 Hellos with each auth type and checks the parser
// recovers the router identity, area and auth type while marking the speaker a
// network device.
func TestOSPFParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1c:73:00:00:05")
	cases := []struct {
		name     string
		autype   uint16
		auth     []byte
		wantAuth string
	}{
		{"none", 0, nil, "none"},
		{"simple", 1, []byte("s3cr3t!!"), "simple"},
		{"crypto", 2, make([]byte, 8), "crypto"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pdu := ospfHello(c.autype, c.auth)
			ev, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: ospfFrame(t, srcMAC, net.IP{10, 0, 0, 2}, pdu)})
			if !ok {
				t.Fatal("OSPF Hello not parsed")
			}
			if ev.SrcIP != "10.0.0.2" {
				t.Errorf("SrcIP = %q, want 10.0.0.2", ev.SrcIP)
			}
			if ev.SrcMAC != "00:1c:73:00:00:05" {
				t.Errorf("SrcMAC = %q, want 00:1c:73:00:00:05", ev.SrcMAC)
			}
			if ev.Role != "network-device" {
				t.Errorf("Role = %q, want network-device", ev.Role)
			}
			if want := "ospf-area-0.0.0.0/auth-" + c.wantAuth; ev.Service != want {
				t.Errorf("Service = %q, want %q", ev.Service, want)
			}
			if !strings.Contains(ev.Summary, "router-id 192.0.2.1") {
				t.Errorf("Summary = %q, want it to name router-id 192.0.2.1", ev.Summary)
			}
			if !strings.Contains(ev.Summary, "area 0.0.0.0") {
				t.Errorf("Summary = %q, want it to name area 0.0.0.0", ev.Summary)
			}
			if !strings.Contains(ev.Summary, "auth "+c.wantAuth) {
				t.Errorf("Summary = %q, want it to name auth %s", ev.Summary, c.wantAuth)
			}
			if ev.TTL != 0 {
				t.Errorf("TTL = %d, want 0 (OSPF TTL is protocol-fixed, not an OS signal)", ev.TTL)
			}
		})
	}
}

// TestOSPFDesignatedRouter checks a non-zero DR is appended to the Summary.
func TestOSPFDesignatedRouter(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1c:73:00:00:05")
	pdu := ospfHello(0, nil)
	copy(pdu[36:40], []byte{10, 0, 0, 1}) // designated router
	ev, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: ospfFrame(t, srcMAC, net.IP{10, 0, 0, 2}, pdu)})
	if !ok {
		t.Fatal("OSPF Hello not parsed")
	}
	if !strings.Contains(ev.Summary, ", dr 10.0.0.1") {
		t.Errorf("Summary = %q, want it to name the DR 10.0.0.1", ev.Summary)
	}
}

// TestOSPFDoesNotLeakAuthData proves a cleartext OSPF password never reaches
// the event: only the auth TYPE is recorded.
func TestOSPFDoesNotLeakAuthData(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1c:73:00:00:05")
	pdu := ospfHello(1, []byte("s3cr3t!!"))
	ev, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: ospfFrame(t, srcMAC, net.IP{10, 0, 0, 2}, pdu)})
	if !ok {
		t.Fatal("OSPF Hello not parsed")
	}
	if s := fmt.Sprintf("%+v", ev); strings.Contains(s, "s3cr3t") {
		t.Errorf("event leaks the OSPF auth password: %s", s)
	}
}

// TestOSPFRejectsNonHello rejects non-Hello OSPF types, OSPFv3, truncated
// payloads and non-OSPF frames.
func TestOSPFRejectsNonHello(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1c:73:00:00:05")
	srcIP := net.IP{10, 0, 0, 2}

	// Database Description (type 2) is not a Hello.
	dbd := ospfHello(0, nil)
	dbd[1] = 2
	if _, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: ospfFrame(t, srcMAC, srcIP, dbd)}); ok {
		t.Error("OSPF DBD (type 2) should be rejected")
	}

	// OSPFv3 (version 3) is out of scope.
	v3 := ospfHello(0, nil)
	v3[0] = 3
	if _, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: ospfFrame(t, srcMAC, srcIP, v3)}); ok {
		t.Error("OSPFv3 should be rejected")
	}

	// Truncated OSPF header.
	if _, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: ospfFrame(t, srcMAC, srcIP, ospfHello(0, nil)[:20])}); ok {
		t.Error("truncated OSPF header should be rejected")
	}

	// Garbage bytes.
	if _, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: []byte{0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}}); ok {
		t.Error("garbage frame should be rejected")
	}

	// A non-OSPF IP frame (UDP) must not match.
	udp := udpSeed(t, srcMAC, net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x05}, srcIP, net.IP{224, 0, 0, 5}, 1, 1985, 1985, []byte{0x00, 0x00, 0x10, 0x03})
	if _, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: udp}); ok {
		t.Error("non-OSPF (UDP) frame should be rejected")
	}
}
