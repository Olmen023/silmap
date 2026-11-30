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

// eigrpTLV encodes one EIGRP TLV: 2-byte type, 2-byte length (incl. the 4-byte
// header), then the value.
func eigrpTLV(typ uint16, val []byte) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint16(out[0:2], typ)
	binary.BigEndian.PutUint16(out[2:4], uint16(4+len(val)))
	return append(out, val...)
}

// eigrpParameters builds the Parameters TLV from K1..K5, a reserved byte and
// the hold time.
func eigrpParameters(k1, k2, k3, k4, k5 byte, hold uint16) []byte {
	return eigrpTLV(0x0001, []byte{k1, k2, k3, k4, k5, 0, byte(hold >> 8), byte(hold)})
}

// eigrpSoftware builds the Software version TLV (IOS release, EIGRP TLV ver).
func eigrpSoftware(iosMajor, iosMinor, tlvMajor, tlvMinor byte) []byte {
	return eigrpTLV(0x0004, []byte{iosMajor, iosMinor, tlvMajor, tlvMinor})
}

// eigrpHello builds a 20-byte EIGRPv2 Hello PDU for the given autonomous
// system number, followed by the given TLVs. The checksum is left zero because
// the parser does not verify it.
func eigrpHello(asn uint16, tlvs ...[]byte) []byte {
	b := make([]byte, 20)
	b[0] = 2 // EIGRP version 2
	b[1] = 5 // Hello
	binary.BigEndian.PutUint16(b[18:20], asn)
	for _, tlv := range tlvs {
		b = append(b, tlv...)
	}
	return b
}

// eigrpFrame wraps an EIGRP PDU in Ethernet + IPv4 (protocol 88) to 224.0.0.10
// with the protocol-fixed multicast TTL of 2.
func eigrpFrame(tb testing.TB, srcMAC net.HardwareAddr, srcIP net.IP, pdu []byte) []byte {
	tb.Helper()
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x0a}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 2, SrcIP: srcIP, DstIP: net.IP{224, 0, 0, 10}, Protocol: layers.IPProtocol(88)}
	return serialize(tb, eth, ip, gopacket.Payload(pdu))
}

// TestEIGRPParse builds a full EIGRP Hello (no authentication) with Parameters
// and Software version TLVs and checks the parser recovers the AS number, hold
// time, release and auth mode while marking the speaker a network device.
func TestEIGRPParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1b:0d:00:00:03")
	pdu := eigrpHello(100,
		eigrpParameters(1, 0, 1, 0, 0, 15),
		eigrpSoftware(15, 2, 2, 0),
	)
	ev, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, srcMAC, net.IP{10, 0, 0, 3}, pdu)})
	if !ok {
		t.Fatal("EIGRP Hello not parsed")
	}
	if ev.SrcIP != "10.0.0.3" {
		t.Errorf("SrcIP = %q, want 10.0.0.3", ev.SrcIP)
	}
	if ev.SrcMAC != "00:1b:0d:00:00:03" {
		t.Errorf("SrcMAC = %q, want 00:1b:0d:00:00:03", ev.SrcMAC)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	if want := "eigrp-as-100/auth-none"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	if !strings.Contains(ev.Summary, "as 100") {
		t.Errorf("Summary = %q, want it to name as 100", ev.Summary)
	}
	if !strings.Contains(ev.Summary, "auth none") {
		t.Errorf("Summary = %q, want it to name auth none", ev.Summary)
	}
	if !strings.Contains(ev.Summary, "hold 15s") {
		t.Errorf("Summary = %q, want it to name hold 15s", ev.Summary)
	}
	if !strings.Contains(ev.Summary, "ios 15.2") {
		t.Errorf("Summary = %q, want it to name ios 15.2", ev.Summary)
	}
	if !strings.Contains(ev.Summary, "eigrp tlv 2.0") {
		t.Errorf("Summary = %q, want it to name eigrp tlv 2.0", ev.Summary)
	}
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (EIGRP TTL is protocol-fixed, not an OS signal)", ev.TTL)
	}
}

// TestEIGRPMD5AuthDoesNotLeakDigest proves an EIGRP MD5 digest never reaches
// the event: only the auth TYPE is recorded.
func TestEIGRPMD5AuthDoesNotLeakDigest(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1b:0d:00:00:03")
	auth := make([]byte, 2)
	binary.BigEndian.PutUint16(auth, 2) // md5
	auth = append(auth, []byte("s3cr3tdigest1234")...)
	pdu := eigrpHello(100, eigrpTLV(0x0002, auth))
	ev, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, srcMAC, net.IP{10, 0, 0, 3}, pdu)})
	if !ok {
		t.Fatal("EIGRP Hello not parsed")
	}
	if !strings.HasSuffix(ev.Service, "auth-md5") {
		t.Errorf("Service = %q, want it to end with auth-md5", ev.Service)
	}
	if s := fmt.Sprintf("%+v", ev); strings.Contains(s, "s3cr3t") {
		t.Errorf("event leaks the EIGRP auth digest: %s", s)
	}
}

// TestEIGRPSHA256Auth checks the SHA256 auth type is recorded distinctly.
func TestEIGRPSHA256Auth(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1b:0d:00:00:03")
	auth := make([]byte, 2)
	binary.BigEndian.PutUint16(auth, 3) // sha256
	pdu := eigrpHello(100, eigrpTLV(0x0002, auth))
	ev, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, srcMAC, net.IP{10, 0, 0, 3}, pdu)})
	if !ok {
		t.Fatal("EIGRP Hello not parsed")
	}
	if want := "eigrp-as-100/auth-sha256"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
}

// TestEIGRPRejectsNonHello rejects non-Hello EIGRP opcodes, a wrong version,
// truncated headers and non-EIGRP frames.
func TestEIGRPRejectsNonHello(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1b:0d:00:00:03")
	srcIP := net.IP{10, 0, 0, 3}

	// Update (opcode 1) is not a Hello.
	upd := eigrpHello(100)
	upd[1] = 1
	if _, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, srcMAC, srcIP, upd)}); ok {
		t.Error("EIGRP Update (opcode 1) should be rejected")
	}

	// EIGRP version != 2 is out of scope.
	v1 := eigrpHello(100)
	v1[0] = 1
	if _, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, srcMAC, srcIP, v1)}); ok {
		t.Error("EIGRP version != 2 should be rejected")
	}

	// Truncated header (< 20 bytes).
	if _, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, srcMAC, srcIP, eigrpHello(100)[:19])}); ok {
		t.Error("truncated EIGRP header should be rejected")
	}

	// A non-EIGRP IP frame (UDP) must not match.
	udp := udpSeed(t, srcMAC, net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x0a}, srcIP, net.IP{224, 0, 0, 10}, 2, 1985, 1985, []byte{0x00, 0x00, 0x10, 0x03})
	if _, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: udp}); ok {
		t.Error("non-EIGRP (UDP) frame should be rejected")
	}
}

// TestEIGRPMalformedTLVs feeds a header followed by a TLV with a sub-minimum
// length and one that runs past the payload; both must stop the loop without
// panicking and still yield the Hello (the header alone is enough).
func TestEIGRPMalformedTLVs(t *testing.T) {
	srcMAC, _ := net.ParseMAC("00:1b:0d:00:00:03")
	srcIP := net.IP{10, 0, 0, 3}

	short := append(eigrpHello(100), 0x00, 0x01, 0x00, 0x02) // length 2 < 4
	if _, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, srcMAC, srcIP, short)}); !ok {
		t.Error("Hello with a sub-minimum TLV length should still parse (header alone)")
	}

	overrun := append(eigrpHello(100), 0x00, 0x01, 0xff, 0xff) // length 65535 past end
	if _, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: eigrpFrame(t, srcMAC, srcIP, overrun)}); !ok {
		t.Error("Hello with a TLV running past the payload should still parse (header alone)")
	}
}
