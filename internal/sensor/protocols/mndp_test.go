package protocols

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"silmap/internal/sensor"
)

// mndpTLV encodes one MNDP TLV: 2-byte type, 2-byte length (the value length
// only, per the MNDP format), then the value.
func mndpTLV(typ uint16, val []byte) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint16(out[0:2], typ)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(val)))
	return append(out, val...)
}

// mndpPayload builds an MNDP announcement payload (4-byte header/sequence plus
// TLVs) from the identity, version and board strings.
func mndpPayload(identity, version, board string) []byte {
	p := make([]byte, 4)
	for _, t := range [][]byte{
		mndpTLV(5, []byte(identity)),
		mndpTLV(7, []byte(version)),
		mndpTLV(12, []byte(board)),
	} {
		p = append(p, t...)
	}
	return p
}

// mndpFrame wraps an MNDP payload in Ethernet + IPv4/UDP 5678 broadcast.
func mndpFrame(tb testing.TB, srcMAC net.HardwareAddr, srcIP net.IP, payload []byte) []byte {
	tb.Helper()
	return udpSeed(tb, srcMAC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		srcIP, net.IP{255, 255, 255, 255}, 255, 5678, 5678, payload)
}

// TestMNDPParse builds a full MNDP announcement and checks every field is
// recovered: hostname, board model, RouterOS version, the derived OSHint and
// service label, and the summary.
func TestMNDPParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	payload := mndpPayload("edge-rtr", "6.49.10 (long-term)", "RB951Ui-2HnD")
	ev, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: mndpFrame(t, srcMAC, net.IP{10, 0, 0, 4}, payload)})
	if !ok {
		t.Fatal("MNDP announcement not parsed")
	}
	if ev.Hostname != "edge-rtr" {
		t.Errorf("Hostname = %q, want edge-rtr", ev.Hostname)
	}
	if ev.Device != "RB951Ui-2HnD" {
		t.Errorf("Device = %q, want RB951Ui-2HnD", ev.Device)
	}
	if ev.OSHint != "RouterOS 6.49.10 (long-term)" {
		t.Errorf("OSHint = %q, want %q", ev.OSHint, "RouterOS 6.49.10 (long-term)")
	}
	if ev.Service != "routeros-6.49.10" {
		t.Errorf("Service = %q, want routeros-6.49.10", ev.Service)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	if ev.SrcIP != "10.0.0.4" {
		t.Errorf("SrcIP = %q, want 10.0.0.4", ev.SrcIP)
	}
	if ev.SrcMAC != "4c:5e:0c:00:00:04" {
		t.Errorf("SrcMAC = %q, want 4c:5e:0c:00:00:04", ev.SrcMAC)
	}
	if want := "mndp edge-rtr, board RB951Ui-2HnD, routeros 6.49.10 (long-term)"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (MNDP TTL is protocol-fixed, not an OS signal)", ev.TTL)
	}
}

// TestMNDPIPv4Fallback checks that when the packet's own IPv4 source is
// unspecified (0.0.0.0), the IPv4 TLV address is used as SrcIP.
func TestMNDPIPv4Fallback(t *testing.T) {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	payload := mndpPayload("edge-rtr", "6.49.10", "RB951Ui-2HnD")
	payload = append(payload, mndpTLV(17, []byte{10, 0, 0, 4})...)
	ev, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: mndpFrame(t, srcMAC, net.IP{0, 0, 0, 0}, payload)})
	if !ok {
		t.Fatal("MNDP announcement not parsed")
	}
	if ev.SrcIP != "10.0.0.4" {
		t.Errorf("SrcIP = %q, want 10.0.0.4 (IPv4 TLV fallback)", ev.SrcIP)
	}
}

// TestMNDPIPv6UnspecifiedSource: an IPv6 frame from "::" is rejected, not kept
// by MAC (it would skip the scope check) and not attributed to the IPv4 TLV
// address.
func TestMNDPIPv6UnspecifiedSource(t *testing.T) {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	payload := mndpPayload("edge-rtr", "6.49.10", "RB951Ui-2HnD")
	payload = append(payload, mndpTLV(17, []byte{10, 0, 0, 4})...)
	v6 := v6UDPFrom(t, mndpFrame(t, srcMAC, net.IP{10, 0, 0, 4}, payload), "::")
	if ev, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: v6}); ok {
		t.Errorf("IPv6 frame from :: accepted: SrcIP %q", ev.SrcIP)
	}
}

// TestMNDPTruncatedTLV keeps the fields parsed before a TLV whose value runs
// past the end of the payload, and must not panic.
func TestMNDPTruncatedTLV(t *testing.T) {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	full := mndpPayload("edge-rtr", "6.49.10", "RB951Ui-2HnD")
	// Cut the payload mid-way through the last (Board) TLV value.
	truncated := full[:len(full)-3]
	ev, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: mndpFrame(t, srcMAC, net.IP{10, 0, 0, 4}, truncated)})
	if !ok {
		t.Fatal("truncated MNDP should keep earlier fields")
	}
	if ev.Hostname != "edge-rtr" {
		t.Errorf("Hostname = %q, want edge-rtr (kept from before the truncation)", ev.Hostname)
	}
	if ev.Device != "" {
		t.Errorf("Device = %q, want empty (truncated TLV dropped)", ev.Device)
	}
}

// TestMNDPTLVLengthPastEnd checks a TLV whose declared length points past the
// payload is rejected without a panic, keeping earlier TLVs.
func TestMNDPTLVLengthPastEnd(t *testing.T) {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	p := mndpPayload("edge-rtr", "", "")
	// Append a TLV header claiming a 300-byte value that is not present.
	bad := make([]byte, 4)
	binary.BigEndian.PutUint16(bad[0:2], 12)
	binary.BigEndian.PutUint16(bad[2:4], 300)
	p = append(p, bad...)
	ev, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: mndpFrame(t, srcMAC, net.IP{10, 0, 0, 4}, p)})
	if !ok {
		t.Fatal("MNDP should keep the identity parsed before the bad TLV")
	}
	if ev.Hostname != "edge-rtr" {
		t.Errorf("Hostname = %q, want edge-rtr", ev.Hostname)
	}
	if ev.Device != "" {
		t.Errorf("Device = %q, want empty (out-of-range TLV dropped)", ev.Device)
	}
}

// TestMNDPRejectsRequest rejects a 4-byte Winbox/neighbor discovery request
// (no TLVs), which is a query, not an announcement.
func TestMNDPRejectsRequest(t *testing.T) {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	if _, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: mndpFrame(t, srcMAC, net.IP{10, 0, 0, 4}, []byte{0, 0, 0, 0})}); ok {
		t.Error("4-byte MNDP request should be rejected")
	}
}

// TestMNDPRejectsNonMNDP rejects frames on other UDP ports, empty payloads and
// garbage bytes.
func TestMNDPRejectsNonMNDP(t *testing.T) {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	srcIP := net.IP{10, 0, 0, 4}
	payload := mndpPayload("edge-rtr", "6.49.10", "RB951Ui-2HnD")

	// A valid payload on the wrong UDP port must not match.
	wrongPort := udpSeed(t, srcMAC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		srcIP, net.IP{255, 255, 255, 255}, 255, 9999, 9999, payload)
	if _, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: wrongPort}); ok {
		t.Error("non-5678 UDP frame should be rejected")
	}

	// Garbage bytes (no Ethernet/IPv4/UDP) must not match.
	if _, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: []byte{0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}}); ok {
		t.Error("garbage frame should be rejected")
	}
}

// TestMNDPSummaryOmitsEmptyParts checks the summary drops the board/version
// clauses when those fields are absent.
func TestMNDPSummaryOmitsEmptyParts(t *testing.T) {
	srcMAC, _ := net.ParseMAC("4c:5e:0c:00:00:04")
	payload := mndpPayload("edge-rtr", "", "")
	ev, ok := (MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: mndpFrame(t, srcMAC, net.IP{10, 0, 0, 4}, payload)})
	if !ok {
		t.Fatal("MNDP identity-only announcement not parsed")
	}
	if ev.Summary != "mndp edge-rtr" {
		t.Errorf("Summary = %q, want %q", ev.Summary, "mndp edge-rtr")
	}
	if strings.Contains(ev.Summary, "board") || strings.Contains(ev.Summary, "routeros") {
		t.Errorf("Summary = %q, must omit empty board/version", ev.Summary)
	}
}
