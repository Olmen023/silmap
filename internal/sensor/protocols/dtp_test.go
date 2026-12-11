package protocols

import (
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// dtpFrame wraps body (DTP version byte + TLVs) in an 802.3/LLC/SNAP frame
// with the Cisco OUI and the given SNAP protocol ID, sent to the Cisco
// multicast 01:00:0c:cc:cc:cc.
func dtpFrame(tb testing.TB, src net.HardwareAddr, pid uint16, body []byte) []byte {
	tb.Helper()
	llcSnap := []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, byte(pid >> 8), byte(pid)}
	payload := append(llcSnap, body...)
	eth := &layers.Ethernet{
		SrcMAC:       src,
		DstMAC:       net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc},
		EthernetType: layers.EthernetTypeLLC,
	}
	return serialize(tb, eth, gopacket.Payload(payload))
}

// dtpBody builds a DTP payload: version 1 followed by the given TLVs.
func dtpBody(tlvs ...[]byte) []byte {
	b := []byte{0x01}
	for _, t := range tlvs {
		b = append(b, t...)
	}
	return b
}

// parseDTP parses a DTP frame and fails the test if it is rejected.
func parseDTP(t *testing.T, data []byte) *model.Event {
	t.Helper()
	ev, ok := DTP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok || ev == nil {
		t.Fatal("DTP frame not parsed")
	}
	return ev
}

var dtpSrcMAC = net.HardwareAddr{0x00, 0x1b, 0x0d, 0x00, 0x00, 0x03}

// TestDTPParse checks a full desirable/access frame with domain, status, type
// and neighbor TLVs yields every event field and the exact summary.
func TestDTPParse(t *testing.T) {
	body := dtpBody(
		cdpTLV(0x0001, []byte("LAB")),
		cdpTLV(0x0002, []byte{0x03}),
		cdpTLV(0x0003, []byte{0xa5}),
		cdpTLV(0x0004, dtpSrcMAC),
	)
	ev := parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, body))
	if ev.Protocol != model.ProtoDTP {
		t.Errorf("Protocol = %q, want %q", ev.Protocol, model.ProtoDTP)
	}
	if ev.Iface != "eth0" {
		t.Errorf("Iface = %q, want eth0", ev.Iface)
	}
	if ev.SrcMAC != "00:1b:0d:00:00:03" {
		t.Errorf("SrcMAC = %q, want 00:1b:0d:00:00:03", ev.SrcMAC)
	}
	if ev.SrcIP != "" {
		t.Errorf("SrcIP = %q, want empty (DTP carries no IP)", ev.SrcIP)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	if want := "dtp-desirable/access"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	if want := "dtp, mode desirable, access, vtp domain LAB, type 0xa5"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

// TestDTPModes checks the status byte maps to the admin mode and trunk bit.
func TestDTPModes(t *testing.T) {
	cases := []struct {
		status byte
		want   string
	}{
		{0x81, "dtp-on/trunk"},
		{0x04, "dtp-auto/access"},
		{0x05, "dtp-nonegotiate/access"},
		{0x02, "dtp-off/access"},
		{0x07, "dtp-unknown/access"},
	}
	for _, c := range cases {
		ev := parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, dtpBody(cdpTLV(0x0002, []byte{c.status}))))
		if ev.Service != c.want {
			t.Errorf("status 0x%02x: Service = %q, want %q", c.status, ev.Service, c.want)
		}
	}
}

// TestDTPNoStatus checks a frame without a status TLV reports an unknown mode.
func TestDTPNoStatus(t *testing.T) {
	ev := parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, dtpBody(cdpTLV(0x0001, []byte("LAB")))))
	if want := "dtp-unknown/access"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	if want := "dtp, mode unknown, access, vtp domain LAB"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

// TestDTPDomainNULPadding checks trailing NUL padding is stripped from the
// domain, and an all-NUL domain counts as no domain.
func TestDTPDomainNULPadding(t *testing.T) {
	ev := parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, dtpBody(
		cdpTLV(0x0001, []byte("LAB\x00\x00\x00\x00\x00")),
		cdpTLV(0x0002, []byte{0x03}),
	)))
	if strings.Contains(ev.Summary, "\x00") {
		t.Errorf("Summary %q contains NUL bytes", ev.Summary)
	}
	if want := "dtp, mode desirable, access, vtp domain LAB"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}

	ev = parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, dtpBody(
		cdpTLV(0x0001, make([]byte, 32)),
		cdpTLV(0x0002, []byte{0x03}),
	)))
	if strings.Contains(ev.Summary, "vtp domain") {
		t.Errorf("Summary = %q, want no vtp domain for an all-NUL domain", ev.Summary)
	}
}

// TestDTPDomainCapped checks an oversized domain is cut to 64 bytes.
func TestDTPDomainCapped(t *testing.T) {
	long := strings.Repeat("D", 200)
	ev := parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, dtpBody(cdpTLV(0x0001, []byte(long)))))
	if want := "dtp, mode unknown, access, vtp domain " + strings.Repeat("D", 64); ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

// TestDTPIgnoresCDP checks a CDP frame (SNAP 0x2000) is not DTP, and a DTP
// frame (SNAP 0x2004) is not CDP.
func TestDTPIgnoresCDP(t *testing.T) {
	for i, s := range cdpSeeds(t) {
		if _, ok := (DTP{}).Parse(sensor.Frame{Iface: "eth0", Data: s}); ok {
			t.Errorf("CDP frame #%d parsed as DTP", i)
		}
	}
	dtp := dtpFrame(t, dtpSrcMAC, 0x2004, dtpBody(cdpTLV(0x0002, []byte{0x03})))
	if _, ok := (CDP{}).Parse(sensor.Frame{Iface: "eth0", Data: dtp}); ok {
		t.Error("DTP frame parsed as CDP")
	}
}

// TestDTPIgnoresNonSNAP rejects an STP BPDU (LLC 42 42 03, no SNAP) and a
// plain ARP frame.
func TestDTPIgnoresNonSNAP(t *testing.T) {
	inputs := stpSeeds(t)
	inputs = append(inputs, arpSeeds(t)...)
	for i, s := range inputs {
		if _, ok := (DTP{}).Parse(sensor.Frame{Iface: "eth0", Data: s}); ok {
			t.Errorf("non-SNAP frame #%d parsed as DTP", i)
		}
	}
}

// TestDTPMalformedTLVs checks a TLV whose length is below the 4-byte header,
// or runs past the payload, stops the walk without panicking and keeps the
// TLVs parsed before it.
func TestDTPMalformedTLVs(t *testing.T) {
	status := cdpTLV(0x0002, []byte{0x81})
	cases := map[string][]byte{
		"length below 4":   dtpBody(status, []byte{0x00, 0x01, 0x00, 0x02, 'X', 'Y'}),
		"length past end":  dtpBody(status, []byte{0x00, 0x01, 0x00, 0x40, 'L', 'A', 'B'}),
		"truncated header": dtpBody(status, []byte{0x00, 0x01, 0x00}),
	}
	for name, body := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panicked: %v", name, r)
				}
			}()
			ev, ok := DTP{}.Parse(sensor.Frame{Iface: "eth0", Data: dtpFrame(t, dtpSrcMAC, 0x2004, body)})
			if !ok || ev == nil {
				t.Errorf("%s: want an event from the valid header", name)
				return
			}
			if want := "dtp-on/trunk"; ev.Service != want {
				t.Errorf("%s: Service = %q, want %q", name, ev.Service, want)
			}
			if strings.Contains(ev.Summary, "vtp domain") {
				t.Errorf("%s: Summary = %q, want no domain from a bad TLV", name, ev.Summary)
			}
		}()
	}
}

// TestDTPOtherVersion checks a non-1 version is still parsed best-effort.
func TestDTPOtherVersion(t *testing.T) {
	body := dtpBody(cdpTLV(0x0002, []byte{0x04}))
	body[0] = 0x02
	ev := parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, body))
	if want := "dtp-auto/access"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
}

// TestDTPEmptyPayload checks an empty or header-only payload does not panic.
func TestDTPEmptyPayload(t *testing.T) {
	for _, body := range [][]byte{nil, {0x01}} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panicked on payload %v: %v", body, r)
				}
			}()
			DTP{}.Parse(sensor.Frame{Iface: "eth0", Data: dtpFrame(t, dtpSrcMAC, 0x2004, body)})
		}()
	}
}
