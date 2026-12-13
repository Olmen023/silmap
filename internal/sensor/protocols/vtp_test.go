package protocols

import (
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// vtpHeader builds the common VTP header plus the fixed domain field: version,
// code, a byte (followers / sequence / reserved), the domain length and the
// 32-byte NUL-padded domain.
func vtpHeader(ver, code, third byte, domain string) []byte {
	b := []byte{ver, code, third, byte(len(domain))}
	d := make([]byte, 32)
	copy(d, domain)
	return append(b, d...)
}

// vtpSummaryBody builds a Summary Advertisement: header, revision, updater IP,
// the 12-byte timestamp and the 16-byte MD5 digest.
func vtpSummaryBody(ver byte, domain string, rev uint32, updater net.IP, ts, digest string) []byte {
	b := vtpHeader(ver, 1, 0, domain)
	b = append(b, byte(rev>>24), byte(rev>>16), byte(rev>>8), byte(rev))
	b = append(b, updater.To4()...)
	b = append(b, []byte(ts)...)
	return append(b, []byte(digest)...)
}

// vtpEntry builds one Subset VLAN-info entry (ethernet, active, MTU 1500)
// with its name padded to a 4-byte boundary.
func vtpEntry(id uint16, name string) []byte {
	padded := (len(name) + 3) / 4 * 4
	e := []byte{byte(12 + padded), 0x00, 0x01, byte(len(name)),
		byte(id >> 8), byte(id), 0x05, 0xdc, 0x00, 0x01, 0x86, byte(id)}
	n := make([]byte, padded)
	copy(n, name)
	return append(e, n...)
}

// vtpSubsetBody builds a Subset Advertisement: header, revision and entries.
func vtpSubsetBody(ver byte, domain string, rev uint32, entries ...[]byte) []byte {
	b := vtpHeader(ver, 2, 1, domain)
	b = append(b, byte(rev>>24), byte(rev>>16), byte(rev>>8), byte(rev))
	for _, e := range entries {
		b = append(b, e...)
	}
	return b
}

// vtpFrame wraps body in an 802.3/LLC/SNAP frame with the VTP protocol ID.
func vtpFrame(tb testing.TB, body []byte) []byte {
	tb.Helper()
	return dtpFrame(tb, dtpSrcMAC, 0x2003, body)
}

// parseVTP parses a VTP frame and fails the test if it is rejected.
func parseVTP(t *testing.T, data []byte) *model.Event {
	t.Helper()
	ev, ok := VTP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok || ev == nil {
		t.Fatal("VTP frame not parsed")
	}
	return ev
}

// rejectVTP asserts the VTP parser refuses data without panicking.
func rejectVTP(t *testing.T, name string, data []byte) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked: %v", name, r)
		}
	}()
	if ev, ok := (VTP{}).Parse(sensor.Frame{Iface: "eth0", Data: data}); ok || ev != nil {
		t.Errorf("%s: parsed as VTP (%+v), want rejected", name, ev)
	}
}

// TestVTPSummary checks a full Summary Advertisement yields every event field
// and the exact summary, and that the MD5 digest never leaks into the event.
func TestVTPSummary(t *testing.T) {
	body := vtpSummaryBody(2, "LAB", 42, net.IP{10, 0, 0, 3}, "251211093000", "s3cr3tdigest1234")
	ev := parseVTP(t, vtpFrame(t, body))
	if ev.Protocol != model.ProtoVTP {
		t.Errorf("Protocol = %q, want %q", ev.Protocol, model.ProtoVTP)
	}
	if ev.Iface != "eth0" {
		t.Errorf("Iface = %q, want eth0", ev.Iface)
	}
	if ev.SrcMAC != "00:1b:0d:00:00:03" {
		t.Errorf("SrcMAC = %q, want 00:1b:0d:00:00:03", ev.SrcMAC)
	}
	if ev.SrcIP != "" {
		t.Errorf("SrcIP = %q, want empty (the updater is not the sender)", ev.SrcIP)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}
	if want := "vtp-v2"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	if len(ev.VLANs) != 0 {
		t.Errorf("VLANs = %v, want none from a Summary", ev.VLANs)
	}
	if want := "vtp v2 summary, domain LAB, revision 42, updater 10.0.0.3"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	// The updater travels apart so the sensor can scope it; the correlator
	// joins it back into the "LAB (revision 42, updater 10.0.0.3)" fact.
	if ev.VTPDomain != "LAB (revision 42)" || ev.VTPUpdater != "10.0.0.3" {
		t.Errorf("VTPDomain, VTPUpdater = %q, %q; want %q, %q", ev.VTPDomain, ev.VTPUpdater, "LAB (revision 42)", "10.0.0.3")
	}
	if s := fmt.Sprintf("%+v", ev); strings.Contains(s, "s3cr3t") {
		t.Errorf("event leaks the MD5 digest: %s", s)
	}
}

// TestVTPSummaryNoUpdater checks a Summary cut right after the revision still
// parses, without an updater.
func TestVTPSummaryNoUpdater(t *testing.T) {
	body := vtpSummaryBody(1, "LAB", 7, net.IP{10, 0, 0, 3}, "", "")[:40]
	ev := parseVTP(t, vtpFrame(t, body))
	if want := "vtp v1 summary, domain LAB, revision 7"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	if ev.VTPDomain != "LAB (revision 7)" || ev.VTPUpdater != "" {
		t.Errorf("VTPDomain, VTPUpdater = %q, %q; want %q, none", ev.VTPDomain, ev.VTPUpdater, "LAB (revision 7)")
	}
	// A Summary without a domain name carries no domain line.
	ev = parseVTP(t, vtpFrame(t, vtpSummaryBody(2, "", 5, net.IP{10, 0, 0, 3}, "", "")))
	if ev.VTPDomain != "" || ev.VTPUpdater != "" {
		t.Errorf("VTPDomain, VTPUpdater = %q, %q; want both empty without a domain", ev.VTPDomain, ev.VTPUpdater)
	}
}

// TestVTPSubsetEthernetOnly checks non-Ethernet entries (the FDDI / Token Ring
// defaults 1002–1005) are left out of the IDs and the names.
func TestVTPSubsetEthernetOnly(t *testing.T) {
	fddi := vtpEntry(1002, "fddi-default")
	fddi[2] = 2 // type FDDI
	trcrf := vtpEntry(1003, "token-ring-default")
	trcrf[2] = 3 // type Token Ring
	body := vtpSubsetBody(2, "LAB", 42, vtpEntry(1, "default"), fddi, trcrf, vtpEntry(10, "USERS"))
	ev := parseVTP(t, vtpFrame(t, body))
	if want := []uint16{1, 10}; !reflect.DeepEqual(ev.VLANs, want) {
		t.Errorf("VLANs = %v, want %v", ev.VLANs, want)
	}
	if want := "vtp v2 subset, domain LAB, revision 42, 2 vlans: default, USERS"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

// TestVTPv3AdvertsMinimal checks VTPv3 Summary and Subset Advertisements,
// whose layout differs from v1/v2, yield only a minimal event (service, role
// and message kind; no domain, VLANs or revision) so a v3-only switch still
// shows up, while v1/v2 still parse fully and v3 Requests and Joins keep
// their domain.
func TestVTPv3AdvertsMinimal(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		body       []byte
	}{
		{"v3 summary", "vtp v3 summary", vtpSummaryBody(3, "LAB", 42, net.IP{10, 0, 0, 3}, "251211093000", "s3cr3tdigest1234")},
		{"v3 subset", "vtp v3 subset", vtpSubsetBody(3, "LAB", 42, vtpEntry(10, "USERS"))},
		// Only the version and code are needed: a bare two-byte v3 advert
		// still yields the minimal event.
		{"bare v3 summary", "vtp v3 summary", []byte{0x03, 0x01}},
		{"bare v3 subset", "vtp v3 subset", []byte{0x03, 0x02}},
	} {
		ev, ok := VTP{}.Parse(sensor.Frame{Iface: "eth0", Data: vtpFrame(t, tc.body)})
		if !ok || ev == nil {
			t.Errorf("%s: not parsed, want a minimal event", tc.name)
			continue
		}
		if ev.Summary != tc.want {
			t.Errorf("%s: Summary = %q, want %q", tc.name, ev.Summary, tc.want)
		}
		if ev.Service != "vtp-v3" || ev.Role != "network-device" || ev.Protocol != model.ProtoVTP {
			t.Errorf("%s: Service/Role/Protocol = %q/%q/%q, want vtp-v3/network-device/%q",
				tc.name, ev.Service, ev.Role, ev.Protocol, model.ProtoVTP)
		}
		if ev.SrcMAC != "00:1b:0d:00:00:03" {
			t.Errorf("%s: SrcMAC = %q, want 00:1b:0d:00:00:03", tc.name, ev.SrcMAC)
		}
		if ev.VTPDomain != "" || len(ev.VLANs) != 0 {
			t.Errorf("%s: VTPDomain = %q, VLANs = %v, want neither from an undecoded v3 advert", tc.name, ev.VTPDomain, ev.VLANs)
		}
		if s := fmt.Sprintf("%+v", ev); strings.Contains(s, "LAB") || strings.Contains(s, "42") || strings.Contains(s, "s3cr3t") {
			t.Errorf("%s: event carries undecoded v3 fields: %s", tc.name, s)
		}
	}
	parseVTP(t, vtpFrame(t, vtpSummaryBody(1, "LAB", 42, net.IP{10, 0, 0, 3}, "", "")))
	parseVTP(t, vtpFrame(t, vtpSubsetBody(1, "LAB", 42, vtpEntry(10, "USERS"))))
	ev := parseVTP(t, vtpFrame(t, vtpHeader(3, 3, 0, "LAB")))
	if want := "vtp v3 request, domain LAB"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	if ev.VTPDomain != "" {
		t.Errorf("VTPDomain = %q, want empty for a request", ev.VTPDomain)
	}
}

// TestVTPSubset checks a Subset with four VLANs yields their sorted IDs and
// the names in the summary.
func TestVTPSubset(t *testing.T) {
	body := vtpSubsetBody(2, "LAB", 42,
		vtpEntry(1, "default"), vtpEntry(10, "USERS"), vtpEntry(20, "VOICE"), vtpEntry(99, "MGMT"))
	ev := parseVTP(t, vtpFrame(t, body))
	if want := []uint16{1, 10, 20, 99}; !reflect.DeepEqual(ev.VLANs, want) {
		t.Errorf("VLANs = %v, want %v", ev.VLANs, want)
	}
	if want := "vtp v2 subset, domain LAB, revision 42, 4 vlans: default, USERS, VOICE, MGMT"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	if want := "vtp-v2"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
}

// TestVTPSubsetSortDedupe checks out-of-order and repeated VLAN IDs come out
// sorted and unique.
func TestVTPSubsetSortDedupe(t *testing.T) {
	body := vtpSubsetBody(2, "LAB", 1, vtpEntry(99, "MGMT"), vtpEntry(10, "USERS"), vtpEntry(99, "MGMT"))
	ev := parseVTP(t, vtpFrame(t, body))
	if want := []uint16{10, 99}; !reflect.DeepEqual(ev.VLANs, want) {
		t.Errorf("VLANs = %v, want %v", ev.VLANs, want)
	}
}

// TestVTPSubsetShortEntry checks an entry whose length is below 12 stops the
// walk without panicking and keeps the entries before it.
func TestVTPSubsetShortEntry(t *testing.T) {
	bad := []byte{0x08, 0x00, 0x01, 0x00, 0x00, 0x14, 0x05, 0xdc, 0, 0, 0, 0}
	body := vtpSubsetBody(2, "LAB", 42, vtpEntry(1, "default"), vtpEntry(10, "USERS"), bad, vtpEntry(30, "LATE"))
	ev := parseVTP(t, vtpFrame(t, body))
	if want := []uint16{1, 10}; !reflect.DeepEqual(ev.VLANs, want) {
		t.Errorf("VLANs = %v, want %v", ev.VLANs, want)
	}
	// An entry that runs past the payload also stops the walk.
	past := vtpEntry(30, "LATE")
	past[0] = 0xff
	ev = parseVTP(t, vtpFrame(t, vtpSubsetBody(2, "LAB", 42, vtpEntry(1, "default"), past)))
	if want := []uint16{1}; !reflect.DeepEqual(ev.VLANs, want) {
		t.Errorf("VLANs = %v, want %v", ev.VLANs, want)
	}
}

// TestVTPSubsetReservedIDs checks VLAN 0 and 4095 are excluded.
func TestVTPSubsetReservedIDs(t *testing.T) {
	body := vtpSubsetBody(2, "LAB", 42, vtpEntry(0, "zero"), vtpEntry(20, "VOICE"), vtpEntry(4095, "high"))
	ev := parseVTP(t, vtpFrame(t, body))
	if want := []uint16{20}; !reflect.DeepEqual(ev.VLANs, want) {
		t.Errorf("VLANs = %v, want %v", ev.VLANs, want)
	}
	if want := "vtp v2 subset, domain LAB, revision 42, 1 vlans: VOICE"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

// TestVTPSubsetNameSanitized checks VLAN names lose non-printable bytes and
// are capped at 32 bytes, and that only the first 8 names are listed.
func TestVTPSubsetNameSanitized(t *testing.T) {
	var entries [][]byte
	entries = append(entries, vtpEntry(2, "a\x01b\nc"), vtpEntry(3, strings.Repeat("N", 40)))
	for id := uint16(100); id < 110; id++ {
		entries = append(entries, vtpEntry(id, fmt.Sprintf("v%d", id)))
	}
	ev := parseVTP(t, vtpFrame(t, vtpSubsetBody(2, "LAB", 3, entries...)))
	if len(ev.VLANs) != 12 {
		t.Errorf("VLANs = %v, want 12", ev.VLANs)
	}
	want := "vtp v2 subset, domain LAB, revision 3, 12 vlans: abc, " + strings.Repeat("N", 32) +
		", v100, v101, v102, v103, v104, v105"
	if ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

// TestVTPRequestJoin checks Advertisement Requests and Joins carry only the
// header and the domain.
func TestVTPRequestJoin(t *testing.T) {
	req := append(vtpHeader(2, 3, 0, "LAB"), 0x00, 0x01)
	ev := parseVTP(t, vtpFrame(t, req))
	if want := "vtp v2 request, domain LAB"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	if want := "vtp-v2"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	join := vtpHeader(3, 4, 0, "LAB")
	ev = parseVTP(t, vtpFrame(t, join))
	if want := "vtp v3 join, domain LAB"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	// A header too short for the domain still yields an event, without it.
	ev = parseVTP(t, vtpFrame(t, []byte{0x01, 0x03, 0x00, 0x03, 'L'}))
	if want := "vtp v1 request"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}

// TestVTPRejects checks unknown codes, bad versions and truncated Summaries
// are refused.
func TestVTPRejects(t *testing.T) {
	full := vtpSummaryBody(2, "LAB", 42, net.IP{10, 0, 0, 3}, "251211093000", "s3cr3tdigest1234")
	code9 := append([]byte(nil), full...)
	code9[1] = 9
	ver7 := append([]byte(nil), full...)
	ver7[0] = 7
	ver0 := append([]byte(nil), full...)
	ver0[0] = 0
	rejectVTP(t, "code 9", vtpFrame(t, code9))
	rejectVTP(t, "version 7", vtpFrame(t, ver7))
	rejectVTP(t, "version 0", vtpFrame(t, ver0))
	rejectVTP(t, "summary truncated to 30", vtpFrame(t, full[:30]))
	rejectVTP(t, "subset truncated to 30", vtpFrame(t, vtpSubsetBody(2, "LAB", 1)[:30]))
	rejectVTP(t, "empty", vtpFrame(t, nil))
	rejectVTP(t, "one byte", vtpFrame(t, []byte{0x02}))
}

// TestVTPIgnoresOtherFrames checks DTP (SNAP 0x2004), CDP (0x2000), a non-Cisco
// OUI and non-SNAP frames are not VTP, and that a VTP frame is not DTP or CDP.
func TestVTPIgnoresOtherFrames(t *testing.T) {
	rejectVTP(t, "dtp", dtpFrame(t, dtpSrcMAC, 0x2004, dtpBody(cdpTLV(0x0002, []byte{0x03}))))
	for i, s := range cdpSeeds(t) {
		rejectVTP(t, fmt.Sprintf("cdp #%d", i), s)
	}
	for i, s := range stpSeeds(t) {
		rejectVTP(t, fmt.Sprintf("stp #%d", i), s)
	}
	for i, s := range arpSeeds(t) {
		rejectVTP(t, fmt.Sprintf("arp #%d", i), s)
	}
	otherOUI := vtpFrame(t, vtpSummaryBody(2, "LAB", 42, net.IP{10, 0, 0, 3}, "", ""))
	otherOUI[19] = 0x01 // OUI 00:00:0c -> 00:00:01
	rejectVTP(t, "other oui", otherOUI)

	vtp := vtpFrame(t, vtpSubsetBody(2, "LAB", 42, vtpEntry(1, "default")))
	if _, ok := (DTP{}).Parse(sensor.Frame{Iface: "eth0", Data: vtp}); ok {
		t.Error("VTP frame parsed as DTP")
	}
	if _, ok := (CDP{}).Parse(sensor.Frame{Iface: "eth0", Data: vtp}); ok {
		t.Error("VTP frame parsed as CDP")
	}
}
