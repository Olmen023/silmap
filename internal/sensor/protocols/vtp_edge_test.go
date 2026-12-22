package protocols

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"silmap/internal/sensor"
)

// TestVTPEdgeCases checks truncated headers, out-of-range versions and
// Request/Join messages whose domain field is missing or cut short.
func TestVTPEdgeCases(t *testing.T) {
	full := vtpSummaryBody(2, "lab", 5, net.IP{192, 0, 2, 3}, "000000000000", "0123456789abcdef")
	cases := []struct {
		name        string
		body        []byte
		wantOK      bool
		wantSummary string
		wantDomain  string
	}{
		{"version 4", vtpHeader(4, 3, 0, "lab"), false, "", ""},
		{"code 0", vtpHeader(2, 0, 0, "lab"), false, "", ""},
		{"Summary of 39 bytes", full[:39], false, "", ""},
		{"Subset of 39 bytes", vtpSubsetBody(2, "lab", 5)[:39], false, "", ""},
		{"Request of 2 bytes: no domain", []byte{2, 3}, true, "vtp v2 request", ""},
		{"Request with domain length larger than the payload", []byte{2, 3, 0, 8, 'l', 'a', 'b'}, true, "vtp v2 request", ""},
		{"Request with length 200 is capped at 32", append([]byte{2, 3, 0, 200}, bytes.Repeat([]byte("d"), 32)...), true,
			"vtp v2 request, domain " + strings.Repeat("d", 32), ""},
		{"Request with a complete domain", vtpHeader(2, 3, 0, "lab"), true, "vtp v2 request, domain lab", ""},
		{"Summary of 40 bytes: no updater", vtpSummaryBody(2, "lab", 7, net.IP{}, "", ""), true,
			"vtp v2 summary, domain lab, revision 7", "lab (revision 7)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, ok := (VTP{}).Parse(sensor.Frame{Iface: "eth0", Data: vtpFrame(t, c.body)})
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v (ev=%+v)", ok, c.wantOK, ev)
			}
			if !ok {
				if ev != nil {
					t.Errorf("non-nil event with ok=false: %+v", ev)
				}
				return
			}
			if ev.Summary != c.wantSummary || ev.VTPDomain != c.wantDomain {
				t.Errorf("Summary / VTPDomain = %q / %q, want %q / %q", ev.Summary, ev.VTPDomain, c.wantSummary, c.wantDomain)
			}
			if ev.VTPUpdater != "" {
				t.Errorf("VTPUpdater = %q, want empty", ev.VTPUpdater)
			}
			if ev.Role != "network-device" || ev.SrcMAC != dtpSrcMAC.String() {
				t.Errorf("Role / SrcMAC = %q / %q", ev.Role, ev.SrcMAC)
			}
		})
	}
}

// TestVTPSubsetEntryEdgeCases checks the walk over VLAN entries when a name
// length is larger than the entry itself.
func TestVTPSubsetEntryEdgeCases(t *testing.T) {
	nameOver := vtpEntry(50, "abcd")
	nameOver[3] = 200 // the name length exceeds the entry
	cases := []struct {
		name      string
		entries   [][]byte
		wantVLANs []uint16
		wantSum   string
	}{
		{"no entries", nil, nil, "vtp v2 subset, domain lab, revision 3, 0 vlans"},
		{"name length larger than the entry is capped", [][]byte{nameOver}, []uint16{50},
			"vtp v2 subset, domain lab, revision 3, 1 vlans: abcd"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := parseVTP(t, vtpFrame(t, vtpSubsetBody(2, "lab", 3, c.entries...)))
			if ev.Summary != c.wantSum {
				t.Errorf("Summary = %q, want %q", ev.Summary, c.wantSum)
			}
			if len(ev.VLANs) != len(c.wantVLANs) {
				t.Fatalf("VLANs = %v, want %v", ev.VLANs, c.wantVLANs)
			}
			for i := range c.wantVLANs {
				if ev.VLANs[i] != c.wantVLANs[i] {
					t.Errorf("VLANs = %v, want %v", ev.VLANs, c.wantVLANs)
				}
			}
		})
	}
}
