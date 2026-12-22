package protocols

import (
	"net"
	"testing"
)

// TestVTPSummaryUnspecifiedUpdater checks a Summary whose updater is 0.0.0.0
// (no recorded updater) reports no updater, while a real updater still does.
func TestVTPSummaryUnspecifiedUpdater(t *testing.T) {
	ev := parseVTP(t, vtpFrame(t, vtpSummaryBody(2, "LAB", 7, net.IP{0, 0, 0, 0}, "251211093000", "0123456789abcdef")))
	if want := "vtp v2 summary, domain LAB, revision 7"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	if want := "LAB (revision 7)"; ev.VTPDomain != want {
		t.Errorf("VTPDomain = %q, want %q", ev.VTPDomain, want)
	}
	if ev.VTPUpdater != "" {
		t.Errorf("VTPUpdater = %q, want empty for 0.0.0.0", ev.VTPUpdater)
	}
	if want := "vtp-v2"; ev.Service != want {
		t.Errorf("Service = %q, want %q", ev.Service, want)
	}
	if ev.Role != "network-device" {
		t.Errorf("Role = %q, want network-device", ev.Role)
	}

	// Control: a real updater is still reported.
	ev = parseVTP(t, vtpFrame(t, vtpSummaryBody(2, "LAB", 7, net.IP{10, 0, 0, 3}, "251211093000", "0123456789abcdef")))
	if want := "vtp v2 summary, domain LAB, revision 7, updater 10.0.0.3"; ev.Summary != want {
		t.Errorf("control Summary = %q, want %q", ev.Summary, want)
	}
	if ev.VTPUpdater != "10.0.0.3" {
		t.Errorf("control VTPUpdater = %q, want 10.0.0.3", ev.VTPUpdater)
	}
}
