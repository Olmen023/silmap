package sensor

import (
	"reflect"
	"strings"
	"testing"

	"silmap/internal/model"
)

// TestFilterReportLongOSSignal: a signal is "protocol:hint", longer than the
// text cap when the hint is near it; the filter must scrub the hint alone, so
// what the sensor kept at ingest passes unchanged.
func TestFilterReportLongOSSignal(t *testing.T) {
	r := loadTestROE(t)
	long := func(head, tail string) string { return head + strings.Repeat("x", maxText-len(head)-len(tail)) + tail }
	for _, hint := range []string{long("MSFT 5.0 ", " 10.0.0.123"), long("MSFT 5.0 ", "zz"), ":10.0.0.5"} {
		s := &Sensor{roe: r}
		ev := model.Event{OSHint: hint}
		s.scopeFacts(&ev)
		if ev.OSHint != hint {
			t.Fatalf("ingest changed %q to %q", hint, ev.OSHint)
		}
		in := []string{"dhcp:" + hint}
		out, removed := FilterReport(r, ReportData{Hosts: []model.Host{{IP: "10.0.0.5", OSSignals: in}}})
		if got := out.Hosts[0].OSSignals; !reflect.DeepEqual(got, in) || len(removed) != 0 {
			t.Errorf("signals = %q, removed %v, want %q untouched", got, removed, in)
		}
	}
}

// TestFilterReportOSSignalAddresses: splitting at the prefix must not let an
// address through, in the hint or in what only looks like a prefix.
func TestFilterReportOSSignalAddresses(t *testing.T) {
	r := loadTestROE(t)
	out, _ := FilterReport(r, ReportData{Hosts: []model.Host{{IP: "10.0.0.5", OSSignals: []string{
		"dhcp:at 192.168.1.1", "2001:db9::1", "fe80::1", "8.8.8.8:80", "dhcp::::ffff:8.8.8.8"}}}})
	for _, sig := range out.Hosts[0].OSSignals {
		for _, leak := range []string{"192.168", "db9", "fe80", "8.8"} {
			if strings.Contains(sig, leak) {
				t.Errorf("signal %q keeps an out-of-scope address", sig)
			}
		}
	}
}
