package sensor

import (
	"testing"

	"silmap/internal/model"
)

// TestScrubNBTNSSummaryLabels: an NBT-NS summary that repeats a NetBIOS name
// that is, whole, an out-of-scope inet_aton address loses it whatever the
// opcode (a release fills no Hostname), counted under "summary".
func TestScrubNBTNSSummaryLabels(t *testing.T) {
	s := &Sensor{roe: loadTestROE(t)}
	for in, want := range map[string]string{
		"nbt-ns release 134744072<20>":  "nbt-ns release [out of scope]<20>",
		"nbt-ns response 0x8080808<00>": "nbt-ns response [out of scope]<00>",
		"nbt-ns release 167772165<20>":  "nbt-ns release 167772165<20>", // 10.0.0.5, in scope
		"nbt-ns release FILESRV<20>":    "nbt-ns release FILESRV<20>",
	} {
		ev := model.Event{Protocol: model.ProtoNBTNS, Summary: in}
		s.removed = nil
		s.scopeFacts(&ev)
		if ev.Summary != want {
			t.Errorf("Summary %q -> %q, want %q", in, ev.Summary, want)
		}
		if got := s.removed["summary"]; (want != in) != (got == 1) {
			t.Errorf("%q: summary count = %d", in, got)
		}
	}
}

// TestScrubNetDomainWhole: the DHCP domain name is read like a host name, so a
// whole inet_aton value out of scope is dropped (and counted).
func TestScrubNetDomainWhole(t *testing.T) {
	s := &Sensor{roe: loadTestROE(t)}
	ev := model.Event{NetDomain: "3232237833"}
	s.scopeFacts(&ev)
	if ev.NetDomain != "" || s.removed["net-domain"] != 1 {
		t.Errorf("NetDomain = %q, count %v; want it dropped", ev.NetDomain, s.removed)
	}
	ev = model.Event{NetDomain: "corp.example"}
	s.scopeFacts(&ev)
	if ev.NetDomain != "corp.example" {
		t.Errorf("NetDomain = %q, want it kept", ev.NetDomain)
	}
}

// TestScrubNameDropsLabelOnly: a name left as the label plus dots, ".local" or
// ".arpa" is dropped like a bare label, in every name field.
func TestScrubNameDropsLabelOnly(t *testing.T) {
	s := &Sensor{roe: loadTestROE(t)}
	for _, in := range []string{"8.8.8.8.", "8.8.8.8.local", "8.8.8.8.LOCAL.", "8.8.8.8.local.arpa"} {
		ev := model.Event{Hostname: in, Query: in, Domain: in, NetDomain: in, Device: in}
		s.removed = nil
		s.scopeFacts(&ev)
		if ev.Hostname != "" || ev.Query != "" || ev.Domain != "" || ev.NetDomain != "" || ev.Device != "" {
			t.Errorf("%q: kept %+v", in, ev)
		}
		for _, f := range []string{"hostname", "query", "domain", "net-domain", "device"} {
			if s.removed[f] != 1 {
				t.Errorf("%q: removed[%s] = %d, want 1", in, f, s.removed[f])
			}
		}
	}
	if got := s.scrubName("host.8.8.8.8.local"); got != "host.[out of scope].local" {
		t.Errorf("a name with other labels = %q, want it kept", got)
	}
}

// TestScrubNBTNSSuffixKept: a NetBIOS name that is a small number ("20<20>")
// is replaced in its label without the "<20>" suffix being read as an address
// of its own, and counts once.
func TestScrubNBTNSSuffixKept(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"nbt-ns release 20<20>", "nbt-ns release [out of scope]<20>"},
		{"nbt-ns release 1<01>", "nbt-ns release [out of scope]<01>"},
	} {
		s := &Sensor{roe: loadTestROE(t)}
		ev := model.Event{Protocol: model.ProtoNBTNS, Summary: c.in}
		s.scopeFacts(&ev)
		if ev.Summary != c.want {
			t.Errorf("Summary(%q) = %q, want %q", c.in, ev.Summary, c.want)
		}
		if n := s.removed["summary"]; n != 1 {
			t.Errorf("summary count for %q = %d, want 1", c.in, n)
		}
	}
}
