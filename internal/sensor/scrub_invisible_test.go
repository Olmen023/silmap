package sensor

import (
	"strings"
	"testing"

	"silmap/internal/model"
)

// TestScrubInvisibleSplit: an invisible character must not hide an
// out-of-scope address from the scrub, at ingest or at report time; text with
// no such address keeps every character.
func TestScrubInvisibleSplit(t *testing.T) {
	s := &Sensor{roe: loadROEWithCIDRs(t, `["10.0.0.0/24","2001:db8::/32"]`)}
	// ZWJ, ZWNJ, variation selectors (both blocks), grapheme joiner,
	// deprecated format controls, Hangul fillers, Khmer and Mongolian
	// invisibles, a reserved default-ignorable, several in a row.
	for _, sep := range []string{"\u200d", "\u200c", "\ufe00", "\ufe0f", "\U000e0100", "\U000e01ef", "\u034f",
		"\u206a", "\u206f", "\u115f", "\u1160", "\u3164", "\uffa0", "\u17b4", "\u180b", "\ufff0",
		"\u2800", "\U0001d159", "\U00016fe4", "\U00013440", "\u200d\ufe0f\u200c"} {
		for _, addr := range [][2]string{
			{"8.8.8", ".8"}, {"2001:db9:", ":1"}, {"0xC0.0xA8", ".1.1"}, {"[2001:db9::", "1]:80"},
			{"9.9.168.192.in-addr", ".arpa"}, {"aa:bb 8.8.", "8.8:cc"}, {"::ffff:8.8.", "8.8"},
		} {
			in := "gw " + addr[0] + sep + addr[1]
			if got, want := s.scrubName(in), s.scrubName("gw "+addr[0]+addr[1]); got != want || !strings.Contains(got, outOfScope) {
				t.Errorf("scrubName(%q) = %q, want %q", in, got, want)
			}
		}
		ev := model.Event{Protocol: model.ProtoNBTNS, Hostname: "3232" + sep + "235777",
			Query: "8.8" + sep + ".8.8", Domain: "1.1" + sep + ".1.1", NetDomain: "9.9." + sep + "9.9",
			Device: "d 8.8.8" + sep + ".8", OSHint: "o 8.8.8" + sep + ".8", VTPDomain: "v 8.8.8" + sep + ".8",
			Service: "3232" + sep + "235777<20>",
			Summary: "nbt-ns release 1347" + sep + "44072<20> also 3232" + sep + "235777, 8.8.8" + sep + ".8"}
		s.scopeFacts(&ev)
		if ev.Hostname != "" || ev.Query != "" || ev.Domain != "" || ev.NetDomain != "" {
			t.Errorf("sep %+q: names kept: %+q %+q %+q %+q", sep, ev.Hostname, ev.Query, ev.Domain, ev.NetDomain)
		}
		for _, v := range []string{ev.Device, ev.OSHint, ev.VTPDomain, ev.Service, ev.Summary} {
			bare := strings.ReplaceAll(v, sep, "")
			for _, leak := range []string{"8.8.8.8", "3232235777", "134744072"} {
				if strings.Contains(bare, leak) {
					t.Errorf("sep %+q: %q left in %+q", sep, leak, v)
				}
			}
		}
	}
	for _, keep := range []string{
		"\U0001F468\u200d\U0001F469\u200d\U0001F467 NAS \u2764\ufe0f 1\ufe0f\u20e3",
		"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 srv 10.0.0.5",
		"gw 10.0.0.\u200d50", "2001:db8::\u200c1", "3232\u200d in 1677\u200d72165",
	} {
		if got := s.scrubName(keep); got != keep {
			t.Errorf("scrubName(%+q) = %+q, want it unchanged", keep, got)
		}
	}
}

// TestScrubKeepsJoinersBesideAddress: an address that is not split is
// redacted and the rest of the text keeps its joiners.
func TestScrubKeepsJoinersBesideAddress(t *testing.T) {
	s := &Sensor{roe: loadTestROE(t)}
	const family, persian = "\U0001F468\u200d\U0001F469", "\u0645\u06cc\u200c\u062e"
	for in, want := range map[string]string{
		"gw 8.8.8.8 " + family:      "gw " + outOfScope + " " + family,
		persian + " 8.8.8.8":        persian + " " + outOfScope,
		"8.8.8.8\u200d":             "", // nothing but the address
		"a 8.8.8\u200d.8 " + family: "a " + outOfScope + " \U0001F468\U0001F469",
	} {
		got := s.scrubName(in)
		if got != want || s.scrubName(got) != got {
			t.Errorf("scrubName(%+q) = %+q, want %+q, stable", in, got, want)
		}
	}
	in := persian + " for " + outOfScope
	if got := scrubNamed(persian+" for 3232235777", []string{"3232235777"}); got != in {
		t.Errorf("scrubNamed = %+q, want %+q", got, in)
	}
}

// TestScrubInvisiblePastCap: invisible characters or a padding of spaces
// counted by the 255-rune cap must not cut a dropped name short in the texts
// that repeat it.
func TestScrubInvisiblePastCap(t *testing.T) {
	r := loadTestROE(t)
	for _, name := range []string{
		"323223577" + strings.Repeat("\u200d", 240) + "7",
		strings.Repeat(" ", 234) + "3232235777",
	} {
		ev := model.Event{Protocol: model.ProtoLLMNR, Hostname: name, Service: name, Summary: "llmnr query " + name}
		(&Sensor{roe: r}).scopeFacts(&ev)
		out, _ := FilterReport(r, ReportData{Hosts: []model.Host{{IP: "10.0.0.5", Hostnames: []string{name},
			Services: []string{name + "<20>", "seen for address " + name}}}})
		for _, v := range append(out.Hosts[0].Services, ev.Hostname, ev.Service, ev.Summary) {
			if strings.Contains(v, "323223577") {
				t.Errorf("dropped name left in %+q", v)
			}
		}
	}
}

// TestNBTLabelInvisibleSplit: a split NetBIOS name that is an address is
// found in its label when no other field holds it.
func TestNBTLabelInvisibleSplit(t *testing.T) {
	r := loadTestROE(t)
	ev := model.Event{Protocol: model.ProtoNBTNS, Summary: "nbt-ns release 1347\u200d44072<20>"}
	(&Sensor{roe: r}).scopeFacts(&ev)
	if want := "nbt-ns release " + outOfScope + "<20>"; ev.Summary != want {
		t.Errorf("summary = %+q, want %q", ev.Summary, want)
	}
	// 151587081 is 9.9.9.9: the label names it, the other service repeats it.
	out, _ := FilterReport(r, ReportData{Hosts: []model.Host{{IP: "10.0.0.5",
		Services: []string{"1515\u200d87081<20>", "for 151587081"}}}})
	for _, v := range out.Hosts[0].Services {
		if !strings.Contains(v, outOfScope) {
			t.Errorf("service %+q keeps the address", v)
		}
	}
}

// TestFilterReportInvisibleSplit: the report-time filter sees through
// invisible characters in the texts it reads from the store.
func TestFilterReportInvisibleSplit(t *testing.T) {
	r := loadTestROE(t)
	out, removed := FilterReport(r, ReportData{Hosts: []model.Host{{IP: "10.0.0.5",
		Hostnames: []string{"8.8.8\u200d.8"}, Services: []string{"1347\u200d44072<20>"},
		OSSignals: []string{"dhcp:8.8.8\ufe0f.8"}}}})
	h := out.Hosts[0]
	if len(h.Hostnames) != 0 || len(h.OSSignals) != 0 || len(h.Services) != 1 || h.Services[0] != outOfScope+"<20>" {
		t.Errorf("host = %+v, removed %v", h, removed)
	}
}
