package report

import (
	"testing"

	"silmap/internal/model"
)

// TestUnresolvedNamesCaseAndTrailingDot: ".local" is trimmed after lower-casing
// and one trailing dot is ignored, so these queries are answered by host
// "printer" and are not poisoning candidates.
func TestUnresolvedNamesCaseAndTrailingDot(t *testing.T) {
	hosts := []model.Host{{IP: "192.0.2.5", Hostnames: []string{"printer"}}}
	got := unresolvedNames(hosts, map[string][]string{
		"PRINTER.LOCAL":  {"192.0.2.9"},
		"Printer.local.": {"192.0.2.9"},
		"printer":        {"192.0.2.9"},
	})
	if len(got) != 0 {
		t.Errorf("unresolvedNames = %+v, want none", got)
	}
}

// TestUnresolvedNamesKeepsSpellings: distinct spellings are not merged in the
// output list.
func TestUnresolvedNamesKeepsSpellings(t *testing.T) {
	got := unresolvedNames(nil, map[string][]string{"A.LOCAL": {"192.0.2.9"}, "a": {"192.0.2.9"}})
	if len(got) != 2 || got[0].Name != "A.LOCAL" || got[1].Name != "a" {
		t.Errorf("unresolvedNames = %+v, want both spellings kept", got)
	}
}

func TestHighValueReasonNormalizesName(t *testing.T) {
	for _, n := range []string{"WPAD.LOCAL", "wpad.", "Wpad.Local.", "wpad", "ISATAP."} {
		if highValueReason(n) == "" {
			t.Errorf("highValueReason(%q) is empty, want a reason", n)
		}
	}
	for _, n := range []string{"wpadx", "wpad.corp", ""} {
		if r := highValueReason(n); r != "" {
			t.Errorf("highValueReason(%q) = %q, want empty", n, r)
		}
	}
}
