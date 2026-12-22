package sensor

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// TestScrubNamedDecodesNamesOnce: the dropped names are decoded once a call,
// not once for every run of the text.
func TestScrubNamedDecodesNamesOnce(t *testing.T) {
	var named []string
	for i := 0; i < 64; i++ {
		named = append(named, fmt.Sprint(3232235777+i))
	}
	txt := strings.Repeat("1 ", 120) + "0xC0A80101"
	if got, want := scrubNamed(txt, named), strings.Repeat("1 ", 120)+outOfScope; got != want {
		t.Fatalf("scrubNamed = %q, want %q", got, want)
	}
	// Decoding per run costs 121 runs x 64 names.
	if n := testing.AllocsPerRun(5, func() { scrubNamed(txt, named) }); n > 2000 {
		t.Errorf("scrubNamed made %.0f allocations", n)
	}
}

// TestFilterMergesRedactedNamesOnce: many stored names that redact to one have
// their queriers merged in one go, not copied again for each name. It compares
// two sizes because the race detector inflates every allocation figure.
func TestFilterMergesRedactedNamesOnce(t *testing.T) {
	r := loadROEWithCIDRs(t, `["10.0.0.0/8"]`)
	allocated := func(names int) uint64 {
		queriers := map[string][]string{}
		for i := 0; i < names; i++ {
			var qs []string
			for j := 0; j < 50; j++ {
				qs = append(qs, fmt.Sprintf("10.0.%d.%d", i, j))
			}
			queriers[fmt.Sprintf("srv 8.8.8.%d", i)] = qs
		}
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		out, _ := FilterReport(r, ReportData{Queriers: queriers})
		runtime.ReadMemStats(&b)
		if len(out.Queriers) != 1 {
			t.Fatalf("names = %d, want the %d redacted to one", len(out.Queriers), names)
		}
		for _, qs := range out.Queriers {
			if len(qs) != 50*names {
				t.Fatalf("queriers = %d, want %d", len(qs), 50*names)
			}
		}
		return b.TotalAlloc - a.TotalAlloc
	}
	// Four times the names cost about 4 times; copying per name, over 10.
	small, large := allocated(50), allocated(200)
	t.Logf("%d KB, %d KB", small>>10, large>>10)
	if large > 7*small {
		t.Errorf("FilterReport allocated %d KB for 50 names and %d KB for 200", small>>10, large>>10)
	}
}
