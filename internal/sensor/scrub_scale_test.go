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
// their queriers merged in one go, not copied again for each name.
func TestFilterMergesRedactedNamesOnce(t *testing.T) {
	queriers := map[string][]string{}
	var want int
	for i := 0; i < 200; i++ {
		var qs []string
		for j := 0; j < 50; j++ {
			qs = append(qs, fmt.Sprintf("10.0.%d.%d", i, j))
			want++
		}
		queriers[fmt.Sprintf("srv 8.8.%d.%d", i/250, i%250)] = qs
	}
	r := loadROEWithCIDRs(t, `["10.0.0.0/8"]`)
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	out, _ := FilterReport(r, ReportData{Queriers: queriers})
	runtime.ReadMemStats(&b)
	if len(out.Queriers) != 1 {
		t.Fatalf("names = %d, want the 200 redacted to one", len(out.Queriers))
	}
	for _, qs := range out.Queriers {
		if len(qs) != want {
			t.Fatalf("queriers = %d, want %d", len(qs), want)
		}
	}
	// Copying the merged list per name allocates over 15 MB here.
	if got := b.TotalAlloc - a.TotalAlloc; got > 8<<20 {
		t.Errorf("FilterReport allocated %d KB", got>>10)
	}
}
