package model

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzCleanText checks the properties CleanText promises for any untrusted
// string: the result has no UnsafeRune, holds at most 255 runes, is valid
// UTF-8, is idempotent (cleaning twice equals cleaning once), and, for valid
// UTF-8 input, equals the independent reference "drop the unsafe runes, then
// keep the first 255". Invalid input bytes must never come out as raw bytes.
func FuzzCleanText(f *testing.F) {
	f.Add("")
	f.Add("FILESRV")
	f.Add("evil\u202ename\u2066\x00\x1b[31m\u0085\u2028x")
	f.Add("\xff\xfe\xc0\x80bad utf8\xed\xa0\x80")
	f.Add("emoji \U0001F468\u200d\U0001F469 zwj \u200c kept")
	f.Add("tag\U000E0041\U000E007Fchars\ufeff\u00ad\u180e")
	f.Add(strings.Repeat("\u00e9\u200b", 300))
	f.Add(strings.Repeat("a", 254) + "\u202e" + "\U0001F600b")

	f.Fuzz(func(t *testing.T, s string) {
		got := CleanText(s)
		if !utf8.ValidString(got) {
			t.Fatalf("CleanText(%q) = %q is not valid UTF-8", s, got)
		}
		if n := utf8.RuneCountInString(got); n > 255 {
			t.Fatalf("CleanText(%q) has %d runes, cap is 255", s, n)
		}
		for _, r := range got {
			if UnsafeRune(r) {
				t.Fatalf("CleanText(%q) = %q keeps unsafe rune %U", s, got, r)
			}
		}
		if again := CleanText(got); again != got {
			t.Fatalf("CleanText is not idempotent: %q -> %q -> %q", s, got, again)
		}
		if utf8.ValidString(s) {
			var kept []rune
			for _, r := range s {
				if !UnsafeRune(r) {
					kept = append(kept, r)
				}
			}
			if len(kept) > 255 {
				kept = kept[:255]
			}
			if want := string(kept); got != want {
				t.Fatalf("CleanText(%q) = %q, want %q", s, got, want)
			}
		}
	})
}
