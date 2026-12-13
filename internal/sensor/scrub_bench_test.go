package sensor

import (
	"strings"
	"testing"
)

// BenchmarkScrubWorstCase measures the scrub on crafted runs of address
// characters at the 255-rune cap, the cost a hostile name can impose per field.
func BenchmarkScrubWorstCase(b *testing.B) {
	s := &Sensor{roe: loadTestROE(b)}
	for name, v := range map[string]string{
		"hex":     strings.Repeat("f", 254) + ":",
		"colons":  strings.Repeat("a:", 127),
		"dots":    strings.Repeat("1.", 127),
		"typical": "vtp v2 summary, domain LAB, revision 42, updater 10.0.0.3",
		"hexDots": strings.Repeat("0x1.", 63),
	} {
		b.Run(name, func(b *testing.B) {
			for range b.N {
				s.scrubName(v)
			}
		})
	}
}
