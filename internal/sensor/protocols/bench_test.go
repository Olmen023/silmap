package protocols

import (
	"fmt"
	"testing"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// benchSink keeps the parser results alive so the compiler cannot elide the
// calls being measured.
var benchSink *model.Event

// BenchmarkParse measures each parser on the valid frames that seed its fuzzer
// (fuzzCases in fuzz_test.go), one sub-benchmark per parser and seed:
//
//	BenchmarkParse/<parser>/seed<i>
//
// The "dispatch" sub-benchmarks run every seed frame through all the parsers
// in turn, as sensor.Run does for each captured frame, so they show the real
// per-frame parsing cost (including the parsers that reject the frame).
func BenchmarkParse(b *testing.B) {
	cases := fuzzCases(b)
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			for i, frame := range c.seeds {
				f := sensor.Frame{Iface: "eth0", Data: frame}
				if _, ok := c.parser.Parse(f); !ok {
					b.Fatalf("%s seed #%d not parsed", c.name, i)
				}
				b.Run(fmt.Sprintf("seed%d", i), func(b *testing.B) {
					b.ReportAllocs()
					b.SetBytes(int64(len(frame)))
					for b.Loop() {
						benchSink, _ = c.parser.Parse(f)
					}
				})
			}
		})
	}

	parsers := make([]sensor.Parser, len(cases))
	for i, c := range cases {
		parsers[i] = c.parser
	}
	b.Run("dispatch", func(b *testing.B) {
		for _, c := range cases {
			for i, frame := range c.seeds {
				f := sensor.Frame{Iface: "eth0", Data: frame}
				b.Run(fmt.Sprintf("%s-seed%d", c.name, i), func(b *testing.B) {
					b.ReportAllocs()
					b.SetBytes(int64(len(frame)))
					for b.Loop() {
						for _, p := range parsers {
							if ev, ok := p.Parse(f); ok {
								benchSink = ev
							}
						}
					}
				})
			}
		}
	})
}
