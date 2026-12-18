package protocols

import (
	"fmt"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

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
	// "dispatch" decodes each frame once and shares it, as sensor.Run does;
	// "dispatch-own" lets every parser decode the frame itself (Frame.Packet
	// unset): one eager decode per parser, not the Lazy one used before the
	// shared decode.
	for _, shared := range []bool{true, false} {
		name := "dispatch"
		if !shared {
			name = "dispatch-own"
		}
		b.Run(name, func(b *testing.B) {
			for _, c := range cases {
				for i, frame := range c.seeds {
					f := sensor.Frame{Iface: "eth0", Data: frame}
					b.Run(fmt.Sprintf("%s-seed%d", c.name, i), func(b *testing.B) {
						b.ReportAllocs()
						b.SetBytes(int64(len(frame)))
						for b.Loop() {
							if shared {
								f.Packet = sensor.DecodeFrame(f.Data)
							}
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
}

// BenchmarkDispatchOrdinary runs every parser over a frame no parser wants (an
// IPv4/TCP segment with a payload), the commonest traffic on a real segment,
// with the frame decoded once as sensor.Run does. It shows what the shared
// decode costs when no parser needs the upper layers.
func BenchmarkDispatchOrdinary(b *testing.B) {
	buf := gopacket.NewSerializeBuffer()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 443, ACK: true, PSH: true, Window: 1000}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		eth, ip, tcp, gopacket.Payload(make([]byte, 1200))); err != nil {
		b.Fatal(err)
	}
	frame := buf.Bytes()
	parsers := Default(true)
	b.ReportAllocs()
	b.SetBytes(int64(len(frame)))
	for b.Loop() {
		f := sensor.Frame{Iface: "eth0", Data: frame}
		f.Packet = sensor.DecodeFrame(f.Data)
		for _, p := range parsers {
			if ev, ok := p.Parse(f); ok {
				benchSink = ev
			}
		}
	}
}
