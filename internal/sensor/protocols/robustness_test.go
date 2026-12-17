package protocols

import (
	"bytes"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestSafeDecodeRecovers checks the gopacket-decoder guards: garbage bytes that
// could panic the DHCPv4 / DNS decoders return false instead of crashing.
func TestSafeDecodeRecovers(t *testing.T) {
	inputs := [][]byte{nil, {}, {0x00}, bytes.Repeat([]byte{0xff}, 300), {0x01, 0x01, 0x06, 0x00}}
	for i, in := range inputs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("safeDecode panicked on input #%d: %v", i, r)
				}
			}()
			var d layers.DHCPv4
			safeDecodeDHCP(&d, in)
			var dns layers.DNS
			safeDecodeDNS(&dns, in)
		}()
	}
}

func allParsers() []sensor.Parser {
	return []sensor.Parser{ARP{}, MDNS{}, LLMNR{}, NBTNS{}, DHCP{}, Browser{}, SSDP{}, WSD{}, LLDP{}, CDP{}, HSRP{}, VRRP{}, STP{}, OSPF{}, EIGRP{}, MNDP{}, RIP{}, DTP{}, VTP{}, NDP{}, DHCPv6{}, RIPng{}, MLD{}}
}

// TestParsersDoNotPanicOnMalformedInput feeds truncated and garbage frames to
// every parser. Parsers process untrusted network data, so they must never
// panic — only return (nil, false) or a best-effort event.
func TestParsersDoNotPanicOnMalformedInput(t *testing.T) {
	ethIPv4 := append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00}, make([]byte, 40)...)
	ethARP := append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x06}, make([]byte, 4)...)
	inputs := [][]byte{
		nil,
		{},
		{0x00},
		make([]byte, 13),
		make([]byte, 14),
		bytes.Repeat([]byte{0xff}, 60),
		ethIPv4,
		ethARP,
	}
	for _, p := range allParsers() {
		for i, in := range inputs {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%T panicked on malformed input #%d: %v", p, i, r)
					}
				}()
				p.Parse(sensor.Frame{Iface: "eth0", Data: in})
			}()
		}
	}
}

// FuzzParsers runs every parser over arbitrary bytes. In a normal `go test`
// run it exercises the seed corpus; with `go test -fuzz=FuzzParsers` it
// actively searches for a panic.
func FuzzParsers(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 64))
	f.Add(bytes.Repeat([]byte{0xaa}, 128))
	// Seed with every parser's valid frames so the fuzzer mutates realistic
	// protocol traffic, not only zero/garbage bytes.
	for _, c := range fuzzCases(f) {
		for _, s := range c.seeds {
			f.Add(s)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, p := range allParsers() {
			p.Parse(sensor.Frame{Iface: "eth0", Data: data})
		}
	})
}
