package protocols

import (
	"testing"

	"github.com/google/gopacket/layers"
)

func TestHasPrefixFold(t *testing.T) {
	cases := []struct {
		name   string
		s      string
		prefix string
		want   bool
	}{
		{"ascii exact", "SERVER: x", "server:", true},
		{"ascii mixed case", "SeRvEr: x", "SERVER:", true},
		{"ascii prefix shorter", "SER", "server:", false},
		{"empty prefix", "anything", "", true},
		{"empty s empty prefix", "", "", true},
		{"empty s non-empty prefix", "", "server:", false},
		{"prefix longer than s", "ser", "server:", false},
		{"non-ascii byte differs", "\xc0Server: x", "server:", false},
		{"invalid utf8 differs", "\x80Server: x", "server:", false},
		{"kelvin sign is not ascii s", "\u212aServer: x", "server:", false},
		{"kelvin sign is not ascii k", "\u212aey", "key", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hasPrefixFold(c.s, c.prefix); got != c.want {
				t.Errorf("hasPrefixFold(%q, %q) = %v, want %v", c.s, c.prefix, got, c.want)
			}
		})
	}
}

func TestIndexFold(t *testing.T) {
	cases := []struct {
		name   string
		s      string
		substr string
		want   int
	}{
		{"ascii exact", "abc", "b", 1},
		{"ascii mixed case", "aBc", "bc", 1},
		{"ascii uppercase match", "aBc", "BC", 1},
		{"not found", "abc", "x", -1},
		{"empty substr", "abc", "", 0},
		{"empty s empty substr", "", "", 0},
		{"empty s non-empty substr", "", "a", -1},
		{"substr longer than s", "ab", "abc", -1},
		{"invalid utf8 not matched as letter", "\x80TYpes>", "types>", 1},
		{"kelvin sign not matched as ascii", "\u212aypes>", "types>", -1},
		{"match at start", "types>x", "types>", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := indexFold(c.s, c.substr); got != c.want {
				t.Errorf("indexFold(%q, %q) = %d, want %d", c.s, c.substr, got, c.want)
			}
		})
	}
}

// TestWSDTypesRegression covers the fuzzer-found panic: a high byte (invalid
// UTF-8) before "TYpes>" used to shift strings.ToLower's index so that slicing
// the original payload ran off the end. wsdTypes must not panic and must use an
// index valid for the original string.
func TestWSDTypesRegression(t *testing.T) {
	cases := []struct {
		name    string
		payload string
	}{
		{"high byte before types", "\x80TYpes>"},
		{"corpus payload shape", "000000000000\x08\x00%00000\x00\x000\x110000000000\x0ev000000envelope\x80TYpes>"},
		{"kelvin sign before types", "\u212aTYpes>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := wsdTypes(c.payload); got != "" {
				t.Errorf("wsdTypes(%q) = %q, want empty", c.payload, got)
			}
		})
	}
	// A normal ASCII <Types> still parses unchanged.
	if got := wsdTypes(`<wsd:Types>pub:Computer wsdp:Device</wsd:Types>`); got != "pub:Computer wsdp:Device" {
		t.Errorf("wsdTypes(ascii) = %q, want the computer type", got)
	}
}

// TestSSDPHeaderKelvin guards the ssdpHeader index-misalignment bug: a line
// whose first rune folds to a different byte length (Kelvin sign) must not be
// mistaken for the header, and must not return a wrongly-cut value.
func TestSSDPHeaderKelvin(t *testing.T) {
	payload := "\u212aServer: evil\r\nSERVER: good\r\n"
	if got := ssdpHeader(payload, "SERVER"); got != "good" {
		t.Errorf("ssdpHeader = %q, want %q", got, "good")
	}
	// On its own, the Kelvin-prefixed line is not the SERVER header at all.
	if got := ssdpHeader("\u212aServer: evil\r\n", "SERVER"); got != "" {
		t.Errorf("ssdpHeader(kelvin only) = %q, want empty", got)
	}
}

// TestMDNSDeviceModelASCII asserts normal ASCII TXT model extraction is
// unchanged after switching to length-preserving matching.
func TestMDNSDeviceModelASCII(t *testing.T) {
	d := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name:  []byte("mb._device-info._tcp.local"),
		Type:  layers.DNSTypeTXT,
		Class: layers.DNSClassIN,
		TTL:   120,
		TXTs:  [][]byte{[]byte("MODEL=Macmini8,1")},
	}}}
	if got := mdnsDevice(d); got != "Macmini8,1" {
		t.Errorf("mdnsDevice = %q, want Macmini8,1", got)
	}
}
