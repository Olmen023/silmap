package protocols

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// previousDecode is the decode every parser did for itself before the frame was
// decoded once in sensor.Run: Lazy and NoCopy, one packet per parser. The
// differential below keeps it as the reference the shared decode must match.
func previousDecode(data []byte) gopacket.Packet {
	return gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
}

// sharedDiff runs data through every parser twice: once as sensor.Run does
// (the frame decoded once and shared in Frame.Packet) and once with the
// previous behaviour (each parser gets its own Lazy decode). It returns the
// first parser whose two results differ.
func sharedDiff(ps []sensor.Parser, data []byte) (sensor.Parser, string) {
	shared := sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: bytes.Clone(data)}
	shared.Packet = sensor.DecodeFrame(shared.Data)
	for _, p := range ps {
		own := sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: bytes.Clone(data)}
		own.Packet = previousDecode(own.Data)
		e1, ok1 := p.Parse(shared)
		e2, ok2 := p.Parse(own)
		if ok1 != ok2 || !reflect.DeepEqual(e1, e2) {
			return p, "shared decode and previous per-parser decode disagree"
		}
	}
	return nil, ""
}

// corpusFrames returns the raw frames of every checked-in fuzz corpus file
// (go test fuzz v1, a single []byte argument).
func corpusFrames(t testing.TB) [][]byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "fuzz", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		_, body, _ := strings.Cut(string(raw), "\n")
		body = strings.TrimSpace(body)
		if !strings.HasPrefix(body, "[]byte(") || !strings.HasSuffix(body, ")") {
			t.Fatalf("%s: unexpected corpus entry", f)
		}
		s, err := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(body, "[]byte("), ")"))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out = append(out, []byte(s))
	}
	return out
}

// TestSharedDecodeMatchesOwnDecode proves that decoding a frame once for all
// the parsers gives every parser exactly the events it gets decoding the frame
// itself, for every seed frame and every checked-in corpus frame.
func TestSharedDecodeMatchesOwnDecode(t *testing.T) {
	ps := allParsers()
	var frames [][]byte
	for _, c := range fuzzCases(t) {
		frames = append(frames, c.seeds...)
	}
	corpus := corpusFrames(t)
	if len(corpus) == 0 {
		t.Fatal("no corpus frames found")
	}
	frames = append(frames, corpus...)
	for i, data := range frames {
		for n := 0; n <= len(data); n += 3 { // the frame and its truncations every 3 bytes
			if p, why := sharedDiff(ps, data[:n]); p != nil {
				t.Errorf("frame #%d cut to %d bytes: %T: %s", i, n, p, why)
			}
		}
		if p, why := sharedDiff(ps, data); p != nil {
			t.Errorf("frame #%d: %T: %s", i, p, why)
		}
	}
}

// TestParsersReadSharedPacket fails if a parser decodes Frame.Data again
// instead of using f.Decoded(): given a Frame whose Packet is the decode of an
// empty frame, a parser must reject every seed it accepts from the real one.
func TestParsersReadSharedPacket(t *testing.T) {
	empty := sensor.DecodeFrame(nil)
	for _, c := range fuzzCases(t) {
		for i, s := range c.seeds {
			f := sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: bytes.Clone(s), Packet: empty}
			if _, ok := c.parser.Parse(f); ok {
				t.Errorf("%s seed #%d: parsed Data instead of the shared Packet", c.name, i)
			}
		}
	}
}
