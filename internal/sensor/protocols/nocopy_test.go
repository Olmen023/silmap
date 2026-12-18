package protocols

import (
	"bytes"
	"testing"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// firstMutator runs data through ps in order, as sensor.Run does, and returns
// the first parser that changed a byte of the frame, or nil. The parsers
// decode with gopacket's NoCopy option (sensor.decodeOpts), so they share the one
// buffer: a parser that wrote to it would corrupt the frame for the ones after
// it.
func firstMutator(ps []sensor.Parser, data []byte) sensor.Parser {
	want := bytes.Clone(data)
	f := sensor.Frame{Iface: "eth0", Data: data}
	f.Packet = sensor.DecodeFrame(data) // decoded once, as Run does
	for _, p := range ps {
		p.Parse(f)
		if !bytes.Equal(data, want) {
			return p
		}
	}
	return nil
}

// checkNoMutation fails t when a parser of Default(true) changes data.
func checkNoMutation(t *testing.T, name string, data []byte) {
	t.Helper()
	if p := firstMutator(allParsers(), data); p != nil {
		t.Errorf("%s: %T modified the frame buffer", name, p)
	}
}

// scribbler is a deliberately broken parser that writes into the frame.
type scribbler struct{}

func (scribbler) Protocol() model.Protocol { return model.ProtoARP }

func (scribbler) Parse(f sensor.Frame) (*model.Event, bool) {
	if len(f.Data) > 0 {
		f.Data[len(f.Data)-1] ^= 0xff
	}
	return nil, false
}

// TestFirstMutatorDetects proves the no-mutation check can fail: a parser that
// flips one byte is reported.
func TestFirstMutatorDetects(t *testing.T) {
	frame := arpSeeds(t)[0]
	ps := append(allParsers(), scribbler{})
	if got := firstMutator(ps, bytes.Clone(frame)); got != (scribbler{}) {
		t.Fatalf("firstMutator = %T, want scribbler", got)
	}
}
