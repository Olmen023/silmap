package sensor_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"silmap/internal/demo"
	"silmap/internal/model"
	"silmap/internal/roe"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
)

type sliceSource chan sensor.Frame

func (s sliceSource) Frames() <-chan sensor.Frame { return s }
func (sliceSource) Close() error                  { return nil }

// tagged inserts the given 802.1Q/802.1ad tags after the MAC addresses.
func tagged(frame []byte, tpids ...uint16) []byte {
	out := append([]byte{}, frame[:12]...)
	for i, id := range tpids {
		out = append(out, byte(id>>8), byte(id), 0, byte(10+i))
	}
	return append(out, frame[12:]...)
}

// runSensor returns the events the whole sensor emits for frames.
func runSensor(t *testing.T, frames [][]byte) []model.Event {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "roe.json")
	const content = `{"engagement":"T","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/8"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := sensor.NewAuditLog(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	src := make(sliceSource, len(frames))
	for _, f := range frames {
		src <- sensor.Frame{Iface: "eth0", Data: f, Time: time.Unix(1700000000, 0)}
	}
	close(src)
	s := sensor.New(r, src, audit, protocols.Default(false)...)
	if err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	var evs []model.Event
	for ev := range s.Events() {
		evs = append(evs, ev)
	}
	return evs
}

// TestTaggedLLCFrames: the demo's CDP, DTP, VTP and STP frames give the same
// events with one or two VLAN tags as without, and the caller's bytes stay.
func TestTaggedLLCFrames(t *testing.T) {
	var plain [][]byte
	for _, f := range demo.Frames() {
		if f[12] < 6 { // 802.3 length, not an EtherType
			plain = append(plain, f)
		}
	}
	want := runSensor(t, plain)
	seen := map[model.Protocol]bool{}
	for _, ev := range want {
		seen[ev.Protocol] = true
	}
	for _, p := range []model.Protocol{model.ProtoCDP, model.ProtoDTP, model.ProtoVTP, model.ProtoSTP} {
		if !seen[p] {
			t.Fatalf("untagged demo frames gave no %s event", p)
		}
	}
	for _, tags := range [][]uint16{{0x8100}, {0x88a8}, {0x8100, 0x8100}, {0x88a8, 0x8100}} {
		var frames, orig [][]byte
		for _, f := range plain {
			frames = append(frames, tagged(f, tags...))
			orig = append(orig, tagged(f, tags...))
		}
		if got := runSensor(t, frames); !reflect.DeepEqual(got, want) {
			t.Errorf("tags %x: %d events, want the %d of the untagged frames", tags, len(got), len(want))
		}
		if !reflect.DeepEqual(frames, orig) {
			t.Errorf("tags %x: a frame's bytes were modified", tags)
		}
	}
}

// TestTaggedLLCPaddingAndTruncation: trailing padding is trimmed as in the
// untagged frame, and a frame cut inside its tags decodes without a panic.
func TestTaggedLLCPaddingAndTruncation(t *testing.T) {
	// A 3-byte LLC header of no known protocol, then padding.
	frame := append(make([]byte, 12), 0, 7, 0x10, 0x10, 0x03, 'd', 'a', 't', 'a')
	frame = append(frame, bytes.Repeat([]byte{'P'}, 39)...)
	f := tagged(frame, 0x8100)
	pkt := sensor.DecodeFrame(f)
	if got := pkt.LinkLayer().LayerPayload(); !bytes.Equal(got, frame[14:21]) {
		t.Errorf("tagged payload = %q, want %q (padding trimmed)", got, frame[14:21])
	}
	for n := 0; n <= 22; n++ {
		sensor.DecodeFrame(tagged(frame, 0x8100, 0x8100)[:n])
	}
}
