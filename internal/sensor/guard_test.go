package sensor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"silmap/internal/model"
	"silmap/internal/roe"
)

// fakeSource yields a fixed set of frames and then closes.
type fakeSource struct{ ch chan Frame }

func newFakeSource(frames ...Frame) *fakeSource {
	s := &fakeSource{ch: make(chan Frame, len(frames))}
	for _, f := range frames {
		s.ch <- f
	}
	close(s.ch)
	return s
}

func (s *fakeSource) Frames() <-chan Frame { return s.ch }
func (s *fakeSource) Close() error         { return nil }

// ipParser turns a frame's raw bytes into an event whose SrcIP is that text,
// so a test can drive the scope guard with chosen source IPs.
type ipParser struct{}

func (ipParser) Protocol() model.Protocol { return "test" }
func (ipParser) Parse(f Frame) (*model.Event, bool) {
	return &model.Event{Protocol: "test", Iface: f.Iface, SrcIP: string(f.Data)}, true
}

// panicParser always panics, to prove the sensor survives a parser crash.
type panicParser struct{}

func (panicParser) Protocol() model.Protocol         { return "panic" }
func (panicParser) Parse(Frame) (*model.Event, bool) { panic("boom") }

func loadTestROE(t *testing.T) *roe.ROE {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roe.json")
	const content = `{"engagement":"T","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSensorScopeGuard(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	src := newFakeSource(
		Frame{Iface: "eth0", Data: []byte("10.0.0.5")},    // in scope, allowed iface -> kept
		Frame{Iface: "eth0", Data: []byte("192.168.1.9")}, // out of scope -> dropped
		Frame{Iface: "wlan0", Data: []byte("10.0.0.6")},   // unauthorized iface -> dropped
	)
	s := New(r, src, audit, ipParser{})
	go s.Run(context.Background())

	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}

	if len(got) != 1 {
		t.Fatalf("emitted %d events, want exactly 1: %+v", len(got), got)
	}
	if got[0].SrcIP != "10.0.0.5" {
		t.Errorf("kept SrcIP = %q, want 10.0.0.5", got[0].SrcIP)
	}
	// Stats are final once the event channel has closed.
	if st := s.Stats(); st.Frames != 3 || st.Dropped != 2 || st.Events != 1 {
		t.Errorf("stats = %+v, want frames=3 dropped=2 events=1", st)
	}
}

// TestSensorSurvivesParserPanic checks that a parser panicking on a frame does
// not crash the sensor: the run completes and a well-behaved parser still
// emits. silmap processes untrusted traffic, so a crafted frame must never
// take it down.
func TestSensorSurvivesParserPanic(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	src := newFakeSource(Frame{Iface: "eth0", Data: []byte("10.0.0.5")})
	// The panicking parser is registered before the good one.
	s := New(r, src, audit, panicParser{}, ipParser{})
	go s.Run(context.Background())

	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}
	if len(got) != 1 || got[0].SrcIP != "10.0.0.5" {
		t.Errorf("events = %+v, want one from the surviving parser", got)
	}
}
