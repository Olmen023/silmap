package sensor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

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

// blockingSource never yields a frame and never closes, so a Run over it can
// only end via its context (the ROE deadline).
type blockingSource struct{ ch chan Frame }

func (b blockingSource) Frames() <-chan Frame { return b.ch }
func (b blockingSource) Close() error         { return nil }

// TestSensorStopsAtExpiry checks the capture stops at the engagement expiry
// when it is sooner than the time-box: a 30-minute time-box must not let a
// capture run past an ROE that expires in a moment.
func TestSensorStopsAtExpiry(t *testing.T) {
	r := &roe.ROE{
		Engagement: "T", Operator: "t", Interfaces: []string{"eth0"},
		MaxCaptureMinutes: 30,                                     // time-box far longer than expiry
		ExpiresAt:         time.Now().Add(150 * time.Millisecond), // the real bound
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	s := New(r, blockingSource{ch: make(chan Frame)}, audit, ipParser{})
	done := make(chan struct{})
	start := time.Now()
	go func() { _ = s.Run(context.Background()); close(done) }()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("Run took %v; expected to stop ~at the 150ms expiry, not the 30m time-box", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop at the ROE expiry (capture outlived the authorized window)")
	}

	// The audit trail must attribute the stop to the deadline, not a source end.
	recs := readAuditLines(t, auditPath)
	stop := recs[len(recs)-1]
	if stop["event"] != "session_stop" || stop["reason"] != "deadline" {
		t.Errorf("session_stop reason = %v, want deadline: %+v", stop["reason"], stop)
	}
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
	st := s.Stats()
	if st.Frames != 3 || st.Dropped != 2 || st.Events != 1 {
		t.Errorf("stats = %+v, want frames=3 dropped=2 events=1", st)
	}
	// The one kept event was the "test" protocol; the per-protocol breakdown
	// counts it and nothing else.
	if st.ByProtocol["test"] != 1 || len(st.ByProtocol) != 1 {
		t.Errorf("ByProtocol = %v, want {test:1}", st.ByProtocol)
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

// mgmtParser reports the frame's bytes as a management IP with no source IP,
// as CDP/LLDP do.
type mgmtParser struct{}

func (mgmtParser) Protocol() model.Protocol { return "test" }
func (mgmtParser) Parse(f Frame) (*model.Event, bool) {
	return &model.Event{Protocol: "test", Iface: f.Iface, SrcMAC: "00:11:22:33:44:55", MgmtIP: string(f.Data)}, true
}

// TestSensorScopeGuardMgmtIP: a management IP outside the ROE drops the event,
// as it did when CDP/LLDP carried it as SrcIP; the scope guard is not
// weakened by moving it to its own field.
func TestSensorScopeGuardMgmtIP(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	src := newFakeSource(
		Frame{Iface: "eth0", Data: []byte("10.0.0.5")},    // in scope -> kept
		Frame{Iface: "eth0", Data: []byte("192.168.1.9")}, // out of scope -> dropped
	)
	s := New(r, src, audit, mgmtParser{})
	go s.Run(context.Background())
	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}
	if len(got) != 1 || got[0].MgmtIP != "10.0.0.5" {
		t.Fatalf("events = %+v, want only the in-scope management IP", got)
	}
	if st := s.Stats(); st.Dropped != 1 {
		t.Errorf("dropped = %d, want 1", st.Dropped)
	}
}

// TestSensorDropsUnparsableIP: an address the ROE cannot evaluate ("<nil>"
// from a crafted ARP, garbage) is dropped, never let through unchecked.
func TestSensorDropsUnparsableIP(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	src := newFakeSource(
		Frame{Iface: "eth0", Data: []byte("<nil>")},
		Frame{Iface: "eth0", Data: []byte("10.0.0.5")},
	)
	s := New(r, src, audit, ipParser{}, mgmtParser{})
	go s.Run(context.Background())
	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}
	if len(got) != 2 || got[0].SrcIP != "10.0.0.5" || got[1].MgmtIP != "10.0.0.5" {
		t.Errorf("events = %+v, want only the two from 10.0.0.5", got)
	}
}

// TestSensorStopReasonStoreError: a capture cancelled because persistence
// failed is recorded as "store_error" in the audit trail, not as an operator
// interruption.
func TestSensorStopReasonStoreError(t *testing.T) {
	r := loadTestROE(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	s := New(r, blockingSource{ch: make(chan Frame)}, audit, ipParser{})
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Run(ctx); close(done) }()
	cancel(fmt.Errorf("%w: disk full", ErrStoreFailed))
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop on cancellation")
	}
	recs := readAuditLines(t, auditPath)
	if stop := recs[len(recs)-1]; stop["event"] != "session_stop" || stop["reason"] != "store_error" {
		t.Errorf("session_stop = %+v, want reason store_error", stop)
	}
}
