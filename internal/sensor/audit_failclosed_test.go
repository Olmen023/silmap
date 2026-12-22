package sensor

import (
	"context"
	"errors"
	"io"

	"silmap/internal/model"
	"testing"
	"time"
)

// failWriter succeeds for the first n writes, then fails with err. It counts
// writes so a test can prove a sticky failure never reaches the writer again.
type failWriter struct {
	n      int
	writes int
	err    error
}

func (w *failWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > w.n {
		return 0, w.err
	}
	return len(p), nil
}

func (w *failWriter) Close() error { return nil }

// shortWriter always writes one byte short and reports no error.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
func (shortWriter) Close() error                { return nil }

// gateSource yields frames from a channel the test controls (unbuffered), so a
// test can drive Run one frame at a time.
type gateSource struct{ ch chan Frame }

func (g *gateSource) Frames() <-chan Frame { return g.ch }
func (g *gateSource) Close() error         { return nil }

// TestAuditLogFailClosed pins the sticky failure contract: a failing write
// returns an error wrapping both ErrAudit and the injected cause, Err() holds
// it, Failed() is closed, and a later write returns the same error without
// reaching the writer again.
func TestAuditLogFailClosed(t *testing.T) {
	injected := errors.New("disk full")
	w := &failWriter{n: 1, err: injected}
	a := NewAuditLogWriter(w)

	if err := a.SessionStart(loadTestROE(t)); err != nil {
		t.Fatalf("first write failed: %v", err)
	}
	err := a.SweepStart("E", 1)
	if !errors.Is(err, ErrAudit) || !errors.Is(err, injected) {
		t.Fatalf("SweepStart = %v, want an error wrapping ErrAudit and the injected cause", err)
	}
	if !errors.Is(a.Err(), ErrAudit) {
		t.Fatalf("Err() = %v, want ErrAudit", a.Err())
	}
	select {
	case <-a.Failed():
	default:
		t.Fatal("Failed() not closed after the first failure")
	}
	// A later write returns the same error and must not touch the writer.
	if err := a.SessionStop(0, 0, 0, "deadline"); !errors.Is(err, ErrAudit) {
		t.Fatalf("later write = %v, want the sticky ErrAudit error", err)
	}
	if w.writes != 2 {
		t.Fatalf("writes = %d, want 2 (the failure and later writes must not reach the writer again)", w.writes)
	}
}

// TestAuditLogShortWriteFails checks a short write (n < len, nil error) is a
// failure too: an audit record that may be truncated is no record at all.
func TestAuditLogShortWriteFails(t *testing.T) {
	a := NewAuditLogWriter(shortWriter{})
	err := a.SessionStart(loadTestROE(t))
	if !errors.Is(err, ErrAudit) || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("SessionStart = %v, want an error wrapping ErrAudit and io.ErrShortWrite", err)
	}
}

// TestRunRefusesCaptureWhenSessionStartFails: a SessionStart write failure
// ends Run before any frame is read or any event is emitted.
func TestRunRefusesCaptureWhenSessionStartFails(t *testing.T) {
	injected := errors.New("no audit")
	audit := NewAuditLogWriter(&failWriter{n: 0, err: injected})
	s := New(loadTestROE(t), &gateSource{ch: make(chan Frame)}, audit, ipParser{})

	err := s.Run(context.Background())
	if !errors.Is(err, ErrAudit) || !errors.Is(err, injected) {
		t.Fatalf("Run = %v, want an error wrapping ErrAudit and the injected cause", err)
	}
	if st := s.Stats(); st.Frames != 0 || st.Events != 0 {
		t.Errorf("stats = %+v, want frames=0 events=0 (no capture without a trail)", st)
	}
	select {
	case ev, ok := <-s.Events():
		if ok {
			t.Fatalf("emitted an event %+v despite the refused capture", ev)
		}
	default:
		t.Fatal("Events() not closed after the refused capture")
	}
}

// TestRunStopsOnAuditFailureMidCapture: a write failure part-way through ends
// the capture, emits nothing further and returns an error wrapping ErrAudit.
// A frame read after the failure must be dropped; this test reaches that guard
// only occasionally (see the second-frame select below).
func TestRunStopsOnAuditFailureMidCapture(t *testing.T) {
	r := loadTestROE(t)
	injected := errors.New("disk full")
	audit := NewAuditLogWriter(&failWriter{n: 1, err: injected})
	src := &gateSource{ch: make(chan Frame)}
	s := New(r, src, audit, ipParser{})

	runErr := make(chan error, 1)
	go func() { runErr <- s.Run(context.Background()) }()

	// First frame (write #1, SessionStart, already succeeded) produces an
	// in-scope event.
	src.ch <- Frame{Iface: "eth0", Data: []byte("10.0.0.5")}
	ev, ok := <-s.Events()
	if !ok || ev.SrcIP != "10.0.0.5" {
		t.Fatalf("first event = %+v (ok=%v), want SrcIP 10.0.0.5", ev, ok)
	}

	// The second audit write fails.
	if err := audit.SweepStart("x", 1); !errors.Is(err, ErrAudit) {
		t.Fatalf("SweepStart = %v, want ErrAudit", err)
	}

	// Try to deliver a second frame: whether the sensor reads it or not, it
	// must not produce another event. Both outcomes are legal: the sensor
	// reads the frame (and must drop it), or it stops without reading it (Run
	// returns). Almost every run takes the second, so the read-after-failure
	// guard is only occasionally exercised; the select bounds a hang (neither
	// outcome within the window).
	select {
	case src.ch <- Frame{Iface: "eth0", Data: []byte("10.0.0.6")}:
	case err := <-runErr:
		runErr <- err // put it back for the final check
	case <-time.After(10 * time.Second):
		t.Fatal("sensor neither read the second frame nor stopped after the audit failure")
	}

	// Drain: no further event, and the channel closes.
	var extra int
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for range s.Events() {
			extra++
		}
	}()
	select {
	case <-drained:
	case <-time.After(30 * time.Second):
		t.Fatal("Events() did not close after the audit failure")
	}
	if extra != 0 {
		t.Fatalf("%d event(s) emitted after the audit failure", extra)
	}
	if err := <-runErr; !errors.Is(err, ErrAudit) || !errors.Is(err, injected) {
		t.Fatalf("Run = %v, want an error wrapping ErrAudit and the injected cause", err)
	}
	if st := s.Stats(); st.Events != 1 || st.Frames != 1 {
		t.Errorf("stats = %+v, want events=1 frames=1", st)
	}
}

// failDuringParse is a parser that makes the audit log fail while it parses
// the frame, then returns the event it would have produced: the failure lands
// after the frame was read and before the event is sent, the order in which
// only the check right before the send can stop it.
type failDuringParse struct {
	ipParser
	audit *AuditLog
}

func (p failDuringParse) Parse(f Frame) (*model.Event, bool) {
	_ = p.audit.SweepStart("x", 1) // write #2 fails
	return p.ipParser.Parse(f)
}

// TestRunNoEventWhenAuditFailsDuringParse: an event parsed while the audit
// log failed is not emitted, even though the buffered event channel is ready.
func TestRunNoEventWhenAuditFailsDuringParse(t *testing.T) {
	audit := NewAuditLogWriter(&failWriter{n: 1, err: errors.New("disk full")})
	src := &gateSource{ch: make(chan Frame, 1)}
	src.ch <- Frame{Iface: "eth0", Data: []byte("10.0.0.5")}
	s := New(loadTestROE(t), src, audit, failDuringParse{audit: audit})

	err := s.Run(context.Background())
	if !errors.Is(err, ErrAudit) {
		t.Fatalf("Run = %v, want ErrAudit", err)
	}
	if n := len(s.Events()); n != 0 {
		t.Errorf("%d event(s) emitted after the audit failure, want 0", n)
	}
	if st := s.Stats(); st.Events != 0 {
		t.Errorf("stats events = %d, want 0", st.Events)
	}
}
