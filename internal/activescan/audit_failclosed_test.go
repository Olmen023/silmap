package activescan

import (
	"context"
	"errors"
	"net"
	"testing"
)

// TestSweepRefusesWhenAuditStartFails: a SweepStart write failure refuses the
// sweep before anything is sent, returning an error that wraps the cause.
func TestSweepRefusesWhenAuditStartFails(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29")
	injected := errors.New("audit start failed")
	au := &fakeAuditor{startErr: injected}
	s := &countingSender{}

	sent, err := Sweep(context.Background(), r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, au)
	if !errors.Is(err, injected) {
		t.Errorf("err = %v, want it to wrap the injected SweepStart error", err)
	}
	if sent != 0 || s.calls != 0 {
		t.Errorf("sent=%d calls=%d, want nothing sent", sent, s.calls)
	}
	if au.stops != 0 {
		t.Errorf("SweepStop called %d times, want 0 (refused before sending)", au.stops)
	}
}

// TestSweepReturnsAuditStopError: a SweepStop write failure is joined into the
// error the sweep returns, while the sent count is preserved.
func TestSweepReturnsAuditStopError(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/30") // 2 usable
	injected := errors.New("audit stop failed")
	au := &fakeAuditor{stopErr: injected}
	s := &countingSender{}

	sent, err := Sweep(context.Background(), r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, au)
	if !errors.Is(err, injected) {
		t.Errorf("err = %v, want it to join the injected SweepStop error", err)
	}
	if sent != 2 || s.calls != 2 {
		t.Errorf("sent=%d calls=%d, want 2 probes sent (the count stays despite the stop failure)", sent, s.calls)
	}
}

// failingTrail is an auditor that reports a lost trail (like the sensor's
// AuditLog) once failAfterSends probes have gone out.
type failingTrail struct {
	fakeAuditor
	failed chan struct{}
}

func (a *failingTrail) Failed() <-chan struct{} { return a.failed }

// failAfterSender closes the trail after its n-th probe.
type failAfterSender struct {
	n     int
	calls int
	trail *failingTrail
}

func (s *failAfterSender) Send([]byte) error {
	s.calls++
	if s.calls == s.n {
		close(s.trail.failed)
	}
	return nil
}

func (s *failAfterSender) Close() error { return nil }

// TestSweepStopsWhenTrailFails: once the auditor reports a lost trail, no
// further probe is sent, without waiting for ctx to be cancelled.
func TestSweepStopsWhenTrailFails(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29") // 6 usable
	au := &failingTrail{failed: make(chan struct{})}
	s := &failAfterSender{n: 2, trail: au}

	sent, err := Sweep(context.Background(), r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, au)
	if !errors.Is(err, errAuditFailed) {
		t.Errorf("err = %v, want errAuditFailed", err)
	}
	if sent != 2 || s.calls != 2 {
		t.Errorf("sent=%d calls=%d, want 2: no probe after the trail failed", sent, s.calls)
	}
	if au.stops != 1 {
		t.Errorf("SweepStop called %d times, want 1", au.stops)
	}
}
