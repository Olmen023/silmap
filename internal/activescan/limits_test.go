package activescan

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type countAuditor struct{ targets, sent int }

func (a *countAuditor) SweepStart(_ string, n int) error { a.targets = n; return nil }
func (a *countAuditor) SweepStop(n int) error            { a.sent = n; return nil }

// TestSweepDoesNotCountOwnAddress: the sensor's own address is not a target, so
// the recorded targets match the probes sent, and the cap does not draw another
// address in its place.
func TestSweepDoesNotCountOwnAddress(t *testing.T) {
	r := roeFor(t, "10.0.0.0/29")                                  // hosts .1 to .6
	for _, tc := range []struct{ max, want int }{{0, 5}, {3, 2}} { // cap 3 samples .1, .3, .5
		s, a := &fakeSender{}, &countAuditor{}
		sent, err := Sweep(context.Background(), r, s, Options{
			SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, SrcIP: net.IPv4(10, 0, 0, 3), Delay: 1, MaxTargets: tc.max}, a)
		if err != nil || sent != tc.want || a.targets != tc.want || a.sent != tc.want {
			t.Errorf("cap %d: sent=%d err=%v audit targets=%d sent=%d, want %d everywhere", tc.max, sent, err, a.targets, a.sent, tc.want)
		}
	}
}

// TestTargetsLargeCap: sampling a /16 with a large cap must not overflow int on
// 32-bit builds (run with GOARCH=386).
func TestTargetsLargeCap(t *testing.T) {
	got := Targets(roeFor(t, "10.0.0.0/16"), 40000)
	if len(got) != 40000 || !got[39999].Equal(net.IPv4(10, 0, 255, 253)) {
		t.Errorf("targets=%d last=%v, want 40000 ending at 10.0.255.253", len(got), got[len(got)-1])
	}
}

// TestSweepStopsAtWallClockDeadline: the time-box is checked against the wall
// clock before every probe, as the context timer stands still during a suspend.
// The context here never ends.
func TestSweepStopsAtWallClockDeadline(t *testing.T) {
	s, a := &fakeSender{}, &countAuditor{}
	sent, err := Sweep(context.Background(), roeFor(t, "10.0.0.0/29"), s, Options{
		SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, SrcIP: net.IPv4(10, 9, 9, 9), Delay: 1,
		Deadline: time.Now().Add(-time.Second)}, a)
	if sent != 0 || len(s.frames) != 0 || !errors.Is(err, context.DeadlineExceeded) || a.sent != 0 {
		t.Errorf("sent=%d frames=%d err=%v audit sent=%d, want no probe and the deadline", sent, len(s.frames), err, a.sent)
	}
}
