package sensor

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"silmap/internal/model"
)

// runWindow runs s and returns how many events it delivered.
func runWindow(t *testing.T, s *Sensor) int {
	t.Helper()
	if err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for range s.Events() {
		n++
	}
	return n
}

// queuedSensor is a sensor over a source holding n ready frames.
func queuedSensor(t *testing.T, n int, p Parser) *Sensor {
	t.Helper()
	ch := make(chan Frame, n)
	for range n {
		ch <- Frame{Iface: "eth0", Data: []byte("10.0.0.5")}
	}
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	return New(loadTestROE(t), blockingSource{ch: ch}, audit, p)
}

// hookParser is ipParser running a hook first.
type hookParser struct {
	ipParser
	hook func()
}

func (p hookParser) Parse(f Frame) (*model.Event, bool) {
	p.hook()
	return p.ipParser.Parse(f)
}

// TestRunNoFramesAfterDeadline: with the window already closed or the run
// already interrupted, queued frames are not processed.
func TestRunNoFramesAfterDeadline(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for reason, ctx := range map[string]context.Context{StopDeadline: context.Background(), "interrupted": cancelled} {
		// Repeated: without the check, select picks a queued frame or the
		// closed window at random.
		for range 10 {
			s := queuedSensor(t, 4, ipParser{})
			if reason == StopDeadline {
				s.roe.ExpiresAt = time.Now().Add(-time.Minute)
			}
			if err := s.Run(ctx); err != nil {
				t.Fatal(err)
			}
			if st := s.Stats(); st.Frames != 0 || st.Events != 0 || st.StopReason != reason {
				t.Fatalf("stats %+v, want nothing and reason %s", st, reason)
			}
		}
	}
}

// TestRunWallClockDeadline: the window is checked against the wall clock per
// frame, as the context timer does not advance while a machine is suspended.
// Both bounds: the expiry and the time-box.
func TestRunWallClockDeadline(t *testing.T) {
	for bound, jump := range map[string]time.Duration{"expiry": 11 * time.Minute, "time-box": 31 * time.Minute} {
		t.Run(bound, func(t *testing.T) {
			var s *Sensor
			// The first frame's parse moves the wall clock past the bound while
			// the context timer, set at the start of Run, stays far away.
			s = queuedSensor(t, 8, hookParser{hook: func() {
				s.now = func() time.Time { return time.Now().Round(0).Add(jump) }
			}})
			if bound == "expiry" {
				s.roe.ExpiresAt = time.Now().Add(10 * time.Minute) // before the 30-minute box
			}
			done := make(chan int, 1)
			go func() { done <- runWindow(t, s) }()
			select {
			case n := <-done:
				if s.Stats().Frames != 1 || n > 1 || s.Stats().StopReason != StopDeadline {
					t.Errorf("delivered %d, stats %+v, want one frame and reason deadline", n, s.Stats())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Run went on past the window")
			}
		})
	}
}

// TestRunCountsOnlyDeliveredEvents: an event whose send is abandoned because
// the capture ends is not counted, in Stats or in session_stop.
func TestRunCountsOnlyDeliveredEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := queuedSensor(t, 1, hookParser{hook: cancel})
	s.out = make(chan model.Event) // nobody reads: the send cannot succeed
	path := filepath.Join(t.TempDir(), "a.jsonl")
	audit, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	s.audit = audit
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Events != 0 || len(st.ByProtocol) != 0 {
		t.Errorf("stats = %+v, want no events", st)
	}
	recs := readAuditLines(t, path)
	if stop := recs[len(recs)-1]; stop["events"] != float64(0) {
		t.Errorf("session_stop = %v, want events 0", stop)
	}
}
