package sensor

import (
	"bytes"
	"context"
	"testing"
)

type bufLog struct{ bytes.Buffer }

func (*bufLog) Close() error { return nil }

type panicSource struct{}

func (panicSource) Frames() <-chan Frame { panic("source broke") }
func (panicSource) Close() error         { return nil }

// TestRunBeforeStopOnPanic: the hook runs once, ahead of the session_stop
// record, even when Run is left by a panic.
func TestRunBeforeStopOnPanic(t *testing.T) {
	log := &bufLog{}
	s := New(loadTestROE(t), panicSource{}, NewAuditLogWriter(log))
	calls := 0
	s.BeforeStop = func() {
		calls++
		if bytes.Contains(log.Bytes(), []byte("session_stop")) {
			t.Error("session_stop written before the hook ran")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_ = s.Run(context.Background())
	}()
	if calls != 1 || !bytes.Contains(log.Bytes(), []byte("session_stop")) {
		t.Errorf("hook calls=%d, log:\n%s", calls, log.String())
	}
}
