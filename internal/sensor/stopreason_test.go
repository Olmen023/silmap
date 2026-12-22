package sensor

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// TestStopReason: the non-obvious causes (the plain deadline and interrupt
// branches are covered in guard_test.go). The audit reason follows the cancellation cause of the
// capture context.
func TestStopReason(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		want  string
	}{
		{"consumer wrapping a store error", fmt.Errorf("%w: %w", ErrConsumer, errors.New("disk full")), "store_error"},
		// A store error that is itself a timeout must not read as the ROE deadline.
		{"consumer wrapping a deadline error", fmt.Errorf("%w: %w", ErrConsumer, context.DeadlineExceeded), "store_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := stopReason(tc.cause); got != tc.want {
				t.Errorf("stopReason(%v) = %q, want %q", tc.cause, got, tc.want)
			}
		})
	}
}

// TestRunConsumerCauseIsStoreError: Run stops with store_error when its
// context is cancelled with an ErrConsumer cause, so a failed event consumer
// is told apart in the audit from an operator interrupt.
func TestRunConsumerCauseIsStoreError(t *testing.T) {
	r := loadTestROE(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	ctx, cancel := context.WithCancelCause(context.Background())
	s := New(r, blockingSource{ch: make(chan Frame)}, audit, ipParser{})
	cancel(fmt.Errorf("%w: %w", ErrConsumer, errors.New("injected")))
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop on a cancelled context")
	}
	recs := readAuditLines(t, auditPath)
	stop := recs[len(recs)-1]
	if stop["event"] != "session_stop" || stop["reason"] != "store_error" {
		t.Errorf("last record = %+v, want session_stop with reason store_error", stop)
	}
}

// TestRunStatsStopReason: Stats exposes why Run ended, so a caller can warn that
// an offline analysis was cut short by the ROE deadline instead of reading the
// source to its end.
func TestRunStatsStopReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  func() PacketSource
		want string
	}{
		{"deadline", func() PacketSource { return blockingSource{ch: make(chan Frame)} }, StopDeadline},
		{"source exhausted", func() PacketSource { ch := make(chan Frame); close(ch); return blockingSource{ch: ch} }, "source_exhausted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := loadTestROE(t)
			// Only the deadline case gets a short expiry. With an already
			// closed source, a short expiry could make the deadline and the
			// source end ready at once in Run's select on a slow machine, and
			// Go would pick one at random; the far expiry of loadTestROE avoids that.
			if tc.want == StopDeadline {
				r.ExpiresAt = time.Now().Add(150 * time.Millisecond)
			}
			audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			defer audit.Close()
			s := New(r, tc.src(), audit, ipParser{})
			done := make(chan error, 1)
			go func() { done <- s.Run(context.Background()) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("Run = %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Run did not stop")
			}
			if got := s.Stats().StopReason; got != tc.want {
				t.Errorf("StopReason = %q, want %q", got, tc.want)
			}
		})
	}
}
