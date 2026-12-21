package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"silmap/internal/sensor"
)

// failAfterWriter succeeds for the first failAt writes, then fails with err.
type failAfterWriter struct {
	failAt int
	writes int
	err    error
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > w.failAt {
		return 0, w.err
	}
	return len(p), nil
}

func (w *failAfterWriter) Close() error { return nil }

// TestRunAuditStopFailWritesReportAndFails: when the audit trail fails at the
// session_stop (an offline pcap run that ends with source_exhausted), run
// still writes the report from what was captured but returns an error wrapping
// sensor.ErrAudit, so the exit status is non-zero.
func TestRunAuditStopFailWritesReportAndFails(t *testing.T) {
	injected := errors.New("injected audit write failure")
	old := newAuditLog
	newAuditLog = func(string) (*sensor.AuditLog, error) {
		return sensor.NewAuditLogWriter(&failAfterWriter{failAt: 1, err: injected}), nil
	}
	t.Cleanup(func() { newAuditLog = old })

	out := filepath.Join(t.TempDir(), "o.json")
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: out, outDir: t.TempDir()}
	err := run(o)
	if !errors.Is(err, sensor.ErrAudit) {
		t.Fatalf("run() = %v, want an error wrapping sensor.ErrAudit", err)
	}
	b, rerr := os.ReadFile(out)
	if rerr != nil || len(b) == 0 || b[0] != '{' {
		t.Fatalf("report = %.40q, %v; want the JSON report written despite the audit failure", b, rerr)
	}
}

// TestRunAuditStartFail: when the audit trail fails at the very first write
// (session_start, recorded before anything can capture or transmit), run
// returns an error wrapping sensor.ErrAudit and stops there: no capture, so
// no report either.
func TestRunAuditStartFail(t *testing.T) {
	injected := errors.New("injected audit write failure")
	old := newAuditLog
	newAuditLog = func(string) (*sensor.AuditLog, error) {
		return sensor.NewAuditLogWriter(&failAfterWriter{failAt: 0, err: injected}), nil
	}
	t.Cleanup(func() { newAuditLog = old })

	out := filepath.Join(t.TempDir(), "o.json")
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: out, outDir: t.TempDir()}
	if err := run(o); !errors.Is(err, sensor.ErrAudit) {
		t.Fatalf("run() = %v, want an error wrapping sensor.ErrAudit", err)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("report stat = %v, want no report: nothing was captured", err)
	}
}

// TestCancelOnAuditFailure: a failed audit write cancels the capture context
// (which is what stops an active sweep and the passive loop), and the watcher
// returns on its own when ctx ends first.
func TestCancelOnAuditFailure(t *testing.T) {
	audit := sensor.NewAuditLogWriter(&failAfterWriter{failAt: 0, err: errors.New("boom")})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { cancelOnAuditFailure(ctx, audit, cancel); close(done) }()
	_ = audit.SweepStart("E", 1) // the first write fails
	select {
	case <-ctx.Done():
	case <-time.After(30 * time.Second):
		cancel() // let the watcher end so it cannot outlive the test
		<-done
		t.Fatal("ctx not cancelled after the audit log failed")
	}
	<-done

	ok := sensor.NewAuditLogWriter(&failAfterWriter{failAt: 100})
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	// The goroutine never touches t: the callback only records that it ran.
	var spurious atomic.Bool
	done2 := make(chan struct{})
	go func() {
		cancelOnAuditFailure(ctx2, ok, func() { spurious.Store(true) })
		close(done2)
	}()
	cancel2()
	select {
	case <-done2:
	case <-time.After(30 * time.Second):
		t.Fatal("watcher did not return after ctx ended")
	}
	if spurious.Load() {
		t.Error("cancel called without an audit failure")
	}
}
