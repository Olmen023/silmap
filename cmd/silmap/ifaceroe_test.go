package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"silmap/internal/activescan"
	"silmap/internal/roe"
	"silmap/internal/sensor"
)

// fakeSender records what would have been transmitted; nothing touches the wire.
type fakeSender struct {
	frames  int
	closed  int
	sendErr error
}

func (f *fakeSender) Send([]byte) error {
	if f.sendErr != nil {
		return f.sendErr
	}
	f.frames++
	return nil
}
func (f *fakeSender) Close() error { f.closed++; return nil }

// seamSweep replaces the sender factory and the local-interface lookup for the
// test, and returns the fake plus a counter of factory calls.
func seamSweep(t *testing.T, f *fakeSender, factoryErr error) *atomic.Int32 {
	t.Helper()
	oldS, oldL := newSender, localIface
	var calls atomic.Int32
	newSender = func(string) (activescan.Sender, error) {
		calls.Add(1)
		if factoryErr != nil {
			return nil, factoryErr
		}
		return f, nil
	}
	localIface = func(string) (net.HardwareAddr, net.IP, error) {
		return net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.IPv4(10, 0, 0, 250), nil
	}
	t.Cleanup(func() { newSender, localIface = oldS, oldL })
	return &calls
}

func loadROE(t *testing.T) *roe.ROE {
	t.Helper()
	r, err := roe.Load(writeROE(t))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestRunLiveInterfaceOutsideROE: -live on an interface the ROE does not list is
// refused before any source is built and before anything is written, also with
// the -active-dry-run preview. (The authorised case would open a real capture on
// builds with a backend, so it is only checked through checkInterfaceAllowed.)
func TestRunLiveInterfaceOutsideROE(t *testing.T) {
	outDir := t.TempDir()
	err := run(options{roePath: writeROE(t), live: "wlan9", format: "json", outDir: outDir})
	if err == nil || !strings.Contains(err.Error(), `-live refused: interface "wlan9" is not in the ROE's authorized interfaces`) {
		t.Fatalf("run() = %v, want the -live ROE refusal", err)
	}
	if ents, _ := os.ReadDir(outDir); len(ents) != 0 {
		t.Errorf("a refused run wrote %d file(s) (audit log?)", len(ents))
	}

	// The -active-dry-run preview fails closed too.
	err = run(options{roePath: writeROE(t), live: "wlan9", activeARP: true, activeDryRun: true, outDir: outDir})
	if err == nil || !strings.Contains(err.Error(), "-live refused") {
		t.Errorf("dry run with an unauthorised -live = %v, want the -live refusal", err)
	}
}

func TestPrepareActiveSweepSenderError(t *testing.T) {
	injected := errors.New("no handle")
	seamSweep(t, &fakeSender{}, injected)
	sender, _, err := prepareActiveSweep(loadROE(t), options{live: "eth0"})
	if !errors.Is(err, injected) || sender != nil {
		t.Fatalf("err=%v sender=%v, want the sender error and no sender", err, sender)
	}
}

// TestPrepareActiveSweepBadSource: a source address that fails the check
// refuses the sweep before a handle is opened.
func TestPrepareActiveSweepBadSource(t *testing.T) {
	calls := seamSweep(t, &fakeSender{}, nil)
	localIface = func(string) (net.HardwareAddr, net.IP, error) {
		return nil, net.IPv4(10, 0, 0, 250), nil
	}
	_, _, err := prepareActiveSweep(loadROE(t), options{live: "eth0"})
	if err == nil || !strings.Contains(err.Error(), "-active-arp refused on") {
		t.Fatalf("err=%v, want the source refusal", err)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("sender factory called %d time(s), want 0", n)
	}
}

// TestStartActiveSweepCompletes: a normal sweep sends one probe per target
// (capped); wait returns once it is done.
func TestStartActiveSweepCompletes(t *testing.T) {
	f := &fakeSender{}
	seamSweep(t, f, nil)
	audit, err := sensor.NewAuditLog(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	r, o := loadROE(t), options{live: "eth0", activeDelay: 1, activeMax: 3}
	sender, opts, err := prepareActiveSweep(r, o)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Deadline.IsZero() || opts.Deadline.After(r.CaptureDeadline(time.Now())) {
		t.Errorf("deadline = %v, want the capture deadline", opts.Deadline)
	}
	startActiveSweep(t.Context(), r, o, sender, opts, audit)()
	if f.frames != 3 {
		t.Errorf("frames=%d, want 3 probes (the cap)", f.frames)
	}
}

// TestActiveSweepSaysNetworksLeftOut: with a cap below the number of in-scope
// networks, the dry run and the sweep both say how many get no probe.
func TestActiveSweepSaysNetworksLeftOut(t *testing.T) {
	seamSweep(t, &fakeSender{}, nil)
	r, err := roe.Load(writeROEContent(t, `{"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],`+
		`"in_scope_cidrs":["10.0.0.0/30","10.0.1.0/30","10.0.2.0/30"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	o := options{live: "eth0", activeDelay: 1, activeMax: 2}
	audit, err := sensor.NewAuditLog(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	dry := captureStderr(t, func() {
		captureStdout(t, func() {
			if err := activeDryRun(r, o); err != nil {
				t.Error(err)
			}
		})
	})
	live := captureStderr(t, func() {
		sender, opts, err := prepareActiveSweep(r, o)
		if err != nil {
			t.Error(err)
			return
		}
		startActiveSweep(t.Context(), r, o, sender, opts, audit)()
	})
	const want = "1 in-scope network(s) get no probe"
	if !strings.Contains(dry, want) || !strings.Contains(live, want) {
		t.Errorf("dry run:\n%s\nsweep:\n%s", dry, live)
	}
}
