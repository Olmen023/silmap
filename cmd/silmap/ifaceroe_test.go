package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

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

func TestStartActiveSweepSenderError(t *testing.T) {
	injected := errors.New("no handle")
	seamSweep(t, &fakeSender{}, injected)
	wait, err := startActiveSweep(t.Context(), loadROE(t), options{live: "eth0", activeDelay: 1, activeMax: 1}, nil)
	if !errors.Is(err, injected) || wait != nil {
		t.Fatalf("err=%v wait=%v, want the sender error and no sweep", err, wait != nil)
	}
}

// TestStartActiveSweepBadSourceClosesSender: a source address that fails the
// check refuses the sweep and releases the handle without sending.
func TestStartActiveSweepBadSourceClosesSender(t *testing.T) {
	f := &fakeSender{}
	seamSweep(t, f, nil)
	localIface = func(string) (net.HardwareAddr, net.IP, error) {
		return nil, net.IPv4(10, 0, 0, 250), nil
	}
	wait, err := startActiveSweep(t.Context(), loadROE(t), options{live: "eth0", activeDelay: 1, activeMax: 1}, nil)
	if err == nil || wait != nil || !strings.Contains(err.Error(), "-active-arp refused on") {
		t.Fatalf("err=%v wait=%v, want the source refusal", err, wait != nil)
	}
	if f.closed != 1 || f.frames != 0 {
		t.Errorf("closed=%d frames=%d, want the handle closed once and nothing sent", f.closed, f.frames)
	}
}

// TestStartActiveSweepCompletes: a normal sweep sends one probe per target
// (capped), then closes the sender; wait returns once it is done.
func TestStartActiveSweepCompletes(t *testing.T) {
	f := &fakeSender{}
	seamSweep(t, f, nil)
	audit, err := sensor.NewAuditLog(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	wait, err := startActiveSweep(t.Context(), loadROE(t), options{live: "eth0", activeDelay: 1, activeMax: 3}, audit)
	if err != nil {
		t.Fatal(err)
	}
	wait()
	if f.frames != 3 || f.closed != 1 {
		t.Errorf("frames=%d closed=%d, want 3 probes (the cap) and the sender closed once", f.frames, f.closed)
	}
}
