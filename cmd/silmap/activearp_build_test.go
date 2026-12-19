package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// noSweepBuild makes run() behave as in a build with live capture but no
// sweep sender (the Windows -tags npcap build) for the rest of the test.
func noSweepBuild(t *testing.T) {
	t.Helper()
	old := sweepAvailable
	sweepAvailable = false
	t.Cleanup(func() { sweepAvailable = old })
}

// TestRunActiveARPUnavailableBuild: -live -active-arp on a build that cannot
// transmit is refused before the source, the audit log or the database is
// opened, so no session_start is left without a session_stop.
func TestRunActiveARPUnavailableBuild(t *testing.T) {
	noSweepBuild(t)
	calls := seamSweep(t, &fakeSender{}, nil)
	outDir := t.TempDir()
	db := filepath.Join(t.TempDir(), "x.sqlite")
	err := run(options{roePath: writeROE(t), live: "eth0", iface: "eth0", format: "json",
		outDir: outDir, dbPath: db, activeARP: true})
	if err == nil || !strings.Contains(err.Error(), "-active-arp is not available in this build") {
		t.Fatalf("err = %v, want the unavailable-build refusal", err)
	}
	entries, rerr := os.ReadDir(outDir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(entries) != 0 {
		t.Errorf("out dir has %d entries (first %q), want none: nothing may be written", len(entries), entries[0].Name())
	}
	if _, serr := os.Stat(db); serr == nil {
		t.Errorf("database %s was created, want none", db)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("sender factory called %d times, want 0", n)
	}
}

// TestRunActiveARPUnavailableKeepsOtherRefusals: the new refusal does not
// mask the ROE interface check, nor the "requires live capture" refusal
// when there is no -live.
func TestRunActiveARPUnavailableKeepsOtherRefusals(t *testing.T) {
	noSweepBuild(t)
	seamSweep(t, &fakeSender{}, nil)

	// wlan9 is not in writeROE's interfaces (eth0 only).
	err := run(options{roePath: writeROE(t), live: "wlan9", iface: "wlan9", format: "json",
		outDir: t.TempDir(), activeARP: true})
	if err == nil || !strings.Contains(err.Error(), "-live refused") {
		t.Errorf("unauthorised -live = %v, want the -live refusal", err)
	}

	err = run(options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outDir: t.TempDir(), activeARP: true})
	if err == nil || !strings.Contains(err.Error(), "-live") || strings.Contains(err.Error(), "not available in this build") {
		t.Errorf("-active-arp with -pcap = %v, want the requires-live refusal", err)
	}
}

// TestRunDryRunOnUnavailableBuild: the dry run sends nothing, so it still
// previews the sweep on a build that cannot transmit it.
func TestRunDryRunOnUnavailableBuild(t *testing.T) {
	noSweepBuild(t)
	var err error
	out := captureStdout(t, func() {
		err = run(options{roePath: writeROE(t), live: "eth0", activeARP: true, activeDryRun: true,
			activeMax: 4, outDir: t.TempDir()})
	})
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Errorf("dry run printed %d lines, want 4:\n%s", len(lines), out)
	}
}
