package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckSourcesActiveARPNeedsLive: a real sweep (-active-arp without
// -active-dry-run) is refused before anything touches the disk unless -live is
// given, and that refusal wins over the generic "no capture source" error. The
// dry-run preview keeps reading no source.
func TestCheckSourcesActiveARPNeedsLive(t *testing.T) {
	const needsLive = "-active-arp requires live capture"
	const exclusive = "-live and -pcap are mutually exclusive"
	db := filepath.Join(t.TempDir(), "silmap.db")
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		o       options
		wantErr string // substring; empty means no error
	}{
		{"pcap", options{activeARP: true, pcapPath: "a.pcap"}, needsLive},
		{"no source", options{activeARP: true}, needsLive},
		{"live", options{activeARP: true, live: "eth0"}, ""},
		{"dry run with pcap", options{activeARP: true, activeDryRun: true, pcapPath: "a.pcap"}, ""},
		{"dry run without source", options{activeARP: true, activeDryRun: true}, ""},
		{"live and pcap", options{activeARP: true, live: "eth0", pcapPath: "a.pcap"}, exclusive},
		{"existing db", options{activeARP: true, dbPath: db}, needsLive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			note, err := checkSources(tc.o)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
			}
			if note != "" {
				t.Errorf("note = %q, want none", note)
			}
		})
	}
}

// TestMainRefusesActiveARPWithoutLive: main exits 2 on -active-arp with -pcap
// and leaves -out empty, so no audit log holds a session_start without its
// session_stop.
func TestMainRefusesActiveARPWithoutLive(t *testing.T) {
	dir := t.TempDir()
	_, serr, code := runMain(t, "-roe", writeROE(t), "-pcap", writeDemoPcap(t), "-active-arp", "-out", dir)
	if code != 2 || !strings.Contains(serr, "-active-arp requires live capture") {
		t.Errorf("code=%d stderr=%q, want exit 2 and the -live requirement", code, serr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("-out holds %q, want it empty", names)
	}
}
