package main

import (
	"os"
	"path/filepath"
	"silmap/internal/sensor"
	"strings"
	"testing"
)

// TestCheckJSONFormat: -json with another -format is refused, instead of
// writing JSON into e.g. a .csv file; -json alone, -json=false and an explicit
// -format json are fine.
func TestCheckJSONFormat(t *testing.T) {
	for _, tc := range []struct {
		name    string
		set     []string
		asJSON  bool
		format  string
		wantErr bool
	}{
		{"neither", nil, false, "text", false},
		{"json alone", []string{"json"}, true, "text", false},
		{"json and format json", []string{"json", "format"}, true, "json", false},
		{"json=false and format csv", []string{"json", "format"}, false, "csv", false},
		{"json and format csv", []string{"json", "format", "o"}, true, "csv", true},
		{"json and format text", []string{"format", "json"}, true, "text", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkJSONFormat(tc.set, tc.asJSON, tc.format)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error: %v", err, tc.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "-format "+tc.format) {
				t.Errorf("err = %q, want it to name the format", err)
			}
		})
	}
}

// TestCheckExclusiveFlags: -list-ifaces stands alone, positional arguments are
// rejected, and any other flag combination passes.
func TestCheckExclusiveFlags(t *testing.T) {
	for _, tc := range []struct {
		name    string
		set     []string
		args    []string
		list    bool   // -list-ifaces' value
		wantErr string // substring; empty means no error
	}{
		{"nothing", nil, nil, false, ""},
		{"list-ifaces alone", []string{"list-ifaces"}, nil, true, ""},
		{"list-ifaces with others", []string{"roe", "list-ifaces", "live"}, nil, true,
			"-list-ifaces cannot be combined with -live, -roe"},
		{"list-ifaces=false with others", []string{"list-ifaces", "pcap"}, nil, false, ""},
		{"capture flags", []string{"roe", "pcap", "format", "o"}, nil, false, ""},
		{"stray arguments", []string{"pcap"}, []string{"extra", ""}, false,
			`unexpected argument(s): ["extra" ""]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkExclusiveFlags(tc.set, tc.args, tc.list)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("got %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestMainRejectsExclusiveFlags: main applies the check before touching the
// disk — with an absent ROE, a combined -list-ifaces is a usage error (exit 2),
// not a ROE load failure (exit 1).
func TestMainRejectsExclusiveFlags(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "absent.json")
	_, serr, code := runMain(t, "-list-ifaces", "-roe", absent)
	if code != 2 || !strings.Contains(serr, "-list-ifaces cannot be combined with -roe") {
		t.Errorf("code=%d stderr=%q, want exit 2 and the combination error", code, serr)
	}
}

// TestCheckSources: a run with no source would write an empty report over -o,
// and -live with -pcap would silently ignore the file; -db alone is a
// re-export of the database and stays allowed, with a note.
func TestCheckSources(t *testing.T) {
	existingDB := filepath.Join(t.TempDir(), "i.db")
	if err := os.WriteFile(existingDB, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		o        options
		wantErr  string // substring; empty means no error
		wantNote string // substring; empty means no note
	}{
		{"nothing", options{}, "no capture source", ""},
		{"only -roe and -o", options{roePath: "r.json", outFile: "inventory.md", format: "md"}, "no capture source", ""},
		{"live", options{live: "eth0"}, "", ""},
		{"pcap", options{pcapPath: "a.pcap"}, "", ""},
		{"db alone, existing", options{dbPath: existingDB}, "", "from the database"},
		{"db alone, missing", options{dbPath: filepath.Join(t.TempDir(), "new.db")}, "does not exist", ""},
		{"db file URI, existing", options{dbPath: "file:" + filepath.ToSlash(existingDB) + "?mode=ro"}, "", "from the database"},
		{"db file URI, missing", options{dbPath: "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "new.db")) + "?mode=ro"}, "does not exist", ""},
		{"db in memory", options{dbPath: "file::memory:?cache=shared"}, "in-memory", ""},
		{"live with pcap", options{live: "eth0", pcapPath: "a.pcap"}, "mutually exclusive", ""},
		{"active dry run reads no source", options{activeARP: true, activeDryRun: true}, "", ""},
		{"dry run without active-arp reaches run()", options{activeDryRun: true}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			note, err := checkSources(tc.o)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
			}
			if tc.wantNote == "" && note != "" || !strings.Contains(note, tc.wantNote) {
				t.Errorf("note = %q, want one containing %q", note, tc.wantNote)
			}
		})
	}
}

// TestMainRefusesSourcelessRun: main exits 2 before reading the ROE and leaves
// an existing report untouched when no source is given or -live meets -pcap.
func TestMainRefusesSourcelessRun(t *testing.T) {
	out := filepath.Join(t.TempDir(), "inventory.md")
	if err := os.WriteFile(out, []byte("previous inventory"), 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "absent.json")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no source", []string{"-roe", absent, "-format", "md", "-o", out}, "no capture source"},
		{"live and pcap", []string{"-roe", absent, "-live", "eth0", "-pcap", "x.pcap", "-o", out}, "mutually exclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, serr, code := runMain(t, tc.args...)
			if code != 2 || !strings.Contains(serr, tc.want) {
				t.Errorf("code=%d stderr=%q, want exit 2 and %q", code, serr, tc.want)
			}
			if b, _ := os.ReadFile(out); string(b) != "previous inventory" {
				t.Errorf("existing report was modified: %q", b)
			}
		})
	}
}

// TestPartialPcapWarning: only a pcap analysis ended by the ROE deadline is
// flagged as partial; other sources and other stop reasons are not.
func TestPartialPcapWarning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		isPcap bool
		reason string
		want   bool
	}{
		{"pcap cut by the deadline", true, sensor.StopDeadline, true},
		{"pcap read to its end", true, "source_exhausted", false},
		{"pcap interrupted", true, "interrupted", false},
		{"live capture ends at the deadline by design", false, sensor.StopDeadline, false},
	} {
		w := partialPcapWarning(tc.isPcap, tc.reason)
		if (w != "") != tc.want || tc.want && !strings.Contains(w, "report is partial") {
			t.Errorf("%s: warning = %q, want warning=%v", tc.name, w, tc.want)
		}
	}
}
