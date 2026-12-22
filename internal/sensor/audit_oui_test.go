package sensor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sessionStartWith writes one session_start, after set has prepared the log,
// and returns the record and the raw file.
func sessionStartWith(t *testing.T, set func(*AuditLog)) (map[string]any, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	set(a)
	if err := a.SessionStart(loadTestROE(t)); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recs := readAuditLines(t, path)
	if len(recs) != 1 {
		t.Fatalf("%d records, want 1:\n%s", len(recs), raw)
	}
	return recs[0], string(raw)
}

// TestAuditOUIFile: session_start names the -oui file (base name only, the
// directory can hold a user name) and its SHA-256, and has neither field when
// no file was loaded.
func TestAuditOUIFile(t *testing.T) {
	rec, _ := sessionStartWith(t, func(*AuditLog) {})
	for _, k := range []string{"oui_file", "oui_sha256"} {
		if v, ok := rec[k]; ok {
			t.Errorf("no -oui, but session_start has %s = %v", k, v)
		}
	}

	sum := strings.Repeat("ab", 32)
	for in, want := range map[string]string{
		"oui.csv":                    "oui.csv",
		"/srv/alice/lists/oui.csv":   "oui.csv",
		`D:\alice\lists\oui.csv`:     "oui.csv",
		`D:\alice/lists\oui all.csv`: "oui all.csv",
		// A hostile name stays one string in one record: it can neither end
		// the line, add a field nor reorder what a reader sees.
		"o\n{\"event\":\"session_stop\"}.csv": `o{"event":"session_stop"}.csv`,
		`x","operator":"mallory`:              `x","operator":"mallory`,
		"/srv/alice/\u202e":                   "", // nothing left: the hash still identifies it
		"bad\xff.csv":                         "bad\ufffd.csv",
		"a\u202evsc.iuo\x1b[2J":               "avsc.iuo[2J",
	} {
		rec, raw := sessionStartWith(t, func(a *AuditLog) { a.SetOUIFile(in, sum) })
		if rec["oui_file"] != want || rec["oui_sha256"] != sum {
			t.Errorf("%q: oui_file = %q, oui_sha256 = %v, want %q", in, rec["oui_file"], rec["oui_sha256"], want)
		}
		if rec["event"] != "session_start" || rec["operator"] == "mallory" {
			t.Errorf("%q changed another field: %v", in, rec)
		}
		if strings.Contains(raw, "alice") {
			t.Errorf("%q: the directory reached the log: %s", in, raw)
		}
	}
}
