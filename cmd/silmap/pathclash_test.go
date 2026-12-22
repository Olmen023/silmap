package main

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// snapshot records every file under dirs (path -> bytes), so a test can prove
// a refused run created, changed or removed nothing.
func snapshot(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			p := filepath.Join(d, e.Name())
			b, err := os.ReadFile(p)
			if err != nil {
				snap[p] = "<unreadable>"
				continue
			}
			snap[p] = string(b)
		}
	}
	return snap
}

// clashEnv is a set of synthetic input and output files for one run.
type clashEnv struct {
	outDir, otherDir string
	audit            string // <outDir>/silmap-audit.jsonl, pre-existing
	roe, pcap        string
	dirs             []string
}

func newClashEnv(t *testing.T) clashEnv {
	t.Helper()
	e := clashEnv{outDir: t.TempDir(), otherDir: t.TempDir(), roe: writeROE(t), pcap: writeDemoPcap(t)}
	e.audit = filepath.Join(e.outDir, auditLogName)
	e.dirs = []string{e.outDir, e.otherDir, filepath.Dir(e.roe), filepath.Dir(e.pcap)}
	return e
}

func (e clashEnv) options() options {
	return options{roePath: e.roe, pcapPath: e.pcap, iface: "eth0", format: "json", outDir: e.outDir}
}

// refuse runs o and requires a path-clash refusal that names both flags and
// leaves every file as it was (snapshot taken before, compared after).
func (e clashEnv) refuse(t *testing.T, o options, labelA, labelB string) {
	t.Helper()
	before := snapshot(t, e.dirs...)
	err := run(o)
	if err == nil {
		t.Fatal("run succeeded, want a refusal")
	}
	msg := err.Error()
	if !strings.Contains(msg, labelA+" and "+labelB+" name the same file") {
		t.Fatalf("error = %q, want %q and %q named", msg, labelA, labelB)
	}
	after := snapshot(t, e.dirs...)
	if len(before) != len(after) {
		t.Fatalf("files changed: before %d entries, after %d (%v)", len(before), len(after), after)
	}
	for p, b := range before {
		if a, ok := after[p]; !ok || a != b {
			t.Errorf("%s changed or vanished", p)
		}
	}
}

func writeAudit(t *testing.T, e clashEnv) {
	t.Helper()
	if err := os.WriteFile(e.audit, []byte("{\"event\":\"old\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPathClashOutAudit(t *testing.T) {
	e := newClashEnv(t)
	writeAudit(t, e)
	o := e.options()
	o.outFile = e.audit
	e.refuse(t, o, "-o", "the audit log (-out)")
}

func TestPathClashOutDB(t *testing.T) {
	e := newClashEnv(t)
	o := e.options()
	o.outFile = filepath.Join(e.otherDir, "x.db")
	o.dbPath = o.outFile
	e.refuse(t, o, "-o", "-db")
}

func TestPathClashOutROE(t *testing.T) {
	e := newClashEnv(t)
	o := e.options()
	o.outFile = e.roe
	e.refuse(t, o, "-o", "-roe")
}

func TestPathClashOutPcap(t *testing.T) {
	e := newClashEnv(t)
	o := e.options()
	o.outFile = e.pcap
	e.refuse(t, o, "-o", "-pcap")
}

func TestPathClashDBAudit(t *testing.T) {
	e := newClashEnv(t) // fresh run: the audit log does not exist yet
	o := e.options()
	o.dbPath = e.audit
	e.refuse(t, o, "the audit log (-out)", "-db")
}

func TestPathClashDBROE(t *testing.T) {
	e := newClashEnv(t)
	o := e.options()
	o.dbPath = e.roe
	e.refuse(t, o, "-db", "-roe")
}

func TestPathClashDBPcap(t *testing.T) {
	e := newClashEnv(t)
	o := e.options()
	o.dbPath = e.pcap
	e.refuse(t, o, "-db", "-pcap")
}

// TestPathClashRelativeVsAbsolute: the same file spelled relatively and
// absolutely (with a redundant ./ and ..) is still the same file, whether or
// not it exists yet.
func TestPathClashRelativeVsAbsolute(t *testing.T) {
	e := newClashEnv(t)
	t.Chdir(e.otherDir)
	rel, err := filepath.Rel(e.otherDir, e.audit)
	if err != nil {
		t.Skip("no relative path between the temp dirs:", err)
	}
	o := e.options()
	o.outFile = rel // existing or not, it names <outDir>/silmap-audit.jsonl
	e.refuse(t, o, "-o", "the audit log (-out)")

	writeAudit(t, e)
	e.refuse(t, o, "-o", "the audit log (-out)")

	o = e.options()
	o.outDir = "."
	o.outFile = filepath.Join("sub", "..", auditLogName)
	e.refuse(t, o, "-o", "the audit log (-out)")
}

// TestPathClashSymlink: a symlink to the audit log, and a symlinked parent
// directory of a not-yet-existing file, both resolve to the same file.
func TestPathClashSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	e := newClashEnv(t)
	writeAudit(t, e)
	link := filepath.Join(e.otherDir, "link.jsonl")
	if err := os.Symlink(e.audit, link); err != nil {
		t.Fatal(err)
	}
	o := e.options()
	o.outFile = link
	e.refuse(t, o, "-o", "the audit log (-out)")

	// Parent directory symlink, audit log absent.
	e2 := newClashEnv(t)
	dirLink := filepath.Join(e2.otherDir, "dirlink")
	if err := os.Symlink(e2.outDir, dirLink); err != nil {
		t.Fatal(err)
	}
	o = e2.options()
	o.dbPath = filepath.Join(dirLink, auditLogName)
	e2.refuse(t, o, "the audit log (-out)", "-db")
}

// TestPathClashDistinctPathsRun: separate files for every flag still run, and
// the report, database and audit log all appear.
func TestPathClashDistinctPathsRun(t *testing.T) {
	e := newClashEnv(t)
	o := e.options()
	o.outFile = filepath.Join(e.otherDir, "report.json")
	o.dbPath = filepath.Join(e.otherDir, "inv.db")
	if err := run(o); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{o.outFile, o.dbPath, e.audit} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%v", err)
		}
	}
}

// TestPathClashDBFileURI: SQLite reads a "file:" -db as a URI, so the exact
// clash spelled that way (with a query, percent escapes or an authority) is
// refused; in-memory forms are not files and are left alone.
func TestPathClashDBFileURI(t *testing.T) {
	e := newClashEnv(t)
	slash := filepath.ToSlash(e.audit)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash // C:/x -> /C:/x
	}
	for _, db := range []string{
		"file:" + filepath.ToSlash(e.audit),
		"file:" + filepath.ToSlash(e.audit) + "?cache=shared",
		"file://" + slash,
		"file:///" + strings.TrimPrefix(slash, "/"),
		"file:" + strings.ReplaceAll(filepath.ToSlash(e.audit), "silmap-audit", "silmap%2Daudit"),
		// SQLite ends the path at "#", drops what follows "%00" in it, leaves a
		// malformed escape as is, and lets the last "mode" win.
		"file:" + filepath.ToSlash(e.audit) + "#x",
		"file:" + filepath.ToSlash(e.audit) + "#?mode=memory",
		"file:" + filepath.ToSlash(e.audit) + "%00x",
		"file:" + filepath.ToSlash(e.outDir) + "/%zz/../silmap%2Daudit.jsonl",
		"file:" + filepath.ToSlash(e.audit) + "?mode=memory&mode=rwc",
	} {
		o := e.options()
		o.dbPath = db
		e.refuse(t, o, "the audit log (-out)", "-db")
	}
	for _, db := range []string{":memory:", "file::memory:", "file:x.db?mode=memory&cache=shared"} {
		if p, ok := dbFilePath(db); ok {
			t.Errorf("dbFilePath(%q) = %q, want an in-memory database", db, p)
		}
		o := e.options()
		o.dbPath = db
		o.outFile = filepath.Join(e.otherDir, "r.json")
		if err := run(o); err != nil {
			t.Errorf("-db %q refused: %v", db, err)
		}
		os.Remove(o.outFile)
		os.Remove(e.audit)
	}
}

// TestPathClashDanglingSymlink: a link to the not-yet-existing audit log has
// nothing for os.SameFile to compare, yet names the same file.
func TestPathClashDanglingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	e := newClashEnv(t)
	link := filepath.Join(e.otherDir, "dangling")
	if err := os.Symlink(e.audit, link); err != nil {
		t.Fatal(err)
	}
	o := e.options()
	o.outFile = link
	e.refuse(t, o, "-o", "the audit log (-out)")

	rel := filepath.Join(e.otherDir, "relative")
	if err := os.Symlink(filepath.Join("..", filepath.Base(e.outDir), auditLogName), rel); err != nil {
		t.Fatal(err)
	}
	o.outFile = rel
	e.refuse(t, o, "-o", "the audit log (-out)")
}

// TestPathClashReadOnlyPairAndDeviceAllowed: -roe and -pcap are only read, so
// naming one file for both is no clash; a device -o is not a file of the run.
func TestPathClashReadOnlyPairAndDeviceAllowed(t *testing.T) {
	e := newClashEnv(t)
	o := e.options()
	o.pcapPath = e.roe
	if err := checkPathClash(o); err != nil {
		t.Errorf("-roe equal to -pcap refused: %v", err)
	}
	o = e.options()
	o.outFile = os.DevNull
	o.pcapPath = os.DevNull
	if err := checkPathClash(o); err != nil {
		t.Errorf("device -o refused: %v", err)
	}
}

// TestPathClashDBQueryRefused: the driver cuts a plain -db path at "?", so
// "<audit log>?x" would open the audit log. Any such value is refused before
// anything is created; a "file:" URI keeps its query.
func TestPathClashDBQueryRefused(t *testing.T) {
	e := newClashEnv(t)
	for _, db := range []string{e.audit + "?x", filepath.Join(e.otherDir, "inv.db?x"), ":memory:?x", "?x"} {
		before := snapshot(t, e.dirs...)
		o := e.options()
		o.dbPath = db
		err := run(o)
		if err == nil || !strings.Contains(err.Error(), `contains "?"`) {
			t.Fatalf("-db %q: error = %v, want the \"?\" refusal", db, err)
		}
		if !strings.Contains(err.Error(), `"file:" URI`) {
			t.Fatalf("-db %q: error = %v, want it to point to the file: form", db, err)
		}
		if after := snapshot(t, e.dirs...); !maps.Equal(before, after) {
			t.Fatalf("-db %q: files changed: %v", db, after)
		}
	}
}

// TestPathClashDBWindowsSpellings: SQLite on Windows reads "/C:/x" as "C:/x",
// and "x::$DATA" is the file x itself; both are refused before x exists.
func TestPathClashDBWindowsSpellings(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows path spellings")
	}
	e := newClashEnv(t)
	for _, db := range []string{"/" + filepath.ToSlash(e.audit), e.audit + "::$DATA"} {
		o := e.options()
		o.dbPath = db
		e.refuse(t, o, "the audit log (-out)", "-db")
	}
}

// TestPathClashDBWindowsAliases: spellings that only name the audit log once
// it exists are refused before the store opens it, leaving it empty.
func TestPathClashDBWindowsAliases(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows path spellings")
	}
	for name, spell := range map[string]func(string) string{
		"device":      func(a string) string { return `\\.\` + a },
		"long in URI": func(a string) string { return "file:%5C%5C%3F%5C" + a },
		"admin share": func(a string) string { return `\\localhost\` + strings.Replace(a, ":", "$", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newClashEnv(t)
			if name == "admin share" {
				if _, err := os.Stat(spell(e.outDir)); err != nil {
					t.Skip("no administrative share:", err)
				}
			}
			o := e.options()
			o.dbPath = spell(e.audit)
			err := run(o)
			if err == nil || !strings.Contains(err.Error(), "the audit log (-out) and -db name the same file") {
				t.Fatalf("-db %s: error = %v, want the same-file refusal", o.dbPath, err)
			}
			if b, rerr := os.ReadFile(e.audit); rerr != nil || len(b) != 0 {
				t.Fatalf("audit log = %d bytes, %v; want it left empty", len(b), rerr)
			}
		})
	}
}
