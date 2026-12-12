package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestRunOutputUnwritableFailsBeforeCapture: an -o in a missing directory is
// refused before the capture, so no audit session is even started.
func TestRunOutputUnwritableFailsBeforeCapture(t *testing.T) {
	outDir := t.TempDir()
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: filepath.Join(t.TempDir(), "missing-dir", "o.json"), outDir: outDir}
	if err := run(o); err == nil {
		t.Fatal("run with an unwritable -o should fail")
	}
	if _, err := os.Stat(filepath.Join(outDir, "silmap-audit.jsonl")); err == nil {
		t.Error("audit log created: the -o check should come before the capture")
	}
}

// TestRunOutputReplacesAtomically: an existing report is replaced whole, the
// result is owner-only, and no temporary file is left behind.
func TestRunOutputReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "o.json")
	if err := os.WriteFile(out, []byte("stale report that is longer than nothing"), 0o644); err != nil {
		t.Fatal(err)
	}
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json", outFile: out, outDir: t.TempDir()}
	if err := run(o); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil || len(b) == 0 || b[0] != '{' {
		t.Fatalf("report = %.40q, %v; want fresh JSON", b, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("dir holds %d entries, want only the report (temp file left behind?)", len(ents))
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
			t.Errorf("report mode = %v, want 0600", fi.Mode().Perm())
		}
	}
}

// TestRunOutputReplacesSymlink: a symlink at the -o path is replaced, not
// followed, so the report cannot be redirected over another file.
func TestRunOutputReplacesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "o.json")
	if err := os.Symlink(victim, out); err != nil {
		t.Fatal(err)
	}
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json", outFile: out, outDir: t.TempDir()}
	if err := run(o); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("symlink target overwritten: %q", b)
	}
}

// TestRunDBCreatedOwnerOnly: a new -db file is created 0600.
func TestRunDBCreatedOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes only")
	}
	db := filepath.Join(t.TempDir(), "inv.sqlite")
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: filepath.Join(t.TempDir(), "o.json"), outDir: t.TempDir(), dbPath: db}
	if err := run(o); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(db); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("db mode = %v (%v), want 0600", fi.Mode().Perm(), err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// TestErrWriterKeepsFirstError: a write failure is remembered and later
// writes are refused, so a renderer that ignores write errors still fails.
func TestErrWriterKeepsFirstError(t *testing.T) {
	ew := &errWriter{w: failWriter{}}
	_, _ = ew.Write([]byte("a"))
	if n, err := ew.Write([]byte("b")); n != 0 || err == nil || ew.err == nil {
		t.Errorf("after a failure: n=%d err=%v kept=%v", n, err, ew.err)
	}
}

// TestRunOutputDirectoryRefused: a directory as -o is refused before the
// capture, not after it when the inventory would be lost.
func TestRunOutputDirectoryRefused(t *testing.T) {
	outDir := t.TempDir()
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: t.TempDir(), outDir: outDir}
	if err := run(o); err == nil {
		t.Fatal("run with a directory as -o should fail")
	}
	if _, err := os.Stat(filepath.Join(outDir, "silmap-audit.jsonl")); err == nil {
		t.Error("audit log created: the -o check should come before the capture")
	}
}

// TestRunOutputDevice: a device such as /dev/null is written to directly,
// never replaced by a regular file.
func TestRunOutputDevice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/null")
	}
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: "/dev/null", outDir: t.TempDir()}
	if err := run(o); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat("/dev/null"); err != nil || fi.Mode().IsRegular() {
		t.Errorf("/dev/null is now a regular file (%v)", err)
	}
}
