package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestStdStream: on Unix the standard-stream paths name a descriptor the
// report is written to; on Windows and for any other path they do not.
func TestStdStream(t *testing.T) {
	for path, want := range map[string]int{
		"/dev/stdout": 1, "/dev/stderr": 2, "/dev/fd/3": 3, "/proc/self/fd/7": 7, "/proc/thread-self/fd/1": 1, "/dev//fd/1": 1,
		"/dev/null": -1, "/dev/fd/": -1, "/dev/fd/x": -1, "/dev/fd/-1": -1, "/dev/fd/+1": -1,
		"/dev/fd/1/x": -1, "/tmp/dev/stdout": -1, "dev/stdout": -1, "report.json": -1,
	} {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			w := want
			if goos == "windows" {
				w = -1
			}
			fd, ok := stdStream(goos, path)
			if !ok {
				fd = -1
			}
			if fd != w {
				t.Errorf("stdStream(%s, %q) = %d, want %d", goos, path, fd, w)
			}
		}
	}
}

// TestOutDirectStream: a descriptor path is never replaced by a rename, neither
// spelled relative nor when it cannot be resolved (/proc not mounted, or the
// descriptor closed): that is an error before the capture.
func TestOutDirectStream(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/fd on Windows")
	}
	if direct, err := outDirect("/dev/fd/987"); err == nil {
		t.Errorf("closed descriptor: direct=%v, want an error", direct)
	}
	if fd, ok := outStream(strings.Repeat("../", 40) + "dev/stdout"); !ok || fd != 1 {
		t.Errorf("relative /dev/stdout = %d, %v", fd, ok)
	}
}

// TestRunOutputStdoutRedirected: -o /dev/stdout with stdout appending to a
// file adds the report after what is there; stdout appending to the audit log
// is still refused as a clash.
func TestRunOutputStdoutRedirected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/stdout on Windows")
	}
	run := func(file, outDir string) (string, error) {
		if err := os.WriteFile(file, []byte("earlier\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		cmd := exec.Command(os.Args[0], "-test.run=^TestMainSubprocessHelper$")
		cmd.Env = append(os.Environ(), "SILMAP_TEST_MAIN=silmap-cli-subprocess", "SILMAP_TEST_ARGS="+strings.Join([]string{
			"-roe", writeROE(t), "-pcap", writeDemoPcap(t), "-iface", "eth0", "-json", "-o", "/dev/stdout", "-out", outDir}, "\n"))
		cmd.Stdout = f
		err = cmd.Run()
		b, _ := os.ReadFile(file)
		return string(b), err
	}
	got, err := run(filepath.Join(t.TempDir(), "o.json"), t.TempDir())
	if err != nil || !strings.HasPrefix(got, "earlier\n{") {
		t.Errorf("file = %.40q, %v; want the report after the earlier line", got, err)
	}
	outDir := t.TempDir()
	got, err = run(filepath.Join(outDir, auditLogName), outDir)
	if err == nil || got != "earlier\n" {
		t.Errorf("-o /dev/stdout onto the audit log: %v, log = %.40q; want it refused", err, got)
	}
}
