package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"silmap/internal/report"
	"silmap/internal/roe"
)

// Subprocess harness: with SILMAP_TEST_MAIN set, the test binary runs the real
// main() with the arguments in SILMAP_TEST_ARGS (one per line), so the exit
// status and the stdout/stderr split of the command can be asserted.
func TestMainSubprocessHelper(t *testing.T) {
	args := os.Getenv("SILMAP_TEST_ARGS")
	if os.Getenv("SILMAP_TEST_MAIN") != "silmap-cli-subprocess" || args == "" {
		t.Skip("helper for the subprocess tests")
	}
	os.Args = append([]string{"silmap"}, strings.Split(args, "\n")...)
	main()
	os.Exit(0) // skip the test framework's PASS trailer on stdout
}

func runMain(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainSubprocessHelper$")
	cmd.Env = append(os.Environ(), "SILMAP_TEST_MAIN=silmap-cli-subprocess", "SILMAP_TEST_ARGS="+strings.Join(args, "\n"))
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return so.String(), se.String(), code
}

// TestMainVersionAndExitStatus: -version prints the version and exits 0 without
// reading a ROE; a failing run prints "silmap: <error>" on stderr and exits 1;
// -json is a shortcut for -format json.
func TestMainVersionAndExitStatus(t *testing.T) {
	out, _, code := runMain(t, "-version")
	if code != 0 || !strings.HasPrefix(out, "silmap ") {
		t.Errorf("-version: code=%d stdout=%q, want 0 and \"silmap <version>\"", code, out)
	}

	_, serr, code := runMain(t, "-roe", filepath.Join(t.TempDir(), "absent.json"), "-out", t.TempDir())
	if code != 1 || !strings.Contains(serr, "silmap: ") {
		t.Errorf("missing ROE: code=%d stderr=%q, want exit 1 and a \"silmap:\" message", code, serr)
	}

	out, _, code = runMain(t, "-json", "-roe", writeROE(t), "-pcap", writeDemoPcap(t), "-out", t.TempDir())
	var inv struct {
		Hosts []struct{ IP string } `json:"hosts"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &inv) != nil || len(inv.Hosts) != 1 {
		t.Errorf("-json: code=%d stdout=%q, want exit 0 and one host as JSON on stdout", code, out)
	}
}

// TestRunInterfaceLabelNotInROE: frames labelled with an interface the ROE does
// not authorise are dropped, not inventoried; the run still succeeds and the
// drop is reported.
func TestRunInterfaceLabelNotInROE(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "o.json")
	var err error
	serr := captureStderr(t, func() {
		err = run(options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "wlan9",
			format: "json", outFile: outFile, outDir: t.TempDir()})
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(outFile)
	var inv struct {
		Hosts []struct{ IP string } `json:"hosts"`
	}
	if e := json.Unmarshal(b, &inv); e != nil || len(inv.Hosts) != 0 {
		t.Errorf("hosts from an unauthorised interface were recorded: %v %s", e, b)
	}
	if !strings.Contains(serr, "1 dropped") {
		t.Errorf("stderr lacks the drop count:\n%s", serr)
	}
}

// TestRunSourceOutsideScope: a host outside in_scope_cidrs is not inventoried.
func TestRunSourceOutsideScope(t *testing.T) {
	roe := writeROEContent(t, `{"engagement":"E","operator":"o","interfaces":["eth0"],`+
		`"in_scope_cidrs":["192.168.50.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`)
	outFile := filepath.Join(t.TempDir(), "o.json")
	if err := run(options{roePath: roe, pcapPath: writeDemoPcap(t), iface: "eth0", format: "json", outFile: outFile, outDir: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "10.0.0.5") {
		t.Errorf("out-of-scope host 10.0.0.5 appears in the report:\n%s", b)
	}
	var inv struct {
		Removed map[string]int `json:"out_of_scope_removed"`
	}
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatal(err)
	}
	if inv.Removed["source"] < 1 {
		t.Errorf("out_of_scope_removed = %v, want the dropped sender counted under source", inv.Removed)
	}
}

// TestStartActiveSweepNeverTransmitsWithoutBackend: with an authorised
// interface but no linux+cgo sender, the sweep must fail instead of starting.
func TestStartActiveSweepNeverTransmitsWithoutBackend(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("a linux+cgo build would open the real interface")
	}
	r, lerr := roe.Load(writeROE(t))
	if lerr != nil {
		t.Fatal(lerr)
	}
	wait, err := startActiveSweep(t.Context(), r, options{live: "eth0", activeDelay: 1, activeMax: 1}, nil)
	if err == nil || wait != nil || !strings.Contains(err.Error(), "requires a linux + cgo build") {
		t.Fatalf("err=%v wait=%v, want the missing-sender error and no running sweep", err, wait != nil)
	}
}

// TestEmitOutOfScopeCounts: only non-zero removal counts reach the report.
func TestEmitOutOfScopeCounts(t *testing.T) {
	out := filepath.Join(t.TempDir(), "o.json")
	err := emit(options{format: "json", outFile: out}, report.Meta{Tool: "t"}, nil, nil, nil, nil, nil, nil,
		map[string]uint64{"src_out_of_scope": 4, "iface_not_allowed": 0})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	var inv struct {
		Removed map[string]int `json:"out_of_scope_removed"`
	}
	if e := json.Unmarshal(b, &inv); e != nil {
		t.Fatal(e)
	}
	if inv.Removed["src_out_of_scope"] != 4 {
		t.Errorf("removed = %v, want src_out_of_scope=4", inv.Removed)
	}
	if _, ok := inv.Removed["iface_not_allowed"]; ok {
		t.Errorf("a zero count was reported: %v", inv.Removed)
	}
}

// TestEmitOutputPathErrors: a directory or a missing parent directory as -o is
// an error and leaves nothing behind.
func TestEmitOutputPathErrors(t *testing.T) {
	meta := report.Meta{Tool: "t"}
	dir := t.TempDir()
	if err := emit(options{format: "json", outFile: dir}, meta, nil, nil, nil, nil, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("directory as -o: err = %v, want \"is a directory\"", err)
	}
	missing := filepath.Join(dir, "no", "such", "o.json")
	if err := emit(options{format: "json", outFile: missing}, meta, nil, nil, nil, nil, nil, nil, nil); err == nil {
		t.Error("missing parent directory should fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "no")); err == nil {
		t.Error("emit created the missing parent directory")
	}
}

// TestRunReportKeptWhenRenameFails: if only the final rename fails (a
// read-only target on Windows), the complete report is kept and its location
// is in the error; the original file is untouched.
func TestRunReportKeptWhenRenameFails(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "o.json")
	if err := os.WriteFile(target, []byte("ORIGINAL"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o600) })
	err := run(options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json", outFile: target, outDir: t.TempDir()})
	if err == nil {
		t.Skip("platform replaces a read-only target")
	}
	if !strings.Contains(err.Error(), "kept at") {
		t.Fatalf("err = %v, want the kept-at location", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "ORIGINAL" {
		t.Errorf("original report overwritten: %q", b)
	}
	kept, _ := filepath.Glob(filepath.Join(dir, ".silmap-report-*"))
	if len(kept) != 1 {
		t.Fatalf("kept files = %v, want exactly one", kept)
	}
	if b, _ := os.ReadFile(kept[0]); !strings.Contains(string(b), "CMD-TEST") {
		t.Errorf("kept report incomplete: %s", b)
	}
}
