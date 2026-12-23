package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/report"
	"silmap/internal/sensor"
)

// TestCaptureSignals: a hangup ends the capture like Ctrl-C, unless the process
// was started with it ignored (nohup).
func TestCaptureSignals(t *testing.T) {
	for ignored, want := range map[bool][]os.Signal{
		false: {os.Interrupt, syscall.SIGTERM, syscall.SIGHUP},
		true:  {os.Interrupt, syscall.SIGTERM},
	} {
		if got := captureSignals(ignored); !slices.Equal(got, want) {
			t.Errorf("captureSignals(%v) = %v, want %v", ignored, got, want)
		}
	}
}

// TestRunOutputRenderFailureLeavesNoReport: a report that fails half way leaves
// no file at -o (or the previous one as it was) and no temporary file.
func TestRunOutputRenderFailureLeavesNoReport(t *testing.T) {
	boom := errors.New("disk full")
	old := renderReport
	renderReport = func(w io.Writer, _ string, _ report.Inventory, _ []model.Host, _ bool) error {
		if _, err := io.WriteString(w, strings.Repeat("partial ", 4096)); err != nil {
			return err
		}
		return boom
	}
	t.Cleanup(func() { renderReport = old })
	for _, previous := range []string{"", "previous report"} {
		dir := t.TempDir()
		out := filepath.Join(dir, "o.json")
		if previous != "" {
			if err := os.WriteFile(out, []byte(previous), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		err := run(options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
			outFile: out, outDir: t.TempDir()})
		if !errors.Is(err, boom) {
			t.Errorf("run() = %v, want %v", err, boom)
		}
		if b, _ := os.ReadFile(out); string(b) != previous {
			t.Errorf("-o holds %.40q, want %q", b, previous)
		}
		ents, _ := os.ReadDir(dir)
		if want := min(len(previous), 1); len(ents) != want {
			t.Errorf("-o directory holds %d file(s), want %d", len(ents), want)
		}
	}
}

// TestHangupSubprocessHelper runs main() over a live source that delivers one
// host and then stays open; SILMAP_TEST_READY names a file created once the
// capture has taken it.
func TestHangupSubprocessHelper(t *testing.T) {
	ready := os.Getenv("SILMAP_TEST_READY")
	if ready == "" {
		t.Skip("helper for TestHangupEndsCapture")
	}
	seamSweep(t, &fakeSender{}, nil)
	seamAvailable(t)
	src := &liveStub{ch: make(chan sensor.Frame)}
	seamSource(t, src)
	frame := sensor.Frame{Iface: "eth0", Data: arpReplyFrame(t, 5), Time: time.Now()}
	go func() {
		// Unbuffered: once the second is taken, the first has been processed.
		src.ch <- frame
		src.ch <- frame
		if err := os.WriteFile(ready, nil, 0o600); err != nil {
			panic(err)
		}
	}()
	os.Args = append([]string{"silmap"}, strings.Split(os.Getenv("SILMAP_TEST_ARGS"), "\n")...)
	main()
	os.Exit(0)
}

// TestHangupEndsCapture: a SIGHUP (a dropped SSH session) ends the capture as
// Ctrl-C does, with session_stop and the whole report, although nobody reads
// stderr or stdout any more; under nohup the capture goes on; without a hangup
// a closed stderr still ends the process by SIGPIPE.
func TestHangupEndsCapture(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no SIGHUP or SIGPIPE on Windows")
	}
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("SIGHUP is ignored here, and children inherit that")
	}
	const stopped = "session_start session_stop"
	for _, tc := range []struct {
		name          string
		toFile, sweep bool
		nohup         bool
		sig           syscall.Signal
		state, audit  string
	}{
		{name: "-o with sweep", toFile: true, sweep: true, sig: syscall.SIGHUP, state: "exit status 0", audit: sweptSession},
		{name: "stdout gone", sig: syscall.SIGHUP, state: "exit status 1", audit: stopped},
		{name: "nohup", toFile: true, nohup: true, sig: syscall.SIGHUP, state: "exit status 0", audit: stopped},
		{name: "Ctrl-C keeps SIGPIPE", toFile: true, sig: syscall.SIGINT, state: "signal: broken pipe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "report.json")
			ready := filepath.Join(dir, "ready")
			args := []string{"-roe", writeROE(t), "-live", "eth0", "-json", "-out", dir}
			if tc.toFile {
				args = append(args, "-o", out)
			}
			if tc.sweep {
				args = append(args, "-active-arp")
			}
			argv := []string{os.Args[0], "-test.run=^TestHangupSubprocessHelper$"}
			if tc.nohup {
				argv = append([]string{"sh", "-c", `trap "" HUP; exec "$0" "$@"`}, argv...)
			}
			cmd := exec.Command(argv[0], argv[1:]...)
			cmd.Env = append(os.Environ(), "SILMAP_TEST_READY="+ready, "SILMAP_TEST_ARGS="+strings.Join(args, "\n"))
			var readEnds []*os.File
			for _, dst := range []*io.Writer{&cmd.Stdout, &cmd.Stderr} {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				defer w.Close()
				*dst, readEnds = w, append(readEnds, r)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Process.Kill()
			done := make(chan struct{})
			go func() { defer close(done); cmd.Wait() }()

			for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
				if _, err := os.Stat(ready); err == nil {
					break
				}
				if time.Now().After(end) {
					t.Fatal("the capture never took the frames")
				}
			}
			// The terminal is gone: every later write to it fails. (nohup
			// redirects to a file, which outlives the terminal.)
			if !tc.nohup {
				for _, r := range readEnds {
					r.Close()
				}
			}
			if err := cmd.Process.Signal(tc.sig); err != nil {
				t.Fatal(err)
			}
			if tc.nohup {
				select {
				case <-done:
					t.Fatalf("SIGHUP ended a nohup capture: %v", cmd.ProcessState)
				case <-time.After(time.Second):
				}
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-done:
			case <-time.After(time.Minute):
				t.Fatal("the process did not end")
			}
			if got := cmd.ProcessState.String(); got != tc.state {
				t.Fatalf("process ended with %q, want %q", got, tc.state)
			}
			if tc.audit != "" {
				if got := auditEvents(t, dir); got != tc.audit {
					t.Errorf("audit = %q, want %q", got, tc.audit)
				}
			}
			if tc.toFile && tc.state == "exit status 0" {
				b, err := os.ReadFile(out)
				var inv struct{ Hosts []struct{ IP string } }
				if err != nil || json.Unmarshal(b, &inv) != nil || len(inv.Hosts) != 1 || inv.Hosts[0].IP != "10.0.0.5" {
					t.Errorf("report = %.200q, %v; want the whole JSON with 10.0.0.5", b, err)
				}
			}
		})
	}
}
