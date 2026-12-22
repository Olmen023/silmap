package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/report"
	"silmap/internal/roe"
	"silmap/internal/sensor"
)

// writeROEContent writes an arbitrary ROE document (valid or not) to a temp file.
func writeROEContent(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roe.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestRunROEFailures: any ROE that fails to load or validate must make run()
// fail before a source is built, and nothing may be captured or audited.
func TestRunROEFailures(t *testing.T) {
	const ok = `"engagement":"E","operator":"o","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30`
	cases := []struct {
		name, content, want string
	}{
		{"expired", `{` + ok + `,"expires_at":"2000-01-01T00:00:00Z"}`, "expired"},
		{"invalid json", `{not json`, "parse roe"},
		{"trailing data", `{` + ok + `,"expires_at":"2099-12-31T23:59:59Z"} {}`, "trailing data"},
		{"no interfaces", `{"engagement":"E","operator":"o","interfaces":[],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`, "interface"},
		{"bad cidr", `{"engagement":"E","operator":"o","interfaces":["eth0"],"in_scope_cidrs":["nope"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`, "in_scope_cidr"},
		{"zero minutes", `{"engagement":"E","operator":"o","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":0,"expires_at":"2099-12-31T23:59:59Z"}`, "max_capture_minutes"},
	}
	pcap := writeDemoPcap(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			outDir, outFile := t.TempDir(), filepath.Join(t.TempDir(), "o.json")
			err := run(options{roePath: writeROEContent(t, c.content), pcapPath: pcap, iface: "eth0", format: "json", outFile: outFile, outDir: outDir})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
			// Only a missing file gets the first-run hint.
			if strings.Contains(err.Error(), "roe.example.json") {
				t.Errorf("err = %v, want no missing-file hint for an invalid ROE", err)
			}
			if _, e := os.Stat(filepath.Join(outDir, "silmap-audit.jsonl")); e == nil {
				t.Error("audit log created although the ROE was rejected")
			}
			if _, e := os.Stat(outFile); e == nil {
				t.Error("report written although the ROE was rejected")
			}
		})
	}
}

// TestRunUnknownFormatMessage: the error names the bad format and lists the valid ones.
func TestRunUnknownFormatMessage(t *testing.T) {
	err := run(options{roePath: writeROE(t), iface: "eth0", format: "xml", outDir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), `"xml"`) || !strings.Contains(err.Error(), "graphml") {
		t.Fatalf("err = %v, want it to name xml and list the valid formats", err)
	}
}

// TestRunValidFormatsAccepted: every documented format renders via -o.
func TestRunValidFormatsAccepted(t *testing.T) {
	r, p := writeROE(t), writeDemoPcap(t)
	for _, f := range []string{"text", "json", "md", "csv", "graph", "graphml"} {
		out := filepath.Join(t.TempDir(), "o")
		if err := run(options{roePath: r, pcapPath: p, iface: "eth0", format: f, outFile: out, outDir: t.TempDir()}); err != nil {
			t.Errorf("format %s: %v", f, err)
			continue
		}
		if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
			t.Errorf("format %s: output missing or empty (%v)", f, err)
		}
	}
}

// TestRunWritesAuditLog: a successful run leaves its audit log in outDir.
func TestRunWritesAuditLog(t *testing.T) {
	outDir := t.TempDir()
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json", outFile: filepath.Join(t.TempDir(), "o.json"), outDir: outDir}
	if err := run(o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "silmap-audit.jsonl")); err != nil {
		t.Errorf("audit log not created: %v", err)
	}
}

// TestRunOutDirMissing: an unusable output dir (audit log cannot be opened) is an error.
func TestRunOutDirMissing(t *testing.T) {
	o := options{roePath: writeROE(t), iface: "eth0", format: "json", outDir: filepath.Join(t.TempDir(), "no", "such")}
	if err := run(o); err == nil {
		t.Error("run with a nonexistent -out dir should fail")
	}
}

// TestRunOutputFileUncreatable: emit's os.Create failure propagates out of run.
func TestRunOutputFileUncreatable(t *testing.T) {
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: filepath.Join(t.TempDir(), "missing-dir", "o.json"), outDir: t.TempDir()}
	if err := run(o); err == nil {
		t.Error("run with an uncreatable -o path should fail")
	}
}

// TestRunBadDBPath: a database path that cannot be opened is an error, not a silent in-memory fallback.
func TestRunBadDBPath(t *testing.T) {
	o := options{roePath: writeROE(t), iface: "eth0", format: "json", outDir: t.TempDir(),
		dbPath: filepath.Join(t.TempDir(), "missing-dir", "x.sqlite")}
	if err := run(o); err == nil {
		t.Error("run with an unopenable -db should fail")
	}
}

// TestRunUnreadablePcapFails: a capture file that yields no frame (missing or
// not a pcap) is an error, and no report is written: an empty report would be
// mistaken for a quiet segment.
func TestRunUnreadablePcapFails(t *testing.T) {
	garbage := filepath.Join(t.TempDir(), "garbage.pcap")
	if err := os.WriteFile(garbage, []byte("not a pcap file at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"missing": filepath.Join(t.TempDir(), "nope.pcap"),
		"garbage": garbage,
	} {
		t.Run(name, func(t *testing.T) {
			outFile := filepath.Join(t.TempDir(), "o.json")
			var err error
			captureStderr(t, func() {
				err = run(options{roePath: writeROE(t), pcapPath: p, iface: "eth0", format: "json", outFile: outFile, outDir: t.TempDir()})
			})
			if err == nil || !strings.Contains(err.Error(), "no frame read") {
				t.Fatalf("err = %v, want the no-frame capture error", err)
			}
			if _, e := os.Stat(outFile); e == nil {
				t.Error("report written although nothing was read")
			}
		})
	}
}

// TestRunTruncatedPcapWarns: a capture cut short after some frames keeps the
// results read so far and warns that they may be incomplete.
func TestRunTruncatedPcapWarns(t *testing.T) {
	b, err := os.ReadFile(writeDemoPcap(t))
	if err != nil {
		t.Fatal(err)
	}
	// The demo capture holds one record after the 24-byte file header: append a
	// copy of it, cut short, so one whole frame is read before the error.
	rec := b[24:]
	data := append(append([]byte{}, b...), rec[:len(rec)-5]...)
	cut := filepath.Join(t.TempDir(), "cut.pcap")
	if err := os.WriteFile(cut, data, 0o600); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(t.TempDir(), "o.json")
	stderr := captureStderr(t, func() {
		err = run(options{roePath: writeROE(t), pcapPath: cut, iface: "eth0", format: "json", outFile: outFile, outDir: t.TempDir()})
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(stderr, "capture source error") {
		t.Errorf("stderr lacks the capture-source warning:\n%s", stderr)
	}
	out, _ := os.ReadFile(outFile)
	var inv struct {
		Hosts []struct{ IP string } `json:"hosts"`
	}
	if err := json.Unmarshal(out, &inv); err != nil || len(inv.Hosts) == 0 {
		t.Errorf("want the hosts read before the cut, got err=%v hosts=%v", err, inv.Hosts)
	}
}

// TestRunLiveUnavailable: -live on a build without a live capture backend
// (not linux+cgo, not a Windows -tags npcap build) fails and nothing is audited.
func TestRunLiveUnavailable(t *testing.T) {
	if sensor.LiveBackend {
		t.Skip("this build has a live capture backend")
	}
	outDir := t.TempDir()
	err := run(options{roePath: writeROE(t), live: "eth0", iface: "eth0", format: "json", outDir: outDir})
	if err == nil || !strings.Contains(err.Error(), "live capture requires") {
		t.Fatalf("err = %v, want the live-capture-unavailable error", err)
	}
	if _, e := os.Stat(filepath.Join(outDir, "silmap-audit.jsonl")); e == nil {
		t.Error("audit log created although the source failed to build")
	}
}

// TestBuildSource covers the three backends' selection (live is checked above).
func TestBuildSource(t *testing.T) {
	var src sensor.PacketSource
	var err error
	captureStderr(t, func() {
		src, err = buildSource("", "", "eth0", false)
	})
	if err != nil || src == nil {
		t.Fatalf("stub source: %v, %v", src, err)
	}
	src.Close()

	captureStderr(t, func() {
		src, err = buildSource("", writeDemoPcap(t), "eth0", false)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := src.(*sensor.PcapFileSource); !ok {
		t.Errorf("pcap path gave %T, want *sensor.PcapFileSource", src)
	}
	src.Close()

	// -live takes precedence over -pcap: with both set, a live failure is reported
	// rather than silently falling back to the file.
	if runtime.GOOS != "linux" {
		if _, err := buildSource("eth0", writeDemoPcap(t), "eth0", false); err == nil {
			t.Error("-live must win over -pcap and fail on a non-live build")
		}
	}
}

// TestPrepareActiveSweepRequiresLive: -active-arp without -live is refused before any transmit setup.
func TestPrepareActiveSweepRequiresLive(t *testing.T) {
	r, err := roe.Load(writeROE(t))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = prepareActiveSweep(r, options{activeARP: true})
	if err == nil || !strings.Contains(err.Error(), "-live") {
		t.Errorf("err = %v, want one requiring -live", err)
	}
}

// TestRunActiveARPWithoutLive: run() refuses -active-arp on a pcap run and
// writes no report. (That the correlator now starts only after this check is
// not observable from here; see the comment in run.)
func TestRunActiveARPWithoutLive(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "o.json")
	var err error
	captureStderr(t, func() {
		err = run(options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json", outFile: outFile, outDir: t.TempDir(), activeARP: true})
	})
	if err == nil || !strings.Contains(err.Error(), "-live") {
		t.Fatalf("err = %v, want one requiring -live", err)
	}
	if _, e := os.Stat(outFile); e == nil {
		t.Error("report written although -active-arp was refused")
	}
}

// TestProtoBreakdown: stable, sorted one-line summary; empty for no events.
func TestProtoBreakdown(t *testing.T) {
	cases := []struct {
		name string
		in   map[model.Protocol]uint64
		want string
	}{
		{"nil", nil, ""},
		{"empty", map[model.Protocol]uint64{}, ""},
		{"sorted", map[model.Protocol]uint64{"mdns": 2, "arp": 3, "dhcp": 1}, "arp:3 dhcp:1 mdns:2"},
	}
	for _, c := range cases {
		if got := protoBreakdown(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// TestBuildStore: in-memory by default, SQLite file when a path is given, error on a bad path.
func TestBuildStore(t *testing.T) {
	st, err := buildStore("")
	if err != nil || st == nil {
		t.Fatalf("memory store: %v", err)
	}
	st.Close()

	db := filepath.Join(t.TempDir(), "x.sqlite")
	captureStderr(t, func() { st, err = buildStore(db) })
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := os.Stat(db); err != nil {
		t.Errorf("db file not created: %v", err)
	}

	if _, err := buildStore(filepath.Join(t.TempDir(), "missing", "x.sqlite")); err == nil {
		t.Error("buildStore with an unopenable path should fail")
	}
}

// TestEmitToFileAndErrors: emit writes the rendered report to -o, and an
// unknown format surfaces the renderer's error.
func TestEmitToFileAndErrors(t *testing.T) {
	meta := report.Meta{Tool: "silmap test", Engagement: "E-EMIT", Operator: "op"}
	out := filepath.Join(t.TempDir(), "emit.json")
	if err := emit(options{format: "json", outFile: out}, meta, nil, nil, nil, nil, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "E-EMIT") {
		t.Errorf("emitted report lacks the engagement metadata:\n%s", b)
	}
	if err := emit(options{format: "xml", outFile: filepath.Join(t.TempDir(), "x")}, meta, nil, nil, nil, nil, nil, nil, nil, nil); err == nil {
		t.Error("emit with an unknown format should error")
	}
}

// TestRunDryRunReportsAddressError: a -live interface whose address cannot be
// read is not answered with "give -live".
func TestRunDryRunReportsAddressError(t *testing.T) {
	seamSweep(t, &fakeSender{}, nil)
	localIface = func(string) (net.HardwareAddr, net.IP, error) { return nil, nil, errors.New("no IPv4 here") }
	serr := captureStderr(t, func() {
		captureStdout(t, func() {
			if err := run(options{roePath: writeROE(t), live: "eth0", activeARP: true, activeDryRun: true}); err != nil {
				t.Error(err)
			}
		})
	})
	if !strings.Contains(serr, "own address will be skipped") || !strings.Contains(serr, "no IPv4 here") || strings.Contains(serr, "give -live") {
		t.Errorf("stderr:\n%s", serr)
	}
}

// TestRunDryRunLeavesOwnAddressOut: the preview lists no probe to the sensor's
// own address when -live names an interface with a known one, and says it will
// be skipped otherwise, with the lookup's error when -live was given.
func TestRunDryRunLeavesOwnAddressOut(t *testing.T) {
	seamSweep(t, &fakeSender{}, nil) // the interface's address is 10.0.0.250
	for _, tc := range []struct {
		live  string
		lines int
		note  bool
	}{{"eth0", 253, false}, {"", 254, true}} {
		var out, serr string
		serr = captureStderr(t, func() {
			out = captureStdout(t, func() {
				if err := run(options{roePath: writeROE(t), live: tc.live, activeARP: true, activeDryRun: true}); err != nil {
					t.Error(err)
				}
			})
		})
		if n := len(strings.Fields(out)); n != tc.lines || strings.Contains(out, "10.0.0.250\n") != tc.note {
			t.Errorf("-live %q: %d targets, want %d", tc.live, n, tc.lines)
		}
		if got := strings.Contains(serr, "own address will be skipped"); got != tc.note {
			t.Errorf("-live %q: note=%v, want %v:\n%s", tc.live, got, tc.note, serr)
		}
	}
}
