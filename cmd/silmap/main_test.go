package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"silmap/internal/activescan"
	"silmap/internal/roe"
	"silmap/internal/sensor"
)

// writeDemoPcap writes a one-frame (ARP reply from 10.0.0.5) capture.
func writeDemoPcap(t *testing.T) string {
	t.Helper()
	srcMAC, _ := net.ParseMAC("aa:bb:cc:00:00:05")
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(srcMAC), SourceProtAddress: net.IP{10, 0, 0, 5}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 1}.To4()})

	path := filepath.Join(t.TempDir(), "cap.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frame := buf.Bytes()
	_ = w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame), Length: len(frame)}, frame)
	return path
}

func writeROE(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "roe.json")
	const content = `{"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestRunOfflineJSON drives run() end-to-end: offline pcap -> JSON report file,
// exercising the orchestration (source, store, correlate, emit, metadata).
func TestRunOfflineJSON(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "out.json")
	o := options{
		roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0",
		format: "json", outFile: outFile, outDir: t.TempDir(),
	}
	if err := run(o); err != nil {
		t.Fatalf("run: %v", err)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var inv struct {
		Meta  struct{ Engagement string } `json:"meta"`
		Hosts []struct{ IP string }       `json:"hosts"`
	}
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b)
	}
	if inv.Meta.Engagement != "CMD-TEST" {
		t.Errorf("meta.engagement = %q, want CMD-TEST", inv.Meta.Engagement)
	}
	if len(inv.Hosts) != 1 || inv.Hosts[0].IP != "10.0.0.5" {
		t.Errorf("hosts = %+v, want one host 10.0.0.5", inv.Hosts)
	}
}

// TestRunMoreFormats covers the text (+summary), CSV and Markdown emit paths
// and the SQLite persistence path, all end-to-end through run().
func TestRunMoreFormats(t *testing.T) {
	roe, pcap := writeROE(t), writeDemoPcap(t)
	for _, format := range []string{"text", "csv", "md"} {
		out := filepath.Join(t.TempDir(), "out")
		o := options{roePath: roe, pcapPath: pcap, iface: "eth0", format: format, outFile: out, summary: true, outDir: t.TempDir()}
		if err := run(o); err != nil {
			t.Errorf("run(%s): %v", format, err)
			continue
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Errorf("run(%s): %v", format, err)
			continue
		}
		if !strings.Contains(string(b), "10.0.0.5") {
			t.Errorf("run(%s) output missing the host:\n%s", format, b)
		}
	}

	// SQLite persistence path (buildStore with a db file).
	db := filepath.Join(t.TempDir(), "engagement.sqlite")
	o := options{roePath: roe, pcapPath: pcap, iface: "eth0", format: "json", outFile: filepath.Join(t.TempDir(), "o.json"), dbPath: db, outDir: t.TempDir()}
	if err := run(o); err != nil {
		t.Fatalf("run with -db: %v", err)
	}
	if _, err := os.Stat(db); err != nil {
		t.Errorf("SQLite db not created: %v", err)
	}
}

// TestRunNoSourceEmptyReport checks that a run with neither -pcap nor -live
// falls back to the stub source and produces a valid, empty report rather than
// crashing — the no-op capture path.
func TestRunNoSourceEmptyReport(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "empty.json")
	o := options{roePath: writeROE(t), iface: "eth0", format: "json", outFile: outFile, outDir: t.TempDir()}
	if err := run(o); err != nil {
		t.Fatalf("run with no source: %v", err)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var inv struct {
		Hosts []struct{ IP string } `json:"hosts"`
	}
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatalf("empty-run output is not valid JSON: %v\n%s", err, b)
	}
	if len(inv.Hosts) != 0 {
		t.Errorf("hosts = %+v, want none from a sourceless run", inv.Hosts)
	}
}

// TestStartActiveSweepRejectsUnauthorizedInterface checks the fail-closed guard
// on the transmitting path: the sweep refuses an interface the ROE does not
// authorize, before any transmit setup. (The authorized path needs linux+cgo.)
func TestStartActiveSweepRejectsUnauthorizedInterface(t *testing.T) {
	r, err := roe.Load(writeROE(t)) // authorizes only eth0
	if err != nil {
		t.Fatal(err)
	}
	audit, err := sensor.NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	calls := seamSweep(t, &fakeSender{}, nil)

	_, err = startActiveSweep(context.Background(), r, options{live: "eth99", activeARP: true}, audit)
	if err == nil {
		t.Fatal("sweep on an unauthorized interface should be refused")
	}
	if calls.Load() != 0 {
		t.Error("the sender factory was called for a refused interface")
	}
	if checkInterfaceAllowed(r, "-live", "eth0") != nil {
		t.Error("an authorised interface was refused")
	}
	if p := checkInterfaceAllowed(r, "-live", "eth99"); p == nil || strings.TrimPrefix(p.Error(), "-live") != strings.TrimPrefix(err.Error(), "-active-arp") {
		t.Errorf("passive refusal %v differs from the active one beyond the flag name: %v", p, err)
	}
	if !strings.Contains(err.Error(), "eth99") || !strings.Contains(err.Error(), "authorized interfaces") {
		t.Errorf("error = %v, want it to name the unauthorized interface and the ROE list", err)
	}
}

// TestActiveDryRun checks the sweep preview: it lists the in-scope targets to
// stdout and sends nothing, on any build.
func TestActiveDryRun(t *testing.T) {
	r, err := roe.Load(writeROE(t)) // in_scope 10.0.0.0/24
	if err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		if err := activeDryRun(r, options{activeARP: true, activeDryRun: true, activeMax: 1024}); err != nil {
			t.Fatal(err)
		}
	})
	lines := strings.Fields(out)
	if len(lines) != 254 { // /24 usable hosts (.1..254)
		t.Errorf("dry run listed %d targets, want 254", len(lines))
	}
	if !strings.Contains(out, "10.0.0.1\n") || !strings.Contains(out, "10.0.0.254\n") {
		t.Errorf("dry run output missing expected targets:\n%s", out)
	}
}

// TestRunDryRunShowsEffectiveSettings: a non-positive -active-delay or
// -active-max is previewed as the default the sweep will really use.
func TestRunDryRunShowsEffectiveSettings(t *testing.T) {
	var err error
	stderr := captureStderr(t, func() {
		captureStdout(t, func() {
			err = run(options{roePath: writeROE(t), activeARP: true, activeDryRun: true, activeDelay: -time.Second, activeMax: -5})
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("cap %d, delay %s", activescan.DefaultMaxTargets, activescan.DefaultDelay); !strings.Contains(stderr, want) {
		t.Errorf("dry run banner lacks %q:\n%s", want, stderr)
	}
}

// TestRunDryRunDispatch checks run() routes -active-arp -active-dry-run to the
// preview and sends/captures nothing (no -live or -pcap needed).
func TestRunDryRunDispatch(t *testing.T) {
	out := captureStdout(t, func() {
		// No -format set: the dry-run produces no report, so it must not require one.
		o := options{roePath: writeROE(t), activeARP: true, activeDryRun: true, activeMax: 1024, outDir: t.TempDir()}
		if err := run(o); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "10.0.0.1\n") {
		t.Errorf("run() dry-run produced no target list:\n%s", out)
	}
}

// TestActiveDryRunTimeBoxWarning checks the preview warns when the paced sweep
// would run past the ROE's capture time-box.
func TestActiveDryRunTimeBoxWarning(t *testing.T) {
	r, err := roe.Load(writeROE(t)) // /24 (254 targets), 30-min time-box
	if err != nil {
		t.Fatal(err)
	}
	// 254 targets x 10s = ~42 min, past the 30-min box.
	warn := captureStderr(t, func() {
		_ = captureStdout(t, func() {
			if err := activeDryRun(r, options{activeARP: true, activeDryRun: true, activeMax: 1024, activeDelay: 10 * time.Second}); err != nil {
				t.Fatal(err)
			}
		})
	})
	if !strings.Contains(warn, "exceeds the remaining ROE window") || !strings.Contains(warn, "time-box") {
		t.Errorf("dry run did not warn about the time-box:\n%s", warn)
	}
}

// TestActiveDryRunExpiryWarning checks that when the engagement expires sooner
// than the time-box, the preview warns against the expiry window (the real
// bound), not the longer time-box.
func TestActiveDryRunExpiryWarning(t *testing.T) {
	// A /24 (254 targets) with a 30-minute time-box but an expiry one minute
	// out: at 1s/probe the ~4min sweep fits the time-box yet overruns the expiry.
	p := filepath.Join(t.TempDir(), "roe.json")
	content := `{"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,` +
		`"expires_at":"` + time.Now().Add(time.Minute).UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	warn := captureStderr(t, func() {
		_ = captureStdout(t, func() {
			if err := activeDryRun(r, options{activeARP: true, activeDryRun: true, activeMax: 1024, activeDelay: time.Second}); err != nil {
				t.Fatal(err)
			}
		})
	})
	if !strings.Contains(warn, "exceeds the remaining ROE window") || !strings.Contains(warn, "engagement expiry") {
		t.Errorf("dry run did not warn about the engagement expiry:\n%s", warn)
	}
}

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what it
// wrote.
func captureStdout(t *testing.T, fn func()) string {
	return capture(t, &os.Stdout, fn)
}

// captureStderr is captureStdout for os.Stderr.
func captureStderr(t *testing.T, fn func()) string {
	return capture(t, &os.Stderr, fn)
}

func capture(t *testing.T, target **os.File, fn func()) string {
	t.Helper()
	orig := *target
	rpipe, wpipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	*target = wpipe
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(rpipe)
		done <- string(b)
	}()
	fn()
	wpipe.Close()
	*target = orig
	return <-done
}

func TestRunErrors(t *testing.T) {
	roe, pcap := writeROE(t), writeDemoPcap(t)

	// Unknown format fails before capture.
	if err := run(options{roePath: roe, pcapPath: pcap, iface: "eth0", format: "xml", outDir: t.TempDir()}); err == nil {
		t.Error("an unknown format should error")
	}
	// Missing ROE file: the error keeps the cause and says how to fix it.
	missing := filepath.Join(t.TempDir(), "nope.json")
	err := run(options{roePath: missing, pcapPath: pcap, iface: "eth0", format: "json", outDir: t.TempDir()})
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "roe.example.json") || !strings.Contains(err.Error(), "-roe <file>") {
		t.Errorf("missing ROE: err = %v, want a not-exist error with a hint naming roe.example.json and -roe", err)
	}
	// -active-arp without -live.
	if err := run(options{roePath: roe, pcapPath: pcap, iface: "eth0", format: "json", activeARP: true, outDir: t.TempDir()}); err == nil {
		t.Error("-active-arp without -live should error")
	}
	// -active-dry-run without -active-arp should error rather than silently
	// running an ordinary capture.
	err = run(options{roePath: roe, pcapPath: pcap, iface: "eth0", format: "json", activeDryRun: true, outDir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "-active-arp") {
		t.Errorf("-active-dry-run without -active-arp: err = %v, want an error naming -active-arp", err)
	}
}
