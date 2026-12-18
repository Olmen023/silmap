package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"silmap/internal/demo"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
)

// TestFramesAreValidEthernet checks every demo frame decodes as an Ethernet
// frame, so the showcase capture cannot silently become malformed.
func TestFramesAreValidEthernet(t *testing.T) {
	fr := demo.Frames()
	if len(fr) < 8 {
		t.Fatalf("got %d demo frames, want several", len(fr))
	}
	for i, f := range fr {
		pkt := gopacket.NewPacket(f, layers.LayerTypeEthernet, gopacket.Lazy)
		if pkt.Layer(layers.LayerTypeEthernet) == nil {
			t.Errorf("frame %d does not decode as Ethernet", i)
		}
		if err := pkt.ErrorLayer(); err != nil {
			// gopacket has no EIGRP decoder, so the EIGRP Hello's IPv4 payload
			// (protocol 88) reports "Layer type not currently supported" — that
			// is a missing decoder, not a malformed frame. Likewise gopacket has
			// no decoder for the DTP SNAP protocol 0x2004 (8196), reported as
			// "Unable to decode EthernetType 8196", nor for VTP's 0x2003 (8195).
			msg := err.Error().Error()
			if !strings.Contains(msg, "not currently supported") &&
				!strings.Contains(msg, "Unable to decode EthernetType 8196") &&
				!strings.Contains(msg, "Unable to decode EthernetType 8195") {
				t.Errorf("frame %d has a decode error: %v", i, err.Error())
			}
		}
	}
}

// TestFramesContainOSPFHello checks the demo capture includes an OSPFv2 Hello
// that the real OSPF parser accepts, so make demo exercises that parser too.
func TestFramesContainOSPFHello(t *testing.T) {
	for i, f := range demo.Frames() {
		ev, ok := (protocols.OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: f})
		if !ok {
			continue
		}
		if want := "ospf-area-0.0.0.0/auth-none"; ev.Service != want {
			t.Errorf("frame %d Service = %q, want %q", i, ev.Service, want)
		}
		return
	}
	t.Fatal("no demo frame parsed as an OSPF Hello")
}

// TestFramesContainEIGRPHello checks the demo capture includes an EIGRP Hello
// that the real EIGRP parser accepts, so make demo exercises that parser too.
func TestFramesContainEIGRPHello(t *testing.T) {
	for i, f := range demo.Frames() {
		ev, ok := (protocols.EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: f})
		if !ok {
			continue
		}
		if want := "eigrp-as-100/auth-none"; ev.Service != want {
			t.Errorf("frame %d Service = %q, want %q", i, ev.Service, want)
		}
		return
	}
	t.Fatal("no demo frame parsed as an EIGRP Hello")
}

// TestFramesContainMNDP checks the demo capture includes a MikroTik MNDP
// announcement that the real MNDP parser accepts, so make demo exercises that
// parser too.
func TestFramesContainMNDP(t *testing.T) {
	for i, f := range demo.Frames() {
		ev, ok := (protocols.MNDP{}).Parse(sensor.Frame{Iface: "eth0", Data: f})
		if !ok {
			continue
		}
		if ev.Hostname != "edge-rtr" {
			t.Errorf("frame %d Hostname = %q, want edge-rtr", i, ev.Hostname)
		}
		if ev.Device != "RB951Ui-2HnD" {
			t.Errorf("frame %d Device = %q, want RB951Ui-2HnD", i, ev.Device)
		}
		return
	}
	t.Fatal("no demo frame parsed as MNDP")
}

// TestFramesContainRIPResponse checks the demo capture includes a RIP v2
// response that the real RIP parser accepts, so make demo exercises that parser
// too.
func TestFramesContainRIPResponse(t *testing.T) {
	for i, f := range demo.Frames() {
		ev, ok := (protocols.RIP{}).Parse(sensor.Frame{Iface: "eth0", Data: f})
		if !ok {
			continue
		}
		if want := "rip-v2/auth-none"; ev.Service != want {
			t.Errorf("frame %d Service = %q, want %q", i, ev.Service, want)
		}
		return
	}
	t.Fatal("no demo frame parsed as a RIP v2 response")
}

// TestFramesContainDTP checks the demo capture includes a Cisco DTP frame that
// the real DTP parser accepts, so make demo exercises that parser too.
func TestFramesContainDTP(t *testing.T) {
	for i, f := range demo.Frames() {
		ev, ok := (protocols.DTP{}).Parse(sensor.Frame{Iface: "eth0", Data: f})
		if !ok {
			continue
		}
		if want := "dtp-desirable/access"; ev.Service != want {
			t.Errorf("frame %d Service = %q, want %q", i, ev.Service, want)
		}
		return
	}
	t.Fatal("no demo frame parsed as DTP")
}

// TestFramesContainVTP checks the demo capture includes a VTP Summary and a
// VTP Subset that the real VTP parser accepts, the Subset carrying the demo
// domain's VLANs, so make demo exercises that parser too.
func TestFramesContainVTP(t *testing.T) {
	var summary, subset bool
	for i, f := range demo.Frames() {
		ev, ok := (protocols.VTP{}).Parse(sensor.Frame{Iface: "eth0", Data: f})
		if !ok {
			continue
		}
		if want := "vtp-v2"; ev.Service != want {
			t.Errorf("frame %d Service = %q, want %q", i, ev.Service, want)
		}
		switch {
		case strings.HasPrefix(ev.Summary, "vtp v2 summary"):
			summary = true
			if want := "vtp v2 summary, domain LAB, revision 42, updater 10.0.0.3"; ev.Summary != want {
				t.Errorf("frame %d Summary = %q, want %q", i, ev.Summary, want)
			}
		case strings.HasPrefix(ev.Summary, "vtp v2 subset"):
			subset = true
			if got := fmt.Sprint(ev.VLANs); got != "[1 10 20 99]" {
				t.Errorf("frame %d VLANs = %s, want [1 10 20 99]", i, got)
			}
		}
	}
	if !summary || !subset {
		t.Fatalf("demo VTP frames: summary=%v subset=%v, want both", summary, subset)
	}
}

// TestWriteProducesReadablePcap writes the demo capture and reads it back with
// a pcap reader, asserting the packet count round-trips.
func TestWriteProducesReadablePcap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "demo.pcap")
	if err := demo.Write(path); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("demo pcap is not readable: %v", err)
	}
	n := 0
	for {
		if _, _, err := r.ReadPacketData(); err != nil {
			break
		}
		n++
	}
	if n != len(demo.Frames()) {
		t.Errorf("read %d packets, want %d (all demo frames)", n, len(demo.Frames()))
	}
}

// Subprocess harness: with GENDEMO_TEST_MAIN set, the test binary runs the real
// main() with the arguments in GENDEMO_TEST_ARGS (one per line), so the exit
// status and the stdout/stderr split can be asserted (main calls os.Exit on
// failure, so the error path cannot run in-process).
func TestMainSubprocessHelper(t *testing.T) {
	args := os.Getenv("GENDEMO_TEST_ARGS")
	if os.Getenv("GENDEMO_TEST_MAIN") != "gendemo-subprocess" || args == "" {
		t.Skip("helper for the subprocess tests")
	}
	os.Args = append([]string{"gendemo"}, strings.Split(args, "\n")...)
	main()
	os.Exit(0) // skip the test framework's PASS trailer on stdout
}

func runGendemo(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainSubprocessHelper$")
	cmd.Env = append(os.Environ(), "GENDEMO_TEST_MAIN=gendemo-subprocess", "GENDEMO_TEST_ARGS="+strings.Join(args, "\n"))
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

// TestMainWritesGivenPath runs main() in-process with a path argument: it
// prints "gendemo: wrote <path>" and the file holds the demo capture.
func TestMainWritesGivenPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "out.pcap")
	oldArgs, oldOut := os.Args, os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Args, os.Stdout = []string{"gendemo", path}, w
	func() {
		defer func() { os.Args, os.Stdout = oldArgs, oldOut }()
		main()
	}()
	w.Close()
	out, _ := io.ReadAll(r)
	if want := "gendemo: wrote " + path + "\n"; string(out) != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if st, err := os.Stat(path); err != nil || st.Size() == 0 {
		t.Errorf("output file missing or empty: %v", err)
	}
}

// TestMainBadPathExitsOne: a path that cannot be created yields the
// "gendemo: <error>" message on stderr, nothing on stdout, and exit status 1.
func TestMainBadPathExitsOne(t *testing.T) {
	dir := t.TempDir() // a directory cannot be opened for writing as a file
	stdout, stderr, code := runGendemo(t, dir)
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty on failure", stdout)
	}
	if !strings.HasPrefix(stderr, "gendemo: ") {
		t.Errorf("stderr = %q, want a \"gendemo: \" prefix", stderr)
	}
}

// TestMainIPv6Flag: with -ipv6 the path argument gets the IPv6 sample capture,
// not the demo one.
func TestMainIPv6Flag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v6.pcap")
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()
	os.Args = []string{"gendemo", "-ipv6", path}
	main()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		if _, _, err := r.ReadPacketData(); err != nil {
			break
		}
		n++
	}
	if n != len(demo.IPv6Frames()) || n == len(demo.Frames()) {
		t.Errorf("read %d packets, want the %d of the IPv6 sample", n, len(demo.IPv6Frames()))
	}
}

// TestMainRejectsOddArguments: extra or unknown arguments are an error with a
// usage line (exit 1, nothing on stdout, nothing written), not a file named
// after a flag.
func TestMainRejectsOddArguments(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{filepath.Join(dir, "out.pcap"), "-ipv6"},
		{"-ipv6=true"},
		{"-ipv6", filepath.Join(dir, "a.pcap"), "extra"},
		{"-x"},
	} {
		stdout, stderr, code := runGendemo(t, args...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "usage: gendemo [-ipv6] [path]") {
			t.Errorf("%q: code %d, stdout %q, stderr %q; want exit 1 and a usage line", args, code, stdout, stderr)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*")); len(m) != 0 {
		t.Errorf("files written for rejected arguments: %v", m)
	}
}
