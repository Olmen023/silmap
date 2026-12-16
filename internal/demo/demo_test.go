package demo

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"silmap/internal/core"
	"silmap/internal/report"
	"silmap/internal/roe"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
	"silmap/internal/store"
)

// readPcap returns the link type and the frames of a pcap file.
func readPcap(t *testing.T, path string) (layers.LinkType, [][]byte) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("not a pcap: %v", err)
	}
	var out [][]byte
	for {
		data, _, err := r.ReadPacketData()
		if err != nil {
			break
		}
		out = append(out, data)
	}
	return r.LinkType(), out
}

// TestFramesDeterministic: the same call twice yields byte-identical frames
// (the README output depends on it), and every frame is non-empty.
func TestFramesDeterministic(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) {
		t.Fatalf("frame count differs: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if len(a[i]) == 0 {
			t.Errorf("frame %d is empty", i)
		}
		if !bytes.Equal(a[i], b[i]) {
			t.Errorf("frame %d differs between calls", i)
		}
	}
}

// TestWriteRoundTripAndCreatesDir: Write creates the missing parent directory,
// emits an Ethernet pcap and the frames read back equal Frames(); two writes
// carry the same frames (only the timestamps may differ).
func TestWriteRoundTripAndCreatesDir(t *testing.T) {
	dir := t.TempDir()
	p1 := filepath.Join(dir, "a", "b", "demo.pcap")
	p2 := filepath.Join(dir, "demo2.pcap")
	for _, p := range []string{p1, p2} {
		if err := Write(p); err != nil {
			t.Fatal(err)
		}
	}
	want := Frames()
	for _, p := range []string{p1, p2} {
		lt, got := readPcap(t, p)
		if lt != layers.LinkTypeEthernet {
			t.Errorf("%s link type = %v, want Ethernet", p, lt)
		}
		if len(got) != len(want) {
			t.Fatalf("%s: %d packets, want %d", p, len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Errorf("%s: packet %d differs from Frames()[%d]", p, i, i)
			}
		}
	}
}

// TestWriteErrors: an unusable path is an error, not a panic or a silent
// success: a directory in place of the file, and a parent that is a file.
func TestWriteErrors(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir); err == nil {
		t.Error("Write onto an existing directory succeeded, want error")
	}
	file := filepath.Join(dir, "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(file, "sub", "demo.pcap")); err == nil {
		t.Error("Write under a regular file succeeded, want error")
	}
}

func TestDirOf(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"demo.pcap", ""},
		{"out/demo.pcap", "out"},
		{`out\sub\demo.pcap`, `out\sub`},
		{"/demo.pcap", ""},
		{"a/b\\c.pcap", "a/b"},
		{"", ""},
	} {
		if got := dirOf(c.in); got != c.want {
			t.Errorf("dirOf(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// replay runs the demo capture through the real offline pipeline (sensor with
// every parser, ROE guard, correlator, in-memory store) under the README's
// example ROE scope and returns what it produced. It reads a pcap file and
// opens no interface.
func replay(t *testing.T) (*store.Memory, sensor.Stats, report.Inventory) {
	t.Helper()
	dir := t.TempDir()
	pcap := filepath.Join(dir, "demo.pcap")
	if err := Write(pcap); err != nil {
		t.Fatal(err)
	}
	const roeJSON = `{"engagement":"DEMO","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24","10.0.1.0/24"],"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	rp := filepath.Join(dir, "roe.json")
	if err := os.WriteFile(rp, []byte(roeJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(rp)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := sensor.NewAuditLog(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	st := store.NewMemory()
	s := sensor.New(r, sensor.NewPcapFileSource(pcap, "eth0"), audit,
		protocols.ARP{}, protocols.MDNS{}, protocols.LLMNR{},
		protocols.NBTNS{}, protocols.DHCP{}, protocols.Browser{}, protocols.SSDP{},
		protocols.WSD{}, protocols.LLDP{}, protocols.CDP{}, protocols.HSRP{}, protocols.VRRP{},
		protocols.STP{}, protocols.OSPF{}, protocols.EIGRP{}, protocols.MNDP{}, protocols.RIP{},
		protocols.DTP{}, protocols.VTP{},
	)
	runErr := make(chan error, 1)
	go func() { runErr <- s.Run(context.Background()) }()
	if err := core.New(st).Consume(s.Events()); err != nil {
		t.Fatal(err)
	}
	if err := <-runErr; err != nil {
		t.Fatal(err)
	}
	inv := report.BuildInventory(st.Hosts(), st.WantedQueriers(), st.WantedIPs(), st.NetFacts(), st.Conflicts(), st.Truncated())
	return st, s.Stats(), inv
}

// TestDemoROEFilterShowcase: the RIP response advertises 10.0.0.0/24, the
// supernet 10.0.0.0/8, a foreign 172.16.0.0/12 and a default route. Under the
// example ROE only the in-scope /24 is kept; the other prefixes (and the
// default route) are removed before any output and counted, never reported.
func TestDemoROEFilterShowcase(t *testing.T) {
	st, stats, inv := replay(t)
	if stats.Dropped != 0 || stats.Frames != uint64(len(Frames())) {
		t.Errorf("stats = %+v, want every one of the %d demo frames read and none dropped", stats, len(Frames()))
	}

	var routes []string
	for _, f := range st.NetFacts() {
		if f.Kind == "route" {
			routes = append(routes, f.Value)
		}
	}
	if len(routes) != 1 || routes[0] != "10.0.0.0/24" {
		t.Errorf("route facts = %v, want only [10.0.0.0/24]", routes)
	}
	if len(inv.Routes) != 1 || inv.Routes[0] != "10.0.0.0/24" {
		t.Errorf("inventory routes = %v, want only [10.0.0.0/24]", inv.Routes)
	}
	// 10.0.0.0/8, 172.16.0.0/12 and 0.0.0.0/0 are removed; the README states
	// "route=2", so the default route must not be counted as a removal.
	if got := stats.OutOfScope["route"]; got != 2 {
		t.Errorf("OutOfScope[route] = %d, want 2 (README example)", got)
	}

	// None of the removed prefixes may appear anywhere in the rendered report.
	var buf bytes.Buffer
	for _, format := range []string{"text", "json", "md", "csv", "graph", "graphml"} {
		buf.Reset()
		if err := report.Render(&buf, format, inv, st.Hosts(), true); err != nil {
			t.Fatalf("render %s: %v", format, err)
		}
		out := buf.String()
		for _, bad := range []string{"10.0.0.0/8", "172.16.0.0", "0.0.0.0/0"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s output leaks removed prefix %s", format, bad)
			}
		}
	}
}

// TestIPv6FramesDeterministic: the IPv6 sample capture is byte-identical on
// every call.
func TestIPv6FramesDeterministic(t *testing.T) {
	a, b := IPv6Frames(), IPv6Frames()
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("frames = %d and %d", len(a), len(b))
	}
	for i := range a {
		if len(a[i]) == 0 || !bytes.Equal(a[i], b[i]) {
			t.Errorf("frame %d is empty or differs between calls", i)
		}
	}
}
