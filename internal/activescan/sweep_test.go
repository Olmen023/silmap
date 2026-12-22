package activescan

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/roe"
)

// roeFor loads a validated ROE pinned to one small in-scope CIDR (via a temp
// file so the CIDRs are compiled, as Load does in production).
func roeFor(t *testing.T, cidr string) *roe.ROE {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roe.json")
	content := `{"engagement":"E","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["` + cidr + `"],"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatalf("roe load: %v", err)
	}
	return r
}

func TestTargetsSkipsNetworkAndBroadcast(t *testing.T) {
	r := roeFor(t, "10.0.0.0/29") // .0 network, .7 broadcast, .1-.6 usable
	got := Targets(r, 1024)
	if len(got) != 6 {
		t.Fatalf("got %d targets, want 6 usable hosts: %v", len(got), got)
	}
	if got[0].String() != "10.0.0.1" || got[5].String() != "10.0.0.6" {
		t.Errorf("range = %v..%v, want 10.0.0.1..10.0.0.6", got[0], got[5])
	}
	for _, ip := range got {
		if ip.String() == "10.0.0.0" || ip.String() == "10.0.0.7" {
			t.Errorf("network/broadcast %s must not be a target", ip)
		}
	}
}

func TestTargetsCap(t *testing.T) {
	r := roeFor(t, "10.0.0.0/16")
	if got := Targets(r, 10); len(got) != 10 {
		t.Errorf("cap not honored: got %d, want 10", len(got))
	}
}

// TestTargetsSamplesAcrossScope checks that when the scope exceeds the cap the
// targets are spread across the whole range (not just its lowest addresses) and
// that the selection is deterministic, so an -active-dry-run preview matches the
// sweep it previews.
func TestTargetsSamplesAcrossScope(t *testing.T) {
	r := roeFor(t, "10.0.0.0/24") // 254 usable hosts
	got := Targets(r, 10)
	if len(got) != 10 {
		t.Fatalf("got %d targets, want the cap of 10", len(got))
	}
	// A bottom-slice truncation would stop at 10.0.0.10; a spread sample reaches
	// deep into the range.
	last := got[len(got)-1]
	if last[len(last)-1] < 200 {
		t.Errorf("sample's last target = %v; want it near the top of the /24, not the bottom slice", last)
	}
	// Deterministic: a second call yields the identical sequence.
	for i, ip := range Targets(r, 10) {
		if !ip.Equal(got[i]) {
			t.Fatalf("Targets is not deterministic: index %d was %v then %v", i, got[i], ip)
		}
	}
	// No duplicate targets in the sample.
	seen := map[string]bool{}
	for _, ip := range got {
		if seen[ip.String()] {
			t.Errorf("duplicate target %v in the sample", ip)
		}
		seen[ip.String()] = true
	}
}

// roeForCIDRs loads a validated ROE scoped to several in-scope CIDRs.
func roeForCIDRs(t *testing.T, cidrs ...string) *roe.ROE {
	t.Helper()
	quoted := make([]string, len(cidrs))
	for i, c := range cidrs {
		quoted[i] = `"` + c + `"`
	}
	p := filepath.Join(t.TempDir(), "roe.json")
	content := `{"engagement":"E","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":[` + strings.Join(quoted, ",") + `],"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatalf("roe load: %v", err)
	}
	return r
}

// TestTargetsSmallMasks covers the point-to-point and host-route edge cases:
// a /31 has no network/broadcast to skip (both addresses are usable), and a
// /32 is a single host.
func TestTargetsSmallMasks(t *testing.T) {
	p2p := Targets(roeForCIDRs(t, "10.0.0.0/31"), 1024)
	if len(p2p) != 2 || p2p[0].String() != "10.0.0.0" || p2p[1].String() != "10.0.0.1" {
		t.Errorf("/31 = %v, want both 10.0.0.0 and 10.0.0.1", p2p)
	}
	host := Targets(roeForCIDRs(t, "10.0.0.5/32"), 1024)
	if len(host) != 1 || host[0].String() != "10.0.0.5" {
		t.Errorf("/32 = %v, want [10.0.0.5]", host)
	}
	// A /30 still skips its network (.0) and broadcast (.3).
	slash30 := Targets(roeForCIDRs(t, "10.0.0.0/30"), 1024)
	if len(slash30) != 2 || slash30[0].String() != "10.0.0.1" || slash30[1].String() != "10.0.0.2" {
		t.Errorf("/30 = %v, want [10.0.0.1 10.0.0.2]", slash30)
	}
}

// TestTargetsDedupsOverlap checks that an address covered by two in-scope
// CIDRs is enumerated once.
func TestTargetsDedupsOverlap(t *testing.T) {
	got := Targets(roeForCIDRs(t, "10.0.0.0/30", "10.0.0.0/29"), 1024)
	seen := map[string]int{}
	for _, ip := range got {
		seen[ip.String()]++
	}
	for ip, n := range seen {
		if n != 1 {
			t.Errorf("%s enumerated %d times, want once", ip, n)
		}
	}
	// /29 usable = .1..6 (6 hosts); the /30's .1/.2 are already in that set.
	if len(got) != 6 {
		t.Errorf("got %d unique targets, want 6: %v", len(got), got)
	}
}

func TestBuildARPRequest(t *testing.T) {
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	frame, err := BuildARPRequest(mac, net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 9})
	if err != nil {
		t.Fatal(err)
	}
	pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	al := pkt.Layer(layers.LayerTypeARP)
	if al == nil {
		t.Fatal("frame has no ARP layer")
	}
	a := al.(*layers.ARP)
	if a.Operation != layers.ARPRequest {
		t.Errorf("Operation = %d, want request(1)", a.Operation)
	}
	if net.IP(a.SourceProtAddress).String() != "10.0.0.2" {
		t.Errorf("sender IP = %v, want 10.0.0.2", net.IP(a.SourceProtAddress))
	}
	if net.IP(a.DstProtAddress).String() != "10.0.0.9" {
		t.Errorf("target IP = %v, want 10.0.0.9", net.IP(a.DstProtAddress))
	}
	eth := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	if eth.DstMAC.String() != "ff:ff:ff:ff:ff:ff" {
		t.Errorf("dst MAC = %v, want broadcast", eth.DstMAC)
	}
}

// fakeSender records the frames it is handed instead of transmitting.
type fakeSender struct{ frames [][]byte }

func (f *fakeSender) Send(frame []byte) error {
	f.frames = append(f.frames, append([]byte(nil), frame...))
	return nil
}
func (f *fakeSender) Close() error { return nil }

func TestSweepProbesInScopeSkippingSelf(t *testing.T) {
	r := roeFor(t, "10.0.0.0/29") // usable .1...6
	fs := &fakeSender{}
	opts := Options{
		SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6},
		SrcIP:  net.IP{10, 0, 0, 1}.To4(), // our own address, must be skipped
		Delay:  1,                         // keep the test fast
	}
	sent, err := Sweep(context.Background(), r, fs, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 5 { // 6 usable minus our own .1
		t.Fatalf("sent = %d, want 5 (usable hosts minus self)", sent)
	}
	// Every probed target is in scope and none is the source IP.
	for _, fr := range fs.frames {
		pkt := gopacket.NewPacket(fr, layers.LayerTypeEthernet, gopacket.Default)
		a := pkt.Layer(layers.LayerTypeARP).(*layers.ARP)
		dst := net.IP(a.DstProtAddress)
		if !r.InScope(dst) {
			t.Errorf("probed out-of-scope %v", dst)
		}
		if dst.Equal(opts.SrcIP) {
			t.Errorf("probed our own address %v", dst)
		}
	}
}

// failingSender always reports a transmit error.
type failingSender struct{}

func (failingSender) Send([]byte) error { return errSend }
func (failingSender) Close() error      { return nil }

var errSend = errInUse("send failed")

type errInUse string

func (e errInUse) Error() string { return string(e) }

// fakeAuditor records the sweep audit callbacks. startErr and stopErr, when
// set, make the matching callback fail.
type fakeAuditor struct {
	startTargets  int
	stopSent      int
	starts, stops int
	startErr      error
	stopErr       error
}

func (a *fakeAuditor) SweepStart(_ string, targets int) error {
	a.starts++
	a.startTargets = targets
	return a.startErr
}
func (a *fakeAuditor) SweepStop(sent int) error {
	a.stops++
	a.stopSent = sent
	return a.stopErr
}

func TestSweepAuditsSuccess(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/30") // usable .1, .2
	au := &fakeAuditor{}
	sent, err := Sweep(context.Background(), r, &fakeSender{},
		Options{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, SrcIP: net.IP{10, 0, 0, 254}.To4(), Delay: 1}, au)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 2 || au.startTargets != 2 || au.stopSent != 2 || au.starts != 1 || au.stops != 1 {
		t.Errorf("audit = start(%d targets=%d) stop(%d sent=%d), sent=%d; want 1/2, 1/2, 2",
			au.starts, au.startTargets, au.stops, au.stopSent, sent)
	}
}

func TestSweepStopsAndAuditsOnSendError(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/30")
	au := &fakeAuditor{}
	sent, err := Sweep(context.Background(), r, failingSender{},
		Options{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, SrcIP: net.IP{10, 0, 0, 254}.To4(), Delay: 1}, au)
	if err == nil {
		t.Error("want the sender error propagated")
	}
	if sent != 0 {
		t.Errorf("sent = %d, want 0 (first send failed)", sent)
	}
	if au.stops != 1 || au.stopSent != 0 {
		t.Errorf("SweepStop = %d calls (sent %d), want 1 call recording 0", au.stops, au.stopSent)
	}
}

func TestLocalIfaceUnknown(t *testing.T) {
	if _, _, err := LocalIface("silmap-no-such-iface-xyz"); err == nil {
		t.Error("LocalIface on a nonexistent interface should error")
	}
}

// TestLocalIfaceSuccess resolves a real interface that has an IPv4 address,
// covering the success path. It skips when the host has no such interface.
func TestLocalIfaceSuccess(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("cannot list interfaces: %v", err)
	}
	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		hasV4 := false
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				hasV4 = true
			}
		}
		if !hasV4 {
			continue
		}
		_, ip, err := LocalIface(ifi.Name)
		if err != nil {
			t.Fatalf("LocalIface(%q): %v", ifi.Name, err)
		}
		if ip == nil || ip.To4() == nil {
			t.Errorf("LocalIface(%q) returned no IPv4 address", ifi.Name)
		}
		return // one is enough
	}
	t.Skip("no interface with an IPv4 address to exercise the success path")
}

func TestSweepCancel(t *testing.T) {
	r := roeFor(t, "10.0.0.0/24")
	fs := &fakeSender{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancelled before it starts
	sent, err := Sweep(ctx, r, fs, Options{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, SrcIP: net.IP{10, 0, 0, 1}.To4()}, nil)
	if err == nil {
		t.Error("want context error on a cancelled sweep")
	}
	if sent != 0 {
		t.Errorf("sent = %d, want 0 on immediate cancel", sent)
	}
}
