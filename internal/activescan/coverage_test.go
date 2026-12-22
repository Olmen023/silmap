package activescan

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/roe"
)

// These tests pin the active layer's safety guarantees. None of them puts a
// packet on any network: every sweep is driven through an in-memory sender
// that only records (or rejects) the frames it is handed, and no interface is
// ever opened.

var testMAC = net.HardwareAddr{1, 2, 3, 4, 5, 6}

// arpDst decodes the ARP target address of a recorded frame.
func arpDst(t *testing.T, frame []byte) net.IP {
	t.Helper()
	pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	al := pkt.Layer(layers.LayerTypeARP)
	if al == nil {
		t.Fatalf("recorded frame has no ARP layer")
	}
	return net.IP(al.(*layers.ARP).DstProtAddress)
}

// assertProbesInScopeOnce checks that every recorded probe targets an address
// the ROE authorizes and that no address is probed twice.
func assertProbesInScopeOnce(t *testing.T, r *roe.ROE, frames [][]byte) {
	t.Helper()
	seen := map[string]bool{}
	for _, fr := range frames {
		dst := arpDst(t, fr)
		if !r.InScope(dst) {
			t.Errorf("probed out-of-scope address %v", dst)
		}
		if seen[dst.String()] {
			t.Errorf("address %v probed more than once", dst)
		}
		seen[dst.String()] = true
	}
}

// countingSender records frames and fails from the failAt-th Send on (1-based;
// 0 never fails).
type countingSender struct {
	frames [][]byte
	calls  int
	failAt int
}

func (s *countingSender) Send(frame []byte) error {
	s.calls++
	if s.failAt > 0 && s.calls >= s.failAt {
		return errSend
	}
	s.frames = append(s.frames, append([]byte(nil), frame...))
	return nil
}
func (s *countingSender) Close() error { return nil }

// cancelOnSendSender records frames and cancels the sweep's context after the
// n-th successful Send.
type cancelOnSendSender struct {
	frames [][]byte
	n      int
	cancel context.CancelFunc
}

func (s *cancelOnSendSender) Send(frame []byte) error {
	s.frames = append(s.frames, append([]byte(nil), frame...))
	if len(s.frames) == s.n {
		s.cancel()
	}
	return nil
}
func (s *cancelOnSendSender) Close() error { return nil }

// cancelOnStartAuditor records the audit callbacks and cancels the context as
// soon as the sweep announces its target count, so the cap can be observed
// without sending a single probe.
type cancelOnStartAuditor struct {
	fakeAuditor
	cancel context.CancelFunc
}

func (a *cancelOnStartAuditor) SweepStart(e string, targets int) error {
	err := a.fakeAuditor.SweepStart(e, targets)
	a.cancel()
	return err
}

type sweepResult struct {
	sent int
	err  error
}

// sweepWithin runs Sweep and fails the test if it does not return within
// limit, so a broken cancellation/deadline path cannot hang the suite.
func sweepWithin(ctx context.Context, t *testing.T, limit time.Duration, r *roe.ROE, s Sender, opts Options, au Auditor) (int, error) {
	t.Helper()
	done := make(chan sweepResult, 1)
	go func() {
		n, err := Sweep(ctx, r, s, opts, au)
		done <- sweepResult{n, err}
	}()
	select {
	case res := <-done:
		return res.sent, res.err
	case <-time.After(limit):
		t.Fatalf("Sweep did not stop within %v", limit)
		return 0, nil
	}
}

// --- Scope: no target outside the ROE ---------------------------------------

// TestSweepMultiCIDRStaysInScope sweeps several CIDRs and checks every probe
// lands inside them, exactly once, and the source address is never probed.
func TestSweepMultiCIDRStaysInScope(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29", "192.168.5.0/30", "172.16.0.9/32")
	s := &countingSender{}
	src := net.IP{192, 168, 5, 1}.To4()
	sent, err := Sweep(context.Background(), r, s, Options{SrcMAC: testMAC, SrcIP: src, Delay: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// /29: 6 usable, /30: 2 usable minus our own .1, /32: 1.
	if sent != 8 || len(s.frames) != 8 {
		t.Fatalf("sent = %d (frames %d), want 8", sent, len(s.frames))
	}
	assertProbesInScopeOnce(t, r, s.frames)
	for _, fr := range s.frames {
		if arpDst(t, fr).Equal(src) {
			t.Errorf("probed our own address %v", src)
		}
	}
}

// TestSweepRefusesTargetsOutsideCompiledScope is the defense-in-depth check:
// even if the CIDR list Targets enumerates is tampered with after the ROE was
// loaded, Sweep re-checks each target against the compiled scope and never
// probes the injected block.
func TestSweepRefusesTargetsOutsideCompiledScope(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/30") // authorized: .1, .2
	r.InScopeCIDRs = append(r.InScopeCIDRs, "192.168.1.0/30")
	if got := Targets(r, 1024); len(got) != 4 {
		t.Fatalf("precondition: Targets = %v, want the 4 enumerated hosts", got)
	}
	s := &countingSender{}
	au := &fakeAuditor{}
	sent, err := Sweep(context.Background(), r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 0, 0, 254}.To4(), Delay: 1}, au)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 2 || len(s.frames) != 2 {
		t.Fatalf("sent = %d (frames %d), want only the 2 compiled in-scope hosts", sent, len(s.frames))
	}
	assertProbesInScopeOnce(t, r, s.frames)
	for _, fr := range s.frames {
		if d := arpDst(t, fr); d[0] == 192 {
			t.Errorf("probed injected out-of-scope address %v", d)
		}
	}
	if au.stopSent != 2 {
		t.Errorf("audited sent = %d, want 2", au.stopSent)
	}
}

// TestSweepUncompiledROESendsNothing covers an ROE that never went through
// Load (no compiled networks): Targets still enumerates its CIDR strings
// (skipping a malformed one), but InScope rejects everything, so nothing is
// sent. ExpiresAt is set so the ROE is unexpired and the scope check, not the
// expiry check, is what refuses every target.
func TestSweepUncompiledROESendsNothing(t *testing.T) {
	r := &roe.ROE{Engagement: "E", InScopeCIDRs: []string{"not-a-cidr", "10.0.0.0/30"},
		ExpiresAt: time.Now().Add(time.Hour)}
	got := Targets(r, 1024)
	if len(got) != 2 || got[0].String() != "10.0.0.1" || got[1].String() != "10.0.0.2" {
		t.Fatalf("Targets = %v, want [10.0.0.1 10.0.0.2] (malformed CIDR skipped)", got)
	}
	s := &countingSender{}
	sent, err := Sweep(context.Background(), r, s, Options{SrcMAC: testMAC, SrcIP: net.IP{10, 0, 0, 254}.To4(), Delay: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 0 || s.calls != 0 {
		t.Errorf("sent = %d, Send calls = %d; an uncompiled ROE must authorize nothing", sent, s.calls)
	}
}

// --- CIDR edge cases ---------------------------------------------------------

// TestTargetsIgnoresIPv6 checks IPv6 blocks contribute no targets (ARP is
// IPv4-only) and that a scope made only of IPv6 sweeps nothing. An
// IPv4-mapped prefix shorter than /96 holds no IPv4 address and must be
// skipped too (enumerating it would never terminate).
func TestTargetsIgnoresIPv6(t *testing.T) {
	mixed := Targets(roeForCIDRs(t, "fd00::/120", "10.0.0.0/30", "2001:db8::1/128", "::ffff:10.0.0.0/80"), 1024)
	if len(mixed) != 2 {
		t.Fatalf("mixed scope = %v, want only the 2 IPv4 hosts", mixed)
	}
	for _, ip := range mixed {
		if ip.To4() == nil || len(ip) != net.IPv4len {
			t.Errorf("target %v is not a 4-byte IPv4 address", ip)
		}
	}

	r := roeForCIDRs(t, "fd00::/120")
	if got := Targets(r, 1024); len(got) != 0 {
		t.Fatalf("IPv6-only scope = %v, want no targets", got)
	}
	s := &countingSender{}
	au := &fakeAuditor{}
	sent, err := Sweep(context.Background(), r, s, Options{SrcMAC: testMAC, SrcIP: net.IP{10, 0, 0, 1}.To4(), Delay: 1}, au)
	if err != nil || sent != 0 || s.calls != 0 {
		t.Errorf("IPv6-only sweep: sent=%d calls=%d err=%v, want 0/0/nil", sent, s.calls, err)
	}
	if au.starts != 1 || au.startTargets != 0 || au.stops != 1 || au.stopSent != 0 {
		t.Errorf("audit = %+v, want one start(0) and one stop(0)", au.fakeAuditorCounts())
	}
}

func (a *fakeAuditor) fakeAuditorCounts() [4]int {
	return [4]int{a.starts, a.startTargets, a.stops, a.stopSent}
}

// TestSweepOverlappingCIDRsNoDuplicateProbes checks nested and overlapping
// blocks (/29, /30 inside it, /32 inside both) yield each host once in the
// sweep, and that the /30's own network address (.4, usable in the /29) is
// still probed once via the /29.
func TestSweepOverlappingCIDRsNoDuplicateProbes(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.4/30", "10.0.0.6/32", "10.0.0.0/29", "10.0.0.0/31")
	got := Targets(r, 1024)
	// Union: /30 -> .5 .6; /32 -> .6; /29 -> .1..6; /31 -> .0 .1  => .0..6
	if len(got) != 7 {
		t.Fatalf("Targets = %v, want 7 unique hosts (.0 through .6)", got)
	}
	s := &countingSender{}
	sent, err := Sweep(context.Background(), r, s, Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 7 {
		t.Fatalf("sent = %d, want 7", sent)
	}
	assertProbesInScopeOnce(t, r, s.frames)
	want := map[string]bool{}
	for i := 0; i <= 6; i++ {
		want[net.IPv4(10, 0, 0, byte(i)).String()] = true
	}
	for _, fr := range s.frames {
		delete(want, arpDst(t, fr).String())
	}
	if len(want) != 0 {
		t.Errorf("hosts never probed: %v (the /29 broadcast .7 must not stand in for them)", want)
	}
}

// TestSweepSlash31AndSlash32 sweeps point-to-point and host-route blocks:
// both /31 addresses and the single /32 host are probed, nothing else.
func TestSweepSlash31AndSlash32(t *testing.T) {
	r := roeForCIDRs(t, "10.1.0.0/31", "10.2.0.7/32")
	s := &countingSender{}
	sent, err := Sweep(context.Background(), r, s, Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"10.1.0.0": true, "10.1.0.1": true, "10.2.0.7": true}
	if sent != len(want) {
		t.Fatalf("sent = %d, want %d", sent, len(want))
	}
	for _, fr := range s.frames {
		d := arpDst(t, fr).String()
		if !want[d] {
			t.Errorf("unexpected probe to %s", d)
		}
		delete(want, d)
	}
	if len(want) != 0 {
		t.Errorf("hosts never probed: %v", want)
	}
}

// --- MaxTargets --------------------------------------------------------------

// TestTargetsNonPositiveMaxUsesDefault covers the max <= 0 fallback: a scope
// larger than DefaultMaxTargets is still capped at it.
func TestTargetsNonPositiveMaxUsesDefault(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/21") // 2046 usable hosts
	for _, m := range []int{0, -1} {
		if got := Targets(r, m); len(got) != DefaultMaxTargets {
			t.Errorf("Targets(max=%d) = %d targets, want DefaultMaxTargets (%d)", m, len(got), DefaultMaxTargets)
		}
	}
}

// TestSweepHonorsMaxTargets checks an explicit cap bounds both the audited
// target count and the probes actually sent.
func TestSweepHonorsMaxTargets(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/24")
	s := &countingSender{}
	au := &fakeAuditor{}
	sent, err := Sweep(context.Background(), r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1, MaxTargets: 5}, au)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 5 || s.calls != 5 || au.startTargets != 5 || au.stopSent != 5 {
		t.Errorf("sent=%d calls=%d audited targets=%d audited sent=%d, want all 5",
			sent, s.calls, au.startTargets, au.stopSent)
	}
	assertProbesInScopeOnce(t, r, s.frames)
}

// TestSweepDefaultMaxTargets checks MaxTargets <= 0 falls back to the default
// cap. The auditor cancels the sweep as soon as it is announced, so the cap is
// observed without sending anything.
func TestSweepDefaultMaxTargets(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/21") // 2046 usable hosts
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	au := &cancelOnStartAuditor{cancel: cancel}
	s := &countingSender{}
	sent, err := Sweep(ctx, r, s, Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, au)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if au.startTargets != DefaultMaxTargets {
		t.Errorf("announced %d targets, want DefaultMaxTargets (%d)", au.startTargets, DefaultMaxTargets)
	}
	if sent != 0 || s.calls != 0 || au.stops != 1 || au.stopSent != 0 {
		t.Errorf("sent=%d calls=%d stops=%d stopSent=%d, want 0/0/1/0", sent, s.calls, au.stops, au.stopSent)
	}
}

// --- Cancellation and deadline -----------------------------------------------

// TestSweepCancelBeforeStartAudited checks an already-cancelled context sends
// nothing yet still closes the audit record with 0 probes.
func TestSweepCancelBeforeStartAudited(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &countingSender{}
	au := &fakeAuditor{}
	sent, err := Sweep(ctx, r, s, Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, au)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if sent != 0 || s.calls != 0 {
		t.Errorf("sent=%d calls=%d, want nothing on a cancelled context", sent, s.calls)
	}
	if au.starts != 1 || au.startTargets != 6 || au.stops != 1 || au.stopSent != 0 {
		t.Errorf("audit = %v, want start(6) and stop(0)", au.fakeAuditorCounts())
	}
}

// TestSweepCancelDuringDelay cancels mid-sweep (while it is pacing after a
// probe): the sweep stops at once, sends nothing more and audits exactly what
// went out. The nil-auditor variant below uses an hour-long Delay to prove it
// is the context, not the timer, that ends the wait.
func TestSweepCancelDuringDelay(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The 2nd send cancels; a short Delay lets the sweep reach it (the
	// hour-long wait is exercised by the nil-auditor variant, cancelling on
	// the 1st send).
	s := &cancelOnSendSender{n: 2, cancel: cancel}
	au := &fakeAuditor{}
	sent, err := sweepWithin(ctx, t, 10*time.Second, r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 20 * time.Millisecond}, au)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if sent != 2 || len(s.frames) != 2 {
		t.Errorf("sent=%d frames=%d, want 2 (stopped right after the cancelling probe)", sent, len(s.frames))
	}
	if au.stops != 1 || au.stopSent != 2 {
		t.Errorf("audit stop = %d calls recording %d, want 1 recording 2", au.stops, au.stopSent)
	}
}

// TestSweepCancelDuringDelayNilAuditor exercises the same path without an
// auditor: it must not panic.
func TestSweepCancelDuringDelayNilAuditor(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/30")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &cancelOnSendSender{n: 1, cancel: cancel}
	sent, err := sweepWithin(ctx, t, 10*time.Second, r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: time.Hour}, nil)
	if !errors.Is(err, context.Canceled) || sent != 1 {
		t.Errorf("sent=%d err=%v, want 1 and context.Canceled", sent, err)
	}
}

// TestSweepStopsAtROEDeadline binds the sweep to the ROE's CaptureDeadline
// on an engagement about to expire: the sweep ends at the deadline (not after
// its hour-long pacing) with DeadlineExceeded, and the audit records the
// probes sent before it.
func TestSweepStopsAtROEDeadline(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29")
	now := time.Now()
	// Expiry is tighter than the 30-min time-box. 2s leaves a slow -race run
	// ample room to send the first probe before the deadline fires.
	r.ExpiresAt = now.Add(2 * time.Second)
	deadline := r.CaptureDeadline(now)
	if !deadline.Equal(r.ExpiresAt) {
		t.Fatalf("precondition: CaptureDeadline = %v, want the expiry %v", deadline, r.ExpiresAt)
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	s := &countingSender{}
	au := &fakeAuditor{}
	start := time.Now()
	sent, err := sweepWithin(ctx, t, 10*time.Second, r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: time.Hour}, au)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Errorf("sweep ran %v past a 2s deadline", el)
	}
	if sent != 1 || s.calls != 1 {
		t.Errorf("sent=%d calls=%d, want exactly the one probe before the deadline", sent, s.calls)
	}
	if au.stops != 1 || au.stopSent != sent {
		t.Errorf("audit stop = %d calls recording %d, want 1 recording %d", au.stops, au.stopSent, sent)
	}
}

// --- Sender errors -----------------------------------------------------------

// TestSweepSendErrorMidSweep checks a transmit failure part-way stops the
// sweep immediately, propagates the sender's error and audits only the
// probes that actually went out.
func TestSweepSendErrorMidSweep(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29") // 6 usable
	s := &countingSender{failAt: 3}
	au := &fakeAuditor{}
	sent, err := Sweep(context.Background(), r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, au)
	if !errors.Is(err, errSend) {
		t.Errorf("err = %v, want the sender's error", err)
	}
	if sent != 2 || len(s.frames) != 2 {
		t.Errorf("sent=%d frames=%d, want 2 (third send failed)", sent, len(s.frames))
	}
	if s.calls != 3 {
		t.Errorf("Send called %d times, want 3 (no retries, no sends after the failure)", s.calls)
	}
	if au.stops != 1 || au.stopSent != 2 {
		t.Errorf("audit stop = %d calls recording %d, want 1 recording 2", au.stops, au.stopSent)
	}
}

// TestSweepSendErrorNilAuditor covers the error path with no auditor.
func TestSweepSendErrorNilAuditor(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/30")
	sent, err := Sweep(context.Background(), r, failingSender{},
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, nil)
	if !errors.Is(err, errSend) || sent != 0 {
		t.Errorf("sent=%d err=%v, want 0 and the sender's error", sent, err)
	}
}

// TestSweepAuditMatchesFramesSent checks the audit trail accounts for every
// probe: the recorded sent count equals the frames handed to the sender, and
// the announced target count equals them, the sensor itself left out.
func TestSweepAuditMatchesFramesSent(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/28", "10.0.1.0/30") // 14 + 2 usable
	s := &countingSender{}
	au := &fakeAuditor{}
	sent, err := Sweep(context.Background(), r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 0, 0, 1}.To4(), Delay: 1}, au)
	if err != nil {
		t.Fatal(err)
	}
	if au.startTargets != 15 {
		t.Errorf("announced %d targets, want 15", au.startTargets)
	}
	if sent != 15 || len(s.frames) != sent || au.stopSent != len(s.frames) {
		t.Errorf("sent=%d frames=%d audited=%d, want 15 (16 minus self) everywhere",
			sent, len(s.frames), au.stopSent)
	}
	if au.starts != 1 || au.stops != 1 {
		t.Errorf("starts=%d stops=%d, want exactly one of each", au.starts, au.stops)
	}
}

// --- Malformed probe parameters fail closed -----------------------------------

// TestBuildARPRequestRejectsBadSource checks frames are not built from an
// invalid source MAC or a non-IPv4 source address.
func TestBuildARPRequestRejectsBadSource(t *testing.T) {
	dst := net.IP{10, 0, 0, 9}
	cases := []struct {
		name string
		mac  net.HardwareAddr
		src  net.IP
	}{
		{"nil MAC", nil, net.IP{10, 0, 0, 2}},
		{"short MAC", net.HardwareAddr{1, 2, 3}, net.IP{10, 0, 0, 2}},
		{"nil source IP", testMAC, nil},
		{"IPv6 source IP", testMAC, net.ParseIP("fd00::2")},
	}
	for _, c := range cases {
		if frame, err := BuildARPRequest(c.mac, c.src, dst); err == nil {
			t.Errorf("%s: BuildARPRequest = %d bytes, want an error", c.name, len(frame))
		}
	}
}

// TestSweepBadSourceSendsNothing checks that a source address that cannot form
// a valid ARP sender is refused up front with ErrBadSource: the sweep is never
// announced to the audit trail and nothing is transmitted.
func TestSweepBadSourceSendsNothing(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/30")
	cases := []struct {
		name string
		mac  net.HardwareAddr
		src  net.IP
	}{
		{"nil MAC", nil, net.IP{10, 9, 9, 9}.To4()},
		{"short MAC", net.HardwareAddr{1, 2, 3}, net.IP{10, 9, 9, 9}.To4()},
		{"8-byte MAC", net.HardwareAddr{1, 2, 3, 4, 5, 6, 7, 8}, net.IP{10, 9, 9, 9}.To4()},
		{"nil source IP", testMAC, nil},
		{"IPv6 source IP", testMAC, net.ParseIP("fd00::2")},
	}
	for _, c := range cases {
		s := &countingSender{}
		au := &fakeAuditor{}
		sent, err := Sweep(context.Background(), r, s, Options{SrcMAC: c.mac, SrcIP: c.src, Delay: 1}, au)
		if !errors.Is(err, ErrBadSource) {
			t.Errorf("%s: err = %v, want ErrBadSource", c.name, err)
		}
		if sent != 0 || s.calls != 0 {
			t.Errorf("%s: sent=%d calls=%d, want nothing transmitted", c.name, sent, s.calls)
		}
		if au.starts != 0 || au.stops != 0 {
			t.Errorf("%s: audit = %v, want no SweepStart/SweepStop for a refused sweep", c.name, au.fakeAuditorCounts())
		}
	}
}

// --- ROE expiry checked by Sweep itself ----------------------------------------

// TestSweepRefusesExpiredROE checks Sweep refuses an already-expired ROE on its
// own (no context deadline involved): an error wrapping ErrROEExpired, no
// frames, and the sweep is never announced to the audit trail.
func TestSweepRefusesExpiredROE(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29")
	r.ExpiresAt = time.Now().Add(-time.Minute)
	s := &countingSender{}
	au := &fakeAuditor{}
	sent, err := Sweep(context.Background(), r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: 1}, au)
	if !errors.Is(err, ErrROEExpired) {
		t.Errorf("err = %v, want ErrROEExpired", err)
	}
	if sent != 0 || s.calls != 0 {
		t.Errorf("sent=%d calls=%d, want nothing transmitted under an expired ROE", sent, s.calls)
	}
	if au.starts != 0 || au.stops != 0 {
		t.Errorf("audit = %v, want no SweepStart/SweepStop for a refused sweep", au.fakeAuditorCounts())
	}
}

// TestSweepStopsWhenROEExpiresMidSweep lets the ROE expire part-way through a
// sweep driven by a context with NO deadline, so only Sweep's own per-probe
// expiry check can stop it: it sends at least one probe but not all, returns
// an error wrapping ErrROEExpired, and audits exactly what went out.
func TestSweepStopsWhenROEExpiresMidSweep(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/29") // 6 usable
	const total = 6
	// The sender expires the ROE as it sends the 2nd probe, so the check
	// before the 3rd must stop the sweep — deterministic, no wall-clock race.
	// The context has no deadline: only Sweep's own expiry check can stop it.
	s := &expiringSender{r: r, after: 2}
	au := &fakeAuditor{}
	sent, err := sweepWithin(context.Background(), t, 10*time.Second, r, s,
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: time.Millisecond}, au)
	if !errors.Is(err, ErrROEExpired) {
		t.Errorf("err = %v, want ErrROEExpired", err)
	}
	if sent != 2 || len(s.frames) != 2 {
		t.Errorf("sent=%d frames=%d, want 2 (stopped before the 3rd of %d)", sent, len(s.frames), total)
	}
	assertProbesInScopeOnce(t, r, s.frames)
	if au.starts != 1 || au.startTargets != total || au.stops != 1 || au.stopSent != sent {
		t.Errorf("audit = %v, want start(%d) and one stop(%d)", au.fakeAuditorCounts(), total, sent)
	}
}

// --- Delay -------------------------------------------------------------------

// TestSweepRespectsDelay checks the pacing: with n probes the sweep takes at
// least n*Delay (Delay is applied after every probe).
func TestSweepRespectsDelay(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.0/30") // 2 probes
	const d = 40 * time.Millisecond
	start := time.Now()
	sent, err := Sweep(context.Background(), r, &countingSender{},
		Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: d}, nil)
	el := time.Since(start)
	if err != nil || sent != 2 {
		t.Fatalf("sent=%d err=%v, want 2 and nil", sent, err)
	}
	if el < 2*d {
		t.Errorf("sweep of 2 probes took %v, want at least %v (2 x Delay)", el, 2*d)
	}
}

// TestSweepNonPositiveDelayUsesDefault checks Delay <= 0 falls back to the
// gentle DefaultDelay rather than sending back-to-back.
func TestSweepNonPositiveDelayUsesDefault(t *testing.T) {
	r := roeForCIDRs(t, "10.0.0.5/32") // a single probe
	for _, d := range []time.Duration{0, -time.Second} {
		start := time.Now()
		sent, err := Sweep(context.Background(), r, &countingSender{},
			Options{SrcMAC: testMAC, SrcIP: net.IP{10, 9, 9, 9}.To4(), Delay: d}, nil)
		el := time.Since(start)
		if err != nil || sent != 1 {
			t.Fatalf("Delay=%v: sent=%d err=%v, want 1 and nil", d, sent, err)
		}
		if el < DefaultDelay {
			t.Errorf("Delay=%v: sweep took %v, want at least DefaultDelay (%v)", d, el, DefaultDelay)
		}
	}
}

// --- Enumeration bound and interfaces ----------------------------------------

// TestInScopeHostsEnumerationBound checks an implausibly large scope stops at
// maxEnumerate instead of materializing every address. It allocates ~1M
// addresses, so it is skipped in -short mode.
func TestInScopeHostsEnumerationBound(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates ~1M addresses; skipped in -short mode")
	}
	r := &roe.ROE{InScopeCIDRs: []string{"10.0.0.0/11"}} // ~2M addresses
	if got := inScopeHosts(r); len(got) != maxEnumerate {
		t.Errorf("inScopeHosts = %d addresses, want the maxEnumerate bound %d", len(got), maxEnumerate)
	}
}

// TestLocalIfaceNoIPv4 covers the "no IPv4 address" error using a host
// interface that only lists addresses (nothing is opened). It skips when every
// interface has an IPv4 address.
func TestLocalIfaceNoIPv4(t *testing.T) {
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
		if hasV4 {
			continue
		}
		if _, _, err := LocalIface(ifi.Name); err == nil {
			t.Errorf("LocalIface(%q) on an interface without IPv4 should error", ifi.Name)
		}
		return
	}
	t.Skip("every interface has an IPv4 address; no-IPv4 path not exercisable here")
}

// expiringSender records frames and moves the ROE's expiry into the past once
// it has sent `after` frames, simulating an engagement that expires mid-sweep.
type expiringSender struct {
	r      *roe.ROE
	after  int
	frames [][]byte
}

func (e *expiringSender) Send(frame []byte) error {
	e.frames = append(e.frames, append([]byte(nil), frame...))
	if len(e.frames) == e.after {
		e.r.ExpiresAt = time.Now().Add(-time.Second)
	}
	return nil
}

func (e *expiringSender) Close() error { return nil }

// TestCheckSource pins the source validation the CLI runs before announcing a
// sweep and Sweep repeats: only a 6-byte MAC with an IPv4 address passes.
func TestCheckSource(t *testing.T) {
	v4 := net.IP{10, 0, 0, 9}
	if err := CheckSource(testMAC, v4); err != nil {
		t.Fatalf("valid source refused: %v", err)
	}
	if err := CheckSource(testMAC, v4.To16()); err != nil {
		t.Fatalf("16-byte form of an IPv4 address refused: %v", err)
	}
	bad := []struct {
		name string
		mac  net.HardwareAddr
		ip   net.IP
	}{
		{"no MAC (tun)", nil, v4},
		{"InfiniBand-length MAC", make(net.HardwareAddr, 20), v4},
		{"no IP", testMAC, nil},
		{"IPv6", testMAC, net.ParseIP("fe80::1")},
	}
	for _, c := range bad {
		if err := CheckSource(c.mac, c.ip); !errors.Is(err, ErrBadSource) {
			t.Errorf("%s: err = %v, want ErrBadSource", c.name, err)
		}
	}
}
