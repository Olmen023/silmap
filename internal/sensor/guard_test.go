package sensor

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/roe"
)

// fakeSource yields a fixed set of frames and then closes.
type fakeSource struct{ ch chan Frame }

func newFakeSource(frames ...Frame) *fakeSource {
	s := &fakeSource{ch: make(chan Frame, len(frames))}
	for _, f := range frames {
		s.ch <- f
	}
	close(s.ch)
	return s
}

func (s *fakeSource) Frames() <-chan Frame { return s.ch }
func (s *fakeSource) Close() error         { return nil }

// ipParser turns a frame's raw bytes into an event whose SrcIP is that text,
// so a test can drive the scope guard with chosen source IPs.
type ipParser struct{}

func (ipParser) Protocol() model.Protocol { return "test" }
func (ipParser) Parse(f Frame) (*model.Event, bool) {
	return &model.Event{Protocol: "test", Iface: f.Iface, SrcIP: string(f.Data)}, true
}

// panicParser always panics, to prove the sensor survives a parser crash.
type panicParser struct{}

func (panicParser) Protocol() model.Protocol         { return "panic" }
func (panicParser) Parse(Frame) (*model.Event, bool) { panic("boom") }

func loadTestROE(t testing.TB) *roe.ROE {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roe.json")
	const content = `{"engagement":"T","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// blockingSource never yields a frame and never closes, so a Run over it can
// only end via its context (the ROE deadline).
type blockingSource struct{ ch chan Frame }

func (b blockingSource) Frames() <-chan Frame { return b.ch }
func (b blockingSource) Close() error         { return nil }

// TestSensorStopsAtExpiry checks the capture stops at the engagement expiry
// when it is sooner than the time-box: a 30-minute time-box must not let a
// capture run past an ROE that expires in a moment.
func TestSensorStopsAtExpiry(t *testing.T) {
	r := &roe.ROE{
		Engagement: "T", Operator: "t", Interfaces: []string{"eth0"},
		MaxCaptureMinutes: 30,                                     // time-box far longer than expiry
		ExpiresAt:         time.Now().Add(150 * time.Millisecond), // the real bound
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	s := New(r, blockingSource{ch: make(chan Frame)}, audit, ipParser{})
	done := make(chan struct{})
	start := time.Now()
	go func() { _ = s.Run(context.Background()); close(done) }()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("Run took %v; expected to stop ~at the 150ms expiry, not the 30m time-box", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop at the ROE expiry (capture outlived the authorized window)")
	}

	// The audit trail must attribute the stop to the deadline, not a source end.
	recs := readAuditLines(t, auditPath)
	stop := recs[len(recs)-1]
	if stop["event"] != "session_stop" || stop["reason"] != "deadline" {
		t.Errorf("session_stop reason = %v, want deadline: %+v", stop["reason"], stop)
	}
}

// TestSensorStopsOnInterrupt: an operator interrupt (the caller cancels the
// context) ends the capture and the audit trail says "interrupted", not
// "deadline", so the record tells a Ctrl-C from the ROE window closing.
func TestSensorStopsOnInterrupt(t *testing.T) {
	// A far expiry: a zero ExpiresAt would make the ROE deadline already past.
	r := &roe.ROE{Engagement: "T", Operator: "t", Interfaces: []string{"eth0"},
		MaxCaptureMinutes: 30, ExpiresAt: time.Now().Add(time.Hour)}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(r, blockingSource{ch: make(chan Frame)}, audit, ipParser{})
	done := make(chan struct{})
	go func() { _ = s.Run(ctx); close(done) }()
	// Interrupt mid-capture: wait until the session_start record is written
	// (one write per record), so Run is past its deadline setup.
	for wait := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if b, _ := os.ReadFile(auditPath); strings.Contains(string(b), `"session_start"`) && strings.HasSuffix(string(b), "\n") {
			break
		}
		if time.Now().After(wait) {
			t.Fatal("no session_start record: Run did not start")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop when its context was cancelled")
	}

	recs := readAuditLines(t, auditPath)
	stop := recs[len(recs)-1]
	if stop["event"] != "session_stop" || stop["reason"] != "interrupted" {
		t.Errorf("session_stop reason = %v, want interrupted: %+v", stop["reason"], stop)
	}
}

func TestSensorScopeGuard(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	src := newFakeSource(
		Frame{Iface: "eth0", Data: []byte("10.0.0.5")},    // in scope, allowed iface -> kept
		Frame{Iface: "eth0", Data: []byte("192.168.1.9")}, // out of scope -> dropped
		Frame{Iface: "wlan0", Data: []byte("10.0.0.6")},   // unauthorized iface -> dropped
		Frame{Iface: "eth0", Data: []byte("<nil>")},       // unparsable, cannot be scoped -> dropped
	)
	s := New(r, src, audit, ipParser{})
	go s.Run(context.Background())

	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}

	if len(got) != 1 {
		t.Fatalf("emitted %d events, want exactly 1: %+v", len(got), got)
	}
	if got[0].SrcIP != "10.0.0.5" {
		t.Errorf("kept SrcIP = %q, want 10.0.0.5", got[0].SrcIP)
	}
	// Stats are final once the event channel has closed.
	st := s.Stats()
	if st.Frames != 4 || st.Dropped != 3 || st.Events != 1 {
		t.Errorf("stats = %+v, want frames=4 dropped=3 events=1", st)
	}
	// The one kept event was the "test" protocol; the per-protocol breakdown
	// counts it and nothing else.
	if st.ByProtocol["test"] != 1 || len(st.ByProtocol) != 1 {
		t.Errorf("ByProtocol = %v, want {test:1}", st.ByProtocol)
	}
}

// TestSensorSurvivesParserPanic checks that a parser panicking on a frame does
// not crash the sensor: the run completes and a well-behaved parser still
// emits. silmap processes untrusted traffic, so a crafted frame must never
// take it down.
func TestSensorSurvivesParserPanic(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	src := newFakeSource(Frame{Iface: "eth0", Data: []byte("10.0.0.5")})
	// The panicking parser is registered before the good one.
	s := New(r, src, audit, panicParser{}, ipParser{})
	go s.Run(context.Background())

	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}
	if len(got) != 1 || got[0].SrcIP != "10.0.0.5" {
		t.Errorf("events = %+v, want one from the surviving parser", got)
	}
}

// mgmtParser reports the frame's bytes as a management IP with no source IP,
// as CDP/LLDP do.
type mgmtParser struct{}

func (mgmtParser) Protocol() model.Protocol { return "test" }
func (mgmtParser) Parse(f Frame) (*model.Event, bool) {
	return &model.Event{Protocol: "test", Iface: f.Iface, SrcMAC: "00:11:22:33:44:55", MgmtIP: string(f.Data)}, true
}

// TestSensorScopeGuardMgmtIP: a management IP outside the ROE drops the event,
// as it did when CDP/LLDP carried it as SrcIP; the scope guard is not
// weakened by moving it to its own field.
func TestSensorScopeGuardMgmtIP(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	src := newFakeSource(
		Frame{Iface: "eth0", Data: []byte("10.0.0.5")},    // in scope -> kept
		Frame{Iface: "eth0", Data: []byte("192.168.1.9")}, // out of scope -> dropped
		Frame{Iface: "eth0", Data: []byte("?0a0b0c")},     // unparsable, cannot be scoped -> dropped
	)
	s := New(r, src, audit, mgmtParser{})
	go s.Run(context.Background())
	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}
	if len(got) != 1 || got[0].MgmtIP != "10.0.0.5" {
		t.Fatalf("events = %+v, want only the in-scope management IP", got)
	}
	if st := s.Stats(); st.Dropped != 2 || st.OutOfScope["mgmt-ip"] != 2 {
		t.Errorf("dropped = %d, out of scope %v; want 2 management IPs", st.Dropped, st.OutOfScope)
	}
}

// factsParser emits one event whose network facts mix in-scope, out-of-scope
// and unparsable addresses.
type factsParser struct{}

func (factsParser) Protocol() model.Protocol { return "test" }
func (factsParser) Parse(f Frame) (*model.Event, bool) {
	if len(f.Data) > 0 { // an OSPF hello: its area ID is not an address
		return &model.Event{Protocol: model.ProtoOSPF, Iface: f.Iface, SrcIP: "10.0.0.5",
			Service: "ospf-area-0.0.0.0/auth-none",
			Summary: "ospf hello, router-id 10.0.0.5, area 0.0.0.1, auth none, dr 192.168.3.3"}, true
	}
	return &model.Event{Protocol: "test", Iface: f.Iface, SrcIP: "10.0.0.5",
		WantedIP:   "192.168.1.9",
		DHCPServer: "<nil>",
		VTPUpdater: "192.168.1.3",
		Query:      "192.168.9.9",
		Hostname:   "10.0.0.5",
		Domain:     "9.9.168.192.in-addr.arpa",
		Service:    "wsd 192.168.9.8",
		Device:     "192.168.9\x00.7",         // split by a control character
		OSHint:     "linux 192.168.\u200b9.6", // split by a zero-width space
		NetDomain:  "192.168.9.5",
		VTPDomain:  "192.168.9.4 (revision 1)",
		Summary: "vip 192.168.1.1, dr 10.0.0.1, v6 2001:db8::1, mac 00:11:22:33:44:55, " +
			"mgmt:192.168.1.2, 192.168.1.4:80, 5.0.0.10.in-addr.arpa, 10.0.0.1.in-addr.arpa, " +
			"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
		Routers:   []string{"192.168.1.1", "10.0.0.1"},
		Resolvers: []string{"8.8.8.8", "bogus"},
		Routes:    []string{"10.0.0.0/25", "192.168.0.0/16", "10.0.0.128", "10.0.0.0/8", "10.0.0.5/32"},
	}, true
}

// TestSensorScopesFacts: addresses in an event's network facts that are out
// of scope or do not parse are removed, keeping the in-scope ones and the
// event itself (only the sender's own address drops a whole event).
func TestSensorScopesFacts(t *testing.T) {
	r := loadTestROE(t)
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	s := New(r, newFakeSource(Frame{Iface: "eth0"}, Frame{Iface: "eth0", Data: []byte{1}}), audit, factsParser{}, outsiderParser{})
	go s.Run(context.Background())
	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}
	if len(got) != 2 {
		t.Fatalf("events = %+v, want both events kept", got)
	}
	e := got[0]
	if e.WantedIP != "" || e.DHCPServer != "" || e.VTPUpdater != "" ||
		!reflect.DeepEqual(e.Routers, []string{"10.0.0.1"}) || e.Resolvers != nil ||
		!reflect.DeepEqual(e.Routes, []string{"10.0.0.0/25", "10.0.0.5/32"}) {
		t.Errorf("facts = wanted %q, dhcp %q, vtp updater %q, routers %v, resolvers %v, routes %v; want only router 10.0.0.1 and the in-scope routes left",
			e.WantedIP, e.DHCPServer, e.VTPUpdater, e.Routers, e.Resolvers, e.Routes)
	}
	// A name that was only an out-of-scope address is dropped; one that
	// contains one keeps the rest.
	if e.Query != "" || e.Hostname != "10.0.0.5" || e.Domain != "" || e.Service != "wsd [out of scope]" ||
		e.Device != "" || e.OSHint != "linux [out of scope]" || e.NetDomain != "" || e.VTPDomain != "[out of scope] (revision 1)" {
		t.Errorf("Query, Hostname, Domain, Service, Device, OSHint, NetDomain, VTPDomain = %q, %q, %q, %q, %q, %q, %q, %q; want the out-of-scope ones removed",
			e.Query, e.Hostname, e.Domain, e.Service, e.Device, e.OSHint, e.NetDomain, e.VTPDomain)
	}
	if o := got[1]; o.Service != "ospf-area-0.0.0.0/auth-none" {
		t.Errorf("OSPF Service = %q, want the area ID kept", o.Service)
	}
	if want := "vip [out of scope], dr 10.0.0.1, v6 [out of scope], mac 00:11:22:33:44:55, " +
		"mgmt:[out of scope], [out of scope]:80, 5.0.0.10.in-addr.arpa, [out of scope], [out of scope]"; e.Summary != want {
		t.Errorf("Summary = %q, want %q", e.Summary, want)
	}
	if st := s.Stats(); st.Dropped != 2 || st.Events != 2 {
		t.Errorf("stats = %+v, want both facts events kept and the two outsider events dropped", st)
	}
	// The OSPF area is an ID, not an address: kept in the summary as in
	// Service; the out-of-scope DR still goes.
	if o := got[1]; o.Summary != "ospf hello, router-id 10.0.0.5, area 0.0.0.1, auth none, dr [out of scope]" {
		t.Errorf("OSPF summary = %q", o.Summary)
	}
	// Every removal is counted per field, numbers only: the sender dropped,
	// each fact address, each label a text gained.
	st := s.Stats().OutOfScope
	for field, want := range map[string]uint64{
		"source": 2, "wanted-ip": 1, "dhcp-server": 1, "vtp-updater": 1,
		"gateway": 1, "dns": 2, "route": 3, "query": 1, "domain": 1, "hostname": 0,
		"service": 1, "device": 1, "os-hint": 1, "net-domain": 1, "vtp-domain": 1,
		"summary": 7, // six in the first summary, the OSPF DR in the second
	} {
		if st[field] != want {
			t.Errorf("OutOfScope[%q] = %d, want %d (all: %v)", field, st[field], want, st)
		}
	}
}

// TestCapText: a scrubbed text over the cap is cut at a separator, never
// through an address; one with no separator is dropped.
func TestCapText(t *testing.T) {
	long := strings.Repeat("a", 250) + " 10.0.0.123"
	if got := capText(long); got != strings.Repeat("a", 250) {
		t.Errorf("capText(long) = %q, want it cut before the address", got)
	}
	if got := capText(strings.Repeat("b", 300)); got != "" {
		t.Errorf("capText(no separator) = %q, want empty", got)
	}
	if got := capText("short 10.0.0.1"); got != "short 10.0.0.1" {
		t.Errorf("capText(short) = %q, want it unchanged", got)
	}
}

// TestRIPSummaryCountsKeptRoutes: the RIP summary counts only the routes the
// ROE kept, so it does not tell how many were filtered.
func TestRIPSummaryCountsKeptRoutes(t *testing.T) {
	s := &Sensor{roe: loadTestROE(t)}
	ev := model.Event{Protocol: model.ProtoRIP, Summary: "rip v2 response, auth none, 3 routes, default route",
		Routes: []string{"10.0.0.0/24", "10.0.0.0/8", "172.16.0.0/12"}}
	s.scopeFacts(&ev)
	if ev.Summary != "rip v2 response, auth none, 1 routes, default route" || len(ev.Routes) != 1 {
		t.Errorf("summary %q, routes %v; want 1 route counted and kept", ev.Summary, ev.Routes)
	}
}

// outsiderParser emits an event from an out-of-scope sender.
type outsiderParser struct{}

func (outsiderParser) Protocol() model.Protocol { return "test" }
func (outsiderParser) Parse(f Frame) (*model.Event, bool) {
	return &model.Event{Protocol: "test", Iface: f.Iface, SrcIP: "192.168.7.7"}, true
}
