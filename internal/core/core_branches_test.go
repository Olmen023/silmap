package core

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

func consume(t *testing.T, st store.Store, evs ...model.Event) {
	t.Helper()
	ch := make(chan model.Event, len(evs))
	for _, e := range evs {
		ch <- e
	}
	close(ch)
	if err := New(st).Consume(ch); err != nil {
		t.Fatal(err)
	}
}

func factsOf(st store.Store, kind string) []string {
	var out []string
	for _, f := range st.NetFacts() {
		if f.Kind == kind {
			out = append(out, f.Value)
		}
	}
	slices.Sort(out)
	return out
}

type upsertFailStore struct{ *store.Memory }

var errUpsert = errors.New("upsert failed")

func (upsertFailStore) UpsertHost(string, string, string, time.Time) (int64, error) {
	return 0, errUpsert
}

// A failing host upsert must abort Consume with that error, not be dropped.
func TestConsumePropagatesUpsertError(t *testing.T) {
	ch := make(chan model.Event, 1)
	ch <- model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.5", SrcMAC: "aa:bb:cc:00:00:05", Timestamp: time.Now()}
	close(ch)
	if err := New(upsertFailStore{store.NewMemory()}).Consume(ch); !errors.Is(err, errUpsert) {
		t.Errorf("Consume error = %v, want %v", err, errUpsert)
	}
}

// Segment-level infrastructure is recorded even when the event has no host
// identity (no SrcIP and no SrcMAC) and must create no host.
func TestInfraFactsWithoutHostIdentity(t *testing.T) {
	st := store.NewMemory()
	consume(t, st, model.Event{
		Protocol: model.ProtoDHCP, Timestamp: time.Now(),
		Routers: []string{"10.0.0.1"}, Resolvers: []string{"10.0.0.2", "10.0.0.3"},
		NetDomain: "corp.local", DHCPServer: "10.0.0.9",
		STPRoot: "00:11:22:33:44:55 (priority 4096)\x00",
	})
	for kind, want := range map[string][]string{
		"gateway":     {"10.0.0.1"},
		"dns":         {"10.0.0.2", "10.0.0.3"},
		"dhcp-server": {"10.0.0.9"},
		"stp-root":    {"00:11:22:33:44:55 (priority 4096)"},
		"domain":      {"corp.local"},
	} {
		if got := factsOf(st, kind); !reflect.DeepEqual(got, want) {
			t.Errorf("%s facts = %q, want %q", kind, got, want)
		}
	}
	if n := len(st.Hosts()); n != 0 {
		t.Errorf("hosts = %d, want 0 (no identity in the event)", n)
	}
}

// vtpFact / mgmtFact edge cases: the updater is only joined when the line ends
// in ")" and both parts are non-empty; control characters never survive.
func TestVTPAndMgmtFactRendering(t *testing.T) {
	vtp := []struct{ line, updater, want string }{
		{"LAB (revision 42)", "10.0.0.3", "LAB (revision 42, updater 10.0.0.3)"},
		{"LAB (revision 42)", "", "LAB (revision 42)"},
		{"LAB", "10.0.0.3", "LAB"}, // no closing parenthesis: updater not joined
		{"", "10.0.0.3", ""},
		{"LAB (rev 1)\n", "10.0.0.\x003", "LAB (rev 1, updater 10.0.0.3)"},
	}
	for _, c := range vtp {
		if got := vtpFact(c.line, c.updater); got != c.want {
			t.Errorf("vtpFact(%q,%q) = %q, want %q", c.line, c.updater, got, c.want)
		}
	}
	mg := []struct{ ip, dev, want string }{
		{"10.0.0.3", "core-sw", "10.0.0.3 (core-sw)"},
		{"10.0.0.3", "", "10.0.0.3"},
		{"", "core-sw", ""},
		{"10.0.0.3", "\n\t", "10.0.0.3"},
	}
	for _, c := range mg {
		if got := mgmtFact(c.ip, c.dev); got != c.want {
			t.Errorf("mgmtFact(%q,%q) = %q, want %q", c.ip, c.dev, got, c.want)
		}
	}
}

// TestNDPSolicitationIsNoARPRequest: an NDP solicitation names a wanted IP too,
// but it is not ARP traffic, so it never counts towards an ARP sweep.
func TestNDPSolicitationIsNoARPRequest(t *testing.T) {
	st := store.NewMemory()
	consume(t, st, model.Event{Protocol: model.ProtoNDP, Iface: "eth0", SrcIP: "2001:db8::8", SrcMAC: "02:00:00:00:00:08",
		Timestamp: time.Unix(1700000000, 0), WantedIP: "2001:db8::99"})
	if got := st.WantedIPs(); len(got) != 1 {
		t.Errorf("wanted IPs = %q, want the solicited address", got)
	}
	if got := st.ARPRequests(); len(got) != 0 {
		t.Errorf("ARP requests = %+v, want none", got)
	}
}

// What the correlator itself derives for a host: the queried name cleaned
// of control characters, the device model as an OS signal, and the IPs the
// host ARP-requested.
func TestHostProjection(t *testing.T) {
	st := store.NewMemory()
	mac := "3c:22:fb:00:00:01"
	asked := time.Unix(1700000000, 0).UTC()
	consume(t, st,
		model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: "10.0.0.8", SrcMAC: mac, Timestamp: asked, WantedIP: "10.0.0.99"},
		model.Event{Protocol: model.ProtoMDNS, Iface: "eth0", SrcIP: "10.0.0.8", SrcMAC: mac, Timestamp: time.Now(), Device: "Macmini8,1"},
		model.Event{Protocol: model.ProtoLLMNR, Iface: "eth0", SrcIP: "10.0.0.8", SrcMAC: mac, Timestamp: time.Now(), Query: "WPAD\r\n"},
	)
	h := findHost(st.Hosts(), "10.0.0.8")
	if h == nil {
		t.Fatal("host not found")
	}
	if !slices.Contains(h.OSSignals, "model:Macmini8,1") {
		t.Errorf("os signals = %q, want the device model", h.OSSignals)
	}
	if got := st.WantedIPs(); !reflect.DeepEqual(got, []string{"10.0.0.99"}) {
		t.Errorf("wanted IPs = %q", got)
	}
	if got := st.ARPRequests(); len(got) != 1 || got[0].MAC != mac || got[0].IP != "10.0.0.8" || got[0].Target != "10.0.0.99" || !got[0].First.Equal(asked) {
		t.Errorf("ARP requests = %+v, want %s/10.0.0.8 asking 10.0.0.99 at %v", got, mac, asked)
	}
	if got := st.WantedNames(); !reflect.DeepEqual(got, []string{"WPAD"}) {
		t.Errorf("wanted names = %q, want [WPAD] (cleaned)", got)
	}
}

// An mDNS service only feeds an OS guess when the protocol is mDNS: the same
// service name over another protocol must not be read as an Apple hint.
func TestServiceOSGuessOnlyForMDNS(t *testing.T) {
	st := store.NewMemory()
	consume(t, st, model.Event{Protocol: model.ProtoSSDP, Iface: "eth0", SrcIP: "10.0.0.20",
		SrcMAC: "3c:22:fb:00:00:20", Service: "airplay", Timestamp: time.Now()})
	h := findHost(st.Hosts(), "10.0.0.20")
	if h == nil {
		t.Fatal("host not found")
	}
	if h.OS != "" || len(h.OSSignals) != 0 {
		t.Errorf("OS = %q signals %q, want none for a non-mDNS service", h.OS, h.OSSignals)
	}
	if !reflect.DeepEqual(h.Services, []string{"airplay"}) {
		t.Errorf("services = %q, want the service still recorded", h.Services)
	}
}

// NetDomain comes off the wire (DHCP option 15) like Domain/Hostname: control
// characters must not survive into the "domain" net fact.
func TestNetDomainIsCleaned(t *testing.T) {
	st := store.NewMemory()
	consume(t, st, model.Event{Protocol: model.ProtoDHCP, Timestamp: time.Now(), NetDomain: "corp.local\n# evil\x00"})
	got := factsOf(st, "domain")
	if len(got) != 1 || got[0] != model.CleanText("corp.local\n# evil\x00") || strings.ContainsAny(got[0], "\n\x00") {
		t.Errorf("domain facts = %q, want one value without control characters", got)
	}
}
