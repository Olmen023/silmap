package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

const (
	sweepMAC = "02:00:00:00:00:99"
	sweepIP  = "10.0.0.200"
	pcMAC    = "02:00:00:00:00:02"
	pcIP     = "10.0.0.201"
)

var sweepT0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func arpReq(mac, ip, target string, at time.Duration) store.ARPRequest {
	return store.ARPRequest{MAC: mac, IP: ip, Target: target, First: sweepT0.Add(at)}
}

// scan returns n requests of the scanner for 10.0.0.1…n, step apart.
func scan(n int, start, step time.Duration) []store.ARPRequest {
	out := make([]store.ARPRequest, n)
	for i := range out {
		out[i] = arpReq(sweepMAC, sweepIP, fmt.Sprintf("10.0.0.%d", i+1), start+time.Duration(i)*step)
	}
	return out
}

func targetsOf(reqs []store.ARPRequest) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range reqs {
		if !seen[r.Target] {
			out = append(out, r.Target)
			seen[r.Target] = true
		}
	}
	return out
}

func sweptInventory(reqs []store.ARPRequest, truncated map[string]int, hosts ...model.Host) Inventory {
	inv := BuildInventory(hosts, nil, targetsOf(reqs), nil, nil, truncated)
	inv.ApplyARPSweeps(reqs, DefaultSweepTargets, DefaultSweepWindow)
	return inv
}

func TestARPSweepThresholds(t *testing.T) {
	const n, w = 4, 3 * time.Second
	for _, c := range []struct {
		name string
		reqs []store.ARPRequest
		want bool
	}{
		{"exact", scan(n, 0, time.Second), true},
		{"one target short", scan(n-1, 0, time.Second), false},
		{"window plus 1ns", append(scan(n-1, 0, time.Second), arpReq(sweepMAC, sweepIP, "10.0.0.9", w+1)), false},
		{"repeated target", append(scan(n-1, 0, 0), arpReq(sweepMAC, sweepIP, "10.0.0.1", 0)), false},
		{"two requester IPs", append(scan(n-1, 0, 0), arpReq(sweepMAC, pcIP, "10.0.0.9", 0)), false},
	} {
		var inv Inventory
		inv.ApplyARPSweeps(c.reqs, n, w)
		if got := len(inv.SuspectedARPSweeps) == 1; got != c.want {
			t.Errorf("%s: sweeps = %+v, want flagged %v", c.name, inv.SuspectedARPSweeps, c.want)
		}
	}
}

// Two bursts of one requester make one entry; the ordinary requests between and
// after them are not counted and their targets stay silent. The order of the
// rows changes nothing and the input is not modified.
func TestARPSweepBurstsOnly(t *testing.T) {
	reqs := scan(40, 0, 0)
	for i := 0; i < 40; i++ {
		reqs = append(reqs, arpReq(sweepMAC, sweepIP, fmt.Sprintf("10.0.1.%d", i+1), time.Hour))
	}
	reqs = append(reqs,
		arpReq(sweepMAC, sweepIP, "10.0.9.1", 30*time.Minute),
		arpReq(sweepMAC, sweepIP, "10.0.9.2", 2*time.Hour))
	inv := sweptInventory(reqs, nil)
	if len(inv.SuspectedARPSweeps) != 1 {
		t.Fatalf("sweeps = %+v", inv.SuspectedARPSweeps)
	}
	s := inv.SuspectedARPSweeps[0]
	if s.MAC != sweepMAC || s.IP != sweepIP || s.Targets != 80 || s.Bursts != 2 || len(s.OnlyRequestedBySweep) != 80 ||
		!s.FirstSeen.Equal(sweepT0) || !s.LastSeen.Equal(sweepT0.Add(time.Hour)) ||
		s.FirstTarget != "10.0.0.1" || s.LastTarget != "10.0.1.40" {
		t.Errorf("sweep = %+v", s)
	}
	if want := []string{"10.0.9.1", "10.0.9.2"}; !reflect.DeepEqual(inv.SilentHosts, want) {
		t.Errorf("silent = %v, want %v", inv.SilentHosts, want)
	}

	shuffled := append([]store.ARPRequest(nil), reqs...)
	rand.New(rand.NewSource(1)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	before := append([]store.ARPRequest(nil), shuffled...)
	again := BuildInventory(nil, nil, targetsOf(reqs), nil, nil, nil)
	again.ApplyARPSweeps(shuffled, DefaultSweepTargets, DefaultSweepWindow)
	if !reflect.DeepEqual(again, inv) {
		t.Errorf("shuffled input differs:\n%+v\n%+v", again.SuspectedARPSweeps, inv.SuspectedARPSweeps)
	}
	if !reflect.DeepEqual(shuffled, before) {
		t.Error("input modified")
	}
}

func TestARPSweepSilentHosts(t *testing.T) {
	reqs := append(scan(40, 0, 0),
		arpReq(pcMAC, pcIP, "10.0.0.5", time.Hour),                // also asked by a normal host
		arpReq(sweepMAC, sweepIP, "10.0.0.100", time.Hour),        // the scanner's ordinary request
		arpReq("02:00:00:00:00:98", pcIP, "10.0.0.41", time.Hour)) // not swept at all
	// An unknown requester (older database, or one out of scope) is somebody.
	for _, r := range scan(40, 0, 0) {
		if r.Target == "10.0.0.6" {
			reqs = append(reqs, arpReq("", "", r.Target, 0))
		}
	}
	// 10.0.0.250 has no row.
	wanted := append(targetsOf(reqs), "10.0.0.250")
	inv := BuildInventory(nil, nil, wanted, nil, nil, nil)
	inv.ApplyARPSweeps(reqs, DefaultSweepTargets, DefaultSweepWindow)
	want := []string{"10.0.0.5", "10.0.0.6", "10.0.0.41", "10.0.0.100", "10.0.0.250"}
	if !reflect.DeepEqual(inv.SilentHosts, want) {
		t.Errorf("silent = %v, want %v", inv.SilentHosts, want)
	}
	only := inv.SuspectedARPSweeps[0].OnlyRequestedBySweep
	if len(only) != 38 || only[7] != "10.0.0.10" || only[6] != "10.0.0.9" {
		t.Errorf("only = %v", only)
	}
}

// Every address swept: the silent-host list and its JSON key disappear. A
// truncated request list may miss requesters, so then nothing is removed.
func TestARPSweepEmptiedAndTruncated(t *testing.T) {
	inv := sweptInventory(scan(40, 0, 0), nil)
	if inv.SilentHosts != nil {
		t.Errorf("silent = %#v, want nil", inv.SilentHosts)
	}
	inv = sweptInventory(scan(40, 0, 0), map[string]int{"arp-requests": 1})
	if len(inv.SuspectedARPSweeps) != 1 || inv.SuspectedARPSweeps[0].OnlyRequestedBySweep != nil || len(inv.SilentHosts) != 40 {
		t.Errorf("truncated: sweeps %+v, %d silent", inv.SuspectedARPSweeps, len(inv.SilentHosts))
	}
	summary, md, _ := renderAll(t, inv)
	for _, out := range []string{summary, md} {
		if !strings.Contains(out, "silent hosts left unchanged, the ARP request list is truncated") {
			t.Errorf("no truncation note:\n%s", out)
		}
	}
}

func TestARPSweepDisabled(t *testing.T) {
	reqs := scan(40, 0, 0)
	want := BuildInventory(nil, nil, targetsOf(reqs), nil, nil, nil)
	for _, c := range []struct {
		n int
		w time.Duration
	}{{0, time.Second}, {-1, time.Second}, {2, 0}, {2, -time.Second}} {
		inv := BuildInventory(nil, nil, targetsOf(reqs), nil, nil, nil)
		inv.ApplyARPSweeps(reqs, c.n, c.w)
		if !reflect.DeepEqual(inv, want) {
			t.Errorf("(%d, %v) changed the inventory: %+v", c.n, c.w, inv.SuspectedARPSweeps)
		}
	}
}

func TestARPSweepRenderings(t *testing.T) {
	scanner := model.Host{IP: sweepIP, MAC: sweepMAC}
	inv := sweptInventory(scan(40, 0, 100*time.Millisecond), nil, scanner)
	summary, md, graph := renderAll(t, inv)
	const note = "02:00:00:00:00:99 (10.0.0.200) asked for 40 addresses (10.0.0.1-10.0.0.40) over 3.9s from 2026-01-02T03:04:05Z; 40 of them never seen and asked for only by sweeps, so not listed as silent hosts"
	var plain bytes.Buffer
	if err := Render(&plain, "text", inv, inv.Hosts, false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ out, want string }{
		{summary, "  ARP sweep suspect: " + note + " (" + arpSweepCaveat + ")\n"},
		{summary, "1 ARP-sweep suspect"},
		{plain.String(), "WARNING: ARP sweep suspect: " + note + " (" + arpSweepCaveat + ")\n"},
		{md, "## Suspected ARP sweep (scanning)"},
		{md, "- `02:00:00:00:00:99` (`10.0.0.200`) asked for 40 addresses (`10.0.0.1`-`10.0.0.40`)"},
		{md, "a suspect, not a verdict"},
		{md, "1 ARP-sweep suspect"},
		{md, "ARP-sweep suspect (a gateway or monitoring server looks the same)"}, // priority target
		{graph, `"suspect": "arp-sweep"`},
	} {
		if !strings.Contains(c.out, c.want) {
			t.Errorf("lacks %q:\n%s", c.want, c.out)
		}
	}
	for _, out := range []string{summary, md, graph} {
		if strings.Contains(out, "Silent hosts") {
			t.Errorf("swept address still shown as silent:\n%s", out)
		}
	}
	if strings.Contains(md, "`10.0.0.7`") || strings.Contains(summary, "10.0.0.7,") {
		t.Error("swept addresses listed in text or Markdown")
	}
	for _, n := range BuildGraph(inv).Nodes {
		if n.ID == "ip:10.0.0.7" {
			t.Errorf("swept address is a graph node: %+v", n)
		}
	}

	var b bytes.Buffer
	if err := JSON(&b, inv); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Sweeps []map[string]any `json:"suspected_arp_sweeps"`
		Silent []string         `json:"silent_hosts"`
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Sweeps) != 1 || got.Silent != nil || strings.Contains(b.String(), "silent_hosts") {
		t.Fatalf("JSON:\n%s", b.String())
	}
	for k, v := range map[string]any{
		"mac": sweepMAC, "ip": sweepIP, "targets": 40.0,
		"first_seen": "2026-01-02T03:04:05Z", "last_seen": "2026-01-02T03:04:08.9Z",
		"first_target": "10.0.0.1", "last_target": "10.0.0.40",
	} {
		if got.Sweeps[0][k] != v {
			t.Errorf("JSON %s = %v, want %v", k, got.Sweeps[0][k], v)
		}
	}
}

// A hostile MAC or IP string cannot add markup or break a line.
func TestARPSweepHostileValuesEscaped(t *testing.T) {
	inv := Inventory{SuspectedARPSweeps: []ARPSweep{{
		MAC: "a`\n## x", IP: "1,2\n3", Targets: 40, FirstTarget: "<b>`", LastTarget: "z",
	}}}
	summary, md, _ := renderAll(t, inv)
	if !strings.Contains(md, "- `a' ## x` (`1,2 3`) asked for 40 addresses (`<b>'`-`z`)") {
		t.Errorf("markdown:\n%s", md)
	}
	if !strings.Contains(summary, `("1,2\n3")`) {
		t.Errorf("summary:\n%s", summary)
	}
}

// The graph marks the host owning the requester address, joins the suspect
// words, and creates no node for a requester that is not a host.
func TestARPSweepGraphSuspect(t *testing.T) {
	h := poisonHost("a1", "b2", "c3", "d4")
	h.IPs = []string{poisIP, spoofGW}
	other := model.Host{IP: "10.0.0.5", MAC: h.MAC}
	inv := BuildInventory([]model.Host{h, other}, askedBy(poisQ, "a1", "b2", "c3", "d4"), nil, gwFacts(), nil, nil)
	before := len(BuildGraph(inv).Nodes)
	inv.SuspectedARPSweeps = []ARPSweep{{MAC: h.MAC, IP: poisIP}, {MAC: sweepMAC, IP: sweepIP}}
	g := BuildGraph(inv)
	if len(g.Nodes) != before {
		t.Errorf("nodes %d, want %d", len(g.Nodes), before)
	}
	suspect := map[string]string{}
	for _, n := range g.Nodes {
		suspect[n.ID] = n.Attr["suspect"]
	}
	if got := suspect["host:"+poisIP+"|"+h.MAC]; got != "arp-spoofing,name-poisoning,arp-sweep" {
		t.Errorf("suspect = %q in %v", got, suspect)
	}
	if got, ok := suspect["host:10.0.0.5|"+h.MAC]; !ok || strings.Contains(got, "arp-sweep") {
		t.Errorf("the other address of the MAC: suspect = %q, present %v", got, ok)
	}
}

// Requests with no known requester never make a sweep of their own.
func TestARPSweepUnknownRequester(t *testing.T) {
	reqs := scan(40, 0, 0)
	for i := range reqs {
		reqs[i].MAC, reqs[i].IP = "", ""
	}
	if inv := sweptInventory(reqs, nil); inv.SuspectedARPSweeps != nil || len(inv.SilentHosts) != 40 {
		t.Errorf("sweeps %+v, %d silent, want none and 40", inv.SuspectedARPSweeps, len(inv.SilentHosts))
	}
}
