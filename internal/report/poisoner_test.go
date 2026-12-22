package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"silmap/internal/model"
)

const (
	poisMAC = "02:00:00:00:00:66"
	poisIP  = "10.0.0.66"
	poisQ   = "10.0.0.5"
)

// poisonHost is a host holding the given names, with one IPv4 address.
func poisonHost(names ...string) model.Host {
	// The store fills IPs with the primary address and any IPv6 one.
	return model.Host{IP: poisIP, IPs: []string{poisIP, "fe80::66"}, MAC: poisMAC, Hostnames: names}
}

// askedBy maps each name to one querier.
func askedBy(q string, names ...string) map[string][]string {
	m := map[string][]string{}
	for _, n := range names {
		m[n] = []string{q}
	}
	return m
}

func TestNamePoisonerFlaggedKeepsCandidates(t *testing.T) {
	names := []string{"wpad", "fileserv", "prn01", "intranet"}
	inv := BuildInventory([]model.Host{poisonHost(names...)}, askedBy(poisQ, names...), nil, nil, nil, nil)

	want := []NamePoisoner{{MAC: poisMAC, IP: poisIP, Names: []string{"fileserv", "intranet", "prn01", "wpad"}}}
	if !reflect.DeepEqual(inv.SuspectedNamePoisoning, want) {
		t.Fatalf("suspects = %+v, want %+v", inv.SuspectedNamePoisoning, want)
	}
	if len(inv.QueriedUnseen) != 4 {
		t.Fatalf("queried_unseen = %+v, want the 4 names kept", inv.QueriedUnseen)
	}
	for _, u := range inv.QueriedUnseen {
		if !reflect.DeepEqual(u.AnsweredBy, []string{poisIP}) {
			t.Errorf("%s answered_by = %v, want [%s]", u.Name, u.AnsweredBy, poisIP)
		}
	}
	if inv.QueriedUnseen[3].Name != "wpad" || inv.QueriedUnseen[3].HighValue == "" {
		t.Errorf("WPAD lost its high-value note: %+v", inv.QueriedUnseen[3])
	}
	if len(inv.Hosts[0].Hostnames) != 4 {
		t.Errorf("suspect lost its hostnames: %v", inv.Hosts[0].Hostnames)
	}
}

func TestNamePoisonerNotFlagged(t *testing.T) {
	four := []string{"a1", "b2", "c3", "d4"}
	twoV4 := poisonHost(four...)
	twoV4.IPs = []string{poisIP, "10.0.0.67", "fe80::66"}
	for name, c := range map[string]struct {
		host model.Host
		q    map[string][]string
	}{
		"three names":     {poisonHost(four[:3]...), askedBy(poisQ, four...)},
		"queried by self": {poisonHost(four...), askedBy(poisIP, four...)},
		"empty querier":   {poisonHost(four...), askedBy("", four...)},
		"no querier":      {poisonHost(four...), nil},
		"two IPv4":        {twoV4, askedBy(poisQ, four...)},
		"own IPv6":        {poisonHost(four...), askedBy("fe80::66", four...)},
		// Defence only: queriers are IPs, but a MAC is the host's own too.
		"own MAC": {poisonHost(four...), askedBy(poisMAC, four...)},
	} {
		inv := BuildInventory([]model.Host{c.host}, c.q, nil, nil, nil, nil)
		if len(inv.SuspectedNamePoisoning) != 0 {
			t.Errorf("%s: flagged %+v", name, inv.SuspectedNamePoisoning)
		}
	}
	// Not flagged: its names stay known, as before.
	inv := BuildInventory([]model.Host{poisonHost(four...)}, askedBy(poisIP, four...), nil, nil, nil, nil)
	if len(inv.QueriedUnseen) != 0 {
		t.Errorf("unflagged host's names must stay known, got %+v", inv.QueriedUnseen)
	}
}

func TestNamePoisonerKeyCountsOnce(t *testing.T) {
	long := "averylongfilesrv01" // cut to 15 bytes, as NetBIOS does
	h := poisonHost("fs01", "FS01.corp.example", long, "b2", "c3")
	q := map[string][]string{
		"FS01": {poisQ}, long[:15]: {poisQ}, "b2": {poisQ}, "c3.LOCAL": {poisQ},
	}
	// Four keys: fs01 (two spellings), the long name, b2, c3.
	if got := suspectNamePoisoners([]model.Host{h}, q, nil); len(got) != 1 || len(got[0].Names) != 4 {
		t.Fatalf("got %+v, want 1 suspect with 4 distinct names", got)
	}
	// Without b2 only 3 distinct keys remain: the three spellings of fs01 are one.
	delete(q, "b2")
	if got := suspectNamePoisoners([]model.Host{h}, q, nil); len(got) != 0 {
		t.Fatalf("fs01 spellings counted more than once: %+v", got)
	}
}

func TestNamePoisonerOrderDeterministic(t *testing.T) {
	names := []string{"a1", "b2", "c3", "d4"}
	h1 := poisonHost(names...)
	h2 := model.Host{IP: "10.0.0.9", MAC: "02:00:00:00:00:09", Hostnames: names}
	q := askedBy(poisQ, names...)
	first := suspectNamePoisoners([]model.Host{h1, h2}, q, nil)
	if len(first) != 2 || first[0].MAC != h2.MAC {
		t.Fatalf("not sorted by MAC: %+v", first)
	}
	if got := suspectNamePoisoners([]model.Host{h2, h1}, q, nil); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input differs: %+v vs %+v", got, first)
	}
}

// hostile names must not break out of the text report or the Markdown.
func TestNamePoisonerHostileNamesEscaped(t *testing.T) {
	names := []string{"a)[x=y]", "b`](http://e.example)", "c<b>", "d,e"}
	inv := BuildInventory([]model.Host{poisonHost(names...)}, askedBy(poisQ, names...), nil, nil, nil, nil)
	if len(inv.SuspectedNamePoisoning) != 1 {
		t.Fatalf("no suspect: %+v", inv.SuspectedNamePoisoning)
	}
	summary, md, _ := renderAll(t, inv)
	if !strings.Contains(summary, `"a)[x=y]"`) || !strings.Contains(summary, `"d,e"`) {
		t.Errorf("summary names not quoted:\n%s", summary)
	}
	for i, l := range strings.Split(md, "\n") {
		if leak := mdMarkupLeak(l); leak != "" {
			t.Errorf("md line %d %q: %s", i+1, l, leak)
		}
	}
	var wb bytes.Buffer
	if err := Render(&wb, "text", inv, inv.Hosts, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wb.String(), "WARNING: Name poisoning suspect: "+poisMAC) {
		t.Errorf("no WARNING line without -summary:\n%s", wb.String())
	}
}

func TestNamePoisonerRenderings(t *testing.T) {
	names := []string{"wpad", "fileserv", "prn01", "intranet"}
	inv := BuildInventory([]model.Host{poisonHost(names...)}, askedBy(poisQ, names...), nil, nil, nil, nil)
	summary, md, graph := renderAll(t, inv)

	for _, want := range []string{
		"Name poisoning suspect: " + poisMAC + " (" + poisIP + ") holds 4 names",
		"1 name-poisoning suspect",
		"a server legitimately holding several aliases looks the same",
		"(answered by name-poisoning suspect " + poisIP + ")",
		"[HIGH-VALUE",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary lacks %q:\n%s", want, summary)
		}
	}
	for _, want := range []string{
		"## Suspected name poisoning",
		"1 name-poisoning suspect",
		"a suspect, not a verdict",
		"answered by name-poisoning suspect 10.0.0.66",
		"name-poisoning suspect (a server with several aliases looks the same)", // priority target
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	if !strings.Contains(graph, `"suspect": "name-poisoning"`) && !strings.Contains(graph, `"suspect":"name-poisoning"`) {
		t.Errorf("graph lacks suspect=name-poisoning:\n%s", graph)
	}
}

func TestNamePoisonerJSONShape(t *testing.T) {
	names := []string{"a1", "b2", "c3", "d4"}
	inv := BuildInventory([]model.Host{poisonHost(names...)}, askedBy(poisQ, names...), nil, nil, nil, nil)
	var b bytes.Buffer
	if err := JSON(&b, inv); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Suspects []map[string]any `json:"suspected_name_poisoning"`
		Unseen   []map[string]any `json:"queried_unseen"`
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Suspects) != 1 || got.Suspects[0]["mac"] != poisMAC || got.Suspects[0]["ip"] != poisIP ||
		!reflect.DeepEqual(got.Suspects[0]["names"], []any{"a1", "b2", "c3", "d4"}) {
		t.Errorf("suspects = %+v", got.Suspects)
	}
	if !reflect.DeepEqual(got.Unseen[0]["answered_by"], []any{poisIP}) {
		t.Errorf("answered_by = %+v", got.Unseen[0])
	}
	// Absent when nothing is suspected.
	b.Reset()
	if err := JSON(&b, BuildInventory(nil, nil, nil, nil, nil, nil)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "suspected_name_poisoning") || strings.Contains(b.String(), "answered_by") {
		t.Errorf("empty inventory carries the new keys:\n%s", b.String())
	}
}

// A host that spoofs the gateway (so it holds two IPv4 addresses) and also
// answers names is flagged for both, and the graph carries both words.
func TestNamePoisonerExemptsARPSpoofer(t *testing.T) {
	names := []string{"a1", "b2", "c3", "d4"}
	h := poisonHost(names...)
	h.IPs = []string{poisIP, spoofGW}
	inv := BuildInventory([]model.Host{h}, askedBy(poisQ, names...), nil, gwFacts(), nil, nil)
	if len(inv.SuspectedARPSpoofing) != 1 || len(inv.SuspectedNamePoisoning) != 1 {
		t.Fatalf("arp %+v, poisoning %+v, want one of each", inv.SuspectedARPSpoofing, inv.SuspectedNamePoisoning)
	}
	for _, n := range BuildGraph(inv).Nodes {
		if n.Type == "host" {
			if n.Attr["suspect"] != "arp-spoofing,name-poisoning" {
				t.Errorf("suspect = %q", n.Attr["suspect"])
			}
			return
		}
	}
	t.Fatal("no host node")
}

// answered_by follows the detection key: the FQDN and the 15-byte forms of a
// queried name are answered by the suspect too, and empty keys are ignored.
func TestNamePoisonerAnsweredByUsesKey(t *testing.T) {
	h := poisonHost("fs01", "averylongfilesrv01", "b2", "c3")
	q := askedBy(poisQ, "fs01.corp.example", "averylongfilesr", "b2", "c3", ".local", ".")
	inv := BuildInventory([]model.Host{h}, q, nil, nil, nil, nil)
	if len(inv.SuspectedNamePoisoning) != 1 {
		t.Fatalf("suspects = %+v", inv.SuspectedNamePoisoning)
	}
	for _, u := range inv.QueriedUnseen {
		want := []string{poisIP}
		if u.Name == ".local" || u.Name == "." {
			want = nil
		}
		if !reflect.DeepEqual(u.AnsweredBy, want) {
			t.Errorf("%q answered_by = %v, want %v", u.Name, u.AnsweredBy, want)
		}
	}
}

// TestQueriersByKeyDeduplicated: spellings sharing a key pool their queriers
// once each; the caller's slices stay as they are.
func TestQueriersByKeyDeduplicated(t *testing.T) {
	queriers := map[string][]string{"fs": {"10.0.0.9", "10.0.0.8"}, "FS.corp.example": {"10.0.0.9", "10.0.0.8"}, "fs.local": {"10.0.0.9"}}
	got := queriersByKey(queriers)
	if want := map[string][]string{"fs": {"10.0.0.8", "10.0.0.9"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("queriersByKey = %v, want %v", got, want)
	}
	if queriers["fs"][0] != "10.0.0.9" {
		t.Errorf("caller's slice was reordered: %v", queriers["fs"])
	}
}
