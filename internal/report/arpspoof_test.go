package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"reflect"
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

const (
	spoofGW  = "10.0.0.1"
	spoofMAC = "aa:bb:cc:00:00:66"
)

func gwFacts() []store.NetFact {
	return []store.NetFact{{Kind: "gateway", Value: spoofGW}}
}

func renderAll(t *testing.T, inv Inventory) (summary, md, graph string) {
	t.Helper()
	var s, m, g bytes.Buffer
	Summary(&s, inv)
	if err := Markdown(&m, inv); err != nil {
		t.Fatal(err)
	}
	if err := GraphJSON(&g, inv); err != nil {
		t.Fatal(err)
	}
	return s.String(), m.String(), g.String()
}

// The attacker answers for the gateway and its own address while the real
// gateway never speaks: the gateway line must not carry its identity.
func TestARPSpoofSuspectNotNamedGateway(t *testing.T) {
	hosts := []model.Host{{
		IP: "10.0.0.66", IPs: []string{"10.0.0.66", spoofGW}, MAC: spoofMAC,
		Hostnames: []string{"evilbox"}, OS: "Linux",
	}}
	inv := BuildInventory(hosts, nil, nil, gwFacts(), nil, nil)

	if len(inv.SuspectedARPSpoofing) != 1 {
		t.Fatalf("suspects = %+v, want one", inv.SuspectedARPSpoofing)
	}
	s := inv.SuspectedARPSpoofing[0]
	if s.MAC != spoofMAC || !reflect.DeepEqual(s.GatewayIPs, []string{spoofGW}) || !reflect.DeepEqual(s.OtherIPs, []string{"10.0.0.66"}) || len(s.ClaimedByOthers) != 0 {
		t.Errorf("suspect = %+v", s)
	}
	summary, md, graph := renderAll(t, inv)
	if !strings.Contains(summary, "Gateways: 10.0.0.1\n") || strings.Contains(summary, "evilbox)") {
		t.Errorf("summary names the gateway after the suspect:\n%s", summary)
	}
	if !strings.Contains(summary, "ARP spoofing suspect: "+spoofMAC+" claims gateway 10.0.0.1 and also 10.0.0.66") ||
		!strings.Contains(summary, "1 ARP-spoofing suspect") {
		t.Errorf("summary lacks the warning:\n%s", summary)
	}
	if !strings.Contains(md, "- **Gateways:** 10.0.0.1\n") || strings.Contains(md, "10.0.0.1 (evilbox") {
		t.Errorf("Markdown names the gateway after the suspect:\n%s", md)
	}
	if !strings.Contains(md, "## Suspected ARP spoofing") || !strings.Contains(md, "`"+spoofMAC+"` claims gateway `10.0.0.1`") {
		t.Errorf("Markdown lacks the warning:\n%s", md)
	}
	// Graph: the host is not the gateway; the bare IP node is, and the host is marked.
	if !strings.Contains(graph, `"id": "ip:10.0.0.1"`) && !strings.Contains(graph, `"id":"ip:10.0.0.1"`) {
		t.Errorf("graph lacks the unowned gateway IP node:\n%s", graph)
	}
	g := BuildGraph(inv)
	for _, n := range g.Nodes {
		switch n.ID {
		case "host:10.0.0.66|" + spoofMAC:
			if n.Attr["infra"] != "" || n.Attr["suspect"] != "arp-spoofing" {
				t.Errorf("suspect node attrs = %v", n.Attr)
			}
		case "ip:10.0.0.1":
			if n.Attr["kind"] != "gateway" {
				t.Errorf("gateway ip node attrs = %v", n.Attr)
			}
		}
	}
	// The non-summary text report also warns.
	var tb bytes.Buffer
	if err := Render(&tb, "text", inv, hosts, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tb.String(), "WARNING: ARP spoofing suspect") {
		t.Errorf("plain text report lacks the warning:\n%s", tb.String())
	}
}

// A suspect whose primary is the gateway IP is barred as well, and an address
// another MAC also claims is listed as such.
func TestARPSpoofClaimedByOthers(t *testing.T) {
	hosts := []model.Host{
		{IP: spoofGW, IPs: []string{spoofGW, "10.0.0.20", "10.0.0.30"}, MAC: spoofMAC, Hostnames: []string{"evilbox"}},
		{IP: "10.0.0.20", MAC: "aa:bb:cc:00:00:20", Hostnames: []string{"victim"}},
	}
	conflicts := []store.IPConflict{{IP: "10.0.0.30", MACs: []string{spoofMAC, "aa:bb:cc:00:00:30"}}}
	inv := BuildInventory(hosts, nil, nil, gwFacts(), conflicts, nil)

	if len(inv.SuspectedARPSpoofing) != 1 {
		t.Fatalf("suspects = %+v, want one (the victim has a single IP)", inv.SuspectedARPSpoofing)
	}
	s := inv.SuspectedARPSpoofing[0]
	want := []string{"10.0.0.20", "10.0.0.30"}
	if !reflect.DeepEqual(s.OtherIPs, want) || !reflect.DeepEqual(s.ClaimedByOthers, want) {
		t.Errorf("suspect = %+v, want both other IPs claimed by others", s)
	}
	summary, md, _ := renderAll(t, inv)
	if strings.Contains(summary, "Gateways: 10.0.0.1 (") || strings.Contains(md, "10.0.0.1 (evilbox") {
		t.Errorf("gateway named after the suspect:\n%s\n%s", summary, md)
	}
	if !strings.Contains(summary, "also claimed by another MAC: 10.0.0.20, 10.0.0.30") {
		t.Errorf("claimed-by-others missing:\n%s", summary)
	}
	// Graph: a suspect whose primary is the gateway is not the gateway node.
	var gwNode bool
	for _, n := range BuildGraph(inv).Nodes {
		if strings.HasPrefix(n.ID, "host:"+spoofGW+"|") && n.Attr["infra"] != "" {
			t.Errorf("suspect host node attributed infra: %v", n.Attr)
		}
		gwNode = gwNode || n.ID == "ip:"+spoofGW && n.Attr["kind"] == "gateway"
	}
	if !gwNode {
		t.Errorf("no bare gateway IP node")
	}
}

// A secondary gateway address does not name the suspect either, and a genuine
// router owning the gateway as primary still names it.
func TestARPSpoofSecondaryGatewayAndRealRouter(t *testing.T) {
	hosts := []model.Host{
		{IP: "10.0.0.66", IPs: []string{"10.0.0.66", spoofGW}, MAC: spoofMAC, Hostnames: []string{"evilbox"}},
		{IP: spoofGW, MAC: "aa:bb:cc:00:00:01", Hostnames: []string{"realrouter"}},
	}
	inv := BuildInventory(hosts, nil, nil, gwFacts(), nil, nil)
	summary, _, _ := renderAll(t, inv)
	if !strings.Contains(summary, "Gateways: 10.0.0.1 (realrouter)") || strings.Contains(summary, "evilbox)") {
		t.Errorf("summary:\n%s", summary)
	}
	// The attacker stays flagged, with the gateway the real router owns as
	// the evidence.
	if len(inv.SuspectedARPSpoofing) != 1 || !reflect.DeepEqual(inv.SuspectedARPSpoofing[0].ClaimedByOthers, []string{spoofGW}) {
		t.Errorf("suspects = %+v, want the attacker with the gateway claimed by another MAC", inv.SuspectedARPSpoofing)
	}
}

// A single-IP router, a multi-IP host that claims no gateway, and a MAC
// holding gateway IPs only (a VRRP virtual MAC with two VIPs) raise nothing.
func TestARPSpoofNoFalseAlarm(t *testing.T) {
	hosts := []model.Host{
		{IP: spoofGW, MAC: "aa:bb:cc:00:00:01", Hostnames: []string{"router1"}},
		{IP: "10.0.0.7", IPs: []string{"10.0.0.7", "10.0.0.8"}, MAC: "aa:bb:cc:00:00:07"},
		{IP: "10.0.0.2", IPs: []string{"10.0.0.2", "10.0.0.3"}, MAC: "00:00:5e:00:01:01"},
	}
	facts := append(gwFacts(), store.NetFact{Kind: "gateway", Value: "10.0.0.2"},
		store.NetFact{Kind: "gateway", Value: "10.0.0.3"})
	inv := BuildInventory(hosts, nil, nil, facts, nil, nil)
	if len(inv.SuspectedARPSpoofing) != 0 {
		t.Fatalf("suspects = %+v, want none", inv.SuspectedARPSpoofing)
	}
	summary, md, _ := renderAll(t, inv)
	if !strings.Contains(summary, "Gateways: 10.0.0.1 (router1)") || strings.Contains(summary, "ARP spoofing suspect") ||
		strings.Contains(md, "Suspected ARP spoofing") || strings.Contains(summary, "ARP-spoofing suspect") {
		t.Errorf("unexpected warning or lost name:\n%s\n%s", summary, md)
	}
	var j bytes.Buffer
	if err := JSON(&j, inv); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(j.String(), "suspected_arp_spoofing") {
		t.Errorf("JSON carries the field without a suspect:\n%s", j.String())
	}
}

func TestARPSpoofJSONAndGraphML(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.66", IPs: []string{"10.0.0.66", spoofGW}, MAC: spoofMAC}}
	inv := BuildInventory(hosts, nil, nil, gwFacts(), nil, nil)

	var j bytes.Buffer
	if err := JSON(&j, inv); err != nil {
		t.Fatal(err)
	}
	var back Inventory
	if err := json.Unmarshal(j.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.SuspectedARPSpoofing, inv.SuspectedARPSpoofing) || len(back.SuspectedARPSpoofing) != 1 {
		t.Errorf("JSON round trip: %+v", back.SuspectedARPSpoofing)
	}
	if !strings.Contains(j.String(), `"suspected_arp_spoofing"`) || !strings.Contains(j.String(), `"gateway_ips"`) {
		t.Errorf("JSON lacks the field:\n%s", j.String())
	}

	var x bytes.Buffer
	if err := GraphML(&x, inv); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Keys []struct {
			ID       string `xml:"id,attr"`
			AttrName string `xml:"attr.name,attr"`
		} `xml:"key"`
		Graph struct {
			Nodes []struct {
				Data []struct {
					Key   string `xml:"key,attr"`
					Value string `xml:",chardata"`
				} `xml:"data"`
			} `xml:"node"`
		} `xml:"graph"`
	}
	if err := xml.Unmarshal(x.Bytes(), &doc); err != nil {
		t.Fatalf("GraphML invalid: %v\n%s", err, x.String())
	}
	declared := map[string]bool{}
	for _, k := range doc.Keys {
		declared[k.ID] = true
	}
	found := false
	for _, n := range doc.Graph.Nodes {
		for _, d := range n.Data {
			if !declared[d.Key] {
				t.Errorf("data key %q is not declared", d.Key)
			}
			if d.Key == "n_suspect" && d.Value == "arp-spoofing" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("no node carries the suspect attribute:\n%s", x.String())
	}
}
