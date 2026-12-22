package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// testGraphInventory builds a small inventory covering every node/edge type the
// graph model prescribes: two hosts; a gateway that is a host (10.0.0.1) and
// one that is not (10.0.0.254); a silent host (10.0.0.100); one queried-unseen
// name (WPAD, high-value) whose queriers hit a host (10.0.0.2) and an IP with
// no host (10.0.0.50); and one IP conflict on the gateway IP where one claiming
// MAC has a host and the other does not.
func testGraphInventory() Inventory {
	return Inventory{
		Hosts: []model.Host{
			{IP: "10.0.0.1", MAC: "aa:bb:cc:00:00:01", Hostnames: []string{"gw01"}, OS: "Linux", OSConfidence: 0.8, Vendor: "Cisco", Role: "network-device"},
			{IP: "10.0.0.2", MAC: "aa:bb:cc:00:00:02", Hostnames: []string{"pc02"}, OS: "Windows", OSConfidence: 0.95, Sources: []string{"arp", "dhcp"}},
		},
		Gateways:    []string{"10.0.0.1", "10.0.0.254"},
		SilentHosts: []string{"10.0.0.100"},
		QueriedUnseen: []UnseenName{
			{Name: "WPAD", Queriers: []string{"10.0.0.2", "10.0.0.50"}, HighValue: "WPAD → NTLM relay"},
		},
		Conflicts: []store.IPConflict{
			{IP: "10.0.0.1", MACs: []string{"aa:bb:cc:00:00:01", "66:66:66:66:66:66"}},
		},
	}
}

func TestBuildGraphCountsAndTypes(t *testing.T) {
	g := BuildGraph(testGraphInventory())

	// 8 nodes: 2 host, 1 name (WPAD), 4 ip (10.0.0.1, .50, .100, .254), 1 mac.
	if len(g.Nodes) != 8 {
		t.Errorf("nodes = %d, want 8", len(g.Nodes))
	}
	nodeTypes := map[string]int{}
	byID := map[string]Node{}
	for _, n := range g.Nodes {
		nodeTypes[n.Type]++
		byID[n.ID] = n
	}
	for typ, want := range map[string]int{"host": 2, "name": 1, "ip": 4, "mac": 1} {
		if nodeTypes[typ] != want {
			t.Errorf("node type %q = %d, want %d", typ, nodeTypes[typ], want)
		}
	}

	// The contested gateway is a shared resource: an ip node with kind
	// "gateway,contested", even though 10.0.0.1 is a host's IP.
	if n, ok := byID["ip:10.0.0.1"]; !ok || n.Attr["kind"] != "gateway,contested" {
		t.Errorf("contested gateway ip node = %+v, want kind gateway,contested", n)
	}
	// The orphan conflict MAC becomes a mac node.
	if _, ok := byID["mac:66:66:66:66:66:66"]; !ok {
		t.Error("orphan conflict MAC should be a mac node")
	}
	// The host that owns the conflict IP/MAC does not get a mac node.
	if _, ok := byID["mac:aa:bb:cc:00:00:01"]; ok {
		t.Error("host-owned MAC should not become a mac node")
	}
	// The name node is keyed by lowercased name and carries the high-value flag.
	if n, ok := byID["name:wpad"]; !ok || n.Attr["high_value"] != "WPAD → NTLM relay" {
		t.Errorf("WPAD name node = %+v, want high_value set", n)
	}
	// The querier IP with no host becomes an ip node of kind querier.
	if n, ok := byID["ip:10.0.0.50"]; !ok || n.Attr["kind"] != "querier" {
		t.Errorf("querier ip node = %+v, want kind querier", n)
	}

	// 4 edges: 2 queried (one from a host, one from an ip) and 2 claims (one
	// from a host, one from a mac).
	if len(g.Edges) != 4 {
		t.Errorf("edges = %d, want 4", len(g.Edges))
	}
	edgeTypes := map[string]int{}
	claimsGateway := 0
	for _, e := range g.Edges {
		edgeTypes[e.Type]++
		if e.Type == "claims" && e.Attr["gateway"] == "true" {
			claimsGateway++
		}
	}
	if edgeTypes["queried"] != 2 || edgeTypes["claims"] != 2 {
		t.Errorf("edge types = %v, want 2 queried + 2 claims", edgeTypes)
	}
	if claimsGateway != 2 {
		t.Errorf("claims edges on the gateway = %d, want 2 (both flagged gateway)", claimsGateway)
	}
	// Edge ids are assigned in sorted order, e0..e3.
	for i, e := range g.Edges {
		if e.ID != "e"+strconv.Itoa(i) {
			t.Errorf("edge %d id = %q, want e%d", i, e.ID, i)
		}
	}
}

// TestGraphMLParses checks the GraphML output is well-formed, round-trips
// through encoding/xml, and declares the expected keys (including
// os_confidence as a double, and the graph-level metadata key).
func TestGraphMLParses(t *testing.T) {
	inv := testGraphInventory()
	inv.Meta = &Meta{Engagement: "ACME", Operator: "analyst", Generated: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}

	var b bytes.Buffer
	if err := GraphML(&b, inv); err != nil {
		t.Fatal(err)
	}
	out := b.String()

	if !strings.HasPrefix(out, xml.Header) {
		t.Errorf("missing XML declaration:\n%s", out)
	}

	var doc struct {
		Keys []struct {
			ID       string `xml:"id,attr"`
			For      string `xml:"for,attr"`
			AttrName string `xml:"attr.name,attr"`
			AttrType string `xml:"attr.type,attr"`
		} `xml:"key"`
		Graph struct {
			ID    string `xml:"id,attr"`
			Nodes []struct {
				ID string `xml:"id,attr"`
			} `xml:"node"`
			Edges []struct {
				ID string `xml:"id,attr"`
			} `xml:"edge"`
		} `xml:"graph"`
	}
	if err := xml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("GraphML not well-formed: %v\n%s", err, out)
	}
	if doc.Graph.ID != "silmap" {
		t.Errorf("graph id = %q, want silmap", doc.Graph.ID)
	}
	if len(doc.Graph.Nodes) != 8 || len(doc.Graph.Edges) != 4 {
		t.Errorf("graph has %d nodes / %d edges, want 8 / 4", len(doc.Graph.Nodes), len(doc.Graph.Edges))
	}

	keys := map[string]string{} // attr name → attr.type
	byFor := map[string]bool{}
	for _, k := range doc.Keys {
		keys[k.AttrName] = k.AttrType
		if byFor[k.ID] {
			t.Errorf("duplicate GraphML key id %q (key ids must be unique per document)", k.ID)
		}
		byFor[k.ID] = true
	}
	for _, want := range []string{"type", "ip", "ips", "mac", "hostnames", "os", "os_confidence", "vendor", "device", "role", "domain", "services", "sources", "infra", "name", "high_value", "kind", "gateway", "expected", "suspect", "engagement", "operator", "generated_at"} {
		if _, ok := keys[want]; !ok {
			t.Errorf("missing key %q in:\n%s", want, out)
		}
	}
	if keys["os_confidence"] != "double" {
		t.Errorf("os_confidence attr.type = %q, want double", keys["os_confidence"])
	}
	if keys["ipv6_link_local"] != "boolean" {
		t.Errorf("ipv6_link_local attr.type = %q, want boolean", keys["ipv6_link_local"])
	}
	if keys["type"] != "string" || keys["gateway"] != "string" {
		t.Errorf("type/gateway keys should be string: type=%q gateway=%q", keys["type"], keys["gateway"])
	}
}

// TestGraphMLHostileName checks a crafted hostname round-trips safely: the XML
// stays well-formed, the <script> markup is escaped (never raw), and the
// XML-invalid \x01 control character is stripped.
func TestGraphMLHostileName(t *testing.T) {
	inv := Inventory{Hosts: []model.Host{{IP: "10.0.0.7", MAC: "aa:bb:cc:00:00:07", Hostnames: []string{"x\"><script>&\x01"}}}}
	var b bytes.Buffer
	if err := GraphML(&b, inv); err != nil {
		t.Fatal(err)
	}
	out := b.String()

	// Well-formed: a token loop reads to EOF without error.
	dec := xml.NewDecoder(bytes.NewReader([]byte(out)))
	for {
		if _, err := dec.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("hostile hostname produced malformed XML: %v\n%s", err, out)
		}
	}
	if strings.Contains(out, "<script>") {
		t.Errorf("raw <script> tag leaked through:\n%s", out)
	}
	if strings.Contains(out, "\x01") {
		t.Errorf("XML-invalid control character was not stripped:\n%q", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Errorf("expected escaped <script> marker in:\n%s", out)
	}
}

func TestGraphJSON(t *testing.T) {
	inv := testGraphInventory()
	inv.Meta = &Meta{Engagement: "ACME", Operator: "analyst", Generated: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}

	var b bytes.Buffer
	if err := GraphJSON(&b, inv); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Meta struct {
			Engagement  string `json:"engagement"`
			Operator    string `json:"operator"`
			GeneratedAt string `json:"generated_at"`
		} `json:"meta"`
		Nodes []struct {
			ID   string  `json:"id"`
			Type string  `json:"type"`
			OS   float64 `json:"os_confidence"`
		} `json:"nodes"`
		Edges []struct {
			ID      string `json:"id"`
			Source  string `json:"source"`
			Target  string `json:"target"`
			Type    string `json:"type"`
			Gateway string `json:"gateway"`
		} `json:"edges"`
	}
	if err := json.Unmarshal(b.Bytes(), &out); err != nil {
		t.Fatalf("GraphJSON not valid JSON: %v\n%s", err, b.String())
	}
	if len(out.Nodes) != 8 || len(out.Edges) != 4 {
		t.Errorf("graph json has %d nodes / %d edges, want 8 / 4", len(out.Nodes), len(out.Edges))
	}
	if out.Meta.Engagement != "ACME" || out.Meta.Operator != "analyst" {
		t.Errorf("meta = %+v, want engagement ACME / operator analyst", out.Meta)
	}

	if out.Meta.GeneratedAt != "2026-11-30T12:00:00Z" {
		t.Errorf("meta.generated_at = %q, want RFC3339", out.Meta.GeneratedAt)
	}
	// os_confidence is a JSON number, not a string.
	host := 0
	for _, n := range out.Nodes {
		if n.ID == "host:10.0.0.1|aa:bb:cc:00:00:01" {
			if n.OS != 0.8 {
				t.Errorf("host os_confidence = %v, want 0.8", n.OS)
			}
			host++
		}
	}
	if host != 1 {
		t.Errorf("did not find the expected host node in graph json")
	}
}

func TestGraphDeterminism(t *testing.T) {
	inv := testGraphInventory()
	reordered := testGraphInventory()
	reordered.Hosts = []model.Host{reordered.Hosts[1], reordered.Hosts[0]}
	// Also shuffle the infra/conflict slices to be safe.
	reordered.Gateways = []string{"10.0.0.254", "10.0.0.1"}
	reordered.Conflicts[0].MACs = []string{"66:66:66:66:66:66", "aa:bb:cc:00:00:01"}

	var a, b, c bytes.Buffer
	if err := GraphML(&a, inv); err != nil {
		t.Fatal(err)
	}
	if err := GraphML(&b, inv); err != nil {
		t.Fatal(err)
	}
	if err := GraphML(&c, reordered); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Error("GraphML output is not identical across two renders")
	}
	if a.String() != c.String() {
		t.Error("GraphML output depends on input ordering")
	}

	var ja, jc bytes.Buffer
	if err := GraphJSON(&ja, inv); err != nil {
		t.Fatal(err)
	}
	if err := GraphJSON(&jc, reordered); err != nil {
		t.Fatal(err)
	}
	if ja.String() != jc.String() {
		t.Error("GraphJSON output depends on input ordering")
	}
}

func TestRenderGraphFormats(t *testing.T) {
	inv := testGraphInventory()
	for _, f := range []string{"graph", "graphml"} {
		var b bytes.Buffer
		if err := Render(&b, f, inv, inv.Hosts, false); err != nil {
			t.Errorf("Render(%q) errored: %v", f, err)
		}
		if b.Len() == 0 {
			t.Errorf("Render(%q) produced no output", f)
		}
		if !ValidFormat(f) {
			t.Errorf("ValidFormat(%q) = false, want true", f)
		}
	}
}

// TestGraphClaimFromHostUnderOtherIP checks that a conflict MAC belonging to a
// host known under a different IP links from that host, not from an orphan mac
// node: the store keys hosts by MAC, so an impostor first seen under its own IP
// (10.0.0.66) that later also claims the gateway is one host that claims it.
// The HSRP virtual MAC is known under the virtual IP itself: its hellos are
// attributed to the VIP, not to the router's real IP.
func TestGraphClaimFromHostUnderOtherIP(t *testing.T) {
	inv := Inventory{
		Hosts: []model.Host{
			{IP: "10.0.0.1", MAC: "00:00:0c:07:ac:0a"},
			{IP: "10.0.0.66", MAC: "66:66:66:66:66:66"},
		},
		Gateways:  []string{"10.0.0.1"},
		Conflicts: []store.IPConflict{{IP: "10.0.0.1", MACs: []string{"00:00:0c:07:ac:0a", "66:66:66:66:66:66"}}},
	}
	g := BuildGraph(inv)
	for _, n := range g.Nodes {
		if n.Type == "mac" {
			t.Errorf("unexpected orphan mac node %q", n.ID)
		}
	}
	want := map[string]bool{
		"host:10.0.0.1|00:00:0c:07:ac:0a":  true,
		"host:10.0.0.66|66:66:66:66:66:66": true,
	}
	for _, e := range g.Edges {
		if e.Type != "claims" {
			continue
		}
		if !want[e.Source] || e.Target != "ip:10.0.0.1" {
			t.Errorf("unexpected claims edge %s → %s", e.Source, e.Target)
		}
		delete(want, e.Source)
	}
	if len(want) != 0 {
		t.Errorf("missing claims edges from %v", want)
	}
}

// TestGraphClaimsExpectedAttribute checks that a claims edge whose MAC is an
// FHRP virtual MAC (in Expected) carries expected="true", that the other
// claimant does not, and that the gateway attribute is unaffected.
func TestGraphClaimsExpectedAttribute(t *testing.T) {
	inv := Inventory{
		Hosts: []model.Host{
			{IP: "10.0.0.1", MAC: "00:00:0c:07:ac:0a"},
			{IP: "10.0.0.1", MAC: "66:66:66:66:66:66"},
		},
		Gateways: []string{"10.0.0.1"},
		Conflicts: []store.IPConflict{{
			IP:       "10.0.0.1",
			MACs:     []string{"00:00:0c:07:ac:0a", "66:66:66:66:66:66"},
			Expected: []string{"00:00:0c:07:ac:0a"},
		}},
	}
	g := BuildGraph(inv)

	fhrp, other := 0, 0
	for _, e := range g.Edges {
		if e.Type != "claims" {
			continue
		}
		switch e.Source {
		case "host:10.0.0.1|00:00:0c:07:ac:0a":
			fhrp++
			if e.Attr["expected"] != "true" {
				t.Errorf("FHRP claim edge missing expected=true: %+v", e)
			}
			if e.Attr["gateway"] != "true" {
				t.Errorf("FHRP claim edge on the gateway missing gateway=true: %+v", e)
			}
		case "host:10.0.0.1|66:66:66:66:66:66":
			other++
			if e.Attr["expected"] == "true" {
				t.Errorf("non-FHRP claim edge should not carry expected=true: %+v", e)
			}
			if e.Attr["gateway"] != "true" {
				t.Errorf("gateway claim edge missing gateway=true: %+v", e)
			}
		}
	}
	if fhrp != 1 || other != 1 {
		t.Errorf("claims edges = %d FHRP / %d other, want 1 each", fhrp, other)
	}
}

// TestGraphIDsSanitized: two names (or other IDs from untrusted text) that
// differ only in characters XML cannot carry get one node, not two nodes with
// the same id in the GraphML, and the edges still match in both formats.
func TestGraphIDsSanitized(t *testing.T) {
	inv := Inventory{
		QueriedUnseen: []UnseenName{
			{Name: "files", Queriers: []string{"10.0.0.9"}},
			{Name: "files\uFFFF", Queriers: []string{"10.0.0.9\uFFFF"}},
			{Name: "a\xff", Queriers: []string{"10.0.0.9"}},
			{Name: "a\ufffd", Queriers: []string{"10.0.0.9"}},
		},
		Hosts:     []model.Host{{IP: "10.0.0.5", MAC: "m\uFFFF"}},
		Conflicts: []store.IPConflict{{IP: "10.0.0.1\x01", MACs: []string{"m\uFFFF", "n\x02"}}},
	}
	var x, j bytes.Buffer
	if err := GraphML(&x, inv); err != nil {
		t.Fatal(err)
	}
	if err := GraphJSON(&j, inv); err != nil {
		t.Fatal(err)
	}
	var doc graphmlDoc
	if err := xml.Unmarshal(x.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var js struct {
		Nodes []struct{ ID string }
		Edges []struct{ Source, Target string }
	}
	if err := json.Unmarshal(j.Bytes(), &js); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, n := range doc.Graph.Nodes {
		if ids[n.ID] {
			t.Errorf("duplicate GraphML node id %q", n.ID)
		}
		ids[n.ID] = true
	}
	if len(js.Nodes) != len(doc.Graph.Nodes) || len(js.Edges) != len(doc.Graph.Edges) {
		t.Fatalf("JSON and GraphML differ in size")
	}
	for i, n := range js.Nodes {
		if n.ID != doc.Graph.Nodes[i].ID {
			t.Errorf("node %d: JSON id %q, GraphML id %q", i, n.ID, doc.Graph.Nodes[i].ID)
		}
	}
	for i, e := range js.Edges {
		g := doc.Graph.Edges[i]
		if e.Source != g.Source || e.Target != g.Target || !ids[e.Source] || !ids[e.Target] {
			t.Errorf("edge %d: JSON %q>%q, GraphML %q>%q, or an end has no node", i, e.Source, e.Target, g.Source, g.Target)
		}
	}
}

// TestGraphHighValueSurvivesIDClash: a junk spelling that sorts first and
// shares wpad's node id does not take the high_value mark off the node.
func TestGraphHighValueSurvivesIDClash(t *testing.T) {
	queriers := map[string][]string{"W\uFFFFPAD": {"10.0.0.66"}, "wpad": {"10.0.0.5"}}
	g := BuildGraph(Inventory{QueriedUnseen: unresolvedNames(nil, queriers)})
	for _, n := range g.Nodes {
		if n.ID == "name:wpad" {
			if n.Attr["high_value"] != highValueReason("wpad") || n.Attr["name"] != "wpad" {
				t.Errorf("name:wpad = %q, want the wpad name and its high_value", n.Attr)
			}
			return
		}
	}
	t.Fatalf("no name:wpad node in %+v", g.Nodes)
}

// TestGraphQueriedFromSharedIP: with several hosts holding the querier IP,
// nobody knows which of them asked: one edge from its "ip:" node per name,
// not one per host and name.
func TestGraphQueriedFromSharedIP(t *testing.T) {
	var hosts []model.Host
	for _, mac := range []string{"aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03"} {
		hosts = append(hosts, model.Host{IP: "10.0.0.9", IPs: []string{"10.0.0.9"}, MAC: mac})
	}
	queriers := map[string][]string{"a": {"10.0.0.9"}, "b": {"10.0.0.9"}}
	g := BuildGraph(BuildInventory(hosts, queriers, nil, nil, nil, nil))
	var edges []string
	for _, e := range g.Edges {
		edges = append(edges, e.Source+">"+e.Target)
	}
	if got := strings.Join(edges, " "); got != "ip:10.0.0.9>name:a ip:10.0.0.9>name:b" {
		t.Errorf("edges = %s, want one per name from the ip node", got)
	}
	for _, n := range g.Nodes {
		if n.ID == "ip:10.0.0.9" {
			if n.Attr["kind"] != "querier" {
				t.Errorf("ip node kind = %q, want querier", n.Attr["kind"])
			}
			return
		}
	}
	t.Error("no ip:10.0.0.9 node")
}

// TestGraphSameIDHostsOrder: two hosts with neither IP nor MAC share an id;
// their order in the graph does not depend on the order they arrive in.
func TestGraphSameIDHostsOrder(t *testing.T) {
	a, b := model.Host{Hostnames: []string{"a"}}, model.Host{Hostnames: []string{"b"}}
	ab := BuildGraph(Inventory{Hosts: []model.Host{a, b}})
	ba := BuildGraph(Inventory{Hosts: []model.Host{b, a}})
	if !reflect.DeepEqual(ab, ba) {
		t.Errorf("graph depends on host order:\n%+v\n%+v", ab, ba)
	}
}
