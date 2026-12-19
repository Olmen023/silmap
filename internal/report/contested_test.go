package report

import (
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

const (
	cDNS   = "10.0.0.53"
	cMACA  = "02:00:00:00:0a:01"
	cMACB  = "02:00:00:00:0a:02"
	cVMAC  = "00:00:5e:00:01:0a" // VRRP virtual MAC, group 10
	cRogue = "02:00:00:00:0a:66"
)

func contestedDNSInventory(withConflict bool) Inventory {
	hosts := []model.Host{
		{IP: cDNS, MAC: cMACA, Hostnames: []string{"claimant-a"}, OS: "Linux"},
		{IP: "10.0.0.54", IPs: []string{"10.0.0.54", cDNS}, MAC: cMACB, Hostnames: []string{"claimant-b"}, OS: "Windows"},
	}
	var conflicts []store.IPConflict
	if withConflict {
		conflicts = []store.IPConflict{{IP: cDNS, MACs: []string{cMACA, cMACB}}}
	}
	facts := []store.NetFact{{Kind: "dns", Value: cDNS}}
	return BuildInventory(hosts, nil, nil, facts, conflicts, nil)
}

// A DNS server contested by two ordinary MACs is shown bare everywhere: the
// conflict line lists the claimants, so neither is credited with the role.
func TestContestedInfraIPShownBare(t *testing.T) {
	inv := contestedDNSInventory(true)
	summary, md, _ := renderAll(t, inv)
	if !strings.Contains(summary, "DNS servers: 10.0.0.53\n") {
		t.Errorf("summary names a claimant:\n%s", summary)
	}
	for _, out := range []string{summary, md} {
		if strings.Contains(out, "claimant-a)") || strings.Contains(out, "claimant-b)") ||
			strings.Contains(out, "10.0.0.53 (") {
			t.Errorf("a claimant names the contested IP:\n%s", out)
		}
	}
	prio := priorityTargets(inv)
	if len(prio) == 0 {
		t.Fatal("no priority targets")
	}
	for _, p := range prio {
		if strings.HasPrefix(p, cDNS) && !strings.HasPrefix(p, cDNS+" — ") {
			t.Errorf("priority target names a claimant: %q", p)
		}
	}
}

// Without a conflict the owner still names its IP (behaviour unchanged).
func TestUncontestedInfraIPStillNamed(t *testing.T) {
	inv := contestedDNSInventory(false)
	summary, _, _ := renderAll(t, inv)
	if !strings.Contains(summary, "DNS servers: 10.0.0.53 (claimant-a, Linux)\n") {
		t.Errorf("owner no longer names its IP:\n%s", summary)
	}
}

// A gateway contested by a VRRP virtual MAC and a rogue MAC is named after the
// virtual MAC's host, never after the rogue.
func TestContestedGatewayNamedAfterVirtualMACOnly(t *testing.T) {
	hosts := []model.Host{
		{IP: spoofGW, MAC: cVMAC, Hostnames: []string{"vrrp-router"}, OS: "RouterOS"},
		{IP: spoofGW, MAC: cRogue, Hostnames: []string{"rogue-box"}, OS: "Linux"},
	}
	conflicts := []store.IPConflict{{IP: spoofGW, MACs: []string{cRogue, cVMAC}}}
	inv := BuildInventory(hosts, nil, nil, gwFacts(), conflicts, nil)
	summary, md, _ := renderAll(t, inv)
	for name, out := range map[string]string{"summary": summary, "markdown": md} {
		if !strings.Contains(out, "10.0.0.1 (vrrp-router, RouterOS)") {
			t.Errorf("%s: gateway not named after the virtual MAC host:\n%s", name, out)
		}
		if strings.Contains(out, "rogue-box)") {
			t.Errorf("%s: gateway named after the rogue:\n%s", name, out)
		}
	}
}

// No claimant's host node carries the infrastructure role because of a
// contested IP: the address has its own node.
func TestContestedInfraIPNotInfraOnClaimantNodes(t *testing.T) {
	g := BuildGraph(contestedDNSInventory(true))
	var hosts int
	for _, n := range g.Nodes {
		if n.Type != "host" {
			continue
		}
		hosts++
		if infra := n.Attr["infra"]; strings.Contains(infra, "dns") {
			t.Errorf("host node %s carries infra %q", n.ID, infra)
		}
	}
	if hosts != 2 {
		t.Fatalf("host nodes = %d, want 2", hosts)
	}
}

// The vMAC host keeps the gateway role, the rogue claimant gets none.
func TestContestedGatewayGraphRoleOnVirtualMACHostOnly(t *testing.T) {
	hosts := []model.Host{
		{IP: spoofGW, MAC: cVMAC, Hostnames: []string{"vrrp-router"}},
		{IP: spoofGW, MAC: cRogue, Hostnames: []string{"rogue-box"}},
	}
	conflicts := []store.IPConflict{{IP: spoofGW, MACs: []string{cRogue, cVMAC}}}
	g := BuildGraph(BuildInventory(hosts, nil, nil, gwFacts(), conflicts, nil))
	for _, n := range g.Nodes {
		if n.Type != "host" {
			continue
		}
		infra := n.Attr["infra"]
		switch n.Attr["mac"] {
		case cVMAC:
			if infra != "gateway" {
				t.Errorf("vMAC host infra = %q, want gateway", infra)
			}
		case cRogue:
			if infra != "" {
				t.Errorf("rogue host infra = %q, want none", infra)
			}
		}
	}
}

// A host whose primary IP is contested (a benign sequential reuse) keeps its
// queried edge: conflicts affect the infra role, not who asked for a name.
func TestContestedPrimaryIPKeepsQueriedEdge(t *testing.T) {
	inv := Inventory{
		Hosts:         []model.Host{{IP: "10.0.0.20", MAC: cMACA}},
		QueriedUnseen: []UnseenName{{Name: "files", Queriers: []string{"10.0.0.20"}}},
		Conflicts:     []store.IPConflict{{IP: "10.0.0.20", MACs: []string{cMACA, cMACB}, Sequential: true}},
	}
	g := BuildGraph(inv)
	want := Edge{Source: "host:10.0.0.20|" + cMACA, Target: "name:files", Type: "queried"}
	for _, e := range g.Edges {
		if e.Source == want.Source && e.Target == want.Target && e.Type == want.Type {
			return
		}
	}
	t.Errorf("edge %+v missing in %+v", want, g.Edges)
}
