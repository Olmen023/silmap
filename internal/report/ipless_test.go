package report

import (
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

const iplessMAC = "02:00:00:00:00:10"

func TestIPlessNetworkDeviceShowsMAC(t *testing.T) {
	hosts := []model.Host{
		{MAC: iplessMAC, Hostnames: []string{"core-sw"}, Role: "network-device"},
		{IP: "10.0.0.2", MAC: "02:00:00:00:00:02", Role: "network-device"},
	}
	var b strings.Builder
	Summary(&b, BuildInventory(hosts, nil, nil, nil, nil, nil))
	if !strings.Contains(b.String(), "Network devices: "+iplessMAC+" core-sw, 10.0.0.2") {
		t.Errorf("summary:\n%s", b.String())
	}
	if strings.Contains(b.String(), "Network devices: ,") {
		t.Errorf("empty label in summary:\n%s", b.String())
	}
}

func TestIPlessDTPPortOneEntryBothReasons(t *testing.T) {
	hosts := []model.Host{{
		MAC: iplessMAC, Hostnames: []string{"core-sw"}, Role: "network-device",
		Services: []string{"dtp-desirable/access"},
	}}
	inv := BuildInventory(hosts, nil, nil, nil, nil, nil)
	pt := priorityTargets(inv)
	want := "`" + iplessMAC + "` (no IP) core-sw — network device, dtp desirable (VLAN hopping)"
	if len(pt) != 1 || pt[0] != want {
		t.Fatalf("priority targets = %q, want [%q]", pt, want)
	}
}

// An IP-less entry is never merged into the entry of a management IP.
func TestIPlessNotMergedIntoMgmtIP(t *testing.T) {
	hosts := []model.Host{{MAC: iplessMAC, Hostnames: []string{"core-sw"}, Role: "network-device"}}
	facts := []store.NetFact{{Kind: "mgmt-ip", Value: coreMgmtFact("192.0.2.7", "core-sw")}}
	pt := priorityTargets(BuildInventory(hosts, nil, nil, facts, nil, nil))
	if len(pt) != 2 {
		t.Fatalf("priority targets = %q, want two separate entries", pt)
	}
	if !strings.Contains(pt[0], "(no IP)") || strings.Contains(pt[0], "management IP") ||
		!strings.HasPrefix(pt[1], "192.0.2.7") || strings.Contains(pt[1], "network device") {
		t.Errorf("entries merged or mislabeled: %q", pt)
	}
}
