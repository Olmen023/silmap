package sensor

import (
	"reflect"
	"testing"

	"silmap/internal/model"
)

// A host seen at an out-of-scope address is dropped whole under a narrower ROE
// (a reused -db). Its in-scope address and its names must leave the silent-host
// and queried-but-unseen inputs with it: the host did announce, so they are not
// "never announced" and a poisoning candidate.
func TestFilterReportDroppedHostLeavesSilentAndUnseen(t *testing.T) {
	r := loadTestROE(t) // 10.0.0.0/24, eth0
	in := ReportData{
		Hosts: []model.Host{
			{IP: "10.0.0.7", IPs: []string{"10.0.0.7", "192.168.9.9"}, MAC: "aa:aa:aa:aa:aa:06", Hostnames: []string{"two-faced", "Shared.corp.example"}},
			{IP: "10.0.0.8", IPs: []string{"10.0.0.8"}, MAC: "aa:aa:aa:aa:aa:07", Hostnames: []string{"shared"}},
		},
		WantedIPs: []string{"10.0.0.3", "10.0.0.7"},
		Queriers: map[string][]string{
			"two-faced": {"10.0.0.50"},
			"shared":    {"10.0.0.50"}, // a kept host holds it too
			"nobody":    {"10.0.0.50"}, // announced by no host at all
		},
	}
	out, removed := FilterReport(r, in)

	if want := []string{"10.0.0.3"}; !reflect.DeepEqual(out.WantedIPs, want) {
		t.Errorf("wanted IPs = %v, want %v (the dropped host's address goes)", out.WantedIPs, want)
	}
	if _, ok := out.Queriers["two-faced"]; ok {
		t.Errorf("queriers = %v, the dropped host's name must go", out.Queriers)
	}
	for _, name := range []string{"shared", "nobody"} {
		if _, ok := out.Queriers[name]; !ok {
			t.Errorf("queriers = %v, %q must stay", out.Queriers, name)
		}
	}
	if removed["wanted-ip"] != 1 || removed["query"] != 1 {
		t.Errorf("removed = %v, want wanted-ip=1 and query=1", removed)
	}
}

// A dropped host that looks like a name poisoner (four or more names others
// asked for) did not announce those names: its queries must stay, so wpad is
// still reported as queried but unseen.
func TestFilterReportDroppedPoisonerKeepsQueriers(t *testing.T) {
	r := loadTestROE(t) // 10.0.0.0/24, eth0
	in := ReportData{
		Hosts: []model.Host{
			{IP: "192.168.9.9", IPs: []string{"192.168.9.9"}, MAC: "aa:aa:aa:aa:aa:09", Hostnames: []string{"wpad", "fileserver", "printer", "backup"}},
		},
		Queriers: map[string][]string{
			"wpad":       {"10.0.0.50"},
			"fileserver": {"10.0.0.50"},
			"printer":    {"10.0.0.50"},
			"backup":     {"10.0.0.50"},
		},
	}
	out, _ := FilterReport(r, in)
	if _, ok := out.Queriers["wpad"]; !ok {
		t.Errorf("queriers = %v, wpad must stay", out.Queriers)
	}
}
