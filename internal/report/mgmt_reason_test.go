package report

import (
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

// TestMgmtReason checks a management IP is labelled as a phone's only when
// every host it can be tied to is a phone, and as plain otherwise.
func TestMgmtReason(t *testing.T) {
	phone := model.Host{IP: "10.0.0.50", MAC: "aa:aa:aa:aa:aa:50", Role: "phone", Hostnames: []string{"SEP001122"}}
	sw := model.Host{IP: "10.0.0.2", MAC: "aa:aa:aa:aa:aa:02", Role: "network-device", Hostnames: []string{"sw1"}}
	hosts := []model.Host{phone, sw}
	tests := []struct {
		name string
		m    MgmtAddr
		inv  Inventory
		want string
	}{
		{"name matches phone, case-insensitive", MgmtAddr{IP: "10.0.9.9", Device: "sep001122"}, Inventory{Hosts: hosts}, mgmtReasonPhone},
		{"merged device names match phone", MgmtAddr{IP: "10.0.9.9", Device: "a, SEP001122"}, Inventory{Hosts: hosts}, mgmtReasonPhone},
		{"name matches network device", MgmtAddr{IP: "10.0.9.9", Device: "sw1"}, Inventory{Hosts: hosts}, mgmtReasonPlain},
		{"name shared by phone and switch", MgmtAddr{IP: "10.0.9.9", Device: "dup"}, Inventory{Hosts: []model.Host{
			{Role: "phone", Hostnames: []string{"dup"}}, {Role: "network-device", Hostnames: []string{"dup"}}}}, mgmtReasonPlain},
		{"empty device, no IP match", MgmtAddr{IP: "10.0.9.9"}, Inventory{Hosts: hosts}, mgmtReasonPlain},
		{"IP match only, phone", MgmtAddr{IP: "10.0.0.50"}, Inventory{Hosts: hosts}, mgmtReasonPhone},
		{"other IP match, phone", MgmtAddr{IP: "10.0.1.1"}, Inventory{Hosts: []model.Host{
			{IP: "10.0.0.50", IPs: []string{"10.0.0.50", "10.0.1.1"}, MAC: "aa:aa:aa:aa:aa:50", Role: "phone"}}}, mgmtReasonPhone},
		// A phone claiming the switch's management IP (contested) must not
		// drag it down to the phone label.
		{"contested IP claimed by a phone", MgmtAddr{IP: "10.0.0.2", Device: "sw1"}, Inventory{
			Hosts: []model.Host{
				{IP: "10.0.0.2", MAC: "aa:aa:aa:aa:aa:50", Role: "phone"},
				{IP: "10.0.0.3", MAC: "aa:aa:aa:aa:aa:03", Role: "network-device", Hostnames: []string{"other"}},
			},
			Conflicts: []store.IPConflict{{IP: "10.0.0.2", MACs: []string{"aa:aa:aa:aa:aa:50", "aa:aa:aa:aa:aa:02"}}},
		}, mgmtReasonPlain},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			barred, mayName := suspectGateways(tc.inv), contestedNamer(tc.inv.Conflicts)
			names := func(mac, ip string) bool { return !barred[mac][ip] && mayName(mac, ip) }
			if got := mgmtReason(tc.m, tc.inv.Hosts, names); got != tc.want {
				t.Errorf("mgmtReason = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestPriorityTargetsPhoneMgmtOrder checks a phone's management IP is
// relabelled, still listed, and ranked after a switch's management IP.
func TestPriorityTargetsPhoneMgmtOrder(t *testing.T) {
	inv := Inventory{
		Hosts: []model.Host{
			{IP: "10.0.0.2", MAC: "aa:aa:aa:aa:aa:02", Role: "network-device", Hostnames: []string{"sw1"}},
			{IP: "10.0.0.50", MAC: "aa:aa:aa:aa:aa:50", Role: "phone", Hostnames: []string{"SEP001122"}},
		},
		// The phone is listed first on purpose: ordering must not follow input.
		MgmtIPs: []MgmtAddr{
			{IP: "10.0.9.50", Device: "SEP001122"},
			{IP: "10.0.9.2", Device: "sw1"},
		},
	}
	lines := priorityTargets(inv)
	sw, ph := -1, -1
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, "10.0.9.2"):
			sw = i
			if !strings.HasSuffix(l, " — management IP") {
				t.Errorf("switch line = %q, want plain management IP", l)
			}
		case strings.HasPrefix(l, "10.0.9.50"):
			ph = i
			if !strings.HasSuffix(l, " — phone management IP") {
				t.Errorf("phone line = %q, want phone management IP", l)
			}
		}
	}
	if sw < 0 || ph < 0 || sw > ph {
		t.Errorf("order: switch at %d, phone at %d, want switch first and both present: %q", sw, ph, lines)
	}
}
