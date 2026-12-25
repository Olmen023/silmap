package report

import (
	"slices"
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

// The Markdown report is also written after an -active-arp sweep, so it must
// not claim that nothing was transmitted.
func TestMarkdownDoesNotClaimItWasPassiveOnly(t *testing.T) {
	inv := BuildInventory([]model.Host{{IP: "10.0.0.2", MAC: "aa:aa:aa:aa:aa:02"}}, nil,
		[]string{"10.0.0.9"}, nil, nil, nil)
	var b strings.Builder
	if err := Markdown(&b, inv); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "without transmitting") {
		t.Errorf("Markdown claims it observed without transmitting:\n%s", out)
	}
	for _, want := range []string{"1 host(s) observed.", "## Silent hosts", "`10.0.0.9`"} {
		if !strings.Contains(out, want) {
			t.Errorf("Markdown lacks %q:\n%s", want, out)
		}
	}
}

// A management address a switch advertised over CDP/LLDP did announce itself,
// like a DHCP server: it is listed under Infrastructure, not as a silent host.
// Any other ARP-requested address stays silent.
func TestMgmtIPIsNotSilent(t *testing.T) {
	facts := []store.NetFact{
		{Kind: "mgmt-ip", Value: "10.0.0.2 (sw1)"},
		{Kind: "mgmt-ip", Value: "10.0.0.4"},
	}
	inv := BuildInventory(nil, nil, []string{"10.0.0.2", "10.0.0.3", "10.0.0.4"}, facts, nil, nil)
	if !slices.Equal(inv.SilentHosts, []string{"10.0.0.3"}) {
		t.Errorf("silent = %v, want only 10.0.0.3", inv.SilentHosts)
	}
	if len(inv.MgmtIPs) != 2 {
		t.Errorf("MgmtIPs = %+v, want both kept under Infrastructure", inv.MgmtIPs)
	}
}
