package report

import (
	"slices"
	"strings"
	"testing"

	"silmap/internal/model"
)

// The weak-auth entry names one address of a router with several.
func TestWeakAuthListsOtherIPv4(t *testing.T) {
	const svc = "ospf-area-0.0.0.20/auth-none"
	hosts := []model.Host{{
		IP: "10.0.10.1", MAC: "a", Services: []string{svc},
		IPs: []string{"10.0.10.1", "10.0.30.1", "10.0.20.1", "fe80::1"},
	}}
	inv := BuildInventory(hosts, nil, nil, nil, nil, nil)
	if got := inv.WeakRoutingAuth; len(got) != 1 || !slices.Equal(got[0].OtherIPs, []string{"10.0.20.1", "10.0.30.1"}) {
		t.Fatalf("weak auth = %+v", got)
	}
	var sum, md strings.Builder
	Summary(&sum, inv)
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if want := "10.0.10.1 (also 10.0.20.1, 10.0.30.1) " + svc; !strings.Contains(sum.String(), want) {
		t.Errorf("summary lacks %q:\n%s", want, sum.String())
	}
	if want := "- `10.0.10.1` (also `10.0.20.1`, `10.0.30.1`) `" + svc + "`"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown lacks %q:\n%s", want, md.String())
	}
	if want := "10.0.10.1 (also 10.0.20.1, 10.0.30.1) — weak routing auth (ospf)"; !strings.Contains(md.String(), want) {
		t.Errorf("priority targets lack %q:\n%s", want, md.String())
	}
	one := BuildInventory([]model.Host{{IP: "10.0.10.1", MAC: "a", Services: []string{svc}, IPs: []string{"10.0.10.1", "fe80::1"}}}, nil, nil, nil, nil, nil)
	var b strings.Builder
	if err := JSON(&b, one); err != nil {
		t.Fatal(err)
	}
	Summary(&b, one)
	if strings.Contains(b.String(), "other_ips") || strings.Contains(b.String(), "(also") {
		t.Errorf("one IPv4 address must change nothing:\n%s", b.String())
	}
}
