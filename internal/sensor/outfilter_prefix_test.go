package sensor

import (
	"reflect"
	"testing"

	"silmap/internal/store"
)

// TestFilterReportIPv6Prefixes: an "ipv6-prefix" fact stays only when it lies
// wholly inside the ROE scope, like a route; an out-of-scope one, a supernet of
// the scope whose base address is in scope ("2001:db8::/32" against
// 2001:db8::/48: an address check alone would keep it) and one that does not
// parse are taken out and counted under "prefix", the key the capture-time
// filter uses.
func TestFilterReportIPv6Prefixes(t *testing.T) {
	r := loadROEWithCIDRs(t, `["10.0.0.0/24","2001:db8::/48"]`)
	facts := []store.NetFact{
		{Kind: "ipv6-prefix", Value: "2001:db8:0:1::/64"},
		{Kind: "ipv6-prefix", Value: "2001:db8:2::/64"},
		{Kind: "ipv6-prefix", Value: "2001:db8::/32"},
		{Kind: "ipv6-prefix", Value: "junk"},
		{Kind: "route", Value: "10.0.0.0/25"},
	}
	out, removed := FilterReport(r, ReportData{Facts: facts})
	want := []store.NetFact{{Kind: "ipv6-prefix", Value: "2001:db8:0:1::/64"}, {Kind: "route", Value: "10.0.0.0/25"}}
	if !reflect.DeepEqual(out.Facts, want) {
		t.Errorf("facts = %v, want %v", out.Facts, want)
	}
	if removed["prefix"] != 3 || removed["fact"] != 0 || removed["route"] != 0 {
		t.Errorf("removed = %v, want prefix 3 only", removed)
	}
}
