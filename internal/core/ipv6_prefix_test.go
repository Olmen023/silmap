package core

import (
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// TestCorrelatorIPv6PrefixFact checks the IPv6 prefixes an NDP Router
// Advertisement carries are projected into network-wide "ipv6-prefix" facts,
// each value cleaned of control characters first.
func TestCorrelatorIPv6PrefixFact(t *testing.T) {
	st := store.NewMemory()
	c := New(st)
	ch := make(chan model.Event, 1)
	ch <- model.Event{Protocol: model.ProtoNDP, Iface: "eth0", SrcIP: "fe80::1", SrcMAC: "02:00:00:00:00:01",
		Prefixes: []string{"2001:db8:1::/64", "2001:db8:2::/64\r\n"}, Timestamp: time.Now()}
	close(ch)
	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range st.NetFacts() {
		if f.Kind == "ipv6-prefix" {
			got[f.Value] = true
		}
	}
	if len(got) != 2 || !got["2001:db8:1::/64"] || !got["2001:db8:2::/64"] {
		t.Errorf("ipv6-prefix facts = %v, want both prefixes, control characters stripped", got)
	}
}
