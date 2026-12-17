package demo

import (
	"testing"
	"time"

	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
)

// TestMLDSeedsParse: the MLD frames the end-to-end fuzz test is seeded with
// are ones the MLD parser accepts, with the labels they are meant to show.
func TestMLDSeedsParse(t *testing.T) {
	parse := func(data []byte) (service, summary, ip string) {
		ev, ok := protocols.MLD{}.Parse(sensor.Frame{Iface: "eth0", Time: time.Unix(0, 0), Data: data})
		if !ok {
			t.Fatal("seed frame rejected by the MLD parser")
		}
		return ev.Service, ev.Summary, ev.SrcIP
	}
	if svc, sum, ip := parse(IPv6MLDQuery()); svc != "mld-querier" || sum != "mldv1 query" || ip != "fe80::1" {
		t.Errorf("query seed: %q %q %q", svc, sum, ip)
	}
	if svc, sum, ip := parse(IPv6MLDReport("ff02::1:ff00:2", "ff02::fb", "ff02::1:3")); svc != "mld-joined-llmnr+mdns" || sum != "mldv2 report" || ip != "fe80::2" {
		t.Errorf("report seed: %q %q %q", svc, sum, ip)
	}
}
