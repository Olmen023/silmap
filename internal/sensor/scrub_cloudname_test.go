package sensor

import (
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

// TestScrubCloudName: an out-of-scope address in a cloud default host name
// ("ip-192-168-5-9") is redacted; an in-scope one and look-alikes are kept.
// The scope is 10.0.0.0/24.
func TestScrubCloudName(t *testing.T) {
	s := &Sensor{roe: loadTestROE(t)}
	for in, want := range map[string]string{
		"ip-192-168-5-9": outOfScope,
		"IP-192-168-5-9": outOfScope,
		"ip-192-168-5-9.eu-west-1.compute.internal":   outOfScope + ".eu-west-1.compute.internal",
		"host ip-8-8-8-8, ip-10-0-0-5 and IP-1-2-3-4": "host " + outOfScope + ", ip-10-0-0-5 and " + outOfScope,
		"(ip-255-255-255-255)":                        "(" + outOfScope + ")",
		"_ip-1-2-3-4_":                                "_" + outOfScope + "_",
		"ip-1-2-3-4-web":                              outOfScope + "-web",
		"ip-1-2-3-4-":                                 outOfScope + "-",
		"ip-192-168-5-9:80":                           outOfScope + ":80",
		"ip-１９２-１６８-５-９":                              outOfScope,
		"gw ip-١٩٢-١٦٨-٥-٩":                           "gw " + outOfScope,
		// The last octet may start a dotted address: none of it stays.
		"ip-1-2-3-192.168.5.9":              outOfScope,
		"ip-1-2-3-192.168.5.9:80":           outOfScope + ":80",
		"ip-1-2-3-192.168.5.9.com":          outOfScope + ".com",
		"ip-1-2-3-192.168.5.9.corp.example": outOfScope + ".corp.example",
		"ip-1-2-3-192.168.005.009":          outOfScope,
		"ip-1-2-3-10.0.0.5":                 outOfScope + ".0.0.5", // in scope: nothing to hide
		// An accent belongs to the letter under it, whatever else is redacted.
		"cafe\u0301ip-1-2-3-4 8.8.8.8": "cafe\u0301ip-1-2-3-4 " + outOfScope,
		"x \u0301ip-1-2-3-4":           "x \u0301" + outOfScope,
	} {
		ev := model.Event{Protocol: model.ProtoDHCP, Device: in, Summary: in}
		s.scopeFacts(&ev)
		if ev.Device != nameOf(want) || ev.Summary != want {
			t.Errorf("%q: device %q, summary %q, want %q", in, ev.Device, ev.Summary, want)
		}
	}
	for _, keep := range []string{
		"ip-10-0-0-5", "IP-10-0-0-5.eu-west-1.compute.internal", "ip-１０-０-０-５",
		"vip-1-2-3-4", "zip-1-2-3-4", "a-ip-1-2-3-4", "2ip-1-2-3-4", "éip-1-2-3-4", "e\u0301ip-1-2-3-4",
		"ip-1-2-3-4-5", "ip-300-1-2-3", "ip-1-2-3-256", "ip-01-2-3-4", "ip-1-2-3-04", "ip-1-2-3",
		"ip-1-2-3-4b", "ip-1-2-3-4é", "ip-1-2--3-4", "ip 1-2-3-4", "ip-1.2-3-4",
		"sw-10-20-30-40", "rack-1-2-3-4", "2024-12-23-10",
	} {
		ev := model.Event{Protocol: model.ProtoDHCP, Hostname: keep, Device: keep, Summary: keep}
		s.scopeFacts(&ev)
		if ev.Hostname != keep || ev.Device != keep || ev.Summary != keep {
			t.Errorf("%q not kept: hostname %q, device %q, summary %q", keep, ev.Hostname, ev.Device, ev.Summary)
		}
	}
}

// nameOf is what a name field holds for a text scrubbed to v: nothing when the
// label is all there is.
func nameOf(v string) string {
	if v == outOfScope {
		return ""
	}
	return v
}

// TestScrubCloudNamePaths: every text path applies the rule and counts it, at
// capture and when a stored inventory is filtered again.
func TestScrubCloudNamePaths(t *testing.T) {
	const name = "ip-192-168-5-9"
	s := &Sensor{roe: loadTestROE(t)}
	ev := model.Event{Protocol: model.ProtoDHCP, Hostname: name, Query: name, Domain: name, NetDomain: name,
		Device: "d " + name, OSHint: "o " + name, VTPDomain: "v " + name, Service: name + "<20>", Summary: "s " + name}
	s.scopeFacts(&ev)
	if ev.Hostname != "" || ev.Query != "" || ev.Domain != "" || ev.NetDomain != "" {
		t.Errorf("names kept: %q %q %q %q", ev.Hostname, ev.Query, ev.Domain, ev.NetDomain)
	}
	if ev.Device != "d "+outOfScope || ev.OSHint != "o "+outOfScope || ev.VTPDomain != "v "+outOfScope ||
		ev.Service != outOfScope+"<20>" || ev.Summary != "s "+outOfScope {
		t.Errorf("texts: %q %q %q %q %q", ev.Device, ev.OSHint, ev.VTPDomain, ev.Service, ev.Summary)
	}
	for _, f := range []string{"hostname", "query", "domain", "net-domain", "device", "os-hint", "vtp-domain", "service", "summary"} {
		if s.removed[f] != 1 {
			t.Errorf("removed[%q] = %d, want 1", f, s.removed[f])
		}
	}

	out, removed := FilterReport(s.roe, ReportData{
		Hosts: []model.Host{{MAC: "aa:bb:cc:00:00:01", IP: "10.0.0.5", Hostnames: []string{name, "ip-10-0-0-5"},
			Services: []string{name + "<20>"}, Device: "d " + name}},
		Queriers: map[string][]string{name: {"10.0.0.5"}},
		Facts:    []store.NetFact{{Kind: "stp-root", Value: "root " + name}},
	})
	h := out.Hosts[0]
	if len(h.Hostnames) != 1 || h.Hostnames[0] != "ip-10-0-0-5" || h.Device != "d "+outOfScope ||
		len(h.Services) != 1 || h.Services[0] != outOfScope+"<20>" {
		t.Errorf("host = %+v", h)
	}
	if len(out.Queriers) != 0 || len(out.Facts) != 1 || out.Facts[0].Value != "root "+outOfScope {
		t.Errorf("queriers %v, facts %v", out.Queriers, out.Facts)
	}
	for _, f := range []string{"hostname", "device", "query", "stp-root"} {
		if removed[f] == 0 {
			t.Errorf("report filter did not count %q: %v", f, removed)
		}
	}
}
