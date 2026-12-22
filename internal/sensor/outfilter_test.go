package sensor

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

// TestFilterReportHosts: a host is dropped for an out-of-scope or unparseable
// IP, for ANY out-of-scope IP among its IPs (what it learnt there cannot be
// told from the rest) and for an unauthorised interface; a kept host has every
// text scrubbed with the ingest rules; a MAC-only host is kept.
func TestFilterReportHosts(t *testing.T) {
	r := loadTestROE(t) // 10.0.0.0/24, eth0
	in := ReportData{Hosts: []model.Host{
		{IP: "192.168.9.9", IPs: []string{"192.168.9.9"}, MAC: "aa:aa:aa:aa:aa:01", Hostnames: []string{"gone"}},
		{IP: "not-an-ip", MAC: "aa:aa:aa:aa:aa:02"},
		{IP: "", IPs: []string{"8.8.8.8"}, MAC: "aa:aa:aa:aa:aa:03"},
		// One MAC at an in-scope and an out-of-scope IP: whole host goes.
		{IP: "10.0.0.7", IPs: []string{"10.0.0.7", "192.168.9.9"}, MAC: "aa:aa:aa:aa:aa:06", Hostnames: []string{"two-faced"}},
		// An unauthorised interface.
		{IP: "10.0.0.8", IPs: []string{"10.0.0.8"}, MAC: "aa:aa:aa:aa:aa:07", Iface: "eth9", Hostnames: []string{"wrong-nic"}},
		{
			IP: "10.0.0.5", IPs: []string{"10.0.0.5", "10.0.0.6"}, MAC: "aa:aa:aa:aa:aa:04", Iface: "eth0",
			Hostnames: []string{"srv-192.168.9.9", "3232235777", "ok", "ok-8.8.8.8", "ok-1.1.1.1"},
			Services:  []string{"_http._tcp", "3232235777<20>", "ospf-area-0.0.0.0/auth-none", "svc 8.8.8.8"},
			Domain:    "corp 1.2.3.4", Role: "dc 9.9.9.9", Device: "Mac 5.6.7.8", OS: "Linux 6.6.6.6",
			OSSignals: []string{"ttl:64", "dhcp:8.8.8.8", "dhcp:udhcp 1.2.3.4"},
			Sources:   []string{"arp", "dhcp", "ospf"},
		},
		// The OSPF area exception needs the "ospf" source.
		{IP: "10.0.0.9", MAC: "aa:aa:aa:aa:aa:08", Sources: []string{"mdns"}, Services: []string{"ospf-area-8.8.8.8/auth-none"}},
		{IP: "", MAC: "aa:aa:aa:aa:aa:05", Hostnames: []string{"mac-only 4.4.4.4"}},
	}}
	out, removed := FilterReport(r, in)

	if len(out.Hosts) != 3 || out.Hosts[0].IP != "10.0.0.5" || out.Hosts[1].IP != "10.0.0.9" || out.Hosts[2].MAC != "aa:aa:aa:aa:aa:05" {
		t.Fatalf("hosts = %+v, want 10.0.0.5, 10.0.0.9 and the MAC-only host", out.Hosts)
	}
	h := out.Hosts[0]
	if want := []string{"10.0.0.5", "10.0.0.6"}; !reflect.DeepEqual(h.IPs, want) {
		t.Errorf("IPs = %v, want %v", h.IPs, want)
	}
	if want := []string{"srv-[out of scope]", "ok", "ok-[out of scope]"}; !reflect.DeepEqual(h.Hostnames, want) {
		// "3232235777" (inet_aton for 192.168.1.1) is dropped; the two
		// out-of-scope suffixes collapse into one "ok-[out of scope]".
		t.Errorf("hostnames = %v, want %v", h.Hostnames, want)
	}
	if want := []string{"_http._tcp", "[out of scope]<20>", "ospf-area-0.0.0.0/auth-none", "svc [out of scope]"}; !reflect.DeepEqual(h.Services, want) {
		t.Errorf("services = %v, want %v (the OSPF area stays on a host OSPF saw)", h.Services, want)
	}
	if got := out.Hosts[1].Services; len(got) != 1 || strings.Contains(got[0], "8.8.8.8") {
		t.Errorf("services without the ospf source = %v, want the address redacted", got)
	}
	if want := []string{"ttl:64", "dhcp:udhcp [out of scope]"}; !reflect.DeepEqual(h.OSSignals, want) {
		t.Errorf("os signals = %v, want %v", h.OSSignals, want)
	}
	for name, v := range map[string]string{"domain": h.Domain, "role": h.Role, "device": h.Device, "os": h.OS} {
		if !strings.Contains(v, "[out of scope]") || strings.ContainsAny(v, "123456789") {
			t.Errorf("%s = %q, want the address redacted", name, v)
		}
	}
	if m := out.Hosts[2]; len(m.Hostnames) != 1 || strings.Contains(m.Hostnames[0], "4.4.4.4") {
		t.Errorf("MAC-only host text not scrubbed: %v", m.Hostnames)
	}
	for k, min := range map[string]uint64{"host": 5, "host-ip": 4, "hostname": 3, "service": 3, "domain": 1, "role": 1, "device": 1, "os": 1, "os-signal": 2} {
		if removed[k] < min {
			t.Errorf("removed[%q] = %d, want at least %d (%v)", k, removed[k], min, removed)
		}
	}
	// The input was not modified.
	if len(in.Hosts[5].IPs) != 2 || in.Hosts[5].Hostnames[0] != "srv-192.168.9.9" {
		t.Errorf("FilterReport modified its input: %+v", in.Hosts[5])
	}
}

// TestFilterReportHostAtIPCap: a host whose IP list is full is kept, with its
// data and its in-scope addresses: the store refuses a new address of a full
// host together with everything its event carried, so the data of the host all
// comes from addresses it records, which the scope check covers.
func TestFilterReportHostAtIPCap(t *testing.T) {
	var ips []string
	for i := 1; i <= store.MaxPerHost; i++ {
		ips = append(ips, "10.0.0."+strconv.Itoa(i))
	}
	full := model.Host{IP: ips[0], IPs: ips, MAC: "aa:aa:aa:aa:aa:09", Hostnames: []string{"busy"}, Services: []string{"ssh"}}
	under := model.Host{IP: ips[0], IPs: ips[:store.MaxPerHost-1], MAC: "aa:aa:aa:aa:aa:0a"}
	out, removed := FilterReport(loadTestROE(t), ReportData{Hosts: []model.Host{full, under}})
	if len(out.Hosts) != 2 || removed["host"] != 0 {
		t.Fatalf("hosts = %+v, removed %v; want both kept", out.Hosts, removed)
	}
	if got := out.Hosts[0]; got.MAC != full.MAC || len(got.IPs) != store.MaxPerHost ||
		!reflect.DeepEqual(got.Hostnames, []string{"busy"}) || !reflect.DeepEqual(got.Services, []string{"ssh"}) {
		t.Errorf("full host = %+v, want it whole", got)
	}
}

// TestFilterReportLegacyHostAtIPCap: for hosts read from a database written
// before the store refused a full host's new address whole, a full IP list may
// have dropped an out-of-scope address whose data the host kept: such a host
// is dropped, counted, while one under the cap is kept.
func TestFilterReportLegacyHostAtIPCap(t *testing.T) {
	var ips []string
	for i := 1; i <= store.MaxPerHost; i++ {
		ips = append(ips, "10.0.0."+strconv.Itoa(i))
	}
	full := model.Host{IP: ips[0], IPs: ips, MAC: "aa:aa:aa:aa:aa:09", Hostnames: []string{"busy"}}
	under := model.Host{IP: ips[0], IPs: ips[:store.MaxPerHost-1], MAC: "aa:aa:aa:aa:aa:0a"}
	out, removed := FilterReport(loadTestROE(t), ReportData{Hosts: []model.Host{full, under}, LegacyHostIPs: true})
	if len(out.Hosts) != 1 || out.Hosts[0].MAC != under.MAC || removed["host"] != 1 {
		t.Errorf("hosts = %+v, removed %v; want only the host under the cap kept", out.Hosts, removed)
	}
}

// TestFilterReportWantedIPsAndConflicts: wanted IPs and conflict IPs.
func TestFilterReportWantedIPsAndConflicts(t *testing.T) {
	r := loadTestROE(t)
	out, removed := FilterReport(r, ReportData{
		WantedIPs: []string{"10.0.0.77", "172.16.5.5", "x"},
		Conflicts: []store.IPConflict{{IP: "10.0.0.9", MACs: []string{"a", "b"}}, {IP: "192.168.9.9", MACs: []string{"c", "d"}}},
	})
	if !reflect.DeepEqual(out.WantedIPs, []string{"10.0.0.77"}) {
		t.Errorf("wanted IPs = %v", out.WantedIPs)
	}
	if len(out.Conflicts) != 1 || out.Conflicts[0].IP != "10.0.0.9" {
		t.Errorf("conflicts = %+v", out.Conflicts)
	}
	if removed["wanted-ip"] != 2 || removed["conflict"] != 1 {
		t.Errorf("removed = %v", removed)
	}
}

// TestFilterReportARPRequests: a pair is kept only when its target and, if it
// has one, its requester IP are in scope; a removed pair counts once.
func TestFilterReportARPRequests(t *testing.T) {
	r := loadTestROE(t)
	in := ReportData{ARPRequests: []store.ARPRequest{
		{MAC: "02:00:00:00:00:01", IP: "10.0.0.5", Target: "10.0.0.6"},
		{MAC: "02:00:00:00:00:02", IP: "", Target: "10.0.0.6"},
		{MAC: "02:00:00:00:00:03", IP: "192.168.9.9", Target: "10.0.0.6"},
		{MAC: "02:00:00:00:00:04", IP: "10.0.0.5", Target: "192.168.9.9"},
		{MAC: "02:00:00:00:00:05", IP: "192.168.9.9", Target: "172.16.5.5"},
		{MAC: "02:00:00:00:00:06", IP: "10.0.0.5", Target: ""},
		{MAC: "02:00:00:00:00:07", IP: "junk", Target: "10.0.0.6"},
	}}
	out, removed := FilterReport(r, in)
	// A requester that may not be shown leaves its in-scope target without one:
	// somebody else did ask for it, which the sweep finding must know.
	want := append([]store.ARPRequest(nil), in.ARPRequests[:2]...)
	want = append(want, store.ARPRequest{Target: "10.0.0.6"}, store.ARPRequest{Target: "10.0.0.6"})
	if !reflect.DeepEqual(out.ARPRequests, want) {
		t.Errorf("ARP requests = %+v, want %+v", out.ARPRequests, want)
	}
	if removed["arp-request"] != 5 {
		t.Errorf("removed = %v, want arp-request 5", removed)
	}

	// A host the filter drops whole must not come back as a requester.
	in = ReportData{
		Hosts:       []model.Host{{MAC: "02:00:00:00:00:01", IP: "10.0.0.5", IPs: []string{"10.0.0.5", "192.168.9.9"}}},
		ARPRequests: []store.ARPRequest{{MAC: "02:00:00:00:00:01", IP: "10.0.0.5", Target: "10.0.0.6"}},
	}
	out, _ = FilterReport(r, in)
	if want := []store.ARPRequest{{Target: "10.0.0.6"}}; len(out.Hosts) != 0 || !reflect.DeepEqual(out.ARPRequests, want) {
		t.Errorf("dropped host: hosts %+v, requests %+v, want none and %+v", out.Hosts, out.ARPRequests, want)
	}
}

// TestFilterReportWantedNames: out-of-scope queriers leave the list; a name
// whose queriers were all out of scope goes (its events would not have been
// kept); a name that is, or holds, an out-of-scope address is dropped or
// redacted; a name nobody is recorded as asking stays.
func TestFilterReportWantedNames(t *testing.T) {
	r := loadTestROE(t)
	out, removed := FilterReport(r, ReportData{Queriers: map[string][]string{
		"fileshare":                {"10.0.0.5", "192.168.9.9"},
		"secretsrv":                {"192.168.9.9"},
		"nobody":                   nil,
		"192.168.9.9":              {"10.0.0.5"},
		"3232235777":               {"10.0.0.5"},
		"host-8.8.8.8":             {"10.0.0.5"},
		"host-1.1.1.1":             {"10.0.0.6"},
		"9.9.168.192.in-addr.arpa": {"10.0.0.5"},
	}})
	want := map[string][]string{
		"fileshare":           {"10.0.0.5"},
		"nobody":              nil,
		"host-[out of scope]": {"10.0.0.5", "10.0.0.6"},
	}
	if !reflect.DeepEqual(out.Queriers, want) {
		t.Errorf("queriers = %v, want %v", out.Queriers, want)
	}
	if removed["querier"] != 2 || removed["query"] < 5 {
		t.Errorf("removed = %v", removed)
	}
}

// TestFilterReportFacts: every kind of network fact.
func TestFilterReportFacts(t *testing.T) {
	r := loadTestROE(t)
	facts := []store.NetFact{
		{Kind: "gateway", Value: "10.0.0.1"}, {Kind: "gateway", Value: "192.168.9.1"},
		{Kind: "dns", Value: "10.0.0.2"}, {Kind: "dns", Value: "8.8.8.8"},
		{Kind: "dhcp-server", Value: "10.0.0.3"}, {Kind: "dhcp-server", Value: "172.16.0.1"},
		{Kind: "route", Value: "10.0.0.128/25"}, {Kind: "route", Value: "10.0.0.0/8"}, {Kind: "route", Value: "192.168.0.0/16"}, {Kind: "route", Value: "junk"},
		{Kind: "mgmt-ip", Value: "10.0.0.4 (core-sw)"}, {Kind: "mgmt-ip", Value: "10.0.0.5 (sw 8.8.4.4)"}, {Kind: "mgmt-ip", Value: "9.9.9.9 (edge)"}, {Kind: "mgmt-ip", Value: "10.0.0.4 (3232235777)"},
		{Kind: "domain", Value: "corp.example"}, {Kind: "domain", Value: "dom-5.5.5.5"}, {Kind: "domain", Value: "3232235777"},
		{Kind: "vtp-domain", Value: "LAB (revision 42, updater 10.0.0.3)"}, {Kind: "vtp-domain", Value: "LAB (revision 43, updater 6.6.6.6)"},
		{Kind: "vtp-domain", Value: "NET-7.7.7.7 (revision 1)"},
		{Kind: "stp-root", Value: "aa:bb:cc:dd:ee:ff (priority 4096)"}, {Kind: "stp-root", Value: "1.1.1.1"},
		{Kind: "vlan", Value: "10"}, {Kind: "vtp-vlan", Value: "20"},
		{Kind: "other", Value: "x 2.2.2.2"},
	}
	out, removed := FilterReport(r, ReportData{Facts: facts})
	var got []string
	for _, f := range out.Facts {
		got = append(got, f.Kind+"="+f.Value)
	}
	want := []string{
		"gateway=10.0.0.1", "dns=10.0.0.2", "dhcp-server=10.0.0.3", "route=10.0.0.128/25",
		"mgmt-ip=10.0.0.4 (core-sw)", "mgmt-ip=10.0.0.5 (sw [out of scope])", "mgmt-ip=10.0.0.4",
		"domain=corp.example", "domain=dom-[out of scope]",
		"vtp-domain=LAB (revision 42, updater 10.0.0.3)", "vtp-domain=LAB (revision 43)", "vtp-domain=NET-[out of scope] (revision 1)",
		"stp-root=aa:bb:cc:dd:ee:ff (priority 4096)",
		"vlan=10", "vtp-vlan=20", "other=x [out of scope]",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("facts =\n%q\nwant\n%q", got, want)
	}
	for k, n := range map[string]uint64{"gateway": 1, "dns": 1, "dhcp-server": 1, "route": 3, "mgmt-ip": 1, "vtp-updater": 1, "stp-root": 1, "fact": 1} {
		if removed[k] != n {
			t.Errorf("removed[%q] = %d, want %d (%v)", k, removed[k], n, removed)
		}
	}
	if removed["net-domain"] < 2 || removed["vtp-domain"] < 1 || removed["hostname"] < 2 {
		t.Errorf("text removals not counted: %v", removed)
	}
}

// TestFilterReportCleanDataUntouched: data wholly inside the ROE passes
// through unchanged and counts nothing.
func TestFilterReportCleanDataUntouched(t *testing.T) {
	r := loadTestROE(t)
	in := ReportData{
		Hosts:     []model.Host{{IP: "10.0.0.5", IPs: []string{"10.0.0.5"}, MAC: "aa:aa:aa:aa:aa:04", Hostnames: []string{"srv"}, Services: []string{"_http._tcp"}, OS: "Linux", OSSignals: []string{"ttl:64"}, Sources: []string{"arp"}}},
		Queriers:  map[string][]string{"fileshare": {"10.0.0.5"}},
		WantedIPs: []string{"10.0.0.77"},
		Facts:     []store.NetFact{{Kind: "gateway", Value: "10.0.0.1"}, {Kind: "route", Value: "10.0.0.0/24"}, {Kind: "vlan", Value: "5"}},
		Conflicts: []store.IPConflict{{IP: "10.0.0.9", MACs: []string{"a", "b"}}},
		ARPRequests: []store.ARPRequest{
			{MAC: "02:00:00:00:00:01", IP: "10.0.0.5", Target: "10.0.0.6"},
		},
	}
	out, removed := FilterReport(r, in)
	if len(removed) != 0 {
		t.Errorf("removed = %v, want none", removed)
	}
	if !reflect.DeepEqual(out, in) {
		t.Errorf("clean data changed:\n got %+v\nwant %+v", out, in)
	}
}
