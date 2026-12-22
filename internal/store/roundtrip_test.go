package store

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"silmap/internal/model"
)

// roundTrip writes a full set of host facts and one net fact into s, then reads
// the projected host graph back. Run against both backends for parity.
func roundTrip(t *testing.T, s Store) {
	t.Helper()
	now := time.Now()
	id, err := s.UpsertHost("10.0.0.50", "aa:bb:cc:00:00:50", "eth0", now)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.AddHostname(id, "host.local"))
	must(s.AddHostname(id, "host.local")) // duplicate must be ignored
	must(s.AddService(id, model.ProtoMDNS, "afp"))
	must(s.AddDomainRel(id, "CORP", "dc"))
	must(s.SetVendor(id, "VMware"))
	must(s.SetDevice(id, "Macmini8,1"))
	must(s.AddSource(id, "arp"))
	must(s.AddSource(id, "mdns"))
	must(s.AddSource(id, "mdns")) // duplicate source ignored
	must(s.AddOSGuess(id, "Windows", 0.9, "dhcp"))
	must(s.AddNetFact("gateway", "10.0.0.1"))
	must(s.AddNetFact("gateway", "10.0.0.1")) // duplicate fact ignored
	must(s.AddWantedIP("10.0.0.99"))
	must(s.AddWantedIP("10.0.0.99")) // duplicate IP ignored

	// ARP requests: the earliest time wins in both arrival orders. base and
	// base+0.5s differ only in the fraction, whose RFC 3339 text sorts the
	// wrong way round, and zoned is earlier although its text reads later.
	const reqMAC = "02:00:00:00:00:50"
	base := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	half := base.Add(500 * time.Millisecond)
	zoned := base.Add(-time.Hour).In(time.FixedZone("east", 2*3600))
	must(s.AddARPRequest(reqMAC, "10.0.0.50", "10.0.0.2", half))
	must(s.AddARPRequest(reqMAC, "10.0.0.50", "10.0.0.2", base)) // earlier, arrives last
	must(s.AddARPRequest(reqMAC, "10.0.0.50", "10.0.0.10", base))
	must(s.AddARPRequest(reqMAC, "10.0.0.50", "10.0.0.10", half)) // later, ignored
	must(s.AddARPRequest(reqMAC, "10.0.0.50", "10.0.0.3", base))
	must(s.AddARPRequest(reqMAC, "10.0.0.50", "10.0.0.3", zoned))
	must(s.AddARPRequest("", "10.0.0.9", "10.0.0.2", base)) // no MAC: kept
	must(s.AddARPRequest(reqMAC, "", "10.0.0.2", base))     // no IP: kept
	must(s.AddARPRequest("", "", "10.0.0.2", base))         // no requester: ignored
	must(s.AddARPRequest(reqMAC, "10.0.0.50", "", base))    // no target: ignored
	must(s.AddARPRequest(reqMAC, "10.0.0.50", "10.0.0.4", time.Time{}))
	wantARP := []ARPRequest{
		{MAC: "", IP: "10.0.0.9", Target: "10.0.0.2", First: base},
		{MAC: reqMAC, IP: "", Target: "10.0.0.2", First: base},
		{MAC: reqMAC, IP: "10.0.0.50", Target: "10.0.0.10", First: base},
		{MAC: reqMAC, IP: "10.0.0.50", Target: "10.0.0.2", First: base},
		{MAC: reqMAC, IP: "10.0.0.50", Target: "10.0.0.3", First: zoned.UTC()},
	}
	if got := s.ARPRequests(); !reflect.DeepEqual(got, wantARP) {
		t.Errorf("ARPRequests =\n%+v\nwant\n%+v", got, wantARP)
	}

	hosts := s.Hosts()
	if len(hosts) != 1 {
		t.Fatalf("got %d hosts, want 1: %+v", len(hosts), hosts)
	}
	h := hosts[0]
	if h.IP != "10.0.0.50" || h.MAC != "aa:bb:cc:00:00:50" {
		t.Errorf("identity = %q/%q, want 10.0.0.50/aa:bb:cc:00:00:50", h.IP, h.MAC)
	}
	if len(h.Hostnames) != 1 || h.Hostnames[0] != "host.local" {
		t.Errorf("hostnames = %v, want [host.local] (deduped)", h.Hostnames)
	}
	if len(h.Services) != 1 || h.Services[0] != "afp" {
		t.Errorf("services = %v, want [afp]", h.Services)
	}
	if h.Domain != "CORP" || h.Role != "dc" {
		t.Errorf("domain/role = %q/%q, want CORP/dc", h.Domain, h.Role)
	}
	if h.Vendor != "VMware" || h.Device != "Macmini8,1" {
		t.Errorf("vendor/device = %q/%q, want VMware/Macmini8,1", h.Vendor, h.Device)
	}
	if len(h.Sources) != 2 {
		t.Errorf("sources = %v, want 2 distinct (arp, mdns)", h.Sources)
	}
	if h.OS != "Windows" {
		t.Errorf("OS = %q, want Windows", h.OS)
	}
	if nf := s.NetFacts(); len(nf) != 1 || nf[0].Kind != "gateway" || nf[0].Value != "10.0.0.1" {
		t.Errorf("net facts = %+v, want one gateway 10.0.0.1 (deduped)", nf)
	}
	if wi := s.WantedIPs(); len(wi) != 1 || wi[0] != "10.0.0.99" {
		t.Errorf("wanted IPs = %v, want [10.0.0.99] (deduped)", wi)
	}
}

func TestMemoryRoundTrip(t *testing.T) {
	roundTrip(t, NewMemory())
}

func TestSQLiteRoundTrip(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "rt.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	roundTrip(t, db)
}
