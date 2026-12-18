package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"silmap/internal/demo"
)

// ipv6SampleView is the part of the report the IPv6 sample capture is checked
// on (the times and the other fields vary or are not the point).
type ipv6SampleView struct {
	Hosts []struct {
		IP        string   `json:"ip"`
		IPs       []string `json:"ips"`
		MAC       string   `json:"mac"`
		Hostnames []string `json:"hostnames"`
		OS        string   `json:"os"`
		Role      string   `json:"role"`
	} `json:"hosts"`
	Gateways     []string `json:"gateways"`
	DNSServers   []string `json:"dns_servers"`
	Domains      []string `json:"domains"`
	IPv6Prefixes []string `json:"ipv6_prefixes"`
}

// runIPv6Sample replays the IPv6 sample capture (demo.IPv6Frames) through run()
// under an ROE with 10.0.0.0/24 and 2001:db8:1::/48 in scope, with
// ipv6_link_local as given, and returns the JSON report and the text summary.
func runIPv6Sample(t *testing.T, linkLocal bool) (ipv6SampleView, string) {
	t.Helper()
	pcap := filepath.Join(t.TempDir(), "demo-ipv6.pcap")
	if err := demo.WriteIPv6(pcap); err != nil {
		t.Fatal(err)
	}
	roe := `{"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24","2001:db8:1::/48"],"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"`
	if linkLocal {
		roe += `,"ipv6_link_local":true`
	}
	roe += `}`
	render := func(format string) []byte {
		out := filepath.Join(t.TempDir(), "report")
		captureStderr(t, func() {
			if err := run(options{roePath: writeROEContent(t, roe), pcapPath: pcap, iface: "eth0", format: format,
				outFile: out, summary: true, outDir: t.TempDir()}); err != nil {
				t.Fatalf("run %s: %v", format, err)
			}
		})
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var v ipv6SampleView
	b := render("json")
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, b)
	}
	return v, string(render("text"))
}

// TestIPv6SampleCapture: the synthetic IPv6 sample capture, read with
// ipv6_link_local, reports the workstation as its IPv4 address 10.0.0.10 (it
// was first seen over IPv6) with the link-local and global IPv6 addresses as
// secondary, its name and OS from DHCPv6, the router as an IPv6-only host, and
// the prefix and the DNS server the Router Advertisement announced. Without
// the field the IPv6 parsers are not registered, so nothing IPv6 reaches the
// report: the workstation is the IPv4 host its ARP reply shows, with no other
// address, name or OS, and there is no router, prefix, DNS server or domain.
func TestIPv6SampleCapture(t *testing.T) {
	t.Run("on", func(t *testing.T) {
		v, text := runIPv6Sample(t, true)
		if len(v.Hosts) != 2 {
			t.Fatalf("hosts = %+v, want the workstation and the router", v.Hosts)
		}
		ws, rtr := v.Hosts[0], v.Hosts[1]
		if ws.IP != "10.0.0.10" || ws.MAC != "02:00:00:00:00:10" ||
			!reflect.DeepEqual(ws.IPs, []string{"10.0.0.10", "fe80::10", "2001:db8:1::10"}) ||
			!reflect.DeepEqual(ws.Hostnames, []string{"ws10.corp.example"}) || ws.OS != "Windows" {
			t.Errorf("workstation = %+v", ws)
		}
		if rtr.IP != "fe80::1" || rtr.MAC != "02:00:00:00:00:01" || rtr.Role != "network-device" ||
			!reflect.DeepEqual(rtr.IPs, []string{"fe80::1"}) {
			t.Errorf("router = %+v", rtr)
		}
		if !reflect.DeepEqual(v.IPv6Prefixes, []string{"2001:db8:1::/64"}) ||
			!reflect.DeepEqual(v.DNSServers, []string{"2001:db8:1::53"}) ||
			!reflect.DeepEqual(v.Gateways, []string{"fe80::1"}) ||
			!reflect.DeepEqual(v.Domains, []string{"corp.example"}) {
			t.Errorf("infrastructure = prefixes %v dns %v gateways %v domains %v", v.IPv6Prefixes, v.DNSServers, v.Gateways, v.Domains)
		}
		for _, want := range []string{
			"10.0.0.10       02:00:00:00:00:10 ws10.corp.example  [also=fe80::10,2001:db8:1::10 os=Windows(90%)",
			"  DNS servers: 2001:db8:1::53\n",
			"  Advertised IPv6 prefixes (NDP): 2001:db8:1::/64\n",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("text report lacks %q:\n%s", want, text)
			}
		}
	})
	t.Run("off", func(t *testing.T) {
		v, text := runIPv6Sample(t, false)
		if len(v.Hosts) != 1 || v.Hosts[0].IP != "10.0.0.10" || !reflect.DeepEqual(v.Hosts[0].IPs, []string{"10.0.0.10"}) ||
			len(v.Hosts[0].Hostnames) != 0 || v.Hosts[0].OS != "" {
			t.Errorf("hosts = %+v, want only 10.0.0.10 with no IPv6 data", v.Hosts)
		}
		if v.IPv6Prefixes != nil || v.DNSServers != nil || v.Gateways != nil || v.Domains != nil {
			t.Errorf("infrastructure = prefixes %v dns %v gateways %v domains %v, want none", v.IPv6Prefixes, v.DNSServers, v.Gateways, v.Domains)
		}
		for _, bad := range []string{"fe80", "2001:db8", "ws10", "IPv6 prefixes"} {
			if strings.Contains(text, bad) {
				t.Errorf("text report mentions %q without ipv6_link_local:\n%s", bad, text)
			}
		}
	})
}
