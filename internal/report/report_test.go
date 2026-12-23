package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/store"
)

func TestHighValuePoisoningFlag(t *testing.T) {
	// WPAD is queried and never announces → a flagged high-value candidate;
	// an ordinary name is not flagged.
	queriers := map[string][]string{"WPAD": {"10.0.0.5"}, "BACKUP01": {"10.0.0.5"}}
	inv := BuildInventory(nil, queriers, nil, nil, nil, nil)

	var b bytes.Buffer
	Summary(&b, inv)
	out := b.String()
	if !strings.Contains(out, "WPAD [HIGH-VALUE: WPAD → NTLM relay] (asked by 10.0.0.5)") {
		t.Errorf("WPAD not flagged high-value in:\n%s", out)
	}
	if strings.Contains(out, "BACKUP01 [HIGH-VALUE") {
		t.Errorf("an ordinary name should not be flagged high-value:\n%s", out)
	}

	// The same prioritization must reach a JSON consumer via the high_value
	// field, not only the inline text tag.
	byName := map[string]UnseenName{}
	for _, u := range inv.QueriedUnseen {
		byName[u.Name] = u
	}
	if byName["WPAD"].HighValue != "WPAD → NTLM relay" {
		t.Errorf("WPAD high_value = %q, want %q", byName["WPAD"].HighValue, "WPAD → NTLM relay")
	}
	if byName["BACKUP01"].HighValue != "" {
		t.Errorf("ordinary name high_value = %q, want empty", byName["BACKUP01"].HighValue)
	}
}

// TestIPListsSortNumerically checks the infrastructure and silent-host IP lists
// are ordered by numeric value, not by string (which would put .20 before .3).
func TestIPListsSortNumerically(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.9", MAC: "aa:bb:cc:00:00:09"}}
	facts := []store.NetFact{
		{Kind: "dns", Value: "10.0.0.20"},
		{Kind: "dns", Value: "10.0.0.3"},
		{Kind: "dns", Value: "10.0.0.100"},
	}
	// Silent hosts: ARP-requested IPs none of which announced.
	wanted := []string{"10.0.0.20", "10.0.0.3", "10.0.0.100"}
	inv := BuildInventory(hosts, nil, wanted, facts, nil, nil)

	want := []string{"10.0.0.3", "10.0.0.20", "10.0.0.100"}
	if got := inv.DNSServers; !equalStrings(got, want) {
		t.Errorf("DNS servers = %v, want numeric %v", got, want)
	}
	if got := inv.SilentHosts; !equalStrings(got, want) {
		t.Errorf("silent hosts = %v, want numeric %v", got, want)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestTextWarnsOnConflictWithoutSummary(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:aa"}}
	conflicts := []store.IPConflict{{IP: "10.0.0.1", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}}}
	inv := BuildInventory(hosts, nil, nil, nil, conflicts, nil)

	var b bytes.Buffer
	if err := Render(&b, "text", inv, hosts, false); err != nil { // no -summary
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "WARNING: IP conflict (possible ARP spoofing): 10.0.0.1 claimed by aa:aa:aa:aa:aa:aa, bb:bb:bb:bb:bb:bb") {
		t.Errorf("default text output should warn about the ARP-spoofing conflict:\n%s", b.String())
	}
}

func TestReportBranches(t *testing.T) {
	hosts := []model.Host{
		// device + vendor + role-only + several services + corroborating sources
		{IP: "10.0.0.8", MAC: "aa:bb:cc:00:00:08", Device: "Macmini8,1", Vendor: "Apple",
			Role: "server", Services: []string{"afp", "smb"}, Sources: []string{"mdns", "arp"}},
		// domain without a role → the "domain=" annotation / roleCell branch
		{IP: "10.0.0.9", MAC: "aa:bb:cc:00:00:09", Domain: "CORP"},
		// a domain controller whose IP is also a gateway → priorityTargets dedup
		{IP: "10.0.0.1", MAC: "aa:bb:cc:00:00:01", Hostnames: []string{"DC01"}, Role: "dc"},
		// a wifi AP → the wifi-ap priority/role branch
		{IP: "10.0.0.7", MAC: "aa:bb:cc:00:00:07", Role: "wifi-ap"},
	}
	facts := []store.NetFact{{Kind: "gateway", Value: "10.0.0.1"}}
	conflicts := []store.IPConflict{
		// The gateway is contested → the worst case, folded into its priority entry.
		{IP: "10.0.0.1", MACs: []string{"aa:bb:cc:00:00:01", "66:66:66:66:66:66"}},
		// A contested IP that is not otherwise notable still makes the shortlist.
		{IP: "10.0.0.42", MACs: []string{"aa:bb:cc:00:00:42", "de:ad:be:ef:00:42"}},
	}
	inv := BuildInventory(hosts, nil, nil, facts, conflicts, nil)

	var text bytes.Buffer
	Text(&text, hosts)
	for _, want := range []string{"model=Macmini8,1", "vendor=Apple", "role=server", "svc=afp,smb", "via=2", "domain=CORP"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text missing %q in:\n%s", want, text.String())
		}
	}

	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	// priorityTargets: the DC/gateway IP appears once carrying all its reasons,
	// including the contested (ARP-spoofing) one, and a contested-only IP is on
	// the shortlist too. The gateway is contested by two ordinary MACs, so it is
	// shown bare: DC01 is only one of the claimants.
	if want := "10.0.0.1 — domain controller, gateway, contested — possible ARP spoofing"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown priority targets missing %q in:\n%s", want, md.String())
	}
	if want := "10.0.0.42 — contested — possible ARP spoofing"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown priority targets missing the contested-only IP %q in:\n%s", want, md.String())
	}

	// dashIfEmpty: a metadata header with an empty tool renders a dash.
	inv.Meta = &Meta{Engagement: "E"}
	md.Reset()
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "_— · engagement E · operator —") {
		t.Errorf("empty metadata fields should render as dashes in:\n%s", md.String())
	}
}

func TestTextShowsOSCorroboration(t *testing.T) {
	hosts := []model.Host{
		// Two agreeing signals → corroborated: the signals are shown.
		{IP: "10.0.0.70", MAC: "de:ad:be:ef:00:70", Hostnames: []string{"laptop01"},
			OS: "Windows", OSConfidence: 0.95, OSSignals: []string{"dhcp", "ttl:128"}},
		// A single signal → no corroboration brackets.
		{IP: "10.0.0.50", MAC: "aa:bb:cc:00:00:50", OS: "Apple", OSConfidence: 0.6, OSSignals: []string{"mdns:afp"}},
	}
	var b bytes.Buffer
	Text(&b, hosts)
	out := b.String()
	if !strings.Contains(out, "os=Windows(95%)[dhcp+ttl:128]") {
		t.Errorf("corroborated host missing signals in:\n%s", out)
	}
	if !strings.Contains(out, "os=Apple(60%)") || strings.Contains(out, "os=Apple(60%)[") {
		t.Errorf("single-signal host should have no corroboration brackets in:\n%s", out)
	}
}

func TestCSV(t *testing.T) {
	hosts := []model.Host{
		{IP: "10.0.0.60", MAC: "aa:bb:cc:00:00:60", Hostnames: []string{"FILESERV"}, Role: "server", Domain: "WORKGROUP"},
	}
	var b bytes.Buffer
	if err := CSV(&b, hosts); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasPrefix(out, "ip,mac,hostnames,os,os_confidence,os_signals,device,vendor,domain,role,services,sources,first_seen,last_seen") {
		t.Errorf("missing/wrong CSV header:\n%s", out)
	}
	if !strings.Contains(out, "10.0.0.60,aa:bb:cc:00:00:60,FILESERV,") {
		t.Errorf("missing host row:\n%s", out)
	}
	if !strings.Contains(out, ",server,") {
		t.Errorf("missing role column:\n%s", out)
	}
}

// TestCSVFormulaInjection checks that an untrusted hostname that is a
// spreadsheet formula is neutralized with a leading apostrophe, for the ASCII
// triggers and their look-alikes (full-width, small forms, minus sign), while
// ordinary values are untouched.
func TestCSVFormulaInjection(t *testing.T) {
	for _, name := range []string{"=cmd|'/c calc'!A1", "＝cmd|'/c calc'!A1", "＋1", "－1", "＠SUM(A1)", "﹦1", "﹢1", "﹣1", "−1"} {
		hosts := []model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05", Hostnames: []string{name}}}
		var b bytes.Buffer
		if err := CSV(&b, hosts); err != nil {
			t.Fatal(err)
		}
		// The list column also escapes "|" as "\|".
		if !strings.Contains(b.String(), "'"+strings.ReplaceAll(name, "|", `\|`)) {
			t.Errorf("formula hostname %q not neutralized in:\n%s", name, b.String())
		}
	}
	for _, v := range []string{"ｈｏｓｔ", "a=b"} {
		if got := csvSafe(v); got != v {
			t.Errorf("csvSafe(%q) = %q, want it unchanged", v, got)
		}
	}
}

func TestJSONInventory(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05", Hostnames: []string{"host.local"}}}
	facts := []store.NetFact{
		{Kind: "gateway", Value: "10.0.0.1"},
		{Kind: "dns", Value: "10.0.0.2"},
		{Kind: "dhcp-server", Value: "10.0.0.2"},
		{Kind: "domain", Value: "corp.local"},
	}
	conflicts := []store.IPConflict{{IP: "10.0.0.1", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}}}
	queriers := map[string][]string{"BACKUP01": {"10.0.0.9"}, "host": {"10.0.0.9"}}
	inv := BuildInventory(hosts, queriers, nil, facts, conflicts, nil)

	var b bytes.Buffer
	if err := JSON(&b, inv); err != nil {
		t.Fatal(err)
	}
	var got Inventory
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b.String())
	}
	if len(got.Hosts) != 1 || got.Hosts[0].IP != "10.0.0.5" {
		t.Errorf("hosts = %+v, want one host 10.0.0.5", got.Hosts)
	}
	if len(got.Gateways) != 1 || got.Gateways[0] != "10.0.0.1" {
		t.Errorf("gateways = %v, want [10.0.0.1]", got.Gateways)
	}
	if len(got.DNSServers) != 1 || got.DNSServers[0] != "10.0.0.2" {
		t.Errorf("dns_servers = %v, want [10.0.0.2]", got.DNSServers)
	}
	if len(got.DHCPServers) != 1 || got.DHCPServers[0] != "10.0.0.2" {
		t.Errorf("dhcp_servers = %v, want [10.0.0.2]", got.DHCPServers)
	}
	if len(got.Domains) != 1 || got.Domains[0] != "corp.local" {
		t.Errorf("domains = %v, want [corp.local]", got.Domains)
	}
	// "host" is known (host.local), "BACKUP01" is not → only BACKUP01 unseen,
	// annotated with the host that queried it.
	if len(got.QueriedUnseen) != 1 || got.QueriedUnseen[0].Name != "BACKUP01" {
		t.Fatalf("queried_unseen = %+v, want [BACKUP01]", got.QueriedUnseen)
	}
	if len(got.QueriedUnseen[0].Queriers) != 1 || got.QueriedUnseen[0].Queriers[0] != "10.0.0.9" {
		t.Errorf("queriers = %v, want [10.0.0.9]", got.QueriedUnseen[0].Queriers)
	}
	if len(got.Conflicts) != 1 || got.Conflicts[0].IP != "10.0.0.1" || len(got.Conflicts[0].MACs) != 2 {
		t.Errorf("conflicts = %+v, want one on 10.0.0.1 with 2 MACs", got.Conflicts)
	}
}

func TestSummaryAnnotatesInfra(t *testing.T) {
	// 10.0.0.2 is both the DNS and DHCP server AND a discovered host (DC01),
	// so those lines should carry its identity. 10.0.0.1 (gateway) never
	// announced, so it stays a bare IP.
	hosts := []model.Host{
		{IP: "10.0.0.2", Hostnames: []string{"DC01"}, OS: "Windows"},
	}
	facts := []store.NetFact{
		{Kind: "gateway", Value: "10.0.0.1"},
		{Kind: "dns", Value: "10.0.0.2"},
		{Kind: "dhcp-server", Value: "10.0.0.2"},
	}
	var b bytes.Buffer
	Summary(&b, BuildInventory(hosts, nil, nil, facts, nil, nil))
	out := b.String()
	for _, want := range []string{
		"Gateways: 10.0.0.1\n",                   // unresolved → bare IP
		"DNS servers: 10.0.0.2 (DC01, Windows)",  // resolved to the host
		"DHCP servers: 10.0.0.2 (DC01, Windows)", // same host
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q in:\n%s", want, out)
		}
	}
}

func TestReportMetadata(t *testing.T) {
	gen := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	inv := BuildInventory([]model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05"}}, nil, nil, nil, nil, nil)
	inv.Meta = &Meta{Tool: "silmap v1.2.3", Engagement: "ACME-2026", Operator: "analyst", Generated: gen}

	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if want := "_silmap v1.2.3 · engagement ACME-2026 · operator analyst · generated 2026-11-19T10:00:00Z · IPv6 link-local in scope: no_"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown missing metadata header %q in:\n%s", want, md.String())
	}

	var js bytes.Buffer
	if err := JSON(&js, inv); err != nil {
		t.Fatal(err)
	}
	var got Inventory
	if err := json.Unmarshal(js.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Meta == nil || got.Meta.Engagement != "ACME-2026" || got.Meta.Operator != "analyst" {
		t.Errorf("json meta = %+v, want engagement ACME-2026 / operator analyst", got.Meta)
	}
}

// TestReportMetadataIPv6LinkLocal: the ROE's ipv6_link_local reaches every
// format that carries metadata, false included, so a report shows its scope.
func TestReportMetadataIPv6LinkLocal(t *testing.T) {
	gen := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	for _, on := range []bool{false, true} {
		inv := BuildInventory([]model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05"}}, nil, nil, nil, nil, nil)
		inv.Meta = &Meta{Tool: "silmap v1.2.3", Engagement: "E", Operator: "analyst", Generated: gen, IPv6LinkLocal: on}
		word := map[bool]string{false: "no", true: "yes"}[on]

		var md bytes.Buffer
		if err := Markdown(&md, inv); err != nil {
			t.Fatal(err)
		}
		if want := "IPv6 link-local in scope: " + word + "_"; !strings.Contains(md.String(), want) {
			t.Errorf("on=%v: markdown missing %q", on, want)
		}

		var js bytes.Buffer
		if err := JSON(&js, inv); err != nil {
			t.Fatal(err)
		}
		var raw struct {
			Meta map[string]any `json:"meta"`
		}
		if err := json.Unmarshal(js.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if v, ok := raw.Meta["ipv6_link_local"].(bool); !ok || v != on {
			t.Errorf("on=%v: json meta ipv6_link_local = %#v, want the boolean %v", on, raw.Meta["ipv6_link_local"], on)
		}

		var gj bytes.Buffer
		if err := GraphJSON(&gj, inv); err != nil {
			t.Fatal(err)
		}
		raw.Meta = nil
		if err := json.Unmarshal(gj.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if v, ok := raw.Meta["ipv6_link_local"].(bool); !ok || v != on {
			t.Errorf("on=%v: graph json meta ipv6_link_local = %#v, want the boolean %v", on, raw.Meta["ipv6_link_local"], on)
		}

		var gml bytes.Buffer
		if err := GraphML(&gml, inv); err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf(`<data key="g_ipv6_link_local">%v</data>`, on); !strings.Contains(gml.String(), want) {
			t.Errorf("on=%v: graphml missing %s", on, want)
		}
	}
}

func TestMarkdownCaptureWindow(t *testing.T) {
	from := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	to := time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)
	hosts := []model.Host{
		{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05", FirstSeen: to, LastSeen: to},
		{IP: "10.0.0.6", MAC: "aa:bb:cc:00:00:06", FirstSeen: from, LastSeen: from},
	}
	var b bytes.Buffer
	if err := Markdown(&b, BuildInventory(hosts, nil, nil, nil, nil, nil)); err != nil {
		t.Fatal(err)
	}
	if want := "Traffic observed from 2026-11-20T09:00:00Z to 2026-11-20T09:30:00Z."; !strings.Contains(b.String(), want) {
		t.Errorf("markdown missing capture window %q in:\n%s", want, b.String())
	}
}

func TestRenderFormats(t *testing.T) {
	inv := BuildInventory(
		[]model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05"}},
		nil, nil, nil, nil, nil,
	)
	for _, f := range []string{"text", "json", "md", "markdown", "csv"} {
		var b bytes.Buffer
		if err := Render(&b, f, inv, inv.Hosts, false); err != nil {
			t.Errorf("Render(%q) errored: %v", f, err)
		}
		if b.Len() == 0 {
			t.Errorf("Render(%q) produced no output", f)
		}
	}
	// An unknown format is an error, not a silent text fallback.
	if err := Render(io.Discard, "xml", inv, inv.Hosts, false); err == nil {
		t.Error("Render with an unknown format should return an error")
	}
	if ValidFormat("xml") || !ValidFormat("json") {
		t.Error("ValidFormat disagrees with Render")
	}
}

func TestMarkdown(t *testing.T) {
	hosts := []model.Host{
		{IP: "10.0.0.50", MAC: "aa:bb:cc:00:00:50", Hostnames: []string{"nas.local"},
			OS: "Apple", OSConfidence: 0.8, Device: "Macmini8,1", Services: []string{"afp"}},
		{IP: "10.0.0.60", MAC: "aa:bb:cc:00:00:60", Hostnames: []string{"FILESERV"}, Role: "server", Domain: "WORKGROUP"},
	}
	facts := []store.NetFact{
		{Kind: "gateway", Value: "10.0.0.1"},
		{Kind: "dns", Value: "10.0.0.2"},
		{Kind: "domain", Value: "corp.local"},
	}
	conflicts := []store.IPConflict{{IP: "10.0.0.1", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}}}
	queriers := map[string][]string{"BACKUP01": {"10.0.0.70"}, "nas": {"10.0.0.70"}}
	inv := BuildInventory(hosts, queriers, []string{"10.0.0.42"}, facts, conflicts, nil)

	var b bytes.Buffer
	if err := Markdown(&b, inv); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# Passive network inventory",
		"## Priority targets",
		"- 10.0.0.1 — gateway",            // gateway with no host → bare IP
		"- 10.0.0.2 — DNS server",         // DNS server, no host
		"- 10.0.0.60 (FILESERV) — server", // server host, annotated
		"| IP | MAC | Hostname | OS | Model | Vendor | Role | Services |",
		"| 10.0.0.50 | aa:bb:cc:00:00:50 | nas.local | Apple (80%) | Macmini8,1 | — | — | afp |",
		"| 10.0.0.60 | aa:bb:cc:00:00:60 | FILESERV | — | — | — | server\\@WORKGROUP | — |",
		"## Infrastructure",
		"- **Gateways:** 10.0.0.1",
		"- **DNS servers:** 10.0.0.2",
		"- **DHCP domain:** corp.local",
		"## IP conflicts (possible ARP spoofing)",
		"- `10.0.0.1` **(gateway!)** claimed by aa:aa:aa:aa:aa:aa, bb:bb:bb:bb:bb:bb",
		"## Queried but unseen names (poisoning candidates)",
		"- `BACKUP01` — asked by 10.0.0.70", // nas is known (nas.local), so excluded
		"## Silent hosts (ARP-requested, unseen)",
		"- `10.0.0.42`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "`nas`") {
		t.Error("nas should be resolved (nas.local), not listed as unseen")
	}
}

func TestSummary(t *testing.T) {
	t0 := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 11, 20, 8, 15, 0, 0, time.UTC)
	hosts := []model.Host{
		{IP: "10.0.0.20", Vendor: "VMware", FirstSeen: t0, LastSeen: t0},
		{IP: "10.0.0.60", Hostnames: []string{"FILESERV"}, Role: "server", FirstSeen: t1, LastSeen: t1},
		{IP: "10.0.0.70", OS: "Windows"},
		{IP: "10.0.0.2", Hostnames: []string{"switch01"}, Role: "network-device"},
		{IP: "10.0.0.30", Hostnames: []string{"deskphone"}, Role: "phone"},
		{IP: "10.0.0.66", Hostnames: []string{"ghost"}, Vendor: fingerprint.LocallyAdministered},
	}
	var b bytes.Buffer
	facts := []store.NetFact{
		{Kind: "gateway", Value: "10.0.0.1"},
		{Kind: "dns", Value: "10.0.0.2"},
		{Kind: "dhcp-server", Value: "10.0.0.2"},
		{Kind: "domain", Value: "corp.local"},
		{Kind: "vlan", Value: "20"},
		{Kind: "vlan", Value: "2"},
		{Kind: "vlan", Value: "10"},
		{Kind: "stp-root", Value: "aa:bb:cc:00:00:01 (priority 32768)"},
	}
	conflicts := []store.IPConflict{
		{IP: "10.0.0.1", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}},
	}
	queriers := map[string][]string{"BACKUP01": {"10.0.0.70"}, "FILESERV": {"10.0.0.70"}}
	// 10.0.0.60 is a known host (not silent); 10.0.0.99 was ARP-requested but
	// never seen → a silent host.
	wantedIPs := []string{"10.0.0.60", "10.0.0.99"}
	Summary(&b, BuildInventory(hosts, queriers, wantedIPs, facts, conflicts, nil))
	out := b.String()

	for _, want := range []string{
		"6 host(s)",
		"Randomized / locally-administered MACs: 10.0.0.66 ghost (locally administered)",
		"Observed: 2026-11-20T08:00:00Z to 2026-11-20T08:15:00Z",
		"Findings: 1 poisoning candidate, 1 IP conflict, 1 silent host",
		"Virtual machines: 10.0.0.20 (VMware)",
		"Servers: 10.0.0.60 FILESERV",
		"Network devices: 10.0.0.2 switch01",
		"Phones: 10.0.0.30 deskphone",
		"Windows=1",
		"Domain controllers: (none)",
		"Poisoning candidate (queried, unseen): BACKUP01 (asked by 10.0.0.70)", // FILESERV is known, so excluded
		"Gateways: 10.0.0.1",
		"DNS servers: 10.0.0.2",
		"DHCP servers: 10.0.0.2",
		"DHCP domain: corp.local",
		"VLANs: 2, 10, 20", // numeric sort, not lexical (2 before 10)
		"STP root bridge: aa:bb:cc:00:00:01 (priority 32768)",
		"Silent hosts (ARP-requested, unseen): 10.0.0.99", // 10.0.0.60 is known, excluded
		// 10.0.0.1 is a gateway, so the conflict is flagged as such.
		"IP conflict (gateway!): 10.0.0.1 claimed by aa:aa:aa:aa:aa:aa, bb:bb:bb:bb:bb:bb",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q in:\n%s", want, out)
		}
	}
}

// TestFHRPConflictAnnotations checks that a conflict whose MACs include an
// FHRP virtual MAC is annotated in all three renderings: the virtual MAC is
// "… — expected" and the other claimant is "(suspect)".
func TestFHRPConflictAnnotations(t *testing.T) {
	// The virtual MAC's host is known under the VIP: HSRP hellos from it are
	// attributed to the virtual IP, not the router's real IP.
	hosts := []model.Host{{IP: "10.0.0.1", MAC: "00:00:0c:07:ac:0a"}}
	facts := []store.NetFact{{Kind: "gateway", Value: "10.0.0.1"}}
	conflicts := []store.IPConflict{
		{IP: "10.0.0.1", MACs: []string{"00:00:0c:07:ac:0a", "66:66:66:66:66:66"}},
	}
	inv := BuildInventory(hosts, nil, nil, facts, conflicts, nil)

	var sum bytes.Buffer
	Summary(&sum, inv)
	if want := "IP conflict (gateway!): 10.0.0.1 claimed by 00:00:0c:07:ac:0a (HSRP virtual, group 10 — expected), 66:66:66:66:66:66 (suspect)"; !strings.Contains(sum.String(), want) {
		t.Errorf("summary missing FHRP annotation %q in:\n%s", want, sum.String())
	}

	var warn bytes.Buffer
	if err := Render(&warn, "text", inv, hosts, false); err != nil {
		t.Fatal(err)
	}
	if want := "WARNING: IP conflict (possible ARP spoofing): 10.0.0.1 claimed by 00:00:0c:07:ac:0a (HSRP virtual, group 10 — expected), 66:66:66:66:66:66 (suspect)"; !strings.Contains(warn.String(), want) {
		t.Errorf("warning line missing FHRP annotation %q in:\n%s", want, warn.String())
	}

	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if want := "- `10.0.0.1` **(gateway!)** claimed by 00:00:0c:07:ac:0a (HSRP virtual, group 10 — expected), 66:66:66:66:66:66 (suspect)"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown missing FHRP annotation %q in:\n%s", want, md.String())
	}
}

// TestConflictWithoutFHRPKeepsPlainRendering checks a conflict with no virtual
// MAC renders exactly as before (no "expected"/"suspect" annotations).
func TestConflictWithoutFHRPKeepsPlainRendering(t *testing.T) {
	conflicts := []store.IPConflict{
		{IP: "10.0.0.1", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}},
	}
	inv := BuildInventory(nil, nil, nil, nil, conflicts, nil)

	var sum bytes.Buffer
	Summary(&sum, inv)
	if want := "IP conflict: 10.0.0.1 claimed by aa:aa:aa:aa:aa:aa, bb:bb:bb:bb:bb:bb"; !strings.Contains(sum.String(), want) {
		t.Errorf("plain conflict should keep plain rendering, got:\n%s", sum.String())
	}
	if strings.Contains(sum.String(), "(suspect)") || strings.Contains(sum.String(), "(expected)") {
		t.Errorf("conflict without an FHRP MAC should not be annotated:\n%s", sum.String())
	}
}

// TestAdvertisedRoutes checks the "route" facts are sorted numerically by
// address then mask length and surface in the inventory, the text summary
// (after the STP root line) and the Markdown infrastructure list.
func TestAdvertisedRoutes(t *testing.T) {
	facts := []store.NetFact{
		{Kind: "route", Value: "172.16.0.0/12"},
		{Kind: "route", Value: "10.30.5.0/24"},
		{Kind: "route", Value: "10.20.0.0/16"},
		{Kind: "stp-root", Value: "aa:bb:cc:00:00:01 (priority 32768)"},
	}
	inv := BuildInventory(nil, nil, nil, facts, nil, nil)

	want := []string{"10.20.0.0/16", "10.30.5.0/24", "172.16.0.0/12"}
	if !equalStrings(inv.Routes, want) {
		t.Errorf("Routes = %v, want numeric %v", inv.Routes, want)
	}

	var sum bytes.Buffer
	Summary(&sum, inv)
	out := sum.String()
	if want := "  Advertised routes (RIP/RIPng): 10.20.0.0/16, 10.30.5.0/24, 172.16.0.0/12"; !strings.Contains(out, want) {
		t.Errorf("summary missing advertised routes %q in:\n%s", want, out)
	}
	if strings.Index(out, "  STP root bridge:") > strings.Index(out, "  Advertised routes") {
		t.Errorf("advertised routes should follow the STP root line in:\n%s", out)
	}

	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if want := "- **Advertised routes:** 10.20.0.0/16, 10.30.5.0/24, 172.16.0.0/12"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown missing advertised routes %q in:\n%s", want, md.String())
	}
}

// TestWeakRoutingServiceClassification checks which service labels count as
// weak routing auth: none/simple for the three protocols are weak; md5/crypto/
// sha256 and unrelated services are not.
func TestWeakRoutingServiceClassification(t *testing.T) {
	weak := []string{
		"ospf-area-0.0.0.0/auth-none",
		"ospf-area-0.0.0.1/auth-simple",
		"eigrp-as-100/auth-none",
		"eigrp-as-200/auth-simple",
		"rip-v2/auth-none",
		"rip-v2/auth-simple",
		"ripng/auth-none",
	}
	for _, svc := range weak {
		if !weakRoutingService(svc) {
			t.Errorf("weakRoutingService(%q) = false, want true", svc)
		}
	}
	notWeak := []string{
		"ospf-area-0.0.0.0/auth-md5",
		"ospf-area-0.0.0.0/auth-crypto",
		"eigrp-as-100/auth-md5",
		"eigrp-as-100/auth-sha256",
		"rip-v2/auth-md5",
		"rip-v2/auth-unknown",
		"ripng/auth-md5",
		"afp", // unrelated service
		"routeros-6.49.10",
	}
	for _, svc := range notWeak {
		if weakRoutingService(svc) {
			t.Errorf("weakRoutingService(%q) = true, want false", svc)
		}
	}
}

// TestWeakRoutingAuthRIPng: a RIPng router (no authentication, no IPsec) is a
// weak routing auth finding like a RIP one: in the findings line, the summary,
// the Markdown section and the priority targets, under the "ripng" protocol.
func TestWeakRoutingAuthRIPng(t *testing.T) {
	inv := BuildInventory([]model.Host{
		{IP: "fe80::1", Services: []string{"ripng/auth-none"}},
	}, nil, nil, nil, nil, nil)
	if want := "1 router with weak routing auth"; !strings.Contains(findingsLine(inv), want) {
		t.Errorf("findingsLine = %q, want substring %q", findingsLine(inv), want)
	}
	var sum bytes.Buffer
	Summary(&sum, inv)
	if want := "  Weak routing auth (route injection risk): fe80::1 ripng/auth-none"; !strings.Contains(sum.String(), want) {
		t.Errorf("summary missing %q in:\n%s", want, sum.String())
	}
	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Weak routing authentication", "- `fe80::1` `ripng/auth-none`"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown missing %q in:\n%s", want, md.String())
		}
	}
	found := false
	for _, line := range priorityTargets(inv) {
		if strings.Contains(line, "fe80::1") && strings.Contains(line, "weak routing auth (ripng)") {
			found = true
		}
	}
	if !found {
		t.Errorf("priorityTargets missing weak routing auth (ripng): %v", priorityTargets(inv))
	}
}

// TestWeakRoutingAuth checks weakRoutingAuth returns one entry per (IP, service),
// sorted by numeric IP then service, skips hosts without an IP, dedupes and
// ignores unrelated/non-weak services.
func TestWeakRoutingAuth(t *testing.T) {
	hosts := []model.Host{
		// Out of numeric order to prove sorting (10.0.0.20 before 10.0.0.3).
		{IP: "10.0.0.20", Services: []string{"rip-v2/auth-simple", "rip-v2/auth-none"}},
		{IP: "10.0.0.3", Services: []string{"eigrp-as-100/auth-none", "afp", "eigrp-as-100/auth-md5"}},
		// Duplicate service on the same host → deduped.
		{IP: "10.0.0.3", Services: []string{"eigrp-as-100/auth-none"}},
		// Host without an IP → skipped.
		{Services: []string{"ospf-area-0.0.0.0/auth-none"}},
		{IP: "10.0.0.1", Services: []string{"ospf-area-0.0.0.0/auth-none"}},
	}
	got := weakRoutingAuth(hosts)
	want := []WeakAuth{
		{IP: "10.0.0.1", Service: "ospf-area-0.0.0.0/auth-none"},
		{IP: "10.0.0.3", Service: "eigrp-as-100/auth-none"},
		{IP: "10.0.0.20", Service: "rip-v2/auth-none"},
		{IP: "10.0.0.20", Service: "rip-v2/auth-simple"},
	}
	if len(got) != len(want) {
		t.Fatalf("weakRoutingAuth = %v, want %v", got, want)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("weakRoutingAuth[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

// TestWeakRoutingAuthFinding checks the findings line wording, the summary line,
// the Markdown section, JSON presence/absence and the priority-target reason.
func TestWeakRoutingAuthFinding(t *testing.T) {
	// One router (two weak services on the same IP) → "1 router with weak
	// routing auth" in the findings line.
	one := BuildInventory([]model.Host{
		{IP: "10.0.0.2", Services: []string{"ospf-area-0.0.0.0/auth-none", "ospf-area-0.0.0.1/auth-simple"}},
	}, nil, nil, nil, nil, nil)
	if want := "1 router with weak routing auth"; !strings.Contains(findingsLine(one), want) {
		t.Errorf("findingsLine(one) = %q, want substring %q", findingsLine(one), want)
	}

	// Two routers → pluralized.
	two := BuildInventory([]model.Host{
		{IP: "10.0.0.2", Services: []string{"ospf-area-0.0.0.0/auth-none"}},
		{IP: "10.0.0.3", Services: []string{"eigrp-as-100/auth-none"}},
	}, nil, nil, nil, nil, nil)
	if want := "2 routers with weak routing auth"; !strings.Contains(findingsLine(two), want) {
		t.Errorf("findingsLine(two) = %q, want substring %q", findingsLine(two), want)
	}

	// Summary: one line per entry after the Advertised routes line.
	inv := BuildInventory([]model.Host{
		{IP: "10.0.0.2", Services: []string{"ospf-area-0.0.0.0/auth-none"}},
		{IP: "10.0.0.3", Services: []string{"eigrp-as-100/auth-none"}},
	}, nil, nil, nil, nil, nil)
	var sum bytes.Buffer
	Summary(&sum, inv)
	if want := "  Weak routing auth (route injection risk): 10.0.0.2 ospf-area-0.0.0.0/auth-none"; !strings.Contains(sum.String(), want) {
		t.Errorf("summary missing %q in:\n%s", want, sum.String())
	}
	if want := "  Weak routing auth (route injection risk): 10.0.0.3 eigrp-as-100/auth-none"; !strings.Contains(sum.String(), want) {
		t.Errorf("summary missing %q in:\n%s", want, sum.String())
	}

	// Markdown: a section with one bullet per entry, IP and service in backticks.
	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## Weak routing authentication",
		"- `10.0.0.2` `ospf-area-0.0.0.0/auth-none`",
		"- `10.0.0.3` `eigrp-as-100/auth-none`",
	} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown missing %q in:\n%s", want, md.String())
		}
	}
	// Placed next to the IP-conflicts section (immediately after it) when both
	// are present.
	confInv := BuildInventory([]model.Host{
		{IP: "10.0.0.2", Services: []string{"ospf-area-0.0.0.0/auth-none"}},
	}, nil, nil, nil, []store.IPConflict{{IP: "10.0.0.1", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}}}, nil)
	md.Reset()
	if err := Markdown(&md, confInv); err != nil {
		t.Fatal(err)
	}
	if strings.Index(md.String(), "## Weak routing authentication") < strings.Index(md.String(), "## IP conflicts") {
		t.Errorf("weak routing auth section should follow IP conflicts in:\n%s", md.String())
	}

	// Full order when every section is present: conflicts, weak routing auth,
	// DTP, then the poisoning candidates.
	all := BuildInventory([]model.Host{
		{IP: "10.0.0.2", MAC: "aa:00:00:00:00:02", Services: []string{"ospf-area-0.0.0.0/auth-none", "dtp-auto/access"}},
		{IP: "10.0.0.70", MAC: "aa:00:00:00:00:70"},
	}, map[string][]string{"WPAD": {"10.0.0.70"}}, nil, nil, []store.IPConflict{{IP: "10.0.0.1", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}}}, nil)
	md.Reset()
	if err := Markdown(&md, all); err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, h := range []string{"## IP conflicts", "## Weak routing authentication", "## DTP trunk negotiation", "## Queried but unseen"} {
		i := strings.Index(md.String(), h)
		if i < 0 || i < last {
			t.Errorf("section %q missing or out of order in:\n%s", h, md.String())
		}
		last = i
	}

	// priorityTargets: the weak-auth IP carries a "weak routing auth (proto)" reason.
	pt := priorityTargets(inv)
	found := false
	for _, line := range pt {
		if strings.Contains(line, "10.0.0.2") && strings.Contains(line, "weak routing auth (ospf)") {
			found = true
		}
	}
	if !found {
		t.Errorf("priorityTargets missing weak routing auth (ospf) reason in:\n%s", strings.Join(pt, "\n"))
	}

	// JSON: field present when non-empty, omitted when empty.
	var b bytes.Buffer
	if err := JSON(&b, inv); err != nil {
		t.Fatal(err)
	}
	var got Inventory
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b.String())
	}
	if len(got.WeakRoutingAuth) != 2 {
		t.Errorf("weak_routing_auth = %v, want 2 entries", got.WeakRoutingAuth)
	}
	var empty bytes.Buffer
	if err := JSON(&empty, BuildInventory(nil, nil, nil, nil, nil, nil)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(empty.String(), "weak_routing_auth") {
		t.Errorf("weak_routing_auth should be omitted when empty:\n%s", empty.String())
	}
}

// TestBuildInventoryExpectedMACs checks that Expected is filled only for
// conflicts with an FHRP virtual MAC, that it is sorted, that the caller's
// input is not mutated, and that JSON omits expected_macs when absent.
func TestBuildInventoryExpectedMACs(t *testing.T) {
	conflicts := []store.IPConflict{
		{IP: "10.0.0.1", MACs: []string{"66:66:66:66:66:66", "00:00:0c:07:ac:0a"}},
		{IP: "10.0.0.2", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}},
	}
	origMACs := append([]string(nil), conflicts[0].MACs...)

	inv := BuildInventory(nil, nil, nil, nil, conflicts, nil)

	if len(inv.Conflicts) != 2 {
		t.Fatalf("conflicts = %d, want 2", len(inv.Conflicts))
	}
	if got := inv.Conflicts[0].Expected; !equalStrings(got, []string{"00:00:0c:07:ac:0a"}) {
		t.Errorf("expected_macs = %v, want [00:00:0c:07:ac:0a]", got)
	}
	if inv.Conflicts[1].Expected != nil {
		t.Errorf("conflict without an FHRP MAC should have nil Expected, got %v", inv.Conflicts[1].Expected)
	}

	// The caller's slice must be untouched.
	if conflicts[0].Expected != nil {
		t.Errorf("input conflict was mutated: Expected = %v", conflicts[0].Expected)
	}
	if !equalStrings(conflicts[0].MACs, origMACs) {
		t.Errorf("input conflict MACs were mutated: %v", conflicts[0].MACs)
	}

	var b bytes.Buffer
	if err := JSON(&b, inv); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Conflicts []struct {
			IP       string   `json:"ip"`
			Expected []string `json:"expected_macs"`
		} `json:"conflicts"`
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b.String())
	}
	if len(got.Conflicts[0].Expected) != 1 || got.Conflicts[0].Expected[0] != "00:00:0c:07:ac:0a" {
		t.Errorf("json expected_macs = %v, want [00:00:0c:07:ac:0a]", got.Conflicts[0].Expected)
	}
	if got.Conflicts[1].Expected != nil {
		t.Errorf("json expected_macs should be omitted when empty, got %v", got.Conflicts[1].Expected)
	}
}

func TestDTPNegotiable(t *testing.T) {
	hosts := []model.Host{
		{MAC: "00:1b:0d:00:00:03", IP: "10.0.0.3", Services: []string{"dtp-desirable/access", "eigrp-as-100/auth-none"}},
		{MAC: "00:1b:0d:00:00:09", Services: []string{"dtp-auto/access", "dtp-auto/access"}},
		{MAC: "00:1b:0d:00:00:01", Services: []string{"dtp-on/trunk"}},
		{MAC: "00:1b:0d:00:00:02", Services: []string{"dtp-nonegotiate/access", "dtp-off/access", "dtp-unknown/access"}},
	}
	got := dtpNegotiable(hosts)
	// desirable/auto negotiate a trunk; a trunking port (any mode) already is
	// one on the sensor's link. on/off/nonegotiate access ports are not listed.
	want := []DTPPort{
		{MAC: "00:1b:0d:00:00:01", Service: "dtp-on/trunk"},
		{MAC: "00:1b:0d:00:00:03", IP: "10.0.0.3", Service: "dtp-desirable/access"},
		{MAC: "00:1b:0d:00:00:09", Service: "dtp-auto/access"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dtpNegotiable = %+v, want %+v", got, want)
	}
	if dtpNegotiable(nil) != nil {
		t.Error("no hosts should give a nil slice (omitted from JSON)")
	}
}

func TestDTPNegotiableFinding(t *testing.T) {
	inv := BuildInventory([]model.Host{
		{MAC: "00:1b:0d:00:00:03", IP: "10.0.0.3", Services: []string{"dtp-desirable/access"}},
		{MAC: "00:1b:0d:00:00:09", Services: []string{"dtp-auto/access"}},
	}, nil, nil, nil, nil, nil)
	if want := "2 DTP ports open to trunking"; !strings.Contains(findingsLine(inv), want) {
		t.Errorf("findingsLine = %q, want substring %q", findingsLine(inv), want)
	}
	var sum bytes.Buffer
	Summary(&sum, inv)
	for _, want := range []string{
		"  DTP trunk negotiation (VLAN hopping risk): 00:1b:0d:00:00:03 (10.0.0.3) dtp-desirable/access",
		"  DTP trunk negotiation (VLAN hopping risk): 00:1b:0d:00:00:09 dtp-auto/access",
	} {
		if !strings.Contains(sum.String(), want) {
			t.Errorf("summary missing %q in:\n%s", want, sum.String())
		}
	}
	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## DTP trunk negotiation", "- `00:1b:0d:00:00:03 (10.0.0.3)` `dtp-desirable/access`"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown missing %q in:\n%s", want, md.String())
		}
	}
	found := false
	for _, line := range priorityTargets(inv) {
		if strings.Contains(line, "10.0.0.3") && strings.Contains(line, "dtp desirable (VLAN hopping)") {
			found = true
		}
	}
	if !found {
		t.Errorf("priorityTargets lacks the DTP reason: %v", priorityTargets(inv))
	}
	b, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"dtp_negotiable":[`) {
		t.Errorf("JSON lacks dtp_negotiable: %s", b)
	}
	b, _ = json.Marshal(BuildInventory(nil, nil, nil, nil, nil, nil))
	if strings.Contains(string(b), "dtp_negotiable") {
		t.Errorf("empty dtp_negotiable should be omitted: %s", b)
	}
	// One port seen both before and after negotiating (access, then trunk)
	// is still one port in the findings line.
	one := BuildInventory([]model.Host{{MAC: "aa:aa:aa:aa:aa:aa", Services: []string{"dtp-auto/access", "dtp-auto/trunk"}}}, nil, nil, nil, nil, nil)
	if !strings.Contains(findingsLine(one), "1 DTP port open to trunking") {
		t.Errorf("findingsLine(one) = %q", findingsLine(one))
	}
	// A port already trunking is "dtp trunk", not "dtp on": it no longer negotiates.
	trunk := BuildInventory([]model.Host{{MAC: "00:1b:0d:00:00:01", IP: "10.0.0.1", Services: []string{"dtp-on/trunk"}}}, nil, nil, nil, nil, nil)
	if pt := priorityTargets(trunk); len(pt) != 1 || !strings.Contains(pt[0], "dtp trunk (VLAN hopping)") || strings.Contains(pt[0], "dtp on") {
		t.Errorf("priorityTargets(trunk) = %v, want the dtp trunk reason", pt)
	}
}

// TestVTPInventory checks VTP VLANs and domains get their own inventory
// fields and report lines, apart from the native VLAN, and that a hostile
// domain name cannot inject Markdown.
func TestVTPInventory(t *testing.T) {
	facts := []store.NetFact{
		{Kind: "vlan", Value: "10"},
		{Kind: "vtp-domain", Value: "LAB (revision 42, updater 10.0.0.3)"},
		{Kind: "vtp-vlan", Value: "20"},
		{Kind: "vtp-vlan", Value: "99"},
		{Kind: "vtp-vlan", Value: "1"},
		{Kind: "vtp-vlan", Value: "10"},
	}
	inv := BuildInventory(nil, nil, nil, facts, nil, nil)
	if want := []string{"10"}; !reflect.DeepEqual(inv.VLANs, want) {
		t.Errorf("VLANs = %v, want %v", inv.VLANs, want)
	}
	if want := []string{"1", "10", "20", "99"}; !reflect.DeepEqual(inv.VTPVLANs, want) {
		t.Errorf("VTPVLANs = %v, want %v", inv.VTPVLANs, want)
	}
	if want := []string{"LAB (revision 42, updater 10.0.0.3)"}; !reflect.DeepEqual(inv.VTPDomains, want) {
		t.Errorf("VTPDomains = %v, want %v", inv.VTPDomains, want)
	}

	var sum bytes.Buffer
	Summary(&sum, inv)
	want := "  VLANs: 10\n  VTP VLANs: 1, 10, 20, 99\n  VTP domain: LAB (revision 42, updater 10.0.0.3)\n"
	if !strings.Contains(sum.String(), want) {
		t.Errorf("summary missing %q in:\n%s", want, sum.String())
	}

	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"- **VLANs:** 10\n",
		"- **VTP VLANs:** 1, 10, 20, 99\n",
		"- **VTP domain:** `LAB (revision 42, updater 10.0.0.3)`\n",
	} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown missing %q in:\n%s", want, md.String())
		}
	}

	b, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"vtp_vlans":["1","10","20","99"]`, `"vtp_domains":["LAB (revision 42, updater 10.0.0.3)"]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON lacks %s: %s", want, b)
		}
	}
	b, _ = json.Marshal(BuildInventory(nil, nil, nil, nil, nil, nil))
	if strings.Contains(string(b), "vtp_") {
		t.Errorf("empty VTP fields should be omitted: %s", b)
	}

	// A domain carrying a backtick and Markdown cannot break out of its code span.
	evil := BuildInventory(nil, nil, nil, []store.NetFact{{Kind: "vtp-domain", Value: "X` **pwn** [a](http://x) `"}}, nil, nil)
	md.Reset()
	if err := Markdown(&md, evil); err != nil {
		t.Fatal(err)
	}
	if want := "- **VTP domain:** `X' **pwn** [a](http://x) '`\n"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown missing escaped domain %q in:\n%s", want, md.String())
	}
}

// TestVTPDomainsCollapse checks each VTP domain yields one line, with the
// numerically highest revision (100 beats 99 and 7, unlike a string compare),
// that a tie prefers the value carrying the updater, that values which do not
// parse are kept as is, and that the lines are sorted by domain name.
func TestVTPDomainsCollapse(t *testing.T) {
	facts := []store.NetFact{
		{Kind: "vtp-domain", Value: "LAB (revision 100, updater 10.0.0.9)"},
		{Kind: "vtp-domain", Value: "LAB (revision 7, updater 10.0.0.3)"},
		{Kind: "vtp-domain", Value: "LAB (revision 99, updater 10.0.0.3)"},
		{Kind: "vtp-domain", Value: "CORE (revision 5)"},
		{Kind: "vtp-domain", Value: "CORE (revision 5, updater 10.0.0.1)"},
		{Kind: "vtp-domain", Value: "A (revision x) (revision 3)"},
		{Kind: "vtp-domain", Value: "BROKEN (revision 12abc)"},
		{Kind: "vtp-domain", Value: "BROKEN (revision 13, updater nope)"},
	}
	inv := BuildInventory(nil, nil, nil, facts, nil, nil)
	want := []string{
		"A (revision x) (revision 3)",
		"BROKEN (revision 12abc)",
		"BROKEN (revision 13, updater nope)",
		"CORE (revision 5, updater 10.0.0.1)",
		"LAB (revision 100, updater 10.0.0.9)",
	}
	if !reflect.DeepEqual(inv.VTPDomains, want) {
		t.Errorf("VTPDomains = %q, want %q", inv.VTPDomains, want)
	}

	var sum bytes.Buffer
	Summary(&sum, inv)
	if n := strings.Count(sum.String(), "VTP domain: LAB"); n != 1 {
		t.Errorf("summary has %d LAB lines, want 1:\n%s", n, sum.String())
	}
	if !strings.Contains(sum.String(), "  VTP domain: LAB (revision 100, updater 10.0.0.9)\n") {
		t.Errorf("summary lacks the revision-100 LAB line:\n%s", sum.String())
	}

	// The README example (one Summary, LAB revision 42 updater 10.0.0.3)
	// keeps its exact line.
	one := BuildInventory(nil, nil, nil, []store.NetFact{{Kind: "vtp-domain", Value: "LAB (revision 42, updater 10.0.0.3)"}}, nil, nil)
	if want := []string{"LAB (revision 42, updater 10.0.0.3)"}; !reflect.DeepEqual(one.VTPDomains, want) {
		t.Errorf("VTPDomains = %q, want %q", one.VTPDomains, want)
	}
}

// TestParseVTPDomain checks the "vtp-domain" fact parser on well-formed and
// malformed values.
func TestParseVTPDomain(t *testing.T) {
	for _, tc := range []struct {
		in   string
		name string
		rev  uint64
		ok   bool
	}{
		{"LAB (revision 42, updater 10.0.0.3)", "LAB", 42, true},
		{"LAB (revision 4294967295)", "LAB", 4294967295, true},
		{"x (revision 1) (revision 2)", "x (revision 1)", 2, true},
		{"LAB (revision 4294967296)", "", 0, false}, // past uint32
		{"LAB (revision -1)", "", 0, false},
		{"LAB (revision )", "", 0, false},
		{" (revision 1)", "", 0, false}, // empty name
		{"LAB (revision 1", "", 0, false},
		{"LAB (revision 1, updater 10.0.0)", "", 0, false},
		{"LAB", "", 0, false},
		{"", "", 0, false},
	} {
		name, rev, ok := parseVTPDomain(tc.in)
		if name != tc.name || rev != tc.rev || ok != tc.ok {
			t.Errorf("parseVTPDomain(%q) = %q, %d, %v; want %q, %d, %v", tc.in, name, rev, ok, tc.name, tc.rev, tc.ok)
		}
	}
}

// TestVTPDomainsBounded checks many distinct domains (a forged-Summary flood)
// print at most vtpMaxDomainLines lines plus an "and N more" line, sorted by
// name, in both the text and Markdown reports, while JSON keeps them all.
func TestVTPDomainsBounded(t *testing.T) {
	var facts []store.NetFact
	for i := 19; i >= 0; i-- {
		facts = append(facts, store.NetFact{Kind: "vtp-domain", Value: fmt.Sprintf("D%02d (revision %d)", i, i)})
	}
	inv := BuildInventory(nil, nil, nil, facts, nil, nil)
	if len(inv.VTPDomains) != 20 || inv.VTPDomains[0] != "D00 (revision 0)" || inv.VTPDomains[19] != "D19 (revision 19)" {
		t.Fatalf("VTPDomains = %q, want 20 sorted by name", inv.VTPDomains)
	}

	var sum bytes.Buffer
	Summary(&sum, inv)
	if n := strings.Count(sum.String(), "  VTP domain: "); n != vtpMaxDomainLines+1 {
		t.Errorf("summary has %d VTP domain lines, want %d:\n%s", n, vtpMaxDomainLines+1, sum.String())
	}
	if !strings.Contains(sum.String(), "  VTP domain: D07 (revision 7)\n") || strings.Contains(sum.String(), "D08") {
		t.Errorf("summary should list D00..D07 only:\n%s", sum.String())
	}
	if !strings.Contains(sum.String(), " and 12 more\n") {
		t.Errorf("summary lacks the 'and 12 more' line:\n%s", sum.String())
	}

	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(md.String(), "- **VTP domain:** "); n != vtpMaxDomainLines+1 {
		t.Errorf("markdown has %d VTP domain lines, want %d:\n%s", n, vtpMaxDomainLines+1, md.String())
	}
	if strings.Contains(md.String(), "D08") || !strings.Contains(md.String(), " and 12 more\n") {
		t.Errorf("markdown should list D00..D07 and 'and 12 more':\n%s", md.String())
	}

	b, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "D19 (revision 19)") {
		t.Errorf("JSON should keep every collapsed domain: %s", b)
	}
}

// TestMgmtAddrs checks the "mgmt-ip" facts parse back into (IP, device) pairs,
// sorted numerically by IP, one entry per IP (a bare IP merges into the named
// one, and two names for one IP are joined).
func TestMgmtAddrs(t *testing.T) {
	got := mgmtAddrs([]string{"10.0.0.20 (sw-b)", "10.0.0.3 (sw-a)", "10.0.0.3", "fe80::1 (ap (lobby))", "10.0.0.20 (sw-b.lab)"})
	want := []MgmtAddr{
		{IP: "10.0.0.3", Device: "sw-a"},
		{IP: "10.0.0.20", Device: "sw-b, sw-b.lab"},
		{IP: "fe80::1", Device: "ap (lobby)"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mgmtAddrs = %+v, want %+v", got, want)
	}
	if got := mgmtAddrs(nil); got != nil {
		t.Errorf("mgmtAddrs(nil) = %+v, want nil", got)
	}
}

// TestMgmtIPInGraph checks a management IP no host owns becomes an "ip" node
// of kind "mgmt", and a host that owns one carries infra "mgmt".
func TestMgmtIPInGraph(t *testing.T) {
	inv := BuildInventory(
		[]model.Host{{IP: "10.0.0.3", MAC: "00:1b:0d:00:00:01"}, {MAC: "00:1b:0d:00:00:11", Hostnames: []string{"sw"}}},
		nil, nil,
		[]store.NetFact{{Kind: "mgmt-ip", Value: "10.0.0.3 (sw)"}, {Kind: "mgmt-ip", Value: "10.9.9.9 (other)"}},
		nil, nil,
	)
	g := BuildGraph(inv)
	var sawIP, sawHost bool
	for _, n := range g.Nodes {
		switch n.ID {
		case "ip:10.9.9.9":
			sawIP = n.Attr["kind"] == "mgmt"
		case "host:10.0.0.3|00:1b:0d:00:00:01":
			sawHost = n.Attr["infra"] == "mgmt"
		case "ip:10.0.0.3":
			t.Errorf("unexpected ip node for a host-owned management IP")
		}
	}
	if !sawIP || !sawHost {
		t.Errorf("mgmt ip node=%v host infra=%v, want both; nodes %+v", sawIP, sawHost, g.Nodes)
	}
}

// unescapedPipes counts the "|" in s not escaped by an odd run of backslashes:
// the pipes a GFM table splits a row on.
func unescapedPipes(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '|' {
			continue
		}
		bs := 0
		for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
			bs++
		}
		if bs%2 == 0 {
			n++
		}
	}
	return n
}

// mdLine returns the first line of md that starts with prefix, or "".
func mdLine(md, prefix string) string {
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

func TestMDText(t *testing.T) {
	for in, want := range map[string]string{
		"nas.local":               "nas.local",
		`a\|b`:                    `a\\\|b`,
		"[Reset](https://evil)":   `\[Reset\]\(https\://evil\)`,
		"<img src=//evil/x>":      `\<img src=//evil/x\>`,
		"a`b*c_d#e!f~g":           "a\\`b\\*c\\_d\\#e\\!f\\~g",
		"line1\nline2\r\nline3\r": "line1 line2 line3 ",
		// GFM extended autolinks are broken by one escape each.
		"http://evil.example/x": `http\://evil.example/x`,
		"www.Evil.example":      `www\.Evil.example`,
		"WwW.evil.example":      `WwW\.evil.example`,
		"a@b.example":           `a\@b.example`,
		// Obsidian highlight, comment, math and block id.
		"==x==":  `\=\=x\=\=`,
		"===x":   `\=\==x`,
		"%%x%%":  `\%\%x\%\%`,
		"$x$":    `\$x\$`,
		"$$x$$":  `\$\$x\$\$`,
		"p ^abc": `p \^abc`,
		// Normal values keep their colons, single "=" and "%".
		"00:11:22:33:44:55":     "00:11:22:33:44:55",
		"fe80::1":               "fe80::1",
		"browser:Windows 10/11": "browser:Windows 10/11",
		"svc=x 90%":             "svc=x 90%",
	} {
		if got := mdText(in); got != want {
			t.Errorf("mdText(%q) = %q, want %q", in, got, want)
		}
	}
	if got, want := mdCode("a`b\nc"), "`a'b c`"; got != want {
		t.Errorf("mdCode = %q, want %q", got, want)
	}
	// A code span is literal (no autolinks, no Obsidian syntax inside), so
	// mdCode leaves these characters alone.
	if got, want := mdCode("http://www.x@y ==a== %%b%% $c$"), "`http://www.x@y ==a== %%b%% $c$`"; got != want {
		t.Errorf("mdCode = %q, want %q", got, want)
	}
}

// TestMarkdownHostileValues renders wire-controlled values that carry Markdown
// and HTML: none may split the host table, become a link or HTML, or close a
// code span.
func TestMarkdownHostileValues(t *testing.T) {
	hosts := []model.Host{{
		IP: "10.0.0.9", MAC: "aa:bb:cc:00:00:09",
		Hostnames: []string{"[Reset](https://evil)", `a\|b`},
		OS:        "Linux](x) <img src=//evil/x>", OSConfidence: 0.5,
		Device: "dev|ice", Vendor: "*Vend*", Role: "dc", Domain: "C_O_R_P",
		Services: []string{"svc`x", "<b>"},
	}}
	facts := []store.NetFact{
		{Kind: "gateway", Value: "10.0.0.9"},
		{Kind: "domain", Value: "[x](//evil)"},
		{Kind: "stp-root", Value: "<b>root</b>"},
	}
	queriers := map[string][]string{"q`name": {"10.0.0.70"}}
	var b bytes.Buffer
	if err := Markdown(&b, BuildInventory(hosts, queriers, nil, facts, nil, nil)); err != nil {
		t.Fatal(err)
	}
	out := b.String()

	row := mdLine(out, "| 10.0.0.9 |")
	if row == "" {
		t.Fatalf("host row missing in:\n%s", out)
	}
	if n := unescapedPipes(row); n != 9 {
		t.Errorf("host row splits on %d pipes, want 9 (8 columns): %s", n, row)
	}
	for _, bad := range []string{"[Reset](", " <img", "<b>", "*Vend*", "](x)", "](//evil)"} {
		if strings.Contains(out, bad) {
			t.Errorf("markdown carries raw %q in:\n%s", bad, out)
		}
	}
	for _, want := range []string{
		`\[Reset\]\(https\://evil\), a\\\|b`,
		`Linux\]\(x\) \<img src=//evil/x\> (50%)`,
		`dev\|ice`, `\*Vend\*`, `dc\@C\_O\_R\_P`, "svc\\`x, \\<b\\>",
		// Priority targets and infrastructure annotate the IP with the escaped
		// hostname and OS.
		"- 10.0.0.9 (\\[Reset\\]\\(https\\://evil\\), Linux\\]\\(x\\) \\<img src=//evil/x\\>) — domain controller, gateway",
		"- **Gateways:** 10.0.0.9 (\\[Reset\\]",
		`- **DHCP domain:** \[x\]\(//evil\)`,
		`- **STP root bridge:** \<b\>root\</b\>`,
		// A backtick in a queried name cannot close its code span.
		"- `q'name` — asked by 10.0.0.70",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q in:\n%s", want, out)
		}
	}
}

// TestForgedRoutingAndDTPServices checks that only the exact labels the
// OSPF/EIGRP/RIP/RIPng/DTP parsers build become findings: a look-alike service
// (an mDNS "_ospf-x/auth-none._tcp" type, an NBT-NS "<20>" label, …) does not.
func TestForgedRoutingAndDTPServices(t *testing.T) {
	forged := []string{
		"ospf-x/auth-none", "ospf-area-0.0.0.0x/auth-none", "ospf-area-::ffff:1.2.3.4/auth-none",
		"ospf-area-1.2.3.4/auth-none<20>", "ospf-area-1.2.3/auth-simple",
		"eigrp-as-070/auth-none", "eigrp-as-65536/auth-none", "eigrp-as-+1/auth-none",
		"rip-v256/auth-none", "rip-v2/auth-none/x", "rip-x/auth-none",
		"ripng-x/auth-none", "ripng2/auth-none", "ripng/auth-none/x", "ripng/auth-none<20>",
		"ripng/auth-simple", // RIPng has no auth modes: only the parser's "none" label is genuine
		"dtp-desirable/x", "dtp-auto/trunkx", "dtp-x/trunk", "dtp-auto/access/trunk",
	}
	for _, svc := range forged {
		if weakRoutingService(svc) {
			t.Errorf("weakRoutingService(%q) = true, want false", svc)
		}
	}
	inv := BuildInventory([]model.Host{{IP: "10.0.0.66", MAC: "aa:bb:cc:00:00:66", Services: forged}}, nil, nil, nil, nil, nil)
	if len(inv.WeakRoutingAuth) != 0 || len(inv.DTPNegotiable) != 0 {
		t.Errorf("forged services became findings: weak=%+v dtp=%+v", inv.WeakRoutingAuth, inv.DTPNegotiable)
	}
	if pt := priorityTargets(inv); len(pt) != 0 {
		t.Errorf("forged services made a priority target: %v", pt)
	}
	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md.String(), "## Weak routing") || strings.Contains(md.String(), "## DTP") {
		t.Errorf("forged services produced a finding section in:\n%s", md.String())
	}

	// The genuine labels still parse.
	for svc, proto := range map[string]string{
		"ospf-area-10.0.0.1/auth-simple": "ospf", "eigrp-as-65535/auth-none": "eigrp", "rip-v1/auth-none": "rip",
		"ripng/auth-none": "ripng",
	} {
		if !weakRoutingService(svc) || weakRoutingProto(svc) != proto {
			t.Errorf("%q: weak=%v proto=%q, want weak %s", svc, weakRoutingService(svc), weakRoutingProto(svc), proto)
		}
	}
	// A label that is not a routing service is returned as is.
	if got := weakRoutingProto("ssdp"); got != "ssdp" {
		t.Errorf("weakRoutingProto(ssdp) = %q, want ssdp", got)
	}
	if mode, oper, ok := dtpService("dtp-nonegotiate/trunk"); !ok || mode != "nonegotiate" || oper != "trunk" {
		t.Errorf("dtpService(dtp-nonegotiate/trunk) = %q, %q, %v", mode, oper, ok)
	}
}

// TestTextQuotesHostileHostname checks that a hostname able to imitate the
// "[…]" annotations, a parenthesised vendor or a second name is quoted in the
// text report, while ordinary names are printed as before.
func TestTextQuotesHostileHostname(t *testing.T) {
	hosts := []model.Host{
		{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05", Hostnames: []string{"pc  [role=dc@CORP]"}},
		{IP: "10.0.0.6", MAC: "aa:bb:cc:00:00:06", Hostnames: []string{"laptop01", "a,b"}, Role: "server", Vendor: "Dell"},
		{IP: "10.0.0.7", MAC: "aa:bb:cc:00:00:07", Hostnames: []string{"x (Dell), 10.0.0.9 dc01"}, Role: "server"},
	}
	var b bytes.Buffer
	Text(&b, hosts)
	Summary(&b, BuildInventory(hosts, nil, nil, nil, nil, nil))
	out := b.String()
	for _, want := range []string{
		`aa:bb:cc:00:00:05 "pc  [role=dc@CORP]"` + "\n", // quoted, and no annotation of its own
		`aa:bb:cc:00:00:06 laptop01,"a,b"  [vendor=Dell role=server]`,
		`Servers: 10.0.0.6 laptop01 (Dell), 10.0.0.7 "x (Dell), 10.0.0.9 dc01"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text missing %q in:\n%s", want, out)
		}
	}
	for _, name := range []string{"nas.local", "FILESRV01", "core-sw", "DESKTOP07", "host_1"} {
		if got := hostLabel(name); got != name {
			t.Errorf("hostLabel(%q) = %q, want it unchanged", name, got)
		}
	}
}

// TestMDTextEntity: "&" is escaped, so an entity such as "&#x202E;" cannot
// bring back on display the bidi override cleanText removed.
func TestMDTextEntity(t *testing.T) {
	if got := mdText("a&#x202E;fdp.exe"); got != `a\&\#x202E;fdp.exe` {
		t.Errorf("mdText = %q", got)
	}
}

// TestTruncatedLine checks that the store caps that dropped data are reported
// in the text (with and without -summary), Markdown and JSON outputs, sorted
// by cap, and that nothing is said when no cap dropped anything.
func TestTruncatedLine(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05"}}
	trunc := map[string]int{"host-names": 3, "facts:gateway": 12, "wanted-ips": 0}
	inv := BuildInventory(hosts, nil, nil, nil, nil, trunc)
	if want := map[string]int{"host-names": 3, "facts:gateway": 12}; !reflect.DeepEqual(inv.Truncated, want) {
		t.Errorf("inv.Truncated = %v, want %v (zero counts left out)", inv.Truncated, want)
	}
	trunc["host-names"] = 99
	if inv.Truncated["host-names"] != 3 {
		t.Error("inv.Truncated aliases the caller's map")
	}
	const line = "Truncated (cap reached, oldest kept): facts:gateway=+12, host-names=+3"

	var sum, text, md, js bytes.Buffer
	if err := Render(&sum, "text", inv, hosts, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sum.String(), "  "+line+"\n") {
		t.Errorf("summary missing %q in:\n%s", line, sum.String())
	}
	if err := Render(&text, "text", inv, hosts, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "WARNING: "+line+"\n") {
		t.Errorf("text missing %q in:\n%s", line, text.String())
	}
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), line+".\n") {
		t.Errorf("markdown missing %q in:\n%s", line, md.String())
	}
	if err := JSON(&js, inv); err != nil {
		t.Fatal(err)
	}
	var back struct {
		Truncated map[string]int `json:"truncated"`
	}
	if err := json.Unmarshal(js.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Truncated, inv.Truncated) {
		t.Errorf("JSON truncated = %v, want %v", back.Truncated, inv.Truncated)
	}

	// Nothing dropped (nil, or only zero counts): no line, no JSON key.
	for _, none := range []map[string]int{nil, {"facts:gateway": 0}} {
		clean := BuildInventory(hosts, nil, nil, nil, nil, none)
		var out bytes.Buffer
		for _, f := range []string{"text", "json", "md"} {
			if err := Render(&out, f, clean, hosts, true); err != nil {
				t.Fatal(err)
			}
		}
		if err := Render(&out, "text", clean, hosts, false); err != nil {
			t.Fatal(err)
		}
		if s := out.String(); strings.Contains(s, "Truncated") || strings.Contains(s, "truncated") {
			t.Errorf("truncation reported with %v:\n%s", none, s)
		}
	}
}

// TestTextQuotesHostileAnnotations checks that a model, vendor, OS, domain or
// service able to imitate the "[…]" annotations is quoted in the text report
// and its Summary, while ordinary values (spaces and commas included) are
// printed as before.
func TestTextQuotesHostileAnnotations(t *testing.T) {
	hosts := []model.Host{
		{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05", Device: "x] [role=dc@CORP", Role: "server"},
		{IP: "10.0.0.1", MAC: "00:00:0c:07:ac:0a", Vendor: "HSRP virtual, group 10", Role: "network-device"},
		{IP: "10.0.0.6", MAC: "aa:bb:cc:00:00:06", Vendor: `Dell) (role=dc`, Role: "server",
			OS: "Windows", OSConfidence: 0.9, OSSignals: []string{"ttl:128", "dhcp:x]y"},
			Domain: "CORP@EVIL", Services: []string{"afp", "svc=x"}},
		{IP: "10.0.0.7", MAC: "aa:bb:cc:00:00:07", Vendor: "Dell", Device: "cisco WS-C2960", Domain: "CORP", Role: "dc",
			OS: "Windows", OSConfidence: 0.95, OSSignals: []string{"browser:Windows 10/11 / Server 2016+", "ttl:128"}},
	}
	facts := []store.NetFact{
		{Kind: "gateway", Value: "10.0.0.6"},
		{Kind: "domain", Value: "corp.local"},
		{Kind: "domain", Value: "a=b"},
		{Kind: "stp-root", Value: "x] [y"},
		{Kind: "mgmt-ip", Value: "10.0.0.3 (sw@core)"},
		{Kind: "route", Value: "10.20.0.0/16"},
	}
	queriers := map[string][]string{"x=y": {"10.0.0.70"}}
	var b bytes.Buffer
	Text(&b, hosts)
	Summary(&b, BuildInventory(hosts, queriers, nil, facts, nil, nil))
	out := b.String()
	for _, want := range []string{
		`[model="x] [role=dc@CORP" role=server]`,
		`[vendor=HSRP virtual, group 10 role=network-device]`,
		`[os=Windows(90%)[ttl:128+"dhcp:x]y"] vendor="Dell) (role=dc" role=server@"CORP@EVIL" svc=afp,"svc=x"]`,
		`[os=Windows(95%)[browser:Windows 10/11 / Server 2016++ttl:128] model=cisco WS-C2960 vendor=Dell role=dc@CORP]`,
		`10.0.0.6 ("Dell) (role=dc")`,
		"DHCP domain: corp.local, \"a=b\"\n",
		"STP root bridge: \"x] [y\"\n",
		"Management IPs (CDP/LLDP): 10.0.0.3 (\"sw@core\")\n",
		"Advertised routes (RIP/RIPng): 10.20.0.0/16\n",
		"Poisoning candidate (queried, unseen): \"x=y\" (asked by 10.0.0.70)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text missing %q in:\n%s", want, out)
		}
	}
	for _, v := range []string{"HSRP virtual, group 10", "Raspberry Pi", "QEMU/KVM", "FILESRV01<20>", "ospf-area-0.0.0.0/auth-none", "LAB (revision 42, updater 10.0.0.3)"} {
		if got := tagValue(v); got != v {
			t.Errorf("tagValue(%q) = %q, want it unchanged", v, got)
		}
	}
}

// TestListValueQuotesSeparators: a value printed in a list or beside
// parentheses is quoted when it holds a separator, so it cannot pass for two
// entries; a plain value is unchanged.
func TestListValueQuotesSeparators(t *testing.T) {
	for in, want := range map[string]string{
		"smb":                         "smb",
		"ospf-area-0.0.0.0/auth-none": "ospf-area-0.0.0.0/auth-none",
		"afp,smb":                     `"afp,smb"`,
		"sw), 10.9.9.9 (evil":         `"sw), 10.9.9.9 (evil"`,
	} {
		if got := listValue(in); got != want {
			t.Errorf("listValue(%q) = %s, want %s", in, got, want)
		}
	}
}

// TestSequentialConflictAnnotated: a Sequential conflict (MACs seen one after
// another) is annotated with the sighting windows, never left out: it stays a
// WARNING, a finding, a contested priority target and a "contested" graph
// node, since a takeover of a quiet host looks the same to a passive sensor.
func TestSequentialConflictAnnotated(t *testing.T) {
	t0 := time.Date(2026, 3, 4, 9, 0, 0, 0, time.UTC)
	hosts := []model.Host{{IP: "10.0.0.40", MAC: "bb:bb:bb:bb:bb:0b"}}
	conflicts := []store.IPConflict{
		{IP: "10.0.0.2", MACs: []string{"aa:aa:aa:aa:aa:aa", "cc:cc:cc:cc:cc:cc"}},
		{IP: "10.0.0.40", MACs: []string{"aa:aa:aa:aa:aa:0a", "bb:bb:bb:bb:bb:0b"}, Sequential: true,
			Seen: []store.ConflictSighting{
				{MAC: "bb:bb:bb:bb:bb:0b", First: t0, Last: t0.Add(5 * time.Minute)},
				{MAC: "aa:aa:aa:aa:aa:0a", First: t0.Add(time.Hour), Last: t0.Add(2 * time.Hour)},
			}},
	}
	inv := BuildInventory(hosts, nil, nil, nil, conflicts, nil)
	const windows = "bb:bb:bb:bb:bb:0b (2026-03-04T09:00:00Z – 2026-03-04T09:05:00Z), aa:aa:aa:aa:aa:0a (2026-03-04T10:00:00Z – 2026-03-04T11:00:00Z)"

	var text bytes.Buffer
	if err := Render(&text, "text", inv, hosts, false); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(text.String(), "WARNING: IP conflict"); n != 2 || !strings.Contains(text.String(), reusedLabel+"; "+windows) {
		t.Errorf("default text should warn about both, the reused one annotated (%d warnings):\n%s", n, text.String())
	}

	var sum bytes.Buffer
	Summary(&sum, inv)
	if !strings.Contains(sum.String(), "  IP conflict: 10.0.0.40 claimed by ") || !strings.Contains(sum.String(), reusedLabel) {
		t.Errorf("summary lacks the annotated conflict:\n%s", sum.String())
	}
	if f := findingsLine(inv); !strings.Contains(f, "2 IP conflict") {
		t.Errorf("findingsLine = %q, want 2 IP conflicts", f)
	}
	found := false
	for _, line := range priorityTargets(inv) {
		if strings.Contains(line, "10.0.0.40") && strings.Contains(line, "contested") {
			found = true
		}
	}
	if !found {
		t.Errorf("the reused IP is not a contested priority target: %v", priorityTargets(inv))
	}

	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "- `10.0.0.40` claimed by") || !strings.Contains(md.String(), "sightings do not overlap") {
		t.Errorf("markdown lacks the annotated conflict:\n%s", md.String())
	}

	var js bytes.Buffer
	if err := JSON(&js, inv); err != nil {
		t.Fatal(err)
	}
	var back struct {
		Conflicts []store.IPConflict `json:"conflicts"`
	}
	if err := json.Unmarshal(js.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Conflicts) != 2 || back.Conflicts[0].Sequential || !back.Conflicts[1].Sequential || len(back.Conflicts[1].Seen) != 2 {
		t.Errorf("JSON conflicts = %+v", back.Conflicts)
	}

	for _, n := range BuildGraph(inv).Nodes {
		if n.Type == "ip" && (n.ID == "ip:10.0.0.2" || n.ID == "ip:10.0.0.40") && n.Attr["kind"] != "contested" {
			t.Errorf("graph node %s kind = %q, want contested", n.ID, n.Attr["kind"])
		}
	}
}

// TestSequentialNotDowngradedWhenInfraTruncated: with an infrastructure cap
// hit, a real gateway/DNS/DHCP server/VIP may be missing from the lists, so a
// Sequential conflict loses its annotation.
func TestSequentialNotDowngradedWhenInfraTruncated(t *testing.T) {
	for _, k := range []string{"facts:gateway", "facts:dns", "facts:dhcp-server", "facts:mgmt-ip", "vrrp-pairs", "ip-macs", "conflict-ips"} {
		c := []store.IPConflict{{IP: "10.0.0.40", MACs: []string{"aa:aa:aa:aa:aa:0a", "bb:bb:bb:bb:bb:0b"}, Sequential: true}}
		inv := BuildInventory(nil, nil, nil, nil, c, map[string]int{k: 3})
		if len(inv.Conflicts) != 1 || inv.Conflicts[0].Sequential {
			t.Errorf("%s truncated: conflicts = %+v, want not Sequential", k, inv.Conflicts)
		}
	}
}

// TestHostWithSeveralIPs: a MAC that answered for several addresses shows them
// all in every format, the primary first; JSON keeps "ip" as the first and
// adds "ips"; and an ARP-requested secondary address is not a silent host.
func TestHostWithSeveralIPs(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.5", IPs: []string{"10.0.0.5", "10.0.0.9", "10.0.0.7"}, MAC: "aa:bb:cc:00:00:05"}}
	hosts[0].Hostnames = []string{"router1"}
	// The host asks for a name from two of its addresses: one queried edge.
	queriers := map[string][]string{"wpad": {"10.0.0.5", "10.0.0.7"}}
	// A DNS server, not a gateway: a gateway plus other IPs on one MAC is
	// flagged as a possible ARP spoof and never named (arpspoof_test.go).
	facts := []store.NetFact{{Kind: "dns", Value: "10.0.0.9"}}
	inv := BuildInventory(hosts, queriers, []string{"10.0.0.9", "10.0.0.8"}, facts, nil, nil)
	if !reflect.DeepEqual(inv.SilentHosts, []string{"10.0.0.8"}) {
		t.Errorf("SilentHosts = %v, want only 10.0.0.8", inv.SilentHosts)
	}
	want := map[string]string{
		"text":    "also=10.0.0.9,10.0.0.7", // and the DNS line names the host:
		"summary": "DNS servers: 10.0.0.9 (router1)",
		"md":      "| 10.0.0.5, 10.0.0.9, 10.0.0.7 |",
		"csv":     ",10.0.0.5|10.0.0.9|10.0.0.7\n",
		"json":    `"ips":["10.0.0.5","10.0.0.9","10.0.0.7"]`,
		// The host owns its DNS address: no separate ip: node.
		"graph":   `"infra":"dns","ip":"10.0.0.5","ips":"10.0.0.5,10.0.0.9,10.0.0.7"`,
		"graphml": `<key id="n_ips" for="node" attr.name="ips"`,
	}
	for format, sub := range want {
		var b bytes.Buffer
		summary := format == "summary"
		if summary {
			format = "text"
		}
		if err := Render(&b, format, inv, hosts, summary); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		out := b.String()
		if format == "json" || format == "graph" {
			var c bytes.Buffer
			if err := json.Compact(&c, b.Bytes()); err != nil {
				t.Fatalf("%s: %v", format, err)
			}
			out = c.String()
		}
		if !strings.Contains(out, sub) {
			t.Errorf("%s output lacks %q:\n%s", format, sub, b.String())
		}
		if format == "graph" && (strings.Contains(out, `"ip:10.0.0.9"`) || strings.Count(out, `"type":"queried"`) != 1) {
			t.Errorf("graph has an ip: node for an address the host owns, or not one queried edge:\n%s", out)
		}
	}
}

// TestOutOfScopeCounts: the ROE filter's removal counts show in the summary,
// the Markdown report and the JSON, as numbers only, and nowhere when none.
func TestOutOfScopeCounts(t *testing.T) {
	inv := BuildInventory(nil, nil, nil, nil, nil, nil)
	inv.OutOfScope = map[string]int{"summary": 3, "gateway": 1, "dns": 0}
	var s, m, j bytes.Buffer
	Summary(&s, inv)
	if err := Markdown(&m, inv); err != nil {
		t.Fatal(err)
	}
	if err := JSON(&j, inv); err != nil {
		t.Fatal(err)
	}
	want := outOfScopeLabel + "gateway=1, summary=3"
	if !strings.Contains(s.String(), want) || !strings.Contains(m.String(), want) {
		t.Errorf("summary or Markdown lacks %q:\n%s\n%s", want, s.String(), m.String())
	}
	if !strings.Contains(j.String(), `"out_of_scope_removed"`) || !strings.Contains(j.String(), `"gateway": 1`) {
		t.Errorf("JSON lacks the counts:\n%s", j.String())
	}
	inv.OutOfScope = nil
	s.Reset()
	j.Reset()
	Summary(&s, inv)
	if err := JSON(&j, inv); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s.String(), outOfScopeLabel) || strings.Contains(j.String(), "out_of_scope_removed") {
		t.Errorf("counts shown with none removed:\n%s\n%s", s.String(), j.String())
	}
}

// TestUnresolvedNamesFQDN: a host known by its fully qualified name (DHCPv6
// Client FQDN) answers a lookup for its short name, so it is not reported as
// unseen; an unrelated short name still is.
func TestUnresolvedNamesFQDN(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.5", Hostnames: []string{"pc1.corp.example"}}}
	got := unresolvedNames(hosts, map[string][]string{"PC1": {"10.0.0.9"}, "PC2": {"10.0.0.9"}, "corp": {"10.0.0.9"}})
	var names []string
	for _, u := range got {
		names = append(names, u.Name)
	}
	if want := []string{"PC2", "corp"}; !reflect.DeepEqual(names, want) {
		t.Errorf("unseen names = %v, want %v", names, want)
	}
}

// TestAdvertisedIPv6Prefixes checks the "ipv6-prefix" facts surface in the
// inventory (sorted by address, then mask length, an unparseable value last),
// the JSON, the text summary and the Markdown infrastructure list.
func TestAdvertisedIPv6Prefixes(t *testing.T) {
	facts := []store.NetFact{
		{Kind: "ipv6-prefix", Value: "2001:db8:2::/64"},
		{Kind: "ipv6-prefix", Value: "junk"},
		{Kind: "ipv6-prefix", Value: "2001:db8:1::/64"},
		{Kind: "ipv6-prefix", Value: "2001:db8:1::/48"},
	}
	inv := BuildInventory(nil, nil, nil, facts, nil, nil)
	want := []string{"2001:db8:1::/48", "2001:db8:1::/64", "2001:db8:2::/64", "junk"}
	if !equalStrings(inv.IPv6Prefixes, want) {
		t.Fatalf("IPv6Prefixes = %v, want %v", inv.IPv6Prefixes, want)
	}

	var sum bytes.Buffer
	Summary(&sum, inv)
	if w := "  Advertised IPv6 prefixes (NDP): 2001:db8:1::/48, 2001:db8:1::/64, 2001:db8:2::/64, junk"; !strings.Contains(sum.String(), w) {
		t.Errorf("summary missing %q in:\n%s", w, sum.String())
	}
	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if w := "- **Advertised IPv6 prefixes (NDP):** 2001:db8:1::/48, 2001:db8:1::/64, 2001:db8:2::/64, junk"; !strings.Contains(md.String(), w) {
		t.Errorf("markdown missing %q in:\n%s", w, md.String())
	}
	js, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"ipv6_prefixes":["2001:db8:1::/48","2001:db8:1::/64","2001:db8:2::/64","junk"]`) {
		t.Errorf("json missing ipv6_prefixes: %s", js)
	}
	// Without the facts, nothing is rendered or serialised.
	empty := BuildInventory(nil, nil, nil, nil, nil, nil)
	var s2 bytes.Buffer
	Summary(&s2, empty)
	js, _ = json.Marshal(empty)
	if strings.Contains(s2.String(), "IPv6 prefixes") || strings.Contains(string(js), "ipv6_prefixes") {
		t.Errorf("empty inventory mentions IPv6 prefixes:\n%s\n%s", s2.String(), js)
	}
}

// TestSortRoutesMixedIPv4IPv6: RIP (IPv4) and RIPng (IPv6) routes share one
// list, ordered numerically by address then length, IPv4 first. IPv6 prefixes
// that differ only late in the address, or sit under the same address, keep
// their numeric order whatever the input order.
func TestSortRoutesMixedIPv4IPv6(t *testing.T) {
	in := []string{
		"2001:db8::10:0/112", "172.16.0.0/12", "2001:db8::9:0/112", "2001:db8:1::/64",
		"10.30.5.0/24", "2001:db8::/32", "10.20.0.0/16", "2001:db8:1::/48",
	}
	want := []string{
		"10.20.0.0/16", "10.30.5.0/24", "172.16.0.0/12",
		"2001:db8::/32", "2001:db8::9:0/112", "2001:db8::10:0/112", "2001:db8:1::/48", "2001:db8:1::/64",
	}
	if got := sortRoutes(in); !reflect.DeepEqual(got, want) {
		t.Errorf("sortRoutes = %v, want %v", got, want)
	}
}

// TestQueriedNameSpellingsAreOneCandidate: "wpad" over LLMNR and "WPAD" over
// NBT-NS are one name, listed once with every querier and drawn as one node
// with one edge per querier.
func TestQueriedNameSpellingsAreOneCandidate(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.5", IPs: []string{"10.0.0.5", "10.0.0.15"}, MAC: "aa:00:00:00:00:05"}}
	queriers := map[string][]string{
		"wpad":        {"10.0.0.5", "10.0.0.9"},
		"WPAD":        {"10.0.0.5"},
		"Wpad.local.": {"10.0.0.15", "10.0.0.7"},
	}
	want := []UnseenName{{Name: "WPAD", Queriers: []string{"10.0.0.15", "10.0.0.5", "10.0.0.7", "10.0.0.9"}, HighValue: highValueReason("wpad")}}
	for i := 0; i < 20; i++ { // queriers is a map: the spelling must not vary
		if got := unresolvedNames(hosts, queriers); !reflect.DeepEqual(got, want) {
			t.Fatalf("unresolvedNames = %+v, want %+v", got, want)
		}
	}
	// The graph keeps edges unique for "ip:" sources too, even when handed
	// two entries for one node.
	inv := Inventory{QueriedUnseen: []UnseenName{
		{Name: "WPAD", Queriers: []string{"10.0.0.9"}},
		{Name: "wpad", Queriers: []string{"10.0.0.9"}},
	}}
	if g := BuildGraph(inv); len(g.Edges) != 1 || g.Edges[0].ID != "e0" {
		t.Errorf("edges = %+v, want one", g.Edges)
	}
}

// TestSummaryQuotesHostileOS: an unrecognised DHCP vendor class is stored as
// the OS, so it must not forge a gateway or an OS count in the summary.
func TestSummaryQuotesHostileOS(t *testing.T) {
	const gw = "x), 10.0.0.250 (core-rtr, IOS"
	inv := Inventory{
		Hosts: []model.Host{
			{IP: "10.0.0.1", MAC: "aa:00:00:00:00:01", OS: gw},
			{IP: "10.0.0.2", MAC: "aa:00:00:00:00:02", OS: "FreeBSD=40 Solaris"},
			{IP: "10.0.0.3", MAC: "aa:00:00:00:00:03", OS: "Windows"},
			{IP: "10.0.0.4", MAC: "aa:00:00:00:00:04"},
			{IP: "10.0.0.5", MAC: "aa:00:00:00:00:05", OS: "40 Solaris"},
		},
		Gateways: []string{"10.0.0.1"},
	}
	var b bytes.Buffer
	Summary(&b, inv)
	for _, want := range []string{
		"  OS: \"40 Solaris\"=1 \"FreeBSD=40 Solaris\"=1 Windows=1 unknown=1 " + strconv.Quote(gw) + "=1\n",
		"  Gateways: 10.0.0.1 (" + strconv.Quote(gw) + ")\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, b.String())
		}
	}
}

// TestPriorityDCSuspectKeptOffGatewayIP: a host that is also an ARP-spoofing
// suspect has none of its reasons hung on the gateway IP, whether from its role
// or from another suspicion. They move to an address that can only be its own,
// or else it is listed by its MAC.
func TestPriorityDCSuspectKeptOffGatewayIP(t *testing.T) {
	const mac = "aa:00:00:00:00:09"
	const more = ", name-poisoning suspect (a server with several aliases looks the same)" +
		", ARP-sweep suspect (a gateway or monitoring server looks the same)"
	// .2 and .3 are a printer's, .4 the DNS server, .5 the DHCP server, .6 is
	// in a conflict and .7 is a management address: none can be blamed on it.
	shared := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}
	for _, tc := range []struct {
		role string
		own  []string
		want string
	}{
		{"dc", []string{"10.0.0.30"}, "10.0.0.30 (dc1) — domain controller"},
		{"dc", nil, mdCode(mac) + " dc1 — domain controller"},
		{"server", []string{"10.0.0.30"}, "10.0.0.30 (dc1) — server"},
		{"network-device", nil, mdCode(mac) + " dc1 — network device"},
	} {
		inv := Inventory{
			Hosts: []model.Host{
				{IP: "10.0.0.1", IPs: append(append([]string(nil), shared...), tc.own...), MAC: mac, Role: tc.role, Hostnames: []string{"dc1"}},
				{IP: "10.0.0.2", IPs: []string{"10.0.0.2", "10.0.0.3"}, MAC: "aa:00:00:00:00:02", Hostnames: []string{"printer"}},
			},
			Gateways:               []string{"10.0.0.1"},
			DNSServers:             []string{"10.0.0.4"},
			DHCPServers:            []string{"10.0.0.5"},
			Conflicts:              []store.IPConflict{{IP: "10.0.0.6", MACs: []string{mac, "aa:00:00:00:00:66"}}},
			MgmtIPs:                []MgmtAddr{{IP: "10.0.0.7"}},
			SuspectedARPSpoofing:   []ARPSuspect{{MAC: mac, IP: "10.0.0.1", GatewayIPs: []string{"10.0.0.1"}}},
			SuspectedNamePoisoning: []NamePoisoner{{MAC: mac, IP: "10.0.0.1"}},
			SuspectedARPSweeps:     []ARPSweep{{MAC: mac, IP: "10.0.0.1"}},
		}
		got := priorityTargets(inv)
		all := strings.Join(got, "\n")
		if !slices.Contains(got, tc.want+more) || strings.Count(all, "suspect (") != 2 || strings.Contains(all, "(no IP)") {
			t.Errorf("%s, own %v: want the line %q and its reasons nowhere else:\n%s", tc.role, tc.own, tc.want+more, all)
		}
	}

	// A suspect whose primary address is its own is listed under it, also for
	// what it did from the gateway's.
	got := priorityTargets(Inventory{
		Hosts:                []model.Host{{IP: "10.0.0.66", IPs: []string{"10.0.0.1", "10.0.0.66"}, MAC: mac, Role: "dc", Hostnames: []string{"dc1"}}},
		Gateways:             []string{"10.0.0.1"},
		SuspectedARPSpoofing: []ARPSuspect{{MAC: mac, IP: "10.0.0.66", GatewayIPs: []string{"10.0.0.1"}}},
		SuspectedARPSweeps:   []ARPSweep{{MAC: mac, IP: "10.0.0.1"}},
	})
	if len(got) != 2 || !strings.HasPrefix(got[0], "10.0.0.66 (dc1) — domain controller, ") || !strings.Contains(got[0], "ARP-sweep suspect") {
		t.Errorf("own primary address: %q", got)
	}
}

// TestQueriedNameManySpellings: thousands of spellings of one name give one
// entry with every querier once, and the store's slices are left alone.
func TestQueriedNameManySpellings(t *testing.T) {
	const name = "abcdefghijkl"
	queriers, before := map[string][]string{}, map[string][]string{}
	var want []string
	for i := 0; i < 64; i++ {
		want = append(want, fmt.Sprintf("10.0.0.%d", i))
	}
	sort.Strings(want)
	for mask := 0; mask < 1<<len(name); mask++ {
		b := []byte(name)
		for bit := range b {
			if mask&(1<<bit) != 0 {
				b[bit] -= 'a' - 'A'
			}
		}
		// Unsorted, with spare capacity an append could write into.
		qs := append(make([]string, 0, 8), want[(mask+1)%64], want[mask%64])
		queriers[string(b)] = qs
		before[string(b)] = append([]string(nil), qs[:cap(qs)]...)
	}
	got := unresolvedNames(nil, queriers)
	if len(got) != 1 || got[0].Name != strings.ToUpper(name) || !reflect.DeepEqual(got[0].Queriers, want) {
		t.Fatalf("unresolvedNames = %+v, want %s asked by %v", got, strings.ToUpper(name), want)
	}
	for n, qs := range queriers {
		if !reflect.DeepEqual(qs[:cap(qs)], before[n]) {
			t.Fatalf("queriers of %s were changed: %q", n, qs[:cap(qs)])
		}
	}
}

// TestAnsweredByIsCapped: many suspects holding one name are listed up to the
// cap, with the rest counted, in JSON, text and Markdown.
func TestAnsweredByIsCapped(t *testing.T) {
	var hosts []model.Host
	var suspects []NamePoisoner
	for i := 10; i < 30; i++ {
		h := model.Host{IP: fmt.Sprintf("10.0.0.%d", i), MAC: fmt.Sprintf("aa:00:00:00:00:%d", i), Hostnames: []string{"files"}}
		hosts = append(hosts, h)
		suspects = append(suspects, NamePoisoner{MAC: h.MAC, IP: h.IP})
	}
	queriers := map[string][]string{"files": {"10.0.0.5"}, "files.corp.example": {"10.0.0.5"}}
	inv := Inventory{Hosts: hosts, QueriedUnseen: unresolvedNamesExcluding(hosts, queriers, suspects)}
	for _, u := range inv.QueriedUnseen {
		if len(u.AnsweredBy) != 16 || u.AnsweredBy[0] != "10.0.0.10" || u.AnsweredBy[15] != "10.0.0.25" {
			t.Fatalf("%s: answered_by = %v, want the first 16 suspects", u.Name, u.AnsweredBy)
		}
	}
	for format, want := range map[string]string{
		"json": `"answered_by_more": 4`,
		"text": "10.0.0.25 and 4 more)",
		"md":   "10.0.0.25 and 4 more",
	} {
		var b bytes.Buffer
		if err := Render(&b, format, inv, hosts, true); err != nil {
			t.Fatal(err)
		}
		if strings.Count(b.String(), want) != 2 {
			t.Errorf("%s lacks %q for both names:\n%s", format, want, b.String())
		}
	}
}
