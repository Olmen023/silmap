package report

import (
	"bytes"
	"encoding/json"
	"io"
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
	inv := BuildInventory(nil, queriers, nil, nil, nil)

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
	inv := BuildInventory(hosts, nil, wanted, facts, nil)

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
	inv := BuildInventory(hosts, nil, nil, nil, conflicts)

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
	inv := BuildInventory(hosts, nil, nil, facts, conflicts)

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
	// the shortlist too.
	if want := "10.0.0.1 (DC01) — domain controller, gateway, contested — possible ARP spoofing"; !strings.Contains(md.String(), want) {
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
// spreadsheet formula is neutralized with a leading apostrophe.
func TestCSVFormulaInjection(t *testing.T) {
	hosts := []model.Host{
		{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05", Hostnames: []string{"=cmd|'/c calc'!A1"}},
	}
	var b bytes.Buffer
	if err := CSV(&b, hosts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "'=cmd") {
		t.Errorf("formula hostname not neutralized in:\n%s", b.String())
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
	inv := BuildInventory(hosts, queriers, nil, facts, conflicts)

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
	Summary(&b, BuildInventory(hosts, nil, nil, facts, nil))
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
	inv := BuildInventory([]model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05"}}, nil, nil, nil, nil)
	inv.Meta = &Meta{Tool: "silmap v1.2.3", Engagement: "ACME-2026", Operator: "hugo", Generated: gen}

	var md bytes.Buffer
	if err := Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if want := "_silmap v1.2.3 · engagement ACME-2026 · operator hugo · generated 2026-11-19T10:00:00Z_"; !strings.Contains(md.String(), want) {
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
	if got.Meta == nil || got.Meta.Engagement != "ACME-2026" || got.Meta.Operator != "hugo" {
		t.Errorf("json meta = %+v, want engagement ACME-2026 / operator hugo", got.Meta)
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
	if err := Markdown(&b, BuildInventory(hosts, nil, nil, nil, nil)); err != nil {
		t.Fatal(err)
	}
	if want := "Traffic observed from 2026-11-20T09:00:00Z to 2026-11-20T09:30:00Z."; !strings.Contains(b.String(), want) {
		t.Errorf("markdown missing capture window %q in:\n%s", want, b.String())
	}
}

func TestRenderFormats(t *testing.T) {
	inv := BuildInventory(
		[]model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05"}},
		nil, nil, nil, nil,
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
	inv := BuildInventory(hosts, queriers, []string{"10.0.0.42"}, facts, conflicts)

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
		"| 10.0.0.60 | aa:bb:cc:00:00:60 | FILESERV | — | — | — | server@WORKGROUP | — |",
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
	Summary(&b, BuildInventory(hosts, queriers, wantedIPs, facts, conflicts))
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
	hosts := []model.Host{{IP: "10.0.0.2", MAC: "00:00:0c:07:ac:0a"}}
	facts := []store.NetFact{{Kind: "gateway", Value: "10.0.0.1"}}
	conflicts := []store.IPConflict{
		{IP: "10.0.0.1", MACs: []string{"00:00:0c:07:ac:0a", "66:66:66:66:66:66"}},
	}
	inv := BuildInventory(hosts, nil, nil, facts, conflicts)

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
	inv := BuildInventory(nil, nil, nil, nil, conflicts)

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
	inv := BuildInventory(nil, nil, nil, facts, nil)

	want := []string{"10.20.0.0/16", "10.30.5.0/24", "172.16.0.0/12"}
	if !equalStrings(inv.Routes, want) {
		t.Errorf("Routes = %v, want numeric %v", inv.Routes, want)
	}

	var sum bytes.Buffer
	Summary(&sum, inv)
	out := sum.String()
	if want := "  Advertised routes (RIP): 10.20.0.0/16, 10.30.5.0/24, 172.16.0.0/12"; !strings.Contains(out, want) {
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

// TestBuildInventoryExpectedMACs checks that Expected is filled only for
// conflicts with an FHRP virtual MAC, that it is sorted, that the caller's
// input is not mutated, and that JSON omits expected_macs when absent.
func TestBuildInventoryExpectedMACs(t *testing.T) {
	conflicts := []store.IPConflict{
		{IP: "10.0.0.1", MACs: []string{"66:66:66:66:66:66", "00:00:0c:07:ac:0a"}},
		{IP: "10.0.0.2", MACs: []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}},
	}
	origMACs := append([]string(nil), conflicts[0].MACs...)

	inv := BuildInventory(nil, nil, nil, nil, conflicts)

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
