package report

import (
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

// An FHRP virtual MAC holding a gateway and more virtual addresses is no
// suspect, unless another MAC also claims one of them.
func TestFHRPVirtualMACSuspect(t *testing.T) {
	const virtual, real = "00:00:0c:07:ac:01", "00:14:22:00:00:01"
	facts := []store.NetFact{{Kind: "gateway", Value: "10.0.0.1"}}
	host := func(mac string) model.Host {
		return model.Host{MAC: mac, IP: "10.0.0.1", IPs: []string{"10.0.0.1", "10.0.1.1"}}
	}
	suspects := func(hosts []model.Host, conflicts []store.IPConflict) []ARPSuspect {
		return BuildInventory(hosts, nil, nil, facts, conflicts, nil).SuspectedARPSpoofing
	}
	if got := suspects([]model.Host{host(virtual)}, nil); len(got) != 0 {
		t.Errorf("uncontested virtual MAC is a suspect: %+v", got)
	}
	contested := []store.IPConflict{{IP: "10.0.0.1", MACs: []string{virtual, real}}}
	got := suspects([]model.Host{host(virtual), {MAC: real, IP: "10.0.0.1"}}, contested)
	if !slices.ContainsFunc(got, func(s ARPSuspect) bool { return s.MAC == virtual }) {
		t.Errorf("virtual MAC claiming a real gateway is not flagged: %+v", got)
	}
	if got := suspects([]model.Host{host(real)}, nil); len(got) != 1 {
		t.Errorf("real MAC with the same addresses is not flagged: %+v", got)
	}
	// A host without a MAC is not "another MAC".
	if got := suspects([]model.Host{host(virtual), {IP: "10.0.1.1"}}, nil); len(got) != 0 {
		t.Errorf("a MAC-less row counts as a second claimant: %+v", got)
	}
}

func unseenNames(hosts []model.Host, queriers map[string][]string) []string {
	var out []string
	for _, u := range unresolvedNames(hosts, queriers) {
		out = append(out, u.Name)
	}
	return out
}

func asked(names ...string) map[string][]string {
	q := map[string][]string{}
	for _, n := range names {
		q[n] = []string{"10.0.0.70"}
	}
	return q
}

// A domain or workgroup a host announced is known, unless the announcer is a
// name poisoner or the name is high-value.
func TestAnnouncedDomainIsKnown(t *testing.T) {
	dc := model.Host{IP: "10.0.0.2", MAC: "a", Domain: "CORP"}
	if got := unseenNames([]model.Host{dc}, asked("corp", "other")); !slices.Equal(got, []string{"other"}) {
		t.Errorf("unseen = %v, want [other]", got)
	}
	wpad := model.Host{IP: "10.0.0.3", MAC: "b", Domain: "WPAD"}
	if got := unseenNames([]model.Host{wpad}, asked("wpad")); !slices.Equal(got, []string{"wpad"}) {
		t.Errorf("unseen = %v, a high-value name must stay", got)
	}
	poisoner := model.Host{IP: "10.0.0.66", MAC: "c", Domain: "CORP", Hostnames: []string{"a1", "a2", "a3", "a4"}}
	if got := unseenNames([]model.Host{poisoner}, asked("corp", "a1", "a2", "a3", "a4")); !slices.Contains(got, "corp") {
		t.Errorf("unseen = %v, a poisoner's domain must not hide a name", got)
	}
}

// NetBIOS cuts names to 15 bytes.
func TestTruncatedNetBIOSNameIsKnown(t *testing.T) {
	const long = "madrid-filesrv-01" // 17 bytes
	server := model.Host{IP: "10.0.0.2", MAC: "a", Hostnames: []string{strings.ToUpper(long[:15])}, Sources: []string{"nbt-ns"}}
	if got := unseenNames([]model.Host{server}, asked(long, "madrid-other-server")); !slices.Equal(got, []string{"madrid-other-server"}) {
		t.Errorf("unseen = %v, want the other name only", got)
	}
	// A shorter hostname is not a cut form.
	short := model.Host{IP: "10.0.0.2", MAC: "a", Hostnames: []string{long[:14]}, Sources: []string{"nbt-ns"}}
	if got := unseenNames([]model.Host{short}, asked(long)); len(got) != 1 {
		t.Errorf("unseen = %v, a 14-byte hostname is no cut", got)
	}
	// Neither is a 15-byte name the host gave over another protocol.
	mdns := model.Host{IP: "10.0.0.2", MAC: "a", Hostnames: []string{long[:15]}, Sources: []string{"mdns", "dhcp"}}
	if got := unseenNames([]model.Host{mdns}, asked(long)); len(got) != 1 {
		t.Errorf("unseen = %v, want the name kept without NetBIOS", got)
	}
	// A dotted name is not a NetBIOS name.
	if got := unseenNames([]model.Host{server}, asked(long+".corp.example")); len(got) != 1 {
		t.Errorf("unseen = %v, want the qualified name", got)
	}
	// A high-value name stays, however it is spelled.
	wpad := model.Host{IP: "10.0.0.2", MAC: "a", Hostnames: []string{"wpad"}}
	if got := unseenNames([]model.Host{wpad}, asked("wpad")); len(got) != 0 {
		t.Errorf("unseen = %v", got)
	}
	// A suspected poisoner holding the name keeps it a candidate, even when an
	// ordinary host holds it too.
	p := model.Host{IP: "10.0.0.66", MAC: "c", Hostnames: []string{long[:15], "a2", "a3", "a4"}}
	got := unresolvedNames([]model.Host{server, p}, asked(long, "a2", "a3", "a4"))
	if !slices.ContainsFunc(got, func(u UnseenName) bool { return u.Name == long && len(u.AnsweredBy) == 1 }) {
		t.Errorf("unseen = %+v, the poisoned long name must stay", got)
	}
	// A cut inside a multi-byte character is not matched.
	const utf = "aaaaaaaaaaaaaaéx" // é takes bytes 14 and 15
	for _, hn := range []string{utf[:14] + "�", utf[:15], utf[:14] + "z"} {
		h := model.Host{IP: "10.0.0.2", MAC: "a", Hostnames: []string{hn}, Sources: []string{"browser"}}
		if got := unseenNames([]model.Host{h}, asked(utf)); len(got) != 1 {
			t.Errorf("hostname %q: unseen = %q, want the name kept", hn, got)
		}
	}
}

// Printed OS confidence never claims certainty; JSON and graphs keep the value.
func TestPrintedConfidenceCappedAt99(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.2", MAC: "a", OS: "Windows", OSConfidence: 0.999}}
	inv := BuildInventory(hosts, nil, nil, nil, nil, nil)
	render := func(format string) string {
		var b strings.Builder
		if err := Render(&b, format, inv, hosts, false); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for format, want := range map[string]string{"text": "os=Windows(99%)", "md": "Windows (99%)"} {
		if out := render(format); !strings.Contains(out, want) || strings.Contains(out, "100%") {
			t.Errorf("%s lacks %q:\n%s", format, want, out)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(render("csv"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rows[1], "0.99") {
		t.Errorf("csv row = %q, want 0.99", rows[1])
	}
	for _, format := range []string{"json", "graph", "graphml"} {
		if out := render(format); !strings.Contains(out, "0.999") {
			t.Errorf("%s lost the exact confidence:\n%s", format, out)
		}
	}
}

func TestDHCPServerIsNotSilent(t *testing.T) {
	facts := []store.NetFact{{Kind: "dhcp-server", Value: "10.0.0.2"}}
	inv := BuildInventory(nil, nil, []string{"10.0.0.2", "10.0.0.3"}, facts, nil, nil)
	if !slices.Equal(inv.SilentHosts, []string{"10.0.0.3"}) {
		t.Errorf("silent = %v, want only 10.0.0.3", inv.SilentHosts)
	}
}

// A name-poisoning suspect without a MAC (seen only routed) is named by its IP.
func TestNamePoisonerNoteWithoutMAC(t *testing.T) {
	id := func(s string) string { return "<" + s + ">" }
	got := namePoisonerNote(NamePoisoner{IP: "10.0.0.66", Names: []string{"a"}}, id)
	if !strings.HasPrefix(got, "<10.0.0.66> holds 1 names") {
		t.Errorf("note = %q", got)
	}
}

// The contested addresses counted for a suspect are bounded, and never leave
// out the gateway.
func TestContestedAddressesBounded(t *testing.T) {
	const mac = "02:00:00:00:00:66"
	var conflicts []store.IPConflict
	for i := range 3 * store.MaxPerHost {
		conflicts = append(conflicts, store.IPConflict{IP: fmt.Sprintf("10.0.0.%d", i+1), MACs: []string{"02:00:00:00:00:01", mac}})
	}
	facts := []store.NetFact{{Kind: "gateway", Value: "10.0.0.190"}}
	got := BuildInventory([]model.Host{{MAC: mac, IP: "10.0.0.66"}}, nil, nil, facts, conflicts, nil).SuspectedARPSpoofing
	if len(got) != 1 || !slices.Equal(got[0].GatewayIPs, []string{"10.0.0.190"}) || len(got[0].OtherIPs) != store.MaxPerHost {
		t.Errorf("suspects = %+v, want one with its gateway and %d addresses", got, store.MaxPerHost)
	}
}
