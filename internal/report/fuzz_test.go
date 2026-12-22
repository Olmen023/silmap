package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/store"
)

// These fuzzers feed one hostile value into every wire-controlled field of an
// inventory (hostnames, OS and its signals, model, vendor, domain, services,
// queried names and the DHCP/VTP/STP/CDP/RIP facts) and check invariants of
// every report format, not exact output.
//
// In the real pipeline every such value has already been through
// model.CleanText (core.cleanText) before it reaches report, so the fuzzers
// apply that same function. It is used rather than filtering the input with
// unicode.IsPrint, which is stricter: it would hide from the fuzzer characters
// that really reach the reports (U+00A0, U+3000, U+FFFD, U+FFFE, private use,
// combining marks…).
//
// Run one at a time, e.g.:
//
//	go test ./internal/report -run '^$' -fuzz '^FuzzMarkdownReport$' -fuzztime 60s

// coreCleanText is the cleaning core applies (model.CleanText). Like it, it
// also turns invalid UTF-8 into U+FFFD.
func coreCleanText(s string) string { return model.CleanText(s) }

// coreMgmtFact is a copy of core.mgmtFact, which builds the "mgmt-ip" fact.
func coreMgmtFact(ip, device string) string {
	ip = coreCleanText(ip)
	if ip == "" {
		return ""
	}
	if device = coreCleanText(device); device != "" {
		return ip + " (" + device + ")"
	}
	return ip
}

// reportFuzzSeeds are the starting values: Markdown/HTML/entity injection,
// code-span breaking, CSV formulas, forged text annotations, values that
// change the report structure, very long values and invalid UTF-8.
var reportFuzzSeeds = []string{
	"benign",
	"",
	`a\|b`,
	`a\\|b`,
	"a,b",
	`[x](y)`,
	"![x](http://evil/y)",
	"<img src=x onerror=alert(1)>",
	"&#x202E;",
	"&amp;&lt;",
	"x" + string(rune(0x202E)) + "y", // a raw bidi override: cleanText drops it
	"`code`",
	"``",
	"a`b",
	`\`,
	"a\\",
	"=cmd|' /C calc'!A0",
	"+1",
	"-1",
	"@SUM(1)",
	"＝cmd|' /C calc'!A0", // full-width trigger
	"−1",                 // minus sign
	"pc  [role=dc@X]",
	"http://evil.example/x",
	"WwW.evil.example",
	"a@b.example",
	"==x== %%y%% $z$ ^id",
	"line\nbreak\r\n| x |",
	"*_~#!>",
	"wpad",
	"W\uFFFFPAD", // shares the node id of "wpad" once XML-cleaned
	"ospf-area-0.0.0.0/auth-none",
	"dtp-desirable/access",
	fingerprint.LocallyAdministered,
	strings.Repeat("A|[", 400),
	strings.Repeat("é", 300),
	"\xff\xfe\x80invalid",
	"ok\xc3",
	string([]rune{0xFFFE, 0xFFFF}), // kept by cleanText, stripped by sanitizeXML
}

func addReportFuzzSeeds(f *testing.F) {
	for _, s := range reportFuzzSeeds {
		f.Add(s)
	}
}

// Fixed identities of the two hosts. Addresses come from parsed packets, not
// free text, so they are not fuzzed; this also keeps the cross-references
// (gateway, DNS server, conflict, priority targets) stable.
const (
	fuzzIPA  = "10.0.0.10"
	fuzzMACA = "aa:bb:cc:00:00:10"
	fuzzIPB  = "10.0.0.1"
	fuzzMACB = "aa:bb:cc:00:00:01"
)

// fuzzInventory builds the hosts and inventory with v (already cleaned) in
// every wire-controlled text field. It also returns q, the queried-but-unseen
// name derived from v.
func fuzzInventory(v string) ([]model.Host, Inventory, string) {
	seen := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	hosts := []model.Host{
		{
			IP: fuzzIPA, MAC: fuzzMACA, Hostnames: []string{v},
			OS: v, OSConfidence: 0.9, OSSignals: []string{v, "ttl"},
			Device: v, Vendor: v, Domain: v, Role: "dc",
			Services: []string{v}, Sources: []string{"arp", "mdns"},
			FirstSeen: seen, LastSeen: seen.Add(time.Hour),
		},
		{
			// Host B claims the gateway plus a second address: a suspected
			// ARP spoofer, so the suspect warning and graph attribute are
			// exercised by every structure invariant.
			IP: fuzzIPB, IPs: []string{fuzzIPB, "10.0.0.77"}, MAC: fuzzMACB, Hostnames: []string{v},
			OS: v, Vendor: v, Domain: v, Role: "server",
			Sources: []string{"dhcp"}, FirstSeen: seen, LastSeen: seen,
		},
		{
			// Host C holds four names the others queried for (plus v, queried
			// too): a name-poisoning suspect, so its note, section, warning
			// and graph attribute carry the fuzzed value in every format.
			IP: "10.0.0.20", MAC: "aa:bb:cc:00:00:20",
			Hostnames: []string{v, "fz-a", "fz-b", "fz-c", "fz-d"},
			Sources:   []string{"llmnr"}, FirstSeen: seen, LastSeen: seen,
		},
	}
	q := coreCleanText(v + "-q")
	queriers := map[string][]string{
		q: {fuzzIPA}, "wpad": {fuzzIPB}, v: {fuzzIPA},
		"fz-a": {fuzzIPA}, "fz-b": {fuzzIPA}, "fz-c": {fuzzIPB}, "fz-d": {fuzzIPB},
	}
	facts := []store.NetFact{
		{Kind: "gateway", Value: fuzzIPB},
		{Kind: "dns", Value: fuzzIPA},
		{Kind: "dhcp-server", Value: fuzzIPB},
		{Kind: "domain", Value: v},
		{Kind: "vlan", Value: v},
		{Kind: "vtp-vlan", Value: v},
		{Kind: "vtp-domain", Value: coreCleanText(v + " (revision 7)")},
		{Kind: "stp-root", Value: v},
		{Kind: "mgmt-ip", Value: coreMgmtFact("10.0.0.3", v)},
		{Kind: "route", Value: v},
	}
	conflicts := []store.IPConflict{{IP: fuzzIPB, MACs: []string{fuzzMACB, "aa:bb:cc:00:00:66"}}}
	return hosts, BuildInventory(hosts, queriers, []string{"10.0.0.99"}, facts, conflicts, nil), q
}

// structureVaries reports whether v legitimately changes the report structure
// (so a line count may differ from the benign baseline): a hostname equal to
// a queried name hides it from the unseen list, a service shaped like a weak
// routing/DTP label adds a finding, and the "locally administered" vendor adds
// the randomized-MAC group to the summary.
func structureVaries(inv Inventory, v string) bool {
	return len(inv.QueriedUnseen) != 6 || len(inv.SuspectedNamePoisoning) != 1 || len(inv.WeakRoutingAuth) != 0 ||
		len(inv.DTPNegotiable) != 0 || v == fingerprint.LocallyAdministered
}

func renderString(tb testing.TB, format string, inv Inventory) string {
	tb.Helper()
	var b bytes.Buffer
	if err := Render(&b, format, inv, inv.Hosts, false); err != nil {
		tb.Fatalf("Render(%q): %v", format, err)
	}
	return b.String()
}

// mdMarkupLeak scans one Markdown line the way CommonMark reads inline text
// and returns the first unescaped "](" (a link/image), "<" (HTML/autolink),
// "&" (entity), GFM extended autolink trigger ("://", "www." in any case, "@")
// or Obsidian syntax ("==", "%%", "$", "^") outside a code span, or an
// unclosed code span; "" when clean.
// Outside a code span a backslash escapes the next byte (report only ever
// escapes ASCII punctuation, and "\\" is a pair); inside a span every byte is
// literal until the closing backtick (mdCode never emits a backtick inside).
// The report's own template contains none of these sequences, so a hit can
// only come from a value; checking the whole output avoids the false
// positives of searching for the raw value (which legitimately appears inside
// code spans, and short values such as "(" occur in the template).
func mdMarkupLeak(line string) string {
	inCode := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inCode {
			if c == '`' {
				inCode = false
			}
			continue
		}
		switch c {
		case '\\':
			i++
		case '`':
			inCode = true
		case '<', '&', '@', '$', '^':
			return fmt.Sprintf("unescaped %q at byte %d", c, i)
		case ']':
			if i+1 < len(line) && line[i+1] == '(' {
				return fmt.Sprintf("unescaped \"](\" at byte %d", i)
			}
		case ':':
			if strings.HasPrefix(line[i:], "://") {
				return fmt.Sprintf("unescaped \"://\" (autolink) at byte %d", i)
			}
		case '=', '%':
			if i+1 < len(line) && line[i+1] == c {
				return fmt.Sprintf("unescaped %q at byte %d", line[i:i+2], i)
			}
		case 'w', 'W':
			if len(line)-i >= 4 && strings.EqualFold(line[i:i+4], "www.") {
				return fmt.Sprintf("unescaped \"www.\" (autolink) at byte %d", i)
			}
		}
	}
	if inCode {
		return "unclosed code span"
	}
	return ""
}

// checkMarkdown verifies invariants 1 and 2: every host-table row has as many
// unescaped pipes as the header (and the table has one row per host), and no
// line carries link, HTML or entity markup outside a code span. It uses
// unescapedPipes from report_test.go (a "|" preceded by an odd run of
// backslashes is escaped).
func checkMarkdown(out string, nHosts int) error {
	lines := strings.Split(out, "\n")
	hdr := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "| IP | MAC |") {
			hdr = i
			break
		}
	}
	if hdr < 0 {
		return errors.New("host table header not found")
	}
	want := unescapedPipes(lines[hdr])
	rows := 0
	for _, l := range lines[hdr+1:] {
		if l == "" {
			break
		}
		rows++
		if got := unescapedPipes(l); got != want {
			return fmt.Errorf("table row %q has %d unescaped pipes, header has %d", l, got, want)
		}
	}
	if rows != nHosts+1 {
		return fmt.Errorf("host table has %d lines after the header, want %d (separator + one per host)", rows, nHosts+1)
	}
	for i, l := range lines {
		if leak := mdMarkupLeak(l); leak != "" {
			return fmt.Errorf("line %d %q: %s", i+1, l, leak)
		}
	}
	return nil
}

// FuzzMarkdownReport checks invariants 1–3 of the Markdown report: the host
// table keeps its columns, no value produces link/HTML/entity markup outside
// a code span, and no value adds lines (compared with a benign value of the
// same structure).
func FuzzMarkdownReport(f *testing.F) {
	addReportFuzzSeeds(f)
	_, benign, _ := fuzzInventory("benign")
	base := renderString(f, "md", benign)
	if err := checkMarkdown(base, len(benign.Hosts)); err != nil {
		f.Fatalf("benign Markdown already fails the invariants: %v\n%s", err, base)
	}
	baseLines := strings.Count(base, "\n")

	f.Fuzz(func(t *testing.T, raw string) {
		v := coreCleanText(raw)
		_, inv, _ := fuzzInventory(v)
		out := renderString(t, "md", inv)
		if err := checkMarkdown(out, len(inv.Hosts)); err != nil {
			t.Fatalf("value %q: %v\n%s", v, err, out)
		}
		if structureVaries(inv, v) {
			return
		}
		if got := strings.Count(out, "\n"); got != baseLines {
			t.Fatalf("value %q: Markdown has %d lines, benign value has %d\n%s", v, got, baseLines, out)
		}
	})
}

// FuzzTextReport checks invariant 4: the line counts of the text report and
// of the summary do not depend on the values.
func FuzzTextReport(f *testing.F) {
	addReportFuzzSeeds(f)
	render := func(hosts []model.Host, inv Inventory) (text, summary string) {
		var tb, sb bytes.Buffer
		Text(&tb, hosts)
		Summary(&sb, inv)
		return tb.String(), sb.String()
	}
	bh, binv, _ := fuzzInventory("benign")
	bt, bs := render(bh, binv)
	baseText, baseSum := strings.Count(bt, "\n"), strings.Count(bs, "\n")

	f.Fuzz(func(t *testing.T, raw string) {
		v := coreCleanText(raw)
		hosts, inv, _ := fuzzInventory(v)
		text, summary := render(hosts, inv)
		if got := strings.Count(text, "\n"); got != baseText {
			t.Fatalf("value %q: text report has %d lines, benign value has %d\n%s", v, got, baseText, text)
		}
		if structureVaries(inv, v) {
			return
		}
		if got := strings.Count(summary, "\n"); got != baseSum {
			t.Fatalf("value %q: summary has %d lines, benign value has %d\n%s", v, got, baseSum, summary)
		}
	})
}

// fuzzHostFields are the host attributes holding the fuzzed value in the
// graph exporters (host A has a single hostname and a single service, so the
// list attributes decode to exactly [v] once unescaped).
var fuzzHostFields = []string{"hostnames", "os", "vendor", "device", "domain", "services"}

// fuzzGraphDecode reads a graph attribute the way the README says: a list
// attribute (hostnames, services) is split on every "," not preceded by an odd
// run of backslashes and each element unescaped; it must hold exactly one
// element, which is returned. A scalar is returned as is.
func fuzzGraphDecode(field, s string) (string, bool) {
	if field != "hostnames" && field != "services" {
		return s, true
	}
	var parts []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		case s[i] == ',':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(s[i])
		}
	}
	parts = append(parts, cur.String())
	if len(parts) != 1 {
		return "", false
	}
	return parts[0], true
}

// FuzzStructuredReports checks invariants 5–8: the JSON report is valid and
// round-trips the inventory unchanged; the graph JSON is valid and carries
// the values unchanged (list attributes after unescaping); the GraphML parses (and carries the values minus the
// XML-invalid characters sanitizeXML strips); the CSV parses with the same
// number of fields per row, one row per host, and no cell starts with a
// formula trigger; and no format panics or errors.
func FuzzStructuredReports(f *testing.F) {
	addReportFuzzSeeds(f)
	hostID := "host:" + fuzzIPA + "|" + fuzzMACA

	f.Fuzz(func(t *testing.T, raw string) {
		v := coreCleanText(raw)
		hosts, inv, q := fuzzInventory(v)

		// Invariant 8: every format renders without panic or error.
		for _, format := range []string{"text", "json", "md", "csv", "graph", "graphml"} {
			for _, summary := range []bool{false, true} {
				if err := Render(io.Discard, format, inv, hosts, summary); err != nil {
					t.Fatalf("value %q: Render(%q): %v", v, format, err)
				}
			}
		}

		// Invariant 5a: JSON report.
		js := []byte(renderString(t, "json", inv))
		if !json.Valid(js) {
			t.Fatalf("value %q: invalid JSON report\n%s", v, js)
		}
		var back Inventory
		if err := json.Unmarshal(js, &back); err != nil {
			t.Fatalf("value %q: JSON report does not decode: %v", v, err)
		}
		if !reflect.DeepEqual(back, inv) {
			t.Fatalf("value %q: JSON round-trip changed the inventory\n got %+v\nwant %+v", v, back, inv)
		}

		// Invariant 5b: graph JSON.
		gj := []byte(renderString(t, "graph", inv))
		if !json.Valid(gj) {
			t.Fatalf("value %q: invalid graph JSON\n%s", v, gj)
		}
		var g struct {
			Nodes []map[string]any `json:"nodes"`
		}
		if err := json.Unmarshal(gj, &g); err != nil {
			t.Fatalf("value %q: graph JSON does not decode: %v", v, err)
		}
		nodes := map[string]map[string]any{}
		for _, n := range g.Nodes {
			id, _ := n["id"].(string)
			nodes[id] = n
		}
		host := nodes[hostID]
		if host == nil {
			t.Fatalf("value %q: graph JSON lacks node %q", v, hostID)
		}
		for _, k := range fuzzHostFields {
			got, ok := host[k]
			s, _ := got.(string)
			dec, one := fuzzGraphDecode(k, s)
			if v == "" && ok || v != "" && (!one || dec != v) {
				t.Fatalf("value %q: graph JSON %s = %#v (present %v), want %q after unescaping", v, k, got, ok, v)
			}
		}
		// The queried name, when unseen and not merged with "wpad" by case.
		if strings.ToLower(q) != "wpad" {
			for _, u := range inv.QueriedUnseen {
				if u.Name != q {
					continue
				}
				n := nodes[nameID(q)]
				if s, _ := n["name"].(string); s != q {
					t.Fatalf("value %q: graph JSON name node = %#v, want name %q", v, n, q)
				}
			}
		}

		// Invariant 6: GraphML.
		var doc graphmlDoc
		if err := xml.Unmarshal([]byte(renderString(t, "graphml", inv)), &doc); err != nil {
			t.Fatalf("value %q: GraphML does not parse: %v", v, err)
		}
		data, found := map[string]string{}, false
		for _, n := range doc.Graph.Nodes {
			if n.ID == hostID {
				found = true
				for _, d := range n.Data {
					data[d.Key] = d.Value
				}
			}
		}
		if !found {
			t.Fatalf("value %q: GraphML lacks node %q", v, hostID)
		}
		for _, k := range fuzzHostFields {
			got, ok := data["n_"+k]
			want := sanitizeXML(v)
			dec, one := fuzzGraphDecode(k, got)
			if v == "" && ok || v != "" && (!ok || !one || dec != want) {
				t.Fatalf("value %q: GraphML n_%s = %q (present %v), want %q after unescaping", v, k, got, ok, want)
			}
		}

		// Invariant 7: CSV. FieldsPerRecord 0 makes ReadAll require every
		// record to have as many fields as the header.
		records, err := csv.NewReader(strings.NewReader(renderString(t, "csv", inv))).ReadAll()
		if err != nil {
			t.Fatalf("value %q: CSV does not parse: %v", v, err)
		}
		if len(records) != len(hosts)+1 {
			t.Fatalf("value %q: CSV has %d records, want %d (header + one per host)", v, len(records), len(hosts)+1)
		}
		for i, rec := range records {
			for j, c := range rec {
				if r, _ := utf8.DecodeRuneInString(c); c != "" && strings.ContainsRune("=+-@\t\r＝＋－＠﹦﹢﹣−", r) {
					t.Fatalf("value %q: CSV record %d field %d %q starts with a formula trigger", v, i, j, c)
				}
			}
		}
		if got, want := records[1][2], csvList([]string{v}); got != want {
			t.Fatalf("value %q: CSV hostnames = %q, want %q", v, got, want)
		}
	})
}
