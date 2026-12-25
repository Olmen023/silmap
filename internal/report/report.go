// Package report renders the passive inventory for the operator.
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/store"
)

// sortIPs returns the IPs sorted by numeric value (IPv4/IPv6 via the 16-byte
// form), so a list of addresses reads and diffs in order rather than by string
// (which puts 10.0.0.20 before 10.0.0.3). Unparseable values fall back to a
// string compare. The input is not mutated.
func sortIPs(ips []string) []string {
	out := append([]string(nil), ips...)
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i], out[j]) })
	return out
}

// ipLess compares two IP strings numerically (IPv4/IPv6 via the 16-byte form),
// falling back to a string compare for unparseable values.
func ipLess(a, b string) bool {
	pa, pb := net.ParseIP(a), net.ParseIP(b)
	if pa == nil || pb == nil {
		return a < b
	}
	return bytes.Compare(pa.To16(), pb.To16()) < 0
}

// Text writes a human-readable inventory to w: one line per host with its
// IP, MAC, hostnames and, in brackets, any derived OS / role / domain /
// service annotations.
func Text(w io.Writer, hosts []model.Host) {
	fmt.Fprintf(w, "Passive inventory — %d host(s)\n", len(hosts))
	for _, h := range hosts {
		line := fmt.Sprintf("%-15s %-17s", h.IP, h.MAC)
		if len(h.Hostnames) > 0 {
			names := make([]string, len(h.Hostnames))
			for i, n := range h.Hostnames {
				names[i] = hostLabel(n)
			}
			line += " " + strings.Join(names, ",")
		}
		if tags := annotations(h); len(tags) > 0 {
			line += "  [" + strings.Join(tags, " ") + "]"
		}
		fmt.Fprintln(w, line)
	}
}

// hostLabel renders an untrusted hostname for the text report. An ordinary
// name is shown as is; one containing whitespace, brackets, parentheses, "=",
// "@", a comma, a quote or a backslash is shown Go-quoted, so it cannot pass
// for the "[os=… role=…]" annotations, a vendor in parentheses or a second
// hostname.
func hostLabel(s string) string {
	if strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("[]()=@,\"\\", r)
	}) < 0 {
		return s
	}
	return strconv.Quote(s)
}

// tagValue renders an untrusted value for the text report: inside the
// "[…]" annotations and in the Summary lines. A value holding "[", "]", "=",
// "@", a double quote or a backslash is shown Go-quoted, so it cannot close
// the brackets or pass for another "key=value" / "role@domain" tag (a model
// "x] [role=dc@CORP"); any other value is shown as is. Spaces and commas do
// not trigger quoting, so ordinary values ("HSRP virtual, group 10") read
// unchanged.
func tagValue(s string) string {
	if !strings.ContainsAny(s, "[]=@\"\\") {
		return s
	}
	return strconv.Quote(s)
}

// tagValues applies tagValue to each value.
func tagValues(vals []string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = tagValue(v)
	}
	return out
}

// listValue is tagValue for a value printed inside a list or next to
// parentheses (services joined by ",", OS signals, "ip (device)", "name
// (asked by …)"): it also quotes on ",", "(" and ")", so a crafted "afp,smb"
// or "sw), 10.9.9.9 (evil" cannot pass for two entries. "+" (the OS-signal
// separator) is not a trigger: real signals contain it ("Server 2016+").
func listValue(s string) string {
	if !strings.ContainsAny(s, "[]=@\"\\,()") {
		return s
	}
	return strconv.Quote(s)
}

// listValues applies listValue to each value.
func listValues(vals []string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = listValue(v)
	}
	return out
}

// shownConfidence is the OS confidence as text, Markdown and CSV print it:
// never above 0.99, since a passive guess is not certainty. JSON and the graph
// formats keep the exact value.
func shownConfidence(c float64) float64 { return min(c, 0.99) }

func annotations(h model.Host) []string {
	var tags []string
	if extra := otherIPs(h); len(extra) > 0 {
		tags = append(tags, "also="+strings.Join(listValues(extra), ","))
	}
	if h.OS != "" {
		tag := "os=" + tagValue(h.OS)
		if h.OSConfidence > 0 {
			tag += fmt.Sprintf("(%.0f%%)", shownConfidence(h.OSConfidence)*100)
		}
		// More than one independent signal backing the family means the guess
		// is corroborated; show the signals so the confidence is auditable.
		if len(h.OSSignals) > 1 {
			tag += "[" + strings.Join(listValues(h.OSSignals), "+") + "]"
		}
		tags = append(tags, tag)
	}
	if h.Device != "" {
		tags = append(tags, "model="+tagValue(h.Device))
	}
	if h.Vendor != "" {
		tags = append(tags, "vendor="+tagValue(h.Vendor))
	}
	switch {
	case h.Role != "" && h.Domain != "":
		tags = append(tags, "role="+tagValue(h.Role)+"@"+tagValue(h.Domain))
	case h.Role != "":
		tags = append(tags, "role="+tagValue(h.Role))
	case h.Domain != "":
		tags = append(tags, "domain="+tagValue(h.Domain))
	}
	if len(h.Services) > 0 {
		tags = append(tags, "svc="+strings.Join(listValues(h.Services), ","))
	}
	if len(h.Sources) > 1 {
		tags = append(tags, fmt.Sprintf("via=%d", len(h.Sources)))
	}
	return tags
}

// Summary writes a grouped, operator-focused view of the inventory: an OS
// breakdown and the high-value groups a red-teamer prioritizes — domain
// controllers, servers and virtual machines.
func Summary(w io.Writer, inv Inventory) {
	hosts := inv.Hosts
	osCount := map[string]int{}
	var dcs, servers, netDevices, phones, vms, randomized []model.Host
	for _, h := range hosts {
		os := h.OS
		if os == "" {
			os = "unknown"
		}
		osCount[os]++
		switch h.Role {
		case "dc":
			dcs = append(dcs, h)
		case "server":
			servers = append(servers, h)
		case "network-device", "wifi-ap":
			netDevices = append(netDevices, h)
		case "phone":
			phones = append(phones, h)
		}
		if fingerprint.IsVirtualVendor(h.Vendor) {
			vms = append(vms, h)
		}
		// A locally-administered (typically randomized) MAC hides the real NIC
		// vendor — a modern privacy-randomizing client, or a forged/spoofed
		// address. Group these so an operator can see which hosts conceal their
		// hardware identity.
		if h.Vendor == fingerprint.LocallyAdministered {
			randomized = append(randomized, h)
		}
	}
	fmt.Fprintf(w, "\nSummary — %d host(s)\n", len(hosts))
	if from, to, ok := captureWindow(hosts); ok {
		fmt.Fprintf(w, "  Observed: %s to %s\n", from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
	}
	if f := findingsLine(inv); f != "" {
		fmt.Fprintf(w, "  Findings: %s\n", f)
	}
	if t := truncatedCounts(inv.Truncated); t != "" {
		fmt.Fprintf(w, "  %s%s\n", truncatedLabel, t)
	}
	if o := removedCounts(inv.OutOfScope); o != "" {
		fmt.Fprintf(w, "  %s%s\n", outOfScopeLabel, o)
	}
	fmt.Fprintf(w, "  OS: %s\n", joinCounts(osCount))
	group(w, "Domain controllers", dcs)
	group(w, "Servers", servers)
	groupIfAny(w, "Network devices", netDevices)
	groupIfAny(w, "Phones", phones)
	group(w, "Virtual machines", vms)
	groupIfAny(w, "Randomized / locally-administered MACs", randomized)

	// Infrastructure leaked passively by DHCP. Each IP is cross-referenced
	// against the host graph, so an infrastructure address that also announced
	// itself is shown with its identity.
	if len(inv.Gateways) > 0 {
		fmt.Fprintf(w, "  Gateways: %s\n", strings.Join(annotateIPs(inv.Gateways, inv, hostLabel, listValue), ", "))
	}
	if len(inv.DNSServers) > 0 {
		fmt.Fprintf(w, "  DNS servers: %s\n", strings.Join(annotateIPs(inv.DNSServers, inv, hostLabel, listValue), ", "))
	}
	if len(inv.DHCPServers) > 0 {
		fmt.Fprintf(w, "  DHCP servers: %s\n", strings.Join(annotateIPs(inv.DHCPServers, inv, hostLabel, listValue), ", "))
	}
	if len(inv.Domains) > 0 {
		fmt.Fprintf(w, "  DHCP domain: %s\n", strings.Join(listValues(inv.Domains), ", "))
	}
	if len(inv.VLANs) > 0 {
		fmt.Fprintf(w, "  VLANs: %s\n", strings.Join(inv.VLANs, ", "))
	}
	if len(inv.VTPVLANs) > 0 {
		fmt.Fprintf(w, "  VTP VLANs: %s\n", strings.Join(inv.VTPVLANs, ", "))
	}
	vtpShown, vtpMore := capLines(inv.VTPDomains, vtpMaxDomainLines)
	for _, d := range vtpShown {
		fmt.Fprintf(w, "  VTP domain: %s\n", tagValue(d))
	}
	if vtpMore > 0 {
		fmt.Fprintf(w, "  VTP domain: … and %d more\n", vtpMore)
	}
	if len(inv.STPRoots) > 0 {
		fmt.Fprintf(w, "  STP root bridge: %s\n", strings.Join(tagValues(inv.STPRoots), ", "))
	}
	if len(inv.MgmtIPs) > 0 {
		labels := make([]string, 0, len(inv.MgmtIPs))
		for _, m := range inv.MgmtIPs {
			labels = append(labels, m.label())
		}
		fmt.Fprintf(w, "  Management IPs (CDP/LLDP): %s\n", strings.Join(labels, ", "))
	}
	if len(inv.Routes) > 0 {
		fmt.Fprintf(w, "  Advertised routes (RIP/RIPng): %s\n", strings.Join(tagValues(inv.Routes), ", "))
	}
	if len(inv.IPv6Prefixes) > 0 {
		fmt.Fprintf(w, "  Advertised IPv6 prefixes (NDP): %s\n", strings.Join(tagValues(inv.IPv6Prefixes), ", "))
	}
	for _, a := range inv.WeakRoutingAuth {
		same := func(v string) string { return v }
		fmt.Fprintf(w, "  Weak routing auth (route injection risk): %s%s %s\n", a.IP, a.also(same), a.Service)
	}
	for _, d := range inv.DTPNegotiable {
		fmt.Fprintf(w, "  DTP trunk negotiation (VLAN hopping risk): %s %s\n", dtpWho(d), d.Service)
	}

	// IPs claimed by more than one MAC: a classic ARP-spoofing / impersonation
	// signal, flagged especially when the IP is a known gateway.
	gws := map[string]bool{}
	for _, g := range inv.Gateways {
		gws[g] = true
	}
	for _, c := range contestedConflicts(inv.Conflicts) {
		warn := ""
		if gws[c.IP] {
			warn = " (gateway!)"
		}
		fmt.Fprintf(w, "  IP conflict%s: %s claimed by %s%s\n", warn, c.IP, strings.Join(conflictMACs(c), ", "), reusedNote(c))
	}

	// A MAC claiming a gateway IP plus other addresses: possible impersonation.
	for _, s := range inv.SuspectedARPSpoofing {
		fmt.Fprintf(w, "  ARP spoofing suspect: %s (%s)\n", arpSuspectNote(s, func(v string) string { return v }), arpSuspectCaveat)
	}

	for _, p := range inv.SuspectedNamePoisoning {
		fmt.Fprintf(w, "  Name poisoning suspect: %s (%s)\n", namePoisonerNote(p, listValue), namePoisonerCaveat)
	}

	for _, s := range inv.SuspectedARPSweeps {
		fmt.Fprintf(w, "  ARP sweep suspect: %s (%s)\n", arpSweepNote(s, inv.Truncated[arpRequestsCap] > 0, listValue), arpSweepCaveat)
	}

	// Names hosts queried for but that we never saw announce: hosts the
	// environment expects to exist — candidate targets. When we know which
	// host asked, it is a concrete LLMNR/NBT-NS poisoning (Responder) target.
	for _, u := range inv.QueriedUnseen {
		line := listValue(u.Name) + highValueNote(u.Name)
		if len(u.Queriers) > 0 {
			line += " (asked by " + strings.Join(u.Queriers, ", ") + ")"
		}
		if len(u.AnsweredBy) > 0 {
			line += " (answered by name-poisoning suspect " + strings.Join(listValues(u.AnsweredBy), ", ") + andMore(u.AnsweredByMore) + ")"
		}
		fmt.Fprintf(w, "  Poisoning candidate (queried, unseen): %s\n", line)
	}

	// IPs the segment ARP-requested that never announced themselves.
	if len(inv.SilentHosts) > 0 {
		fmt.Fprintf(w, "  Silent hosts (ARP-requested, unseen): %s\n", strings.Join(inv.SilentHosts, ", "))
	}
}

// ValidFormat reports whether name is an output format Render understands, so
// a mistyped -format can be rejected before a capture starts rather than after.
func ValidFormat(name string) bool {
	switch name {
	case "text", "json", "md", "markdown", "csv", "graph", "graphml":
		return true
	}
	return false
}

// Render writes the inventory to w in the named format. For "text" it also
// appends the grouped summary when summary is true. An unknown format is an
// error rather than a silent fallback, so a mistyped -format is caught.
func Render(w io.Writer, format string, inv Inventory, hosts []model.Host, summary bool) error {
	switch format {
	case "text":
		Text(w, hosts)
		if summary {
			Summary(w, inv)
		} else {
			// Even without -summary, surface IP conflicts (possible ARP
			// spoofing): a security finding the operator should not have to ask
			// for. The full analysis still lives behind -summary.
			for _, c := range contestedConflicts(inv.Conflicts) {
				fmt.Fprintf(w, "WARNING: IP conflict (possible ARP spoofing): %s claimed by %s%s\n",
					c.IP, strings.Join(conflictMACs(c), ", "), reusedNote(c))
			}
			for _, sp := range inv.SuspectedARPSpoofing {
				fmt.Fprintf(w, "WARNING: ARP spoofing suspect: %s (%s)\n", arpSuspectNote(sp, func(v string) string { return v }), arpSuspectCaveat)
			}
			for _, p := range inv.SuspectedNamePoisoning {
				fmt.Fprintf(w, "WARNING: Name poisoning suspect: %s (%s)\n", namePoisonerNote(p, listValue), namePoisonerCaveat)
			}
			for _, s := range inv.SuspectedARPSweeps {
				fmt.Fprintf(w, "WARNING: ARP sweep suspect: %s (%s)\n", arpSweepNote(s, inv.Truncated[arpRequestsCap] > 0, listValue), arpSweepCaveat)
			}
			// A full cap hides whatever came after it (a real gateway behind
			// a flood of forged ones), so say so without -summary too.
			if t := truncatedCounts(inv.Truncated); t != "" {
				fmt.Fprintf(w, "WARNING: %s%s\n", truncatedLabel, t)
			}
		}
		return nil
	case "json":
		return JSON(w, inv)
	case "md", "markdown":
		return Markdown(w, inv)
	case "csv":
		return CSV(w, hosts)
	case "graph":
		return GraphJSON(w, inv)
	case "graphml":
		return GraphML(w, inv)
	default:
		return fmt.Errorf("unknown output format %q (want text, json, md, csv, graph or graphml)", format)
	}
}

// highValueReason returns why a queried name is a classic high-value poisoning
// target, or "" for an ordinary name. WPAD is the prime one: poisoning it
// yields proxy auto-config and, via authenticated requests, NTLM relay.
func highValueReason(name string) string {
	switch normalizeName(name) {
	case "wpad":
		return "WPAD → NTLM relay"
	case "isatap":
		return "ISATAP"
	}
	return ""
}

// highValueNote formats highValueReason as an inline tag for the text and
// Markdown reports, so an operator spots a high-value name among ordinary
// missing ones.
func highValueNote(name string) string {
	if r := highValueReason(name); r != "" {
		return " [HIGH-VALUE: " + r + "]"
	}
	return ""
}

// UnseenName is a name a host queried for over LLMNR/NBT-NS that never
// announced on the segment, together with the hosts that asked for it — a
// concrete poisoning (Responder) target when a querier is known.
type UnseenName struct {
	Name     string   `json:"name"`
	Queriers []string `json:"queriers,omitempty"`
	// HighValue is a non-empty reason when the name is a classic high-value
	// poisoning target (e.g. WPAD), so a JSON consumer gets the same
	// prioritization the text and Markdown reports show inline.
	HighValue string `json:"high_value,omitempty"`
	// AnsweredBy lists the name-poisoning suspects (inv.SuspectedNamePoisoning)
	// that hold this name as a hostname, by IP (MAC when they have none): the
	// name is kept here because such a host's answer does not make it known.
	AnsweredBy []string `json:"answered_by,omitempty"`
	// AnsweredByMore counts the addresses left out of AnsweredBy, which lists
	// at most maxAnsweredBy.
	AnsweredByMore int `json:"answered_by_more,omitempty"`
}

// maxAnsweredBy caps each AnsweredBy list: forged suspects times forged names
// sharing a key would otherwise make a report of gigabytes.
const maxAnsweredBy = 16

// andMore is the text after a capped list that left n entries out.
func andMore(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" and %d more", n)
}

// unresolvedNames returns the queried names that no observed host announced,
// sorted by name, each annotated with the hosts that asked for it. Spellings
// that normalizeName makes equal ("wpad", "WPAD") are one entry, under the
// spelling that sorts first, with their queriers merged.
func unresolvedNames(hosts []model.Host, queriers map[string][]string) []UnseenName {
	return unresolvedNamesExcluding(hosts, queriers, suspectNamePoisoners(hosts, queriers, nil))
}

// unresolvedNamesExcluding is unresolvedNames where a domain or workgroup a
// host announced is known too, as is a longer single-label name whose first 15
// bytes are the 15-byte hostname of a host seen over NetBIOS (both never for a high-value name), and
// where the hostnames of the
// name-poisoning suspects do not make a name known: a poisoner answers every
// query with its own address, so counting those names as announced would hide
// the candidates (and the WPAD note) exactly when poisoning is happening.
func unresolvedNamesExcluding(hosts []model.Host, queriers map[string][]string, poisoners []NamePoisoner) []UnseenName {
	suspect := poisonerSet(poisoners)
	known := map[string]bool{}
	domains := map[string]bool{}            // domains and workgroups announced
	cut := map[string]bool{}                // 15-byte hostnames: what NetBIOS leaves of a longer one
	answers := map[string]map[string]bool{} // nameKey → suspects holding it
	addNames := func(h model.Host, mark func(string)) {
		for _, n := range h.Hostnames {
			n = normalizeName(n)
			mark(n)
			// A fully qualified name (a DHCPv6 Client FQDN, "pc1.corp.example")
			// also announces its host label: a lookup for "PC1" is answered.
			if label, _, dotted := strings.Cut(n, "."); dotted && label != "" {
				mark(label)
			}
		}
	}
	for _, h := range hosts {
		if suspect[[2]string{h.MAC, h.IP}] {
			who := h.IP
			if who == "" {
				who = h.MAC
			}
			for _, hn := range h.Hostnames {
				// Indexed by the detection key, so every spelling that
				// counted toward the suspicion gets its answered_by.
				if k := nameKey(hn); k != "" {
					if answers[k] == nil {
						answers[k] = map[string]bool{}
					}
					answers[k][who] = true
				}
			}
			continue
		}
		addNames(h, func(n string) { known[n] = true })
		if h.Domain != "" {
			domains[normalizeName(h.Domain)] = true
		}
		if !slices.Contains(h.Sources, string(model.ProtoNBTNS)) && !slices.Contains(h.Sources, string(model.ProtoBrowser)) {
			continue // no NetBIOS name, so none cut by it
		}
		for _, n := range h.Hostnames {
			if len(n) == netbiosNameLen {
				cut[normalizeName(n)] = true
			}
		}
	}
	var out []UnseenName
	names := make([]string, 0, len(queriers))
	for name := range queriers {
		names = append(names, name)
	}
	sort.Strings(names)
	at := map[string]int{} // normalized name → index in out
	merged := map[int]bool{}
	byKey := map[string][]string{} // nameKey → its suspects, sorted once
	for _, name := range names {
		qs := queriers[name]
		n := normalizeName(name)
		if known[n] {
			continue
		}
		// A high-value name is known only when a host holds it as written.
		if highValueReason(name) == "" {
			if domains[n] {
				continue
			}
			// The same name cut by NetBIOS. Not across a character (the cut
			// bytes would not be that hostname), nor when a suspect answers it.
			if len(n) > netbiosNameLen && !strings.Contains(n, ".") && utf8.RuneStart(n[netbiosNameLen]) &&
				cut[n[:netbiosNameLen]] && len(answers[nameKey(name)]) == 0 {
				continue
			}
		}
		if i, ok := at[n]; ok {
			// A copy: the caller's slices stay as they are.
			if !merged[i] {
				out[i].Queriers = slices.Clone(out[i].Queriers)
				merged[i] = true
			}
			out[i].Queriers = append(out[i].Queriers, qs...)
			continue
		}
		at[n] = len(out)
		u := UnseenName{Name: name, Queriers: qs, HighValue: highValueReason(name)}
		key := nameKey(name)
		all, ok := byKey[key]
		if !ok {
			for who := range answers[key] {
				all = append(all, who)
			}
			sort.Strings(all)
			byKey[key] = all
		}
		u.AnsweredBy = all
		if len(all) > maxAnsweredBy {
			u.AnsweredBy, u.AnsweredByMore = all[:maxAnsweredBy:maxAnsweredBy], len(all)-maxAnsweredBy
		}
		out = append(out, u)
	}
	// Once per entry: sorting at every spelling is quadratic.
	for i := range merged {
		slices.Sort(out[i].Queriers)
		out[i].Queriers = slices.Compact(out[i].Queriers)
	}
	return out
}

// normalizeName lower-cases first, then trims one trailing "." and the ".local"
// suffix, so "PRINTER.LOCAL", "Printer.local." and "printer" compare equal. It
// is only for comparison: the output shows one original spelling.
func normalizeName(n string) string {
	n = strings.ToLower(n)
	n = strings.TrimSuffix(n, ".")
	return strings.TrimSuffix(n, ".local")
}

// otherIPs returns a host's addresses besides its primary IP, in arrival order.
func otherIPs(h model.Host) []string {
	var out []string
	for _, ip := range h.IPs {
		if ip != h.IP {
			out = append(out, ip)
		}
	}
	return out
}

// silentHosts returns the ARP-requested IPs that no discovered host announced:
// addresses the segment keeps trying to reach but that never reveal themselves
// — silent or down hosts, and candidate targets. A DHCP server did announce
// itself (in its own offers), and so did a management address a switch
// advertised over CDP/LLDP (listed under Infrastructure), so neither is one.
func silentHosts(hosts []model.Host, wantedIPs, announced []string) []string {
	seen := make(map[string]bool, len(hosts))
	for _, ip := range announced {
		seen[ip] = true
	}
	for _, h := range hosts {
		if h.IP != "" {
			seen[h.IP] = true
		}
		for _, ip := range h.IPs {
			seen[ip] = true
		}
	}
	var out []string
	for _, ip := range wantedIPs {
		if !seen[ip] {
			out = append(out, ip)
		}
	}
	return out
}

// WeakAuth is one weak routing-protocol authentication observation: a host
// whose OSPF/EIGRP/RIP/RIPng service uses no or cleartext (simple) authentication, so
// an attacker can inject routes into the segment.
type WeakAuth struct {
	IP      string `json:"ip"`
	Service string `json:"service"`
	// OtherIPs are the host's other IPv4 addresses, sorted: with more than
	// one, the routing packet may have come from any of them.
	OtherIPs []string `json:"other_ips,omitempty"`
}

// also renders OtherIPs after the address, each passed through f, or "".
func (a WeakAuth) also(f func(string) string) string {
	if len(a.OtherIPs) == 0 {
		return ""
	}
	v := make([]string, len(a.OtherIPs))
	for i, ip := range a.OtherIPs {
		v[i] = f(ip)
	}
	return " (also " + strings.Join(v, ", ") + ")"
}

// weakRoutingAuth returns one entry per (host IP, service) whose routing
// protocol authenticates weakly, sorted by numeric IP then service. Hosts
// without an IP are skipped.
func weakRoutingAuth(hosts []model.Host) []WeakAuth {
	var out []WeakAuth
	seen := make(map[string]bool)
	for _, h := range hosts {
		if h.IP == "" {
			continue
		}
		for _, svc := range h.Services {
			if !weakRoutingService(svc) {
				continue
			}
			key := h.IP + "\x00" + svc
			if seen[key] {
				continue
			}
			seen[key] = true
			var others []string
			for _, ip := range otherIPs(h) {
				if isIPv4(ip) {
					others = append(others, ip)
				}
			}
			if len(others) > 0 {
				others = sortIPs(others)
			}
			out = append(out, WeakAuth{IP: h.IP, Service: svc, OtherIPs: others})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return ipLess(out[i].IP, out[j].IP)
		}
		return out[i].Service < out[j].Service
	})
	return out
}

// weakRoutingService reports whether svc is an OSPF/EIGRP/RIP/RIPng service
// whose authentication is absent ("none") or cleartext ("simple").
func weakRoutingService(svc string) bool {
	_, auth, ok := routingService(svc)
	return ok && (auth == "none" || auth == "simple")
}

// routingService parses a routing-protocol service label in the exact form
// the OSPF, EIGRP, RIP and RIPng parsers build — "ospf-area-<dotted IPv4>/auth-<a>",
// "eigrp-as-<0..65535>/auth-<a>", "rip-v<0..255>/auth-<a>" or "ripng/auth-<a>",
// with <a> one of their auth modes — and returns the protocol and the auth mode. Services are
// pooled per host whatever protocol reported them, so any other label (an
// mDNS, NBT-NS or SSDP service shaped to look similar) yields ok=false and
// never becomes a routing finding.
func routingService(svc string) (proto, auth string, ok bool) {
	head, auth, found := strings.Cut(svc, "/auth-")
	if !found {
		return "", "", false
	}
	switch auth {
	case "none", "simple", "crypto", "md5", "sha256", "unknown":
	default:
		return "", "", false
	}
	if area, isOSPF := strings.CutPrefix(head, "ospf-area-"); isOSPF {
		ip := net.ParseIP(area).To4()
		if ip == nil || ip.String() != area {
			return "", "", false
		}
		return "ospf", auth, true
	}
	if asn, isEIGRP := strings.CutPrefix(head, "eigrp-as-"); isEIGRP {
		if !canonicalUint(asn, 16) {
			return "", "", false
		}
		return "eigrp", auth, true
	}
	if ver, isRIP := strings.CutPrefix(head, "rip-v"); isRIP {
		if !canonicalUint(ver, 8) {
			return "", "", false
		}
		return "rip", auth, true
	}
	// RIPng has no version in its label: it carries no authentication, and a
	// response that reaches an event travelled without IPsec (see RIPng), so
	// its only label is "ripng/auth-none".
	if head == "ripng" && auth == "none" {
		return "ripng", auth, true
	}
	return "", "", false
}

// canonicalUint reports whether s is an unsigned decimal of at most bits bits
// written exactly as the parsers print it (no sign, no leading zeros).
func canonicalUint(s string, bits int) bool {
	n, err := strconv.ParseUint(s, 10, bits)
	return err == nil && strconv.FormatUint(n, 10) == s
}

// weakRoutingProto returns the routing protocol of a weak-auth service
// (ospf/eigrp/rip/ripng).
func weakRoutingProto(svc string) string {
	if proto, _, ok := routingService(svc); ok {
		return proto
	}
	return svc
}

// distinctWeakAuthIPs counts the distinct IPs among weak-auth entries, so the
// findings line reports routers rather than services.
func distinctWeakAuthIPs(auths []WeakAuth) int {
	seen := make(map[string]bool, len(auths))
	for _, a := range auths {
		seen[a.IP] = true
	}
	return len(seen)
}

// DTPPort is a switch port that offers to negotiate a trunk over DTP (admin
// mode desirable or auto) — a host that answers can form an 802.1Q trunk and
// reach every VLAN (switch spoofing / VLAN hopping) — or whose DTP shows it is
// already trunking on the sensor's link. DTP carries no IP, so the
// port is identified by MAC; IP is set when the same MAC was seen with one.
type DTPPort struct {
	MAC     string `json:"mac"`
	IP      string `json:"ip,omitempty"`
	Service string `json:"service"`
}

// dtpNegotiable returns the hosts whose DTP service shows a negotiating admin
// mode (desirable or auto) or an operational trunk, one entry per (MAC,
// service), sorted by MAC then service. An on/off/nonegotiate access port does
// not answer a spoofed switch, so it is not listed.
func dtpNegotiable(hosts []model.Host) []DTPPort {
	var out []DTPPort
	seen := make(map[string]bool)
	for _, h := range hosts {
		for _, svc := range h.Services {
			mode, oper, ok := dtpService(svc)
			if !ok {
				continue
			}
			negotiates := mode == "desirable" || mode == "auto"
			trunking := oper == "trunk"
			if !negotiates && !trunking {
				continue
			}
			key := h.MAC + "\x00" + svc
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, DTPPort{MAC: h.MAC, IP: h.IP, Service: svc})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MAC != out[j].MAC {
			return out[i].MAC < out[j].MAC
		}
		return out[i].Service < out[j].Service
	})
	return out
}

// dtpService parses a DTP service label in the exact form the DTP parser
// builds, "dtp-<mode>/<access|trunk>" with mode one of on, off, desirable,
// auto, nonegotiate or unknown. Any other label — such as an mDNS service an
// attacker named "dtp-desirable/x" — yields ok=false.
func dtpService(svc string) (mode, oper string, ok bool) {
	rest, found := strings.CutPrefix(svc, "dtp-")
	if !found {
		return "", "", false
	}
	mode, oper, found = strings.Cut(rest, "/")
	if !found {
		return "", "", false
	}
	switch mode {
	case "on", "off", "desirable", "auto", "nonegotiate", "unknown":
	default:
		return "", "", false
	}
	if oper != "access" && oper != "trunk" {
		return "", "", false
	}
	return mode, oper, true
}

// distinctDTPMACs counts the distinct ports (MACs) among DTP entries: a port
// seen before and after negotiating carries two services but is one port.
func distinctDTPMACs(ports []DTPPort) int {
	seen := make(map[string]bool, len(ports))
	for _, d := range ports {
		seen[d.MAC] = true
	}
	return len(seen)
}

// dtpWho renders a DTP port as its MAC, plus the IP in parentheses when known.
func dtpWho(d DTPPort) string {
	if d.IP == "" {
		return d.MAC
	}
	return d.MAC + " (" + d.IP + ")"
}

// dtpMode returns the admin mode of a DTP service label ("dtp-auto/access" → "auto").
func dtpMode(svc string) string {
	m := strings.TrimPrefix(svc, "dtp-")
	if i := strings.IndexByte(m, '/'); i >= 0 {
		return m[:i]
	}
	return m
}

// findingsLine summarizes the network-wide findings as one phrase (non-zero
// categories only), for an at-a-glance count in the report header.
func findingsLine(inv Inventory) string {
	var parts []string
	if n := len(inv.QueriedUnseen); n > 0 {
		parts = append(parts, plural(n, "poisoning candidate"))
	}
	if n := len(contestedConflicts(inv.Conflicts)); n > 0 {
		parts = append(parts, plural(n, "IP conflict"))
	}
	if n := len(inv.SuspectedARPSpoofing); n > 0 {
		parts = append(parts, plural(n, "ARP-spoofing suspect"))
	}
	if n := len(inv.SuspectedNamePoisoning); n > 0 {
		parts = append(parts, plural(n, "name-poisoning suspect"))
	}
	if n := len(inv.SuspectedARPSweeps); n > 0 {
		parts = append(parts, plural(n, "ARP-sweep suspect"))
	}
	if n := len(inv.SilentHosts); n > 0 {
		parts = append(parts, plural(n, "silent host"))
	}
	if n := distinctWeakAuthIPs(inv.WeakRoutingAuth); n > 0 {
		parts = append(parts, plural(n, "router")+" with weak routing auth")
	}
	if n := distinctDTPMACs(inv.DTPNegotiable); n > 0 {
		parts = append(parts, plural(n, "DTP port")+" open to trunking")
	}
	return strings.Join(parts, ", ")
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// captureWindow returns the earliest first-seen and latest last-seen timestamps
// across the hosts — the span of observed traffic — or ok=false when no host
// carries a timestamp.
func captureWindow(hosts []model.Host) (from, to time.Time, ok bool) {
	for _, h := range hosts {
		if !h.FirstSeen.IsZero() && (from.IsZero() || h.FirstSeen.Before(from)) {
			from = h.FirstSeen
		}
		if h.LastSeen.After(to) {
			to = h.LastSeen
		}
	}
	return from, to, !from.IsZero()
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// contestedNamer returns the predicate "may the host with this MAC be named
// after this IP?". An IP that is not contested is free to name its owner. A
// contested IP (claimed by several MACs) names nobody except a MAC in the
// conflict's Expected set (an FHRP virtual MAC or a VRRP cluster node): a
// host's primary IP is just the first one seen for its MAC, so a spoofer whose
// first frame claimed the DNS or DHCP server's address would otherwise be
// printed as that server. The conflict line already lists every claimant.
func contestedNamer(conflicts []store.IPConflict) func(mac, ip string) bool {
	if len(conflicts) == 0 {
		return func(string, string) bool { return true }
	}
	allowed := make(map[string]map[string]bool, len(conflicts))
	for _, c := range conflicts {
		set := allowed[c.IP]
		if set == nil {
			set = map[string]bool{}
			allowed[c.IP] = set
		}
		for _, e := range expectedMACs(c) {
			set[strings.ToLower(e)] = true
		}
	}
	return func(mac, ip string) bool {
		set, contested := allowed[ip]
		return !contested || set[strings.ToLower(mac)]
	}
}

// annotateIPs renders each infrastructure IP, appending the identity of the
// host that owns it (hostname and/or OS) when one announced itself — so a
// gateway or DNS server that is also a discovered host is shown as such. The
// hostname and the OS come from the wire, so they pass through name and osFmt
// (hostLabel/listValue for text, mdText for Markdown).
//
// A host suspected of ARP-spoofing a gateway (inv.SuspectedARPSpoofing) never
// names a gateway IP it claims, whether primary or secondary: the IP is shown
// bare, so the report does not credit the impersonator with the gateway role.
//
// The same holds for every IP in inv.Conflicts that it annotates, infrastructure
// or not (the priority targets pass servers and domain controllers too): while
// several MACs claim an address its owner is ambiguous, and a host's primary IP
// is only the first one seen for its MAC. Such an IP names a host only when that
// host's MAC is Expected in the conflict (an FHRP virtual MAC or a VRRP cluster
// node); otherwise it is shown bare and the conflict line lists the claimants.
func annotateIPs(ips []string, inv Inventory, name, osFmt func(string) string) []string {
	hosts := inv.Hosts
	barred := suspectGateways(inv)
	mayName := contestedNamer(inv.Conflicts)
	names := func(h model.Host, ip string) bool {
		return !barred[h.MAC][ip] && mayName(h.MAC, ip)
	}
	byIP := make(map[string]model.Host, len(hosts))
	for _, h := range hosts {
		if names(h, h.IP) {
			byIP[h.IP] = h
		}
	}
	// A host's other addresses name it too, unless another host owns one.
	for _, h := range hosts {
		for _, ip := range otherIPs(h) {
			if _, ok := byIP[ip]; !ok && names(h, ip) {
				byIP[ip] = h
			}
		}
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip
		h, ok := byIP[ip]
		if !ok {
			continue
		}
		var parts []string
		if len(h.Hostnames) > 0 {
			parts = append(parts, name(h.Hostnames[0]))
		}
		if h.OS != "" {
			parts = append(parts, osFmt(h.OS))
		}
		if len(parts) > 0 {
			out[i] = ip + " (" + strings.Join(parts, ", ") + ")"
		}
	}
	return out
}

// sortNumeric returns vals sorted by integer value (so "2" precedes "10"),
// falling back to string order for any non-numeric entry. The input is not
// modified.
func sortNumeric(vals []string) []string {
	out := append([]string(nil), vals...)
	sort.Slice(out, func(i, j int) bool {
		ni, ei := strconv.Atoi(out[i])
		nj, ej := strconv.Atoi(out[j])
		if ei == nil && ej == nil {
			return ni < nj
		}
		return out[i] < out[j]
	})
	return out
}

// priorityTargets builds the operator's ranked shortlist from the inventory:
// domain controllers first, then gateways, DHCP and DNS servers, then other
// network devices and servers, routers with weak routing auth and switch ports
// negotiating DTP trunks. Each IP appears once, carrying every reason it
// is interesting plus its host identity when known. Management IPs advertised
// by a phone are labelled "phone management IP" and listed after the other
// management IPs.
// The lines are Markdown: the hostname and OS are escaped with mdText.
func priorityTargets(inv Inventory) []string {
	reasons := map[string][]string{}
	var order []string
	// An entry is keyed by its IP; a host without one (a switch seen only
	// through STP/DTP/CDP/LLDP) by its MAC, under a key no IP can equal. Such
	// an entry is never merged into an IP entry (a management IP, say).
	const macKey = "mac:"
	add := func(ip, why string) {
		if ip == "" {
			return
		}
		if _, seen := reasons[ip]; !seen {
			order = append(order, ip)
		}
		for _, r := range reasons[ip] {
			if r == why {
				return // de-dupe repeated reasons
			}
		}
		reasons[ip] = append(reasons[ip], why)
	}
	addHost := func(ip, mac, why string) {
		if ip == "" && mac != "" {
			ip = macKey + mac
		}
		add(ip, why)
	}

	// Nothing about a suspect host is hung on a gateway IP it answers for:
	// listed gives the key to use instead, its own address or "" (its MAC).
	barred := suspectGateways(inv)
	var own, ownName map[string]string // by MAC, built once
	if len(barred) > 0 {
		own, ownName = ownAddresses(inv, barred)
	}
	byMAC := map[string]string{} // suspect listed by MAC → its first hostname
	listed := func(ip, mac string) string {
		if !barred[mac][ip] {
			return ip
		}
		if own[mac] == "" {
			byMAC[mac] = ownName[mac]
		}
		return own[mac]
	}

	for _, h := range inv.Hosts {
		if h.Role == "dc" {
			addHost(listed(h.IP, h.MAC), h.MAC, "domain controller")
		}
	}
	for _, ip := range inv.Gateways {
		add(ip, "gateway")
	}
	for _, ip := range inv.DHCPServers {
		add(ip, "DHCP server")
	}
	for _, ip := range inv.DNSServers {
		add(ip, "DNS server")
	}
	for _, h := range inv.Hosts {
		switch h.Role {
		case "network-device", "wifi-ap":
			addHost(listed(h.IP, h.MAC), h.MAC, "network device")
		case "server":
			addHost(listed(h.IP, h.MAC), h.MAC, "server")
		}
	}
	// A device's advertised management address (CDP/LLDP) is where it is
	// administered from: as valuable as the device itself, and no longer a
	// host's own IP (the frame came from a port MAC), so listed explicitly.
	// A phone's management address is labelled apart and listed after the
	// other management IPs; it is never hidden.
	var phoneMgmt []MgmtAddr
	mayName := contestedNamer(inv.Conflicts)
	names := func(mac, ip string) bool { return !barred[mac][ip] && mayName(mac, ip) }
	for _, m := range inv.MgmtIPs {
		if mgmtReason(m, inv.Hosts, names) == mgmtReasonPhone {
			phoneMgmt = append(phoneMgmt, m)
			continue
		}
		add(m.IP, mgmtReasonPlain)
	}
	for _, m := range phoneMgmt {
		add(m.IP, mgmtReasonPhone)
	}
	alsoAt := map[string]string{} // weak-auth IP → the router's other addresses
	for _, a := range inv.WeakRoutingAuth {
		add(a.IP, "weak routing auth ("+weakRoutingProto(a.Service)+")")
		if s := a.also(func(v string) string { return v }); s != "" {
			alsoAt[a.IP] = s
		}
	}
	for _, d := range inv.DTPNegotiable {
		// A port already trunking does not negotiate: say so instead of its mode.
		if strings.HasSuffix(d.Service, "/trunk") {
			addHost(d.IP, d.MAC, "dtp trunk (VLAN hopping)")
		} else {
			addHost(d.IP, d.MAC, "dtp "+dtpMode(d.Service)+" (VLAN hopping)")
		}
	}
	// A contested IP (claimed by more than one MAC) is a high-signal finding —
	// an impersonation or active ARP spoofing — so it belongs on the shortlist,
	// not only in its own section. When it is also infrastructure (a spoofed
	// gateway, the worst case) this adds the contested reason to that entry.
	for _, c := range contestedConflicts(inv.Conflicts) {
		add(c.IP, "contested — possible ARP spoofing")
	}
	for _, s := range inv.SuspectedARPSpoofing {
		for _, ip := range s.GatewayIPs {
			add(ip, "claimed with other IPs by one MAC — possible ARP spoofing")
		}
	}

	// A name-poisoning suspect is a candidate for a poisoning/relay setup,
	// whatever else it is; the caveat travels with the reason.
	for _, p := range inv.SuspectedNamePoisoning {
		addHost(listed(p.IP, p.MAC), p.MAC, "name-poisoning suspect (a server with several aliases looks the same)")
	}
	for _, s := range inv.SuspectedARPSweeps {
		addHost(listed(s.IP, s.MAC), s.MAC, "ARP-sweep suspect (a gateway or monitoring server looks the same)")
	}

	// One annotateIPs call over the IP entries: its index and suspectGateways
	// are built once, and each output depends only on its own input IP. The
	// MAC-keyed entries are rendered outside it.
	ips := make([]string, 0, len(order))
	for _, k := range order {
		if !strings.HasPrefix(k, macKey) {
			ips = append(ips, k)
		}
	}
	annotated := annotateIPs(ips, inv, mdText, mdText)
	ipless := map[string]string{} // MAC → first hostname of its IP-less host
	for _, h := range inv.Hosts {
		if h.IP == "" && h.MAC != "" && len(h.Hostnames) > 0 {
			if _, ok := ipless[h.MAC]; !ok {
				ipless[h.MAC] = h.Hostnames[0]
			}
		}
	}
	out := make([]string, 0, len(order))
	next := 0
	for _, k := range order {
		who := ""
		if mac, ok := strings.CutPrefix(k, macKey); ok {
			who = mdCode(mac)
			n, suspect := byMAC[mac]
			if !suspect { // a suspect has addresses, only none to list it by
				who += " (no IP)"
				n = ipless[mac]
			}
			if n != "" {
				who += " " + mdText(n)
			}
		} else {
			who = annotated[next] + alsoAt[k]
			next++
		}
		out = append(out, who+" — "+strings.Join(reasons[k], ", "))
	}
	return out
}

// ownAddresses returns, by MAC, the address each ARP-spoofing suspect is
// listed under instead of a gateway IP (its first one that no other host
// holds, that is no gateway, DNS, DHCP or management address and that is in no
// conflict; none if it has no such address) and its first hostname. One pass
// over the hosts builds what every suspect is compared with: forged suspects
// can be many.
func ownAddresses(inv Inventory, barred map[string]map[string]bool) (own, name map[string]string) {
	taken := map[string]bool{}
	for _, list := range [][]string{inv.Gateways, inv.DNSServers, inv.DHCPServers} {
		for _, ip := range list {
			taken[ip] = true
		}
	}
	for _, m := range inv.MgmtIPs {
		taken[m.IP] = true
	}
	for _, c := range inv.Conflicts {
		taken[c.IP] = true
	}
	holders := map[string]int{} // IP → hosts holding it
	last := map[string]int{}    // IP → the last host counted for it
	for i, h := range inv.Hosts {
		count := func(ip string) {
			if last[ip] != i+1 {
				last[ip] = i + 1
				holders[ip]++
			}
		}
		count(h.IP)
		for _, ip := range h.IPs {
			count(ip)
		}
	}
	own, name = map[string]string{}, map[string]string{}
	for _, h := range inv.Hosts {
		if barred[h.MAC] == nil {
			continue
		}
		if len(h.Hostnames) > 0 {
			name[h.MAC] = h.Hostnames[0]
		}
		for _, ip := range append([]string{h.IP}, otherIPs(h)...) {
			if ip != "" && !taken[ip] && holders[ip] == 1 {
				own[h.MAC] = ip
				break
			}
		}
	}
	return own, name
}

const (
	mgmtReasonPlain = "management IP"
	mgmtReasonPhone = "phone management IP"
)

// mgmtReason labels a management address for the priority targets. It is the
// phone label only when at least one host matches the address (by advertised
// device name among its hostnames, or by IP) and every match is a phone; any
// other case, including no match or a name shared with a non-phone, is plain.
// An address match ignores a host the contested-IP and ARP-spoofing rules would
// not let name that IP (as annotateIPs), so a spoofer cannot demote it. The
// device name may be several names merged as "a, b" (CDP plus LLDP). names is
// that rule; it is asked last, as every management address meets every host.
func mgmtReason(m MgmtAddr, hosts []model.Host, names func(mac, ip string) bool) string {
	matched := false
	for _, h := range hosts {
		if !hostMatchesMgmt(h, m, names) {
			continue
		}
		if h.Role != "phone" {
			return mgmtReasonPlain
		}
		matched = true
	}
	if matched {
		return mgmtReasonPhone
	}
	return mgmtReasonPlain
}

func hostMatchesMgmt(h model.Host, m MgmtAddr, names func(mac, ip string) bool) bool {
	if m.Device != "" {
		for _, dev := range strings.Split(m.Device, ", ") {
			for _, n := range h.Hostnames {
				if strings.EqualFold(n, dev) {
					return true
				}
			}
		}
	}
	return m.IP != "" && (h.IP == m.IP || slices.Contains(h.IPs, m.IP)) && names(h.MAC, m.IP)
}

// sortRoutes orders advertised route prefixes (RIP IPv4, RIPng IPv6) numerically
// by address, then by mask length, so 10.20.0.0/16 precedes 10.30.5.0/24 and
// 172.16.0.0/12, and IPv4 precedes IPv6. The input is not mutated.
func sortRoutes(routes []string) []string { return sortPrefixes(routes) }

// sortPrefixes orders CIDR prefixes (the IPv6 ones from NDP, and the routes of
// RIP and RIPng, IPv4 before IPv6) by address, then by mask length. A value
// that is not a prefix goes last, in text order. The input is not mutated.
func sortPrefixes(prefixes []string) []string {
	out := append([]string(nil), prefixes...)
	sort.SliceStable(out, func(i, j int) bool {
		pi, erri := netip.ParsePrefix(out[i])
		pj, errj := netip.ParsePrefix(out[j])
		switch {
		case erri != nil || errj != nil:
			return erri == nil && errj != nil
		case pi.Addr() != pj.Addr():
			return pi.Addr().Less(pj.Addr())
		}
		return pi.Bits() < pj.Bits()
	})
	return out
}

// factValues returns the values of the facts of a given kind, in input order
// (NetFacts arrives sorted by kind then value).
func factValues(facts []store.NetFact, kind string) []string {
	var out []string
	for _, f := range facts {
		if f.Kind == kind {
			out = append(out, f.Value)
		}
	}
	return out
}

// MgmtAddr is a management address a device advertised over CDP/LLDP, with the
// device's advertised name when known. It is network-wide intel, deliberately
// kept off the host graph: the CDP/LLDP frame comes from a port MAC, while the
// address lives on another interface (an SVI) that answers ARP with its own MAC.
type MgmtAddr struct {
	IP     string `json:"ip"`
	Device string `json:"device,omitempty"`
}

// label renders a management address for the text report as "ip (device)",
// or just the IP; the advertised device name passes through tagValue.
func (m MgmtAddr) label() string {
	if m.Device == "" {
		return m.IP
	}
	return m.IP + " (" + listValue(m.Device) + ")"
}

// mgmtAddrs parses the "mgmt-ip" facts, written by core as "<ip>" or
// "<ip> (<device>)", sorted by numeric IP then device name. A value without
// the parenthesised suffix is taken whole as the IP.
func mgmtAddrs(values []string) []MgmtAddr {
	out := make([]MgmtAddr, 0, len(values))
	for _, v := range values {
		m := MgmtAddr{IP: v}
		if i := strings.Index(v, " ("); i > 0 && strings.HasSuffix(v, ")") {
			m = MgmtAddr{IP: v[:i], Device: v[i+2 : len(v)-1]}
		}
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return ipLess(out[i].IP, out[j].IP)
		}
		return out[i].Device < out[j].Device
	})
	// One entry per IP: CDP and LLDP may name the same switch differently
	// (sw-core.lab.local / sw-core) or one may give no name.
	var merged []MgmtAddr
	for _, m := range out {
		if n := len(merged); n > 0 && merged[n-1].IP == m.IP {
			if m.Device != "" {
				if merged[n-1].Device == "" {
					merged[n-1].Device = m.Device
				} else {
					merged[n-1].Device += ", " + m.Device
				}
			}
			continue
		}
		merged = append(merged, m)
	}
	return merged
}

// vtpMaxDomainLines caps the "VTP domain" lines printed by the text and
// Markdown reports; the rest is summarised as "… and N more".
const vtpMaxDomainLines = 8

// vtpRevisionSep and vtpUpdaterSep frame the revision and updater in a
// "vtp-domain" fact, composed by the correlator (core.vtpFact) as
// "<domain> (revision <n>[, updater <ip>])".
const (
	vtpRevisionSep = " (revision "
	vtpUpdaterSep  = ", updater "
)

// parseVTPDomain splits a "vtp-domain" fact into its domain name and numeric
// revision. The revision part is searched from the end, so a domain name that
// itself contains " (revision " still parses. ok is false when the value does
// not have that shape (empty name, non-numeric revision, bad updater IP).
func parseVTPDomain(v string) (name string, rev uint64, ok bool) {
	i := strings.LastIndex(v, vtpRevisionSep)
	if i <= 0 || !strings.HasSuffix(v, ")") {
		return "", 0, false
	}
	inner := v[i+len(vtpRevisionSep) : len(v)-1]
	num := inner
	if j := strings.Index(inner, vtpUpdaterSep); j >= 0 {
		num = inner[:j]
		if net.ParseIP(inner[j+len(vtpUpdaterSep):]) == nil {
			return "", 0, false
		}
	}
	rev, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return "", 0, false
	}
	return v[:i], rev, true
}

// vtpDomains collapses the "vtp-domain" facts to one line per domain name.
// Every revision change (or a burst of forged, unauthenticated Summaries)
// stores a new fact, so per domain only the value with the numerically highest
// revision is kept ("revision 100" beats "revision 99"); on a tie, the value
// that sorts last wins, which prefers the one carrying the updater. A value
// that does not parse is kept as is, as its own line. The result is sorted by
// domain name (the whole value for an unparsed one), then by value.
func vtpDomains(values []string) []string {
	type entry struct {
		name, value string
		rev         uint64
	}
	best := map[string]entry{}
	for _, v := range values {
		key, e := "raw\x00"+v, entry{name: v, value: v}
		if name, rev, ok := parseVTPDomain(v); ok {
			key, e = "dom\x00"+name, entry{name: name, value: v, rev: rev}
		}
		cur, seen := best[key]
		if !seen || e.rev > cur.rev || (e.rev == cur.rev && e.value > cur.value) {
			best[key] = e
		}
	}
	entries := make([]entry, 0, len(best))
	for _, e := range best {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].name != entries[j].name {
			return entries[i].name < entries[j].name
		}
		return entries[i].value < entries[j].value
	})
	var out []string
	for _, e := range entries {
		out = append(out, e.value)
	}
	return out
}

// capLines returns the first n of vs and how many were left out.
func capLines(vs []string, n int) ([]string, int) {
	if len(vs) <= n {
		return vs, 0
	}
	return vs[:n], len(vs) - n
}

func joinCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		// hostLabel also quotes spaces, which separate the entries here.
		parts = append(parts, fmt.Sprintf("%s=%d", hostLabel(k), m[k]))
	}
	return strings.Join(parts, " ")
}

// groupIfAny prints a group line only when it has members, for categories
// that are often absent (network gear, phones) and would otherwise be noise.
func groupIfAny(w io.Writer, title string, hs []model.Host) {
	if len(hs) > 0 {
		group(w, title, hs)
	}
}

func group(w io.Writer, title string, hs []model.Host) {
	if len(hs) == 0 {
		fmt.Fprintf(w, "  %s: (none)\n", title)
		return
	}
	labels := make([]string, 0, len(hs))
	for _, h := range hs {
		l := h.IP
		if l == "" {
			l = h.MAC // an IP-less device (seen only through STP/DTP/CDP/LLDP)
		}
		if len(h.Hostnames) > 0 {
			l += " " + hostLabel(h.Hostnames[0])
		}
		if h.Vendor != "" {
			l += " (" + tagValue(h.Vendor) + ")"
		}
		labels = append(labels, l)
	}
	fmt.Fprintf(w, "  %s: %s\n", title, strings.Join(labels, ", "))
}

// Inventory is the full passive picture of a segment, used for the structured
// (JSON) report: the host graph plus the network-wide intel that the text
// summary surfaces — infrastructure, queried-but-unseen names and IP conflicts.
type Inventory struct {
	Meta        *Meta        `json:"meta,omitempty"`
	Hosts       []model.Host `json:"hosts"`
	Gateways    []string     `json:"gateways,omitempty"`
	DNSServers  []string     `json:"dns_servers,omitempty"`
	DHCPServers []string     `json:"dhcp_servers,omitempty"`
	Domains     []string     `json:"domains,omitempty"`
	VLANs       []string     `json:"vlans,omitempty"`
	VTPVLANs    []string     `json:"vtp_vlans,omitempty"`
	VTPDomains  []string     `json:"vtp_domains,omitempty"`
	STPRoots    []string     `json:"stp_roots,omitempty"`
	MgmtIPs     []MgmtAddr   `json:"mgmt_ips,omitempty"`
	Routes      []string     `json:"routes,omitempty"`
	// IPv6Prefixes are the prefixes Router Advertisements announced
	// (NDP, when the ROE enables ipv6_link_local), sorted by address.
	IPv6Prefixes    []string           `json:"ipv6_prefixes,omitempty"`
	QueriedUnseen   []UnseenName       `json:"queried_unseen,omitempty"`
	SilentHosts     []string           `json:"silent_hosts,omitempty"`
	Conflicts       []store.IPConflict `json:"conflicts,omitempty"`
	WeakRoutingAuth []WeakAuth         `json:"weak_routing_auth,omitempty"`
	DTPNegotiable   []DTPPort          `json:"dtp_negotiable,omitempty"`
	// SuspectedARPSpoofing lists the hosts whose addresses fit an impersonation
	// of a gateway (see suspectARPSpoofing); the report never names the
	// gateway after them. A heuristic with known false positives (proxy ARP,
	// multi-address routers), not a verdict.
	SuspectedARPSpoofing []ARPSuspect `json:"suspected_arp_spoofing,omitempty"`
	// SuspectedNamePoisoning lists the hosts holding several names that other
	// hosts queried for (see suspectNamePoisoners): their hostnames do not
	// count as announced, so those names stay in QueriedUnseen. A heuristic
	// with a known false positive (a server with several aliases), not a verdict.
	SuspectedNamePoisoning []NamePoisoner `json:"suspected_name_poisoning,omitempty"`
	// SuspectedARPSweeps lists the requesters that ARP-requested many addresses
	// in a short time (see ApplyARPSweeps). A heuristic, not a verdict.
	SuspectedARPSweeps []ARPSweep `json:"suspected_arp_sweeps,omitempty"`
	// Truncated counts, per store cap ("facts:gateway", "host-names", …), the
	// new elements dropped because the cap was full (store.Store.Truncated):
	// the oldest values were kept, so the inventory may miss later ones (a
	// flood of forged gateways can hide the real one). Absent when nothing was
	// dropped. "hosts" counts the new hosts refused at store.MaxHosts and
	// "ip-macs" the new MACs of an IP not recorded at store.MaxMACsPerIP, and
	// "conflict-ips" the new IPs not tracked for conflicts at store.MaxConflictIPs.
	// "observations" counts the rows of the observation log dropped at
	// store.MaxObservations (only the SQLite store reports it).
	Truncated map[string]int `json:"truncated,omitempty"`
	// OutOfScope counts, per field ("source", "gateway", "hostname",
	// "summary", …), the removals the sensor's ROE filter made during this
	// run (sensor.Stats.OutOfScope): numbers only, the removed addresses are
	// kept nowhere. An address repeated in two fields counts in each. With a
	// reused database it also counts what the report filter removed from it
	// again, so the same stored data counts on every run. Absent when nothing
	// was removed.
	OutOfScope map[string]int `json:"out_of_scope_removed,omitempty"`
}

// Meta records which engagement produced a report and when, so the exported
// deliverable is self-documenting.
type Meta struct {
	Tool       string    `json:"tool,omitempty"`
	Engagement string    `json:"engagement,omitempty"`
	Operator   string    `json:"operator,omitempty"`
	Generated  time.Time `json:"generated_at,omitempty"`
	// IPv6LinkLocal is the ROE's ipv6_link_local: whether IPv6 link-local
	// addresses were in scope (and the NDP parser ran). Always written, true
	// or false, so a report shows the scope it was produced under.
	IPv6LinkLocal bool `json:"ipv6_link_local"`
}

// BuildInventory assembles an Inventory from a store snapshot. queriers maps
// each queried name to the hosts that asked for it (store.WantedQueriers);
// wantedIPs are the IPs that were ARP-requested (store.WantedIPs); truncated
// is the store's drop count per cap (store.Truncated), nil when none.
func BuildInventory(hosts []model.Host, queriers map[string][]string, wantedIPs []string, facts []store.NetFact, conflicts []store.IPConflict, truncated map[string]int) Inventory {
	// Copied (zero counts dropped) so the inventory never aliases the caller's map.
	var trunc map[string]int
	for k, n := range truncated {
		if n <= 0 {
			continue
		}
		if trunc == nil {
			trunc = map[string]int{}
		}
		trunc[k] = n
	}
	// Add the FHRP virtual MACs to each conflict's Expected (which may already
	// hold the VRRP cluster nodes the store recognised), deduplicated and on a
	// copy, so the caller's store snapshot is never mutated.
	// The downgrade relies on knowing the infrastructure IPs (gateway, DNS,
	// DHCP server, VRRP VIP). If any of those caps dropped entries, a real
	// gateway may be missing from them, so nothing is downgraded.
	infraTruncated := trunc["facts:gateway"] > 0 || trunc["facts:dns"] > 0 ||
		trunc["facts:dhcp-server"] > 0 || trunc["facts:mgmt-ip"] > 0 || trunc["vrrp-pairs"] > 0
	// A conflict whose IP hit the MAC cap lists only the first MACs seen, and one
	// past the IP cap may be missing altogether: windows are incomplete, so
	// nothing is called a reuse over time (fail-closed, for every conflict).
	infraTruncated = infraTruncated || trunc["ip-macs"] > 0 || trunc["conflict-ips"] > 0
	out := make([]store.IPConflict, 0, len(conflicts))
	for _, c := range conflicts {
		cc := c
		cc.Expected = expectedMACs(c)
		// A conflict with a legitimate claimant is never an IP reused over time
		// (the store already ensures it; kept here so the report cannot disagree).
		if len(cc.Expected) > 0 || infraTruncated {
			cc.Sequential, cc.Seen = false, nil
		}
		out = append(out, cc)
	}
	gateways := sortIPs(factValues(facts, "gateway"))
	arp := suspectARPSpoofing(hosts, gateways, out)
	arpMACs := make(map[string]bool, len(arp))
	for _, s := range arp {
		arpMACs[s.MAC] = true
	}
	poisoners := suspectNamePoisoners(hosts, queriers, arpMACs)
	dhcpServers := sortIPs(factValues(facts, "dhcp-server"))
	mgmtIPs := mgmtAddrs(factValues(facts, "mgmt-ip"))
	announced := append([]string(nil), dhcpServers...)
	for _, m := range mgmtIPs {
		announced = append(announced, m.IP)
	}
	return Inventory{
		Hosts:           hosts,
		Gateways:        gateways,
		DNSServers:      sortIPs(factValues(facts, "dns")),
		DHCPServers:     dhcpServers,
		Domains:         factValues(facts, "domain"),
		VLANs:           sortNumeric(factValues(facts, "vlan")),
		VTPVLANs:        sortNumeric(factValues(facts, "vtp-vlan")),
		VTPDomains:      vtpDomains(factValues(facts, "vtp-domain")),
		STPRoots:        factValues(facts, "stp-root"),
		MgmtIPs:         mgmtIPs,
		Routes:          sortRoutes(factValues(facts, "route")),
		IPv6Prefixes:    sortPrefixes(factValues(facts, "ipv6-prefix")),
		QueriedUnseen:   unresolvedNamesExcluding(hosts, queriers, poisoners),
		SilentHosts:     sortIPs(silentHosts(hosts, wantedIPs, announced)),
		Conflicts:       out,
		WeakRoutingAuth: weakRoutingAuth(hosts),
		DTPNegotiable:   dtpNegotiable(hosts),
		Truncated:       trunc,

		SuspectedARPSpoofing:   arp,
		SuspectedNamePoisoning: poisoners,
	}
}

// truncatedLabel is the lead of the line that reports the store caps that
// dropped data.
const truncatedLabel = "Truncated (cap reached, oldest kept): "

// truncatedCounts renders the drop counts sorted by cap, e.g.
// "facts:gateway=+12, host-names=+3", or "" when nothing was dropped.
func truncatedCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k, n := range m {
		if n > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=+%d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

// outOfScopeLabel leads the line that counts the ROE filter's removals.
const outOfScopeLabel = "Removed as out of scope (this run, per field): "

// removedCounts renders the ROE filter's removal counts sorted by field,
// e.g. "gateway=1, summary=3"; "" when there are none.
func removedCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k, n := range m {
		if n > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

// expectedMACs returns the conflict's legitimate claimants, sorted and without
// duplicates: the ones the store already marked (VRRP cluster nodes) plus every
// FHRP virtual MAC among its MACs. nil when there are none.
func expectedMACs(c store.IPConflict) []string {
	var out []string
	seen := map[string]bool{}
	add := func(mac string) {
		if !seen[mac] {
			seen[mac] = true
			out = append(out, mac)
		}
	}
	for _, mac := range c.Expected {
		add(mac)
	}
	for _, mac := range c.MACs {
		if _, ok := fingerprint.FHRPVirtual(mac); ok {
			add(mac)
		}
	}
	sort.Strings(out)
	return out
}

// conflictMACs renders the claiming MACs of one conflict with their FHRP
// annotations: a first-hop-redundancy virtual MAC — the expected claimant of a
// gateway IP — is tagged "… — expected", a VRRP cluster node the store marked
// expected (a failover without virtual MAC) "VRRP node — expected", and when
// any expected MAC is present every other MAC is tagged "suspect". A conflict
// with no expected MAC keeps today's plain rendering.
func conflictMACs(c store.IPConflict) []string {
	expected := map[string]bool{}
	for _, mac := range expectedMACs(c) {
		expected[mac] = true
	}
	out := make([]string, 0, len(c.MACs))
	for _, mac := range c.MACs {
		if label, ok := fingerprint.FHRPVirtual(mac); ok {
			out = append(out, mac+" ("+label+" — expected)")
		} else if expected[mac] {
			out = append(out, mac+" (VRRP node — expected)")
		} else if len(expected) > 0 {
			out = append(out, mac+" (suspect)")
		} else {
			out = append(out, mac)
		}
	}
	return out
}

// reusedLabel annotates a Sequential conflict (its MACs were seen one after
// another). It is context, not a downgrade: a passive sensor on a switched
// port does not see a quiet victim, so an ARP takeover of a host that simply
// said nothing looks exactly the same. The conflict stays a warning, a
// contested priority target and a finding.
const reusedLabel = "sightings do not overlap: possibly a DHCP lease reassignment, but a takeover of a quiet host looks the same"

// reusedNote is the suffix shown after a conflict line: empty for an ordinary
// conflict, the label and each MAC's sighting window for a Sequential one.
func reusedNote(c store.IPConflict) string {
	if !c.Sequential {
		return ""
	}
	return " [" + reusedLabel + "; " + strings.Join(sightingMACs(c), ", ") + "]"
}

// contestedConflicts returns every conflict: a Sequential one is annotated
// (reusedNote), never left out of the warnings, findings or priority targets.
func contestedConflicts(cs []store.IPConflict) []store.IPConflict { return cs }

// sightingMACs renders a Sequential conflict's MACs in chronological order,
// each with the window it was seen over ("mac (first – last)", UTC), so the
// operator can judge the reassignment. Falls back to the plain MAC list when
// no window is known.
func sightingMACs(c store.IPConflict) []string {
	if len(c.Seen) == 0 {
		return c.MACs
	}
	out := make([]string, 0, len(c.Seen))
	for _, s := range c.Seen {
		out = append(out, fmt.Sprintf("%s (%s – %s)", s.MAC,
			s.First.UTC().Format(time.RFC3339), s.Last.UTC().Format(time.RFC3339)))
	}
	return out
}

// JSON writes the full inventory as indented JSON to w.
func JSON(w io.Writer, inv Inventory) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(inv)
}

// Markdown writes the full inventory as a report-ready Markdown document: a
// host table, the segment infrastructure, IP-conflict warnings and the
// queried-but-unseen names. It is meant to drop straight into an engagement
// write-up, so it leads with the network-wide findings an operator reports on.
func Markdown(w io.Writer, inv Inventory) error {
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }

	p("# Passive network inventory\n\n")
	if m := inv.Meta; m != nil && (m.Engagement != "" || m.Operator != "" || m.Tool != "" || !m.Generated.IsZero() || m.IPv6LinkLocal) {
		p("_%s · engagement %s · operator %s · generated %s · IPv6 link-local in scope: %s_\n\n",
			dashIfEmpty(mdText(m.Tool)), dashIfEmpty(mdText(m.Engagement)), dashIfEmpty(mdText(m.Operator)), m.Generated.UTC().Format(time.RFC3339),
			yesNo(m.IPv6LinkLocal))
	}
	p("%d host(s) observed.\n", len(inv.Hosts))
	if from, to, ok := captureWindow(inv.Hosts); ok {
		p("Traffic observed from %s to %s.\n", from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
	}
	if f := findingsLine(inv); f != "" {
		p("Findings: %s.\n", f)
	}
	if t := truncatedCounts(inv.Truncated); t != "" {
		p("%s%s.\n", truncatedLabel, mdText(t))
	}
	if o := removedCounts(inv.OutOfScope); o != "" {
		p("%s%s.\n", outOfScopeLabel, mdText(o))
	}
	p("\n")

	// Priority targets first: the operator's shortlist, ranked, with the reason
	// each address matters, so the report leads with where to start.
	if pt := priorityTargets(inv); len(pt) > 0 {
		p("## Priority targets\n\n")
		for _, t := range pt {
			p("- %s\n", t)
		}
		p("\n")
	}

	p("## Hosts\n\n")
	p("| IP | MAC | Hostname | OS | Model | Vendor | Role | Services |\n")
	p("|----|-----|----------|----|-------|--------|------|----------|\n")
	for _, h := range inv.Hosts {
		// Every value is escaped with mdText (by cell, or part by part in
		// osCell), so a hostname cannot split the row or render as a link/HTML.
		p("| %s | %s | %s | %s | %s | %s | %s | %s |\n",
			ipCell(h), cell(h.MAC), dashIfEmpty(mdJoin(h.Hostnames)),
			dashIfEmpty(osCell(h)), cell(h.Device), cell(h.Vendor),
			cell(roleCell(h)), dashIfEmpty(mdJoin(h.Services)))
	}
	p("\n")

	// Infrastructure the segment leaked passively (DHCP), reported up front.
	if len(inv.Gateways) > 0 || len(inv.DNSServers) > 0 || len(inv.DHCPServers) > 0 || len(inv.Domains) > 0 || len(inv.VLANs) > 0 || len(inv.VTPVLANs) > 0 || len(inv.VTPDomains) > 0 || len(inv.STPRoots) > 0 || len(inv.MgmtIPs) > 0 || len(inv.Routes) > 0 || len(inv.IPv6Prefixes) > 0 {
		p("## Infrastructure\n\n")
		mdList(w, "Gateways", annotateIPs(inv.Gateways, inv, mdText, mdText))
		mdList(w, "DNS servers", annotateIPs(inv.DNSServers, inv, mdText, mdText))
		mdList(w, "DHCP servers", annotateIPs(inv.DHCPServers, inv, mdText, mdText))
		mdList(w, "DHCP domain", mdTexts(inv.Domains))
		mdList(w, "VLANs", mdTexts(inv.VLANs))
		mdList(w, "VTP VLANs", mdTexts(inv.VTPVLANs))
		// The VTP domain name comes off the wire: render it as inline code so
		// no Markdown in it is interpreted.
		vtpShown, vtpMore := capLines(inv.VTPDomains, vtpMaxDomainLines)
		for _, d := range vtpShown {
			p("- **VTP domain:** %s\n", mdCode(d))
		}
		if vtpMore > 0 {
			p("- **VTP domain:** … and %d more\n", vtpMore)
		}
		mdList(w, "STP root bridge", mdTexts(inv.STPRoots))
		// The device name comes off the wire: render it as inline code.
		if len(inv.MgmtIPs) > 0 {
			labels := make([]string, 0, len(inv.MgmtIPs))
			for _, m := range inv.MgmtIPs {
				l := mdText(m.IP)
				if m.Device != "" {
					l += " (" + mdCode(m.Device) + ")"
				}
				labels = append(labels, l)
			}
			mdList(w, "Management IPs (CDP/LLDP)", labels)
		}
		mdList(w, "Advertised routes", mdTexts(inv.Routes))
		mdList(w, "Advertised IPv6 prefixes (NDP)", mdTexts(inv.IPv6Prefixes))
		p("\n")
	}

	// IPs claimed by more than one MAC: possible ARP spoofing. Flag the ones
	// that collide with a known gateway, the highest-value impersonation.
	if cs := contestedConflicts(inv.Conflicts); len(cs) > 0 {
		gws := map[string]bool{}
		for _, g := range inv.Gateways {
			gws[g] = true
		}
		p("## IP conflicts (possible ARP spoofing)\n\n")
		for _, c := range cs {
			warn := ""
			if gws[c.IP] {
				warn = " **(gateway!)**"
			}
			p("- %s%s claimed by %s%s\n", mdCode(c.IP), warn, strings.Join(conflictMACs(c), ", "), mdText(reusedNote(c)))
		}
		p("\n")
	}

	// A MAC claiming a gateway IP plus other addresses: possible impersonation
	// (heuristic; the gateway is not named after it elsewhere in the report).
	if len(inv.SuspectedARPSpoofing) > 0 {
		p("## Suspected ARP spoofing (gateway impersonation)\n\n")
		for _, sp := range inv.SuspectedARPSpoofing {
			p("- %s (%s)\n", arpSuspectNote(sp, mdCode), mdText(arpSuspectCaveat))
		}
		p("\n")
	}

	if len(inv.SuspectedNamePoisoning) > 0 {
		p("## Suspected name poisoning (LLMNR/NBT-NS/mDNS)\n\n")
		for _, sp := range inv.SuspectedNamePoisoning {
			p("- %s (%s)\n", namePoisonerNote(sp, mdCode), mdText(namePoisonerCaveat))
		}
		p("\n")
	}

	if len(inv.SuspectedARPSweeps) > 0 {
		p("## Suspected ARP sweep (scanning)\n\n")
		for _, s := range inv.SuspectedARPSweeps {
			p("- %s (%s)\n", arpSweepNote(s, inv.Truncated[arpRequestsCap] > 0, mdCode), mdText(arpSweepCaveat))
		}
		p("\n")
	}

	// Routing protocols with no or cleartext authentication: an attacker can
	// inject routes into the segment, so these belong next to the conflicts.
	if len(inv.WeakRoutingAuth) > 0 {
		p("## Weak routing authentication\n\n")
		p("Routers whose OSPF/EIGRP/RIP/RIPng authentication is absent or cleartext\n")
		p("(`none`/`simple`), so an attacker can inject routes into the segment:\n\n")
		for _, a := range inv.WeakRoutingAuth {
			p("- %s%s %s\n", mdCode(a.IP), a.also(mdCode), mdCode(a.Service))
		}
		p("\n")
	}

	// Switch ports that negotiate trunking over DTP: answering them forms a
	// trunk that reaches every VLAN (switch spoofing / VLAN hopping).
	if len(inv.DTPNegotiable) > 0 {
		p("## DTP trunk negotiation\n\n")
		p("Switch ports whose DTP mode is `desirable` or `auto` (a host that answers\n")
		p("can negotiate a trunk and reach every VLAN), or already trunking on this link:\n\n")
		for _, d := range inv.DTPNegotiable {
			p("- %s %s\n", mdCode(dtpWho(d)), mdCode(d.Service))
		}
		p("\n")
	}

	if len(inv.QueriedUnseen) > 0 {
		p("## Queried but unseen names (poisoning candidates)\n\n")
		p("Names hosts looked up over LLMNR/NBT-NS/mDNS that never announced. Where\n")
		p("a querier is known, it is a concrete Responder / spoofing target:\n\n")
		for _, u := range inv.QueriedUnseen {
			line := mdCode(u.Name) + highValueNote(u.Name)
			if len(u.Queriers) > 0 {
				line += " — asked by " + mdJoin(u.Queriers)
			}
			if len(u.AnsweredBy) > 0 {
				line += " — answered by name-poisoning suspect " + mdJoin(u.AnsweredBy) + andMore(u.AnsweredByMore)
			}
			p("- %s\n", line)
		}
		p("\n")
	}

	if len(inv.SilentHosts) > 0 {
		p("## Silent hosts (ARP-requested, unseen)\n\n")
		p("IPs the segment keeps trying to reach that never announced — silent or\n")
		p("down hosts:\n\n")
		for _, ip := range inv.SilentHosts {
			p("- %s\n", mdCode(ip))
		}
		p("\n")
	}
	return nil
}

// cell renders an untrusted value as a table cell: a dash for empties,
// escaped with mdText so it cannot break the Markdown table or add markup.
func cell(s string) string {
	return dashIfEmpty(mdText(s))
}

// ipCell renders the IP column: the primary address, then any others the
// host answered for, in arrival order.
func ipCell(h model.Host) string {
	if extra := otherIPs(h); len(extra) > 0 {
		return mdJoin(append([]string{h.IP}, extra...))
	}
	return cell(h.IP)
}

// osCell renders the OS column for the Markdown table. The OS and its
// signals come from the wire, so each is escaped with mdText while the
// confidence and the brackets around the signals stay literal Markdown.
func osCell(h model.Host) string {
	if h.OS == "" {
		return ""
	}
	s := mdText(h.OS)
	if h.OSConfidence > 0 {
		s += fmt.Sprintf(" (%.0f%%)", shownConfidence(h.OSConfidence)*100)
	}
	if len(h.OSSignals) > 1 {
		s += " [" + mdText(strings.Join(h.OSSignals, "+")) + "]"
	}
	return s
}

func roleCell(h model.Host) string {
	switch {
	case h.Role != "" && h.Domain != "":
		return h.Role + "@" + h.Domain
	case h.Role != "":
		return h.Role
	case h.Domain != "":
		return h.Domain
	}
	return ""
}

// mdCode renders an untrusted string as a Markdown inline code span, turning
// any backtick into a quote so the value cannot close the span early, and any
// line break into a space so it cannot start a new block (a heading, a list
// item) — block structure is parsed before code spans.
func mdCode(s string) string {
	return "`" + mdCodeReplacer.Replace(s) + "`"
}

var mdCodeReplacer = strings.NewReplacer("`", "'", "\r\n", " ", "\r", " ", "\n", " ")

// mdTextReplacer escapes, in a single pass, the backslash and every character
// that could start Markdown/HTML markup or split a table row, and turns line
// breaks into spaces. Being one pass, a backslash already in the value is
// escaped itself, so "a\|b" becomes "a\\\|b" and still cannot split a cell.
var mdTextReplacer = strings.NewReplacer(mdTextPairs()...)

func mdTextPairs() []string {
	pairs := []string{
		`\`, `\\`, "|", `\|`, "`", "\\`", "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`,
		"<", `\<`, ">", `\>`, "*", `\*`, "_", `\_`, "#", `\#`, "!", `\!`, "~", `\~`,
		// An entity creates no markup but is decoded on display, so "&#x202E;"
		// would bring back the bidi override cleanText removed.
		"&", `\&`,
		// GFM extended autolinks turn bare "http://…", "www.…" and "a@b.tld"
		// into links. Escaping the ":" of "://" (only there, so MACs, IPv6 and
		// "browser:Windows" are untouched), the "." of "www." and every "@"
		// breaks them; all three are escapable ASCII punctuation in CommonMark.
		"://", `\://`, "@", `\@`,
		// Obsidian syntax: "==highlight==", "%%comment%%" (hides text), "$math$"
		// and "^block" ids. A lone "=" or "%" is common and harmless, so only
		// the doubled forms are escaped; "$" and "^" always.
		"==", `\=\=`, "%%", `\%\%`, "$", `\$`, "^", `\^`,
		"\r\n", " ", "\r", " ", "\n", " ",
	}
	// "www." in any letter case, in case a renderer matches it
	// case-insensitively (cmark-gfm itself may not).
	for i := 0; i < 8; i++ {
		w := []byte("www")
		for j := range w {
			if i&(1<<j) != 0 {
				w[j] = 'W'
			}
		}
		pairs = append(pairs, string(w)+".", string(w)+`\.`)
	}
	return pairs
}

// mdText renders an untrusted value (hostname, OS, vendor, domain, service,
// …) as inline Markdown text or a table cell: escaped so it shows literally,
// never as a link, image, HTML, emphasis, code or an extra table column.
func mdText(s string) string {
	return mdTextReplacer.Replace(s)
}

// mdTexts applies mdText to each value.
func mdTexts(vals []string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = mdText(v)
	}
	return out
}

// mdJoin escapes each value with mdText and joins them with ", ".
func mdJoin(vals []string) string {
	return strings.Join(mdTexts(vals), ", ")
}

func mdList(w io.Writer, label string, vals []string) {
	if len(vals) > 0 {
		fmt.Fprintf(w, "- **%s:** %s\n", label, strings.Join(vals, ", "))
	}
}

// CSV writes the inventory as CSV to w, one row per host. List fields are
// joined with "|" so the file stays one row per host.
func CSV(w io.Writer, hosts []model.Host) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{
		"ip", "mac", "hostnames", "os", "os_confidence", "os_signals", "device",
		"vendor", "domain", "role", "services", "sources", "first_seen", "last_seen",
		"ips",
	}); err != nil {
		return err
	}
	for _, h := range hosts {
		row := []string{
			h.IP, h.MAC, csvList(h.Hostnames), h.OS,
			fmt.Sprintf("%.2f", shownConfidence(h.OSConfidence)), csvList(h.OSSignals),
			h.Device, h.Vendor, h.Domain, h.Role,
			csvList(h.Services), csvList(h.Sources),
			h.FirstSeen.Format(time.RFC3339), h.LastSeen.Format(time.RFC3339),
			csvList(h.IPs),
		}
		for i, f := range row {
			row[i] = csvSafe(f)
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// csvListEscaper escapes the list separator and its own escape character.
var csvListEscaper = strings.NewReplacer(`\`, `\\`, `|`, `\|`)

// csvList joins the elements of a list-valued column with "|". Each element is
// first made formula-safe on its own (csvSafe only looks at the start of the
// cell) and then has "\" and "|" escaped as "\\" and "\|", so a value that
// contains the separator cannot read as two elements. The per-element formula
// protection holds only for a consumer that splits on unescaped "|"; splitting
// on every "|" is not safe for untrusted data.
func csvList(vals []string) string {
	esc := make([]string, len(vals))
	for i, v := range vals {
		esc[i] = csvListEscaper.Replace(csvSafe(v))
	}
	return strings.Join(esc, "|")
}

// csvSafe neutralizes spreadsheet formula injection: hostnames, vendor classes
// and service names come from untrusted hosts, and a value beginning with a
// formula trigger (= + - @, or a tab/CR that Excel strips to reach one) could
// execute when the CSV is opened in a spreadsheet. Prefix such a value with an
// apostrophe, the standard mitigation. Look-alikes some spreadsheets may treat
// as triggers are neutralized too, as extra defence: the full-width forms
// (＝ ＋ － ＠), the small forms (﹦ ﹢ ﹣) and the minus sign (−).
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	switch r, _ := utf8.DecodeRuneInString(s); r {
	case '\uFF1D', '\uFF0B', '\uFF0D', '\uFF20', // ＝ ＋ － ＠
		'\uFE66', '\uFE62', '\uFE63', // ﹦ ﹢ ﹣
		'\u2212': // −
		return "'" + s
	}
	return s
}

// yesNo renders a boolean for a human reader.
func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
