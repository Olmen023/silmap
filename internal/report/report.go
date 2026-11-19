// Package report renders the passive inventory for the operator.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/store"
)

// Text writes a human-readable inventory to w: one line per host with its
// IP, MAC, hostnames and, in brackets, any derived OS / role / domain /
// service annotations.
func Text(w io.Writer, hosts []model.Host) {
	fmt.Fprintf(w, "Passive inventory — %d host(s)\n", len(hosts))
	for _, h := range hosts {
		line := fmt.Sprintf("%-15s %-17s", h.IP, h.MAC)
		if len(h.Hostnames) > 0 {
			line += " " + strings.Join(h.Hostnames, ",")
		}
		if tags := annotations(h); len(tags) > 0 {
			line += "  [" + strings.Join(tags, " ") + "]"
		}
		fmt.Fprintln(w, line)
	}
}

func annotations(h model.Host) []string {
	var tags []string
	if h.OS != "" {
		if h.OSConfidence > 0 {
			tags = append(tags, fmt.Sprintf("os=%s(%.0f%%)", h.OS, h.OSConfidence*100))
		} else {
			tags = append(tags, "os="+h.OS)
		}
	}
	if h.Device != "" {
		tags = append(tags, "model="+h.Device)
	}
	if h.Vendor != "" {
		tags = append(tags, "vendor="+h.Vendor)
	}
	switch {
	case h.Role != "" && h.Domain != "":
		tags = append(tags, "role="+h.Role+"@"+h.Domain)
	case h.Role != "":
		tags = append(tags, "role="+h.Role)
	case h.Domain != "":
		tags = append(tags, "domain="+h.Domain)
	}
	if len(h.Services) > 0 {
		tags = append(tags, "svc="+strings.Join(h.Services, ","))
	}
	if len(h.Sources) > 1 {
		tags = append(tags, fmt.Sprintf("via=%d", len(h.Sources)))
	}
	return tags
}

// Summary writes a grouped, operator-focused view of the inventory: an OS
// breakdown and the high-value groups a red-teamer prioritizes — domain
// controllers, servers and virtual machines.
func Summary(w io.Writer, hosts []model.Host, wanted []string, facts []store.NetFact, conflicts []store.IPConflict) {
	osCount := map[string]int{}
	var dcs, servers, vms []model.Host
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
		}
		if fingerprint.IsVirtualVendor(h.Vendor) {
			vms = append(vms, h)
		}
	}
	fmt.Fprintf(w, "\nSummary — %d host(s)\n", len(hosts))
	fmt.Fprintf(w, "  OS: %s\n", joinCounts(osCount))
	group(w, "Domain controllers", dcs)
	group(w, "Servers", servers)
	group(w, "Virtual machines", vms)

	// Infrastructure leaked passively by DHCP: gateways, DNS servers, domain.
	if gw := factValues(facts, "gateway"); len(gw) > 0 {
		fmt.Fprintf(w, "  Gateways: %s\n", strings.Join(gw, ", "))
	}
	if dns := factValues(facts, "dns"); len(dns) > 0 {
		fmt.Fprintf(w, "  DNS servers: %s\n", strings.Join(dns, ", "))
	}
	if dom := factValues(facts, "domain"); len(dom) > 0 {
		fmt.Fprintf(w, "  DHCP domain: %s\n", strings.Join(dom, ", "))
	}

	// IPs claimed by more than one MAC: a classic ARP-spoofing / impersonation
	// signal, flagged especially when the IP is a known gateway.
	gws := map[string]bool{}
	for _, g := range factValues(facts, "gateway") {
		gws[g] = true
	}
	for _, c := range conflicts {
		warn := ""
		if gws[c.IP] {
			warn = " (gateway!)"
		}
		fmt.Fprintf(w, "  IP conflict%s: %s claimed by %s\n", warn, c.IP, strings.Join(c.MACs, ", "))
	}

	// Names hosts queried for but that we never saw announce: hosts the
	// environment expects to exist — candidate targets.
	if unseen := unresolvedNames(hosts, wanted); len(unseen) > 0 {
		fmt.Fprintf(w, "  Queried but unseen names: %s\n", strings.Join(unseen, ", "))
	}
}

func unresolvedNames(hosts []model.Host, wanted []string) []string {
	known := map[string]bool{}
	for _, h := range hosts {
		for _, n := range h.Hostnames {
			known[normalizeName(n)] = true
		}
	}
	var out []string
	for _, q := range wanted {
		if !known[normalizeName(q)] {
			out = append(out, q)
		}
	}
	return out
}

func normalizeName(n string) string {
	return strings.ToLower(strings.TrimSuffix(n, ".local"))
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

func joinCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func group(w io.Writer, title string, hs []model.Host) {
	if len(hs) == 0 {
		fmt.Fprintf(w, "  %s: (none)\n", title)
		return
	}
	labels := make([]string, 0, len(hs))
	for _, h := range hs {
		l := h.IP
		if len(h.Hostnames) > 0 {
			l += " " + h.Hostnames[0]
		}
		if h.Vendor != "" {
			l += " (" + h.Vendor + ")"
		}
		labels = append(labels, l)
	}
	fmt.Fprintf(w, "  %s: %s\n", title, strings.Join(labels, ", "))
}

// Inventory is the full passive picture of a segment, used for the structured
// (JSON) report: the host graph plus the network-wide intel that the text
// summary surfaces — infrastructure, queried-but-unseen names and IP conflicts.
type Inventory struct {
	Hosts         []model.Host       `json:"hosts"`
	Gateways      []string           `json:"gateways,omitempty"`
	DNSServers    []string           `json:"dns_servers,omitempty"`
	Domains       []string           `json:"domains,omitempty"`
	QueriedUnseen []string           `json:"queried_unseen,omitempty"`
	Conflicts     []store.IPConflict `json:"conflicts,omitempty"`
}

// BuildInventory assembles an Inventory from a store snapshot.
func BuildInventory(hosts []model.Host, wanted []string, facts []store.NetFact, conflicts []store.IPConflict) Inventory {
	return Inventory{
		Hosts:         hosts,
		Gateways:      factValues(facts, "gateway"),
		DNSServers:    factValues(facts, "dns"),
		Domains:       factValues(facts, "domain"),
		QueriedUnseen: unresolvedNames(hosts, wanted),
		Conflicts:     conflicts,
	}
}

// JSON writes the full inventory as indented JSON to w.
func JSON(w io.Writer, inv Inventory) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(inv)
}

// CSV writes the inventory as CSV to w, one row per host. List fields are
// joined with "|" so the file stays one row per host.
func CSV(w io.Writer, hosts []model.Host) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{
		"ip", "mac", "hostnames", "os", "os_confidence", "os_signals", "device",
		"vendor", "domain", "role", "services", "sources", "first_seen", "last_seen",
	}); err != nil {
		return err
	}
	for _, h := range hosts {
		if err := cw.Write([]string{
			h.IP, h.MAC, strings.Join(h.Hostnames, "|"), h.OS,
			fmt.Sprintf("%.2f", h.OSConfidence), strings.Join(h.OSSignals, "|"),
			h.Device, h.Vendor, h.Domain, h.Role,
			strings.Join(h.Services, "|"), strings.Join(h.Sources, "|"),
			h.FirstSeen.Format(time.RFC3339), h.LastSeen.Format(time.RFC3339),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
