// Package report renders the passive inventory for the operator.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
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
	return tags
}

// Summary writes a grouped, operator-focused view of the inventory: an OS
// breakdown and the high-value groups a red-teamer prioritizes — domain
// controllers, servers and virtual machines.
func Summary(w io.Writer, hosts []model.Host) {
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

// JSON writes the inventory as indented JSON to w.
func JSON(w io.Writer, hosts []model.Host) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(hosts)
}
