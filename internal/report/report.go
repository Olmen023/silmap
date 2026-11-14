// Package report renders the passive inventory for the operator.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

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

// JSON writes the inventory as indented JSON to w.
func JSON(w io.Writer, hosts []model.Host) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(hosts)
}
