// Package fingerprint turns raw passive signals into normalized inferences
// with a confidence score. It is deliberately conservative: passive hints are
// suggestive, not proof, so confidences stay below certainty.
package fingerprint

import "strings"

// OS maps a raw OS hint (such as a DHCP vendor class identifier) to a
// normalized OS family and a confidence in [0,1]. An empty hint yields
// ("", 0). An unrecognized but non-empty hint is kept verbatim at low
// confidence, so information is never discarded.
func OS(hint string) (family string, confidence float64) {
	h := strings.ToLower(strings.TrimSpace(hint))
	if h == "" {
		return "", 0
	}
	switch {
	case strings.Contains(h, "msft"), strings.Contains(h, "windows"):
		return "Windows", 0.9
	case strings.Contains(h, "android"):
		return "Android", 0.9
	case strings.Contains(h, "iphone"):
		return "iOS", 0.85
	case strings.Contains(h, "ipad"):
		return "iPadOS", 0.85
	case strings.Contains(h, "darwin"), strings.Contains(h, "macbook"),
		strings.Contains(h, "macmini"), strings.Contains(h, "imac"):
		return "macOS", 0.75
	// Before the Linux case: dhcpcd runs on the BSDs too, and names the system.
	case strings.Contains(h, "freebsd"):
		return "FreeBSD", 0.7
	case strings.Contains(h, "netbsd"):
		return "NetBSD", 0.7
	case strings.Contains(h, "openbsd"):
		return "OpenBSD", 0.7
	case strings.Contains(h, ":dragonfly-"):
		return "DragonFly", 0.7
	case strings.Contains(h, "dhcpcd"), strings.Contains(h, "udhcp"),
		strings.Contains(h, "linux"):
		return "Linux", 0.7
	case strings.HasPrefix(h, "routeros"):
		return "network-device", 0.9
	}
	return hint, 0.3
}
