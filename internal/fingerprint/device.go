package fingerprint

import "strings"

// OSFromDevice maps a hardware model advertised over mDNS (the device-info
// "model=" value, e.g. "Macmini8,1", "iPhone13,2", "MacBookPro18,3") to an OS
// family. Apple model identifiers are distinctive, so a match is a fairly
// strong signal; it still stays below a DHCP vendor class and corroborates
// rather than dictates. An unrecognized model yields ("", 0).
func OSFromDevice(model string) (family string, confidence float64) {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return "", 0
	}
	switch {
	case strings.HasPrefix(m, "iphone"):
		return "iOS", 0.8
	case strings.HasPrefix(m, "ipad"):
		return "iPadOS", 0.8
	case strings.HasPrefix(m, "watch"):
		return "watchOS", 0.8
	case strings.HasPrefix(m, "appletv"):
		return "tvOS", 0.8
	case strings.HasPrefix(m, "mac"), strings.HasPrefix(m, "imac"),
		strings.HasPrefix(m, "ipod"):
		return "Apple", 0.8
	}
	return "", 0
}
