package fingerprint

// OSFromService maps a normalized mDNS service label to an OS/platform family
// and a confidence. Only fairly specific signals map; generic services return
// ("", 0). Confidence stays moderate — a service announcement hints at a
// platform, but a DHCP vendor class is a stronger signal.
func OSFromService(service string) (family string, confidence float64) {
	switch service {
	case "afp", "airplay", "raop", "apple-companion", "homekit", "device-info":
		return "Apple", 0.6
	}
	return "", 0
}
