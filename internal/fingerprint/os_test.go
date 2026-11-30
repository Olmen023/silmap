package fingerprint

import "testing"

func TestOS(t *testing.T) {
	cases := []struct {
		hint     string
		family   string
		minConf  float64
		exactLow bool // expect the low-confidence verbatim passthrough
	}{
		{"MSFT 5.0", "Windows", 0.9, false},
		{"android-dhcp-11", "Android", 0.9, false},
		{"dhcpcd-9.4.1", "Linux", 0.7, false},
		{"iPhone", "iOS", 0.8, false},
		{"iPad", "iPadOS", 0.8, false},
		{"Darwin/21.6.0", "macOS", 0.7, false},
		{"MacBookAir", "macOS", 0.7, false},
		{"udhcp 1.30", "Linux", 0.7, false},
		{"RouterOS 6.49.10 (long-term)", "network-device", 0.9, false},
		{"", "", 0, false},
		{"AcmeThermostat/2", "AcmeThermostat/2", 0.3, true},
	}
	for _, c := range cases {
		fam, conf := OS(c.hint)
		if fam != c.family {
			t.Errorf("OS(%q) family = %q, want %q", c.hint, fam, c.family)
		}
		if c.hint == "" {
			if conf != 0 {
				t.Errorf("OS(%q) confidence = %v, want 0", c.hint, conf)
			}
			continue
		}
		if c.exactLow && conf != 0.3 {
			t.Errorf("OS(%q) confidence = %v, want 0.3 (verbatim passthrough)", c.hint, conf)
		}
		if conf < c.minConf {
			t.Errorf("OS(%q) confidence = %v, want >= %v", c.hint, conf, c.minConf)
		}
	}
}
