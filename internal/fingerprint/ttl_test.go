package fingerprint

import "testing"

func TestOSFromTTL(t *testing.T) {
	cases := []struct {
		ttl    uint8
		family string
		conf   float64
	}{
		{0, "", 0}, // not an IP packet
		{64, "Unix-like", 0.4},
		{128, "Windows", 0.5},
		{255, "network-device", 0.3},
		{60, "Unix-like", 0.4}, // a few hops below 64
		{120, "Windows", 0.5},  // a few hops below 128
		{250, "network-device", 0.3},
		{65, "Windows", 0.5}, // boundary: just above the 64 bucket
		{200, "", 0},         // 129..224: no plausible initial TTL
	}
	for _, c := range cases {
		fam, conf := OSFromTTL(c.ttl)
		if fam != c.family {
			t.Errorf("OSFromTTL(%d) family = %q, want %q", c.ttl, fam, c.family)
		}
		if conf != c.conf {
			t.Errorf("OSFromTTL(%d) confidence = %v, want %v", c.ttl, conf, c.conf)
		}
	}
}
