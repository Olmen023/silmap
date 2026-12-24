package fingerprint

import "testing"

func TestFHRPVirtual(t *testing.T) {
	cases := []struct {
		mac   string
		label string
		ok    bool
	}{
		// HSRPv1: group = last octet.
		{"00:00:0c:07:ac:00", "HSRP virtual, group 0", true},
		{"00:00:0c:07:ac:0a", "HSRP virtual, group 10", true},
		{"00:00:0c:07:ac:ff", "HSRP virtual, group 255", true},
		// HSRPv2: 12-bit group, byte4 high nibble 0xf.
		{"00:00:0c:9f:f0:00", "HSRPv2 virtual, group 0", true},
		{"00:00:0c:9f:f0:01", "HSRPv2 virtual, group 1", true},
		{"00:00:0c:9f:ff:ff", "HSRPv2 virtual, group 4095", true},
		// VRRP v4.
		{"00:00:5e:00:01:01", "VRRP virtual, VRID 1", true},
		{"00:00:5e:00:01:ff", "VRRP virtual, VRID 255", true},
		// VRRP v6.
		{"00:00:5e:00:02:01", "VRRPv6 virtual, VRID 1", true},
		// GLBP: 10-bit group in bytes 3-4, forwarder (byte5) ignored.
		{"00:07:b4:00:01:00", "GLBP virtual, group 1", true},
		{"00:07:b4:00:ff:02", "GLBP virtual, group 255", true},
		{"00:07:b4:01:2c:01", "GLBP virtual, group 300", true},
		{"00:07:b4:03:ff:04", "GLBP virtual, group 1023", true},
		// Near-misses.
		{"00:00:0c:07:ad:01", "", false}, // HSRPv1 with byte4 ad != ac
		{"00:00:0c:9f:e0:01", "", false}, // HSRPv2 byte4 high nibble e, not f
		{"00:00:5e:00:03:01", "", false}, // VRRP byte4 03 is neither 01 nor 02
		{"00:07:b4:04:01:ff", "", false}, // GLBP byte3: the six high bits are zero
		{"garbage", "", false},
		{"aa:bb:cc:dd:ee:ff", "", false},
		{"", "", false},
		{"00:00:0c:07:ac", "", false}, // five bytes
		// Case/format tolerance via net.ParseMAC.
		{"00-00-0C-07-AC-0A", "HSRP virtual, group 10", true},
	}
	for _, c := range cases {
		got, ok := FHRPVirtual(c.mac)
		if ok != c.ok || got != c.label {
			t.Errorf("FHRPVirtual(%q) = (%q, %v), want (%q, %v)", c.mac, got, ok, c.label, c.ok)
		}
	}
}
