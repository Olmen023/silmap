package fingerprint

import "testing"

// TestOSFromTTL checks all 256 TTLs against the bands ttl.go implements: an
// initial TTL of 64, 128 or 255 counted down by any number of hops, and
// nothing for 0 or for 129..224, which sit below no plausible initial TTL.
func TestOSFromTTL(t *testing.T) {
	for v := 0; v <= 255; v++ {
		var want string
		var wantConf float64
		switch {
		case v == 0: // not an IP packet
		case v <= 64:
			want, wantConf = "Unix-like", 0.4
		case v <= 128:
			want, wantConf = "Windows", 0.5
		case v <= 224:
		default:
			want, wantConf = "network-device", 0.3
		}
		fam, conf := OSFromTTL(uint8(v))
		if fam != want || conf != wantConf {
			t.Errorf("OSFromTTL(%d) = (%q, %v), want (%q, %v)", v, fam, conf, want, wantConf)
		}
	}
}
