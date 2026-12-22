package fingerprint

import "testing"

func TestOSFromService(t *testing.T) {
	for _, s := range []string{"apple-companion", "device-info"} {
		if fam, conf := OSFromService(s); fam != "Apple" || conf != 0.6 {
			t.Errorf("OSFromService(%q) = (%q, %v), want (Apple, 0.6)", s, fam, conf)
		}
	}
	// Services that non-Apple devices also speak (TVs, speakers, HomeKit
	// accessories, NAS boxes) must not guess Apple.
	for _, s := range []string{"afp", "airplay", "raop", "homekit", "http", ""} {
		if fam, conf := OSFromService(s); fam != "" || conf != 0 {
			t.Errorf("OSFromService(%q) = (%q, %v), want no family", s, fam, conf)
		}
	}
}
