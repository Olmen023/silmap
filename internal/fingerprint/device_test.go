package fingerprint

import "testing"

func TestOSFromDevice(t *testing.T) {
	cases := []struct {
		model  string
		family string
		conf   float64
	}{
		{"", "", 0},
		{"Macmini8,1", "Apple", 0.8},
		{"MacBookPro18,3", "Apple", 0.8},
		{"iPhone13,2", "iOS", 0.8},
		{"iPad13,4", "iPadOS", 0.8},
		{"AppleTV11,1", "tvOS", 0.8},
		{"Watch6,1", "watchOS", 0.8},
		{"iPod9,1", "Apple", 0.8},
		{"AudioAccessory5,1", "Apple", 0.8}, // HomePod
		{"Chromecast", "", 0},               // non-Apple model: no claim
		{"MacSamba", "", 0},                 // Samba vfs_fruit default, not Apple
	}
	for _, c := range cases {
		fam, conf := OSFromDevice(c.model)
		if fam != c.family || conf != c.conf {
			t.Errorf("OSFromDevice(%q) = (%q, %v), want (%q, %v)", c.model, fam, conf, c.family, c.conf)
		}
	}
}
