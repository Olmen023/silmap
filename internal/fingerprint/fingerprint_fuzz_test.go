package fingerprint

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
)

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// FuzzOSHints feeds arbitrary strings to the OS classifiers. For any
// input: no panic; deterministic; confidence is 0 exactly when the family is
// empty and otherwise in (0,1], below certainty; OSFromDevice and
// OSFromService answer from their closed families at their fixed confidences;
// OS("") is ("",0) and a non-empty hint is never discarded (a family is
// always returned); surrounding whitespace never changes OS/OSFromDevice;
// for ASCII hints the case does not change the confidence nor, when the hint
// is recognized, the family. OSFromTTL is checked over all 256 values in
// TestOSFromTTL, not here.
func FuzzOSHints(f *testing.F) {
	f.Add("MSFT 5.0")
	f.Add("android-dhcp-11")
	f.Add("  RouterOS 7.1 ")
	f.Add("Macmini8,1")
	f.Add("iPhone13,2")
	f.Add("")
	f.Add("\xff\x00\u202e\u0130STANBUL")
	f.Add("airplay")
	f.Add("apple-companion")

	closedDevice := map[string]bool{"iOS": true, "iPadOS": true, "watchOS": true, "tvOS": true, "Apple": true}

	f.Fuzz(func(t *testing.T, s string) {
		fam, conf := OS(s)
		if fam2, conf2 := OS(s); fam2 != fam || conf2 != conf {
			t.Fatalf("OS(%q) is not deterministic", s)
		}
		if (fam == "") != (conf == 0) || conf < 0 || conf >= 1 {
			t.Fatalf("OS(%q) = (%q, %v): bad family/confidence pair", s, fam, conf)
		}
		if strings.TrimSpace(s) == "" && (fam != "" || conf != 0) {
			t.Fatalf("OS(%q) = (%q, %v), want empty", s, fam, conf)
		}
		if strings.TrimSpace(s) != "" && fam == "" {
			t.Fatalf("OS(%q) discarded a non-empty hint", s)
		}
		if pf, pc := OS("  " + s + "\t "); pc != conf || (conf != 0.3 && pf != fam) {
			t.Fatalf("OS is not whitespace-invariant for %q: (%q,%v) vs (%q,%v)", s, fam, conf, pf, pc)
		}
		if isASCII(s) {
			uf, uc := OS(strings.ToUpper(s))
			if uc != conf || (conf != 0.3 && uf != fam) {
				t.Fatalf("OS is not case-invariant for %q: (%q,%v) vs upper (%q,%v)", s, fam, conf, uf, uc)
			}
		}

		df, dc := OSFromDevice(s)
		if (df == "") != (dc == 0) || (df != "" && (dc != 0.8 || !closedDevice[df])) {
			t.Fatalf("OSFromDevice(%q) = (%q, %v) outside the closed set", s, df, dc)
		}
		if pf, pc := OSFromDevice(" \t" + s + " "); pf != df || pc != dc {
			t.Fatalf("OSFromDevice is not whitespace-invariant for %q", s)
		}
		if isASCII(s) {
			if uf, uc := OSFromDevice(strings.ToUpper(s)); uf != df || uc != dc {
				t.Fatalf("OSFromDevice is not case-invariant for %q: %q vs %q", s, df, uf)
			}
		}

		sf, sc := OSFromService(s)
		if (sf == "") != (sc == 0) || (sf != "" && (sf != "Apple" || sc != 0.6)) {
			t.Fatalf("OSFromService(%q) = (%q, %v) outside the closed set", s, sf, sc)
		}
	})
}

// FuzzMACHints feeds arbitrary strings to the MAC-based lookups. No panic;
// Vendor answers only values of the OUI table, ignores the case of the OUI,
// and a virtual vendor is always a table value; IsLocallyAdministered agrees
// with the first octet of any six-byte address net.ParseMAC accepts (U/L bit
// set, I/G bit clear); FHRPVirtual accepts only six-byte addresses, is
// independent of case and separator, labels the protocol the reserved prefix
// names, keeps the group/VRID in range and never matches a MAC with an
// unrelated prefix.
func FuzzMACHints(f *testing.F) {
	f.Add("00:50:56:aa:bb:cc")
	f.Add("00:00:0c:07:ac:0a")
	f.Add("00-00-0C-9F-F1-23")
	f.Add("00:00:5e:00:02:7f")
	f.Add("0007.b400.0102")
	f.Add("0007.b403.ff02")
	f.Add("02:00:00:00:00:00")
	f.Add("fe:ff:ff:ff:ff:ff")
	f.Add("\xff\xfe:\u202e")

	known := map[string]bool{}
	for _, v := range ouiVendors {
		known[v] = true
	}

	f.Fuzz(func(t *testing.T, mac string) {
		v := Vendor(mac)
		if v != "" && !known[v] {
			t.Fatalf("Vendor(%q) = %q, not a table vendor", mac, v)
		}
		if isASCII(mac) {
			if lv := Vendor(strings.ToLower(mac)); lv != v {
				t.Fatalf("Vendor is case-sensitive: %q -> %q vs %q", mac, v, lv)
			}
		}

		hw, perr := net.ParseMAC(mac)
		la := IsLocallyAdministered(mac)
		if perr == nil && len(hw) == 6 {
			if want := hw[0]&0x02 != 0 && hw[0]&0x01 == 0; la != want {
				t.Fatalf("IsLocallyAdministered(%q) = %v, first octet %#02x says %v", mac, la, hw[0], want)
			}
		}

		label, ok := FHRPVirtual(mac)
		if l2, ok2 := FHRPVirtual(mac); l2 != label || ok2 != ok {
			t.Fatalf("FHRPVirtual(%q) is not deterministic", mac)
		}
		if !ok {
			if label != "" {
				t.Fatalf("FHRPVirtual(%q) = (%q, false): label without match", mac, label)
			}
			if perr == nil && len(hw) == 6 {
				// A parseable six-byte MAC is rejected only for a prefix
				// that is not reserved; re-check through the canonical form.
				if l2, ok2 := FHRPVirtual(hw.String()); ok2 {
					t.Fatalf("FHRPVirtual(%q) false but canonical %q gives %q", mac, hw.String(), l2)
				}
			}
			return
		}
		if perr != nil || len(hw) != 6 {
			t.Fatalf("FHRPVirtual(%q) accepted a non-six-byte address", mac)
		}
		var proto string
		var id int
		var wantPrefix string
		switch {
		case strings.HasPrefix(label, "HSRPv2 virtual, group "):
			proto, wantPrefix = "HSRPv2 virtual, group ", "00:00:0c:9f:f"
		case strings.HasPrefix(label, "HSRP virtual, group "):
			proto, wantPrefix = "HSRP virtual, group ", "00:00:0c:07:ac:"
		case strings.HasPrefix(label, "VRRPv6 virtual, VRID "):
			proto, wantPrefix = "VRRPv6 virtual, VRID ", "00:00:5e:00:02:"
		case strings.HasPrefix(label, "VRRP virtual, VRID "):
			proto, wantPrefix = "VRRP virtual, VRID ", "00:00:5e:00:01:"
		case strings.HasPrefix(label, "GLBP virtual, group "):
			proto, wantPrefix = "GLBP virtual, group ", "00:07:b4:0"
		default:
			t.Fatalf("FHRPVirtual(%q) returned an unknown label %q", mac, label)
		}
		n, err := strconv.Atoi(strings.TrimPrefix(label, proto))
		if err != nil {
			t.Fatalf("label %q has no numeric id: %v", label, err)
		}
		id = n
		max := 255
		if proto == "HSRPv2 virtual, group " {
			max = 4095
		}
		if proto == "GLBP virtual, group " {
			max = 1023
		}
		if id < 0 || id > max {
			t.Fatalf("label %q: id %d outside 0..%d", label, id, max)
		}
		if !strings.HasPrefix(hw.String(), wantPrefix) {
			t.Fatalf("label %q does not match the prefix of %s (want %s...)", label, hw, fmt.Sprint(wantPrefix))
		}
	})
}
