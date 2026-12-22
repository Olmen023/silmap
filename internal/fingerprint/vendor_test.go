package fingerprint

import "testing"

func TestVendor(t *testing.T) {
	cases := map[string]string{
		"00:0c:29:ab:cd:ef": "VMware",
		"08:00:27:11:22:33": "VirtualBox",
		"dc:a6:32:00:11:22": "Raspberry Pi",
		"00:15:5d:aa:bb:cc": "Microsoft Hyper-V",
		"00:00:0c:07:ac:0a": "Cisco", // Cisco OUI, here an HSRP virtual MAC
		"00:00:0C:11:22:33": "Cisco", // uppercase input resolves the same
		"4c:5e:0c:00:00:04": "MikroTik",
		"aa:bb:cc:dd:ee:ff": "", // unknown OUI
		"short":             "", // malformed
	}
	for mac, want := range cases {
		if got := Vendor(mac); got != want {
			t.Errorf("Vendor(%q) = %q, want %q", mac, got, want)
		}
	}
}

func TestIsLocallyAdministered(t *testing.T) {
	cases := map[string]bool{
		"02:00:00:11:22:33": true,  // U/L bit set, unicast
		"aa:bb:cc:dd:ee:ff": true,  // aa = 1010 1010: U/L set, I/G clear
		"06:11:22:33:44:55": true,  // 06 = 0000 0110: U/L set, I/G clear
		"00:0c:29:ab:cd:ef": false, // globally administered (VMware OUI)
		"dc:a6:32:00:11:22": false, // globally administered (Raspberry Pi)
		"03:00:00:00:00:00": false, // U/L set but I/G set too -> group, not a source
		"ff:ff:ff:ff:ff:ff": false, // broadcast (I/G set)
		"01:00:5e:00:00:fb": false, // IPv4 multicast (I/G set)
		"g0:00:00:00:00:00": false, // non-hex first octet
		"z":                 false, // too short
	}
	for mac, want := range cases {
		if got := IsLocallyAdministered(mac); got != want {
			t.Errorf("IsLocallyAdministered(%q) = %v, want %v", mac, got, want)
		}
	}
}

func TestIsVirtualVendor(t *testing.T) {
	virtual := []string{"VMware", "VirtualBox", "Microsoft Hyper-V", "Xen", "QEMU/KVM", "Parallels"}
	for _, v := range virtual {
		if !IsVirtualVendor(v) {
			t.Errorf("IsVirtualVendor(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"Apple", "Dell", "Raspberry Pi", "", "VmWare"} { // real HW / wrong case
		if IsVirtualVendor(v) {
			t.Errorf("IsVirtualVendor(%q) = true, want false", v)
		}
	}
}

// TestVendorNotIntel: 00:0F:FE is G-PRO Computer's block, not Intel's; unlisted,
// a -oui file can name it.
func TestVendorNotIntel(t *testing.T) {
	if got := Vendor("00:0f:fe:00:00:01"); got != "" {
		t.Errorf("Vendor = %q, want none", got)
	}
}
