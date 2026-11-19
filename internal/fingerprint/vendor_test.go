package fingerprint

import "testing"

func TestVendor(t *testing.T) {
	cases := map[string]string{
		"00:0c:29:ab:cd:ef": "VMware",
		"08:00:27:11:22:33": "VirtualBox",
		"dc:a6:32:00:11:22": "Raspberry Pi",
		"00:15:5d:aa:bb:cc": "Microsoft Hyper-V",
		"aa:bb:cc:dd:ee:ff": "", // unknown OUI
		"short":             "", // malformed
	}
	for mac, want := range cases {
		if got := Vendor(mac); got != want {
			t.Errorf("Vendor(%q) = %q, want %q", mac, got, want)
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
