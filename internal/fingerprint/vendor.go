package fingerprint

import (
	"strconv"
	"strings"
)

// ouiVendors maps a MAC OUI (first three octets, uppercase) to a NIC vendor.
// It is a curated subset aimed at internal recon — virtualization vendors and
// common device makers stand out — not the full IEEE registry.
var ouiVendors = map[string]string{
	"00:05:69": "VMware",
	"00:0C:29": "VMware",
	"00:1C:14": "VMware",
	"00:50:56": "VMware",
	"08:00:27": "VirtualBox",
	"00:15:5D": "Microsoft Hyper-V",
	"00:16:3E": "Xen",
	"52:54:00": "QEMU/KVM",
	"00:1C:42": "Parallels",
	"B8:27:EB": "Raspberry Pi",
	"DC:A6:32": "Raspberry Pi",
	"E4:5F:01": "Raspberry Pi",
	"00:03:93": "Apple",
	"00:1B:63": "Apple",
	"3C:07:54": "Apple",
	"F0:18:98": "Apple",
	"00:1A:A0": "Dell",
	"00:14:22": "Dell",
	"00:0F:FE": "Intel",
	// Cisco's original and most recognizable OUI; HSRP virtual MACs
	// (00:00:0c:07:ac:XX) are built on it, so it also tags the virtual gateway.
	"00:00:0C": "Cisco",
	"4C:5E:0C": "MikroTik",
}

// Vendor maps a MAC address to a NIC vendor via its OUI, or "" if the OUI is
// not in the curated set. Spotting a virtualization OUI passively is a strong
// hint that a host is a VM.
func Vendor(mac string) string {
	if len(mac) < 8 {
		return ""
	}
	if v, ok := ouiVendors[strings.ToUpper(mac[:8])]; ok {
		return v // a curated label always wins over the optional OUI file
	}
	return extendedVendor(mac)
}

// LocallyAdministered is the vendor label recorded for a host whose MAC has no
// IEEE OUI to look up because it is locally administered (see
// IsLocallyAdministered). It is a shared constant so the correlator that sets
// it and the report that groups on it cannot drift apart.
const LocallyAdministered = "locally administered"

// IsLocallyAdministered reports whether a unicast MAC is locally administered:
// the U/L bit (0x02) of the first octet is set, so the address was assigned
// locally rather than drawn from an IEEE OUI block. On a host's own source MAC
// this is the signature of MAC randomization — the hardware vendor is
// deliberately hidden, and an OUI lookup on such an address is meaningless.
// Group/multicast addresses (the I/G bit, 0x01, set) are never valid as a
// source MAC and return false, so a broadcast or multicast frame is not
// mistaken for a privacy-randomized host.
func IsLocallyAdministered(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	if err != nil {
		return false
	}
	return b&0x02 != 0 && b&0x01 == 0
}

var virtualVendors = map[string]bool{
	"VMware":            true,
	"VirtualBox":        true,
	"Microsoft Hyper-V": true,
	"Xen":               true,
	"QEMU/KVM":          true,
	"Parallels":         true,
}

// IsVirtualVendor reports whether a NIC vendor name is a virtualization
// platform, i.e. the host is almost certainly a VM.
func IsVirtualVendor(name string) bool { return virtualVendors[name] }
