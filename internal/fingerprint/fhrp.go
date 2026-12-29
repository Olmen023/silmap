package fingerprint

import (
	"net"
	"strconv"
)

// FHRPVirtual reports whether mac is a first-hop redundancy protocol (FHRP)
// virtual MAC — the address a standby group answers for a virtual gateway IP —
// and returns a human-readable label identifying the protocol and the group or
// VRID it names. HSRP, VRRP and GLBP all answer for the virtual IP with a
// protocol-reserved virtual MAC, so seeing one on the wire is expected for a
// gateway; any *other* MAC claiming the same IP is the one to scrutinize.
//
// Formats (lowercase, colon-separated as silmap prints them):
//
//	HSRPv1   00:00:0c:07:ac:XX   group = 0xXX (0–255)
//	HSRPv2   00:00:0c:9f:fX:XX   group = 12-bit 0xXXX (0–4095), byte4 high nibble 0xf
//	VRRP v4  00:00:5e:00:01:XX   VRID = 0xXX
//	VRRP v6  00:00:5e:00:02:XX   VRID = 0xXX
//	GLBP     00:07:b4:0G:GG:FF   group = 10-bit 0xGGG (0–1023), forwarder = byte5
//
// The address is parsed with net.ParseMAC (any case/separator) and must be
// exactly six bytes; anything else is not a virtual MAC and ok is false.
func FHRPVirtual(mac string) (label string, ok bool) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return "", false
	}
	switch {
	case hw[0] == 0x00 && hw[1] == 0x00 && hw[2] == 0x0c && hw[3] == 0x07 && hw[4] == 0xac:
		return "HSRP virtual, group " + strconv.Itoa(int(hw[5])), true
	case hw[0] == 0x00 && hw[1] == 0x00 && hw[2] == 0x0c && hw[3] == 0x9f && hw[4]&0xf0 == 0xf0:
		group := int(hw[4]&0x0f)<<8 | int(hw[5])
		return "HSRPv2 virtual, group " + strconv.Itoa(group), true
	case hw[0] == 0x00 && hw[1] == 0x00 && hw[2] == 0x5e && hw[3] == 0x00 && hw[4] == 0x01:
		return "VRRP virtual, VRID " + strconv.Itoa(int(hw[5])), true
	case hw[0] == 0x00 && hw[1] == 0x00 && hw[2] == 0x5e && hw[3] == 0x00 && hw[4] == 0x02:
		return "VRRPv6 virtual, VRID " + strconv.Itoa(int(hw[5])), true
	case hw[0] == 0x00 && hw[1] == 0x07 && hw[2] == 0xb4 && hw[3]&0xfc == 0:
		return "GLBP virtual, group " + strconv.Itoa(int(hw[3])<<8|int(hw[4])), true
	}
	return "", false
}
