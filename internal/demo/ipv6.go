package demo

import (
	"encoding/binary"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// WriteIPv6 writes the IPv6 sample capture (IPv6Frames) to path as a pcap
// file, creating its parent directory if needed.
func WriteIPv6(path string) error { return writeFrames(path, IPv6Frames()) }

// IPv6Frames builds a small, synthetic IPv6 sample capture (documentation
// addresses 2001:db8::/32 and fe80::, MACs 02:00:00:...): a router and a
// dual-stack workstation, to exercise the NDP and DHCPv6 parsers and the way
// the report joins an IPv6 host to its IPv4 address. In order:
//
//  1. a Router Advertisement from fe80::1 (router 02:00:00:00:00:01)
//     announcing the prefix 2001:db8:1::/64 and the DNS server 2001:db8:1::53;
//  2. Duplicate Address Detection of the workstation (02:00:00:00:00:10) for
//     its link-local address fe80::10;
//  3. its Neighbor Advertisement for the global address 2001:db8:1::10;
//  4. its ARP reply for 10.0.0.10;
//  5. its DHCPv6 Solicit, with the FQDN ws10.corp.example and the vendor class
//     "MSFT 5.0" (Windows);
//  6. a DHCPv6 Advertise from the router, naming the same DNS server.
//
// The frames are deterministic. Read under an ROE with 10.0.0.0/24 and
// 2001:db8:1::/48 in scope, silmap reports the workstation as 10.0.0.10 with
// its two IPv6 addresses as secondary, only when the ROE sets ipv6_link_local.
func IPv6Frames() [][]byte {
	router, _ := net.ParseMAC("02:00:00:00:00:01")
	host, _ := net.ParseMAC("02:00:00:00:00:10")
	dns := net.ParseIP("2001:db8:1::53").To16()
	global := net.ParseIP("2001:db8:1::10").To16()

	// Neighbor Solicitation from the unspecified address (DAD) for fe80::10.
	dad := append([]byte{135, 0, 0, 0, 0, 0, 0, 0}, net.ParseIP("fe80::10").To16()...)
	// Neighbor Advertisement, Override flag, for the global address, with the
	// Target Link-Layer Address option.
	na := append([]byte{136, 0, 0, 0, 0x20, 0, 0, 0}, global...)
	na = append(na, 2, 1)
	na = append(na, host...)

	solicit := dhcp6Message(1,
		dhcp6Option(39, append([]byte{0}, dnsLabelsBytes("ws10", "corp", "example")...)),
		dhcp6Option(16, append(binary.BigEndian.AppendUint32(nil, 311), append([]byte{0, 8}, "MSFT 5.0"...)...)),
	)
	advertise := dhcp6Message(2,
		dhcp6Option(23, dns),
		dhcp6Option(24, append(dnsLabelsBytes("corp", "example"), 0)),
	)

	return [][]byte{
		IPv6RouterAdvertisement([]string{"2001:db8:1::/64"}, "2001:db8:1::53"),
		ipv6Frame(host, "::", layers.IPProtocolICMPv6, 255, dad),
		ipv6Frame(host, "fe80::10", layers.IPProtocolICMPv6, 255, na),
		arpReply(host, net.IP{10, 0, 0, 10}),
		ipv6Frame(host, "fe80::10", layers.IPProtocolUDP, 64, udpDatagram(546, 547, solicit)),
		ipv6Frame(router, "fe80::1", layers.IPProtocolUDP, 64, udpDatagram(547, 546, advertise)),
	}
}

// IPv6RouterAdvertisement builds a Router Advertisement from fe80::1 (router
// 02:00:00:00:00:01, lifetime 1800s) announcing each prefix ("2001:db8:1::/64")
// as an on-link prefix and each address in dns as a recursive DNS server. It
// serves the sample capture and the seeds of the end-to-end fuzz test; a prefix
// or address that does not parse is left out.
func IPv6RouterAdvertisement(prefixes []string, dns ...string) []byte {
	router, _ := net.ParseMAC("02:00:00:00:00:01")
	// Hop limit 64, flags 0, router lifetime 1800s, then the options.
	ra := append([]byte{134, 0, 0, 0, 64, 0, 0x07, 0x08}, make([]byte, 8)...)
	for _, p := range prefixes {
		_, n, err := net.ParseCIDR(p)
		if err != nil || len(n.IP) != net.IPv6len {
			continue
		}
		ones, _ := n.Mask.Size()
		// Prefix Information: length 4 (32 bytes), prefix length, on-link and
		// autonomous flags, lifetimes, then the prefix.
		pio := make([]byte, 32)
		pio[0], pio[1], pio[2], pio[3] = 3, 4, byte(ones), 0xc0
		binary.BigEndian.PutUint32(pio[4:], 86400) // valid; 0 would withdraw it
		binary.BigEndian.PutUint32(pio[8:], 14400) // preferred
		copy(pio[16:], n.IP)
		ra = append(ra, pio...)
	}
	for _, d := range dns {
		ip := net.ParseIP(d).To16()
		if ip == nil {
			continue
		}
		// RDNSS: length 3 (24 bytes), reserved, lifetime, one address.
		rdnss := make([]byte, 24)
		rdnss[0], rdnss[1] = 25, 3
		binary.BigEndian.PutUint32(rdnss[4:], 1800) // 0 would withdraw it
		copy(rdnss[8:], ip)
		ra = append(ra, rdnss...)
	}
	return ipv6Frame(router, "fe80::1", layers.IPProtocolICMPv6, 255, ra)
}

// IPv6RIPng builds a RIPng response (UDP 521 to 521, hop limit 255) from
// fe80::1 (router 02:00:00:00:00:01) advertising each prefix
// ("2001:db8:1::/64") with metric 1. It serves the seeds of the end-to-end fuzz
// test; a prefix that does not parse is left out.
func IPv6RIPng(prefixes ...string) []byte {
	router, _ := net.ParseMAC("02:00:00:00:00:01")
	pdu := []byte{2, 1, 0, 0} // response, version 1, reserved
	for _, p := range prefixes {
		_, n, err := net.ParseCIDR(p)
		if err != nil || len(n.IP) != net.IPv6len {
			continue
		}
		ones, _ := n.Mask.Size()
		// Route table entry: prefix, route tag 0, prefix length, metric.
		pdu = append(pdu, n.IP...)
		pdu = append(pdu, 0, 0, byte(ones), 1)
	}
	return ipv6Frame(router, "fe80::1", layers.IPProtocolUDP, 255, udpDatagram(521, 521, pdu))
}

// mldRouterAlert is a Hop-by-Hop header (next header ICMPv6) with a Router
// Alert option of value 0 ("MLD") and a PadN, as every MLD message carries.
var mldRouterAlert = []byte{58, 0, 5, 2, 0, 0, 1, 0}

// IPv6MLDQuery builds an MLDv1 general query (hop limit 1, Router Alert) from
// fe80::1 (router 02:00:00:00:00:01). It serves the seeds of the end-to-end
// fuzz test.
func IPv6MLDQuery() []byte {
	router, _ := net.ParseMAC("02:00:00:00:00:01")
	// type 130, code 0, checksum 0, max delay 10000 ms, reserved, group ::.
	msg := append([]byte{130, 0, 0, 0, 0x27, 0x10, 0, 0}, make([]byte, 16)...)
	return ipv6Frame(router, "fe80::1", layers.IPProtocolIPv6HopByHop, 1, append(append([]byte{}, mldRouterAlert...), msg...))
}

// IPv6MLDReport builds an MLDv2 report (hop limit 1, Router Alert) from fe80::2
// (host 02:00:00:00:00:02) in which the host joins each group
// ("ff02::fb") with a CHANGE_TO_EXCLUDE record; a group that does not parse is
// left out. It serves the seeds of the end-to-end fuzz test.
func IPv6MLDReport(groups ...string) []byte {
	host, _ := net.ParseMAC("02:00:00:00:00:02")
	var records []byte
	n := 0
	for _, g := range groups {
		ip := net.ParseIP(g)
		if ip == nil || ip.To4() != nil {
			continue
		}
		// type 4, no aux data, no sources, the group.
		records = append(append(records, 4, 0, 0, 0), ip.To16()...)
		n++
	}
	msg := append([]byte{143, 0, 0, 0, 0, 0, byte(n >> 8), byte(n)}, records...)
	// MLDv2 reports go to ff02::16, all MLDv2-capable routers.
	return ipv6FrameTo(host, "fe80::2", "ff02::16", net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0x16},
		layers.IPProtocolIPv6HopByHop, 1, append(append([]byte{}, mldRouterAlert...), msg...))
}

// ipv6Frame is an Ethernet/IPv6 frame whose upper-layer payload is carried as
// it is (the checksum stays zero: silmap does not check it).
func ipv6Frame(src net.HardwareAddr, srcIP string, next layers.IPProtocol, hop uint8, payload []byte) []byte {
	return ipv6FrameTo(src, srcIP, "ff02::1", net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, next, hop, payload)
}

// ipv6FrameTo is ipv6Frame with the destination address and MAC given.
func ipv6FrameTo(src net.HardwareAddr, srcIP, dstIP string, dstMAC net.HardwareAddr, next layers.IPProtocol, hop uint8, payload []byte) []byte {
	return serialize(
		&layers.Ethernet{SrcMAC: src, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv6},
		&layers.IPv6{Version: 6, NextHeader: next, HopLimit: hop, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP)},
		gopacket.Payload(payload),
	)
}

// udpDatagram is a UDP header (zero checksum) followed by msg.
func udpDatagram(sport, dport uint16, msg []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, sport)
	b = binary.BigEndian.AppendUint16(b, dport)
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(msg)))
	b = append(b, 0, 0)
	return append(b, msg...)
}

// dhcp6Message is a DHCPv6 message: type, a fixed transaction id and options.
func dhcp6Message(typ byte, opts ...[]byte) []byte {
	b := []byte{typ, 0x12, 0x34, 0x56}
	for _, o := range opts {
		b = append(b, o...)
	}
	return b
}

// dhcp6Option is one DHCPv6 option: code, length and value.
func dhcp6Option(code uint16, value []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, code)
	b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
	return append(b, value...)
}

// dnsLabelsBytes encodes labels as in DNS, with no terminating zero.
func dnsLabelsBytes(labels ...string) []byte {
	var b []byte
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return b
}
