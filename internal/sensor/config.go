package sensor

// DefaultSnaplen is the capture snapshot length. silmap only needs the small
// discovery/broadcast frames, but a full snaplen keeps parsers future-proof.
const DefaultSnaplen int32 = 65536

// DefaultBPF narrows live capture to the passive discovery protocols silmap
// understands. It is both a parser optimization and opsec: the sensor pulls
// only broadcast/multicast announcement traffic off the wire, nothing else.
//
//	arp                     host liveness (IP+MAC)
//	udp 5353                mDNS
//	udp 5355                LLMNR
//	udp 137 / 138           NBT-NS / Browser
//	udp 67 / 68             DHCP
//	udp 1900                SSDP / UPnP
//	udp 3702                WS-Discovery
//	udp 1985                HSRP (virtual gateway discovery)
//	udp 5678                MNDP (MikroTik identity, board, RouterOS version)
//	udp 520                 RIP v1/v2 (routers advertising prefixes + auth)
//	ip proto 112            VRRP (open-standard virtual gateway)
//	ip proto 88             EIGRP (routers advertising AS + auth)
//	ip proto 89             OSPF (routers advertising area + auth)
//	ether proto 0x88cc      LLDP (switches / routers / VoIP phones)
//	ether dst 0100.0ccc.cccc CDP (SNAP 0x2000), DTP trunk negotiation (SNAP 0x2004), VTP domain/VLANs (SNAP 0x2003)
//	ether dst 0180.c200.0000 STP BPDUs (spanning-tree root bridge)
const DefaultBPF = "arp or vrrp or ip proto 88 or ip proto 89 or ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc or ether dst 01:80:c2:00:00:00 or (udp and (port 5353 or port 5355 or port 137 or port 138 or port 67 or port 68 or port 1900 or port 3702 or port 1985 or port 5678 or port 520))"

// ipv6LinkLocalBPF is what the opt-in IPv6 parsers (NDP, MLD, DHCPv6, RIPng)
// need on top of DefaultBPF. Addresses: link-local source or destination, or a
// multicast destination (DAD, router and neighbor solicitations from :: go to
// multicast; a server or router may answer from a global address to a client's
// fe80). Protocols:
//
//	ip6[6] == 58                  ICMPv6 directly after the fixed header (NDP)
//	ip6[6] == 0 and ip6[40] == 58 ICMPv6 behind one Hop-by-Hop header (MLD
//	                              always carries one, with Router Alert)
//	udp port 547                  DHCPv6 (the parser requires 546 <-> 547)
//	udp port 521                  RIPng
//
// The ICMPv6 test is written as plain byte comparisons because "ip6 protochain
// 58" compiles to a backward jump: the Linux classic-BPF verifier rejects it
// (libpcap then filters in user space) and Npcap may refuse it. Limit: NDP or
// MLD behind other extension headers (Destination Options, Routing) is not
// passed live, nor is unicast between two global addresses (NUD, DHCPv6
// Renew/Release), which the parsers accept from a pcap. DHCPv6 and RIPng have
// no extension headers, so "udp port" works.
const ipv6LinkLocalBPF = "(ip6 and (src net fe80::/10 or dst net fe80::/10 or dst net ff00::/8) and ((ip6[6] == 58 or (ip6[6] == 0 and ip6[40] == 58)) or udp port 547 or udp port 521))"

// DefaultFilter is the live-capture filter for a run: DefaultBPF as it is, or,
// only when the ROE opts in to IPv6 link-local scope, DefaultBPF widened with
// what the IPv6 parsers need. With the opt-in off the result is exactly
// DefaultBPF.
func DefaultFilter(ipv6LinkLocal bool) string {
	if !ipv6LinkLocal {
		return DefaultBPF
	}
	return DefaultBPF + " or " + ipv6LinkLocalBPF
}
