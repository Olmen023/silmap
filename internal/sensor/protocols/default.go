package protocols

import "silmap/internal/sensor"

// Default returns every registered passive parser, in dispatch order. It is
// the single list shared by cmd/silmap, the benchmarks and the fuzzers, so a
// new parser is added in one place.
//
// The IPv6 parsers (NDP, DHCPv6, RIPng, MLD) are included only when
// ipv6LinkLocal is true, i.e. when the ROE opts in to link-local scope (the
// only IPv6 addresses otherwise reachable without a global in_scope_cidrs
// entry). With the field off the list is exactly the IPv4/L2 set.
func Default(ipv6LinkLocal bool) []sensor.Parser {
	parsers := []sensor.Parser{
		ARP{}, MDNS{}, LLMNR{},
		NBTNS{}, DHCP{}, Browser{}, SSDP{},
		WSD{}, LLDP{}, CDP{}, HSRP{}, VRRP{},
		STP{}, OSPF{}, EIGRP{}, MNDP{}, RIP{},
		DTP{}, VTP{},
	}
	if ipv6LinkLocal {
		parsers = append(parsers, NDP{}, DHCPv6{}, RIPng{}, MLD{})
	}
	return parsers
}
