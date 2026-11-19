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
//	ether proto 0x88cc      LLDP (switches / routers / VoIP phones)
const DefaultBPF = "arp or ether proto 0x88cc or (udp and (port 5353 or port 5355 or port 137 or port 138 or port 67 or port 68 or port 1900 or port 3702))"
