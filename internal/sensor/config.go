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
