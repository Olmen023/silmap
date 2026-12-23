// Package demo builds the small, self-contained demo capture that exercises
// silmap's main features offline: several hosts, an OS guess, a flagged VM, the
// DHCP-leaked infrastructure, an HSRP virtual gateway, an IP conflict (possible
// ARP spoofing) and an LLMNR poisoning candidate. cmd/gendemo writes it to
// disk, and the README example test in cmd/silmap replays it to check that the
// documented output matches the code. It is a development/demo aid, not part
// of the silmap binary.
package demo

import (
	"encoding/binary"
	"net"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Write writes the demo capture to path as a pcap file, creating its parent
// directory if needed.
func Write(path string) error { return writeFrames(path, Frames()) }

// writeFrames writes frames to path as a pcap file, creating its parent
// directory if needed.
func writeFrames(path string, frames [][]byte) error {
	if dir := dirOf(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		return err
	}
	for _, fr := range frames {
		ci := gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(fr), Length: len(fr)}
		if err := w.WritePacket(ci, fr); err != nil {
			return err
		}
	}
	return nil
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' || p[i] == '\\' {
			return p[:i]
		}
	}
	return ""
}

// Frames builds the demo packet set.
func Frames() [][]byte {
	var out [][]byte
	mac := func(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }
	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	// Three ARP replies with realistic, globally-administered OUIs: a Dell
	// laptop (00:14:22), a VMware VM (00:0c:29) and an Apple NAS (00:03:93).
	out = append(out,
		arpReply(mac("00:14:22:00:00:70"), net.IP{10, 0, 0, 70}),
		arpReply(mac("00:0c:29:00:00:20"), net.IP{10, 0, 0, 20}),
		arpReply(mac("00:03:93:00:00:50"), net.IP{10, 0, 0, 50}),
	)

	// mDNS A record for the NAS announcing AFP (no OS hint: AFP alone is not Apple).
	out = append(out, mdnsA(mac("00:03:93:00:00:50"), net.IP{10, 0, 0, 50}, "nas.local", "_afpovertcp._tcp.local"))

	// SSDP NOTIFY from a Raspberry Pi media server (10.0.0.55): the UPnP device
	// type classifies it as a DLNA media server, and the SERVER header
	// fingerprints it as Linux (vendor Raspberry Pi comes from the OUI).
	out = append(out, ssdp(mac("b8:27:eb:00:00:55"), net.IP{10, 0, 0, 55},
		"urn:schemas-upnp-org:device:MediaServer:1", "Linux/5.10 UPnP/1.0 MiniDLNA/1.3.0"))

	// WS-Discovery Hello from a network printer (10.0.0.45): the SOAP <Types>
	// classifies it as a printer.
	out = append(out, wsd(mac("00:17:c8:00:00:45"), net.IP{10, 0, 0, 45}, "wprt:PrintDeviceType"))

	// DHCP ack to the laptop: Windows vendor class + the segment infrastructure.
	out = append(out, dhcpAck(mac("00:14:22:00:00:70"), net.IP{10, 0, 0, 70}))

	// NBT-NS name registration from a Windows file server (10.0.0.60): the 0x20
	// suffix names the file-server service but sets no role (every Windows
	// desktop registers it too), and the broadcast carries the host's real
	// default TTL (128 → Windows), demonstrating TTL-based OS fingerprinting
	// from NBT-NS, the other TTL source. Its Browser announcement carries
	// SV_TYPE_SERVER_NT (0x00009003), which is what makes it role=server.
	out = append(out, nbtns(mac("00:14:22:00:00:60"), net.IP{10, 0, 0, 60}, "FILESRV01", 0x20))
	out = append(out, browse(mac("00:14:22:00:00:60"), net.IP{10, 0, 0, 60}, "FILESRV01", "CORP", 10, 0, 0x00009003))

	// Windows Browser HostAnnouncement from a workstation (10.0.0.65): the
	// NetBIOS datagram carries its workgroup (CORP) and OS version 10.0, so
	// Browser corroborates OS=Windows via the version string (not just TTL).
	// ServerType 0x00011003 is what Windows 10 sends: Workstation, Server, NT
	// and Potential Browser bits, without SV_TYPE_SERVER_NT, so a workstation.
	out = append(out, browse(mac("00:14:22:00:00:65"), net.IP{10, 0, 0, 65}, "DESKTOP07", "CORP", 10, 0, 0x00011003))

	// HSRP: the virtual gateway 10.0.0.1, announced by the active router
	// 10.0.0.2. As on a real network the hello leaves from the group's virtual
	// MAC with the router's real IP as source; silmap attributes it to the
	// virtual IP (the address that MAC answers for), not to 10.0.0.2.
	out = append(out, hsrp(mac("00:00:0c:07:ac:0a"), net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 1}))

	// OSPF: the same router 10.0.0.2, speaking from its own burned-in MAC
	// (00:00:0c:00:00:02) as router-id 10.0.0.2, DR 10.0.0.2, area 0, no
	// authentication — a route-injection finding. Its real IP stays bound to
	// its real MAC, so the HSRP hello above causes no false IP conflict.
	out = append(out, ospf(mac("00:00:0c:00:00:02"), net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 2}))

	// VRRP: the open-standard FHRP guarding the second in-scope subnet. Router
	// 10.0.1.2 advertises the virtual gateway 10.0.1.1 for 10.0.1.0/24.
	out = append(out, vrrp(mac("52:54:00:00:01:02"), net.IP{10, 0, 1, 2}, net.IP{10, 0, 1, 1}))

	// RIP v2: the same router multicasts its routing table (224.0.0.9),
	// advertising the prefixes reachable beyond the segment and a default route
	// — with no authentication, a route-injection finding.
	out = append(out, ripv2(mac("52:54:00:00:01:02"), net.IP{10, 0, 1, 2}))

	// LLDP: a core switch advertising its name, capabilities, VLAN and its
	// management IP 10.0.0.3 — reported as a management address, not as the
	// sending MAC's own IP (the switch's host gets 10.0.0.3 from its EIGRP
	// hello below, which is sent from that IP).
	out = append(out, lldp(mac("00:1b:0d:00:00:03"), net.IP{10, 0, 0, 3}, "core-sw", 10))

	// CDP from the same core switch: Cisco's own discovery, speaking alongside
	// LLDP and richer — it carries the exact platform model ("cisco WS-C2960").
	out = append(out, cdp(mac("00:1b:0d:00:00:03"), net.IP{10, 0, 0, 3}, "core-sw", "cisco WS-C2960", 10))

	// STP: the switch announcing itself as the spanning-tree root bridge.
	out = append(out, stp(mac("00:1b:0d:00:00:03")))

	// EIGRP: the core switch also runs EIGRP, advertising AS 100, its K-values
	// and hold time, and its IOS/EIGRP release — with no authentication TLV, a
	// route-injection finding.
	out = append(out, eigrp(mac("00:1b:0d:00:00:03"), net.IP{10, 0, 0, 3}, 100, 15, 2, 2, 0))

	// DTP: an access port of the core switch left in desirable mode, offering
	// to negotiate a trunk with anyone (switch spoofing / VLAN hopping) and
	// leaking its VTP domain "LAB".
	out = append(out, dtp(mac("00:1b:0d:00:00:03"), "LAB", 0x03, 0xa5))

	// VTP: the core switch advertises its VTP domain "LAB" at revision 42
	// (last updated by 10.0.0.3) and, in a Subset Advertisement, the domain's
	// VLAN list — a passive VLAN inventory.
	out = append(out,
		vtpSummary(mac("00:1b:0d:00:00:03"), "LAB", 42, net.IP{10, 0, 0, 3}),
		vtpSubset(mac("00:1b:0d:00:00:03"), "LAB", 42, []uint16{1, 10, 20, 99}, []string{"default", "USERS", "VOICE", "MGMT"}),
	)

	// MNDP: a MikroTik router (10.0.0.4) broadcasting its identity, exact board
	// model and RouterOS version — the version maps straight to known
	// RouterOS/Winbox CVEs.
	out = append(out, mndp(mac("4c:5e:0c:00:00:04"), net.IP{10, 0, 0, 4}, "edge-rtr", "6.49.10 (long-term)", "RB951Ui-2HnD"))

	// IP conflict: a second MAC also claims the gateway 10.0.0.1 (ARP spoofing).
	// The attacker's MAC (66:...) is locally administered — the U/L bit is set,
	// a randomized/forged address with no real OUI — which silmap surfaces as a
	// vendor of "locally administered", a recon tell in its own right.
	out = append(out,
		arpReply(mac("00:00:0c:07:ac:0a"), net.IP{10, 0, 0, 1}),
		arpReply(mac("66:66:66:66:66:66"), net.IP{10, 0, 0, 1}),
	)

	// LLMNR queries for names that never answer → poisoning candidates
	// (WPAD is the high-value one).
	out = append(out,
		llmnrQuery(mac("00:14:22:00:00:70"), net.IP{10, 0, 0, 70}, "BACKUP01"),
		llmnrQuery(mac("00:14:22:00:00:70"), net.IP{10, 0, 0, 70}, "WPAD"),
	)

	// ARP who-has for an IP that never replies → a silent host.
	out = append(out, arpRequest(mac("00:14:22:00:00:70"), net.IP{10, 0, 0, 70}, net.IP{10, 0, 0, 42}))

	_ = bcast
	return out
}

func serialize(ls ...gopacket.SerializableLayer) []byte {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	_ = gopacket.SerializeLayers(buf, opts, ls...)
	return buf.Bytes()
}

func arpReply(src net.HardwareAddr, ip net.IP) []byte {
	return serialize(
		&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(src), SourceProtAddress: ip.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 1}.To4()},
	)
}

func arpRequest(src net.HardwareAddr, senderIP, target net.IP) []byte {
	return serialize(
		&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPRequest, SourceHwAddress: []byte(src), SourceProtAddress: senderIP.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: target.To4()},
	)
}

func mdnsA(src net.HardwareAddr, ip net.IP, host, svc string) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 255, SrcIP: ip, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	_ = udp.SetNetworkLayerForChecksum(l3)
	dns := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{
		{Name: []byte(host), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: ip.To4()},
		{Name: []byte(svc), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120, PTR: []byte(host)},
	}}
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, dns)
}

// wsd builds a WS-Discovery Hello (UDP 3702 multicast): a SOAP envelope whose
// <Types> names the sender's device type, which classifies it.
func wsd(src net.HardwareAddr, ip net.IP, types string) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 1, SrcIP: ip, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 3702, DstPort: 3702}
	_ = udp.SetNetworkLayerForChecksum(l3)
	body := `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
		`xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">` +
		`<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action></soap:Header>` +
		`<soap:Body><wsd:Hello><wsd:Types>` + types + `</wsd:Types></wsd:Hello></soap:Body>` +
		`</soap:Envelope>`
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, gopacket.Payload([]byte(body)))
}

// browse builds a Windows Browser HostAnnouncement (UDP 138 broadcast): a
// NetBIOS datagram carrying the host name, its workgroup/domain, the announced
// Windows OS version and the server-type flags (which map to a role).
func browse(src net.HardwareAddr, ip net.IP, host, workgroup string, osMajor, osMinor byte, serverType uint32) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 128, SrcIP: ip, DstIP: net.IP{10, 0, 0, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 138, DstPort: 138}
	_ = udp.SetNetworkLayerForChecksum(l3)
	p := make([]byte, 14)
	p[0] = 0x11 // DIRECT_GROUP datagram
	srcName := append([]byte{0x20}, encodeNB(host, 0x00)...)
	srcName = append(srcName, 0x00)
	dstName := append([]byte{0x20}, encodeNB(workgroup, 0x1d)...)
	dstName = append(dstName, 0x00)
	p = append(p, srcName...)
	p = append(p, dstName...)
	p = append(p, []byte("\\MAILSLOT\\BROWSE")...)
	p = append(p, 0x00)
	b := []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00} // opcode(host-announce)+update+periodicity
	sn := make([]byte, 16)
	copy(sn, host)
	b = append(b, sn...)
	b = append(b, osMajor, osMinor)
	st := make([]byte, 4)
	binary.LittleEndian.PutUint32(st, serverType)
	b = append(b, st...)
	p = append(p, b...)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, gopacket.Payload(p))
}

// vrrp builds a VRRPv2 advertisement (IP proto 112, multicast 224.0.0.18)
// announcing one virtual gateway IP — the open-standard equivalent of HSRP.
func vrrp(src net.HardwareAddr, real, virtual net.IP) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 255, SrcIP: real, DstIP: net.IP{224, 0, 0, 18}, Protocol: layers.IPProtocolVRRP}
	// version 2 / type 1 (advertisement), VRID 1, priority 100, 1 address, auth
	// none, advert interval 1s, checksum 0, then the virtual IP and the 8 bytes
	// of authentication data, zero (RFC 3768 section 5.1).
	body := []byte{0x21, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00}
	body = append(append(body, virtual.To4()...), make([]byte, 8)...)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x12}, EthernetType: layers.EthernetTypeIPv4}, l3, gopacket.Payload(body))
}

// ospf builds an OSPFv2 Hello (IP proto 89, multicast 224.0.0.5) advertising a
// router in area 0 with authentication disabled — a route-injection finding.
func ospf(src net.HardwareAddr, ip, routerID, dr net.IP) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 1, SrcIP: ip, DstIP: net.IP{224, 0, 0, 5}, Protocol: layers.IPProtocolOSPF}
	b := make([]byte, 44)
	b[0] = 2                               // OSPF version 2
	b[1] = 1                               // type Hello
	binary.BigEndian.PutUint16(b[2:4], 44) // packet length
	copy(b[4:8], routerID.To4())           // router ID
	// b[8:12] area 0.0.0.0, b[12:14] checksum 0, b[14:16] AuType none,
	// b[16:24] authentication zeros are all left zero.
	copy(b[24:28], net.IP{255, 255, 255, 0}.To4()) // network mask
	binary.BigEndian.PutUint16(b[28:30], 10)       // hello interval
	b[30] = 0x02                                   // options (E bit)
	b[31] = 1                                      // router priority
	binary.BigEndian.PutUint32(b[32:36], 40)       // dead interval
	copy(b[36:40], dr.To4())                       // designated router
	// b[40:44] backup DR 0.0.0.0 left zero.
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x05}, EthernetType: layers.EthernetTypeIPv4}, l3, gopacket.Payload(b))
}

// mndpTLV encodes one MNDP TLV: 2-byte type, 2-byte length (value only), then
// the value.
func mndpTLV(typ uint16, val []byte) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint16(out[0:2], typ)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(val)))
	return append(out, val...)
}

// mndp builds a MikroTik Neighbor Discovery Protocol announcement (UDP 5678 to
// 255.255.255.255) leaking the router's identity, platform, exact board model
// and RouterOS version.
func mndp(src net.HardwareAddr, ip net.IP, identity, version, board string) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 255, SrcIP: ip, DstIP: net.IP{255, 255, 255, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5678, DstPort: 5678}
	_ = udp.SetNetworkLayerForChecksum(l3)
	p := make([]byte, 4) // header + sequence (both ignored)
	for _, tlv := range [][]byte{
		mndpTLV(5, []byte(identity)),
		mndpTLV(7, []byte(version)),
		mndpTLV(8, []byte("MikroTik")), // platform
		mndpTLV(12, []byte(board)),
	} {
		p = append(p, tlv...)
	}
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, gopacket.Payload(p))
}

// cdpTLV encodes one CDP TLV: 2-byte type, 2-byte length (incl. the 4-byte
// header), then the value.
func cdpTLV(typ uint16, val []byte) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint16(out[0:], typ)
	binary.BigEndian.PutUint16(out[2:], uint16(4+len(val)))
	return append(out, val...)
}

// cdp builds an 802.3/LLC/SNAP CDP frame from a Cisco device advertising its
// device ID, management IP, L2-switch capability, the exact platform model and
// the native VLAN — richer than LLDP, which carries no model string.
func cdp(src net.HardwareAddr, mgmt net.IP, devID, platform string, vlan uint16) []byte {
	addrVal := append([]byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x04}, mgmt.To4()...)
	body := []byte{0x02, 0xB4, 0x00, 0x00} // version 2, TTL 180, checksum 0
	body = append(body, cdpTLV(0x0001, []byte(devID))...)
	body = append(body, cdpTLV(0x0002, addrVal)...)
	body = append(body, cdpTLV(0x0004, []byte{0x00, 0x00, 0x00, 0x08})...) // L2 switch
	body = append(body, cdpTLV(0x0006, []byte(platform))...)
	body = append(body, cdpTLV(0x000a, []byte{byte(vlan >> 8), byte(vlan)})...)
	// LLC/SNAP: AA AA 03, OUI 00:00:0c, protocol 0x2000 (CDP).
	payload := append([]byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00}, body...)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC}, gopacket.Payload(payload))
}

// dtp builds an 802.3/LLC/SNAP Cisco DTP frame (SNAP 0x2004) carrying the VTP
// domain, the status byte (admin mode + trunk bit), the DTP type and the
// sender's own MAC as the neighbor TLV. DTP TLVs share CDP's encoding.
func dtp(src net.HardwareAddr, domain string, status, typ byte) []byte {
	body := []byte{0x01} // version 1
	body = append(body, cdpTLV(0x0001, []byte(domain))...)
	body = append(body, cdpTLV(0x0002, []byte{status})...)
	body = append(body, cdpTLV(0x0003, []byte{typ})...)
	body = append(body, cdpTLV(0x0004, src)...)
	// LLC/SNAP: AA AA 03, OUI 00:00:0c, protocol 0x2004 (DTP).
	payload := append([]byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x04}, body...)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC}, gopacket.Payload(payload))
}

// vtpFrame wraps a VTP payload in an 802.3/LLC/SNAP frame (OUI 00:00:0c,
// protocol 0x2003) sent to the Cisco multicast.
func vtpFrame(src net.HardwareAddr, body []byte) []byte {
	payload := append([]byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x03}, body...)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC}, gopacket.Payload(payload))
}

// vtpHeader builds the VTP v2 header (version, code, followers/sequence) and
// the 32-byte NUL-padded domain field with its length, then the revision.
func vtpHeader(code, third byte, domain string, rev uint32) []byte {
	b := []byte{0x02, code, third, byte(len(domain))}
	d := make([]byte, 32)
	copy(d, domain)
	b = append(b, d...)
	return binary.BigEndian.AppendUint32(b, rev)
}

// vtpSummary builds a VTP v2 Summary Advertisement: domain, revision, updater
// IP, update timestamp and a dummy MD5 digest.
func vtpSummary(src net.HardwareAddr, domain string, rev uint32, updater net.IP) []byte {
	b := vtpHeader(0x01, 0x01, domain, rev)
	b = append(b, updater.To4()...)
	b = append(b, []byte("251211093000")...)
	b = append(b, make([]byte, 16)...) // MD5 digest (zeroed)
	return vtpFrame(src, b)
}

// vtpSubset builds a VTP v2 Subset Advertisement listing ids with names, each
// entry an active ethernet VLAN with MTU 1500 and its name padded to 4 bytes.
func vtpSubset(src net.HardwareAddr, domain string, rev uint32, ids []uint16, names []string) []byte {
	b := vtpHeader(0x02, 0x01, domain, rev)
	for i, id := range ids {
		padded := (len(names[i]) + 3) / 4 * 4
		e := []byte{byte(12 + padded), 0x00, 0x01, byte(len(names[i]))}
		e = binary.BigEndian.AppendUint16(e, id)
		e = binary.BigEndian.AppendUint16(e, 1500)
		e = binary.BigEndian.AppendUint32(e, 100000+uint32(id)) // 802.10 SAID
		name := make([]byte, padded)
		copy(name, names[i])
		b = append(b, append(e, name...)...)
	}
	return vtpFrame(src, b)
}

// encodeNB first-level-encodes a 16-byte NetBIOS name (15 chars space-padded
// plus a 1-byte service suffix) into the 32-byte on-the-wire form.
func encodeNB(name string, suffix byte) []byte {
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = ' '
	}
	copy(raw, name)
	raw[15] = suffix
	enc := make([]byte, 32)
	for i, b := range raw {
		enc[2*i] = (b >> 4) + 'A'
		enc[2*i+1] = (b & 0xF) + 'A'
	}
	return enc
}

// nbtns builds a broadcast NBT-NS name registration (UDP 137, opcode 5)
// announcing name with the given service suffix. The broadcast carries the
// host's own default TTL, which is a real OS signal (128 → Windows).
func nbtns(src net.HardwareAddr, ip net.IP, name string, suffix byte) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 128, SrcIP: ip, DstIP: net.IP{10, 0, 0, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 137, DstPort: 137}
	_ = udp.SetNetworkLayerForChecksum(l3)
	p := []byte{0x00, 0x01, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	p = append(p, 0x20) // name length (32)
	p = append(p, encodeNB(name, suffix)...)
	p = append(p, 0x00)                   // scope terminator
	p = append(p, 0x00, 0x20, 0x00, 0x01) // qtype NB, qclass IN
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, gopacket.Payload(p))
}

// ssdp builds an SSDP NOTIFY (UDP 1900 to 239.255.255.250): a UPnP device
// announcement carrying its device type (NT) and a SERVER header.
func ssdp(src net.HardwareAddr, ip net.IP, nt, server string) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 4, SrcIP: ip, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 1900, DstPort: 1900}
	_ = udp.SetNetworkLayerForChecksum(l3)
	body := "NOTIFY * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"NT: " + nt + "\r\n" +
		"NTS: ssdp:alive\r\n" +
		"SERVER: " + server + "\r\n" +
		"USN: uuid:demo::" + nt + "\r\n\r\n"
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, gopacket.Payload([]byte(body)))
}

func dhcpAck(client net.HardwareAddr, ip net.IP) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 0, 0, 2}, DstIP: ip, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 67, DstPort: 68}
	_ = udp.SetNetworkLayerForChecksum(l3)
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		YourClientIP: ip.To4(), ClientHWAddr: client,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("laptop01")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
			layers.NewDHCPOption(layers.DHCPOptRouter, net.IP{10, 0, 0, 1}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDNS, net.IP{10, 0, 0, 2}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDomainName, []byte("corp.local")),
			layers.NewDHCPOption(layers.DHCPOptServerID, net.IP{10, 0, 0, 2}.To4()),
		},
	}
	return serialize(&layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, DstMAC: client, EthernetType: layers.EthernetTypeIPv4}, l3, udp, dhcp)
}

func hsrp(src net.HardwareAddr, real, virtual net.IP) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 1, SrcIP: real, DstIP: net.IP{224, 0, 0, 2}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 1985, DstPort: 1985}
	_ = udp.SetNetworkLayerForChecksum(l3)
	pdu := append([]byte{0x00, 0x00, 0x10, 0x03, 0x0a, 0x78, 0x0a, 0x00}, []byte("cisco\x00\x00\x00")...)
	pdu = append(pdu, virtual.To4()...)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, gopacket.Payload(pdu))
}

// lldpTLV encodes one LLDP TLV (7-bit type, 9-bit length, value).
func lldpTLV(typ byte, val []byte) []byte {
	n := len(val)
	return append([]byte{(typ << 1) | byte(n>>8&0x01), byte(n & 0xff)}, val...)
}

func lldp(src net.HardwareAddr, mgmt net.IP, name string, vlan uint16) []byte {
	v4 := mgmt.To4()
	var p []byte
	// Each TLV is on its own line with a leading comment (not a trailing one):
	// gofmt column-aligns trailing comments, and that alignment differs between
	// Go toolchain versions, so a trailing-comment block here is clean under one
	// gofmt and flagged by another. Leading comments are never column-aligned.
	for _, tlv := range [][]byte{
		// chassis = MAC
		lldpTLV(1, append([]byte{4}, src...)),
		// port = MAC
		lldpTLV(2, append([]byte{3}, src...)),
		// TTL 120s
		lldpTLV(3, []byte{0x00, 0x78}),
		// system name
		lldpTLV(5, []byte(name)),
		// bridge+router caps
		lldpTLV(7, []byte{0x00, 0x14, 0x00, 0x14}),
		// mgmt IPv4
		lldpTLV(8, []byte{0x05, 0x01, v4[0], v4[1], v4[2], v4[3], 0x02, 0, 0, 0, 1, 0x00}),
		// 802.1 port VLAN
		lldpTLV(127, []byte{0x00, 0x80, 0xc2, 0x01, byte(vlan >> 8), byte(vlan)}),
		lldpTLV(0, nil),
	} {
		p = append(p, tlv...)
	}
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, EthernetType: layers.EthernetTypeLinkLayerDiscovery}, gopacket.Payload(p))
}

func stp(src net.HardwareAddr) []byte {
	bpdu := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00}
	bpdu = append(bpdu, src...)                 // root bridge = this switch
	bpdu = append(bpdu, 0, 0, 0, 0, 0x80, 0x00) // cost + bridge priority
	bpdu = append(bpdu, src...)                 // bridge MAC
	bpdu = append(bpdu, 0x80, 0x01, 0, 0, 0, 0x14, 0, 2, 0, 0xf)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}, EthernetType: layers.EthernetTypeLLC}, gopacket.Payload(append([]byte{0x42, 0x42, 0x03}, bpdu...)))
}

// eigrpTLV encodes one EIGRP TLV: 2-byte type, 2-byte length (incl. the 4-byte
// header), then the value.
func eigrpTLV(typ uint16, val []byte) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint16(out[0:], typ)
	binary.BigEndian.PutUint16(out[2:], uint16(4+len(val)))
	return append(out, val...)
}

// eigrp builds an EIGRP Hello (IP proto 88, multicast 224.0.0.10) from a Cisco
// router advertising its autonomous-system number, K-values/hold time and the
// IOS/EIGRP release — with no authentication TLV, a route-injection finding.
func eigrp(src net.HardwareAddr, ip net.IP, asn uint16, iosMajor, iosMinor, tlvMajor, tlvMinor byte) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 2, SrcIP: ip, DstIP: net.IP{224, 0, 0, 10}, Protocol: layers.IPProtocol(88)}
	b := make([]byte, 20)
	b[0] = 2 // version 2
	b[1] = 5 // Hello
	binary.BigEndian.PutUint16(b[18:20], asn)
	// Parameters TLV: K1=1, K3=1 (the classic metric weights), hold time 15s.
	b = append(b, eigrpTLV(0x0001, []byte{1, 0, 1, 0, 0, 0, 0x00, 0x0f})...)
	// Software version TLV: IOS 15.2, EIGRP TLV version 2.0.
	b = append(b, eigrpTLV(0x0004, []byte{iosMajor, iosMinor, tlvMajor, tlvMinor})...)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x0a}, EthernetType: layers.EthernetTypeIPv4}, l3, gopacket.Payload(b))
}

// ripEntry builds one RIP v2 route entry (20 bytes): address family 2 (IPv4),
// route tag 0, the address, subnet mask, zero next hop, then the metric.
func ripEntry(addr, mask net.IP, metric uint32) []byte {
	e := make([]byte, 20)
	binary.BigEndian.PutUint16(e[0:2], 2) // AF_INET
	copy(e[4:8], addr.To4())
	copy(e[8:12], mask.To4())
	binary.BigEndian.PutUint32(e[16:20], metric)
	return e
}

// ripv2 builds a RIP v2 response (UDP 520, multicast 224.0.0.9) advertising
// several prefixes and a default route, with no authentication — a
// route-injection finding.
func ripv2(src net.HardwareAddr, ip net.IP) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 2, SrcIP: ip, DstIP: net.IP{224, 0, 0, 9}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 520, DstPort: 520}
	_ = udp.SetNetworkLayerForChecksum(l3)
	p := []byte{2, 2, 0, 0} // command response, version 2, reserved zero
	for _, e := range [][]byte{
		ripEntry(net.IP{10, 0, 0, 0}, net.IP{255, 255, 255, 0}, 2),
		// Out of the example ROE, a supernet of it and a foreign prefix:
		// the sensor removes both before any output.
		ripEntry(net.IP{10, 0, 0, 0}, net.IP{255, 0, 0, 0}, 3),
		ripEntry(net.IP{172, 16, 0, 0}, net.IP{255, 240, 0, 0}, 4),
		ripEntry(net.IP{0, 0, 0, 0}, net.IP{0, 0, 0, 0}, 1), // default route
	} {
		p = append(p, e...)
	}
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x09}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, gopacket.Payload(p))
}

func llmnrQuery(src net.HardwareAddr, ip net.IP, name string) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: 255, SrcIP: ip, DstIP: net.IP{224, 0, 0, 252}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 50000, DstPort: 5355}
	_ = udp.SetNetworkLayerForChecksum(l3)
	dns := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfc}, EthernetType: layers.EthernetTypeIPv4}, l3, udp, dns)
}
