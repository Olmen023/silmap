package protocols

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

func TestDHCPParse(t *testing.T) {
	clientMAC, _ := net.ParseMAC("de:ad:be:ef:00:70")
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, // server NIC
		DstMAC:       clientMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 70}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 67, DstPort: 68}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dhcp := &layers.DHCPv4{
		Operation:    layers.DHCPOpReply,
		HardwareType: layers.LinkTypeEthernet,
		HardwareLen:  6,
		Xid:          0x1234,
		YourClientIP: net.IP{10, 0, 0, 70}.To4(),
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("laptop01")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
		},
	}
	data := serialize(t, eth, ip, udp, dhcp)

	ev, ok := DHCP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("DHCP frame not parsed")
	}
	if ev.SrcIP != "10.0.0.70" {
		t.Errorf("SrcIP = %q, want 10.0.0.70 (yiaddr)", ev.SrcIP)
	}
	if ev.SrcMAC != "de:ad:be:ef:00:70" {
		t.Errorf("SrcMAC = %q, want de:ad:be:ef:00:70 (chaddr)", ev.SrcMAC)
	}
	if ev.Hostname != "laptop01" {
		t.Errorf("Hostname = %q, want laptop01", ev.Hostname)
	}
	if ev.OSHint != "MSFT 5.0" {
		t.Errorf("OSHint = %q, want MSFT 5.0", ev.OSHint)
	}
}

func TestDHCPInfrastructure(t *testing.T) {
	clientMAC, _ := net.ParseMAC("de:ad:be:ef:00:71")
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, DstMAC: clientMAC, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 71}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 67, DstPort: 68}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	// Option 3 (two routers), option 6 (two DNS servers), option 15 (domain).
	routers := append(net.IP{10, 0, 0, 1}.To4(), net.IP{10, 0, 0, 2}.To4()...)
	dns := append(net.IP{10, 0, 0, 2}.To4(), net.IP{8, 8, 8, 8}.To4()...)
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		YourClientIP: net.IP{10, 0, 0, 71}.To4(), ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
			layers.NewDHCPOption(layers.DHCPOptRouter, routers),
			layers.NewDHCPOption(layers.DHCPOptDNS, dns),
			layers.NewDHCPOption(layers.DHCPOptDomainName, []byte("corp.local")),
			layers.NewDHCPOption(layers.DHCPOptServerID, net.IP{10, 0, 0, 1}.To4()),
		},
	}
	data := serialize(t, eth, ip, udp, dhcp)

	ev, ok := DHCP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("DHCP frame not parsed")
	}
	if len(ev.Routers) != 2 || ev.Routers[0] != "10.0.0.1" || ev.Routers[1] != "10.0.0.2" {
		t.Errorf("Routers = %v, want [10.0.0.1 10.0.0.2]", ev.Routers)
	}
	if len(ev.Resolvers) != 2 || ev.Resolvers[0] != "10.0.0.2" || ev.Resolvers[1] != "8.8.8.8" {
		t.Errorf("Resolvers = %v, want [10.0.0.2 8.8.8.8]", ev.Resolvers)
	}
	if ev.NetDomain != "corp.local" {
		t.Errorf("NetDomain = %q, want corp.local", ev.NetDomain)
	}
	if ev.DHCPServer != "10.0.0.1" {
		t.Errorf("DHCPServer = %q, want 10.0.0.1 (option 54)", ev.DHCPServer)
	}
}

// TestDHCPClientMessageIgnoresInfra checks that infrastructure options in a
// client-sent message (here a REQUEST, which a host on the segment could craft)
// are NOT trusted: only a server OFFER/ACK defines the gateway/DNS/domain, so a
// client cannot inject a fake gateway into the report. The client's own
// identity (hostname, vendor class, MAC) is still recorded.
func TestDHCPClientMessageIgnoresInfra(t *testing.T) {
	clientMAC, _ := net.ParseMAC("de:ad:be:ef:00:72")
	eth := &layers.Ethernet{SrcMAC: clientMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 128, SrcIP: net.IP{0, 0, 0, 0}, DstIP: net.IP{255, 255, 255, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 68, DstPort: 67} // client -> server
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeRequest)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("victim01")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
			// A hostile client echoing bogus infrastructure options.
			layers.NewDHCPOption(layers.DHCPOptRouter, net.IP{6, 6, 6, 6}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDNS, net.IP{6, 6, 6, 6}.To4()),
			layers.NewDHCPOption(layers.DHCPOptDomainName, []byte("evil.corp")),
			layers.NewDHCPOption(layers.DHCPOptServerID, net.IP{6, 6, 6, 6}.To4()),
		},
	}
	ev, ok := DHCP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, ip, udp, dhcp)})
	if !ok {
		t.Fatal("DHCP request not parsed")
	}
	// Client identity is recorded.
	if ev.Hostname != "victim01" || ev.OSHint != "MSFT 5.0" {
		t.Errorf("client identity = %q/%q, want victim01/MSFT 5.0", ev.Hostname, ev.OSHint)
	}
	// The injected infrastructure is not.
	if len(ev.Routers) != 0 || len(ev.Resolvers) != 0 || ev.NetDomain != "" || ev.DHCPServer != "" {
		t.Errorf("infrastructure from a client message was trusted: routers=%v dns=%v domain=%q server=%q",
			ev.Routers, ev.Resolvers, ev.NetDomain, ev.DHCPServer)
	}
}

// buildBrowseDatagram assembles a UDP-138 payload: a NetBIOS datagram header,
// the source NetBIOS name, a dummy dest name, and a mailslot HostAnnouncement
// carrying the given ServerType flags.
func buildBrowseDatagram(host string, serverType uint32) []byte {
	p := make([]byte, 14)
	p[0] = 0x11 // DIRECT_GROUP datagram

	src := append([]byte{0x20}, encodeNB(host, 0x00)...)
	src = append(src, 0x00)
	dst := append([]byte{0x20}, encodeNB("WORKGROUP", 0x1d)...)
	dst = append(dst, 0x00)
	p = append(p, src...)
	p = append(p, dst...)

	// Mailslot name + browse HostAnnouncement payload.
	p = append(p, []byte("\\MAILSLOT\\BROWSE")...)
	p = append(p, 0x00)

	browse := []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00} // opcode + update + periodicity
	sn := make([]byte, 16)
	copy(sn, []byte(host))
	browse = append(browse, sn...)
	browse = append(browse, 0x05, 0x02) // OS version major/minor
	st := make([]byte, 4)
	binary.LittleEndian.PutUint32(st, serverType)
	browse = append(browse, st...)

	return append(p, browse...)
}

func TestBrowserParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:00:00:60")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 128, SrcIP: net.IP{10, 0, 0, 60}, DstIP: net.IP{10, 0, 0, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 138, DstPort: 138}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	payload := buildBrowseDatagram("FILESERV", 0x00000002) // SV_TYPE_SERVER
	data := serialize(t, eth, ip, udp, gopacket.Payload(payload))

	ev, ok := Browser{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("Browser frame not parsed")
	}
	if ev.Hostname != "FILESERV" {
		t.Errorf("Hostname = %q, want FILESERV", ev.Hostname)
	}
	if ev.Role != "server" {
		t.Errorf("Role = %q, want server", ev.Role)
	}
	if ev.Domain != "WORKGROUP" {
		t.Errorf("Domain = %q, want WORKGROUP", ev.Domain)
	}
	if ev.SrcIP != "10.0.0.60" {
		t.Errorf("SrcIP = %q, want 10.0.0.60", ev.SrcIP)
	}
	// The datagram advertises OS version 5.2 → Windows Server 2003; this makes
	// Browser a corroborating OS=Windows signal.
	if ev.OSHint != "Windows Server 2003" {
		t.Errorf("OSHint = %q, want Windows Server 2003 (osver 5.2)", ev.OSHint)
	}
}
