package protocols

import (
	"encoding/binary"
	"net"
	"slices"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestLLDPManyMgmtAddresses: a device may send several Management Address TLVs
// (802.1AB 8.5.9); the first usable IPv4 wins, else the first usable IPv6.
func TestLLDPManyMgmtAddresses(t *testing.T) {
	tlv := func(family byte, addr []byte) []byte {
		v := append([]byte{byte(1 + len(addr)), family}, addr...)
		return lldpTLV(8, append(v, 2, 0, 0, 0, 1, 0))
	}
	v4 := tlv(1, []byte{10, 0, 0, 3})
	v4b := tlv(1, []byte{10, 0, 0, 4})
	zero := tlv(1, []byte{0, 0, 0, 0})
	loop := tlv(1, []byte{127, 0, 0, 1})
	v6 := tlv(2, net.ParseIP("fe80::3"))
	mac6 := tlv(6, []byte{2, 0, 0, 0, 0, 3})
	cases := []struct {
		name string
		tlvs [][]byte
		want string
	}{
		{"IPv4 then IPv6", [][]byte{v4, v6}, "10.0.0.3"},
		{"IPv6 then IPv4", [][]byte{v6, v4, v4b}, "10.0.0.3"},
		{"IPv4 then MAC", [][]byte{v4, mac6}, "10.0.0.3"},
		{"0.0.0.0 then IPv6", [][]byte{zero, v6}, "fe80::3"},
		{"127.0.0.1 then IPv4", [][]byte{loop, v4}, "10.0.0.3"},
		{"address length past the TLV", [][]byte{lldpTLV(8, []byte{200, 1, 10, 0, 0, 9, 2, 0, 0}), v4}, "10.0.0.3"},
	}
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 3}
	eth := &layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0, 0, 0x0e}, EthernetType: layers.EthernetTypeLinkLayerDiscovery}
	for _, c := range cases {
		p := slices.Concat(lldpTLV(1, append([]byte{4}, mac...)), lldpTLV(2, append([]byte{3}, mac...)), lldpTLV(3, []byte{0, 120}))
		p = append(append(p, slices.Concat(c.tlvs...)...), lldpTLV(0, nil)...)
		ev, ok := LLDP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, gopacket.Payload(p))})
		if !ok {
			t.Fatalf("%s: not parsed", c.name)
		}
		if ev.MgmtIP != c.want {
			t.Errorf("%s: MgmtIP = %q, want %q", c.name, ev.MgmtIP, c.want)
		}
	}
}

// TestEIGRPAckAndCutAuth: an ACK (RFC 7868 section 6: non-zero acknowledgment,
// no TLVs) says nothing about authentication, and a packet cut inside the
// Authentication TLV is not "none".
func TestEIGRPAckAndCutAuth(t *testing.T) {
	ack := func(tlvs ...[]byte) []byte {
		b := eigrpHello(100, tlvs...)
		binary.BigEndian.PutUint32(b[12:16], 7)
		return b
	}
	md5 := eigrpTLV(0x0002, append([]byte{0, 2}, make([]byte, 18)...))
	cases := []struct {
		name string
		pdu  []byte
		want string
	}{
		{"ack", ack(), ""},
		{"hello with an ack number", ack(eigrpTLV(0x0001, []byte{1, 0, 1, 0, 0, 0, 0, 15})), "eigrp-as-100/auth-none"},
		{"ack with auth", ack(md5), "eigrp-as-100/auth-md5"},
		{"cut in the auth value", eigrpHello(100, md5[:10]), "eigrp-as-100/auth-unknown"},
		{"cut in the auth header", eigrpHello(100, md5[:3]), "eigrp-as-100/auth-unknown"},
		{"ack cut in the auth value", ack(md5[:10]), "eigrp-as-100/auth-unknown"},
	}
	for _, c := range cases {
		data := eigrpFrame(t, net.HardwareAddr{2, 0, 0, 0, 0, 3}, net.IP{10, 0, 0, 3}, c.pdu)
		ev, ok := (EIGRP{}).Parse(sensor.Frame{Iface: "eth0", Data: data})
		if !ok {
			t.Fatalf("%s: not parsed", c.name)
		}
		if ev.Service != c.want || ev.Role != "network-device" || ev.SrcIP != "10.0.0.3" {
			t.Errorf("%s: service=%q role=%q ip=%q, want service %q", c.name, ev.Service, ev.Role, ev.SrcIP, c.want)
		}
	}
}

// TestVRRPv2NeedsAuthData: a VRRPv2 advertisement ends with 8 bytes of
// authentication data (RFC 3768 5.1, 7.1). CARP shares protocol 112 and the
// first byte 0x21, but its 36 bytes cannot hold 7 addresses plus that trailer.
// Ethernet padding lies outside the IP length and does not count.
func TestVRRPv2NeedsAuthData(t *testing.T) {
	carp := make([]byte, 36)
	copy(carp, []byte{0x21, 0x01, 0x00, 0x07, 0x00, 0x01, 0x00, 0x00})
	for i := 8; i < len(carp); i++ {
		carp[i] = byte(i)
	}
	short := []byte{0x21, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 10, 0, 0, 1}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 1, 1}, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0, 0, 0x12}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 2}, DstIP: net.IP{224, 0, 0, 18}, Protocol: layers.IPProtocolVRRP}
	for name, body := range map[string][]byte{"carp": carp, "short, padded frame": short} {
		if ev, ok := (VRRP{}).Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, ip, gopacket.Payload(body))}); ok {
			t.Errorf("%s: parsed, routers %v", name, ev.Routers)
		}
	}
}

// TestNBTNSIISGroupIsNotADomain: old IIS registers the group
// INet~Services<1c>, which is neither a domain nor a domain controller.
func TestNBTNSIISGroupIsNotADomain(t *testing.T) {
	for _, name := range []string{"INet~Services", "INET~SERVICES"} {
		ev := nbnsEvent(t, name, 0x1c, net.IP{10, 0, 0, 20})
		if ev.Domain != "" || ev.Role != "" || ev.Hostname != "" {
			t.Errorf("%s: domain=%q role=%q host=%q, want none", name, ev.Domain, ev.Role, ev.Hostname)
		}
		if ev.SrcIP != "10.0.0.20" {
			t.Errorf("%s: SrcIP = %q", name, ev.SrcIP)
		}
	}
}

// TestOSPFInstanceIDAndExtendedAuth: the high byte of AuType is the Instance ID
// (RFC 6549 section 2), and type 3 is cryptographic with extended sequence
// numbers (RFC 7474).
func TestOSPFInstanceIDAndExtendedAuth(t *testing.T) {
	for autype, want := range map[uint16]string{0x0100: "none", 0x0201: "simple", 0x0102: "crypto", 0x0003: "crypto"} {
		data := ospfFrame(t, net.HardwareAddr{2, 0, 0, 0, 0, 3}, net.IP{10, 0, 0, 3}, ospfHello(autype, nil))
		ev, ok := (OSPF{}).Parse(sensor.Frame{Iface: "eth0", Data: data})
		if !ok {
			t.Fatalf("%#04x: not parsed", autype)
		}
		if got := "ospf-area-0.0.0.0/auth-" + want; ev.Service != got {
			t.Errorf("%#04x: Service = %q, want %q", autype, ev.Service, got)
		}
	}
}

// TestDHCPOptionOverload: option 52 puts more options in `file` and `sname`
// (RFC 2131 section 4.1), read file first.
func TestDHCPOptionOverload(t *testing.T) {
	file := []byte{3, 4, 10, 0, 0, 1, 52, 1, 3, 15, 1, 'f', 255, 6, 4, 10, 0, 0, 9}
	sname := []byte{0, 6, 4, 10, 0, 0, 2, 15, 1, 's', 255}
	cases := []struct {
		name            string
		overload        []byte
		router, dns, nd string
	}{
		{"no option 52", nil, "", "", ""},
		{"file", []byte{1}, "10.0.0.1", "", "f"}, // the nested 52 is ignored
		{"sname", []byte{2}, "", "10.0.0.2", "s"},
		{"both", []byte{3}, "10.0.0.1", "10.0.0.2", "f"},
		{"unknown value", []byte{7}, "", "", ""},
	}
	for _, c := range cases {
		d := &layers.DHCPv4{
			Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
			YourClientIP: net.IP{10, 0, 0, 90}, ClientHWAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9},
			ServerName: sname, File: file,
			Options: layers.DHCPOptions{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{5})},
		}
		if c.overload != nil {
			d.Options = append(d.Options, layers.NewDHCPOption(52, c.overload))
		}
		buf := gopacket.NewSerializeBuffer()
		if err := d.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
			t.Fatal(err)
		}
		ev, ok := (DHCP{}).Parse(sensor.Frame{Iface: "eth0", Data: edgeUDP(t, 67, 68, buf.Bytes())})
		if !ok {
			t.Fatalf("%s: not parsed", c.name)
		}
		router, dns := first(ev.Routers), first(ev.Resolvers)
		if router != c.router || dns != c.dns || ev.NetDomain != c.nd {
			t.Errorf("%s: router=%q dns=%q domain=%q, want %q %q %q", c.name, router, dns, ev.NetDomain, c.router, c.dns, c.nd)
		}
	}
	// A length that runs past the field ends it, without panicking.
	bad := &layers.DHCPv4{Options: layers.DHCPOptions{layers.NewDHCPOption(52, []byte{3})}, File: []byte{3, 200, 1}, ServerName: make([]byte, 64)}
	bad.ServerName[63] = 3
	dhcpOverload(bad)
}
