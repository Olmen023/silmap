package protocols

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/core"
	"silmap/internal/model"
	"silmap/internal/report"
	"silmap/internal/sensor"
	"silmap/internal/store"
)

// These tests cover two L2/L3 attribution mistakes that used to raise false
// "possible ARP spoofing" conflicts:
//
//   - an HSRP/VRRP active router sends its hellos from the group's VIRTUAL MAC
//     with its REAL IP as source; that real IP must not be bound to the
//     virtual MAC (the router's own ARP from its burned-in MAC would then look
//     like a second claimant);
//   - a switch sends CDP/LLDP from each PORT's MAC carrying the management IP
//     of an SVI that answers ARP with yet another MAC; that management IP must
//     not be bound to the port MAC either, but must still reach the report.

func l2MAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// l2HSRP builds an HSRPv1 Hello (active state, group 10) from src/real
// announcing vip.
func l2HSRP(t *testing.T, src net.HardwareAddr, real, vip net.IP) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 1, SrcIP: real, DstIP: net.IP{224, 0, 0, 2}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 1985, DstPort: 1985}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	pdu := []byte{0x00, 0x00, 0x10, 0x03, 0x0a, 0x78, 0x0a, 0x00}
	pdu = append(pdu, []byte("cisco\x00\x00\x00")...)
	pdu = append(pdu, vip.To4()...)
	return serialize(t, eth, ip, udp, gopacket.Payload(pdu))
}

// l2VRRP builds a VRRPv2 advertisement (VRID 1) from src/real announcing vip.
func l2VRRP(t *testing.T, src net.HardwareAddr, real, vip net.IP) []byte {
	t.Helper()
	return l2VRRPn(t, src, real, vip)
}

// l2VRRPn is l2VRRP with any number of virtual IPs.
func l2VRRPn(t *testing.T, src net.HardwareAddr, real net.IP, vips ...net.IP) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x12}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: real, DstIP: net.IP{224, 0, 0, 18}, Protocol: layers.IPProtocol(112)}
	body := []byte{0x21, 0x01, 0x64, byte(len(vips)), 0x00, 0x01, 0x00, 0x00}
	for _, v := range vips {
		body = append(body, v.To4()...)
	}
	body = append(body, make([]byte, 8)...) // authentication data (RFC 3768 5.1)
	cs := vrrpChecksum(body)
	body[6] = byte(cs >> 8)
	body[7] = byte(cs)
	return serialize(t, eth, ip, gopacket.Payload(body))
}

// l2ARP builds an ARP reply in which src claims ip.
func l2ARP(t *testing.T, src net.HardwareAddr, ip net.IP) []byte {
	t.Helper()
	return serialize(t,
		&layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(src), SourceProtAddress: ip.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 99}.To4()},
	)
}

// l2CDP builds a CDP frame from a switch port (src) advertising device id
// name, management address mgmt and the L2-switch capability.
func l2CDP(t *testing.T, src net.HardwareAddr, mgmt net.IP, name string) []byte {
	t.Helper()
	addrVal := append([]byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x04}, mgmt.To4()...)
	body := []byte{0x02, 0xB4, 0x00, 0x00}
	body = append(body, cdpTLV(0x0001, []byte(name))...)
	body = append(body, cdpTLV(0x0002, addrVal)...)
	body = append(body, cdpTLV(0x0004, []byte{0x00, 0x00, 0x00, 0x08})...)
	payload := append([]byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00}, body...)
	eth := &layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC}
	return serialize(t, eth, gopacket.Payload(payload))
}

// l2LLDP builds an LLDP frame from a switch port (src) advertising system name
// name, bridge capability and the IPv4 management address mgmt.
func l2LLDP(t *testing.T, src net.HardwareAddr, mgmt net.IP, name string) []byte {
	t.Helper()
	v4 := mgmt.To4()
	var p []byte
	for _, tlv := range [][]byte{
		lldpTLV(1, append([]byte{4}, src...)),
		lldpTLV(2, append([]byte{3}, src...)),
		lldpTLV(3, []byte{0x00, 0x78}),
		lldpTLV(5, []byte(name)),
		lldpTLV(7, []byte{0x00, 0x04, 0x00, 0x04}),
		lldpTLV(8, []byte{0x05, 0x01, v4[0], v4[1], v4[2], v4[3], 0x02, 0, 0, 0, 1, 0x00}),
		lldpTLV(0, nil),
	} {
		p = append(p, tlv...)
	}
	eth := &layers.Ethernet{SrcMAC: src, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, EthernetType: layers.EthernetTypeLinkLayerDiscovery}
	return serialize(t, eth, gopacket.Payload(p))
}

// l2Correlate runs every frame through the real parsers and the correlator
// into a fresh in-memory store, failing if a frame is not parsed.
func l2Correlate(t *testing.T, frames ...[]byte) *store.Memory {
	t.Helper()
	parsers := []sensor.Parser{ARP{}, HSRP{}, VRRP{}, CDP{}, LLDP{}}
	ch := make(chan model.Event, 4*len(frames))
	for i, f := range frames {
		parsed := false
		for _, p := range parsers {
			if ev, ok := p.Parse(sensor.Frame{Iface: "eth0", Data: f}); ok && ev != nil {
				ch <- *ev
				parsed = true
			}
		}
		if !parsed {
			t.Fatalf("frame %d was not parsed by any parser", i)
		}
	}
	close(ch)
	st := store.NewMemory()
	if err := core.New(st).Consume(ch); err != nil {
		t.Fatal(err)
	}
	return st
}

func l2HostByMAC(t *testing.T, st *store.Memory, mac string) model.Host {
	t.Helper()
	for _, h := range st.Hosts() {
		if h.MAC == mac {
			return h
		}
	}
	t.Fatalf("no host with MAC %s in %+v", mac, st.Hosts())
	return model.Host{}
}

// TestFHRPVirtualHelloNoFalseConflict: the active HSRP router / VRRP master
// hellos from the virtual MAC with its real IP, and later ARPs for that real IP
// from its burned-in MAC. Neither the real IP nor the VIP may end up in
// conflict; the virtual MAC is known under the VIP.
func TestFHRPVirtualHelloNoFalseConflict(t *testing.T) {
	real, vip := net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 1}
	bia := l2MAC(t, "00:00:0c:11:22:33")
	cases := []struct {
		name    string
		virtual string
		hello   func(*testing.T, net.HardwareAddr, net.IP, net.IP) []byte
	}{
		{"hsrp", "00:00:0c:07:ac:0a", l2HSRP},
		// The HSRPv2 virtual MAC range, carrying a v1 PDU: silmap parses only
		// HSRPv1 (UDP 1985, IPv4), so this exercises the MAC check, not v2.
		{"hsrpv2-mac", "00:00:0c:9f:f0:0a", l2HSRP},
		{"vrrp", "00:00:5e:00:01:01", l2VRRP},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			virt := l2MAC(t, c.virtual)
			st := l2Correlate(t,
				c.hello(t, virt, real, vip),
				l2ARP(t, bia, real), // the router's own ARP from its BIA
				l2ARP(t, virt, vip), // the virtual MAC answering for the VIP
			)
			if cs := st.Conflicts(); len(cs) != 0 {
				t.Errorf("conflicts = %+v, want none", cs)
			}
			if h := l2HostByMAC(t, st, c.virtual); h.IP != "10.0.0.1" {
				t.Errorf("virtual MAC host IP = %q, want the VIP 10.0.0.1", h.IP)
			}
			if h := l2HostByMAC(t, st, bia.String()); h.IP != "10.0.0.2" {
				t.Errorf("BIA host IP = %q, want the real IP 10.0.0.2", h.IP)
			}
		})
	}
}

// TestFHRPVirtualHelloKeepsRealIPInSummary: the real IP the hello carried is
// not lost; it stays in the observation summary.
func TestFHRPVirtualHelloKeepsRealIPInSummary(t *testing.T) {
	virt := l2MAC(t, "00:00:0c:07:ac:0a")
	ev, ok := HSRP{}.Parse(sensor.Frame{Iface: "eth0", Data: l2HSRP(t, virt, net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 1})})
	if !ok {
		t.Fatal("HSRP not parsed")
	}
	if want := "hsrp group announce, vip 10.0.0.1"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	vev, ok := VRRP{}.Parse(sensor.Frame{Iface: "eth0", Data: l2VRRP(t, l2MAC(t, "00:00:5e:00:01:01"), net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 1})})
	if !ok {
		t.Fatal("VRRP not parsed")
	}
	if vev.SrcIP != "10.0.0.1" {
		t.Errorf("VRRP SrcIP = %q, want the VIP 10.0.0.1", vev.SrcIP)
	}
	if want := "vrrp advertisement, vip 10.0.0.1"; vev.Summary != want {
		t.Errorf("VRRP Summary = %q, want %q", vev.Summary, want)
	}
}

// TestFHRPUseBIAKeepsNormalAttribution: with HSRP use-bia (or a standby
// router, or a VRRP speaker using its own MAC) the hello leaves from the
// burned-in MAC, so the (real IP, real MAC) attribution is correct and kept.
func TestFHRPUseBIAKeepsNormalAttribution(t *testing.T) {
	real, vip := net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 1}
	bia := l2MAC(t, "00:00:0c:11:22:33")

	ev, ok := HSRP{}.Parse(sensor.Frame{Iface: "eth0", Data: l2HSRP(t, bia, real, vip)})
	if !ok {
		t.Fatal("HSRP not parsed")
	}
	if ev.SrcIP != "10.0.0.2" || ev.SrcMAC != bia.String() {
		t.Errorf("SrcIP/SrcMAC = %q/%q, want 10.0.0.2/%s", ev.SrcIP, ev.SrcMAC, bia)
	}
	if want := "hsrp group announce, vip 10.0.0.1"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
	vev, ok := VRRP{}.Parse(sensor.Frame{Iface: "eth0", Data: l2VRRP(t, bia, real, vip)})
	if !ok {
		t.Fatal("VRRP not parsed")
	}
	if vev.SrcIP != "10.0.0.2" {
		t.Errorf("VRRP SrcIP = %q, want the real IP 10.0.0.2", vev.SrcIP)
	}

	st := l2Correlate(t, l2HSRP(t, bia, real, vip), l2ARP(t, bia, real))
	if cs := st.Conflicts(); len(cs) != 0 {
		t.Errorf("conflicts = %+v, want none", cs)
	}
	h := l2HostByMAC(t, st, bia.String())
	if h.IP != "10.0.0.2" {
		t.Errorf("BIA host IP = %q, want 10.0.0.2", h.IP)
	}
	if len(st.Hosts()) != 1 {
		t.Errorf("hosts = %+v, want only the router", st.Hosts())
	}
}

// TestDiscoveryMgmtIPNoFalseConflict: CDP and LLDP from two port MACs carry
// the switch's management IP, which the SVI answers ARP for with its own MAC.
// No conflict, the port hosts get no IP, and the management IP still reaches
// every report rendering.
func TestDiscoveryMgmtIPNoFalseConflict(t *testing.T) {
	mgmt := net.IP{10, 0, 0, 3}
	cdpPort := l2MAC(t, "00:1b:0d:00:00:11")
	lldpPort := l2MAC(t, "00:1b:0d:00:00:12")
	svi := l2MAC(t, "00:1b:0d:00:00:01")
	st := l2Correlate(t,
		l2CDP(t, cdpPort, mgmt, "sw-core"),
		l2LLDP(t, lldpPort, mgmt, "sw-core"),
		l2ARP(t, svi, mgmt),
	)

	if cs := st.Conflicts(); len(cs) != 0 {
		t.Errorf("conflicts = %+v, want none", cs)
	}
	for _, port := range []net.HardwareAddr{cdpPort, lldpPort} {
		h := l2HostByMAC(t, st, port.String())
		if h.IP != "" {
			t.Errorf("port %s IP = %q, want empty (the management IP is not the port's)", port, h.IP)
		}
		if len(h.Hostnames) != 1 || h.Hostnames[0] != "sw-core" {
			t.Errorf("port %s hostnames = %v, want [sw-core]", port, h.Hostnames)
		}
	}
	if h := l2HostByMAC(t, st, svi.String()); h.IP != "10.0.0.3" {
		t.Errorf("SVI host IP = %q, want 10.0.0.3", h.IP)
	}

	inv := report.BuildInventory(st.Hosts(), st.WantedQueriers(), st.WantedIPs(), st.NetFacts(), st.Conflicts(), st.Truncated())
	if len(inv.MgmtIPs) != 1 || inv.MgmtIPs[0] != (report.MgmtAddr{IP: "10.0.0.3", Device: "sw-core"}) {
		t.Errorf("inventory mgmt IPs = %+v, want [{10.0.0.3 sw-core}]", inv.MgmtIPs)
	}

	var sum bytes.Buffer
	report.Summary(&sum, inv)
	if want := "Management IPs (CDP/LLDP): 10.0.0.3 (sw-core)"; !strings.Contains(sum.String(), want) {
		t.Errorf("summary missing %q in:\n%s", want, sum.String())
	}
	if strings.Contains(sum.String(), "IP conflict") {
		t.Errorf("summary reports an IP conflict:\n%s", sum.String())
	}

	var md bytes.Buffer
	if err := report.Markdown(&md, inv); err != nil {
		t.Fatal(err)
	}
	if want := "- **Management IPs (CDP/LLDP):** 10.0.0.3 (`sw-core`)"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown missing %q in:\n%s", want, md.String())
	}
	if want := "10.0.0.3 — management IP"; !strings.Contains(md.String(), want) {
		t.Errorf("markdown priority targets missing %q in:\n%s", want, md.String())
	}

	var js bytes.Buffer
	if err := report.JSON(&js, inv); err != nil {
		t.Fatal(err)
	}
	if want := `"mgmt_ips": [`; !strings.Contains(js.String(), want) {
		t.Errorf("JSON missing %q in:\n%s", want, js.String())
	}
}

// TestVRRPOverIPv6Ignored: gopacket reads VRRP addresses 4 bytes at a time, so
// a VRRPv3-over-IPv6 advert would yield bogus IPv4 VIPs; it is not parsed.
func TestVRRPOverIPv6Ignored(t *testing.T) {
	eth := &layers.Ethernet{SrcMAC: l2MAC(t, "00:00:5e:00:02:01"), DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0x12}, EthernetType: layers.EthernetTypeIPv6}
	ip6 := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolVRRP, SrcIP: net.ParseIP("fe80::1"), DstIP: net.ParseIP("ff02::12")}
	vrrp := []byte{0x31, 0x01, 0x64, 0x01, 0x00, 0x64, 0x00, 0x00}
	vrrp = append(vrrp, net.ParseIP("2001:db8::1").To16()...)
	data := serialize(t, eth, ip6, gopacket.Payload(vrrp))
	if ev, ok := (VRRP{}).Parse(sensor.Frame{Iface: "eth0", Data: data}); ok {
		t.Errorf("VRRP over IPv6 parsed: %+v", ev)
	}
}
