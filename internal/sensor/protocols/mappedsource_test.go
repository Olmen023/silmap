package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// v6UDPFrom re-wraps the UDP ports and payload of an IPv4 seed frame in an
// Ethernet/IPv6/UDP frame from src, keeping the seed's source MAC, so the same
// message is tested over both IP versions.
func v6UDPFrom(tb testing.TB, seed []byte, src string) []byte {
	tb.Helper()
	pkt := decodeFrame(seed)
	ul, el := pkt.Layer(layers.LayerTypeUDP), pkt.Layer(layers.LayerTypeEthernet)
	if ul == nil || el == nil {
		tb.Fatal("seed has no UDP or Ethernet layer")
	}
	u, e := ul.(*layers.UDP), el.(*layers.Ethernet)
	eth := &layers.Ethernet{SrcMAC: e.SrcMAC, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, NextHeader: layers.IPProtocolUDP, HopLimit: 255, SrcIP: net.ParseIP(src), DstIP: net.ParseIP("ff02::1")}
	return serialize(tb, eth, ip, gopacket.Payload(d6UDP(uint16(u.SrcPort), uint16(u.DstPort), u.Payload)))
}

// TestUDPParsersOverIPv6 pins the IP version of the UDP parsers: the ones that
// can carry IPv6 still accept the same message from a real IPv6 source (so a
// "reject all IPv6" change is caught; IPv4-mapped sources are covered for every
// parser by TestTunnelledFramesSource), while RIP v1/v2, HSRP v1/v2 and DHCPv4
// exist only over IPv4 and reject IPv6 outright. HSRP's seed uses a virtual
// MAC, so its IPv6 frame would take the payload VIP as SrcIP if accepted.
func TestUDPParsersOverIPv6(t *testing.T) {
	cases := map[string]bool{ // parser -> accepted over IPv6
		"mdns": true, "llmnr": true, "ssdp": true, "wsd": true, "mndp": true, "nbtns": true, "browser": true,
		"rip": false, "hsrp": false, "dhcp": false,
	}
	for _, c := range fuzzCases(t) {
		want, ok := cases[c.name]
		if !ok {
			continue
		}
		delete(cases, c.name)
		t.Run(c.name, func(t *testing.T) {
			seed := c.seeds[0]
			parse := func(data []byte) bool {
				ev, ok := c.parser.Parse(sensor.Frame{Iface: "eth0", Time: fuzzTime, Data: data})
				if ok != (ev != nil) {
					t.Fatalf("ok=%v but event=%v", ok, ev)
				}
				return ok
			}
			if got := parse(v6UDPFrom(t, seed, "2001:db8::50")); got != want {
				t.Errorf("IPv6 frame accepted=%v, want %v", got, want)
			}
		})
	}
	for name := range cases {
		t.Errorf("no seed for %s", name)
	}
}

// TestCDPMappedAddress: gopacket decodes a CDP IPv6 entry as the raw 16 bytes
// and an IPv4 entry as the 16-byte mapped form, so a forged IPv6
// ::ffff:10.0.0.5 would be indistinguishable from the IPv4 host 10.0.0.5 after
// decoding; only genuine IPv4 (NLPID 0xcc, 4 bytes) entries count, from the
// management-address TLV or the address TLV.
func TestCDPMappedAddress(t *testing.T) {
	v4 := []byte{0x01, 0x01, 0xcc, 0x00, 0x04, 10, 0, 0, 3}
	// 802.2 protocol aa:aa:03:00:00:00:08:00, the value gopacket reads as IPv6.
	forged := append([]byte{0x02, 0x08, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x10}, net.ParseIP("::ffff:10.0.0.5").To16()...)
	other := []byte{0x01, 0x01, 0x81, 0x00, 0x04, 10, 0, 0, 9} // NLPID 0x81 (CLNP), not IP
	list := func(entries ...[]byte) []byte {
		out := []byte{0, 0, 0, byte(len(entries))}
		for _, e := range entries {
			out = append(out, e...)
		}
		return out
	}
	v4b := []byte{0x01, 0x01, 0xcc, 0x00, 0x04, 10, 0, 0, 8}
	cases := []struct {
		name       string
		typ        uint16
		val        []byte
		typ2       uint16 // optional second TLV (0 = none)
		val2       []byte
		wantMgmtIP string
	}{
		{"management TLV wins when listed second", 0x0002, list(v4b), 0x0016, list(v4), "10.0.0.3"},
		{"forged management, real address", 0x0016, list(forged), 0x0002, list(v4b), "10.0.0.8"},
		{"mapped in address TLV", 0x0002, list(forged), 0, nil, ""},
		{"mapped in management TLV", 0x0016, list(forged), 0, nil, ""},
		{"mapped, then real IPv4", 0x0002, list(forged, v4), 0, nil, "10.0.0.3"},
		{"non-IP NLPID, then real IPv4", 0x0002, list(other, v4), 0, nil, "10.0.0.3"},
		{"real IPv4 in management TLV", 0x0016, list(v4), 0, nil, "10.0.0.3"},
	}
	srcMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	for _, c := range cases {
		cdp := []byte{0x02, 0xB4, 0x00, 0x00}
		cdp = append(cdp, cdpTLV(0x0001, []byte("switch01"))...)
		cdp = append(cdp, cdpTLV(c.typ, c.val)...)
		if c.typ2 != 0 {
			cdp = append(cdp, cdpTLV(c.typ2, c.val2)...)
		}
		payload := append([]byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00}, cdp...)
		eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC}
		ev, ok := CDP{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, gopacket.Payload(payload))})
		if !ok {
			t.Fatalf("%s: CDP frame rejected", c.name)
		}
		if ev.MgmtIP != c.wantMgmtIP {
			t.Errorf("%s: MgmtIP = %q, want %q", c.name, ev.MgmtIP, c.wantMgmtIP)
		}
	}
}
