//go:build (linux && cgo) || (windows && npcap)

package sensor_test

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"silmap/internal/demo"
	"silmap/internal/sensor"
)

// ipv6Between is an IPv6 frame from srcIP to dstIP with the given next header
// and payload.
func ipv6Between(t *testing.T, srcIP, dstIP string, next layers.IPProtocol, payload []byte) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv6},
		&layers.IPv6{Version: 6, NextHeader: next, HopLimit: 64, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP)},
		gopacket.Payload(payload))
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestDefaultFilterMatchesIPv6Frames compiles both filters with libpcap and
// runs them against the frames the IPv6 parsers read: each matches only with
// the opt-in filter, MLD included (it hides ICMPv6 behind a Hop-by-Hop
// header), and a global-unicast frame matches neither.
func TestDefaultFilterMatchesIPv6Frames(t *testing.T) {
	requirePcap(t)
	off, err := pcap.NewBPF(layers.LinkTypeEthernet, int(sensor.DefaultSnaplen), sensor.DefaultFilter(false))
	if err != nil {
		t.Fatalf("default filter does not compile: %v", err)
	}
	on, err := pcap.NewBPF(layers.LinkTypeEthernet, int(sensor.DefaultSnaplen), sensor.DefaultFilter(true))
	if err != nil {
		t.Fatalf("opt-in filter does not compile: %v", err)
	}

	v6 := demo.IPv6Frames()
	optIn := map[string][]byte{
		"RA":               v6[0],
		"NS from ::":       v6[1],
		"NA":               v6[2],
		"DHCPv6 solicit":   v6[4],
		"DHCPv6 advertise": v6[5],
		// One address term each: a global server replying to a client's fe80
		// (dst fe80), a link-local source to a global destination (src fe80), a
		// global source to a multicast group (dst ff00).
		"DHCPv6 reply global->fe80": ipv6Between(t, "2001:db8::1", "fe80::10", layers.IPProtocolUDP, []byte{2, 35, 2, 34, 0, 8, 0, 0}),
		"ICMPv6 fe80->global":       ipv6Between(t, "fe80::1", "2001:db8::2", layers.IPProtocolICMPv6, []byte{136, 0, 0, 0, 0, 0, 0, 0}),
		"ICMPv6 global->ff02::1":    ipv6Between(t, "2001:db8::1", "ff02::1", layers.IPProtocolICMPv6, []byte{134, 0, 0, 0, 0, 0, 0, 0}),
		"RIPng":                     demo.IPv6RIPng("2001:db8:1::/64"),
		"MLD query (HBH)":           demo.IPv6MLDQuery(),
		"MLDv2 report (HBH)":        demo.IPv6MLDReport("ff02::fb"),
	}
	for name, frame := range optIn {
		ci := gopacket.CaptureInfo{CaptureLength: len(frame), Length: len(frame)}
		if !on.Matches(ci, frame) {
			t.Errorf("%s: not matched by the opt-in filter", name)
		}
		if off.Matches(ci, frame) {
			t.Errorf("%s: matched by the default filter, which must not see it", name)
		}
	}

	for name, frame := range map[string][]byte{
		"global ICMPv6": ipv6Between(t, "2001:db8::1", "2001:db8::2", layers.IPProtocolICMPv6, []byte{128, 0, 0, 0, 0, 0, 0, 0}),
		"global DHCPv6": ipv6Between(t, "2001:db8::1", "2001:db8::2", layers.IPProtocolUDP, []byte{2, 34, 2, 35, 0, 8, 0, 0}),
	} {
		ci := gopacket.CaptureInfo{CaptureLength: len(frame), Length: len(frame)}
		if on.Matches(ci, frame) || off.Matches(ci, frame) {
			t.Errorf("%s: a global-unicast frame must match neither filter", name)
		}
	}

	// The IPv4 side is untouched: an ARP frame matches both.
	arp := v6[3]
	ci := gopacket.CaptureInfo{CaptureLength: len(arp), Length: len(arp)}
	if !on.Matches(ci, arp) || !off.Matches(ci, arp) {
		t.Error("ARP must match both filters")
	}
}
