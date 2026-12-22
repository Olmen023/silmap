package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// browseDestEvent parses a NetBIOS datagram of type msgType from DC01 to the
// destination name dst<dstSuffix>, carrying a host announcement.
func browseDestEvent(t *testing.T, msgType byte, dst string, dstSuffix byte) *model.Event {
	t.Helper()
	p := make([]byte, 14)
	p[0] = msgType
	src := append([]byte{0x20}, encodeNB("DC01", 0x00)...)
	src = append(src, 0x00)
	d := append([]byte{0x20}, encodeNB(dst, dstSuffix)...)
	d = append(d, 0x00)
	p = append(p, src...)
	p = append(p, d...)
	p = append(p, []byte("\\MAILSLOT\\BROWSE")...)
	p = append(p, 0x00)
	browse := []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00}
	sn := make([]byte, 16)
	copy(sn, "DC01")
	browse = append(browse, sn...)
	browse = append(browse, 0x05, 0x02, 0x02, 0x00, 0x00, 0x00)
	p = append(p, browse...)

	srcMAC, _ := net.ParseMAC("02:00:00:00:00:61")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 128, SrcIP: net.IP{192, 0, 2, 61}, DstIP: net.IP{192, 0, 2, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 138, DstPort: 138}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	ev, ok := Browser{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, ip, udp, gopacket.Payload(p))})
	if !ok {
		t.Fatal("Browser frame not parsed")
	}
	return ev
}

// TestBrowserDestinationDomain checks that the destination NetBIOS name is the
// sender's domain only when it names a group or domain: a direct unique
// datagram to a host name (a DC's reply to CLIENT7<00>) must not set it.
func TestBrowserDestinationDomain(t *testing.T) {
	for _, c := range []struct {
		desc    string
		msgType byte
		dst     string
		suffix  byte
		want    string
	}{
		{"unique to host <00>", 0x10, "CLIENT7", 0x00, ""},
		{"unique to host <20>", 0x10, "CLIENT7", 0x20, ""},
		{"unique to domain <1b>", 0x10, "CORP", 0x1b, "CORP"},
		{"group to domain <00>", 0x11, "CORP", 0x00, "CORP"},
		{"broadcast to domain <00>", 0x12, "CORP", 0x00, "CORP"},
		{"group to host <20>", 0x11, "CORP", 0x20, ""},
		{"unique to <1e>", 0x10, "CORP", 0x1e, "CORP"},
	} {
		ev := browseDestEvent(t, c.msgType, c.dst, c.suffix)
		if ev.Domain != c.want {
			t.Errorf("%s: Domain = %q, want %q", c.desc, ev.Domain, c.want)
		}
		if ev.Hostname != "DC01" {
			t.Errorf("%s: Hostname = %q, want DC01", c.desc, ev.Hostname)
		}
	}
}

// mdnsArpaEvent serializes one mDNS message sent from srcIP and parses it.
func mdnsArpaEvent(t *testing.T, srcIP net.IP, dns *layers.DNS) *model.Event {
	t.Helper()
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:62")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	var nl gopacket.NetworkLayer
	if srcIP.To4() != nil {
		ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: srcIP, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
		nl = ip
	} else {
		eth.EthernetType = layers.EthernetTypeIPv6
		nl = &layers.IPv6{Version: 6, HopLimit: 255, SrcIP: srcIP, DstIP: net.ParseIP("ff02::fb"), NextHeader: layers.IPProtocolUDP}
	}
	if err := udp.SetNetworkLayerForChecksum(nl); err != nil {
		t.Fatal(err)
	}
	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, nl.(gopacket.SerializableLayer), udp, dns)})
	if !ok {
		t.Fatal("mDNS frame not parsed")
	}
	return ev
}

// TestMDNSReversePTR checks that a reverse PTR response names the sender only
// when its owner maps to the sender's own IP, and that a ".arpa" name is never
// a Hostname nor a Query.
func TestMDNSReversePTR(t *testing.T) {
	const owner = "10.2.0.192.in-addr.arpa" // 192.0.2.10
	ptr := func(target string) *layers.DNS {
		return &layers.DNS{
			QR:        true,
			Questions: []layers.DNSQuestion{{Name: []byte(owner), Type: layers.DNSTypePTR, Class: layers.DNSClassIN}},
			Answers: []layers.DNSResourceRecord{{
				Name: []byte(owner), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120, PTR: []byte(target),
			}},
		}
	}

	if ev := mdnsArpaEvent(t, net.IP{192, 0, 2, 10}, ptr("pc1.local")); ev.Hostname != "pc1.local" {
		t.Errorf("own-address PTR: Hostname = %q, want pc1.local", ev.Hostname)
	}
	if ev := mdnsArpaEvent(t, net.IP{192, 0, 2, 11}, ptr("pc1.local")); ev.Hostname != "" {
		t.Errorf("foreign-address PTR: Hostname = %q, want empty", ev.Hostname)
	}

	// A response holding only .arpa names (question and answer) never yields one.
	arpaOnly := &layers.DNS{
		QR:        true,
		Questions: []layers.DNSQuestion{{Name: []byte(owner), Type: layers.DNSTypePTR, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{{
			Name: []byte(owner), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, TTL: 120, CNAME: []byte("x.in-addr.arpa"),
		}},
	}
	if ev := mdnsArpaEvent(t, net.IP{192, 0, 2, 10}, arpaOnly); ev.Hostname != "" {
		t.Errorf("arpa-only response: Hostname = %q, want empty", ev.Hostname)
	}

	// ip6.arpa own-address PTR (2001:db8::1) from an IPv6 sender.
	const owner6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
	ptr6 := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte(owner6), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120, PTR: []byte("pc6.local"),
	}}}
	if ev := mdnsArpaEvent(t, net.ParseIP("2001:db8::1"), ptr6); ev.Hostname != "pc6.local" {
		t.Errorf("own-address ip6.arpa PTR: Hostname = %q, want pc6.local", ev.Hostname)
	}

	// An A record owned by an .arpa name, pointing at the sender, is no host name
	// (neither via the own-address record nor the first-record fallback).
	aArpa := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte(owner), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: net.IP{192, 0, 2, 10},
	}}}
	if ev := mdnsArpaEvent(t, net.IP{192, 0, 2, 10}, aArpa); ev.Hostname != "" {
		t.Errorf("A record with arpa name: Hostname = %q, want empty", ev.Hostname)
	}
	// An IPv4 sender with only an arpa-named AAAA record reaches the fallback.
	aaaaArpa := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte(owner), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN, TTL: 120, IP: net.ParseIP("2001:db8::1"),
	}}}
	if ev := mdnsArpaEvent(t, net.IP{192, 0, 2, 10}, aaaaArpa); ev.Hostname != "" {
		t.Errorf("arpa-named AAAA record, fallback: Hostname = %q, want empty", ev.Hostname)
	}

	// An A-type query for an .arpa name is no host lookup.
	q := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte(owner), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if ev := mdnsArpaEvent(t, net.IP{192, 0, 2, 10}, q); ev.Query != "" {
		t.Errorf("A query for an arpa name: Query = %q, want empty", ev.Query)
	}
}
