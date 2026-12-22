package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// llmnrEvent serializes one LLMNR message sent from srcIP (IPv4) and parses it.
func llmnrEvent(t *testing.T, srcIP net.IP, srcPort, dstPort layers.UDPPort, dns *layers.DNS) *model.Event {
	t.Helper()
	srcMAC, _ := net.ParseMAC("22:33:44:55:66:aa")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfc}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: srcIP, DstIP: net.IP{224, 0, 0, 252}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: srcPort, DstPort: dstPort}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	ev, ok := LLMNR{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, ip, udp, dns)})
	if !ok {
		t.Fatal("LLMNR frame not parsed")
	}
	return ev
}

// TestLLMNRReverseQueryNotQuery checks that a reverse lookup ("*.in-addr.arpa",
// any case) is neither a Query — it is no poisoning candidate — nor the
// querier's hostname. (gopacket cannot serialize a trailing dot; that form is
// covered by TestIsArpaName.)
func TestLLMNRReverseQueryNotQuery(t *testing.T) {
	for _, name := range []string{"10.0.2.10.in-addr.arpa", "10.0.2.10.IN-ADDR.ARPA", "a.b.ip6.arpa"} {
		dns := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypePTR, Class: layers.DNSClassIN}}}
		ev := llmnrEvent(t, net.IP{10, 2, 0, 50}, 50001, 5355, dns)
		if ev.Query != "" {
			t.Errorf("%s: Query = %q, want empty (a reverse lookup is no poisoning candidate)", name, ev.Query)
		}
		if ev.Hostname != "" {
			t.Errorf("%s: Hostname = %q, want empty", name, ev.Hostname)
		}
	}
}

// TestLLMNRReversePTRResponse checks that the owner of an IP answering a
// reverse lookup with a PTR is named by the PTR target, never by the ".arpa"
// owner name; a PTR for another address leaves the responder unnamed.
func TestLLMNRReversePTRResponse(t *testing.T) {
	ptr := func(owner, target string) *layers.DNS {
		return &layers.DNS{
			QR:        true,
			Questions: []layers.DNSQuestion{{Name: []byte(owner), Type: layers.DNSTypePTR, Class: layers.DNSClassIN}},
			Answers: []layers.DNSResourceRecord{{
				Name: []byte(owner), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 30, PTR: []byte(target),
			}},
		}
	}

	// 10.2.0.10 answers for its own address.
	ev := llmnrEvent(t, net.IP{10, 2, 0, 10}, 5355, 50001, ptr("10.0.2.10.in-addr.arpa", "FILESRV01"))
	if ev.Hostname != "FILESRV01" {
		t.Errorf("Hostname = %q, want FILESRV01 (the PTR target)", ev.Hostname)
	}
	if ev.Query != "" {
		t.Errorf("Query = %q, want empty", ev.Query)
	}

	// The PTR is for another address: the responder is not named by it, and
	// the ".arpa" owner name is never taken as a hostname.
	ev = llmnrEvent(t, net.IP{10, 2, 0, 11}, 5355, 50001, ptr("10.0.2.10.in-addr.arpa", "FILESRV01"))
	if ev.Hostname != "" {
		t.Errorf("PTR for another IP: Hostname = %q, want empty", ev.Hostname)
	}

	// A PTR pointing into ".arpa" again is no host name.
	ev = llmnrEvent(t, net.IP{10, 2, 0, 10}, 5355, 50001, ptr("10.0.2.10.in-addr.arpa", "x.in-addr.arpa"))
	if ev.Hostname != "" {
		t.Errorf("PTR target under .arpa: Hostname = %q, want empty", ev.Hostname)
	}

	// A response with no question but a ".arpa" answer owner is still a reverse
	// response: it names the sender only through its own address.
	noQ := ptr("10.2.0.192.in-addr.arpa", "FILESRV01")
	noQ.Questions = nil
	ev = llmnrEvent(t, net.IP{192, 0, 2, 10}, 5355, 50001, noQ)
	if ev.Hostname != "FILESRV01" || ev.Summary != "llmnr reverse response FILESRV01" {
		t.Errorf("answer-owner-only reverse response: Hostname %q Summary %q", ev.Hostname, ev.Summary)
	}
}

// TestIsArpaName checks the ".arpa" test is case-insensitive, accepts a
// trailing dot and does not match a name that merely contains "arpa".
func TestIsArpaName(t *testing.T) {
	for name, want := range map[string]bool{
		"10.0.2.10.in-addr.arpa":  true,
		"10.0.2.10.IN-ADDR.ARPA.": true,
		"x.ip6.arpa":              true,
		"arpa":                    true,
		"arpaserver":              false,
		"myarpa":                  false,
		"FILESRV01":               false,
		"":                        false,
	} {
		if got := isArpaName(name); got != want {
			t.Errorf("isArpaName(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestReverseAddr checks decoding of IPv4 and IPv6 reverse names.
func TestReverseAddr(t *testing.T) {
	cases := []struct{ name, want string }{
		{"10.0.2.10.in-addr.arpa", "10.2.0.10"},
		{"10.0.2.10.In-Addr.Arpa.", "10.2.0.10"},
		{"b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa", "4321:0:1:2:3:4:567:89ab"},
		{"0.2.10.in-addr.arpa", ""},
		{"300.0.2.10.in-addr.arpa", ""},
		{"x.ip6.arpa", ""},
		{"example.com", ""},
	}
	for _, c := range cases {
		name, want := c.name, c.want
		got := reverseAddr(name)
		switch {
		case want == "" && got != nil:
			t.Errorf("reverseAddr(%q) = %v, want nil", name, got)
		case want != "" && (got == nil || !got.Equal(net.ParseIP(want))):
			t.Errorf("reverseAddr(%q) = %v, want %s", name, got, want)
		}
	}
}

// TestLLMNRForwardUnchanged checks that a plain forward query and answer keep
// today's behaviour (Query and Hostname respectively).
func TestLLMNRForwardUnchanged(t *testing.T) {
	q := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte("FILESRV02"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if ev := llmnrEvent(t, net.IP{10, 2, 0, 50}, 50001, 5355, q); ev.Query != "FILESRV02" || ev.Hostname != "" {
		t.Errorf("forward query: Query=%q Hostname=%q, want FILESRV02 and empty", ev.Query, ev.Hostname)
	}
	r := &layers.DNS{
		QR: true,
		Answers: []layers.DNSResourceRecord{{
			Name: []byte("FILESRV02"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 30, IP: net.IP{10, 2, 0, 12}.To4(),
		}},
	}
	if ev := llmnrEvent(t, net.IP{10, 2, 0, 12}, 5355, 50001, r); ev.Hostname != "FILESRV02" || ev.Query != "" {
		t.Errorf("forward response: Hostname=%q Query=%q, want FILESRV02 and empty", ev.Hostname, ev.Query)
	}
}
