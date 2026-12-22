package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

func llmnrAnswer(name string, typ layers.DNSType, ip net.IP) layers.DNSResourceRecord {
	return layers.DNSResourceRecord{Name: []byte(name), Type: typ, Class: layers.DNSClassIN, TTL: 30, IP: ip}
}

// llmnrEventV6 is llmnrEvent for an IPv6 sender.
func llmnrEventV6(t *testing.T, srcIP net.IP, dns *layers.DNS) *model.Event {
	t.Helper()
	srcMAC, _ := net.ParseMAC("22:33:44:55:66:ab")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x33, 0x33, 0x00, 0x01, 0x00, 0x03}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, HopLimit: 1, SrcIP: srcIP, DstIP: net.ParseIP("ff02::1:3"), NextHeader: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5355, DstPort: 50001}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	ev, ok := LLMNR{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, ip, udp, dns)})
	if !ok {
		t.Fatal("LLMNR frame not parsed")
	}
	return ev
}

// TestLLMNRResponseAddrOwner checks that a forward response names its sender
// only when it does not describe another address: a spoofed or proxied answer
// must not give the sender the answered name.
func TestLLMNRResponseAddrOwner(t *testing.T) {
	sender := net.IP{10, 0, 0, 66}
	resp := func(rrs ...layers.DNSResourceRecord) *layers.DNS {
		return &layers.DNS{QR: true, Answers: rrs}
	}

	t.Run("foreign A names nobody", func(t *testing.T) {
		ev := llmnrEvent(t, sender, 5355, 50001, resp(llmnrAnswer("fileserver", layers.DNSTypeA, net.IP{10, 0, 0, 99}.To4())))
		if ev.Hostname != "" {
			t.Errorf("Hostname = %q, want empty", ev.Hostname)
		}
		if want := "llmnr response for another address: fileserver -> 10.0.0.99"; ev.Summary != want {
			t.Errorf("Summary = %q, want %q", ev.Summary, want)
		}
		if ev.Query != "" {
			t.Errorf("Query = %q, want empty", ev.Query)
		}
	})

	t.Run("own plus foreign A takes the own record", func(t *testing.T) {
		ev := llmnrEvent(t, sender, 5355, 50001, resp(
			llmnrAnswer("other", layers.DNSTypeA, net.IP{10, 0, 0, 99}.To4()),
			llmnrAnswer("fileserver", layers.DNSTypeA, sender.To4()),
		))
		if ev.Hostname != "fileserver" {
			t.Errorf("Hostname = %q, want fileserver (from the own record)", ev.Hostname)
		}
	})

	t.Run("AAAA-only answer from an IPv4 sender keeps the name", func(t *testing.T) {
		ev := llmnrEvent(t, sender, 5355, 50001, resp(llmnrAnswer("fileserver", layers.DNSTypeAAAA, net.ParseIP("2001:db8::99"))))
		if ev.Hostname != "fileserver" {
			t.Errorf("Hostname = %q, want fileserver", ev.Hostname)
		}
	})

	t.Run("fe80 sender with a global-only AAAA keeps the name", func(t *testing.T) {
		ev := llmnrEventV6(t, net.ParseIP("fe80::2033:44ff:fe55:66ab"), resp(llmnrAnswer("fileserver", layers.DNSTypeAAAA, net.ParseIP("2001:db8::99"))))
		if ev.Hostname != "fileserver" {
			t.Errorf("Hostname = %q, want fileserver", ev.Hostname)
		}
	})
}
