package protocols

import (
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

func TestMDNSServiceExtraction(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:66")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 51}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dns := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte("_afpovertcp._tcp.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120,
		PTR: []byte("mb._afpovertcp._tcp.local"),
	}}}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("mDNS frame not parsed")
	}
	if ev.Service != "afp" {
		t.Errorf("Service = %q, want afp", ev.Service)
	}
	// mDNS transmits at a protocol-fixed TTL of 255 (see the IP TTL above); it
	// must never surface as an OS signal, so the event TTL stays 0.
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (mDNS TTL is protocol-fixed, not an OS signal)", ev.TTL)
	}
	// A PTR-only advertisement carries no A record, so the host's own name is
	// unknown — the service type must not be recorded as the hostname.
	if ev.Hostname != "" {
		t.Errorf("Hostname = %q, want empty (a service type is not a hostname)", ev.Hostname)
	}
}

func TestMDNSDeviceModel(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:66")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 52}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	// A _device-info._tcp TXT record carrying the hardware model.
	dns := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name:  []byte("mb._device-info._tcp.local"),
		Type:  layers.DNSTypeTXT,
		Class: layers.DNSClassIN,
		TTL:   120,
		TXTs:  [][]byte{[]byte("model=Macmini8,1"), []byte("osxvers=22")},
	}}}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("mDNS frame not parsed")
	}
	if ev.Device != "Macmini8,1" {
		t.Errorf("Device = %q, want Macmini8,1", ev.Device)
	}
}

// TestMDNSGenericServiceRFC6335 checks that a generic mDNS service type is
// kept only when it is a plausible DNS-SD service name ([a-z0-9_-], 1-63
// characters, a letter), so a sender cannot shape it into the label of another
// parser (an OSPF weak-auth or DTP finding), and that the label right before
// "._tcp"/"._udp" is taken even when the instance name contains "_".
func TestMDNSGenericServiceRFC6335(t *testing.T) {
	for in, want := range map[string]string{
		"_custom._tcp.local":                          "custom",
		"_spotify-connect._tcp.local":                 "spotify-connect",
		"_androidtvremote2._tcp.local":                "androidtvremote2", // 16 characters, real
		"_nvstream_dbd._tcp.local":                    "nvstream_dbd",     // underscore, real
		"living_room._sonos._tcp.local":               "sonos",            // "_" in the instance name
		"_ospf-x._tcp.local":                          "ospf-x",           // without "/" never a routing label
		"_ospf-x/auth-none._tcp.local":                "",
		"_dtp-desirable/x._tcp.local":                 "",
		"_dtp-auto/trunk._udp.local":                  "",
		"_123._tcp.local":                             "", // no letter
		"_[x](//e)._tcp.local":                        "",
		"_" + strings.Repeat("a", 64) + "._tcp.local": "", // too long
		"._tcp.local":                                 "", // no label before "._tcp"
		"._udp.local":                                 "", // no label before "._udp"
	} {
		if got := serviceLabel(in); got != want {
			t.Errorf("serviceLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestMDNSForgedRoutingService parses a response advertising
// "_ospf-x/auth-none._tcp.local": no service may come out of it.
func TestMDNSForgedRoutingService(t *testing.T) {
	srcMAC, _ := net.ParseMAC("11:22:33:44:55:66")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 53}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dns := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte("_ospf-x/auth-none._tcp.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120,
		PTR: []byte("r1._ospf-x/auth-none._tcp.local"),
	}}}
	data := serialize(t, eth, ip, udp, dns)

	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("mDNS frame not parsed")
	}
	if ev.Service != "" {
		t.Errorf("Service = %q, want empty (not an RFC 6335 service name)", ev.Service)
	}
}
