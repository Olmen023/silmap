package protocols

import (
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

func TestSSDPParse(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:00:00:90")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 4, SrcIP: net.IP{10, 0, 0, 90}, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 1900, DstPort: 1900}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	body := "NOTIFY * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"SERVER: Linux/3.14 UPnP/1.0 MiniDLNA/1.2\r\n" +
		"NT: urn:schemas-upnp-org:device:MediaServer:1\r\n" +
		"USN: uuid:abcd\r\n\r\n"
	data := serialize(t, eth, ip, udp, gopacket.Payload([]byte(body)))

	ev, ok := SSDP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("SSDP frame not parsed")
	}
	if ev.Service != "dlna-mediaserver" {
		t.Errorf("Service = %q, want dlna-mediaserver", ev.Service)
	}
	if !strings.Contains(ev.OSHint, "Linux") {
		t.Errorf("OSHint = %q, want it to contain Linux", ev.OSHint)
	}
	if ev.SrcIP != "10.0.0.90" {
		t.Errorf("SrcIP = %q, want 10.0.0.90", ev.SrcIP)
	}
	// SSDP's OS signal is the Server header (OSHint above), not the small
	// multicast TTL, which is protocol scope, not the host's stack.
	if ev.TTL != 0 {
		t.Errorf("TTL = %d, want 0 (SSDP TTL is multicast scope, not an OS signal)", ev.TTL)
	}
}

// TestSSDPSearchNotAttributed checks that an M-SEARCH request records the live
// host but does NOT attribute the searched-for service to it (the ST names what
// the host is looking for, not what it offers).
func TestSSDPSearchNotAttributed(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:00:00:91")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 1, SrcIP: net.IP{10, 0, 0, 91}, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 50000, DstPort: 1900}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	body := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"ST: urn:schemas-upnp-org:device:MediaServer:1\r\n\r\n"
	data := serialize(t, eth, ip, udp, gopacket.Payload([]byte(body)))

	ev, ok := SSDP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
	if !ok {
		t.Fatal("SSDP M-SEARCH not parsed")
	}
	if ev.SrcIP != "10.0.0.91" {
		t.Errorf("SrcIP = %q, want 10.0.0.91 (the searching host is still live)", ev.SrcIP)
	}
	if ev.Service != "" {
		t.Errorf("Service = %q, want empty (a searched-for type is not an offered service)", ev.Service)
	}
}
