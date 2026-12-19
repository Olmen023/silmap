package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

// TestBrowserSambaNoWindowsHint checks that a Browser announcement from a
// Linux/Samba host (TTL 64) keeps its hostname, domain and role but gets no
// Windows OS hint.
func TestBrowserSambaNoWindowsHint(t *testing.T) {
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:62")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{192, 0, 2, 62}, DstIP: net.IP{192, 0, 2, 255}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 138, DstPort: 138}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	payload := buildBrowseDatagram("NAS01", 0x00000002)
	ev, ok := Browser{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, ip, udp, gopacket.Payload(payload))})
	if !ok {
		t.Fatal("Browser frame not parsed")
	}
	if ev.OSHint != "" {
		t.Errorf("OSHint = %q, want none at TTL 64", ev.OSHint)
	}
	if ev.Hostname != "NAS01" || ev.Domain != "WORKGROUP" || ev.Role != "server" {
		t.Errorf("hostname/domain/role = %q/%q/%q, want NAS01/WORKGROUP/server", ev.Hostname, ev.Domain, ev.Role)
	}
}

// TestBrowseAnnounceOSHint pins the TTL boundary and the SV_TYPE_SERVER_UNIX
// flag: both drop the OS hint, TTL 65 and unknown TTL keep it.
func TestBrowseAnnounceOSHint(t *testing.T) {
	const slot = "\\MAILSLOT\\BROWSE\x00"
	const win7 = "Windows 7 / Server 2008 R2"
	body := func(flags uint32) []byte {
		return append([]byte(slot), edgeBrowseBody(0x01, 6, 1, flags)...)
	}
	for _, c := range []struct {
		desc  string
		ttl   uint8
		flags uint32
		want  string
	}{
		{"TTL 64 drops the hint", 64, 0x02, ""},
		{"TTL 65 keeps the hint", 65, 0x02, win7},
		{"TTL 128 keeps the hint", 128, 0x02, win7},
		{"unknown TTL keeps the hint", 0, 0x02, win7},
		{"TTL 128 with the Unix server flag drops it", 128, 0x02 | svTypeServerUnix, ""},
	} {
		role, _, hint := browseAnnounce(body(c.flags), c.ttl)
		if hint != c.want {
			t.Errorf("%s: OSHint = %q, want %q", c.desc, hint, c.want)
		}
		if role != "server" {
			t.Errorf("%s: role = %q, want server", c.desc, role)
		}
	}
}
