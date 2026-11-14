// Package e2e holds an end-to-end test of the offline capture pipeline:
// pcap file -> PcapFileSource -> parsers -> ROE scope guard -> correlator ->
// store -> inventory.
package e2e

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"silmap/internal/core"
	"silmap/internal/roe"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
	"silmap/internal/store"
)

func serialize(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writePcap(t *testing.T, frames ...[]byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cap.pcap")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for _, fr := range frames {
		ci := gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(fr), Length: len(fr)}
		if err := w.WritePacket(ci, fr); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func loadROE(t *testing.T) *roe.ROE {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roe.json")
	const content = `{"engagement":"E2E","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOfflinePipeline(t *testing.T) {
	mac, _ := net.ParseMAC("aa:bb:cc:00:00:05")

	// ARP reply from 10.0.0.5.
	arpFrame := serialize(t,
		&layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(mac), SourceProtAddress: net.IP{10, 0, 0, 5}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 1}.To4()},
	)

	// mDNS A record host.local from the same machine.
	ip := &layers.IPv4{Version: 4, TTL: 255, SrcIP: net.IP{10, 0, 0, 5}, DstIP: net.IP{224, 0, 0, 251}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	_ = udp.SetNetworkLayerForChecksum(ip)
	mdnsFrame := serialize(t,
		&layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4},
		ip, udp,
		&layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{Name: []byte("host.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: net.IP{10, 0, 0, 5}.To4()}}},
	)

	// SSDP/UPnP NOTIFY from a second in-scope host: a MiniDLNA media server on
	// Linux. Exercises the 7th protocol end-to-end and lets two signals (the
	// SERVER OS hint and the low TTL) corroborate on one host.
	ssdpMAC, _ := net.ParseMAC("aa:bb:cc:00:00:90")
	ssdpIP := &layers.IPv4{Version: 4, TTL: 4, SrcIP: net.IP{10, 0, 0, 90}, DstIP: net.IP{239, 255, 255, 250}, Protocol: layers.IPProtocolUDP}
	ssdpUDP := &layers.UDP{SrcPort: 1900, DstPort: 1900}
	_ = ssdpUDP.SetNetworkLayerForChecksum(ssdpIP)
	ssdpBody := "NOTIFY * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"SERVER: Linux/3.14 UPnP/1.0 MiniDLNA/1.2\r\n" +
		"NT: urn:schemas-upnp-org:device:MediaServer:1\r\n" +
		"USN: uuid:abcd\r\n\r\n"
	ssdpFrame := serialize(t,
		&layers.Ethernet{SrcMAC: ssdpMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, EthernetType: layers.EthernetTypeIPv4},
		ssdpIP, ssdpUDP, gopacket.Payload([]byte(ssdpBody)),
	)

	// An out-of-scope ARP that must be dropped.
	badMAC, _ := net.ParseMAC("de:ad:be:ef:00:99")
	badFrame := serialize(t,
		&layers.Ethernet{SrcMAC: badMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(badMAC), SourceProtAddress: net.IP{192, 168, 1, 9}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{192, 168, 1, 1}.To4()},
	)

	pcap := writePcap(t, arpFrame, mdnsFrame, ssdpFrame, badFrame)

	r := loadROE(t)
	audit, err := sensor.NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	st := store.NewMemory()
	src := sensor.NewPcapFileSource(pcap, "eth0")
	s := sensor.New(r, src, audit,
		protocols.ARP{}, protocols.MDNS{}, protocols.LLMNR{},
		protocols.NBTNS{}, protocols.DHCP{}, protocols.Browser{}, protocols.SSDP{},
	)

	go func() { _ = s.Run(context.Background()) }()
	corr := core.New(st)
	if err := corr.Consume(s.Events()); err != nil {
		t.Fatal(err)
	}

	hosts := st.Hosts()
	if len(hosts) != 2 {
		t.Fatalf("got %d hosts, want 2 (out-of-scope dropped, same MAC merged): %+v", len(hosts), hosts)
	}

	// hosts are sorted by IP: 10.0.0.5 (arp+mdns), then 10.0.0.90 (ssdp).
	h := hosts[0]
	if h.IP != "10.0.0.5" {
		t.Errorf("IP = %q, want 10.0.0.5", h.IP)
	}
	if len(h.Hostnames) != 1 || h.Hostnames[0] != "host.local" {
		t.Errorf("hostnames = %v, want [host.local]", h.Hostnames)
	}
	if len(h.Sources) != 2 { // arp + mdns
		t.Errorf("sources = %v, want arp+mdns", h.Sources)
	}

	ssdpHost := hosts[1]
	if ssdpHost.IP != "10.0.0.90" {
		t.Errorf("SSDP host IP = %q, want 10.0.0.90", ssdpHost.IP)
	}
	if len(ssdpHost.Services) != 1 || ssdpHost.Services[0] != "dlna-mediaserver" {
		t.Errorf("SSDP host services = %v, want [dlna-mediaserver]", ssdpHost.Services)
	}
	if len(ssdpHost.Sources) != 1 || ssdpHost.Sources[0] != "ssdp" {
		t.Errorf("SSDP host sources = %v, want [ssdp]", ssdpHost.Sources)
	}
	// The SERVER header ("Linux") is a stronger OS signal than the initial TTL,
	// so corroboration keeps Linux.
	if ssdpHost.OS != "Linux" {
		t.Errorf("SSDP host OS = %q, want Linux", ssdpHost.OS)
	}
}
