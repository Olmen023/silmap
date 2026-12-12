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
	"silmap/internal/model"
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

// lldpTLV encodes one LLDP TLV: a 7-bit type and 9-bit length, then the value.
func lldpTLV(typ byte, val []byte) []byte {
	n := len(val)
	out := []byte{(typ << 1) | byte(n>>8&0x01), byte(n & 0xff)}
	return append(out, val...)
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

	// ARP who-has for 10.0.0.42, which never replies → a silent host. The sender
	// is the existing in-scope host, so it adds no new host.
	arpReqFrame := serialize(t,
		&layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPRequest, SourceHwAddress: []byte(mac), SourceProtAddress: net.IP{10, 0, 0, 5}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 42}.To4()},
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
	// Linux. Exercises the SSDP parser end-to-end; the SERVER header gives the
	// OS (SSDP's own TTL is protocol-fixed and not an OS signal).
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

	// LLDP from an in-scope core switch advertising its system name, a
	// bridge+router capability and an IPv4 management address (10.0.0.3).
	// Exercises the L2 LLDP parser end-to-end, including the role projection.
	swMAC, _ := net.ParseMAC("aa:bb:cc:00:00:03")
	var lldpPayload []byte
	for _, tlv := range [][]byte{
		lldpTLV(1, append([]byte{4}, swMAC...)),                             // chassis ID = MAC
		lldpTLV(2, append([]byte{3}, swMAC...)),                             // port ID = MAC
		lldpTLV(3, []byte{0x00, 0x78}),                                      // TTL 120s
		lldpTLV(5, []byte("core-sw")),                                       // system name
		lldpTLV(7, []byte{0x00, 0x14, 0x00, 0x14}),                          // bridge+router caps
		lldpTLV(8, []byte{0x05, 0x01, 10, 0, 0, 3, 0x02, 0, 0, 0, 1, 0x00}), // mgmt 10.0.0.3
		lldpTLV(0, nil), // end
	} {
		lldpPayload = append(lldpPayload, tlv...)
	}
	lldpFrame := serialize(t,
		&layers.Ethernet{SrcMAC: swMAC, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, EthernetType: layers.EthernetTypeLinkLayerDiscovery},
		gopacket.Payload(lldpPayload),
	)

	// HSRP Hello from the active router (real IP 10.0.0.2) announcing the
	// virtual gateway 10.0.0.1. Exercises the HSRP parser and the virtual-IP →
	// gateway infrastructure-fact path end-to-end.
	rtrMAC, _ := net.ParseMAC("00:00:0c:07:ac:0a")
	hsrpIP := &layers.IPv4{Version: 4, TTL: 1, SrcIP: net.IP{10, 0, 0, 2}, DstIP: net.IP{224, 0, 0, 2}, Protocol: layers.IPProtocolUDP}
	hsrpUDP := &layers.UDP{SrcPort: 1985, DstPort: 1985}
	_ = hsrpUDP.SetNetworkLayerForChecksum(hsrpIP)
	hsrpPDU := append([]byte{0x00, 0x00, 0x10, 0x03, 0x0a, 0x78, 0x0a, 0x00}, []byte("cisco\x00\x00\x00")...)
	hsrpPDU = append(hsrpPDU, 10, 0, 0, 1) // virtual IP
	hsrpFrame := serialize(t,
		&layers.Ethernet{SrcMAC: rtrMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02}, EthernetType: layers.EthernetTypeIPv4},
		hsrpIP, hsrpUDP, gopacket.Payload(hsrpPDU),
	)

	// STP configuration BPDU from a switch, naming itself the root bridge. It
	// carries no IP, so it adds a MAC-only network-device host and an stp-root
	// fact — exercising both paths end-to-end.
	swRootMAC, _ := net.ParseMAC("aa:bb:cc:00:00:04")
	bpdu := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00}
	bpdu = append(bpdu, swRootMAC...)                            // root bridge MAC
	bpdu = append(bpdu, 0, 0, 0, 0, 0x80, 0x00)                  // cost + bridge priority
	bpdu = append(bpdu, swRootMAC...)                            // bridge MAC (= root)
	bpdu = append(bpdu, 0x80, 0x01, 0, 0, 0, 0x14, 0, 2, 0, 0xf) // port id + timers
	stpFrame := serialize(t,
		&layers.Ethernet{SrcMAC: swRootMAC, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}, EthernetType: layers.EthernetTypeLLC},
		gopacket.Payload(append([]byte{0x42, 0x42, 0x03}, bpdu...)),
	)

	// An out-of-scope ARP that must be dropped.
	badMAC, _ := net.ParseMAC("de:ad:be:ef:00:99")
	badFrame := serialize(t,
		&layers.Ethernet{SrcMAC: badMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(badMAC), SourceProtAddress: net.IP{192, 168, 1, 9}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{192, 168, 1, 1}.To4()},
	)

	pcap := writePcap(t, arpFrame, arpReqFrame, mdnsFrame, ssdpFrame, lldpFrame, hsrpFrame, stpFrame, badFrame)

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
		protocols.WSD{}, protocols.LLDP{}, protocols.CDP{}, protocols.HSRP{}, protocols.STP{},
	)

	go func() { _ = s.Run(context.Background()) }()
	corr := core.New(st)
	if err := corr.Consume(s.Events()); err != nil {
		t.Fatal(err)
	}

	hosts := st.Hosts()
	if len(hosts) != 5 {
		t.Fatalf("got %d hosts, want 5 (out-of-scope dropped, same MAC merged): %+v", len(hosts), hosts)
	}
	byIP := func(ip string) model.Host {
		for _, h := range hosts {
			if h.IP == ip {
				return h
			}
		}
		t.Fatalf("host %s not found in %+v", ip, hosts)
		return model.Host{}
	}

	byMAC := func(mac string) model.Host {
		for _, h := range hosts {
			if h.MAC == mac {
				return h
			}
		}
		t.Fatalf("host %s not found in %+v", mac, hosts)
		return model.Host{}
	}

	// The LLDP switch: its management address is NOT the sending port's IP (a
	// switch sends LLDP from each port's MAC), so the host is MAC-only and the
	// address is kept as a "mgmt-ip" fact naming the device.
	sw := byMAC("aa:bb:cc:00:00:03")
	if sw.IP != "" {
		t.Errorf("switch IP = %q, want empty (the LLDP management IP is not the port's)", sw.IP)
	}
	mgmt := false
	for _, f := range st.NetFacts() {
		if f.Kind == "mgmt-ip" && f.Value == "10.0.0.3 (core-sw)" {
			mgmt = true
		}
	}
	if !mgmt {
		t.Errorf("LLDP management IP missing from net facts: %+v", st.NetFacts())
	}
	if len(sw.Hostnames) != 1 || sw.Hostnames[0] != "core-sw" {
		t.Errorf("switch hostnames = %v, want [core-sw]", sw.Hostnames)
	}
	if sw.Role != "network-device" {
		t.Errorf("switch role = %q, want network-device", sw.Role)
	}
	if len(sw.Sources) != 1 || sw.Sources[0] != "lldp" {
		t.Errorf("switch sources = %v, want [lldp]", sw.Sources)
	}

	h := byIP("10.0.0.5") // arp + mdns
	if len(h.Hostnames) != 1 || h.Hostnames[0] != "host.local" {
		t.Errorf("hostnames = %v, want [host.local]", h.Hostnames)
	}
	if len(h.Sources) != 2 { // arp + mdns
		t.Errorf("sources = %v, want arp+mdns", h.Sources)
	}

	ssdpHost := byIP("10.0.0.90")
	if len(ssdpHost.Services) != 1 || ssdpHost.Services[0] != "dlna-mediaserver" {
		t.Errorf("SSDP host services = %v, want [dlna-mediaserver]", ssdpHost.Services)
	}
	if len(ssdpHost.Sources) != 1 || ssdpHost.Sources[0] != "ssdp" {
		t.Errorf("SSDP host sources = %v, want [ssdp]", ssdpHost.Sources)
	}

	// The HSRP hello came from the group's virtual MAC, so it is attributed to
	// the virtual gateway IP (10.0.0.1), not the router's real IP (10.0.0.2).
	rtr := byIP("10.0.0.1")
	if rtr.MAC != "00:00:0c:07:ac:0a" {
		t.Errorf("router MAC = %q, want the HSRP virtual MAC", rtr.MAC)
	}
	if c := st.Conflicts(); len(c) != 0 {
		t.Errorf("conflicts = %+v, want none", c)
	}
	if rtr.Role != "network-device" || len(rtr.Sources) != 1 || rtr.Sources[0] != "hsrp" {
		t.Errorf("router = {role:%q sources:%v}, want network-device / [hsrp]", rtr.Role, rtr.Sources)
	}
	gw := false
	for _, f := range st.NetFacts() {
		if f.Kind == "gateway" && f.Value == "10.0.0.1" {
			gw = true
		}
	}
	if !gw {
		t.Errorf("HSRP virtual IP 10.0.0.1 missing from net facts: %+v", st.NetFacts())
	}
	// The STP BPDU recorded the root bridge as a fact.
	stpRoot := false
	for _, f := range st.NetFacts() {
		if f.Kind == "stp-root" && f.Value == "aa:bb:cc:00:00:04 (priority 32768)" {
			stpRoot = true
		}
	}
	if !stpRoot {
		t.Errorf("STP root bridge missing from net facts: %+v", st.NetFacts())
	}
	// 10.0.0.42 was ARP-requested but never announced → recorded as wanted.
	if wi := st.WantedIPs(); len(wi) != 1 || wi[0] != "10.0.0.42" {
		t.Errorf("wanted IPs = %v, want [10.0.0.42] (the silent host)", wi)
	}
	// The OS comes from the SSDP SERVER header ("Linux/3.14").
	if ssdpHost.OS != "Linux" {
		t.Errorf("SSDP host OS = %q, want Linux", ssdpHost.OS)
	}
}
