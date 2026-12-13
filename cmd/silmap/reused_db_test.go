package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"silmap/internal/store"
)

// leakSerialize serializes layers into a frame, checksums included.
func leakSerialize(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func leakARP(t *testing.T, op uint16, mac string, ip, target net.IP) []byte {
	t.Helper()
	hw, _ := net.ParseMAC(mac)
	return leakSerialize(t,
		&layers.Ethernet{SrcMAC: hw, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: op, SourceHwAddress: []byte(hw), SourceProtAddress: ip.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: target.To4()})
}

func leakUDP(t *testing.T, mac string, ip net.IP, sport, dport uint16, payload gopacket.SerializableLayer) []byte {
	t.Helper()
	hw, _ := net.ParseMAC(mac)
	ipl := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: ip, DstIP: net.IP{224, 0, 0, 252}}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	_ = udp.SetNetworkLayerForChecksum(ipl)
	return leakSerialize(t,
		&layers.Ethernet{SrcMAC: hw, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4},
		ipl, udp, payload)
}

// leakLLMNR is an LLMNR query for name sent by ip.
func leakLLMNR(t *testing.T, mac string, ip net.IP, name string) []byte {
	t.Helper()
	return leakUDP(t, mac, ip, 50000, 5355, &layers.DNS{ID: 7, QDCount: 1,
		Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}})
}

// leakDHCPAck is a DHCP ACK that leases client (mac) to the host named host
// and advertises the given routers and resolvers.
func leakDHCPAck(t *testing.T, mac string, client net.IP, host string, routers, dns []net.IP, server net.IP) []byte {
	t.Helper()
	hw, _ := net.ParseMAC(mac)
	var rb, db []byte
	for _, r := range routers {
		rb = append(rb, r.To4()...)
	}
	for _, d := range dns {
		db = append(db, d.To4()...)
	}
	return leakUDP(t, "aa:bb:cc:00:00:01", server, 67, 68, &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		YourClientIP: client, ClientHWAddr: hw,
		Options: []layers.DHCPOption{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte(host)),
			layers.NewDHCPOption(layers.DHCPOptRouter, rb),
			layers.NewDHCPOption(layers.DHCPOptDNS, db),
			layers.NewDHCPOption(layers.DHCPOptDomainName, []byte("corp.example")),
			layers.NewDHCPOption(layers.DHCPOptServerID, server.To4()),
		},
	})
}

// writeWidePcap writes a synthetic capture (nothing is ever sent or opened)
// holding in-scope traffic (10.0.0.0/24) and traffic that only a wider ROE
// admits (192.168.9.0/24, 8.8.8.0/24, 172.16.0.0/16).
func writeWidePcap(t *testing.T) string {
	t.Helper()
	ip := func(s string) net.IP { return net.ParseIP(s).To4() }
	frames := [][]byte{
		leakARP(t, 2, "aa:bb:cc:00:00:05", ip("10.0.0.5"), ip("10.0.0.1")),
		// A silent host that 10.0.0.5 looks for, and one that only a wide-ROE
		// host looks for.
		leakARP(t, 1, "aa:bb:cc:00:00:05", ip("10.0.0.5"), ip("10.0.0.77")),
		leakARP(t, 1, "aa:bb:cc:00:00:99", ip("192.168.9.9"), ip("172.16.5.5")),
		// 192.168.9.9 claimed by a second MAC: an IP conflict.
		leakARP(t, 2, "aa:bb:cc:00:00:98", ip("192.168.9.9"), ip("192.168.9.1")),
		// Gateways, resolvers, hostnames.
		leakDHCPAck(t, "aa:bb:cc:00:00:30", ip("10.0.0.30"), "ws30",
			[]net.IP{ip("192.168.9.1"), ip("10.0.0.1")}, []net.IP{ip("8.8.8.8"), ip("10.0.0.2")}, ip("10.0.0.1")),
		leakDHCPAck(t, "aa:bb:cc:00:00:31", ip("10.0.0.31"), "gw-192.168.9.1",
			[]net.IP{ip("10.0.0.1")}, []net.IP{ip("10.0.0.2")}, ip("10.0.0.1")),
		// Names queried: by a wide-ROE host, and an address looked up by an
		// in-scope one next to an ordinary name.
		leakLLMNR(t, "aa:bb:cc:00:00:99", ip("192.168.9.9"), "secretsrv"),
		leakLLMNR(t, "aa:bb:cc:00:00:05", ip("10.0.0.5"), "192.168.9.9"),
		leakLLMNR(t, "aa:bb:cc:00:00:05", ip("10.0.0.5"), "fileshare"),
	}
	path := filepath.Join(t.TempDir(), "wide.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i, fr := range frames {
		ci := gopacket.CaptureInfo{Timestamp: now.Add(time.Duration(i) * time.Second), CaptureLength: len(fr), Length: len(fr)}
		if err := w.WritePacket(ci, fr); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func roeFor(t *testing.T, cidrs string) string {
	t.Helper()
	return writeROEContent(t, `{"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],`+
		`"in_scope_cidrs":[`+cidrs+`],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`)
}

// TestReusedDBNeverLeaksOutsideROE reproduces the leak of a database reused
// under a narrower ROE: it is filled under a wide one, then read again under a
// narrow one, and no report may carry anything outside the narrow ROE. The
// removals are counted, and the database itself is left untouched.
func TestReusedDBNeverLeaksOutsideROE(t *testing.T) {
	db := filepath.Join(t.TempDir(), "engagement.sqlite")
	wide := roeFor(t, `"10.0.0.0/24","192.168.9.0/24","8.8.8.0/24","172.16.0.0/16"`)
	narrow := roeFor(t, `"10.0.0.0/24"`)

	first := options{roePath: wide, pcapPath: writeWidePcap(t), iface: "eth0", format: "json",
		outFile: filepath.Join(t.TempDir(), "wide.json"), outDir: t.TempDir(), dbPath: db}
	if err := run(first); err != nil {
		t.Fatalf("wide run: %v", err)
	}
	wb, err := os.ReadFile(first.outFile)
	if err != nil {
		t.Fatal(err)
	}
	// Sanity: the wide run does see the out-of-scope data, or the test proves nothing.
	for _, s := range []string{"192.168.9.9", "192.168.9.1", "8.8.8.8", "172.16.5.5", "secretsrv"} {
		if !strings.Contains(string(wb), s) {
			t.Fatalf("wide report lacks %q:\n%s", s, wb)
		}
	}

	forbidden := []string{"192.168.9", "8.8.8", "172.16", "secretsrv", "aa:bb:cc:00:00:99", "aa:bb:cc:00:00:98"}
	for _, format := range []string{"json", "md"} {
		o := options{roePath: narrow, iface: "eth0", format: format, summary: true,
			outFile: filepath.Join(t.TempDir(), "narrow."+format), outDir: t.TempDir(), dbPath: db}
		if err := run(o); err != nil {
			t.Fatalf("narrow run (%s): %v", format, err)
		}
		b, err := os.ReadFile(o.outFile)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range forbidden {
			if strings.Contains(string(b), s) {
				t.Errorf("%s report holds %q outside the ROE:\n%s", format, s, b)
			}
		}
		if !strings.Contains(string(b), "10.0.0.5") || !strings.Contains(string(b), "10.0.0.30") {
			t.Errorf("%s report lost in-scope hosts:\n%s", format, b)
		}
		if format != "json" {
			continue
		}
		var inv struct {
			Removed map[string]int `json:"out_of_scope_removed"`
			Hosts   []struct {
				IP        string
				Hostnames []string
			}
			Gateways []string
			DNS      []string `json:"dns_servers"`
		}
		if err := json.Unmarshal(b, &inv); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"host", "wanted-ip", "gateway", "dns", "conflict", "query", "querier", "hostname"} {
			if inv.Removed[k] == 0 {
				t.Errorf("out_of_scope_removed[%q] = 0, want it counted: %v", k, inv.Removed)
			}
		}
		if len(inv.Gateways) != 1 || inv.Gateways[0] != "10.0.0.1" {
			t.Errorf("gateways = %v, want only 10.0.0.1", inv.Gateways)
		}
	}

	// Only the output was filtered: the database still holds the wide data.
	st, err := store.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	has := func(ok bool, what string) {
		t.Helper()
		if !ok {
			t.Errorf("the database lost %s", what)
		}
	}
	var host99 bool
	for _, h := range st.Hosts() {
		host99 = host99 || h.IP == "192.168.9.9"
	}
	has(host99, "host 192.168.9.9")
	var gw, dns bool
	for _, f := range st.NetFacts() {
		gw = gw || f.Kind == "gateway" && f.Value == "192.168.9.1"
		dns = dns || f.Kind == "dns" && f.Value == "8.8.8.8"
	}
	has(gw && dns, "the gateway 192.168.9.1 or the resolver 8.8.8.8")
	var wanted bool
	for _, ip := range st.WantedIPs() {
		wanted = wanted || ip == "172.16.5.5"
	}
	has(wanted, "the wanted IP 172.16.5.5")
	_, hasName := st.WantedQueriers()["secretsrv"]
	has(hasName, "the wanted name secretsrv")
	var conflict bool
	for _, c := range st.Conflicts() {
		conflict = conflict || c.IP == "192.168.9.9"
	}
	has(conflict, "the conflict on 192.168.9.9")
	if err := st.ReadErr(); err != nil {
		t.Fatal(err)
	}
}
