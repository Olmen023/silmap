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
)

// ipv6Frame serializes an Ethernet/IPv6 frame from src (with the given MAC)
// carrying the payload.
func ipv6Frame(t *testing.T, mac, src string, nh layers.IPProtocol, hop uint8, payload []byte) []byte {
	t.Helper()
	srcMAC, _ := net.ParseMAC(mac)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, EthernetType: layers.EthernetTypeIPv6},
		&layers.IPv6{Version: 6, NextHeader: nh, HopLimit: hop, SrcIP: net.ParseIP(src), DstIP: net.ParseIP("ff02::1")},
		gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// writeNDPPcap writes a two-frame capture: a Neighbor Advertisement (Override
// set, TLLA equal to the Ethernet source) from 2001:db8::2 for itself, and a
// DHCPv6 Solicit (UDP 546 to 547) from 2001:db8::3 whose Client FQDN is
// "pc1.corp.example".
func writeNDPPcap(t *testing.T) string {
	t.Helper()
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	na := []byte{136, 0, 0, 0, 0x20, 0, 0, 0}
	na = append(na, net.ParseIP("2001:db8::2").To16()...)
	na = append(na, 2, 1)
	na = append(na, srcMAC...)
	fqdn := []byte{0, 3, 'p', 'c', '1', 4, 'c', 'o', 'r', 'p', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}
	msg := append([]byte{1, 0x12, 0x34, 0x56, 0, 39, 0, byte(len(fqdn))}, fqdn...) // Solicit, option 39
	udp := append([]byte{0x02, 0x22, 0x02, 0x23, 0, byte(8 + len(msg)), 0, 0}, msg...)
	return writeFramePcap(t,
		ipv6Frame(t, "02:00:00:00:00:02", "2001:db8::2", layers.IPProtocolICMPv6, 255, na),
		ipv6Frame(t, "02:00:00:00:00:03", "2001:db8::3", layers.IPProtocolUDP, 64, udp))
}

// writeFramePcap writes an Ethernet capture of the frames and returns its path.
func writeFramePcap(t *testing.T, frames ...[]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cap.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for _, frame := range frames {
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// TestNDPParserOnlyWithIPv6LinkLocal: the IPv6 parsers (NDP and DHCPv6) are
// registered only when the ROE opts in with ipv6_link_local. The senders'
// addresses are in scope either way (in_scope_cidrs holds 2001:db8::/32), so
// without the field only the missing registration explains the absence of an
// event.
func TestNDPParserOnlyWithIPv6LinkLocal(t *testing.T) {
	const base = `"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24","2001:db8::/32"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"`
	pcap := writeNDPPcap(t)
	for _, c := range []struct {
		name, roe string
		want      bool
	}{
		{"field off", `{` + base + `}`, false},
		{"field on", `{` + base + `,"ipv6_link_local":true}`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			outFile := filepath.Join(t.TempDir(), "out.json")
			var err error
			stderr := captureStderr(t, func() {
				err = run(options{roePath: writeROEContent(t, c.roe), pcapPath: pcap, iface: "eth0",
					format: "json", outFile: outFile, outDir: t.TempDir()})
			})
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			b, rerr := os.ReadFile(outFile)
			if rerr != nil {
				t.Fatal(rerr)
			}
			var inv struct {
				Meta struct {
					IPv6LinkLocal *bool `json:"ipv6_link_local"`
				} `json:"meta"`
				Hosts []struct {
					IP        string   `json:"ip"`
					Hostnames []string `json:"hostnames"`
					Sources   []string `json:"sources"`
				} `json:"hosts"`
			}
			if err := json.Unmarshal(b, &inv); err != nil {
				t.Fatalf("output is not valid JSON: %v\n%s", err, b)
			}
			// The report records the ROE's scope, false included.
			if m := inv.Meta.IPv6LinkLocal; m == nil || *m != c.want {
				t.Errorf("meta.ipv6_link_local = %v, want %v", m, c.want)
			}
			sawNDP, sawDHCPv6 := strings.Contains(stderr, "ndp:1"), strings.Contains(stderr, "dhcpv6:1")
			var sawHost2, sawHost3 bool
			for _, h := range inv.Hosts {
				switch h.IP {
				case "2001:db8::2":
					sawHost2 = true
					if len(h.Sources) != 1 || h.Sources[0] != "ndp" {
						t.Errorf("host 2001:db8::2 sources = %v, want [ndp]", h.Sources)
					}
				case "2001:db8::3":
					sawHost3 = true
					if len(h.Sources) != 1 || h.Sources[0] != "dhcpv6" || len(h.Hostnames) != 1 || h.Hostnames[0] != "pc1.corp.example" {
						t.Errorf("host 2001:db8::3 = %+v, want source dhcpv6 and hostname pc1.corp.example", h)
					}
				}
			}
			if sawNDP != c.want || sawHost2 != c.want || sawDHCPv6 != c.want || sawHost3 != c.want {
				t.Errorf("ndp %v host ::2 %v dhcpv6 %v host ::3 %v; want all %v\nstderr: %s\nhosts: %+v",
					sawNDP, sawHost2, sawDHCPv6, sawHost3, c.want, stderr, inv.Hosts)
			}
		})
	}
}
