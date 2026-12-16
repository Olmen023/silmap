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

// writeNDPPcap writes a one-frame capture: a Neighbor Advertisement (Override
// set, TLLA equal to the Ethernet source) from 2001:db8::2 for itself.
func writeNDPPcap(t *testing.T) string {
	t.Helper()
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	na := []byte{136, 0, 0, 0, 0x20, 0, 0, 0}
	na = append(na, net.ParseIP("2001:db8::2").To16()...)
	na = append(na, 2, 1)
	na = append(na, srcMAC...)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, EthernetType: layers.EthernetTypeIPv6},
		&layers.IPv6{Version: 6, NextHeader: layers.IPProtocolICMPv6, HopLimit: 255, SrcIP: net.ParseIP("2001:db8::2"), DstIP: net.ParseIP("ff02::1")},
		gopacket.Payload(na)); err != nil {
		t.Fatal(err)
	}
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
	frame := buf.Bytes()
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestNDPParserOnlyWithIPv6LinkLocal: the NDP parser is registered only when
// the ROE opts in with ipv6_link_local. The sender's address is in scope either
// way (in_scope_cidrs holds 2001:db8::/32), so without the field only the
// missing registration explains the absence of an event.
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
					IP      string   `json:"ip"`
					Sources []string `json:"sources"`
				} `json:"hosts"`
			}
			if err := json.Unmarshal(b, &inv); err != nil {
				t.Fatalf("output is not valid JSON: %v\n%s", err, b)
			}
			// The report records the ROE's scope, false included.
			if m := inv.Meta.IPv6LinkLocal; m == nil || *m != c.want {
				t.Errorf("meta.ipv6_link_local = %v, want %v", m, c.want)
			}
			sawProto := strings.Contains(stderr, "ndp:1")
			var sawHost bool
			for _, h := range inv.Hosts {
				if h.IP == "2001:db8::2" {
					sawHost = true
					if len(h.Sources) != 1 || h.Sources[0] != "ndp" {
						t.Errorf("host 2001:db8::2 sources = %v, want [ndp]", h.Sources)
					}
				}
			}
			if sawProto != c.want || sawHost != c.want {
				t.Errorf("ndp in the protocol breakdown = %v, host 2001:db8::2 in the report = %v; want both %v\nstderr: %s\nhosts: %+v",
					sawProto, sawHost, c.want, stderr, inv.Hosts)
			}
		})
	}
}
