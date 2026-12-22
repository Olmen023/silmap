package main

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"
)

// ripngRTE is one RIPng route table entry: prefix, route tag 0, length, metric.
func ripngRTE(prefix string, plen, metric byte) []byte {
	return append(append(net.ParseIP(prefix).To16(), 0, 0), plen, metric)
}

// writeRIPngPcap writes a one-frame capture: a RIPng response (UDP 521 to 521,
// hop limit 255) from fe80::1 advertising one prefix inside the ROE's
// 2001:db8:1::/48, a supernet of it, and two prefixes outside the scope.
func writeRIPngPcap(t *testing.T) string {
	t.Helper()
	var pdu []byte
	pdu = append(pdu, 2, 1, 0, 0) // response, version 1
	for _, e := range [][]byte{
		ripngRTE("2001:db8:1:1::", 64, 1),
		ripngRTE("2001:db8::", 32, 1), // supernet of the scope
		ripngRTE("2001:db8:2::", 64, 2),
		ripngRTE("2001:db8:3:7::", 64, 3),
	} {
		pdu = append(pdu, e...)
	}
	udp := make([]byte, 8, 8+len(pdu))
	binary.BigEndian.PutUint16(udp[0:], 521)
	binary.BigEndian.PutUint16(udp[2:], 521)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(pdu)))
	udp = append(udp, pdu...)
	return writeFramePcap(t, ipv6Frame(t, "02:00:00:00:00:01", "fe80::1", layers.IPProtocolUDP, 255, udp))
}

// TestRIPngOnlyWithIPv6LinkLocal: the RIPng parser is registered only when the
// ROE opts in with ipv6_link_local, and what it reports is filtered by the
// ROE like every route: the in-scope prefix reaches the report (JSON and
// text), the out-of-scope ones and the supernet never do, and the removals
// are counted as a number only. fe80::/10 is in in_scope_cidrs in both runs,
// so with the field off only the missing registration explains the absence
// of an event.
func TestRIPngOnlyWithIPv6LinkLocal(t *testing.T) {
	const base = `"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24","2001:db8:1::/48","fe80::/10"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"`
	pcap := writeRIPngPcap(t)
	for _, c := range []struct {
		name, roe string
		want      bool
	}{
		{"field off", `{` + base + `}`, false},
		{"field on", `{` + base + `,"ipv6_link_local":true}`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			render := func(format string) (out, stderr string) {
				outFile := filepath.Join(t.TempDir(), "out")
				var err error
				stderr = captureStderr(t, func() {
					err = run(options{roePath: writeROEContent(t, c.roe), pcapPath: pcap, iface: "eth0",
						format: format, outFile: outFile, summary: format == "text", outDir: t.TempDir()})
				})
				if err != nil {
					t.Fatalf("run %s: %v", format, err)
				}
				b, rerr := os.ReadFile(outFile)
				if rerr != nil {
					t.Fatal(rerr)
				}
				return string(b), stderr
			}
			js, stderr := render("json")
			var inv struct {
				Hosts []struct {
					IP      string   `json:"ip"`
					Role    string   `json:"role"`
					Sources []string `json:"sources"`
				} `json:"hosts"`
				Routes     []string       `json:"routes"`
				OutOfScope map[string]int `json:"out_of_scope_removed"`
			}
			if err := json.Unmarshal([]byte(js), &inv); err != nil {
				t.Fatalf("output is not valid JSON: %v\n%s", err, js)
			}
			if sawEvent := strings.Contains(stderr, "ripng:1"); sawEvent != c.want {
				t.Errorf("ripng event seen = %v, want %v\nstderr: %s", sawEvent, c.want, stderr)
			}
			if !c.want {
				if len(inv.Hosts) != 0 || len(inv.Routes) != 0 {
					t.Errorf("field off: hosts %+v routes %v, want none", inv.Hosts, inv.Routes)
				}
				return
			}
			if len(inv.Hosts) != 1 || inv.Hosts[0].IP != "fe80::1" || len(inv.Hosts[0].Sources) != 1 || inv.Hosts[0].Sources[0] != "ripng" {
				t.Errorf("hosts = %+v, want fe80::1 from ripng", inv.Hosts)
			}
			if len(inv.Routes) != 1 || inv.Routes[0] != "2001:db8:1:1::/64" {
				t.Errorf("routes = %v, want only 2001:db8:1:1::/64", inv.Routes)
			}
			// The three removed routes are a count and nothing else: no
			// out-of-scope prefix is anywhere in the report.
			if inv.OutOfScope["route"] != 3 {
				t.Errorf("out_of_scope_removed = %v, want 3 routes", inv.OutOfScope)
			}
			text, _ := render("text")
			if !strings.Contains(text, "Advertised routes (RIP/RIPng): 2001:db8:1:1::/64\n") {
				t.Errorf("text report lacks the in-scope route:\n%s", text)
			}
			// No IPsec, no authentication: the same finding as RIP without it.
			if !strings.Contains(text, "Weak routing auth (route injection risk): fe80::1 ripng/auth-none\n") {
				t.Errorf("text report lacks the weak routing auth finding:\n%s", text)
			}
			for name, out := range map[string]string{"json": js, "text": text} {
				for _, leak := range []string{"2001:db8:2:", "2001:db8:3:", "2001:db8::/32"} {
					if strings.Contains(out, leak) {
						t.Errorf("%s report mentions out-of-scope %q:\n%s", name, leak, out)
					}
				}
			}
		})
	}
}
