package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"
)

// mldRouterAlert is the Hop-by-Hop header every MLD message carries: a Router
// Alert option with value 0 and a PadN.
var mldRouterAlert = []byte{58, 0, 5, 2, 0, 0, 1, 0}

// writeMLDPcap writes a two-frame capture: an MLDv1 general query from fe80::1
// (router 02:00:00:00:00:01) and an MLDv2 report from fe80::2 (host
// 02:00:00:00:00:02) that joins its solicited-node group and the mDNS group.
// Both have hop limit 1 and a Router Alert.
func writeMLDPcap(t *testing.T) string {
	t.Helper()
	query := append([]byte{130, 0, 0, 0, 0x27, 0x10, 0, 0}, make([]byte, 16)...)
	group := func(g string) []byte {
		return append([]byte{4, 0, 0, 0}, net.ParseIP(g).To16()...)
	}
	report := append([]byte{143, 0, 0, 0, 0, 0, 0, 2}, group("ff02::1:ff00:2")...)
	report = append(report, group("ff02::fb")...)
	return writeFramePcap(t,
		ipv6Frame(t, "02:00:00:00:00:01", "fe80::1", layers.IPProtocolIPv6HopByHop, 1, append(append([]byte{}, mldRouterAlert...), query...)),
		ipv6Frame(t, "02:00:00:00:00:02", "fe80::2", layers.IPProtocolIPv6HopByHop, 1, append(append([]byte{}, mldRouterAlert...), report...)))
}

// TestMLDOnlyWithIPv6LinkLocal: the MLD parser is registered only when the ROE
// opts in with ipv6_link_local. fe80::/10 is in in_scope_cidrs in both runs, so
// with the field off only the missing registration explains the absence of
// an event.
func TestMLDOnlyWithIPv6LinkLocal(t *testing.T) {
	const base = `"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/24","fe80::/10"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"`
	pcap := writeMLDPcap(t)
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
				Hosts []struct {
					IP string `json:"ip"`
				} `json:"hosts"`
			}
			if err := json.Unmarshal(b, &inv); err != nil {
				t.Fatalf("output is not valid JSON: %v\n%s", err, b)
			}
			if saw := strings.Contains(stderr, "mld:2"); saw != c.want {
				t.Errorf("mld events seen = %v, want %v\nstderr: %s", saw, c.want, stderr)
			}
			if !c.want {
				if len(inv.Hosts) != 0 {
					t.Errorf("field off: hosts %+v, want none", inv.Hosts)
				}
				return
			}
			if len(inv.Hosts) != 2 {
				t.Errorf("hosts = %+v, want the querier and the listener", inv.Hosts)
			}
		})
	}
}
