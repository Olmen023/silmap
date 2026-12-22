package protocols

import (
	"net"
	"testing"
)

// TestNBTNSEdgeMalformedAnswers checks NBT-NS responses with truncated
// records or inconsistent counters that edge_test.go does not cover. The
// source is 10.9.0.5 (edgeUDP).
func TestNBTNSEdgeMalformedAnswers(t *testing.T) {
	self := net.IP{10, 9, 0, 5}
	nb := func(mut func(p []byte) []byte) []byte {
		return mut(edgeNBNSAnswer("HOST1", 0x20, 0x0020, self))
	}
	stat := func(mut func(p []byte) []byte, entries ...[]byte) []byte {
		return mut(edgeNBStat("*", entries...))
	}
	same := func(p []byte) []byte { return p }
	cases := []struct {
		name        string
		payload     []byte
		wantHost    string
		wantSummary string
	}{
		{"NB RDATA of 4 bytes (RDLENGTH 4): not an owner", nb(func(p []byte) []byte {
			p = p[:len(p)-2]
			p[len(p)-5], p[len(p)-6] = 4, 0 // RDLENGTH
			return p
		}), "", "nbt-ns response HOST1<20>"},
		{"ANCOUNT 0: not a positive response", nb(func(p []byte) []byte { p[7] = 0; return p }),
			"", "nbt-ns response HOST1<20>"},
		{"NBSTAT: deregistering entry (DRG) is skipped", stat(same, edgeNBStatEntry("HOST3", 0x00, 0x1000)),
			"", "nbt-ns response *<00>"},
		{"NBSTAT: NUM_NAMES larger than the data", stat(func(p []byte) []byte { p[len(p)-19] = 200; return p },
			edgeNBStatEntry("WORKGRP", 0x00, 0x8000)), "", "nbt-ns response *<00>"},
		{"NBSTAT without RDATA", edgeNBNSAnswer("*", 0x00, 0x0021), "", "nbt-ns response *<00>"},
		{"NBSTAT with a 17-byte entry", stat(func(p []byte) []byte {
			p = p[:len(p)-1]
			p[len(p)-19] = 18 // RDLENGTH: counter + 17 bytes
			return p
		}, edgeNBStatEntry("HOST5", 0x00, 0x0400)), "", "nbt-ns response *<00>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, c.payload))
			if !ok {
				t.Fatal("not parsed")
			}
			if ev.Hostname != c.wantHost || ev.Summary != c.wantSummary {
				t.Errorf("Hostname / Summary = %q / %q, want %q / %q", ev.Hostname, ev.Summary, c.wantHost, c.wantSummary)
			}
			if ev.SrcIP != "10.9.0.5" {
				t.Errorf("SrcIP = %q", ev.SrcIP)
			}
		})
	}
}
