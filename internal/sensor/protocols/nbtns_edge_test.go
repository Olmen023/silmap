package protocols

import (
	"net"
	"testing"
)

// TestNBTNSEdgeMalformedAnswers fija respuestas NBT-NS con registros
// truncados o contadores incoherentes que edge_test.go no cubre. El origen es
// 10.9.0.5 (edgeUDP).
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
		{"RDATA NB de 4 bytes (RDLENGTH 4): no es propietario", nb(func(p []byte) []byte {
			p = p[:len(p)-2]
			p[len(p)-5], p[len(p)-6] = 4, 0 // RDLENGTH
			return p
		}), "", "nbt-ns response HOST1<20>"},
		{"ANCOUNT 0: no es respuesta positiva", nb(func(p []byte) []byte { p[7] = 0; return p }),
			"", "nbt-ns response HOST1<20>"},
		{"NBSTAT: entrada en baja (DRG) se salta", stat(same, edgeNBStatEntry("HOST3", 0x00, 0x1000)),
			"", "nbt-ns response *<00>"},
		{"NBSTAT: NUM_NAMES mayor que los datos", stat(func(p []byte) []byte { p[len(p)-19] = 200; return p },
			edgeNBStatEntry("WORKGRP", 0x00, 0x8000)), "", "nbt-ns response *<00>"},
		{"NBSTAT sin RDATA", edgeNBNSAnswer("*", 0x00, 0x0021), "", "nbt-ns response *<00>"},
		{"NBSTAT con entrada de 17 bytes", stat(func(p []byte) []byte {
			p = p[:len(p)-1]
			p[len(p)-19] = 18 // RDLENGTH: contador + 17 bytes
			return p
		}, edgeNBStatEntry("HOST5", 0x00, 0x0400)), "", "nbt-ns response *<00>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, ok := edgeParse(NBTNS{}, edgeUDP(t, 137, 137, c.payload))
			if !ok {
				t.Fatal("no se parseo")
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
