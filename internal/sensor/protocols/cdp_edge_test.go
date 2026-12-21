package protocols

import (
	"testing"
)

// TestCDPAddressTLVEdgeCases fija como se tratan los TLV de direccion mal
// formados: el dispositivo se conserva por MAC y nombre, y MgmtIP queda vacio
// salvo que haya una entrada IPv4 genuina (NLPID 0xcc, 4 bytes) completa.
func TestCDPAddressTLVEdgeCases(t *testing.T) {
	ipv4 := []byte{0x01, 0x01, 0xcc, 0x00, 0x04, 192, 0, 2, 10}
	cases := []struct {
		name   string
		addr   []byte
		wantIP string
	}{
		{"valor de 3 bytes (< campo de cuenta)", []byte{0, 0, 0}, ""},
		{"cuenta 1 sin entradas", []byte{0, 0, 0, 1}, ""},
		{"cuenta 0", append([]byte{0, 0, 0, 0}, ipv4...), ""},
		{"cuenta enorme con una sola entrada valida", append([]byte{0xff, 0xff, 0xff, 0xff}, ipv4...), "192.0.2.10"},
		{"longitud de protocolo mayor que el resto", []byte{0, 0, 0, 1, 0x01, 0x40, 0xcc, 0x00, 0x04, 192, 0, 2, 10}, ""},
		{"longitud de direccion mayor que el resto", []byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x10, 192, 0, 2, 10}, ""},
		{"longitud de direccion 3 (no IPv4)", []byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x03, 192, 0, 2}, ""},
		{"NLPID distinto de 0xcc (p. ej. 0xaa)", []byte{0, 0, 0, 1, 0x01, 0x01, 0xaa, 0x00, 0x04, 192, 0, 2, 10}, ""},
		{"tipo de protocolo 802.2 (2) no cuenta como IPv4", []byte{0, 0, 0, 1, 0x02, 0x01, 0xcc, 0x00, 0x04, 192, 0, 2, 10}, ""},
		{"segunda entrada valida tras una no IPv4",
			[]byte{0, 0, 0, 2, 0x01, 0x01, 0xaa, 0x00, 0x04, 203, 0, 113, 4, 0x01, 0x01, 0xcc, 0x00, 0x04, 198, 51, 100, 4}, "198.51.100.4"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := cdpUnspecifiedEvent(t, c.addr)
			if ev.MgmtIP != c.wantIP {
				t.Errorf("MgmtIP = %q, want %q", ev.MgmtIP, c.wantIP)
			}
			if ev.SrcMAC != "02:00:00:00:0c:01" || ev.Hostname != "switch01" || ev.SrcIP != "" {
				t.Errorf("SrcMAC / Hostname / SrcIP = %q / %q / %q", ev.SrcMAC, ev.Hostname, ev.SrcIP)
			}
		})
	}
}
