package protocols

import (
	"testing"
)

// TestCDPAddressTLVEdgeCases checks how malformed address TLVs are handled:
// the device is kept by MAC and name, and MgmtIP stays empty unless there is
// a complete, genuine IPv4 entry (NLPID 0xcc, 4 bytes).
func TestCDPAddressTLVEdgeCases(t *testing.T) {
	ipv4 := []byte{0x01, 0x01, 0xcc, 0x00, 0x04, 192, 0, 2, 10}
	cases := []struct {
		name   string
		addr   []byte
		wantIP string
	}{
		{"value of 3 bytes (shorter than the count field)", []byte{0, 0, 0}, ""},
		{"count 1 with no entries", []byte{0, 0, 0, 1}, ""},
		{"count 0", append([]byte{0, 0, 0, 0}, ipv4...), ""},
		{"huge count with a single valid entry", append([]byte{0xff, 0xff, 0xff, 0xff}, ipv4...), "192.0.2.10"},
		{"protocol length larger than the rest", []byte{0, 0, 0, 1, 0x01, 0x40, 0xcc, 0x00, 0x04, 192, 0, 2, 10}, ""},
		{"address length larger than the rest", []byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x10, 192, 0, 2, 10}, ""},
		{"address length 3 (not IPv4)", []byte{0, 0, 0, 1, 0x01, 0x01, 0xcc, 0x00, 0x03, 192, 0, 2}, ""},
		{"NLPID other than 0xcc (e.g. 0xaa)", []byte{0, 0, 0, 1, 0x01, 0x01, 0xaa, 0x00, 0x04, 192, 0, 2, 10}, ""},
		{"protocol type 802.2 (2) does not count as IPv4", []byte{0, 0, 0, 1, 0x02, 0x01, 0xcc, 0x00, 0x04, 192, 0, 2, 10}, ""},
		{"valid second entry after a non-IPv4 one",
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
