package protocols

import (
	"bytes"
	"testing"
)

// TestDTPEdgeTLVCap checks the cap of dtpMaxTLVs (32) TLVs per packet: the
// VTP domain in TLV 32 is read, in TLV 33 it is not (the rest is ignored).
func TestDTPEdgeTLVCap(t *testing.T) {
	filler := cdpTLV(0x0099, nil) // unknown type, 4 bytes
	domain := cdpTLV(0x0001, []byte("lab"))
	body := func(fillers int) []byte {
		return dtpBody(bytes.Repeat(filler, fillers), domain)
	}
	if ev := parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, body(31))); ev.Summary != "dtp, mode unknown, access, vtp domain lab" {
		t.Errorf("domain in TLV 32: Summary = %q", ev.Summary)
	}
	if ev := parseDTP(t, dtpFrame(t, dtpSrcMAC, 0x2004, body(32))); ev.Summary != "dtp, mode unknown, access" {
		t.Errorf("domain in TLV 33: Summary = %q, want no domain", ev.Summary)
	}
}
