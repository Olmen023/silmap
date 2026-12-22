package core

import (
	"strings"
	"testing"
	"time"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/store"
)

// TestVendorLabelsWithOUIFile: with an OUI file loaded, an FHRP virtual MAC
// still gets its FHRP label and a locally administered MAC still gets
// "locally administered", even when the file lists those prefixes. A MAC from
// a listed global prefix gets the file's name.
func TestVendorLabelsWithOUIFile(t *testing.T) {
	t.Cleanup(fingerprint.ResetOUI)
	const csv = "Registry,Assignment,Organization Name,Organization Address\n" +
		"MA-L,00005E,Example IANA Ltd,x\n" + // VRRP virtual MACs are built on it
		"MA-L,00000C,Example Switch Ltd,x\n" + // curated as Cisco, and HSRP
		"MA-L,A27F11,Example Local Ltd,x\n" + // U/L bit set: LoadOUI skips it
		"MA-L,3CFD11,Example Global Ltd,x\n"
	if n, _, err := fingerprint.LoadOUI(strings.NewReader(csv)); err != nil || n != 3 {
		t.Fatalf("LoadOUI: n=%d err=%v, want 3 entries", n, err)
	}
	st := store.NewMemory()
	c := New(st)
	now := time.Now()
	ch := make(chan model.Event, 4)
	for ip, mac := range map[string]string{
		"10.0.0.1": "00:00:5e:00:01:05",
		"10.0.0.2": "00:00:0c:07:ac:0a",
		"10.0.0.3": "a2:7f:11:22:33:44",
		"10.0.0.4": "3c:fd:11:22:33:44",
	} {
		ch <- model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: ip, SrcMAC: mac, Timestamp: now}
	}
	close(ch)
	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"10.0.0.1": "VRRP virtual, VRID 5",
		"10.0.0.2": "HSRP virtual, group 10",
		"10.0.0.3": "locally administered",
		"10.0.0.4": "Example Global Ltd",
	} {
		h := findHost(st.Hosts(), ip)
		if h == nil {
			t.Errorf("host %s missing", ip)
		} else if h.Vendor != want {
			t.Errorf("host %s vendor = %q, want %q", ip, h.Vendor, want)
		}
	}
}
