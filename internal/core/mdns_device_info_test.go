package core

import (
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// The weak Apple hint of an mDNS service (only apple-companion and device-info
// give one) yields to the announced model: Samba's default "MacSamba" is never
// Apple (on any service), a model OSFromDevice recognises (Mac, HomePod) is
// judged by it, and an unrecognised model (Xserve1,1) keeps the device-info hint.
func TestCorrelatorMDNSServiceHintVsModel(t *testing.T) {
	cases := []struct {
		service, device string
		apple           bool
	}{
		{"device-info", "MacSamba", false},
		{"apple-companion", "MacSamba", false},
		{"afp", "", false},
		{"airplay", "", false},
		{"device-info", "AudioAccessory5,1", true},
		{"device-info", "MacBookPro18,3", true},
		{"device-info", "Xserve1,1", true},
	}
	for i, c := range cases {
		st := store.NewMemory()
		ip := "192.0.2." + string(rune('1'+i)) + "0"
		ch := make(chan model.Event, 1)
		ch <- model.Event{Protocol: model.ProtoMDNS, Iface: "eth0", SrcIP: ip, SrcMAC: "02:00:5e:00:53:6" + string(rune('1'+i)),
			Service: c.service, Device: c.device, Timestamp: time.Now()}
		close(ch)
		if err := New(st).Consume(ch); err != nil {
			t.Fatal(err)
		}
		h := findHost(st.Hosts(), ip)
		if h == nil {
			t.Fatalf("host %s not found", ip)
		}
		if got := h.OS == "Apple"; got != c.apple {
			t.Errorf("%s/%s: OS = %q (signals %v), Apple = %v, want %v", c.service, c.device, h.OS, h.OSSignals, got, c.apple)
		}
		if c.device == "Xserve1,1" {
			found := false
			for _, s := range h.OSSignals {
				if s == "mdns:device-info" {
					found = true
				}
			}
			if !found {
				t.Errorf("Xserve1,1: signals %v lack mdns:device-info (hint must come from the service)", h.OSSignals)
			}
		}
	}
}
