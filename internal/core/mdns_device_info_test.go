package core

import (
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// The weak Apple hint of an mDNS service yields to the announced model: Samba's
// default "MacSamba" is never Apple (on any service), a recognised Mac model is
// judged by OSFromDevice, and an unrecognised Apple model keeps the hint.
func TestCorrelatorMDNSServiceHintVsModel(t *testing.T) {
	cases := []struct {
		service, device string
		apple           bool
	}{
		{"device-info", "MacSamba", false},
		{"afp", "MacSamba", false},
		{"device-info", "AudioAccessory5,1", true},
		{"device-info", "MacBookPro18,3", true},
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
	}
}
