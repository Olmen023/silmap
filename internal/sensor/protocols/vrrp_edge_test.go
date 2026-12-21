package protocols

import (
	"net"
	"reflect"
	"testing"

	"silmap/internal/sensor"
)

// TestVRRPEdgeVirtualIPs checks the filtering of virtual IPs: an
// advertisement with only 0.0.0.0 yields none and is dropped; when a valid VIP
// follows it, 0.0.0.0 is not added to Routers nor used as the Summary VIP.
func TestVRRPEdgeVirtualIPs(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x31} // not virtual: SrcIP is the real IP
	real, zero, vip := net.IP{192, 0, 2, 2}, net.IP{0, 0, 0, 0}, net.IP{192, 0, 2, 1}

	if ev, ok := (VRRP{}).Parse(sensor.Frame{Iface: "eth0", Data: l2VRRPn(t, mac, real, zero)}); ok {
		t.Errorf("advertisement with only 0.0.0.0 was accepted: %+v", ev)
	}

	ev, ok := (VRRP{}).Parse(sensor.Frame{Iface: "eth0", Data: l2VRRPn(t, mac, real, zero, vip)})
	if !ok {
		t.Fatal("advertisement with a valid VIP after 0.0.0.0 was rejected")
	}
	if want := []string{"192.0.2.1"}; !reflect.DeepEqual(ev.Routers, want) {
		t.Errorf("Routers = %v, want %v (without 0.0.0.0)", ev.Routers, want)
	}
	if want := "vrrp advertisement, vip 192.0.2.1"; ev.Summary != want {
		t.Errorf("Summary = %q, want %q", ev.Summary, want)
	}
}
