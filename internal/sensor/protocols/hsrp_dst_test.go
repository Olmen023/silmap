package protocols

import (
	"net"
	"testing"

	"silmap/internal/sensor"
)

// TestHSRPOnlyToAllRoutersGroup: HSRPv1 is sent to UDP 1985 of 224.0.0.2
// (RFC 2281 section 5). A TFTP data block that merely leaves from the
// ephemeral port 1985, or a unicast/broadcast datagram to port 1985, must not
// be read as an HSRP hello (that would promote the sender to network-device
// and invent a gateway from payload bytes).
func TestHSRPOnlyToAllRoutersGroup(t *testing.T) {
	src := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x50}
	peer := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x09}
	group := net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02}
	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	hello := []byte{0x00, 0x00, 0x10, 0x03, 0x0a, 0x78, 0x0a, 0x00}
	hello = append(hello, []byte("cisco\x00\x00\x00")...)
	hello = append(hello, 10, 0, 0, 1) // virtual IP 10.0.0.1

	// TFTP DATA, block 1: bytes 16..19 would read as "VIP" 10.0.0.77.
	tftp := []byte{0x00, 0x03, 0x00, 0x01}
	tftp = append(tftp, []byte("ABCDEFGHIJKL")...)
	tftp = append(tftp, 0x0a, 0x00, 0x00, 0x4d)

	cases := []struct {
		name         string
		srcMAC       net.HardwareAddr
		dstMAC       net.HardwareAddr
		srcIP, dstIP net.IP
		ttl          uint8
		sport, dport int
		payload      []byte
		want         bool
	}{
		{"hello", src, group, net.IP{10, 0, 0, 2}, net.IP{224, 0, 0, 2}, 1, 1985, 1985, hello, true},
		{"hello other source port", src, group, net.IP{10, 0, 0, 2}, net.IP{224, 0, 0, 2}, 1, 49152, 1985, hello, true},
		{"tftp from 1985", src, peer, net.IP{10, 0, 0, 50}, net.IP{10, 0, 0, 9}, 64, 1985, 49152, tftp, false},
		{"tftp to 1985", peer, src, net.IP{10, 0, 0, 9}, net.IP{10, 0, 0, 50}, 64, 49152, 1985, tftp, false},
		{"hello unicast", src, peer, net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 9}, 1, 1985, 1985, hello, false},
		{"hello broadcast", src, bcast, net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 255}, 1, 1985, 1985, hello, false},
		{"group wrong dport", src, group, net.IP{10, 0, 0, 2}, net.IP{224, 0, 0, 2}, 1, 1985, 2000, hello, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := udpSeed(t, c.srcMAC, c.dstMAC, c.srcIP, c.dstIP, c.ttl, c.sport, c.dport, c.payload)
			ev, ok := HSRP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
			if !c.want {
				if ok || ev != nil {
					t.Fatalf("Parse = (%+v, %v), want (nil, false)", ev, ok)
				}
				return
			}
			if !ok || ev == nil {
				t.Fatal("HSRP hello to 224.0.0.2:1985 not parsed")
			}
			if ev.SrcIP != "10.0.0.2" {
				t.Errorf("SrcIP = %q, want 10.0.0.2 (burned-in MAC keeps the real IP)", ev.SrcIP)
			}
			if len(ev.Routers) != 1 || ev.Routers[0] != "10.0.0.1" {
				t.Errorf("Routers = %v, want [10.0.0.1]", ev.Routers)
			}
			if ev.Role != "network-device" {
				t.Errorf("Role = %q, want network-device", ev.Role)
			}
			if ev.SrcMAC != "02:00:00:00:00:50" {
				t.Errorf("SrcMAC = %q, want 02:00:00:00:00:50", ev.SrcMAC)
			}
		})
	}
}
