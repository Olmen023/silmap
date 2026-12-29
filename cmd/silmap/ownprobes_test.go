package main

import (
	"errors"
	"net"
	"testing"

	"silmap/internal/activescan"
	"silmap/internal/model"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
)

// probeFrame is an ARP request "who-has 10.0.0.42, tell 10.0.0.9" from
// 02:00:00:00:00:aa, as the active sweep builds it.
func probeFrame(t *testing.T) sensor.Frame {
	t.Helper()
	data, err := activescan.BuildARPRequest(net.HardwareAddr{2, 0, 0, 0, 0, 0xaa},
		net.IPv4(10, 0, 0, 9), net.IPv4(10, 0, 0, 42))
	if err != nil {
		t.Fatal(err)
	}
	return sensor.Frame{Iface: "eth0", Data: data}
}

// parseProbe runs probeFrame through p and fails unless it yields an event
// with the probe's sender.
func parseProbe(t *testing.T, p sensor.Parser) *model.Event {
	t.Helper()
	ev, ok := p.Parse(probeFrame(t))
	if !ok || ev == nil {
		t.Fatalf("Parse(probe) = %+v, %v; want an event", ev, ok)
	}
	if ev.SrcMAC != "02:00:00:00:00:aa" || ev.SrcIP != "10.0.0.9" {
		t.Errorf("event SrcMAC/SrcIP = %q/%q, want 02:00:00:00:00:aa/10.0.0.9", ev.SrcMAC, ev.SrcIP)
	}
	return ev
}

// TestOwnProbeKeptWithoutWantedIP: a request whose sender is the sweeping
// interface (MAC and IP) is still an event for the sensor as a host, but the
// address it asks for is taken off.
func TestOwnProbeKeptWithoutWantedIP(t *testing.T) {
	p := markOwnProbes([]sensor.Parser{protocols.ARP{}}, "02:00:00:00:00:aa", "10.0.0.9")[0]
	if ev := parseProbe(t, p); ev.WantedIP != "" {
		t.Errorf("WantedIP = %q, want empty", ev.WantedIP)
	}
}

// TestOwnMACOtherIPKeepsWantedIP: a request from the sweeping MAC but another
// sender IP is not one of the sweep's probes; its wanted address is kept.
func TestOwnMACOtherIPKeepsWantedIP(t *testing.T) {
	p := markOwnProbes([]sensor.Parser{protocols.ARP{}}, "02:00:00:00:00:aa", "10.0.0.8")[0]
	if ev := parseProbe(t, p); ev.WantedIP != "10.0.0.42" {
		t.Errorf("WantedIP = %q, want 10.0.0.42", ev.WantedIP)
	}
}

// TestOtherHostARPKept: the same request from another host's MAC is an
// observation, with its sender and the address it asks for.
func TestOtherHostARPKept(t *testing.T) {
	p := markOwnProbes([]sensor.Parser{protocols.ARP{}}, "02:00:00:00:00:bb", "10.0.0.9")[0]
	if ev := parseProbe(t, p); ev.WantedIP != "10.0.0.42" {
		t.Errorf("WantedIP = %q, want 10.0.0.42", ev.WantedIP)
	}
}

// TestOnlyARPWrapped: only the ARP parser is wrapped; the others are kept as
// they are and the slice keeps its length and order.
func TestOnlyARPWrapped(t *testing.T) {
	out := markOwnProbes([]sensor.Parser{protocols.ARP{}, protocols.LLDP{}}, "02:00:00:00:00:aa", "10.0.0.9")
	if len(out) != 2 {
		t.Fatalf("len = %d, want 2", len(out))
	}
	if _, ok := out[0].(ownProbes); !ok {
		t.Errorf("out[0] is %T, want ownProbes", out[0])
	}
	if out[0].Protocol() != model.ProtoARP {
		t.Errorf("out[0].Protocol() = %q, want %q", out[0].Protocol(), model.ProtoARP)
	}
	if _, ok := out[1].(protocols.LLDP); !ok {
		t.Errorf("out[1] is %T, want protocols.LLDP unwrapped", out[1])
	}
}

// seamLocalIface replaces localIface for the test with one returning mac, ip
// and err, restoring it on cleanup.
func seamLocalIface(t *testing.T, mac net.HardwareAddr, ip net.IP, err error) {
	t.Helper()
	old := localIface
	localIface = func(string) (net.HardwareAddr, net.IP, error) { return mac, ip, err }
	t.Cleanup(func() { localIface = old })
}

// TestSweepParsers: the ARP parser is wrapped only for a live sweep whose
// interface has a usable MAC and IPv4 address.
func TestSweepParsers(t *testing.T) {
	aa := net.HardwareAddr{2, 0, 0, 0, 0, 0xaa}
	in := []sensor.Parser{protocols.ARP{}, protocols.LLDP{}}

	t.Run("sweep", func(t *testing.T) {
		seamLocalIface(t, aa, net.IPv4(10, 0, 0, 9), nil)
		out := sweepParsers(options{activeARP: true, live: "eth0"}, in)
		if _, ok := out[0].(ownProbes); !ok {
			t.Fatalf("out[0] is %T, want ownProbes", out[0])
		}
		if ev := parseProbe(t, out[0]); ev.WantedIP != "" {
			t.Errorf("WantedIP = %q, want empty", ev.WantedIP)
		}
	})
	t.Run("no sweep", func(t *testing.T) {
		seamLocalIface(t, aa, net.IPv4(10, 0, 0, 9), nil)
		out := sweepParsers(options{live: "eth0"}, in)
		if _, ok := out[0].(protocols.ARP); !ok {
			t.Errorf("out[0] is %T, want protocols.ARP unwrapped", out[0])
		}
	})
	t.Run("lookup error", func(t *testing.T) {
		seamLocalIface(t, nil, nil, errors.New("no such interface"))
		out := sweepParsers(options{activeARP: true, live: "eth0"}, in)
		if _, ok := out[0].(protocols.ARP); !ok {
			t.Errorf("out[0] is %T, want protocols.ARP unwrapped", out[0])
		}
	})
}

// TestForgedOwnProbeKeepsWantedIP: a request with the sweeping interface's MAC
// and IP inside, in a frame from another MAC, is somebody else's; taking it for
// an own probe would hide that host's scan.
func TestForgedOwnProbeKeepsWantedIP(t *testing.T) {
	p := markOwnProbes([]sensor.Parser{protocols.ARP{}}, "02:00:00:00:00:aa", "10.0.0.9")[0]
	f := probeFrame(t)
	f.Data = append([]byte(nil), f.Data...)
	copy(f.Data[6:12], []byte{0x02, 0, 0, 0, 0, 0x66}) // the frame's source
	if ev, ok := p.Parse(f); !ok || ev.WantedIP != "10.0.0.42" {
		t.Errorf("Parse = %+v, %v; want the who-has kept", ev, ok)
	}
}
