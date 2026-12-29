package demo

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/core"
	"silmap/internal/model"
	"silmap/internal/report"
	"silmap/internal/roe"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
	"silmap/internal/store"
)

// NetBIOS unicast routed from another in-scope subnet carries the router's MAC
// (see model.Event.Routed). These tests drive it through the whole pipeline.

var (
	routerMAC    = net.HardwareAddr{0x00, 0x14, 0x22, 0x00, 0x00, 0x01}
	neighbourMAC = net.HardwareAddr{0x00, 0x14, 0x22, 0x00, 0x00, 0x50}
	attackerMAC  = net.HardwareAddr{0x00, 0x14, 0x22, 0x00, 0x00, 0x66}
	probeMAC     = net.HardwareAddr{0x00, 0x0c, 0x29, 0x00, 0x00, 0x09}
	broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

// nbRegistration is an NBT-NS registration of name by ip, in a frame with the
// given addressing and TTL.
func nbRegistration(src, dst net.HardwareAddr, ip, dstIP net.IP, ttl uint8, name string) []byte {
	l3 := &layers.IPv4{Version: 4, TTL: ttl, SrcIP: ip, DstIP: dstIP, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 137, DstPort: 137}
	_ = udp.SetNetworkLayerForChecksum(l3)
	p := []byte{0, 1, 0x29, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0x20}
	p = append(p, encodeNB(name, 0)...)
	p = append(p, 0, 0, 0x20, 0, 1, 0xc0, 0x0c, 0, 0x20, 0, 1, 0, 4, 0x93, 0xe0, 0, 6, 0, 0)
	p = append(p, ip.To4()...)
	return serialize(&layers.Ethernet{SrcMAC: src, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4}, l3, udp, gopacket.Payload(p))
}

// routedReg is a registration forwarded to the probe by via.
func routedReg(via net.HardwareAddr, ip net.IP, name string) []byte {
	return nbRegistration(via, probeMAC, ip, net.IP{10, 0, 0, 9}, 127, name)
}

type routedSource struct{ ch chan sensor.Frame }

func (s routedSource) Frames() <-chan sensor.Frame { return s.ch }
func (s routedSource) Close() error                { return nil }

func consumeFrames(t *testing.T, st store.Store, frames [][]byte) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "roe.json")
	if err := os.WriteFile(p, []byte(`{"engagement":"E","operator":"t","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/16"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	a, err := sensor.NewAuditLog(filepath.Join(dir, "a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ch := make(chan sensor.Frame, len(frames))
	base := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	for i, f := range frames {
		ch <- sensor.Frame{Iface: "eth0", Data: f, Time: base.Add(time.Duration(i) * time.Second)}
	}
	close(ch)
	s := sensor.New(r, routedSource{ch}, a, protocols.Default(true)...)
	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background()) }()
	if err := core.New(st).Consume(s.Events()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func inventoryOf(st store.Store) report.Inventory {
	return report.BuildInventory(st.Hosts(), st.WantedQueriers(), st.WantedIPs(), st.NetFacts(), st.Conflicts(), st.Truncated())
}

// onBothBackends feeds frames to the in-memory store, to SQLite and to SQLite
// reopened, requires the three to report the same, and hands each to check.
func onBothBackends(t *testing.T, frames [][]byte, check func(t *testing.T, inv report.Inventory)) {
	t.Helper()
	mem := store.NewMemory()
	consumeFrames(t, mem, frames)
	path := filepath.Join(t.TempDir(), "routed.db")
	db, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	consumeFrames(t, db, frames)
	live := inventoryOf(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	want := inventoryOf(mem)
	asJSON := func(inv report.Inventory) string {
		b, _ := json.Marshal(inv)
		return string(b)
	}
	for name, inv := range map[string]report.Inventory{"sqlite": live, "reopened": inventoryOf(db)} {
		if asJSON(inv) != asJSON(want) {
			t.Errorf("%s differs from memory\nmemory: %s\n%s: %s", name, asJSON(want), name, asJSON(inv))
		}
	}
	check(t, want)
}

func hostsAt(inv report.Inventory, ip string) []model.Host {
	var out []model.Host
	for _, h := range inv.Hosts {
		if h.IP == ip || slices.Contains(h.IPs, ip) {
			out = append(out, h)
		}
	}
	return out
}

func bothOrders(t *testing.T, frames [][]byte, check func(t *testing.T, inv report.Inventory)) {
	t.Helper()
	reversed := slices.Clone(frames)
	slices.Reverse(reversed)
	t.Run("forward", func(t *testing.T) { onBothBackends(t, frames, check) })
	t.Run("reversed", func(t *testing.T) { onBothBackends(t, reversed, check) })
}

// A router forwarding NetBIOS of PCs in another subnet keeps its own identity
// and is no suspect; the PCs are listed by IP with their name and OS.
func TestRoutedNetBIOSKeepsRouterClean(t *testing.T) {
	frames := [][]byte{
		dhcpAck(net.HardwareAddr{0x00, 0x14, 0x22, 0, 0, 0x70}, net.IP{10, 0, 0, 70}),
		arpReply(routerMAC, net.IP{10, 0, 0, 1}),
		routedReg(routerMAC, net.IP{10, 0, 5, 1}, "SALES-PC1"),
		routedReg(routerMAC, net.IP{10, 0, 5, 2}, "SALES-PC2"),
	}
	bothOrders(t, frames, func(t *testing.T, inv report.Inventory) {
		if len(inv.SuspectedARPSpoofing) != 0 {
			t.Errorf("router is a suspect: %+v", inv.SuspectedARPSpoofing)
		}
		router := hostsAt(inv, "10.0.0.1")
		if len(router) != 1 || len(router[0].Hostnames) != 0 || len(router[0].IPs) != 1 {
			t.Errorf("router took the remote identity: %+v", router)
		}
		for ip, name := range map[string]string{"10.0.5.1": "SALES-PC1", "10.0.5.2": "SALES-PC2"} {
			hs := hostsAt(inv, ip)
			if len(hs) != 1 || hs[0].MAC != "" || !slices.Equal(hs[0].Hostnames, []string{name}) || hs[0].OS != "Windows" {
				t.Errorf("host %s = %+v, want one MAC-less Windows host %s", ip, hs, name)
			}
		}
	})
}

// An ARP spoofer stays a suspect even if it also sends routed-looking NetBIOS.
func TestRoutedNetBIOSDoesNotHideSpoofer(t *testing.T) {
	frames := [][]byte{
		dhcpAck(net.HardwareAddr{0x00, 0x14, 0x22, 0, 0, 0x70}, net.IP{10, 0, 0, 70}),
		arpReply(attackerMAC, net.IP{10, 0, 0, 1}),
		arpReply(attackerMAC, net.IP{10, 0, 0, 66}),
		routedReg(attackerMAC, net.IP{10, 0, 0, 66}, "EVIL"),
		routedReg(attackerMAC, net.IP{10, 0, 7, 7}, "EVIL2"),
	}
	bothOrders(t, frames, func(t *testing.T, inv report.Inventory) {
		if len(inv.SuspectedARPSpoofing) != 1 || inv.SuspectedARPSpoofing[0].MAC != attackerMAC.String() {
			t.Errorf("suspects = %+v, want the attacker", inv.SuspectedARPSpoofing)
		}
	})
}

// Forwarding a neighbour's NetBIOS (an attacker in the middle) is still an IP
// conflict, whichever frame comes first.
func TestRoutedForwarderOfNeighbourKeepsConflict(t *testing.T) {
	frames := [][]byte{
		arpReply(neighbourMAC, net.IP{10, 0, 0, 50}),
		routedReg(attackerMAC, net.IP{10, 0, 0, 50}, "NEIGHBOUR"),
	}
	bothOrders(t, frames, func(t *testing.T, inv report.Inventory) {
		if len(inv.Conflicts) != 1 || inv.Conflicts[0].IP != "10.0.0.50" ||
			!slices.Equal(inv.Conflicts[0].MACs, []string{neighbourMAC.String(), attackerMAC.String()}) {
			t.Errorf("conflicts = %+v, want the neighbour and the forwarder on 10.0.0.50", inv.Conflicts)
		}
	})
}

// A host that answered ARP for its own address keeps being recorded with it.
func TestRoutedSameMACAsBoundIsRecorded(t *testing.T) {
	frames := [][]byte{
		arpReply(neighbourMAC, net.IP{10, 0, 0, 50}),
		routedReg(neighbourMAC, net.IP{10, 0, 0, 50}, "NEIGHBOUR"),
	}
	onBothBackends(t, frames, func(t *testing.T, inv report.Inventory) {
		hs := hostsAt(inv, "10.0.0.50")
		if len(hs) != 1 || hs[0].MAC != neighbourMAC.String() || !slices.Equal(hs[0].Hostnames, []string{"NEIGHBOUR"}) {
			t.Errorf("hosts = %+v, want the neighbour with its name", hs)
		}
		if len(inv.Conflicts) != 0 {
			t.Errorf("conflicts = %+v", inv.Conflicts)
		}
	})
}

// The MAC host that appears later on a routed address takes over its row.
func TestRoutedAddressLaterSeenWithMACIsOneRow(t *testing.T) {
	frames := [][]byte{
		routedReg(routerMAC, net.IP{10, 0, 0, 50}, "NEIGHBOUR"),
		arpReply(neighbourMAC, net.IP{10, 0, 0, 50}),
	}
	onBothBackends(t, frames, func(t *testing.T, inv report.Inventory) {
		hs := hostsAt(inv, "10.0.0.50")
		if len(hs) != 1 || hs[0].MAC != neighbourMAC.String() || !slices.Equal(hs[0].Hostnames, []string{"NEIGHBOUR"}) {
			t.Errorf("hosts = %+v, want one row, the neighbour's", hs)
		}
	})
}

// Frames that are not routed unicast are recorded with their source MAC.
func TestNotRoutedKeepsSourceMAC(t *testing.T) {
	ip := net.IP{10, 0, 5, 1}
	for name, frame := range map[string][]byte{
		"default TTL":   nbRegistration(routerMAC, probeMAC, ip, net.IP{10, 0, 0, 9}, 128, "PC1"),
		"broadcast MAC": nbRegistration(routerMAC, broadcastMAC, ip, net.IP{10, 0, 0, 255}, 127, "PC1"),
		"far TTL":       nbRegistration(routerMAC, probeMAC, ip, net.IP{10, 0, 0, 9}, 100, "PC1"),
	} {
		t.Run(name, func(t *testing.T) {
			onBothBackends(t, [][]byte{frame}, func(t *testing.T, inv report.Inventory) {
				hs := hostsAt(inv, "10.0.5.1")
				if len(hs) != 1 || hs[0].MAC != routerMAC.String() {
					t.Errorf("hosts = %+v, want the frame's MAC", hs)
				}
			})
		})
	}
}

// An attacker claiming the gateway and forwarding a neighbour's NetBIOS is a
// suspect whether the neighbour itself is seen before or after.
func TestRoutedForwarderClaimingGatewayIsSuspect(t *testing.T) {
	ack := dhcpAck(net.HardwareAddr{0x00, 0x14, 0x22, 0, 0, 0x70}, net.IP{10, 0, 0, 70})
	gw := arpReply(attackerMAC, net.IP{10, 0, 0, 1})
	forwarded := routedReg(attackerMAC, net.IP{10, 0, 0, 50}, "NEIGHBOUR")
	owner := arpReply(neighbourMAC, net.IP{10, 0, 0, 50})
	for name, frames := range map[string][][]byte{
		"forwarded first": {ack, gw, forwarded, owner},
		"owner first":     {ack, gw, owner, forwarded},
		"gateway last":    {ack, forwarded, owner, gw},
	} {
		t.Run(name, func(t *testing.T) {
			onBothBackends(t, frames, func(t *testing.T, inv report.Inventory) {
				s := inv.SuspectedARPSpoofing
				if len(s) != 1 || s[0].MAC != attackerMAC.String() ||
					!slices.Equal(s[0].OtherIPs, []string{"10.0.0.50"}) || !slices.Equal(s[0].ClaimedByOthers, []string{"10.0.0.50"}) {
					t.Errorf("suspects = %+v, want the attacker with the neighbour's address", s)
				}
			})
		})
	}
}
