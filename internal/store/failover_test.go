package store

import (
	"path/filepath"
	"reflect"
	"testing"

	"silmap/internal/model"
)

const (
	failVIP  = "10.0.0.1"
	nodeA    = "52:54:00:00:00:0a"
	nodeB    = "52:54:00:00:00:0b"
	intruder = "66:66:66:66:66:66"
)

// vrrpAdvert is a VRRP advertisement as the parser emits it for a node without
// virtual MAC: from the node's real MAC and IP, the VIP(s) in Routers.
func vrrpAdvert(mac, realIP string, vips ...string) model.Event {
	return model.Event{Protocol: model.ProtoVRRP, SrcIP: realIP, SrcMAC: mac, Routers: vips}
}

// garp is a gratuitous ARP claiming ip from mac.
func garp(ip, mac string) model.Event {
	return model.Event{Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: mac}
}

// keepalivedFailover feeds two keepalived nodes (no use_vmac) that each
// advertised the VIP over VRRP and took it over with a gratuitous ARP.
func keepalivedFailover() []model.Event {
	return []model.Event{
		vrrpAdvert(nodeA, "10.0.0.2", failVIP),
		garp(failVIP, nodeA),
		garp("10.0.0.2", nodeA),
		vrrpAdvert(nodeB, "10.0.0.3", failVIP),
		garp(failVIP, nodeB),
		garp("10.0.0.3", nodeB),
	}
}

// bothBackends runs f on a fresh in-memory and a fresh SQLite store.
func bothBackends(t *testing.T, f func(t *testing.T, s Store)) {
	t.Run("memory", func(t *testing.T) { f(t, NewMemory()) })
	t.Run("sqlite", func(t *testing.T) {
		db, err := OpenSQLite(filepath.Join(t.TempDir(), "failover.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		f(t, db)
	})
}

func save(t *testing.T, s Store, evs []model.Event) {
	t.Helper()
	for _, e := range evs {
		if err := s.SaveObservation(e); err != nil {
			t.Fatal(err)
		}
	}
}

// onlyConflict returns the single conflict on ip, failing otherwise.
func onlyConflict(t *testing.T, got []IPConflict, ip string) IPConflict {
	t.Helper()
	if len(got) != 1 || got[0].IP != ip {
		t.Fatalf("Conflicts = %+v, want exactly one on %s", got, ip)
	}
	return got[0]
}

// TestVRRPFailoverExpected: both nodes advertised the VIP over VRRP, so their
// MACs claiming it is a failover — both are Expected.
func TestVRRPFailoverExpected(t *testing.T) {
	bothBackends(t, func(t *testing.T, s Store) {
		save(t, s, keepalivedFailover())
		c := onlyConflict(t, s.Conflicts(), failVIP)
		want := []string{nodeA, nodeB}
		if !reflect.DeepEqual(c.MACs, want) {
			t.Errorf("MACs = %v, want %v", c.MACs, want)
		}
		if !reflect.DeepEqual(c.Expected, want) {
			t.Errorf("Expected = %v, want %v (both VRRP nodes)", c.Expected, want)
		}
	})
}

// TestVRRPFailoverWithIntruder: a third MAC that never advertised the VIP
// claims it too — the conflict stays fully suspect (nothing Expected), also
// when that MAC speaks VRRP for another VIP.
func TestVRRPFailoverWithIntruder(t *testing.T) {
	for name, extra := range map[string][]model.Event{
		"no vrrp":        {garp(failVIP, intruder)},
		"vrrp other vip": {vrrpAdvert(intruder, "10.0.0.66", "10.0.0.254"), garp(failVIP, intruder)},
	} {
		t.Run(name, func(t *testing.T) {
			bothBackends(t, func(t *testing.T, s Store) {
				save(t, s, append(keepalivedFailover(), extra...))
				c := onlyConflict(t, s.Conflicts(), failVIP)
				if want := []string{nodeA, nodeB, intruder}; !reflect.DeepEqual(c.MACs, want) {
					t.Errorf("MACs = %v, want %v", c.MACs, want)
				}
				if c.Expected != nil {
					t.Errorf("Expected = %v, want nil (a non-VRRP claimant keeps the conflict suspect)", c.Expected)
				}
			})
		})
	}
}

// TestVRRPSpeakersNonVIPConflict: two VRRP speakers clashing on an IP that VRRP
// never advertised as a VIP is no failover — nothing Expected.
func TestVRRPSpeakersNonVIPConflict(t *testing.T) {
	bothBackends(t, func(t *testing.T, s Store) {
		save(t, s, []model.Event{
			vrrpAdvert(nodeA, "10.0.0.2", failVIP),
			vrrpAdvert(nodeB, "10.0.0.3", failVIP),
			garp("10.0.0.50", nodeA),
			garp("10.0.0.50", nodeB),
		})
		c := onlyConflict(t, s.Conflicts(), "10.0.0.50")
		if c.Expected != nil {
			t.Errorf("Expected = %v, want nil (10.0.0.50 is not a VRRP VIP)", c.Expected)
		}
	})
}

// TestVRRPVirtualMACNotMaskedByForgedAdvert: a regular VRRP group answers for
// its VIP from the virtual MAC; an intruder that forges a VRRP advert for the
// VIP and then claims it by ARP must stay suspect (nothing Expected from the
// store; the report marks only the virtual MAC).
func TestVRRPVirtualMACNotMaskedByForgedAdvert(t *testing.T) {
	const vmac = "00:00:5e:00:01:0a"
	bothBackends(t, func(t *testing.T, s Store) {
		save(t, s, []model.Event{
			vrrpAdvert(vmac, failVIP, failVIP), // fhrpSource: SrcIP is the VIP
			vrrpAdvert(intruder, "10.0.0.66", failVIP),
			garp(failVIP, intruder),
		})
		c := onlyConflict(t, s.Conflicts(), failVIP)
		if c.Expected != nil {
			t.Errorf("Expected = %v, want nil (the forged VRRP intruder must stay suspect)", c.Expected)
		}
	})
}
