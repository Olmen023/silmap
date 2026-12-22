package store

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"silmap/internal/model"
)

// TestTruncatedCountsEachCap fills every cap on both backends and checks that
// each new element over a cap counts one drop under its key, that a duplicate
// of a stored element (or a known one being upgraded) does not count, and that
// both backends report the same counts.
func TestTruncatedCountsEachCap(t *testing.T) {
	lowerCap(t, &wantedNameCap, 4)
	lowerCap(t, &querierCap, 4)
	lowerCap(t, &wantedIPCap, 4)
	lowerCap(t, &arpRequestCap, 4)
	forEachBackend(t, func(t *testing.T, s Store) {
		if got := s.Truncated(); got != nil {
			t.Fatalf("fresh store: Truncated() = %v, want nil", got)
		}
		id, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Unix(1, 0))
		noErr(t, err)

		// Facts, per kind: two new gateways over the cap, one duplicate.
		for i := 0; i < MaxFactsPerKind; i++ {
			noErr(t, s.AddNetFact("gateway", fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)))
		}
		noErr(t, s.AddNetFact("gateway", "10.1.0.1")) // duplicate
		noErr(t, s.AddNetFact("gateway", "10.9.9.1"))
		noErr(t, s.AddNetFact("gateway", "10.9.9.2"))
		noErr(t, s.AddNetFact("dns", "10.0.0.2")) // another kind, under its own cap

		// Hostnames and services per host.
		for i := 0; i < maxPerHost; i++ {
			noErr(t, s.AddHostname(id, fmt.Sprintf("h%02d", i)))
			noErr(t, s.AddService(id, model.ProtoMDNS, fmt.Sprintf("s%02d", i)))
		}
		noErr(t, s.AddHostname(id, "h00")) // duplicate
		noErr(t, s.AddHostname(id, "h-over"))
		noErr(t, s.AddService(id, model.ProtoMDNS, "s00")) // duplicate
		noErr(t, s.AddService(id, model.ProtoSSDP, "s01")) // known name, other protocol
		noErr(t, s.AddService(id, model.ProtoMDNS, "s-over"))

		// OS families per host, then signals per family.
		for i := 0; i < maxOSFamilies; i++ {
			noErr(t, s.AddOSGuess(id, fmt.Sprintf("F%02d", i), 0.5, "dhcp"))
		}
		noErr(t, s.AddOSGuess(id, "F00", 0.9, "dhcp")) // known pair, upgraded
		noErr(t, s.AddOSGuess(id, "F-over", 0.5, "dhcp"))
		for i := 1; i < maxOSSignals; i++ {
			noErr(t, s.AddOSGuess(id, "F00", 0.5, fmt.Sprintf("sig%02d", i)))
		}
		noErr(t, s.AddOSGuess(id, "F00", 0.5, "sig01")) // duplicate
		noErr(t, s.AddOSGuess(id, "F00", 0.5, "sig-over"))

		// Queried names, then queriers per name.
		for i := 0; i < wantedNameCap; i++ {
			noErr(t, s.AddWantedName("", fmt.Sprintf("N%05d", i)))
		}
		noErr(t, s.AddWantedName("", "N00000")) // duplicate
		noErr(t, s.AddWantedName("10.0.0.9", "OVERFLOW"))
		for i := 0; i < querierCap; i++ {
			noErr(t, s.AddWantedName(fmt.Sprintf("10.0.1.%d", i+1), "N00001"))
		}
		noErr(t, s.AddWantedName("10.0.1.1", "N00001")) // duplicate
		noErr(t, s.AddWantedName("", "N00001"))         // unknown querier: no slot used
		noErr(t, s.AddWantedName("10.0.1.99", "N00001"))

		// ARP-requested IPs.
		for i := 0; i < wantedIPCap; i++ {
			noErr(t, s.AddWantedIP(fmt.Sprintf("10.0.2.%d", i+1)))
		}
		noErr(t, s.AddWantedIP("10.0.2.1")) // duplicate
		noErr(t, s.AddWantedIP("10.0.2.200"))

		// ARP (requester, target) pairs.
		for i := 0; i <= arpRequestCap; i++ {
			noErr(t, s.AddARPRequest("02:00:00:00:00:05", "10.0.0.5", fmt.Sprintf("10.0.4.%d", i+1), time.Unix(1, 0)))
		}
		noErr(t, s.AddARPRequest("02:00:00:00:00:05", "10.0.0.5", "10.0.4.1", time.Unix(1, 0))) // duplicate

		// VRRP (VIP, MAC) pairs, bounded in total.
		vips := make([]string, MaxFactsPerKind)
		for i := range vips {
			vips[i] = fmt.Sprintf("10.3.%d.%d", i/250, i%250+1)
		}
		const node = "00:11:22:33:44:55"
		noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoVRRP, SrcMAC: node, Routers: vips, Timestamp: time.Unix(2, 0)}))
		noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoVRRP, SrcMAC: node, Routers: []string{vips[0], "10.3.9.9"}, Timestamp: time.Unix(3, 0)}))

		want := map[string]int{
			"facts:gateway":   2,
			"host-names":      1,
			"host-services":   1,
			"os-families":     1,
			"os-signals":      1,
			"wanted-names":    1,
			"wanted-queriers": 1,
			"wanted-ips":      1,
			"arp-requests":    1,
			"vrrp-pairs":      1,
		}
		got := s.Truncated()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Truncated() = %v, want %v", got, want)
		}
		got["facts:gateway"] = 99 // a copy: the store's count is untouched
		if n := s.Truncated()["facts:gateway"]; n != 2 {
			t.Errorf("Truncated() returned the store's own map: facts:gateway = %d after the caller changed it", n)
		}
		if err := s.ReadErr(); err != nil {
			t.Errorf("ReadErr() = %v, want nil", err)
		}
	})
}

// TestTruncatedDuplicatesOnly: re-adding stored elements at a full cap never
// counts as truncation.
func TestTruncatedDuplicatesOnly(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		for i := 0; i < MaxFactsPerKind; i++ {
			noErr(t, s.AddNetFact("route", fmt.Sprintf("10.%d.0.0/16", i)))
		}
		for i := 0; i < MaxFactsPerKind; i++ {
			noErr(t, s.AddNetFact("route", fmt.Sprintf("10.%d.0.0/16", i)))
		}
		if got := s.Truncated(); got != nil {
			t.Errorf("Truncated() = %v after duplicates only, want nil", got)
		}
	})
}

// TestSQLiteReadErrDroppedTable: a read that fails (here, a missing table)
// returns what it could and is reported by ReadErr instead of passing for an
// empty, quiet segment.
func TestSQLiteReadErrDroppedTable(t *testing.T) {
	s := openTempSQLite(t)
	noErr(t, s.AddNetFact("gateway", "10.0.0.1"))
	if _, err := s.db.Exec(`DROP TABLE net_facts`); err != nil {
		t.Fatal(err)
	}
	if got := s.NetFacts(); len(got) != 0 {
		t.Errorf("NetFacts() = %v, want nothing", got)
	}
	if s.ReadErr() == nil {
		t.Fatal("ReadErr() = nil after reading a dropped table")
	}
	// The first error is kept; later reads that succeed do not clear it.
	first := s.ReadErr()
	_ = s.WantedIPs()
	if s.ReadErr() != first {
		t.Errorf("ReadErr() changed to %v, want the first error %v", s.ReadErr(), first)
	}
}

// TestSQLiteReadErrClosedDB: every read on a closed database records an error.
func TestSQLiteReadErrClosedDB(t *testing.T) {
	reads := map[string]func(*SQLite){
		"Hosts":          func(s *SQLite) { _ = s.Hosts() },
		"NetFacts":       func(s *SQLite) { _ = s.NetFacts() },
		"WantedNames":    func(s *SQLite) { _ = s.WantedNames() },
		"WantedQueriers": func(s *SQLite) { _ = s.WantedQueriers() },
		"WantedIPs":      func(s *SQLite) { _ = s.WantedIPs() },
		"ARPRequests":    func(s *SQLite) { _ = s.ARPRequests() },
		"Conflicts":      func(s *SQLite) { _ = s.Conflicts() },
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			s := openTempSQLite(t)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			read(s)
			if s.ReadErr() == nil {
				t.Errorf("%s on a closed database: ReadErr() = nil", name)
			}
		})
	}
}

// TestReadErrNilOnHealthyReads: reading a healthy store reports no error, and
// the in-memory store never does.
func TestReadErrNilOnHealthyReads(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		id, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Unix(1, 0))
		noErr(t, err)
		noErr(t, s.AddHostname(id, "pc05"))
		noErr(t, s.AddOSGuess(id, "Windows", 0.5, "ttl:128"))
		noErr(t, s.AddDomainRel(id, "CORP", "dc"))
		noErr(t, s.AddWantedName("10.0.0.5", "WPAD"))
		noErr(t, s.AddWantedIP("10.0.0.9"))
		noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.5", SrcMAC: "aa:bb:cc:00:00:05", Timestamp: time.Unix(1, 0)}))
		_, _, _, _, _ = s.Hosts(), s.NetFacts(), s.WantedQueriers(), s.WantedIPs(), s.Conflicts()
		_ = s.WantedNames()
		if err := s.ReadErr(); err != nil {
			t.Errorf("ReadErr() = %v, want nil", err)
		}
	})
}

func openTempSQLite(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "readerr.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// TestServiceCapCountsNamesParity: one service name announced over two
// protocols takes one slot in both backends, so the cap and the drop count
// agree.
func TestServiceCapCountsNamesParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		id, err := s.UpsertHost("10.0.0.5", "00:11:22:33:44:55", "eth0", time.Unix(1, 0))
		if err != nil {
			t.Fatal(err)
		}
		noErr(t, s.AddService(id, model.ProtoNBTNS, "smb"))
		noErr(t, s.AddService(id, model.ProtoMDNS, "smb"))
		for i := 1; i < maxPerHost; i++ {
			noErr(t, s.AddService(id, model.ProtoMDNS, fmt.Sprintf("svc%02d", i)))
		}
		if n := s.Truncated()[truncHostServices]; n != 0 {
			t.Errorf("host-services truncated = %d, want 0 (%d distinct names fit)", n, maxPerHost)
		}
	})
}
