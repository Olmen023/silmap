package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"silmap/internal/model"
)

// TestWantedNamesCapParity guarantees a flood of distinct queried names stops
// at the wanted-name cap on both backends: the first names are kept, a new one over
// the cap is dropped, and a known name still accepts a new querier.
func TestWantedNamesCapParity(t *testing.T) {
	lowerCap(t, &wantedNameCap, 64)
	forEachBackend(t, func(t *testing.T, s Store) {
		for i := 0; i < wantedNameCap; i++ {
			noErr(t, s.AddWantedName("", fmt.Sprintf("N%05d", i)))
		}
		noErr(t, s.AddWantedName("10.0.0.9", "OVERFLOW"))
		noErr(t, s.AddWantedName("10.0.0.9", "N00000")) // known name, new querier

		names := s.WantedNames()
		if len(names) != wantedNameCap {
			t.Fatalf("len(WantedNames) = %d, want %d (capped)", len(names), wantedNameCap)
		}
		if names[0] != "N00000" || names[len(names)-1] != fmt.Sprintf("N%05d", wantedNameCap-1) {
			t.Errorf("WantedNames kept %q..%q, want the first names", names[0], names[len(names)-1])
		}
		qs := s.WantedQueriers()
		if _, ok := qs["OVERFLOW"]; ok {
			t.Error("a new name over the cap was stored")
		}
		if !reflect.DeepEqual(qs["N00000"], []string{"10.0.0.9"}) {
			t.Errorf("N00000 queriers = %v, want [10.0.0.9] (known name still gains queriers)", qs["N00000"])
		}
	})
}

// TestWantedQueriersCapParity guarantees one name keeps at most
// querierCap queriers, the first ones, and that the unknown-querier
// sighting does not use up a slot.
func TestWantedQueriersCapParity(t *testing.T) {
	lowerCap(t, &querierCap, 64)
	forEachBackend(t, func(t *testing.T, s Store) {
		noErr(t, s.AddWantedName("", "FILESRV"))
		var want []string
		for i := 0; i < querierCap+5; i++ {
			q := fmt.Sprintf("10.0.%d.%d", i/200, i%200+1)
			noErr(t, s.AddWantedName(q, "FILESRV"))
			if i < querierCap {
				want = append(want, q)
			}
		}
		noErr(t, s.AddWantedName(want[0], "FILESRV")) // repeat of a kept querier
		got := s.WantedQueriers()["FILESRV"]
		if len(got) != querierCap {
			t.Fatalf("len(queriers) = %d, want %d (capped)", len(got), querierCap)
		}
		kept := map[string]bool{}
		for _, q := range got {
			kept[q] = true
		}
		for _, q := range want {
			if !kept[q] {
				t.Errorf("querier %s (among the first %d) was not kept", q, querierCap)
			}
		}
	})
}

// TestWantedIPsCapParity guarantees an ARP sweep stops at wantedIPCap on
// both backends, keeping the first IPs and dropping a new one over the cap.
func TestWantedIPsCapParity(t *testing.T) {
	lowerCap(t, &wantedIPCap, 4096)
	forEachBackend(t, func(t *testing.T, s Store) {
		for i := 0; i < wantedIPCap; i++ {
			noErr(t, s.AddWantedIP(fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256)))
		}
		noErr(t, s.AddWantedIP("10.0.0.0")) // known: still fine
		noErr(t, s.AddWantedIP("192.168.99.99"))
		ips := s.WantedIPs()
		if len(ips) != wantedIPCap {
			t.Fatalf("len(WantedIPs) = %d, want %d (capped)", len(ips), wantedIPCap)
		}
		for _, ip := range ips {
			if ip == "192.168.99.99" {
				t.Fatal("a new IP over the cap was stored")
			}
		}
	})
}

// TestARPRequestsCapParity: the cap counts distinct (MAC, IP, target) pairs on
// both backends. A new pair over it is dropped and counted; a known one still
// takes an earlier time and is no drop.
func TestARPRequestsCapParity(t *testing.T) {
	lowerCap(t, &arpRequestCap, 3)
	forEachBackend(t, func(t *testing.T, s Store) {
		const mac, ip = "02:00:00:00:00:07", "10.0.0.7"
		for i := 1; i <= arpRequestCap; i++ {
			noErr(t, s.AddARPRequest(mac, ip, fmt.Sprintf("10.0.1.%d", i), time.Unix(100, 0)))
		}
		noErr(t, s.AddARPRequest(mac, ip, "10.0.1.1", time.Unix(50, 0))) // known, at the cap
		noErr(t, s.AddARPRequest(mac, ip, "10.0.1.99", time.Unix(1, 0))) // new, over the cap
		got := s.ARPRequests()
		if len(got) != arpRequestCap {
			t.Fatalf("len(ARPRequests) = %d, want %d (capped)", len(got), arpRequestCap)
		}
		if got[0].Target != "10.0.1.1" || !got[0].First.Equal(time.Unix(50, 0)) {
			t.Errorf("first pair = %+v, want 10.0.1.1 lowered to 50s", got[0])
		}
		if n := s.Truncated()[truncARPRequests]; n != 1 {
			t.Errorf("Truncated[%s] = %d, want 1", truncARPRequests, n)
		}
	})
}

// TestOSFamiliesCapParity guarantees a host keeps at most maxOSFamilies
// families: a new, even stronger, family over the cap never wins, while a kept
// family still gains signals.
func TestOSFamiliesCapParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		id, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
		noErr(t, err)
		for i := 0; i < maxOSFamilies; i++ {
			noErr(t, s.AddOSGuess(id, fmt.Sprintf("F%02d", i), 0.5, "dhcp"))
		}
		noErr(t, s.AddOSGuess(id, "Zeta", 0.99, "dhcp")) // over the cap: dropped
		if h := s.Hosts()[0]; h.OS != "F00" {
			t.Fatalf("OS = %q, want F00 (a family over the cap must be dropped)", h.OS)
		}
		noErr(t, s.AddOSGuess(id, "F03", 0.9, "ttl:128")) // kept family, new signal
		h := s.Hosts()[0]
		if h.OS != "F03" || !reflect.DeepEqual(h.OSSignals, []string{"dhcp", "ttl:128"}) {
			t.Errorf("OS = %q %v, want F03 [dhcp ttl:128]", h.OS, h.OSSignals)
		}
	})
}

// TestOSSignalsCapParity guarantees one family keeps at most maxOSSignals
// signals, the first ones, while a kept signal still upgrades its confidence.
func TestOSSignalsCapParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		id, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
		noErr(t, err)
		for i := 0; i < maxOSSignals; i++ {
			noErr(t, s.AddOSGuess(id, "Windows", 0.1, fmt.Sprintf("vc%02d", i)))
		}
		noErr(t, s.AddOSGuess(id, "Windows", 0.9, "zz-extra")) // over the cap: dropped
		h := s.Hosts()[0]
		if len(h.OSSignals) != maxOSSignals {
			t.Fatalf("len(OSSignals) = %d, want %d (capped)", len(h.OSSignals), maxOSSignals)
		}
		for _, sig := range h.OSSignals {
			if sig == "zz-extra" {
				t.Fatal("a new signal over the cap was stored")
			}
		}
		before := h.OSConfidence
		noErr(t, s.AddOSGuess(id, "Windows", 0.9, "vc00")) // kept signal, stronger
		if after := s.Hosts()[0].OSConfidence; after <= before {
			t.Errorf("OSConfidence %v -> %v, want higher (a kept signal still upgrades)", before, after)
		}
	})
}

// TestPerHostListsArrivalOrderParity guarantees hostnames, services and
// sources keep their arrival order on both backends: Hostnames[0] is the first
// name announced, not the alphabetically first.
func TestPerHostListsArrivalOrderParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		id, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
		noErr(t, err)
		noErr(t, s.AddHostname(id, "zeta"))
		noErr(t, s.AddHostname(id, "alpha"))
		noErr(t, s.AddService(id, model.ProtoMDNS, "smb"))
		noErr(t, s.AddService(id, model.ProtoMDNS, "afp"))
		noErr(t, s.AddSource(id, "nbns"))
		noErr(t, s.AddSource(id, "arp"))
		h := s.Hosts()[0]
		if !reflect.DeepEqual(h.Hostnames, []string{"zeta", "alpha"}) {
			t.Errorf("Hostnames = %v, want [zeta alpha] (arrival order)", h.Hostnames)
		}
		if !reflect.DeepEqual(h.Services, []string{"smb", "afp"}) {
			t.Errorf("Services = %v, want [smb afp] (arrival order)", h.Services)
		}
		if !reflect.DeepEqual(h.Sources, []string{"nbns", "arp"}) {
			t.Errorf("Sources = %v, want [nbns arp] (arrival order)", h.Sources)
		}
	})
}

// TestSQLiteDomainRelsBounded guarantees a flood of distinct (domain, role)
// pairs leaves at most three domain_rels rows per host (the first domain, the
// first role and the single "dc" upgrade row), and the projection still
// matches the in-memory store: the first domain, role "dc".
func TestSQLiteDomainRelsBounded(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "rels.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
	noErr(t, err)
	noErr(t, db.AddDomainRel(id, "D00", ""))
	noErr(t, db.AddDomainRel(id, "", "server"))
	for i := 0; i < 50; i++ {
		role := fmt.Sprintf("r%02d", i)
		if i%2 == 0 {
			role = "dc"
		}
		noErr(t, db.AddDomainRel(id, fmt.Sprintf("D%02d", i), role))
	}
	var n int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM domain_rels WHERE host_id=?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("domain_rels rows = %d, want 3 (first domain, first role, one dc upgrade)", n)
	}
	if h := db.Hosts()[0]; h.Domain != "D00" || h.Role != "dc" {
		t.Errorf("domain/role = %q/%q, want D00/dc", h.Domain, h.Role)
	}
}

// TestConflictsBindingsOnlyParity guarantees Conflicts still counts only
// observations with both a source IP and a source MAC, and that the in-memory
// store keeps one binding per (IP, MAC), not every event.
func TestConflictsBindingsOnlyParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		// One full binding, then sightings missing the IP or the MAC (ignored).
		save(t, s, []model.Event{
			{Protocol: model.ProtoARP, SrcIP: "10.0.0.7", SrcMAC: "aa:aa:aa:aa:aa:aa"},
			{Protocol: model.ProtoARP, SrcIP: "10.0.0.7"},
			{Protocol: model.ProtoARP, SrcMAC: "bb:bb:bb:bb:bb:bb"},
			{Protocol: model.ProtoDHCP, SrcMAC: "cc:cc:cc:cc:cc:cc"},
		})
		if got := s.Conflicts(); len(got) != 0 {
			t.Fatalf("Conflicts = %+v, want none (half-known sightings do not bind)", got)
		}
		for i := 0; i < 100; i++ {
			save(t, s, []model.Event{{Protocol: model.ProtoARP, SrcIP: "10.0.0.7", SrcMAC: "bb:bb:bb:bb:bb:bb"}})
		}
		c := onlyConflict(t, s.Conflicts(), "10.0.0.7")
		if !reflect.DeepEqual(c.MACs, []string{"aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"}) {
			t.Errorf("MACs = %v, want [aa… bb…]", c.MACs)
		}
		if m, ok := s.(*Memory); ok {
			if len(m.bindings) != 1 || len(m.bindings["10.0.0.7"]) != 2 {
				t.Errorf("bindings = %v, want one IP with two MACs", m.bindings)
			}
		}
	})
}

// TestSQLiteWALAndIndexes guarantees an opened database runs in WAL mode and
// has the lookup indexes UpsertHost and AddWantedName rely on.
func TestSQLiteWALAndIndexes(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "wal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var mode string
	if err := db.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Errorf("journal_mode = %q, want wal", mode)
	}
	for _, idx := range []string{"hosts_mac", "hosts_ip", "wanted_names_name"} {
		var n int
		if err := db.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("index %s missing", idx)
		}
	}
}

// lowerCap sets a cap to a test-sized value for the duration of the test.
func lowerCap(t *testing.T, c *int, v int) {
	t.Helper()
	old := *c
	*c = v
	t.Cleanup(func() { *c = old })
}

// TestSQLiteCloseLeavesSelfContainedDB: after Close the -wal file is gone and
// the database is back in rollback-journal mode.
func TestSQLiteCloseLeavesSelfContainedDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inv.sqlite")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	noErr(t, s.AddWantedIP("10.0.0.9"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + "-wal"); err == nil {
		t.Error("-wal left after Close")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var mode string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "delete" {
		t.Errorf("journal_mode after Close = %q (%v), want delete", mode, err)
	}
}

// TestHostIPsParity: a MAC seen with several addresses keeps every one, in
// arrival order and without duplicates, on both backends; IP stays the first;
// a MAC-only sighting adds none; and the list is capped like the others.
func TestHostIPsParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		const mac = "aa:bb:cc:00:00:05"
		now := time.Now()
		for _, ip := range []string{"", "10.0.0.7", "10.0.0.5", "10.0.0.7", "", "10.0.0.6"} {
			_, err := s.UpsertHost(ip, mac, "eth0", now)
			noErr(t, err)
		}
		h := s.Hosts()[0]
		if h.IP != "10.0.0.7" || !reflect.DeepEqual(h.IPs, []string{"10.0.0.7", "10.0.0.5", "10.0.0.6"}) {
			t.Errorf("IP, IPs = %q, %v; want 10.0.0.7, [10.0.0.7 10.0.0.5 10.0.0.6]", h.IP, h.IPs)
		}
		for i := 0; i < maxPerHost+2; i++ {
			_, err := s.UpsertHost(fmt.Sprintf("10.0.1.%d", i), mac, "eth0", now)
			// The 3 addresses above leave room for 61 more: the rest are refused.
			if full := i >= maxPerHost-3; full != errors.Is(err, ErrHostIPsFull) || (!full && err != nil) {
				t.Fatalf("address %d: err = %v, want ErrHostIPsFull exactly once the list is full", i, err)
			}
		}
		if h := s.Hosts()[0]; len(h.IPs) != maxPerHost || h.IP != "10.0.0.7" {
			t.Errorf("IPs after a flood = %d (IP %q), want the cap %d", len(h.IPs), h.IP, maxPerHost)
		}
		if got := s.Truncated()[truncHostIPs]; got != 3+2 {
			t.Errorf("Truncated[%s] = %d, want %d", truncHostIPs, got, 3+2)
		}
	})
}

// TestSQLiteHostIPsLegacy: a database written before host_ips existed has
// no rows there; the host's own address still comes back as its only IP.
func TestSQLiteHostIPsLegacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	_, err = s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
	noErr(t, err)
	noErr(t, s.Close())
	db, err := sql.Open("sqlite", path)
	noErr(t, err)
	_, err = db.Exec(`DELETE FROM host_ips`)
	noErr(t, err)
	noErr(t, db.Close())
	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	if h := s.Hosts()[0]; !reflect.DeepEqual(h.IPs, []string{"10.0.0.5"}) {
		t.Errorf("IPs = %v, want [10.0.0.5]", h.IPs)
	}
	// A new address keeps the old one first.
	_, err = s.UpsertHost("10.0.0.9", "aa:bb:cc:00:00:05", "eth0", time.Now())
	noErr(t, err)
	if h := s.Hosts()[0]; !reflect.DeepEqual(h.IPs, []string{"10.0.0.5", "10.0.0.9"}) {
		t.Errorf("IPs after a new address = %v, want [10.0.0.5 10.0.0.9]", h.IPs)
	}
	// The old address is written back too, so it counts against the cap.
	rows, err := queryStrings(s.db.DB, `SELECT ip FROM host_ips ORDER BY rowid`)
	noErr(t, err)
	if !reflect.DeepEqual(rows, []string{"10.0.0.5", "10.0.0.9"}) {
		t.Errorf("host_ips rows = %v, want [10.0.0.5 10.0.0.9]", rows)
	}
}
