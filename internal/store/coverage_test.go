package store

import (
	"crypto/sha256"
	"database/sql"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
)

// forEachBackend runs f against a fresh in-memory store and a fresh SQLite
// store, as subtests, so each behaviour is checked on both backends for parity.
func forEachBackend(t *testing.T, f func(t *testing.T, s Store)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) { f(t, NewMemory()) })
	t.Run("sqlite", func(t *testing.T) {
		db, err := OpenSQLite(filepath.Join(t.TempDir(), "parity.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		f(t, db)
	})
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// createLegacyDB creates a database file holding a table with an older schema,
// as an engagement DB written by a previous silmap version would.
func createLegacyDB(t *testing.T, path, ddl string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
}

// TestOpenSQLiteMissingDir guarantees an unopenable path is reported as an
// error instead of returning a half-usable store.
func TestOpenSQLiteMissingDir(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "no-such-dir", "e.db"))
	if err == nil {
		db.Close()
		t.Fatal("OpenSQLite on a path in a missing directory succeeded, want an error")
	}
	if db != nil {
		t.Errorf("OpenSQLite returned a non-nil store alongside error %v", err)
	}
}

// TestOpenSQLiteNotADatabase guarantees a file that is not a SQLite database
// (e.g. a wrong path passed as the engagement DB) is rejected, not overwritten.
func TestOpenSQLiteNotADatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	content := strings.Repeat("this is not a sqlite database\n", 64)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenSQLite(path)
	if err == nil {
		db.Close()
		t.Fatal("OpenSQLite on a non-database file succeeded, want an error")
	}
	got, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(got) != content {
		t.Error("OpenSQLite modified a file that is not a database")
	}
}

// TestSQLiteWritesFailAfterClose guarantees every write on a closed database
// surfaces an error instead of silently dropping the data.
func TestSQLiteWritesFailAfterClose(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	if id, err := db.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now()); err == nil || id != 0 {
		t.Errorf("UpsertHost by MAC after Close = (%d, %v), want (0, error)", id, err)
	}
	if id, err := db.UpsertHost("10.0.0.6", "", "eth0", time.Now()); err == nil || id != 0 {
		t.Errorf("UpsertHost by IP after Close = (%d, %v), want (0, error)", id, err)
	}
	writes := []struct {
		name string
		fn   func() error
	}{
		{"SaveObservation", func() error {
			return db.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.1", SrcMAC: "aa:aa:aa:aa:aa:aa"})
		}},
		{"AddHostname", func() error { return db.AddHostname(1, "host.local") }},
		{"AddService", func() error { return db.AddService(1, model.ProtoMDNS, "afp") }},
		{"AddOSGuess", func() error { return db.AddOSGuess(1, "Windows", 0.9, "dhcp") }},
		{"AddDomainRel", func() error { return db.AddDomainRel(1, "CORP", "dc") }},
		{"SetVendor", func() error { return db.SetVendor(1, "VMware") }},
		{"SetDevice", func() error { return db.SetDevice(1, "Macmini8,1") }},
		{"AddSource", func() error { return db.AddSource(1, "arp") }},
		{"AddWantedName", func() error { return db.AddWantedName("10.0.0.70", "BACKUP01") }},
		{"AddWantedIP", func() error { return db.AddWantedIP("10.0.0.99") }},
		{"AddARPRequest", func() error {
			return db.AddARPRequest("02:00:00:00:00:01", "10.0.0.1", "10.0.0.99", time.Unix(1, 0))
		}},
		{"AddNetFact", func() error { return db.AddNetFact("gateway", "10.0.0.1") }},
	}
	for _, w := range writes {
		if err := w.fn(); err == nil {
			t.Errorf("%s after Close returned nil, want an error", w.name)
		}
	}
}

// TestSQLiteReadsEmptyAfterClose guarantees reads on a closed database degrade
// to empty results instead of panicking.
func TestSQLiteReadsEmptyAfterClose(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "closed-read.db"))
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
	noErr(t, err)
	noErr(t, db.AddHostname(id, "host.local"))
	noErr(t, db.AddNetFact("gateway", "10.0.0.1"))
	noErr(t, db.AddWantedName("10.0.0.70", "BACKUP01"))
	noErr(t, db.AddWantedIP("10.0.0.99"))
	noErr(t, db.AddARPRequest("02:00:00:00:00:01", "10.0.0.1", "10.0.0.99", time.Unix(1, 0)))
	noErr(t, db.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.1", SrcMAC: "aa:aa:aa:aa:aa:aa"}))
	noErr(t, db.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.1", SrcMAC: "bb:bb:bb:bb:bb:bb"}))
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	if hs := db.Hosts(); len(hs) != 0 {
		t.Errorf("Hosts after Close = %+v, want empty", hs)
	}
	if nf := db.NetFacts(); len(nf) != 0 {
		t.Errorf("NetFacts after Close = %+v, want empty", nf)
	}
	if c := db.Conflicts(); len(c) != 0 {
		t.Errorf("Conflicts after Close = %+v, want empty", c)
	}
	if wn := db.WantedNames(); len(wn) != 0 {
		t.Errorf("WantedNames after Close = %v, want empty", wn)
	}
	if wq := db.WantedQueriers(); len(wq) != 0 {
		t.Errorf("WantedQueriers after Close = %v, want empty", wq)
	}
	if wi := db.WantedIPs(); len(wi) != 0 {
		t.Errorf("WantedIPs after Close = %v, want empty", wi)
	}
	if ar := db.ARPRequests(); len(ar) != 0 {
		t.Errorf("ARPRequests after Close = %v, want empty", ar)
	}
}

// TestEmptyInputsIgnoredParity guarantees empty names, families, kinds and
// values are dropped by both backends rather than stored as blank entries.
func TestEmptyInputsIgnoredParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		id, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
		noErr(t, err)
		noErr(t, s.AddHostname(id, ""))
		noErr(t, s.AddService(id, model.ProtoMDNS, ""))
		noErr(t, s.AddSource(id, ""))
		noErr(t, s.AddOSGuess(id, "", 0.9, "dhcp"))
		noErr(t, s.AddDomainRel(id, "", ""))
		noErr(t, s.SetVendor(id, ""))
		noErr(t, s.SetDevice(id, ""))
		noErr(t, s.AddWantedName("10.0.0.70", ""))
		noErr(t, s.AddWantedIP(""))
		noErr(t, s.AddNetFact("", "10.0.0.1"))
		noErr(t, s.AddNetFact("gateway", ""))

		hs := s.Hosts()
		if len(hs) != 1 {
			t.Fatalf("got %d hosts, want 1", len(hs))
		}
		h := hs[0]
		if len(h.Hostnames) != 0 || len(h.Services) != 0 || len(h.Sources) != 0 {
			t.Errorf("hostnames/services/sources = %v/%v/%v, want all empty", h.Hostnames, h.Services, h.Sources)
		}
		if h.OS != "" || h.OSConfidence != 0 || len(h.OSSignals) != 0 {
			t.Errorf("OS = %q/%v/%v, want none (empty family ignored)", h.OS, h.OSConfidence, h.OSSignals)
		}
		if h.Domain != "" || h.Role != "" || h.Vendor != "" || h.Device != "" {
			t.Errorf("domain/role/vendor/device = %q/%q/%q/%q, want all empty", h.Domain, h.Role, h.Vendor, h.Device)
		}
		if nf := s.NetFacts(); len(nf) != 0 {
			t.Errorf("NetFacts = %+v, want empty (blank kind or value ignored)", nf)
		}
		if wn := s.WantedNames(); len(wn) != 0 {
			t.Errorf("WantedNames = %v, want empty (blank name ignored)", wn)
		}
		if wq := s.WantedQueriers(); len(wq) != 0 {
			t.Errorf("WantedQueriers = %v, want empty", wq)
		}
		if wi := s.WantedIPs(); len(wi) != 0 {
			t.Errorf("WantedIPs = %v, want empty (blank IP ignored)", wi)
		}
	})
}

// TestUnknownHostWritesParity guarantees writes for a host ID that was never
// upserted never materialise a phantom host in the snapshot.
func TestUnknownHostWritesParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		const ghost = 999
		noErr(t, s.AddHostname(ghost, "ghost.local"))
		noErr(t, s.AddService(ghost, model.ProtoMDNS, "afp"))
		noErr(t, s.AddSource(ghost, "arp"))
		noErr(t, s.AddOSGuess(ghost, "Windows", 0.9, "dhcp"))
		noErr(t, s.AddDomainRel(ghost, "CORP", "dc"))
		noErr(t, s.SetVendor(ghost, "VMware"))
		noErr(t, s.SetDevice(ghost, "Macmini8,1"))
		if hs := s.Hosts(); len(hs) != 0 {
			t.Errorf("Hosts = %+v, want empty (writes for an unknown host must not create one)", hs)
		}
	})
}

// TestSeenTimesParity guarantees FirstSeen keeps the first sighting and
// LastSeen the latest, with nanosecond precision surviving the SQLite round trip.
func TestSeenTimesParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		t0 := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
		t1 := t0.Add(90 * time.Second)
		t2 := t1.Add(time.Hour)

		// Identified by MAC.
		_, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", t0)
		noErr(t, err)
		_, err = s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", t1)
		noErr(t, err)
		// Identified by IP only.
		_, err = s.UpsertHost("10.0.0.6", "", "eth0", t1)
		noErr(t, err)
		_, err = s.UpsertHost("10.0.0.6", "", "eth0", t2)
		noErr(t, err)

		hs := s.Hosts()
		if len(hs) != 2 {
			t.Fatalf("got %d hosts, want 2", len(hs))
		}
		if !hs[0].FirstSeen.Equal(t0) || !hs[0].LastSeen.Equal(t1) {
			t.Errorf("MAC host seen = %v..%v, want %v..%v", hs[0].FirstSeen, hs[0].LastSeen, t0, t1)
		}
		if !hs[1].FirstSeen.Equal(t1) || !hs[1].LastSeen.Equal(t2) {
			t.Errorf("IP host seen = %v..%v, want %v..%v", hs[1].FirstSeen, hs[1].LastSeen, t1, t2)
		}
	})
}

// TestLastSeenNeverRegresses guarantees an older sighting processed late (e.g.
// an earlier pcap fed into the same engagement) cannot move LastSeen backwards.
func TestLastSeenNeverRegresses(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		// The sub-second parts differ in trimmed length on purpose: RFC3339Nano
		// text does not sort chronologically, so a lexical compare would fail.
		// mid is stored as "...12:00:00.1Z" and late as "...12:00:00.12Z", so
		// mid sorts lexically AFTER late although it is 20ms earlier.
		late := time.Date(2026, 1, 2, 12, 0, 0, 120000000, time.UTC)
		mid := late.Add(-20 * time.Millisecond)
		early := late.Add(-time.Hour)
		for _, seen := range []time.Time{mid, late, early, mid} {
			_, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", seen)
			noErr(t, err)
		}

		h := s.Hosts()[0]
		if !h.LastSeen.Equal(late) {
			t.Errorf("LastSeen = %v, want %v (must not regress)", h.LastSeen, late)
		}
		if !h.FirstSeen.Equal(early) {
			t.Errorf("FirstSeen = %v, want %v (earliest sighting, even if processed late)", h.FirstSeen, early)
		}
		if h.LastSeen.Before(h.FirstSeen) {
			t.Errorf("LastSeen %v is before FirstSeen %v", h.LastSeen, h.FirstSeen)
		}
	})
}

// TestUpsertHostKeepsKnownIPParity guarantees a later sighting of the same MAC
// with another IP, or with no IP, does not overwrite the IP already learned.
func TestUpsertHostKeepsKnownIPParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		now := time.Now()
		id1, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", now)
		noErr(t, err)
		id2, err := s.UpsertHost("10.0.0.66", "aa:bb:cc:00:00:05", "eth0", now)
		noErr(t, err)
		id3, err := s.UpsertHost("", "aa:bb:cc:00:00:05", "eth0", now)
		noErr(t, err)
		if id1 != id2 || id1 != id3 {
			t.Fatalf("ids = %d, %d, %d, want one host for one MAC", id1, id2, id3)
		}
		hs := s.Hosts()
		if len(hs) != 1 {
			t.Fatalf("got %d hosts, want 1", len(hs))
		}
		if hs[0].IP != "10.0.0.5" {
			t.Errorf("IP = %q, want 10.0.0.5 (first known IP kept)", hs[0].IP)
		}
	})
}

// TestUpsertHostIPOnlyIdentityParity guarantees MAC-less sightings merge by IP
// and that distinct IPs without a MAC stay distinct hosts.
func TestUpsertHostIPOnlyIdentityParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		now := time.Now()
		a1, err := s.UpsertHost("10.0.0.5", "", "eth0", now)
		noErr(t, err)
		a2, err := s.UpsertHost("10.0.0.5", "", "eth0", now)
		noErr(t, err)
		b, err := s.UpsertHost("10.0.0.6", "", "eth0", now)
		noErr(t, err)
		if a1 != a2 {
			t.Errorf("same IP without MAC got ids %d and %d, want one host", a1, a2)
		}
		if a1 == b {
			t.Errorf("distinct IPs without MAC share id %d, want two hosts", a1)
		}
		if hs := s.Hosts(); len(hs) != 2 {
			t.Errorf("got %d hosts, want 2", len(hs))
		}
	})
}

// TestFirstValueWinsParity guarantees vendor, device, domain and role keep the
// first non-empty value recorded, so a later spoofed announcement cannot
// rewrite them.
func TestFirstValueWinsParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		id, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
		noErr(t, err)
		noErr(t, s.SetVendor(id, "VMware"))
		noErr(t, s.SetVendor(id, "Intel"))
		noErr(t, s.SetDevice(id, "Macmini8,1"))
		noErr(t, s.SetDevice(id, "iPhone14,2"))
		noErr(t, s.AddDomainRel(id, "CORP", ""))
		noErr(t, s.AddDomainRel(id, "", "dc"))
		noErr(t, s.AddDomainRel(id, "ZORP", "workstation"))

		h := s.Hosts()[0]
		if h.Vendor != "VMware" || h.Device != "Macmini8,1" {
			t.Errorf("vendor/device = %q/%q, want VMware/Macmini8,1 (first wins)", h.Vendor, h.Device)
		}
		if h.Domain != "CORP" || h.Role != "dc" {
			t.Errorf("domain/role = %q/%q, want CORP/dc (first non-empty of each wins)", h.Domain, h.Role)
		}
	})
}

// TestPerHostListsDedupParity guarantees hostnames, sources and services are
// deduplicated per host, never across hosts, and that one service name seen
// over two protocols is listed once.
func TestPerHostListsDedupParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		now := time.Now()
		a, err := s.UpsertHost("10.0.0.1", "aa:bb:cc:00:00:01", "eth0", now)
		noErr(t, err)
		b, err := s.UpsertHost("10.0.0.2", "aa:bb:cc:00:00:02", "eth0", now)
		noErr(t, err)
		for _, id := range []int64{a, b} {
			noErr(t, s.AddHostname(id, "shared.local"))
			noErr(t, s.AddHostname(id, "shared.local"))
			noErr(t, s.AddSource(id, "arp"))
			noErr(t, s.AddSource(id, "arp"))
			noErr(t, s.AddService(id, model.ProtoMDNS, "afp"))
			noErr(t, s.AddService(id, model.ProtoARP, "afp"))
		}

		hs := s.Hosts()
		if len(hs) != 2 {
			t.Fatalf("got %d hosts, want 2", len(hs))
		}
		for _, h := range hs {
			if !reflect.DeepEqual(h.Hostnames, []string{"shared.local"}) {
				t.Errorf("%s hostnames = %v, want [shared.local]", h.IP, h.Hostnames)
			}
			if !reflect.DeepEqual(h.Sources, []string{"arp"}) {
				t.Errorf("%s sources = %v, want [arp]", h.IP, h.Sources)
			}
			if !reflect.DeepEqual(h.Services, []string{"afp"}) {
				t.Errorf("%s services = %v, want [afp] (one name over two protocols)", h.IP, h.Services)
			}
		}
	})
}

// TestConflictsParityEdgeCases guarantees conflicts ignore observations missing
// an IP or MAC, list every distinct MAC sorted, and order IPs numerically.
func TestConflictsParityEdgeCases(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		if got := s.Conflicts(); len(got) != 0 {
			t.Errorf("Conflicts on an empty store = %+v, want none", got)
		}
		obs := []model.Event{
			{Protocol: model.ProtoARP, SrcIP: "10.0.0.20", SrcMAC: "aa:aa:aa:aa:aa:01"},
			{Protocol: model.ProtoARP, SrcIP: "10.0.0.20", SrcMAC: "aa:aa:aa:aa:aa:02"},
			{Protocol: model.ProtoARP, SrcIP: "10.0.0.3", SrcMAC: "bb:bb:bb:bb:bb:03"},
			{Protocol: model.ProtoARP, SrcIP: "10.0.0.3", SrcMAC: "bb:bb:bb:bb:bb:01"},
			{Protocol: model.ProtoARP, SrcIP: "10.0.0.3", SrcMAC: "bb:bb:bb:bb:bb:02"},
			{Protocol: model.ProtoDHCP, SrcMAC: "cc:cc:cc:cc:cc:cc"},                   // no IP
			{Protocol: model.ProtoARP, SrcIP: "10.0.0.7", SrcMAC: "dd:dd:dd:dd:dd:dd"}, // single MAC
			{Protocol: model.ProtoDHCP, SrcIP: "10.0.0.7"},                             // no MAC: not a second binding
		}
		for _, e := range obs {
			noErr(t, s.SaveObservation(e))
		}
		want := []IPConflict{
			{IP: "10.0.0.3", MACs: []string{"bb:bb:bb:bb:bb:01", "bb:bb:bb:bb:bb:02", "bb:bb:bb:bb:bb:03"}},
			{IP: "10.0.0.20", MACs: []string{"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"}},
		}
		if got := s.Conflicts(); !reflect.DeepEqual(got, want) {
			t.Errorf("Conflicts = %+v, want %+v", got, want)
		}
	})
}

// TestNetFactsOrderParity guarantees net facts come back sorted by kind then
// value on both backends.
func TestNetFactsOrderParity(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		noErr(t, s.AddNetFact("gateway", "10.0.0.1"))
		noErr(t, s.AddNetFact("dns", "10.0.0.53"))
		noErr(t, s.AddNetFact("dns", "10.0.0.2"))
		noErr(t, s.AddNetFact("domain", "corp.local"))
		want := []NetFact{
			{Kind: "dns", Value: "10.0.0.2"},
			{Kind: "dns", Value: "10.0.0.53"},
			{Kind: "domain", Value: "corp.local"},
			{Kind: "gateway", Value: "10.0.0.1"},
		}
		if got := s.NetFacts(); !reflect.DeepEqual(got, want) {
			t.Errorf("NetFacts = %+v, want %+v", got, want)
		}
	})
}

// TestMemoryOSGuessSameSignalKeepsBest guarantees a repeated signal keeps its
// highest confidence: a stronger repeat raises it, a weaker one cannot lower it.
func TestMemoryOSGuessSameSignalKeepsBest(t *testing.T) {
	m := NewMemory()
	id, err := m.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
	noErr(t, err)
	noErr(t, m.AddOSGuess(id, "Windows", 0.5, "dhcp"))
	noErr(t, m.AddOSGuess(id, "Windows", 0.9, "dhcp")) // stronger repeat
	noErr(t, m.AddOSGuess(id, "Windows", 0.3, "dhcp")) // weaker repeat, ignored

	h := m.Hosts()[0]
	if h.OSConfidence != 0.9 {
		t.Errorf("OSConfidence = %v, want 0.9 (best of the same signal)", h.OSConfidence)
	}
	if !reflect.DeepEqual(h.OSSignals, []string{"dhcp"}) {
		t.Errorf("OSSignals = %v, want [dhcp]", h.OSSignals)
	}
}

// TestSQLiteOSGuessSameSignalKeepsBest guarantees the SQLite backend matches
// the in-memory one when the same (family, signal) repeats with a higher
// confidence.
func TestSQLiteOSGuessSameSignalKeepsBest(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "osbest.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
	noErr(t, err)
	noErr(t, db.AddOSGuess(id, "Windows", 0.5, "dhcp"))
	noErr(t, db.AddOSGuess(id, "Windows", 0.9, "dhcp")) // stronger repeat
	noErr(t, db.AddOSGuess(id, "Windows", 0.3, "dhcp")) // weaker repeat, ignored

	h := db.Hosts()[0]
	if h.OSConfidence != 0.9 {
		t.Errorf("OSConfidence = %v, want 0.9 (parity with the in-memory store)", h.OSConfidence)
	}
	if !reflect.DeepEqual(h.OSSignals, []string{"dhcp"}) {
		t.Errorf("OSSignals = %v, want [dhcp] (one row per signal)", h.OSSignals)
	}
}

// TestCombineOSGuessesTieBreaks guarantees the winning OS family is
// deterministic despite map iteration order: higher confidence wins, then more
// corroborating signals, then the lexically smaller family.
func TestCombineOSGuessesTieBreaks(t *testing.T) {
	cases := []struct {
		name    string
		in      map[string]map[string]float64
		family  string
		conf    float64
		signals []string
	}{
		{"empty", map[string]map[string]float64{}, "", 0, nil},
		{"higher confidence wins",
			map[string]map[string]float64{"Linux": {"ttl:64": 0.6}, "Windows": {"dhcp": 0.9}},
			"Windows", 0.9, []string{"dhcp"}},
		{"tie: more signals wins",
			map[string]map[string]float64{"Linux": {"ttl:64": 0.75}, "Windows": {"dhcp": 0.5, "ttl:128": 0.5}},
			"Windows", 0.75, []string{"dhcp", "ttl:128"}},
		{"tie: lexically smaller family wins",
			map[string]map[string]float64{"Windows": {"dhcp": 0.5}, "Linux": {"ttl:64": 0.5}, "macOS": {"mdns": 0.5}},
			"Linux", 0.5, []string{"ttl:64"}},
	}
	for _, c := range cases {
		// Repeat so a map-order-dependent result would show up.
		for i := 0; i < 20; i++ {
			fam, conf, sigs := combineOSGuesses(c.in)
			if fam != c.family || math.Abs(conf-c.conf) > 1e-9 || len(sigs) != len(c.signals) {
				t.Fatalf("%s: got (%q, %v, %v), want (%q, %v, %v)", c.name, fam, conf, sigs, c.family, c.conf, c.signals)
			}
			for j := range sigs {
				if sigs[j] != c.signals[j] {
					t.Fatalf("%s: signals = %v, want %v", c.name, sigs, c.signals)
				}
			}
		}
	}
}

// TestLessIPOrdering guarantees IPs compare numerically (IPv4 and IPv6 alike)
// and non-IP values fall back to a plain string compare.
func TestLessIPOrdering(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"10.0.0.3", "10.0.0.20", true},
		{"10.0.0.20", "10.0.0.3", false},
		{"10.0.0.1", "10.0.0.1", false},
		{"::1", "10.0.0.1", true},       // ::1 sorts before IPv4-mapped space
		{"10.0.0.1", "fe80::1", true},   // link-local IPv6 sorts after IPv4
		{"", "10.0.0.1", true},          // MAC-only host (no IP): string fallback
		{"host-b", "host-a", false},     // non-IP: string fallback
		{"10.0.0.9", "not-an-ip", true}, // mixed: string fallback ("1" < "n")
	}
	for _, c := range cases {
		if got := lessIP(c.a, c.b); got != c.want {
			t.Errorf("lessIP(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// fileDigest returns the SHA-256 of the file at path.
func fileDigest(t *testing.T, path string) [sha256.Size]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

// expectLegacyRefused guarantees OpenSQLite refuses the older-schema database
// at path with a clear error naming the file and what is missing (want), and
// leaves the file byte-for-byte untouched (no in-place migration).
func expectLegacyRefused(t *testing.T, path, want string) {
	t.Helper()
	before := fileDigest(t, path)
	db, err := OpenSQLite(path)
	if err == nil {
		db.Close()
		t.Fatal("OpenSQLite on an older-schema DB succeeded, want an error")
	}
	if db != nil {
		t.Errorf("OpenSQLite returned a non-nil store alongside error %v", err)
	}
	for _, s := range []string{path, "older silmap schema", want, "new -db file"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q does not mention %q", err, s)
		}
	}
	if after := fileDigest(t, path); after != before {
		t.Error("OpenSQLite modified an older-schema DB it refused")
	}
}

// TestSQLiteLegacyOSGuessKey guarantees an engagement DB created before
// os_guesses was keyed by (host_id, family, signal) is refused, unmodified,
// instead of silently keeping only the first signal per family.
func TestSQLiteLegacyOSGuessKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-os.db")
	createLegacyDB(t, path, `CREATE TABLE os_guesses (
    host_id INTEGER NOT NULL, family TEXT, confidence REAL, signal TEXT,
    UNIQUE(host_id, family)
);`)
	expectLegacyRefused(t, path, "os_guesses lacks UNIQUE(host_id,family,signal)")
}

// TestSQLiteLegacyWantedNames guarantees an engagement DB created before
// wanted_names gained the querier column is refused, unmodified, instead of
// failing on every AddWantedName.
func TestSQLiteLegacyWantedNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-wanted.db")
	createLegacyDB(t, path, `CREATE TABLE wanted_names (name TEXT NOT NULL UNIQUE);`)
	expectLegacyRefused(t, path, "wanted_names has no querier column")
}

// TestSQLiteReopenCurrentSchema guarantees the older-schema check accepts a
// database written by the current version: reopening it keeps its data.
func TestSQLiteReopenCurrentSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "current.db")
	db, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	noErr(t, db.AddWantedName("10.0.0.70", "BACKUP01"))
	noErr(t, db.Close())

	db, err = OpenSQLite(path)
	if err != nil {
		t.Fatalf("reopening a current-schema DB: %v", err)
	}
	defer db.Close()
	if got := db.WantedQueriers()["BACKUP01"]; !reflect.DeepEqual(got, []string{"10.0.0.70"}) {
		t.Errorf("BACKUP01 queriers = %v, want [10.0.0.70]", got)
	}
}
