package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// fillHostIPs gives the host of mac the full list of maxPerHost addresses
// (10.0.1.0 ...), first seen at t0, and returns its id.
func fillHostIPs(t *testing.T, s Store, mac string, t0 time.Time) int64 {
	t.Helper()
	var id int64
	for i := 0; i < maxPerHost; i++ {
		var err error
		id, err = s.UpsertHost(fmt.Sprintf("10.0.1.%d", i), mac, "eth0", t0)
		noErr(t, err)
	}
	return id
}

// TestHostIPCapRefusesNewAddressWhole: once a host holds maxPerHost addresses,
// a NEW one is refused with ErrHostIPsFull (and the host's id), counted, and
// nothing else of the host moves: not its first or last sighting, nor its
// primary IP. An address the host already records, and a MAC-only sighting,
// still merge normally. Both backends.
func TestHostIPCapRefusesNewAddressWhole(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		const mac = "aa:bb:cc:00:00:05"
		t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		id := fillHostIPs(t, s, mac, t0)
		before := s.Hosts()[0]

		// A later and an earlier sighting of a new address: both refused, and
		// neither widens the sighting window.
		for _, ts := range []time.Time{t0.Add(time.Hour), t0.Add(-time.Hour)} {
			got, err := s.UpsertHost("10.0.9.9", mac, "eth1", ts)
			if !errors.Is(err, ErrHostIPsFull) {
				t.Fatalf("err = %v, want ErrHostIPsFull", err)
			}
			if got != id {
				t.Errorf("id = %d, want the host's %d", got, id)
			}
		}
		after := s.Hosts()
		if len(after) != 1 || !reflect.DeepEqual(after[0], before) {
			t.Errorf("host changed by a refused address:\n got %+v\nwant %+v", after, before)
		}
		if got := s.Truncated()[truncHostIPs]; got != 2 {
			t.Errorf("Truncated[%s] = %d, want 2 (one per refused address)", truncHostIPs, got)
		}

		// An address already recorded merges: no error, last_seen moves.
		_, err := s.UpsertHost("10.0.1.7", mac, "eth0", t0.Add(2*time.Hour))
		noErr(t, err)
		// So does a MAC-only sighting.
		_, err = s.UpsertHost("", mac, "eth0", t0.Add(3*time.Hour))
		noErr(t, err)
		h := s.Hosts()[0]
		if !h.LastSeen.Equal(t0.Add(3*time.Hour)) || len(h.IPs) != maxPerHost {
			t.Errorf("last_seen %v, %d addresses; want %v and %d", h.LastSeen, len(h.IPs), t0.Add(3*time.Hour), maxPerHost)
		}
		if got := s.Truncated()[truncHostIPs]; got != 2 {
			t.Errorf("Truncated[%s] = %d after merges, want it unchanged at 2", truncHostIPs, got)
		}
	})
}

// markerRows counts the host_ip_cap marker rows of the database file.
func markerRows(t *testing.T, s *SQLite) int {
	t.Helper()
	var n int
	noErr(t, s.db.QueryRow(`SELECT COUNT(*) FROM meta WHERE key=?`, hostIPCapMarker).Scan(&n))
	return n
}

// TestSQLiteLegacyHostIPsMarker: a database created by this version carries the
// marker and is never legacy, also after reopening with hosts in it; one that
// holds hosts but no marker (written by an earlier version) is legacy, stays
// so on every open and is never marked; one with no hosts is marked on open.
func TestSQLiteLegacyHostIPsMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	if s.LegacyHostIPs() || markerRows(t, s) != 1 {
		t.Fatalf("new database: legacy %v, marker rows %d; want not legacy and marked", s.LegacyHostIPs(), markerRows(t, s))
	}
	_, err = s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
	noErr(t, err)
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	if s.LegacyHostIPs() || markerRows(t, s) != 1 {
		t.Errorf("reopened new database: legacy %v, marker rows %d; want not legacy and marked", s.LegacyHostIPs(), markerRows(t, s))
	}
	// Simulate a database written before the marker: same schema and hosts,
	// no meta table.
	_, err = s.db.Exec(`DROP TABLE meta`)
	noErr(t, err)
	noErr(t, s.Close())

	for i := 0; i < 2; i++ {
		s, err = OpenSQLite(path)
		noErr(t, err)
		if !s.LegacyHostIPs() {
			t.Errorf("open %d of a database with hosts and no marker: not legacy", i+1)
		}
		if n := markerRows(t, s); n != 0 {
			t.Errorf("open %d marked a legacy database (%d marker rows)", i+1, n)
		}
		noErr(t, s.Close())
	}

	// No hosts yet (an old file that only held observations): every host it
	// will hold is written by this version, so it is marked.
	empty := filepath.Join(t.TempDir(), "empty.db")
	s, err = OpenSQLite(empty)
	noErr(t, err)
	_, err = s.db.Exec(`DROP TABLE meta`)
	noErr(t, err)
	noErr(t, s.Close())
	s, err = OpenSQLite(empty)
	noErr(t, err)
	defer s.Close()
	if s.LegacyHostIPs() || markerRows(t, s) != 1 {
		t.Errorf("database with no hosts: legacy %v, marker rows %d; want not legacy and marked", s.LegacyHostIPs(), markerRows(t, s))
	}
}

// TestSQLiteHostIPRefusalCounter: the refusal counter moves with the host-ips
// drop count, also across reopening (so a normal database is never legacy);
// a silmap that only moves the drop count (an older one, which knows no
// counter) leaves them different, and the database, marker or not, is legacy.
func TestSQLiteHostIPRefusalCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "counter.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	t0 := time.Now()
	fillHostIPs(t, s, "aa:bb:cc:00:00:05", t0)
	for i := 0; i < 3; i++ {
		_, err = s.UpsertHost(fmt.Sprintf("10.0.9.%d", i), "aa:bb:cc:00:00:05", "eth0", t0)
		if !errors.Is(err, ErrHostIPsFull) {
			t.Fatalf("err = %v, want ErrHostIPsFull", err)
		}
	}
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	var counted string
	noErr(t, s.db.QueryRow(`SELECT value FROM meta WHERE key=?`, hostIPRefusals).Scan(&counted))
	if s.LegacyHostIPs() || counted != "3" || s.Truncated()[truncHostIPs] != 3 {
		t.Errorf("after 3 refusals: legacy %v, counter %q, drops %d; want not legacy, 3, 3", s.LegacyHostIPs(), counted, s.Truncated()[truncHostIPs])
	}
	// An older silmap refuses an address: it counts the drop, nothing else.
	_, err = s.db.Exec(`UPDATE truncated SET n = n + 1 WHERE key=?`, truncHostIPs)
	noErr(t, err)
	noErr(t, s.Close())
	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	if !s.LegacyHostIPs() {
		t.Error("a database whose drop count outran the refusal counter is not legacy")
	}

	// The other direction: a counter ahead of the drop count could hide as
	// many refusals of an older silmap, so any mismatch reads as legacy.
	path2 := filepath.Join(t.TempDir(), "ahead.db")
	s2, err := OpenSQLite(path2)
	noErr(t, err)
	fillHostIPs(t, s2, "aa:bb:cc:00:00:06", t0)
	_, err = s2.UpsertHost("10.0.9.9", "aa:bb:cc:00:00:06", "eth0", t0)
	if !errors.Is(err, ErrHostIPsFull) {
		t.Fatalf("err = %v, want ErrHostIPsFull", err)
	}
	noErr(t, s2.Close())
	s2, err = OpenSQLite(path2)
	noErr(t, err)
	_, err = s2.db.Exec(`UPDATE meta SET value = CAST(value AS INTEGER) + 2 WHERE key=?`, hostIPRefusals)
	noErr(t, err)
	noErr(t, s2.Close())
	s2, err = OpenSQLite(path2)
	noErr(t, err)
	defer s2.Close()
	if !s2.LegacyHostIPs() {
		t.Error("a database whose refusal counter is ahead of the drop count is not legacy")
	}
}
