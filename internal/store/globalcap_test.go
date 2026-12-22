package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"silmap/internal/model"
)

// TestGlobalCapDefaults: the limits in force are the documented constants.
func TestGlobalCapDefaults(t *testing.T) {
	if MaxHosts != 65536 || maxHostsLimit != MaxHosts {
		t.Errorf("MaxHosts = %d, limit in force %d, want 65536 both", MaxHosts, maxHostsLimit)
	}
	if MaxMACsPerIP != 16 || maxMACsPerIP != MaxMACsPerIP {
		t.Errorf("MaxMACsPerIP = %d, limit in force %d, want 16 both", MaxMACsPerIP, maxMACsPerIP)
	}
	if MaxConflictIPs != MaxHosts || maxConflictIPs != MaxConflictIPs {
		t.Errorf("MaxConflictIPs = %d, limit in force %d, want %d both", MaxConflictIPs, maxConflictIPs, MaxHosts)
	}
}

func arpEv(ip, mac string, d time.Duration) model.Event {
	return model.Event{Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: mac, Timestamp: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC).Add(d)}
}

// TestHostsCapRefusesNewHost: once the store holds maxHostsLimit hosts a NEW
// one is refused with ErrHostsFull and id 0, counted, and stored nowhere; the
// hosts already held keep updating, including a new address and a later
// last_seen. Both backends.
func TestHostsCapRefusesNewHost(t *testing.T) {
	lowerCap(t, &maxHostsLimit, 3)
	forEachBackend(t, func(t *testing.T, s Store) {
		t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		for i := 1; i <= 3; i++ {
			_, err := s.UpsertHost(fmt.Sprintf("10.0.0.%d", i), fmt.Sprintf("02:00:00:00:00:%02x", i), "eth0", t0)
			noErr(t, err)
		}
		if id, err := s.UpsertHost("10.0.0.9", "02:00:00:00:00:09", "eth0", t0); !errors.Is(err, ErrHostsFull) || id != 0 {
			t.Errorf("new host: id %d, err %v; want 0 and ErrHostsFull", id, err)
		}
		if got := len(s.Hosts()); got != 3 {
			t.Errorf("%d hosts, want 3", got)
		}
		if got := s.Truncated()[truncHosts]; got != 1 {
			t.Errorf("Truncated[hosts] = %d, want 1", got)
		}
		id, err := s.UpsertHost("10.0.0.77", "02:00:00:00:00:02", "eth0", t0.Add(time.Hour))
		noErr(t, err)
		if id == 0 {
			t.Error("existing host got id 0")
		}
		for _, h := range s.Hosts() {
			if h.MAC == "02:00:00:00:00:02" && (len(h.IPs) != 2 || !h.LastSeen.Equal(t0.Add(time.Hour))) {
				t.Errorf("existing host not updated: %+v", h)
			}
		}
	})
}

// TestHostsCapSQLiteSeededOnOpen: the SQLite host count is seeded from the
// table when the database is opened, so a full database stays full across a
// reopen (a count seeded at zero would take hosts past the cap), the refusal
// counter is kept, and the known hosts still update.
func TestHostsCapSQLiteSeededOnOpen(t *testing.T) {
	lowerCap(t, &maxHostsLimit, 2)
	path := filepath.Join(t.TempDir(), "hosts.db")
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s, err := OpenSQLite(path)
	noErr(t, err)
	for i := 1; i <= 2; i++ {
		_, err := s.UpsertHost(fmt.Sprintf("10.0.0.%d", i), fmt.Sprintf("02:00:00:00:00:%02x", i), "eth0", t0)
		noErr(t, err)
	}
	if _, err := s.UpsertHost("10.0.0.3", "02:00:00:00:00:03", "eth0", t0); !errors.Is(err, ErrHostsFull) {
		t.Fatalf("host 3: err = %v, want ErrHostsFull", err)
	}
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	if _, err := s.UpsertHost("10.0.0.4", "02:00:00:00:00:04", "eth0", t0); !errors.Is(err, ErrHostsFull) {
		t.Errorf("host 4 after reopen: err = %v, want ErrHostsFull", err)
	}
	if _, err := s.UpsertHost("10.0.0.1", "02:00:00:00:00:01", "eth0", t0.Add(time.Hour)); err != nil {
		t.Errorf("known host after reopen: %v", err)
	}
	if len(s.Hosts()) != 2 || s.Truncated()[truncHosts] != 2 {
		t.Errorf("%d hosts, Truncated[hosts] = %d; want 2 and 2", len(s.Hosts()), s.Truncated()[truncHosts])
	}
}

// TestMACsPerIPCap: an IP holds at most maxMACsPerIP MACs; a NEW one over it is
// not recorded and counted each time it is seen, a recorded one still widens its
// window uncounted, and the IP stays flagged as a conflict. Both backends give
// the same conflicts and counts.
func TestMACsPerIPCap(t *testing.T) {
	lowerCap(t, &maxMACsPerIP, 3)
	// The refused MAC sorts first, so a read that did not honour the cap itself
	// (and relied on row order) would pick it.
	macs := []string{"02:00:00:00:00:a2", "02:00:00:00:00:a3", "02:00:00:00:00:a4", "02:00:00:00:00:a1"}
	var conflicts [][]IPConflict
	forEachBackend(t, func(t *testing.T, s Store) {
		for i, m := range macs {
			noErr(t, s.SaveObservation(arpEv("10.0.0.5", m, time.Duration(i)*time.Hour)))
		}
		noErr(t, s.SaveObservation(arpEv("10.0.0.5", macs[3], 5*time.Hour))) // refused again
		noErr(t, s.SaveObservation(arpEv("10.0.0.5", macs[0], 6*time.Hour))) // recorded: no drop
		noErr(t, s.SaveObservation(arpEv("10.0.0.6", "02:00:00:00:00:b1", 0)))
		noErr(t, s.SaveObservation(arpEv("10.0.0.6", "02:00:00:00:00:b2", 0))) // another IP has its own budget
		if got := s.Truncated()[truncIPMACs]; got != 2 {
			t.Errorf("Truncated[ip-macs] = %d, want 2", got)
		}
		cs := s.Conflicts()
		conflicts = append(conflicts, cs)
		if len(cs) != 2 || cs[0].IP != "10.0.0.5" || !reflect.DeepEqual(cs[0].MACs, macs[:3]) {
			t.Fatalf("conflicts = %+v, want 10.0.0.5 with the first three MACs, and 10.0.0.6", cs)
		}
	})
	if len(conflicts) == 2 && !reflect.DeepEqual(conflicts[0], conflicts[1]) {
		t.Errorf("backends disagree:\nmemory %+v\nsqlite %+v", conflicts[0], conflicts[1])
	}
}

// TestConflictIPsCap: only maxConflictIPs distinct IPs are tracked for
// conflicts; a NEW IP past it is not tracked (counted per frame), a tracked IP
// still gets new MACs, and both backends agree.
func TestConflictIPsCap(t *testing.T) {
	lowerCap(t, &maxConflictIPs, 2)
	var conflicts [][]IPConflict
	forEachBackend(t, func(t *testing.T, s Store) {
		noErr(t, s.SaveObservation(arpEv("10.0.0.1", "02:00:00:00:00:01", 0)))
		noErr(t, s.SaveObservation(arpEv("10.0.0.2", "02:00:00:00:00:02", 0)))
		// A third IP, seen twice with two MACs: never tracked, no conflict.
		noErr(t, s.SaveObservation(arpEv("10.0.0.3", "02:00:00:00:00:03", 0)))
		noErr(t, s.SaveObservation(arpEv("10.0.0.3", "02:00:00:00:00:04", 0)))
		// A tracked IP gets a second MAC: a conflict.
		noErr(t, s.SaveObservation(arpEv("10.0.0.1", "02:00:00:00:00:05", time.Hour)))
		if got := s.Truncated()[truncConflictIPs]; got != 2 {
			t.Errorf("Truncated[conflict-ips] = %d, want 2", got)
		}
		cs := s.Conflicts()
		conflicts = append(conflicts, cs)
		if len(cs) != 1 || cs[0].IP != "10.0.0.1" || len(cs[0].MACs) != 2 {
			t.Errorf("conflicts = %+v, want only 10.0.0.1 with two MACs", cs)
		}
	})
	if len(conflicts) == 2 && !reflect.DeepEqual(conflicts[0], conflicts[1]) {
		t.Errorf("backends disagree:\nmemory %+v\nsqlite %+v", conflicts[0], conflicts[1])
	}
}

// TestIPMACsWatermarkMixedVersions: a database written by this version, then by
// an older silmap that adds observations and no ip_macs rows, then reopened,
// keeps those conflicts: everything above the watermark is folded in under the
// caps (counting each refused pair once), what this version wrote is not
// counted again, and the caps hold across the reopen.
func TestIPMACsWatermarkMixedVersions(t *testing.T) {
	lowerCap(t, &maxMACsPerIP, 2)
	lowerCap(t, &maxConflictIPs, 2)
	path := filepath.Join(t.TempDir(), "mixed.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	noErr(t, s.SaveObservation(arpEv("10.0.0.5", "02:00:00:00:00:01", 0)))
	noErr(t, s.SaveObservation(arpEv("10.0.0.5", "02:00:00:00:00:02", 0)))
	noErr(t, s.SaveObservation(arpEv("10.0.0.5", "02:00:00:00:00:03", 0))) // refused live: ip-macs 1
	noErr(t, s.Close())

	// The older binary: observations only.
	s, err = OpenSQLite(path)
	noErr(t, err)
	brExec(t, s,
		`INSERT INTO observations(ts,protocol,src_ip,src_mac) VALUES
		 ('2026-01-02T10:00:00Z','arp','10.0.0.5','02:00:00:00:00:04'),
		 ('2026-01-02T10:01:00Z','arp','10.0.0.6','02:00:00:00:00:11'),
		 ('2026-01-02T10:02:00Z','arp','10.0.0.6','02:00:00:00:00:12'),
		 ('2026-01-02T10:03:00Z','arp','10.0.0.6','02:00:00:00:00:13'),
		 ('2026-01-02T10:04:00Z','arp','10.0.0.7','02:00:00:00:00:21')`)
	noErr(t, s.Close())

	for round := 1; round <= 2; round++ { // the second open must change nothing
		s, err = OpenSQLite(path)
		noErr(t, err)
		cs := s.Conflicts()
		if len(cs) != 2 || cs[0].IP != "10.0.0.5" || len(cs[0].MACs) != 2 || cs[1].IP != "10.0.0.6" || len(cs[1].MACs) != 2 {
			t.Errorf("round %d: conflicts = %+v, want 10.0.0.5 and 10.0.0.6 with two MACs each", round, cs)
		}
		// 10.0.0.5: the live refusal plus the older binary's fourth MAC; 10.0.0.6:
		// its third MAC; 10.0.0.7 is past the IP cap.
		if got := s.Truncated(); got[truncIPMACs] != 3 || got[truncConflictIPs] != 1 {
			t.Errorf("round %d: Truncated = %v, want ip-macs 3 and conflict-ips 1", round, got)
		}
		noErr(t, s.Close())
	}

	// The caps hold on the reopened database.
	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	noErr(t, s.SaveObservation(arpEv("10.0.0.5", "02:00:00:00:00:99", 0)))
	noErr(t, s.SaveObservation(arpEv("10.0.0.8", "02:00:00:00:00:98", 0)))
	if got := s.Truncated(); got[truncIPMACs] != 4 || got[truncConflictIPs] != 2 {
		t.Errorf("after reopen Truncated = %v, want ip-macs 4 and conflict-ips 2", got)
	}
}

// TestIPMACsBackfillWithoutWatermark: a database written before ip_macs
// existed has no watermark: the whole observation log is folded in, first come
// first kept by observation id.
func TestIPMACsBackfillWithoutWatermark(t *testing.T) {
	lowerCap(t, &maxMACsPerIP, 2)
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	brExec(t, s, `DROP TABLE ip_macs`, `DELETE FROM meta WHERE key='`+ipMACsMark+`'`,
		`INSERT INTO observations(ts,protocol,src_ip,src_mac) VALUES
		 ('2026-01-01T10:00:00Z','arp','10.0.0.5','02:00:00:00:00:a2'),
		 ('2026-01-01T10:01:00Z','arp','10.0.0.5','02:00:00:00:00:a1'),
		 ('2026-01-01T10:02:00Z','arp','10.0.0.5','02:00:00:00:00:a3'),
		 ('2026-01-01T10:03:00Z','arp','10.0.0.5','02:00:00:00:00:a2'),
		 ('2026-01-01T10:04:00Z','arp','10.0.0.9','02:00:00:00:00:b1')`)
	noErr(t, s.Close())
	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	cs := s.Conflicts()
	if len(cs) != 1 || cs[0].IP != "10.0.0.5" || !reflect.DeepEqual(cs[0].MACs, []string{"02:00:00:00:00:a1", "02:00:00:00:00:a2"}) {
		t.Errorf("conflicts = %+v, want 10.0.0.5 with its first two MACs", cs)
	}
	if got := s.Truncated()[truncIPMACs]; got != 1 {
		t.Errorf("Truncated[ip-macs] = %d, want 1 (the third MAC, once)", got)
	}
}

// TestIPMACsWatermarkAboveLog: a watermark above the log (the log was replaced
// or cut) is lowered to it on open, so observations written afterwards, even by
// an older silmap, are still folded in.
func TestIPMACsWatermarkAboveLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "above.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	noErr(t, s.SaveObservation(arpEv("10.0.0.5", "02:00:00:00:00:01", 0)))
	brExec(t, s, `UPDATE meta SET value='1000000' WHERE key='`+ipMACsMark+`'`)
	noErr(t, s.Close())
	s, err = OpenSQLite(path) // lowers the mark to the log's last id
	noErr(t, err)
	brExec(t, s, `INSERT INTO observations(ts,protocol,src_ip,src_mac) VALUES
		 ('2026-01-02T10:00:00Z','arp','10.0.0.5','02:00:00:00:00:02')`)
	noErr(t, s.Close())
	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	if cs := s.Conflicts(); len(cs) != 1 || len(cs[0].MACs) != 2 {
		t.Errorf("conflicts = %+v, want 10.0.0.5 with two MACs", cs)
	}
}
