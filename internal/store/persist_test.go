package store

import (
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// TestSQLitePersistsAcrossReopen validates the "one database per engagement"
// claim: hosts written in one session are still present when the same database
// file is reopened in a later session, and new hosts accumulate alongside them.
func TestSQLitePersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engagement.db")
	now := time.Now()

	db1, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := db1.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db1.AddHostname(id, "first.local"); err != nil {
		t.Fatal(err)
	}
	if err := db1.AddNetFact("gateway", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := db1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen the same file (a later capture session of the same engagement).
	db2, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if _, err := db2.UpsertHost("10.0.0.6", "aa:bb:cc:00:00:06", "eth0", now); err != nil {
		t.Fatal(err)
	}

	hosts := db2.Hosts()
	if len(hosts) != 2 {
		t.Fatalf("got %d hosts after reopen, want 2 (prior + new): %+v", len(hosts), hosts)
	}
	// The host and hostname from the first session survived.
	first := hosts[0]
	if first.IP != "10.0.0.5" || len(first.Hostnames) != 1 || first.Hostnames[0] != "first.local" {
		t.Errorf("reopened host = %+v, want 10.0.0.5 / [first.local]", first)
	}
	if nf := db2.NetFacts(); len(nf) != 1 || nf[0].Value != "10.0.0.1" {
		t.Errorf("net facts = %+v, want the gateway from the first session", nf)
	}
}

// TestSQLiteCapsPerHostWrites checks the on-disk store bounds per-host lists at
// write time (like the in-memory store), so crafted input — many distinct
// hostnames/services announced for one host — cannot grow the DB file without
// bound. Without the cap the report is still bounded on read, but the database
// would keep every crafted row.
func TestSQLiteCapsPerHostWrites(t *testing.T) {
	sq, err := OpenSQLite(filepath.Join(t.TempDir(), "cap.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()

	id, err := sq.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Announce far more distinct names/services than the per-host cap.
	for i := 0; i < maxPerHost+50; i++ {
		n := "host-" + strconv.Itoa(i)
		if err := sq.AddHostname(id, n); err != nil {
			t.Fatal(err)
		}
		if err := sq.AddService(id, "mdns", "svc-"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}

	for _, tbl := range []string{"hostnames", "services"} {
		var n int
		if err := sq.db.QueryRow("SELECT COUNT(*) FROM "+tbl+" WHERE host_id=?", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != maxPerHost {
			t.Errorf("%s stored %d rows for the host, want the cap of %d", tbl, n, maxPerHost)
		}
	}
}

// TestSQLiteARPRequestsAcrossReopen: a later session of the engagement keeps
// the pairs, lowers a known pair's time (never raises it), and counts the cap
// from the rows already in the file.
func TestSQLiteARPRequestsAcrossReopen(t *testing.T) {
	lowerCap(t, &arpRequestCap, 2)
	path := filepath.Join(t.TempDir(), "arp.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	const mac, ip = "02:00:00:00:00:07", "10.0.0.7"
	noErr(t, s.AddARPRequest(mac, ip, "10.0.0.1", time.Unix(100, 0)))
	noErr(t, s.AddARPRequest(mac, ip, "10.0.0.2", time.Unix(100, 0)))
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	noErr(t, s.AddARPRequest(mac, ip, "10.0.0.1", time.Unix(200, 0))) // later
	noErr(t, s.AddARPRequest(mac, ip, "10.0.0.2", time.Unix(50, 0)))  // earlier
	noErr(t, s.AddARPRequest(mac, ip, "10.0.0.3", time.Unix(1, 0)))   // over the cap
	want := []ARPRequest{
		{MAC: mac, IP: ip, Target: "10.0.0.1", First: time.Unix(100, 0).UTC()},
		{MAC: mac, IP: ip, Target: "10.0.0.2", First: time.Unix(50, 0).UTC()},
	}
	if got := s.ARPRequests(); !reflect.DeepEqual(got, want) {
		t.Errorf("ARPRequests = %+v, want %+v", got, want)
	}
	if n := s.Truncated()[truncARPRequests]; n != 1 {
		t.Errorf("Truncated[%s] = %d, want 1", truncARPRequests, n)
	}
}

// TestSQLiteOldDatabaseGainsARPRequests: a database written before the
// arp_requests table existed opens and records pairs. Nobody knows who asked
// for its earlier wanted IPv4 addresses, and that is on record too (a pair with
// no requester, once), so a later sweep cannot pass for their only requester.
// An IPv6 one comes from NDP and never has a pair.
func TestSQLiteOldDatabaseGainsARPRequests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	noErr(t, s.AddWantedIP("10.0.0.9"))
	noErr(t, s.AddWantedIP("2001:db8::9"))
	brExec(t, s, `DROP TABLE IF EXISTS arp_requests`)
	noErr(t, s.Close())

	for run := 0; run < 2; run++ { // the second opening adds nothing
		s, err = OpenSQLite(path)
		noErr(t, err)
		noErr(t, s.AddWantedIP("10.0.0.8"))
		noErr(t, s.AddARPRequest("02:00:00:00:00:07", "10.0.0.7", "10.0.0.8", time.Unix(1, 0)))
		noErr(t, s.AddARPRequest("02:00:00:00:00:07", "10.0.0.7", "10.0.0.9", time.Unix(1, 0)))
		got := s.ARPRequests()
		if len(got) != 3 || got[0].MAC != "" || got[0].IP != "" || got[0].Target != "10.0.0.9" || s.narp != 3 {
			t.Errorf("run %d: ARPRequests = %+v (narp %d), want 10.0.0.9 with no requester and the two pairs", run, got, s.narp)
		}
		if run == 0 {
			noErr(t, s.Close())
		}
	}
	defer s.Close()
	if wi := s.WantedIPs(); len(wi) != 3 {
		t.Errorf("WantedIPs = %v, want the earlier data kept", wi)
	}
}
