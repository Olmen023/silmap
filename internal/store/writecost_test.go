package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
)

// These tests bound what one frame's writes cost, without timing them: they
// look at the statements a write prepares in a fresh batch and at their plans.

// batchStatements commits the open batch, runs the writes of f in a new one
// and returns the distinct SQL it prepared.
func batchStatements(t *testing.T, s *SQLite, f func()) []string {
	t.Helper()
	s.flush()
	f()
	var out []string
	if s.q != nil {
		for q := range s.q.stmts {
			out = append(out, q)
		}
	}
	return out
}

// queryPlan returns the EXPLAIN QUERY PLAN lines of q.
func queryPlan(t *testing.T, s *SQLite, q string) string {
	t.Helper()
	args := make([]any, strings.Count(q, "?"))
	for i := range args {
		args[i] = ""
	}
	rows, err := s.db.Query("EXPLAIN QUERY PLAN "+q, args...)
	noErr(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		noErr(t, rows.Scan(&id, &parent, &unused, &detail))
		out = append(out, detail)
	}
	noErr(t, rows.Err())
	return strings.Join(out, "; ")
}

// vrrpEv is a VRRP advertisement of vips sent from a non-virtual MAC.
func vrrpEv(vips ...string) model.Event {
	return model.Event{Protocol: model.ProtoVRRP, SrcMAC: "02:00:00:00:00:0a", Routers: vips, Timestamp: time.Unix(1, 0)}
}

// TestSQLiteWritesNoScan: no statement of the writes whose tables traffic can
// fill walks one, for new and repeated values alike.
func TestSQLiteWritesNoScan(t *testing.T) {
	s, _ := openBatchSQLite(t)
	noErr(t, s.AddWantedName("10.0.0.1", "WPAD"))
	stmts := batchStatements(t, s, func() {
		noErr(t, s.AddWantedName("10.0.0.1", "FILESRV"))
		noErr(t, s.AddWantedName("10.0.0.1", "WPAD"))
		noErr(t, s.AddWantedName("10.0.0.2", "WPAD"))
		noErr(t, s.AddWantedIP("10.0.0.3"))
		noErr(t, s.AddWantedIP("10.0.0.3"))
		noErr(t, s.SaveObservation(vrrpEv("10.0.0.4")))
		noErr(t, s.SaveObservation(vrrpEv("10.0.0.4")))
		for i := range 2 {
			_, err := s.RoutedSource("10.0.0.5", "02:00:00:00:00:0b", time.Unix(int64(i), 0))
			noErr(t, err)
		}
		_, err := s.UpsertHost("10.0.0.5", "", "eth0", time.Unix(1, 0))
		noErr(t, err)
		_, err = s.UpsertHost("10.0.0.5", "02:00:00:00:00:0c", "eth0", time.Unix(1, 0))
		noErr(t, err)
	})
	if len(stmts) == 0 {
		t.Fatal("no statement prepared")
	}
	for _, q := range stmts {
		p := queryPlan(t, s, q)
		if strings.Contains(strings.ReplaceAll(p, "SCAN CONSTANT ROW", ""), "SCAN ") {
			t.Errorf("%s\nplan: %s", q, p)
		}
	}
}

// TestSQLiteNoMACHostLookupUsesIndex: a host without a MAC is found through the
// index of MAC-less hosts, not by walking every host that shares the address,
// also in a database created without that index.
func TestSQLiteNoMACHostLookupUsesIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nomac.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	_, err = s.db.Exec(`DROP INDEX IF EXISTS hosts_ip_nomac`)
	noErr(t, err)
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	s.maxAge = time.Hour
	t0 := time.Unix(1, 0)
	_, err = s.UpsertHost("10.0.0.9", "02:00:00:00:00:01", "eth0", t0)
	noErr(t, err)
	want, err := s.UpsertHost("10.0.0.9", "", "eth0", t0)
	noErr(t, err)
	var got int64
	stmts := batchStatements(t, s, func() {
		got, err = s.UpsertHost("10.0.0.9", "", "eth0", t0)
		noErr(t, err)
	})
	if got != want {
		t.Errorf("MAC-less host id = %d, want %d", got, want)
	}
	var looked bool
	for _, q := range stmts {
		if strings.HasPrefix(q, "SELECT") {
			looked = true
			if p := queryPlan(t, s, q); !strings.Contains(p, "hosts_ip_nomac") {
				t.Errorf("%s\nplan: %s, want the hosts_ip_nomac index", q, p)
			}
		}
	}
	if !looked {
		t.Fatalf("no lookup among %q", stmts)
	}
	for _, q := range batchStatements(t, s, func() {
		_, err = s.UpsertHost("10.0.0.9", "02:00:00:00:00:01", "eth0", t0)
		noErr(t, err)
	}) {
		if p := queryPlan(t, s, q); strings.HasPrefix(q, "SELECT") && !strings.Contains(p, "hosts_mac") {
			t.Errorf("%s\nplan: %s, want the hosts_mac index", q, p)
		}
	}
}

// TestSQLiteKnownAndRefusedFactsRunNoSQL: a repeated fact runs no statement and
// a refused one only the drop count, also right after a reopen.
func TestSQLiteKnownAndRefusedFactsRunNoSQL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "facts.db")
	check := func(s *SQLite) {
		t.Helper()
		s.maxAge = time.Hour
		if q := batchStatements(t, s, func() { noErr(t, s.AddNetFact("vtp-vlan", "0")) }); len(q) != 0 {
			t.Errorf("repeat prepared %q, want nothing", q)
		}
		q := batchStatements(t, s, func() { noErr(t, s.AddNetFact("vtp-vlan", "new")) })
		if len(q) != 1 || !strings.Contains(q[0], "INTO truncated") {
			t.Errorf("refusal prepared %q, want only the drop count", q)
		}
	}
	s, err := OpenSQLite(path)
	noErr(t, err)
	for i := range MaxFactsPerKind {
		noErr(t, s.AddNetFact("vtp-vlan", fmt.Sprint(i)))
	}
	check(s)
	noErr(t, s.Close())
	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	check(s)
}

// TestSQLiteCapsAfterReopen: the counts are seeded from the
// database. Names are counted distinct (not per querier row), facts per kind,
// and a stored value is still known, whatever bytes a packet put in it.
func TestSQLiteCapsAfterReopen(t *testing.T) {
	lowerCap(t, &wantedNameCap, 3)
	lowerCap(t, &wantedIPCap, 3)
	path := filepath.Join(t.TempDir(), "reopen.db")
	const odd = "a\x00b\xff"
	s, err := OpenSQLite(path)
	noErr(t, err)
	for _, querier := range []string{"10.0.0.1", "10.0.0.2", ""} {
		noErr(t, s.AddWantedName(querier, "WPAD"))
		noErr(t, s.AddWantedName(querier, odd))
	}
	noErr(t, s.AddNetFact("domain", odd))
	for i := 1; i < MaxFactsPerKind-1; i++ {
		noErr(t, s.AddNetFact("domain", fmt.Sprint(i)))
	}
	noErr(t, s.AddWantedIP("10.0.1.1"))
	noErr(t, s.AddWantedIP("10.0.1.2"))
	for i := 1; i < MaxFactsPerKind; i++ {
		noErr(t, s.SaveObservation(vrrpEv(fmt.Sprintf("10.1.%d.%d", i>>8, i&255))))
	}
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	// One place left under each cap; the stored values take none of it.
	noErr(t, s.AddNetFact("domain", odd))
	noErr(t, s.AddWantedName("10.0.0.3", odd))
	noErr(t, s.AddWantedName("10.0.0.1", "THIRD"))
	noErr(t, s.AddWantedName("10.0.0.1", "FOURTH"))
	noErr(t, s.AddNetFact("domain", "last"))
	noErr(t, s.AddNetFact("domain", "over"))
	noErr(t, s.AddNetFact("domain", odd))
	noErr(t, s.AddNetFact("dns", "over"))
	for _, ip := range []string{"10.0.1.1", "10.0.1.3", "10.0.1.4", "10.0.1.2"} {
		noErr(t, s.AddWantedIP(ip))
	}
	noErr(t, s.SaveObservation(vrrpEv("10.1.0.1", "10.2.0.1", "10.2.0.2", "10.1.0.2")))
	var pairs int
	noErr(t, s.db.QueryRow(`SELECT COUNT(*) FROM vrrp_vips`).Scan(&pairs))
	if pairs != MaxFactsPerKind || len(s.WantedIPs()) != 3 {
		t.Errorf("%d VRRP pairs, IPs %v; want %d and 3", pairs, s.WantedIPs(), MaxFactsPerKind)
	}
	if tr := s.Truncated(); tr[truncVRRPPairs] != 1 || tr[truncWantedIPs] != 1 {
		t.Errorf("Truncated = %v, want one VRRP pair and one wanted IP", tr)
	}
	if got := len(s.WantedNames()); got != 3 {
		t.Errorf("%d names, want 3", got)
	}
	if got := len(s.NetFacts()); got != MaxFactsPerKind+1 {
		t.Errorf("%d facts, want %d", got, MaxFactsPerKind+1)
	}
	tr := s.Truncated()
	if tr[truncWantedNames] != 1 || tr[truncWantedQueriers] != 0 || tr[truncFactKey("domain")] != 1 {
		t.Errorf("Truncated = %v, want one name and one domain", tr)
	}
}

// TestSQLiteCapsAfterFailedWrite: an insert that fails takes no
// place under the cap and leaves the value unknown.
func TestSQLiteCapsAfterFailedWrite(t *testing.T) {
	lowerCap(t, &wantedNameCap, 1)
	lowerCap(t, &wantedIPCap, 1)
	s, _ := openBatchSQLite(t)
	for i := 1; i < MaxFactsPerKind; i++ {
		noErr(t, s.AddNetFact("domain", fmt.Sprint(i)))
		noErr(t, s.SaveObservation(vrrpEv(fmt.Sprintf("10.1.%d.%d", i>>8, i&255))))
	}
	_, err := s.db.Exec(`CREATE TRIGGER no_name BEFORE INSERT ON wanted_names BEGIN SELECT RAISE(ABORT,'boom'); END;
		CREATE TRIGGER no_fact BEFORE INSERT ON net_facts BEGIN SELECT RAISE(ABORT,'boom'); END;
		CREATE TRIGGER no_ip BEFORE INSERT ON wanted_ips BEGIN SELECT RAISE(ABORT,'boom'); END;
		CREATE TRIGGER no_vip BEFORE INSERT ON vrrp_vips BEGIN SELECT RAISE(ABORT,'boom'); END`)
	noErr(t, err)
	if s.AddWantedName("10.0.0.1", "WPAD") == nil || s.AddNetFact("domain", "last") == nil {
		t.Fatal("a failing insert returned nil")
	}
	if s.AddWantedIP("10.0.0.2") == nil || s.SaveObservation(vrrpEv("10.2.0.1")) == nil {
		t.Fatal("a failing insert returned nil")
	}
	_, err = s.db.Exec(`DROP TRIGGER no_name; DROP TRIGGER no_fact; DROP TRIGGER no_ip; DROP TRIGGER no_vip`)
	noErr(t, err)
	noErr(t, s.AddWantedName("10.0.0.1", "WPAD"))
	noErr(t, s.AddNetFact("domain", "last"))
	noErr(t, s.AddWantedIP("10.0.0.2"))
	noErr(t, s.SaveObservation(vrrpEv("10.2.0.1")))
	var pairs int
	noErr(t, s.db.QueryRow(`SELECT COUNT(*) FROM vrrp_vips`).Scan(&pairs))
	if pairs != MaxFactsPerKind || len(s.WantedIPs()) != 1 {
		t.Errorf("%d VRRP pairs, IPs %v; want %d and one", pairs, s.WantedIPs(), MaxFactsPerKind)
	}
	if len(s.WantedNames()) != 1 || len(s.NetFacts()) != MaxFactsPerKind || s.Truncated() != nil {
		t.Errorf("names %v, %d facts, Truncated %v; want WPAD, %d and nothing dropped",
			s.WantedNames(), len(s.NetFacts()), s.Truncated(), MaxFactsPerKind)
	}
}
