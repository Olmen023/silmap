package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSQLiteTruncatedPersistsAcrossReopen: the drop counts live in the
// database, so a reused engagement DB still reports a cap an earlier run
// filled, and a later run adds to it.
func TestSQLiteTruncatedPersistsAcrossReopen(t *testing.T) {
	lowerCap(t, &wantedIPCap, 2)
	path := filepath.Join(t.TempDir(), "trunc.db")

	s, err := OpenSQLite(path)
	noErr(t, err)
	noErr(t, s.AddWantedIP("10.0.0.1"))
	noErr(t, s.AddWantedIP("10.0.0.2"))
	noErr(t, s.AddWantedIP("10.0.0.3")) // over the cap: one drop
	noErr(t, s.AddNetFact("gateway", "10.0.0.254"))
	if n := s.Truncated()[truncWantedIPs]; n != 1 {
		t.Fatalf("first run: wanted-ips truncated = %d, want 1", n)
	}
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	if got := s.Truncated(); len(got) != 1 || got[truncWantedIPs] != 1 {
		t.Errorf("after reopen: Truncated() = %v, want map[wanted-ips:1]", got)
	}
	noErr(t, s.AddWantedIP("10.0.0.2")) // duplicate: not a drop
	noErr(t, s.AddWantedIP("10.0.0.4")) // over the cap again
	if n := s.Truncated()[truncWantedIPs]; n != 2 {
		t.Errorf("second run: wanted-ips truncated = %d, want 2 (1 earlier + 1 now)", n)
	}
	if err := s.ReadErr(); err != nil {
		t.Errorf("ReadErr() = %v, want nil", err)
	}
}

// TestSQLiteTruncatedTableAddedToOlderDB: a database written before the
// truncated table existed opens, gets the table, and reports no truncation
// until a cap drops something.
func TestSQLiteTruncatedTableAddedToOlderDB(t *testing.T) {
	lowerCap(t, &wantedIPCap, 1)
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	noErr(t, s.AddWantedIP("10.0.0.1"))
	if _, err := s.db.Exec(`DROP TABLE truncated; DROP INDEX observations_ip_mac`); err != nil {
		t.Fatal(err)
	}
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	if got := s.Truncated(); got != nil {
		t.Errorf("Truncated() = %v on an older DB, want nil", got)
	}
	noErr(t, s.AddWantedIP("10.0.0.2"))
	if n := s.Truncated()[truncWantedIPs]; n != 1 {
		t.Errorf("wanted-ips truncated = %d, want 1", n)
	}
	if err := s.ReadErr(); err != nil {
		t.Errorf("ReadErr() = %v, want nil", err)
	}
}

// TestSQLiteObservationsIndex: the index Conflicts relies on exists, and the
// query plan of its grouping subquery uses it.
func TestSQLiteObservationsIndex(t *testing.T) {
	s := openTempSQLite(t)
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='observations_ip_mac'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("index observations_ip_mac missing")
	}
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT src_ip FROM observations
		 WHERE src_ip != '' AND src_mac != '' GROUP BY src_ip HAVING COUNT(DISTINCT src_mac) > 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	used := false
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		if detail, ok := vals[len(vals)-1].(string); ok && strings.Contains(detail, "observations_ip_mac") {
			used = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !used {
		t.Error("the Conflicts grouping query does not use observations_ip_mac")
	}
}

// TestSQLiteReadErrFromScan: a row that cannot be scanned (a NULL ip, read
// into a string) is skipped and reported by ReadErr, while the other rows are
// still returned. Query succeeds here: the error comes from Scan.
func TestSQLiteReadErrFromScan(t *testing.T) {
	s := openTempSQLite(t)
	_, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Unix(1, 0))
	noErr(t, err)
	if _, err := s.db.Exec(`INSERT INTO hosts(ip,mac,iface,first_seen,last_seen) VALUES(NULL,'aa:bb:cc:00:00:06','eth0','x','x')`); err != nil {
		t.Fatal(err)
	}
	hosts := s.Hosts()
	if len(hosts) != 1 || hosts[0].IP != "10.0.0.5" {
		t.Errorf("Hosts() = %+v, want only the readable host 10.0.0.5", hosts)
	}
	if s.ReadErr() == nil {
		t.Fatal("ReadErr() = nil after a Scan of NULL into a string")
	}
}

// TestSQLiteReadErrFromIteration: an error raised while stepping to a later
// row (here abs() overflowing on the second row) surfaces from rows.Err, not
// from Query, and is still recorded; the rows read before it are kept.
func TestSQLiteReadErrFromIteration(t *testing.T) {
	s := openTempSQLite(t)
	// Values in a table (not constants SQLite could evaluate once up front), read
	// in rowid order: abs(min int64) fails only when the second row is stepped.
	if _, err := s.db.Exec(`CREATE TABLE iter_t(v INTEGER);
		INSERT INTO iter_t(v) VALUES(1);
		INSERT INTO iter_t(v) VALUES(-9223372036854775807 - 1)`); err != nil {
		t.Fatal(err)
	}
	var got []int64
	s.each(`SELECT abs(v) FROM iter_t`, func(r *sql.Rows) error {
		var v int64
		if err := r.Scan(&v); err != nil {
			return err
		}
		got = append(got, v)
		return nil
	})
	if len(got) != 1 || got[0] != 1 {
		t.Errorf("rows read = %v, want [1] before the failing row", got)
	}
	if s.ReadErr() == nil {
		t.Fatal("ReadErr() = nil after an iteration error")
	}
}
