package store

import (
	"path/filepath"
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
