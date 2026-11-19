package store

import (
	"path/filepath"
	"reflect"
	"testing"
)

// feedWanted records three queries: two hosts asking for BACKUP01 (a poisoning
// candidate with known queriers) and one query for GHOST with no source IP.
func feedWanted(t *testing.T, s Store) {
	t.Helper()
	for _, qr := range []struct{ querier, name string }{
		{"10.0.0.70", "BACKUP01"},
		{"10.0.0.71", "BACKUP01"},
		{"10.0.0.70", "BACKUP01"}, // duplicate, must dedupe
		{"", "GHOST"},             // unknown source
	} {
		if err := s.AddWantedName(qr.querier, qr.name); err != nil {
			t.Fatal(err)
		}
	}
}

func assertWanted(t *testing.T, s Store) {
	t.Helper()
	if names := s.WantedNames(); len(names) != 2 || names[0] != "BACKUP01" || names[1] != "GHOST" {
		t.Errorf("WantedNames = %v, want [BACKUP01 GHOST]", names)
	}
	got := s.WantedQueriers()
	want := map[string][]string{
		"BACKUP01": {"10.0.0.70", "10.0.0.71"}, // sorted, deduped
		"GHOST":    nil,                        // known name, no querier
	}
	if _, ok := got["GHOST"]; !ok {
		t.Errorf("GHOST missing from WantedQueriers = %v (unknown-source queries must still appear)", got)
	}
	if !reflect.DeepEqual(got["BACKUP01"], want["BACKUP01"]) {
		t.Errorf("BACKUP01 queriers = %v, want %v", got["BACKUP01"], want["BACKUP01"])
	}
	if len(got["GHOST"]) != 0 {
		t.Errorf("GHOST queriers = %v, want empty", got["GHOST"])
	}
}

func TestMemoryWantedQueriers(t *testing.T) {
	m := NewMemory()
	feedWanted(t, m)
	assertWanted(t, m)
}

func TestSQLiteWantedQueriers(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	feedWanted(t, db)
	assertWanted(t, db)
}
