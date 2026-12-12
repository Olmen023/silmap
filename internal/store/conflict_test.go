package store

import (
	"path/filepath"
	"testing"
	"time"

	"silmap/internal/model"
)

// feedBindings records a few ARP-style observations into a store: one IP seen
// with two different MACs (a conflict) and a clean IP with a single MAC.
func feedBindings(t *testing.T, s Store) {
	t.Helper()
	obs := []model.Event{
		{Protocol: model.ProtoARP, SrcIP: "10.0.0.1", SrcMAC: "aa:aa:aa:aa:aa:aa"},
		{Protocol: model.ProtoARP, SrcIP: "10.0.0.1", SrcMAC: "bb:bb:bb:bb:bb:bb"}, // spoof
		{Protocol: model.ProtoARP, SrcIP: "10.0.0.1", SrcMAC: "aa:aa:aa:aa:aa:aa"}, // repeat
		{Protocol: model.ProtoARP, SrcIP: "10.0.0.9", SrcMAC: "cc:cc:cc:cc:cc:cc"}, // clean
	}
	for _, e := range obs {
		if err := s.SaveObservation(e); err != nil {
			t.Fatal(err)
		}
	}
}

func assertConflict(t *testing.T, got []IPConflict) {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("Conflicts = %+v, want exactly 1 (10.0.0.1)", got)
	}
	c := got[0]
	if c.IP != "10.0.0.1" {
		t.Errorf("conflict IP = %q, want 10.0.0.1", c.IP)
	}
	if len(c.MACs) != 2 || c.MACs[0] != "aa:aa:aa:aa:aa:aa" || c.MACs[1] != "bb:bb:bb:bb:bb:bb" {
		t.Errorf("conflict MACs = %v, want [aa.. bb..] (sorted, deduped)", c.MACs)
	}
}

func TestMemoryConflicts(t *testing.T) {
	m := NewMemory()
	feedBindings(t, m)
	assertConflict(t, m.Conflicts())
}

// TestHostsSameIPOrderedByMAC checks two hosts sharing an IP (an FHRP virtual
// MAC and an impostor both claiming the gateway) come back in MAC order from
// both backends, so reports listing them are deterministic.
func TestHostsSameIPOrderedByMAC(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range []Store{NewMemory(), db} {
		for _, mac := range []string{"66:66:66:66:66:66", "00:00:0c:07:ac:0a", "00:00:0c:00:00:02"} {
			ip := "10.0.0.1"
			if mac == "00:00:0c:00:00:02" {
				ip = "10.0.0.2"
			}
			if _, err := s.UpsertHost(ip, mac, "eth0", time.Unix(0, 0)); err != nil {
				t.Fatal(err)
			}
		}
		var got []string
		for _, h := range s.Hosts() {
			got = append(got, h.IP+"|"+h.MAC)
		}
		want := []string{"10.0.0.1|00:00:0c:07:ac:0a", "10.0.0.1|66:66:66:66:66:66", "10.0.0.2|00:00:0c:00:00:02"}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
			t.Errorf("%T hosts = %v, want %v", s, got, want)
		}
	}
}

func TestSQLiteConflicts(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	feedBindings(t, db)
	assertConflict(t, db.Conflicts())
}
