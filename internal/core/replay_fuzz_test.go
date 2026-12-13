package core

import (
	"path/filepath"
	"testing"

	"silmap/internal/model"
	"silmap/internal/store"
)

// FuzzEventReplay checks replaying events changes nothing: the same capture
// loaded twice into one store, or loaded again into a reopened engagement
// database, gives the inventory of loading it once. Every observation is a
// set member or a min/max (first/last seen), so a replay must be idempotent.
// Inputs that hit a cap are skipped: a cap counts each refused attempt, so a
// replay doubles the drop counters by design.
func FuzzEventReplay(f *testing.F) {
	// Sightings of one IP by two MACs, and a host with names and facts.
	f.Add([]byte{0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 2, 40, 0, 0, 0, 0, 2, 2, 6, 9, 0xff, 1, 0x7f, 7})
	// VRRP advertisements for one VIP from two nodes, then both claim it.
	f.Add([]byte{6, 1, 1, 0, 0x40, 3, 0, 0, 6, 2, 2, 0, 0x40, 3, 0, 0, 0, 4, 1, 1, 0, 0, 0, 0, 0, 4, 2, 2, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		var events []model.Event
		for i := 0; i+parityRecord <= len(data) && len(events) < 64; i += parityRecord {
			events = append(events, parityEvent(data[i:i+parityRecord]))
		}
		if len(events) == 0 {
			return
		}
		once := store.NewMemory()
		feed(t, once, events)
		if len(once.Truncated()) > 0 {
			return
		}
		want := paritySnapshot(t, once)

		twice := store.NewMemory()
		feed(t, twice, events)
		feed(t, twice, events)
		if got := paritySnapshot(t, twice); got != want {
			t.Fatalf("replaying %d events changes the inventory\nonce:  %s\ntwice: %s", len(events), want, got)
		}

		path := filepath.Join(t.TempDir(), "replay.db")
		db, err := store.OpenSQLite(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() }) // also on a failing feed
		feed(t, db, events)
		before := paritySnapshot(t, db)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := store.OpenSQLite(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reopened.Close() })
		feed(t, reopened, events)
		if got := paritySnapshot(t, reopened); got != before {
			t.Fatalf("replaying %d events into a reopened database changes the inventory\nonce:     %s\nreopened: %s", len(events), before, got)
		}
	})
}
