package core

import (
	"encoding/json"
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
// replay doubles the drop counters by design. A routed event is the exception:
// its MAC is left out only while its address is bound to none, so when another
// event of the input binds it, a replay can record it with the MAC. Such an
// event is compared by the conflicts only, and as an ordinary one otherwise.
func FuzzEventReplay(f *testing.F) {
	// Sightings of one IP by two MACs, and a host with names and facts.
	f.Add([]byte{0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 2, 40, 0, 0, 0, 0, 2, 2, 6, 9, 0xff, 1, 0x7f, 7})
	// VRRP advertisements for one VIP from two nodes, then both claim it.
	f.Add([]byte{6, 1, 1, 0, 0x40, 3, 0, 0, 6, 2, 2, 0, 0x40, 3, 0, 0, 0, 4, 1, 1, 0, 0, 0, 0, 0, 4, 2, 2, 0, 0, 0, 0})
	// A routed event whose address no other event binds.
	f.Add([]byte{134, 1, 1, 5, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		var withRouted []model.Event
		bound := map[string]bool{} // addresses some event binds to a MAC
		for i := 0; i+parityRecord <= len(data) && len(withRouted) < 64; i += parityRecord {
			e := parityEvent(data[i : i+parityRecord])
			withRouted = append(withRouted, e)
			if !e.Routed && e.SrcMAC != "" {
				bound[e.SrcIP] = true
			}
		}
		events := append([]model.Event(nil), withRouted...)
		for i := range events {
			events[i].Routed = events[i].Routed && !bound[events[i].SrcIP]
		}
		if len(events) == 0 {
			return
		}
		wantC, capped := orderConflicts(t, withRouted)
		if gotC, _ := orderConflicts(t, append(withRouted[:len(withRouted):len(withRouted)], withRouted...)); !capped && gotC != wantC {
			t.Fatalf("replaying routed events changes the conflicts\nonce:  %s\ntwice: %s", wantC, gotC)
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

		if got, before := reopenedReplay(t, events, paritySnapshot); got != before {
			t.Fatalf("replaying %d events into a reopened database changes the inventory\nonce:     %s\nreopened: %s", len(events), before, got)
		}
		if !capped {
			conflicts := func(t *testing.T, s store.Store) string {
				out, err := json.Marshal(s.Conflicts())
				if err != nil {
					t.Fatal(err)
				}
				return string(out)
			}
			if got, before := reopenedReplay(t, withRouted, conflicts); got != before {
				t.Fatalf("replaying routed events into a reopened database changes the conflicts\nonce:     %s\nreopened: %s", before, got)
			}
		}
	})
}

// reopenedReplay loads events into a new database, reopens it and loads them
// again. It returns snap of the database after and before the second load.
func reopenedReplay(t *testing.T, events []model.Event, snap func(*testing.T, store.Store) string) (after, before string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "replay.db")
	for i, out := range []*string{&before, &after} {
		db, err := store.OpenSQLite(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() }) // also on a failing feed
		feed(t, db, events)
		*out = snap(t, db)
		if err := db.Close(); err != nil {
			t.Fatalf("close %d: %v", i, err)
		}
	}
	return after, before
}
