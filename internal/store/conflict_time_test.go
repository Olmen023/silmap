package store

import (
	"testing"
	"time"

	"silmap/internal/model"
)

// Conflict-time tests: a conflict whose MACs were seen one after another, with
// at least reassignGap between them, is downgraded to Sequential (an IP reused
// over time); every other shape stays contested. Checked on both backends.

var ctBase = time.Date(2026, 3, 4, 9, 0, 0, 0, time.UTC)

const (
	ctIP   = "10.0.0.40"
	ctMacA = "aa:aa:aa:aa:aa:0a"
	ctMacB = "bb:bb:bb:bb:bb:0b"
	ctMacC = "cc:cc:cc:cc:cc:0c"
)

// ctSee records an ARP sighting of (ip, mac) at ctBase+off.
func ctSee(t *testing.T, s Store, ip, mac string, off time.Duration) {
	t.Helper()
	noErr(t, s.SaveObservation(model.Event{
		Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: mac, Timestamp: ctBase.Add(off),
	}))
}

func ctMin(n int) time.Duration { return time.Duration(n) * time.Minute }

func TestConflictOverlapStaysContested(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		ctSee(t, s, ctIP, ctMacA, 0)
		ctSee(t, s, ctIP, ctMacA, ctMin(30))
		ctSee(t, s, ctIP, ctMacB, ctMin(20)) // inside A's window
		ctSee(t, s, ctIP, ctMacB, ctMin(60))
		c := onlyConflict(t, s.Conflicts(), ctIP)
		if c.Sequential || c.Seen != nil {
			t.Errorf("overlapping windows: %+v, want contested (not Sequential, no Seen)", c)
		}
	})
}

func TestConflictAlternationStaysContested(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		ctSee(t, s, ctIP, ctMacA, 0)
		ctSee(t, s, ctIP, ctMacB, ctMin(30))
		ctSee(t, s, ctIP, ctMacA, ctMin(60)) // A comes back: A spans B
		if c := onlyConflict(t, s.Conflicts(), ctIP); c.Sequential {
			t.Errorf("A-B-A alternation marked Sequential: %+v", c)
		}
	})
}

func TestConflictShortGapStaysContested(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		ctSee(t, s, ctIP, ctMacA, 0)
		ctSee(t, s, ctIP, ctMacA, ctMin(5))
		ctSee(t, s, ctIP, ctMacB, ctMin(5)+reassignGap-time.Second) // just under the gap
		if c := onlyConflict(t, s.Conflicts(), ctIP); c.Sequential {
			t.Errorf("gap below reassignGap marked Sequential: %+v", c)
		}
	})
}

func TestConflictLongGapIsSequential(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		ctSee(t, s, ctIP, ctMacB, 0)
		ctSee(t, s, ctIP, ctMacB, ctMin(5))
		ctSee(t, s, ctIP, ctMacA, ctMin(5)+reassignGap) // exactly the gap
		ctSee(t, s, ctIP, ctMacA, ctMin(40))
		c := onlyConflict(t, s.Conflicts(), ctIP)
		if !c.Sequential {
			t.Fatalf("gap of reassignGap not Sequential: %+v", c)
		}
		if len(c.MACs) != 2 || c.MACs[0] != ctMacA || c.MACs[1] != ctMacB {
			t.Errorf("MACs = %v, want sorted [A B]", c.MACs)
		}
		// Seen is chronological: B first, then A.
		want := []ConflictSighting{
			{MAC: ctMacB, First: ctBase, Last: ctBase.Add(ctMin(5))},
			{MAC: ctMacA, First: ctBase.Add(ctMin(5) + reassignGap), Last: ctBase.Add(ctMin(40))},
		}
		assertSeen(t, c.Seen, want)
	})
}

func TestConflictInfrastructureStaysContested(t *testing.T) {
	for _, kind := range conflictInfraKinds {
		t.Run(kind, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, s Store) {
				noErr(t, s.AddNetFact(kind, ctIP))
				ctSee(t, s, ctIP, ctMacA, 0)
				ctSee(t, s, ctIP, ctMacB, ctMin(60))
				if c := onlyConflict(t, s.Conflicts(), ctIP); c.Sequential {
					t.Errorf("%s IP marked Sequential: %+v", kind, c)
				}
			})
		})
	}
}

func TestConflictVRRPVIPStaysContested(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		// Only A advertises the VIP, so nothing is Expected; still a VIP.
		noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoVRRP, SrcMAC: ctMacA, Routers: []string{ctIP}, Timestamp: ctBase}))
		ctSee(t, s, ctIP, ctMacA, 0)
		ctSee(t, s, ctIP, ctMacB, ctMin(60))
		if c := onlyConflict(t, s.Conflicts(), ctIP); c.Sequential {
			t.Errorf("VRRP VIP marked Sequential: %+v", c)
		}
	})
}

func TestConflictFHRPVirtualStaysContested(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		ctSee(t, s, ctIP, "00:00:0c:07:ac:0a", 0) // HSRP virtual MAC
		ctSee(t, s, ctIP, ctMacB, ctMin(60))
		if c := onlyConflict(t, s.Conflicts(), ctIP); c.Sequential {
			t.Errorf("FHRP virtual MAC conflict marked Sequential: %+v", c)
		}
	})
}

func TestConflictThreeMACsOneOverlapStaysContested(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		ctSee(t, s, ctIP, ctMacA, 0)
		ctSee(t, s, ctIP, ctMacA, ctMin(5))
		ctSee(t, s, ctIP, ctMacB, ctMin(30))
		ctSee(t, s, ctIP, ctMacB, ctMin(50))
		ctSee(t, s, ctIP, ctMacC, ctMin(45)) // overlaps B only
		ctSee(t, s, ctIP, ctMacC, ctMin(90))
		if c := onlyConflict(t, s.Conflicts(), ctIP); c.Sequential {
			t.Errorf("3 MACs with one overlap marked Sequential: %+v", c)
		}
	})
}

func TestConflictThreeMACsDisjointIsSequential(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		ctSee(t, s, ctIP, ctMacA, 0)
		ctSee(t, s, ctIP, ctMacB, ctMin(30))
		ctSee(t, s, ctIP, ctMacC, ctMin(60))
		if c := onlyConflict(t, s.Conflicts(), ctIP); !c.Sequential || len(c.Seen) != 3 {
			t.Errorf("3 disjoint MACs: %+v, want Sequential with 3 sightings", c)
		}
	})
}

// TestConflictOutOfOrderWindows: the windows (first only backward, last only
// forward) do not depend on the order the events arrive in.
func TestConflictOutOfOrderWindows(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		ctSee(t, s, ctIP, ctMacA, ctMin(70))
		ctSee(t, s, ctIP, ctMacB, ctMin(10))
		ctSee(t, s, ctIP, ctMacA, ctMin(40))
		ctSee(t, s, ctIP, ctMacB, 0)
		ctSee(t, s, ctIP, ctMacA, ctMin(55))
		ctSee(t, s, ctIP, ctMacB, ctMin(5))
		c := onlyConflict(t, s.Conflicts(), ctIP)
		if !c.Sequential {
			t.Fatalf("out-of-order but disjoint windows not Sequential: %+v", c)
		}
		assertSeen(t, c.Seen, []ConflictSighting{
			{MAC: ctMacB, First: ctBase, Last: ctBase.Add(ctMin(10))},
			{MAC: ctMacA, First: ctBase.Add(ctMin(40)), Last: ctBase.Add(ctMin(70))},
		})
	})
}

// TestConflictUnknownTimeStaysContested: a sighting without a timestamp cannot
// prove the windows are apart.
func TestConflictUnknownTimeStaysContested(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: ctIP, SrcMAC: ctMacA}))
		ctSee(t, s, ctIP, ctMacB, ctMin(60))
		if c := onlyConflict(t, s.Conflicts(), ctIP); c.Sequential {
			t.Errorf("zero-time sighting marked Sequential: %+v", c)
		}
	})
}

func assertSeen(t *testing.T, got, want []ConflictSighting) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("Seen = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].MAC != want[i].MAC || !got[i].First.Equal(want[i].First) || !got[i].Last.Equal(want[i].Last) {
			t.Errorf("Seen[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestConflictMgmtIPIsInfra: a CDP/LLDP management IP (stored as
// "IP (device)") is infrastructure, so a conflict on it is never Sequential.
func TestConflictMgmtIPIsInfra(t *testing.T) {
	t0 := time.Date(2026, 3, 4, 9, 0, 0, 0, time.UTC)
	forEachBackend(t, func(t *testing.T, s Store) {
		noErr(t, s.AddNetFact("mgmt-ip", "10.0.0.3 (core-sw)"))
		noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.3", SrcMAC: "aa:aa:aa:aa:aa:01", Timestamp: t0}))
		noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.3", SrcMAC: "aa:aa:aa:aa:aa:02", Timestamp: t0.Add(time.Hour)}))
		cs := s.Conflicts()
		if len(cs) != 1 || cs[0].Sequential {
			t.Errorf("conflicts = %+v, want one, not Sequential (management IP)", cs)
		}
	})
}
