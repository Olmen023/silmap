package store

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"silmap/internal/model"
)

const (
	routedMAC = "02:00:00:00:00:0b"
	ownerMAC  = "02:00:00:00:00:0c"
)

func setAside(t *testing.T, s Store, ip, mac string, want bool) {
	t.Helper()
	bound, err := s.RoutedSource(ip, mac, time.Unix(1, 0))
	noErr(t, err)
	if bound != want {
		t.Errorf("RoutedSource(%s, %s) = %v, want %v", ip, mac, bound, want)
	}
}

func bind(t *testing.T, s Store, ip, mac string) {
	t.Helper()
	noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: mac, Timestamp: time.Unix(2, 0)}))
}

// The caps of the MACs set aside: new addresses and new MACs over them are
// refused and counted, known ones are not.
func TestRoutedSourceCaps(t *testing.T) {
	lowerCap(t, &maxConflictIPs, 2)
	lowerCap(t, &maxMACsPerIP, 2)
	forEachBackend(t, func(t *testing.T, s Store) {
		for _, p := range [][2]string{{"10.0.0.1", "a"}, {"10.0.0.1", "b"}, {"10.0.0.1", "c"}, {"10.0.0.2", "a"}, {"10.0.0.3", "a"}, {"10.0.0.1", "a"}} {
			setAside(t, s, p[0], p[1], false)
		}
		if got := s.Truncated(); got[truncIPMACs] != 1 || got[truncConflictIPs] != 1 {
			t.Errorf("Truncated = %v, want one of each", got)
		}
		// Every MAC set aside counts next to the bound ones.
		bind(t, s, "10.0.0.1", "d")
		bind(t, s, "10.0.0.1", "e")
		if c := s.Conflicts(); len(c) != 1 || !slices.Equal(c[0].MACs, []string{"a", "b", "d", "e"}) {
			t.Errorf("Conflicts = %+v", c)
		}
	})
}

// The address count is read back when the database is opened again.
func TestRoutedSourceCapAfterReopen(t *testing.T) {
	lowerCap(t, &maxConflictIPs, 1)
	path := filepath.Join(t.TempDir(), "routed.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	setAside(t, s, "10.0.0.1", routedMAC, false)
	noErr(t, s.Close())
	s, err = OpenSQLite(path)
	noErr(t, err)
	defer s.Close()
	setAside(t, s, "10.0.0.2", routedMAC, false)
	if got := s.Truncated(); got[truncConflictIPs] != 1 {
		t.Errorf("Truncated = %v, want the second address refused", got)
	}
}

// With the observation log full the owner has no logged row, and the conflict
// with the MAC set aside is still reported.
func TestRoutedConflictWithFullLog(t *testing.T) {
	lowerCap(t, &maxObservations, 1)
	forEachBackend(t, func(t *testing.T, s Store) {
		bind(t, s, "10.0.0.9", "02:00:00:00:00:09")
		setAside(t, s, "10.0.0.1", routedMAC, false)
		bind(t, s, "10.0.0.1", ownerMAC)
		if c := s.Conflicts(); len(c) != 1 || c[0].IP != "10.0.0.1" || !slices.Equal(c[0].MACs, []string{routedMAC, ownerMAC}) {
			t.Errorf("Conflicts = %+v, want both MACs on 10.0.0.1", c)
		}
	})
}
