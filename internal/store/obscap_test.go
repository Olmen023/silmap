package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
)

// Tests of the SQLite observation-log cap (MaxObservations): the log keeps its
// first rows, everything else keeps working, and Conflicts stays honest about
// the windows the lost rows would have widened. Synthetic data only.

const (
	ocIP   = "10.9.0.1"
	ocMacA = "aa:aa:aa:aa:00:01"
	ocMacB = "ba:ba:ba:ba:00:02" // unicast, locally administered; sorts after ocMacA
)

func ocOpen(t *testing.T, path string) *SQLite {
	t.Helper()
	s, err := OpenSQLite(path)
	noErr(t, err)
	return s
}

func ocSee(t *testing.T, s Store, ip, mac string, off time.Duration) {
	t.Helper()
	noErr(t, s.SaveObservation(model.Event{
		Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: mac, Timestamp: ctBase.Add(off),
	}))
}

func ocRows(t *testing.T, s *SQLite) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// N+k saves leave N rows and k counted drops, and the count (rows and drops)
// survives a reopen: the next save past the cap is still refused.
func TestObservationCapKeepsFirstRowsAcrossReopen(t *testing.T) {
	lowerCap(t, &maxObservations, 5)
	path := filepath.Join(t.TempDir(), "obs.db")
	s := ocOpen(t, path)
	for i := 0; i < 8; i++ {
		noErr(t, s.SaveObservation(batchObs(i)))
	}
	if n := ocRows(t, s); n != 5 {
		t.Fatalf("rows = %d, want 5", n)
	}
	if got := s.Truncated()[truncObservations]; got != 3 {
		t.Fatalf("truncated[observations] = %d, want 3", got)
	}
	var first string
	if err := s.db.QueryRow(`SELECT src_ip FROM observations ORDER BY id LIMIT 1`).Scan(&first); err != nil || first != batchObs(0).SrcIP {
		t.Fatalf("first row = %q (%v), want the first event kept", first, err)
	}
	noErr(t, s.Close())

	s = ocOpen(t, path)
	defer s.Close()
	if got := s.Truncated()[truncObservations]; got != 3 {
		t.Errorf("after reopen truncated = %d, want 3", got)
	}
	noErr(t, s.SaveObservation(batchObs(9)))
	if n := ocRows(t, s); n != 5 {
		t.Errorf("rows after reopen + save = %d, want 5 (count seeded from the table)", n)
	}
	if got := s.Truncated()[truncObservations]; got != 4 {
		t.Errorf("truncated after reopen + save = %d, want 4", got)
	}
}

// A claimant that arrives after the cap has no log row, yet still makes the
// conflict, and its unknown window means the conflict is not Sequential.
func TestObservationCapLateClaimantStillConflicts(t *testing.T) {
	lowerCap(t, &maxObservations, 2)
	s := ocOpen(t, filepath.Join(t.TempDir(), "late.db"))
	defer s.Close()
	ocSee(t, s, ocIP, ocMacA, 0)
	ocSee(t, s, ocIP, ocMacA, ctMin(1))
	ocSee(t, s, ocIP, ocMacB, ctMin(120)) // over the cap: no row
	if n := ocRows(t, s); n != 2 {
		t.Fatalf("rows = %d, want 2", n)
	}
	c := onlyConflict(t, s.Conflicts(), ocIP)
	if len(c.MACs) != 2 || c.MACs[0] != ocMacA || c.MACs[1] != ocMacB {
		t.Errorf("MACs = %v, want [A B]", c.MACs)
	}
	if c.Sequential || c.Seen != nil {
		t.Errorf("late claimant conflict = %+v, want not Sequential", c)
	}
}

// A conflict that read as Sequential while the log was whole stops being
// labelled so once the cap has dropped any event.
func TestObservationCapClearsSequential(t *testing.T) {
	lowerCap(t, &maxObservations, 4)
	s := ocOpen(t, filepath.Join(t.TempDir(), "seq.db"))
	defer s.Close()
	ocSee(t, s, ocIP, ocMacA, 0)
	ocSee(t, s, ocIP, ocMacA, ctMin(5))
	ocSee(t, s, ocIP, ocMacB, ctMin(60))
	ocSee(t, s, ocIP, ocMacB, ctMin(90))
	if c := onlyConflict(t, s.Conflicts(), ocIP); !c.Sequential || len(c.Seen) != 2 {
		t.Fatalf("before the cap: %+v, want Sequential with 2 windows", c)
	}
	ocSee(t, s, ocIP, ocMacA, ctMin(95)) // dropped; A would have spanned B
	if c := onlyConflict(t, s.Conflicts(), ocIP); c.Sequential || c.Seen != nil {
		t.Errorf("after the cap: %+v, want not Sequential and no Seen", c)
	}
}

// Past the cap hosts, names and facts keep updating.
func TestObservationCapOthersKeepWorking(t *testing.T) {
	lowerCap(t, &maxObservations, 1)
	s := ocOpen(t, filepath.Join(t.TempDir(), "rest.db"))
	defer s.Close()
	ocSee(t, s, "10.9.0.2", ocMacA, 0)
	ocSee(t, s, "10.9.0.3", ocMacB, ctMin(1)) // dropped
	_, err := s.UpsertHost("10.9.0.3", ocMacB, "eth0", ctBase)
	noErr(t, err)
	noErr(t, s.AddWantedName("10.9.0.3", "FILESRV"))
	noErr(t, s.AddNetFact("gateway", "10.9.0.254"))
	noErr(t, s.SaveObservation(model.Event{Protocol: model.ProtoVRRP, SrcIP: "10.9.0.7", SrcMAC: ocMacA,
		Routers: []string{"10.9.0.1"}, Timestamp: ctBase})) // dropped, VRRP pair kept
	var vp int
	noErr(t, s.db.QueryRow(`SELECT COUNT(*) FROM vrrp_vips WHERE ip='10.9.0.1' AND mac=?`, ocMacA).Scan(&vp))
	if vp != 1 {
		t.Errorf("vrrp_vips rows for the VIP = %d, want 1 (recorded past the cap)", vp)
	}
	if got := s.Hosts(); len(got) != 1 || got[0].IP != "10.9.0.3" {
		t.Errorf("Hosts = %+v, want the host added past the cap", got)
	}
	if got := s.WantedNames(); len(got) != 1 {
		t.Errorf("WantedNames = %v, want 1", got)
	}
	if got := s.NetFacts(); len(got) != 1 {
		t.Errorf("NetFacts = %v, want 1", got)
	}
	var n int
	noErr(t, s.db.QueryRow(`SELECT COUNT(*) FROM ip_macs`).Scan(&n))
	if n != 3 {
		t.Errorf("ip_macs rows = %d, want 3 (the dropped event's binding is kept)", n)
	}
}

// On reopen at the cap the backfill has nothing to fold in (the watermark
// followed the log, not the skipped events), but a row an older silmap
// appends above the cap through its own connection is still folded in.
func TestObservationCapReopenBackfill(t *testing.T) {
	lowerCap(t, &maxObservations, 2)
	path := filepath.Join(t.TempDir(), "bf.db")
	s := ocOpen(t, path)
	ocSee(t, s, "10.9.0.2", ocMacA, 0)
	ocSee(t, s, "10.9.0.3", ocMacA, ctMin(1))
	ocSee(t, s, "10.9.0.4", ocMacA, ctMin(2)) // dropped, binding kept
	noErr(t, s.Close())

	ipMACs := func(s *SQLite) (n int) {
		noErr(t, s.db.QueryRow(`SELECT COUNT(*) FROM ip_macs`).Scan(&n))
		return n
	}
	s = ocOpen(t, path)
	if n := ipMACs(s); n != 3 {
		t.Fatalf("ip_macs after reopen = %d, want 3 (unchanged)", n)
	}
	noErr(t, s.Close())

	raw, err := sql.Open("sqlite", path)
	noErr(t, err)
	_, err = raw.Exec(`INSERT INTO observations(ts,protocol,iface,src_ip,src_mac,hostname,service,domain,role,os_hint,summary)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, ts(ctBase), "arp", "", "10.9.0.5", ocMacB, "", "", "", "", "", "")
	noErr(t, err)
	noErr(t, raw.Close())

	s = ocOpen(t, path)
	defer s.Close()
	if n := ipMACs(s); n != 4 {
		t.Errorf("ip_macs after an older silmap's row = %d, want 4 (folded in)", n)
	}
}

// The query Conflicts uses for bindings without a log row must be answered
// from the partial index observations_ip_mac (it repeats the index's terms);
// otherwise it scans the whole log once per pair.
func TestUnloggedBindingsUsesCoveringIndex(t *testing.T) {
	s := ocOpen(t, filepath.Join(t.TempDir(), "plan.db"))
	defer s.Close()
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN ` + unloggedBindingsSQL)
	noErr(t, err)
	defer rows.Close()
	cols, _ := rows.Columns()
	var plan []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		noErr(t, rows.Scan(ptrs...))
		for _, v := range vals {
			if d, ok := v.(string); ok {
				plan = append(plan, d)
			}
		}
	}
	noErr(t, rows.Err())
	all := strings.Join(plan, "\n")
	if !strings.Contains(all, "USING COVERING INDEX observations_ip_mac") {
		t.Errorf("plan does not use the covering index:\n%s", all)
	}
}
