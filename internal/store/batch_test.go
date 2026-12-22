package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"silmap/internal/model"
)

// openBatchSQLite opens a SQLite store on a fresh file, closed at cleanup, and
// returns it with its path (to inspect the file from a second connection).
func openBatchSQLite(t *testing.T) (*SQLite, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "batch.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	s.maxAge = time.Hour // the idle timer never fires in these tests
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

// rawCount counts the rows of table through a second, independent connection
// to the file, so it sees only committed writes (WAL readers never wait for
// the store's open batch).
func rawCount(t *testing.T, path, table string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// batchObs is an ARP observation (one store write, no VRRP pairs).
func batchObs(i int) model.Event {
	return model.Event{
		Protocol:  model.ProtoARP,
		SrcIP:     fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff),
		SrcMAC:    fmt.Sprintf("aa:bb:cc:%02x:%02x:%02x", i>>16&0xff, i>>8&0xff, i&0xff),
		Timestamp: time.Unix(int64(i+1), 0),
	}
}

// TestSQLiteBatchReadsSeeWrites: writes are batched (a transaction stays open
// after them), and every read interleaved with them commits the batch first
// and sees everything written before it; a write after a read opens a new
// batch.
func TestSQLiteBatchReadsSeeWrites(t *testing.T) {
	s, _ := openBatchSQLite(t)
	s.maxAge = time.Hour
	const n = 20
	for i := 0; i < n; i++ {
		ip := fmt.Sprintf("10.0.1.%d", i+1)
		id, err := s.UpsertHost(ip, fmt.Sprintf("aa:bb:cc:00:01:%02x", i+1), "eth0", time.Unix(int64(i+1), 0))
		noErr(t, err)
		noErr(t, s.AddHostname(id, fmt.Sprintf("pc%02d", i)))
		noErr(t, s.AddNetFact("dns", ip))
		noErr(t, s.AddWantedIP(ip))
		noErr(t, s.AddARPRequest("02:00:00:00:00:01", "10.0.0.1", ip, time.Unix(1, 0)))
		if s.tx == nil {
			t.Fatalf("step %d: no batch open after the writes; want them batched", i)
		}
		hosts := s.Hosts()
		if s.tx != nil {
			t.Fatalf("step %d: Hosts left the batch open; a read must commit it", i)
		}
		if len(hosts) != i+1 {
			t.Fatalf("step %d: Hosts() has %d hosts, want %d", i, len(hosts), i+1)
		}
		var found bool
		for _, h := range hosts {
			if h.IP == ip {
				found = true
				if len(h.Hostnames) != 1 || h.Hostnames[0] != fmt.Sprintf("pc%02d", i) {
					t.Errorf("step %d: host %s hostnames = %v, want [pc%02d]", i, ip, h.Hostnames, i)
				}
			}
		}
		if !found {
			t.Errorf("step %d: host %s written but not read back", i, ip)
		}
		if got := len(s.NetFacts()); got != i+1 {
			t.Errorf("step %d: NetFacts() has %d facts, want %d", i, got, i+1)
		}
		if got := len(s.WantedIPs()); got != i+1 {
			t.Errorf("step %d: WantedIPs() has %d IPs, want %d", i, got, i+1)
		}
		noErr(t, s.AddARPRequest("02:00:00:00:00:02", "10.0.0.2", ip, time.Unix(1, 0)))
		if got := len(s.ARPRequests()); got != 2*(i+1) {
			t.Errorf("step %d: ARPRequests() has %d pairs, want %d", i, got, 2*(i+1))
		}
	}
	// A write after the reads lands in a new batch and updates the host in place.
	_, err := s.UpsertHost("10.0.1.1", "aa:bb:cc:00:01:01", "eth0", time.Unix(100, 0))
	noErr(t, err)
	if s.tx == nil {
		t.Fatal("no batch open after a write that followed a read")
	}
	hosts := s.Hosts()
	if len(hosts) != n {
		t.Fatalf("Hosts() has %d hosts after a refresh, want %d", len(hosts), n)
	}
	for _, h := range hosts {
		if h.IP == "10.0.1.1" && !h.LastSeen.Equal(time.Unix(100, 0)) {
			t.Errorf("LastSeen of 10.0.1.1 = %v, want %v", h.LastSeen, time.Unix(100, 0))
		}
	}
	if err := s.ReadErr(); err != nil {
		t.Errorf("ReadErr() = %v, want nil", err)
	}
}

// TestSQLiteBatchCloseCommits: writes still pending in the batch are not in
// the file yet, and Close commits them, so a reopened database holds them.
func TestSQLiteBatchCloseCommits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "close.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	s.maxAge = time.Hour
	id, err := s.UpsertHost("10.0.0.5", "aa:bb:cc:00:00:05", "eth0", time.Unix(1, 0))
	noErr(t, err)
	noErr(t, s.AddHostname(id, "pc05"))
	noErr(t, s.AddNetFact("gateway", "10.0.0.1"))
	noErr(t, s.AddWantedName("10.0.0.5", "WPAD"))
	noErr(t, s.SaveObservation(batchObs(5)))
	if s.tx == nil || s.pending != 5 {
		t.Fatalf("batch = (open %v, %d pending), want open with 5 writes", s.tx != nil, s.pending)
	}
	if n := rawCount(t, path, "hosts"); n != 0 {
		t.Errorf("another connection sees %d hosts before the commit, want 0 (batched)", n)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	hosts := s2.Hosts()
	if len(hosts) != 1 || hosts[0].IP != "10.0.0.5" || len(hosts[0].Hostnames) != 1 || hosts[0].Hostnames[0] != "pc05" {
		t.Errorf("reopened Hosts() = %+v, want 10.0.0.5 named pc05", hosts)
	}
	if nf := s2.NetFacts(); len(nf) != 1 || nf[0] != (NetFact{Kind: "gateway", Value: "10.0.0.1"}) {
		t.Errorf("reopened NetFacts() = %v, want the gateway", nf)
	}
	if wn := s2.WantedNames(); len(wn) != 1 || wn[0] != "WPAD" {
		t.Errorf("reopened WantedNames() = %v, want [WPAD]", wn)
	}
	var obs int
	if err := s2.db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&obs); err != nil {
		t.Fatal(err)
	}
	if obs != 1 {
		t.Errorf("reopened observations = %d, want 1", obs)
	}
	if err := s2.ReadErr(); err != nil {
		t.Errorf("ReadErr() = %v, want nil", err)
	}
}

// TestSQLiteBatchCommitsAtLimit: a batch is committed after maxWrites writes,
// without any read, and more writes than that cross the limit into a new
// batch; nothing is lost across batches. A fresh store takes its limit from
// batchMaxWrites (asserted once); the rest runs with a small limit, since the
// logic does not depend on its value and a thousand SQLite writes per batch
// would only slow the suite.
func TestSQLiteBatchCommitsAtLimit(t *testing.T) {
	s, path := openBatchSQLite(t)
	if s.maxWrites != batchMaxWrites {
		t.Fatalf("fresh store maxWrites = %d, want batchMaxWrites (%d)", s.maxWrites, batchMaxWrites)
	}
	const limit, extra = 8, 3
	s.maxWrites = limit
	s.maxAge = time.Hour // only the write count commits here
	total := 2*limit + extra
	for i := 0; i < total; i++ {
		noErr(t, s.SaveObservation(batchObs(i)))
		if i+1 == limit {
			if s.tx != nil {
				t.Fatalf("batch still open after %d writes, want it committed", limit)
			}
			if n := rawCount(t, path, "observations"); n != limit {
				t.Fatalf("another connection sees %d observations after the first batch, want %d", n, limit)
			}
		}
	}
	if n := rawCount(t, path, "observations"); n != 2*limit {
		t.Errorf("another connection sees %d observations, want %d (two full batches; %d pending)", n, 2*limit, extra)
	}
	if s.pending != extra {
		t.Errorf("pending = %d, want %d", s.pending, extra)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != total {
		t.Errorf("observations = %d, want %d", n, total)
	}
}

// TestSQLiteBatchCommitsWhenOld: the first write made once the batch is
// batchMaxAge old commits it.
func TestSQLiteBatchCommitsWhenOld(t *testing.T) {
	// openBatchSQLite sets maxAge to an hour, so neither the idle timer nor
	// the age check can commit the first write; the batch ages only when the
	// test backdates it below.
	s, path := openBatchSQLite(t)
	noErr(t, s.SaveObservation(batchObs(0)))
	if s.tx == nil {
		t.Fatal("no batch open after one write")
	}
	s.started = time.Now().Add(-2 * s.maxAge)
	noErr(t, s.SaveObservation(batchObs(1)))
	if s.tx != nil {
		t.Error("an old batch stayed open after a write, want it committed")
	}
	if n := rawCount(t, path, "observations"); n != 2 {
		t.Errorf("another connection sees %d observations, want 2", n)
	}
}

// TestSQLiteBatchIdleTimerCommits: a batch left open with no further write is
// committed by the idle timer about maxAge after it opened, and the timer
// re-arms for the next batch.
func TestSQLiteBatchIdleTimerCommits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idle.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close() = %v, want nil", err)
		}
	})
	s.maxAge = 50 * time.Millisecond
	noErr(t, s.SaveObservation(batchObs(0)))

	wait := func(want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for rawCount(t, path, "observations") < want {
			if time.Now().After(deadline) {
				t.Fatalf("another connection sees %d observations, want %d (idle timer did not commit within 5s)", rawCount(t, path, "observations"), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(1)

	noErr(t, s.SaveObservation(batchObs(1)))
	wait(2) // the timer re-armed for the second batch
}

// TestSQLiteBatchDropFailureKeepsBatch: a failing drop UPSERT (here, the
// truncated table is gone) inside a batch does not fail the write, keeps the
// drop in memory as before, and the batch's earlier writes are committed;
// later writes keep working.
func TestSQLiteBatchDropFailureKeepsBatch(t *testing.T) {
	s, path := openBatchSQLite(t)
	s.maxAge = time.Hour
	if _, err := s.db.Exec(`DROP TABLE truncated`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxFactsPerKind; i++ {
		noErr(t, s.AddNetFact("route", fmt.Sprintf("10.%d.0.0/16", i)))
	}
	if s.tx == nil {
		t.Fatal("no batch open after the writes")
	}
	// Refused by the cap: the drop's UPSERT fails, the write does not.
	noErr(t, s.AddNetFact("route", "192.168.0.0/16"))
	if s.tx != nil {
		t.Error("batch still open after a failed drop UPSERT, want it ended")
	}
	if n := rawCount(t, path, "net_facts"); n != MaxFactsPerKind {
		t.Errorf("another connection sees %d facts, want %d (the batch committed)", n, MaxFactsPerKind)
	}
	noErr(t, s.AddNetFact("dns", "10.0.0.53"))
	if got := len(s.NetFacts()); got != MaxFactsPerKind+1 {
		t.Errorf("NetFacts() has %d facts, want %d", got, MaxFactsPerKind+1)
	}
	if got := s.Truncated()[truncFactKey("route")]; got != 1 {
		t.Errorf("Truncated()[route] = %d, want 1 (kept in memory)", got)
	}
}

// TestSQLiteBatchCommitFailureSurfaces: a batch whose COMMIT fails (here a
// deferred foreign key, checked only at COMMIT, which also leaves SQLite's
// transaction open) is reported by the write that triggered it, by every later
// write, by ReadErr and by Close; its writes are rolled back and the store
// stays readable.
func TestSQLiteBatchCommitFailureSurfaces(t *testing.T) {
	s, _ := openBatchSQLite(t)
	if _, err := s.db.Exec(`PRAGMA foreign_keys=ON`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TABLE fk_parent(id INTEGER PRIMARY KEY);
		CREATE TABLE fk_child(pid INTEGER REFERENCES fk_parent(id) DEFERRABLE INITIALLY DEFERRED);
		CREATE TRIGGER fk_orphan AFTER INSERT ON observations BEGIN
		  INSERT INTO fk_child(pid) VALUES(424242);
		END`); err != nil {
		t.Fatal(err)
	}
	s.maxWrites, s.maxAge = 2, time.Hour
	noErr(t, s.SaveObservation(batchObs(0))) // the orphan is only checked at COMMIT
	if err := s.SaveObservation(batchObs(1)); err == nil {
		t.Fatal("the write that committed a failing batch returned nil")
	}
	if s.tx != nil {
		t.Error("batch still open after a failed commit")
	}
	if err := s.AddNetFact("dns", "10.0.0.53"); err == nil {
		t.Error("a write after a failed commit returned nil, want the commit error")
	}
	if s.ReadErr() == nil {
		t.Error("ReadErr() = nil after a failed commit")
	}
	done := make(chan []model.Host, 1)
	go func() { done <- s.Hosts() }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Hosts() blocked after a failed commit")
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("observations = %d after the failed batch, want 0 (rolled back)", n)
	}
	if err := s.Close(); err == nil {
		t.Error("Close() = nil after a failed commit, want the commit error")
	}
}

// TestSQLiteBatchConcurrent: writers and readers on several goroutines share
// the batch (one connection) without deadlock or lost writes. Run under -race
// where a cgo toolchain is available.
func TestSQLiteBatchConcurrent(t *testing.T) {
	s, _ := openBatchSQLite(t)
	// The idle timer commits under the same lock as the writers and readers
	// below, so -race checks it against both.
	s.maxAge = time.Millisecond
	s.maxWrites = 7 // commit often, also in the middle of the run
	const workers = 8
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := fmt.Sprintf("10.0.2.%d", w+1)
			mac := fmt.Sprintf("aa:bb:cc:00:02:%02x", w+1)
			// Stop at the first error: one report per worker is enough.
			for i := 0; i < 30; i++ {
				id, err := s.UpsertHost(ip, mac, "eth0", time.Unix(int64(i+1), 0))
				if err != nil {
					t.Errorf("UpsertHost: %v", err)
					return
				}
				if err := s.AddHostname(id, "host"); err != nil {
					t.Errorf("AddHostname: %v", err)
					return
				}
				if err := s.AddNetFact("gateway", ip); err != nil {
					t.Errorf("AddNetFact: %v", err)
					return
				}
				if err := s.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: mac, Timestamp: time.Unix(int64(i+1), 0)}); err != nil {
					t.Errorf("SaveObservation: %v", err)
					return
				}
				_ = s.Hosts()
				_ = s.Conflicts()
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	// The watchdog only guards a hang, so it is generous: on a loaded machine
	// the whole package has taken minutes. On expiry it reports and keeps
	// waiting, never returning (and so never running the cleanup that closes
	// the store) while a worker still uses it; the test binary's own timeout
	// then ends a real deadlock with a goroutine dump.
	select {
	case <-done:
	case <-time.After(5 * time.Minute):
		t.Errorf("writers and readers did not finish within 5m (machine load or a deadlock); waiting for them before closing the store")
		<-done
		return
	}
	if got := len(s.Hosts()); got != workers {
		t.Errorf("Hosts() has %d hosts, want %d", got, workers)
	}
	if got := len(s.NetFacts()); got != workers {
		t.Errorf("NetFacts() has %d facts, want %d", got, workers)
	}
	if err := s.ReadErr(); err != nil {
		t.Errorf("ReadErr() = %v, want nil", err)
	}
}
