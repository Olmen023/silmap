package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo), registers "sqlite"

	"silmap/internal/model"
)

// Write batching. In autocommit every statement is its own transaction and its
// own commit to the WAL, which made the SQLite store some thirty times slower
// than the in-memory one. The writes are therefore grouped in one open
// transaction (the batch), committed:
//   - after batchMaxWrites store writes (calls to a write method), or by the
//     first write made once the batch is batchMaxAge old; a timer also commits
//     a batch about batchMaxAge after it opened, if no write did;
//   - always before any read (Hosts, Conflicts, NetFacts, WantedNames,
//     WantedQueriers, WantedIPs, ARPRequests, Truncated), so a read sees every
//     write made before it, exactly as in autocommit and as in the in-memory store;
//   - in Close, before the WAL checkpoint.
//
// Durability: a crash loses at most the open batch, which is at most
// batchMaxWrites writes (a few hundred events) and about batchMaxAge old (the
// timer commits an idle one). A power cut can also lose the last committed
// transactions not yet synced from the WAL (synchronous=NORMAL), as before.
// The file is never corrupted, and a clean exit commits everything.
//
// Errors: a statement that fails is returned by its write method, as before,
// and ends the batch at once (committed), because SQLite rolls the whole
// transaction back on some errors (I/O, disk full, out of memory) while it
// keeps it on others (a constraint or a missing table only undoes the
// statement). A failed commit means writes were lost: it is sticky, returned
// by the write that triggered it and by every later write (SaveObservation's
// error stops the capture; the other writes are often ignored by the caller),
// recorded for ReadErr (the inventory read afterwards is incomplete) and
// returned by Close.
const (
	batchMaxWrites = 1000
	batchMaxAge    = time.Second
)

// SQLite is a file-backed Store, one database per engagement. It uses the
// pure-Go modernc.org/sqlite driver so it builds and runs without cgo. Its
// writes are batched in transactions (see batchMaxWrites). It is safe for
// concurrent use: wmu serializes every store operation.
type SQLite struct {
	db *sqlDB

	// wmu serializes the store operations and guards the write batch. With one
	// open connection every statement must go through the batch's transaction
	// while it is open (a statement on the bare *sql.DB would wait for the
	// connection forever), and a multi-statement write (UpsertHost's SELECT then
	// UPDATE) must not see the batch committed under it.
	wmu sync.Mutex
	// tx is the open batch (nil when none); pending counts its writes and
	// started is when it began.
	tx *sql.Tx
	// q runs the batch's statements through tx, preparing each distinct SQL
	// once per batch (stmtTx); nil exactly when tx is nil.
	q       *stmtTx
	pending int
	started time.Time
	// maxWrites and maxAge bound a batch (batchMaxWrites, batchMaxAge; tests
	// change them).
	maxWrites int
	maxAge    time.Duration
	// werr is the first failed batch commit; sticky (see batchMaxWrites).
	werr error
	// stmtFailed is set (under wmu) when a statement whose error is swallowed
	// (drop's UPSERT) failed, so the batch is ended like on a returned error.
	stmtFailed bool
	// idle is the timer that commits a batch left open for maxAge with no
	// write to commit it (see batchMaxAge); closed is set by Close, so a timer
	// that fired late does not touch a closed database (defensive: tx is
	// already nil after Close, which idleCommit also checks). Both guarded by
	// wmu.
	idle   *time.Timer
	closed bool

	mu sync.Mutex // guards readErr and unsaved; taken after wmu, never before
	// readErr is the first error a read hit (Store.ReadErr).
	readErr error
	// unsaved counts drops whose UPSERT into the truncated table failed, so
	// the warning is not lost with it (Truncated adds them).
	unsaved map[string]int

	// legacyHostIPs is set at open (never changes afterwards) when the file
	// holds hosts but not the hostIPCapMarker, or whose refusal counter and
	// host-ips drop count differ: see LegacyHostIPs.
	legacyHostIPs bool

	// nhosts and nips are the exact number of rows in hosts and of distinct IPs in
	// ip_macs, seeded at open and moved with each insert (under wmu), so a cap
	// check costs no SQL scan: hosts and ip_macs rows are never deleted, which
	// also means a full table stays full. markDirty says an observation, with its
	// binding, was written since the last commit, so the commit moves the
	// ip_macs watermark (see ipMACsMark).
	nhosts, nips int
	markDirty    bool
	// nobs is the number of rows in observations, seeded at open (COUNT(*): rows
	// are never deleted) and moved with each insert (under wmu), so the
	// observation cap (MaxObservations) costs no SQL scan.
	nobs int
	// narp is the number of rows in arp_requests, kept like nobs (rows are
	// never deleted), so the pair cap (MaxARPRequests) costs no SQL scan.
	narp int
	// nvrrp and nwanted are the numbers of rows in vrrp_vips and wanted_ips,
	// kept like nobs.
	nvrrp, nwanted int
	// nrouted is the number of distinct IPs in routed_ips, kept like nips.
	nrouted int
	// nnames is the number of distinct names in wanted_names, kept like nobs.
	nnames int
	// facts is every row of net_facts and nfacts the number of each kind (no
	// insert takes one past MaxFactsPerKind, but an opened database may already
	// hold more), seeded at open and added to with each insert
	// (under wmu; rows are never deleted), so a repeated or refused fact runs
	// no SQL beyond the drop count.
	facts  map[NetFact]bool
	nfacts map[string]int
}

var _ Store = (*SQLite)(nil)

// execer is what a statement runs on: the open batch (*sql.Tx) for writes, the
// *sql.DB for reads (made with no batch open).
type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// stmtTx is a batch's execer: it prepares each distinct SQL text once on the
// batch's transaction and reuses the statement for the rest of the batch (the
// modernc driver's prepare was a third of the CPU when every Exec prepared its
// own). The statements belong to the transaction, so database/sql closes them
// when it commits or rolls back, and the single connection is never needed
// twice (a statement prepared on the bare *sql.DB would wait for the batch's
// connection forever). Used only with wmu held. If preparing fails the plain
// transaction call runs instead, which reports the same error the same way.
type stmtTx struct {
	tx    *sql.Tx
	stmts map[string]*sql.Stmt
}

func (c *stmtTx) stmt(query string) *sql.Stmt {
	if st, ok := c.stmts[query]; ok {
		return st
	}
	st, err := c.tx.Prepare(query)
	if err != nil {
		return nil
	}
	if c.stmts == nil {
		c.stmts = map[string]*sql.Stmt{}
	}
	c.stmts[query] = st
	return st
}

func (c *stmtTx) Exec(query string, args ...any) (sql.Result, error) {
	if st := c.stmt(query); st != nil {
		return st.Exec(args...)
	}
	return c.tx.Exec(query, args...)
}

func (c *stmtTx) Query(query string, args ...any) (*sql.Rows, error) {
	if st := c.stmt(query); st != nil {
		return st.Query(args...)
	}
	return c.tx.Query(query, args...)
}

func (c *stmtTx) QueryRow(query string, args ...any) *sql.Row {
	if st := c.stmt(query); st != nil {
		return st.QueryRow(args...)
	}
	return c.tx.QueryRow(query, args...)
}

// sqlDB is the store's *sql.DB. The store itself uses the embedded DB (or the
// batch); the Exec, Query and QueryRow methods here are for direct statements
// from outside the store's methods (tests inspecting or altering the file):
// they first commit the open batch, which would otherwise hold the only
// connection and make them wait forever, and which they must see.
type sqlDB struct {
	*sql.DB
	flush func()
}

func (d *sqlDB) Exec(q string, args ...any) (sql.Result, error) {
	d.flush()
	return d.DB.Exec(q, args...)
}

func (d *sqlDB) Query(q string, args ...any) (*sql.Rows, error) {
	d.flush()
	return d.DB.Query(q, args...)
}

func (d *sqlDB) QueryRow(q string, args ...any) *sql.Row {
	d.flush()
	return d.DB.QueryRow(q, args...)
}

// write runs one store write f inside the batch, opening it if needed, and
// commits the batch when it is full or old, or when f failed (see
// batchMaxWrites). A failed earlier commit is returned without writing.
func (s *SQLite) write(f func(q execer) error) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.werr != nil {
		return s.werr
	}
	if s.tx == nil {
		tx, err := s.db.DB.Begin()
		if err != nil {
			return err
		}
		s.tx, s.q, s.pending, s.started = tx, &stmtTx{tx: tx}, 0, time.Now()
		if s.idle == nil {
			s.idle = time.AfterFunc(s.maxAge, s.idleCommit)
		} else {
			s.idle.Reset(s.maxAge)
		}
	}
	err := f(s.q)
	s.pending++
	if err != nil || s.stmtFailed || s.pending >= s.maxWrites || time.Since(s.started) >= s.maxAge {
		s.stmtFailed = false
		if cerr := s.commitLocked(); cerr != nil {
			return errors.Join(err, cerr)
		}
	}
	return err
}

// commitLocked commits the open batch, if any (wmu held). A failure is kept in
// werr, recorded for ReadErr and returned; later calls return it too.
func (s *SQLite) commitLocked() error {
	if s.tx == nil {
		return s.werr
	}
	n := s.pending
	// Tx.Commit closes the statements the batch prepared (see stmtTx) once the
	// transaction ends, so none outlives the batch or reaches Close.
	var err error
	if s.markDirty {
		// The watermark moves in the same transaction as the bindings it covers,
		// and is read from the log itself (not from memory), so it never claims
		// more than the log holds.
		_, err = s.tx.Exec(`INSERT INTO meta(key,value)
			 SELECT ?, CAST(COALESCE(MAX(id), 0) AS TEXT) FROM observations WHERE true
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, ipMACsMark)
		s.markDirty = false
	}
	if err == nil {
		err = s.tx.Commit()
	} else {
		_ = s.tx.Rollback()
	}
	s.tx, s.q, s.pending = nil, nil, 0
	if s.idle != nil {
		s.idle.Stop()
	}
	if err == nil {
		return s.werr
	}
	// A COMMIT that failed (e.g. SQLITE_BUSY) can leave the transaction open on
	// the connection database/sql has taken back: roll it back so the
	// connection is in autocommit again (its "no transaction" error when SQLite
	// already rolled back is expected and ignored).
	_, _ = s.db.DB.Exec(`ROLLBACK`)
	if s.werr == nil {
		s.werr = fmt.Errorf("sqlite: committing a batch of %d write(s) failed, they may be lost: %w", n, err)
	}
	s.noteRead(s.werr)
	return s.werr
}

// idleCommit is the batch timer: it commits a batch that has been open for
// maxAge with no write to commit it (see batchMaxAge).
func (s *SQLite) idleCommit() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed || s.tx == nil || time.Since(s.started) < s.maxAge {
		return
	}
	// A failed commit is already sticky in werr and recorded for ReadErr, so
	// the next write, ReadErr and Close report it; ignoring the return here is
	// deliberate.
	_ = s.commitLocked()
}

// flush commits the open batch before a direct statement (sqlDB).
func (s *SQLite) flush() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.commitLocked()
}

// Truncated returns how many new elements each cap dropped (nil if none). Most
// caps are enforced inside the INSERT … SELECT … WHERE statements, so a refused
// element shows as an INSERT that changed no row and was not already stored (a
// duplicate is not a drop; see insertCapped); others, such as "hosts",
// "ip-macs", "wanted-names" and the net-fact kinds, are decided before the
// insert (from the seeded counters) and counted with drop. The counts live in
// the truncated table, not in process memory: a database reused for several
// captures still reports a cap that an earlier run filled. A read error leaves
// the counts it could not read out and is reported by ReadErr.
func (s *SQLite) Truncated() map[string]int {
	out := map[string]int{}
	s.each(`SELECT key, n FROM truncated WHERE n > 0`, func(r *sql.Rows) error {
		var k string
		var n int
		if err := r.Scan(&k, &n); err != nil {
			return err
		}
		out[k] = n
		return nil
	})
	s.mu.Lock()
	for k, n := range s.unsaved {
		out[k] += n
	}
	s.mu.Unlock()
	return copyCounts(out)
}

// ReadErr returns the first error a read (Query, Scan or row iteration) hit,
// or a failed batch commit (writes lost, so what is read is incomplete), if
// that came first.
func (s *SQLite) ReadErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readErr
}

// drop counts one element refused by the cap named key, in the database so
// a reopened engagement DB still reports it. It never fails the caller (a
// refused element is not an error, and SaveObservation's error stops the
// capture): if the UPSERT fails the drop is kept in memory instead, and the
// batch is ended after the current write (the failure may have rolled it
// back). q is the batch; drop runs only inside write, with wmu held.
func (s *SQLite) drop(q execer, key string) error {
	if _, err := q.Exec(
		`INSERT INTO truncated(key, n) VALUES(?, 1)
		 ON CONFLICT(key) DO UPDATE SET n = n + 1`, key); err != nil {
		s.stmtFailed = true
		s.mu.Lock()
		if s.unsaved == nil {
			s.unsaved = map[string]int{}
		}
		s.unsaved[key]++
		s.mu.Unlock()
		return nil
	}
	if key == truncHostIPs {
		// Same batch as the count above, so the two always move together. A
		// silmap without this counter only moves the count: a database whose
		// two disagree was written by one (see LegacyHostIPs). A failed write
		// here leaves the counter behind, which reads as legacy: the safe side.
		if _, err := q.Exec(
			`INSERT INTO meta(key, value) VALUES(?, '1')
			 ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1`, hostIPRefusals); err != nil {
			s.stmtFailed = true
		}
	}
	return nil
}

func (s *SQLite) noteRead(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.readErr == nil {
		s.readErr = err
	}
	s.mu.Unlock()
}

// each runs a read query and calls scan on every row. A Query, Scan or
// iteration error is recorded for ReadErr instead of being lost; a row whose
// scan fails is skipped. The rows are closed before each returns (one open
// connection: a nested query would block). each first commits the open batch,
// so the read sees every earlier write, and holds wmu until the rows are
// closed, so no write reopens a batch on the connection meanwhile. scan must
// not call back into the store.
func (s *SQLite) each(q string, scan func(*sql.Rows) error, args ...any) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	// A failed commit is recorded for ReadErr by commitLocked; the read still
	// returns what the database holds.
	_ = s.commitLocked()
	rows, err := s.db.DB.Query(q, args...)
	if err != nil {
		s.noteRead(err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		s.noteRead(scan(rows))
	}
	s.noteRead(rows.Err())
}

// changed reports whether an Exec changed at least one row.
func changed(res sql.Result) (bool, error) {
	n, err := res.RowsAffected()
	return n > 0, err
}

// insertCapped runs a capped INSERT OR IGNORE. When it changes no row, the
// element was either already stored (a duplicate, OR IGNORE) or refused by the
// cap: exists (a SELECT EXISTS(…) query) tells them apart, and only a refusal
// counts one drop against key. The extra query runs only on a no-op insert.
// q is the batch (insertCapped runs inside write).
func (s *SQLite) insertCapped(q execer, key, insert string, args []any, exists string, existsArgs ...any) error {
	_, err := s.insertCappedDropped(q, key, insert, args, exists, existsArgs...)
	return err
}

// insertCappedDropped is insertCapped that also reports whether the element
// was refused by the cap (and counted as a drop).
func (s *SQLite) insertCappedDropped(q execer, key, insert string, args []any, exists string, existsArgs ...any) (bool, error) {
	res, err := q.Exec(insert, args...)
	if err != nil {
		return false, err
	}
	if ok, err := changed(res); ok || err != nil {
		return false, err
	}
	var dup bool
	if err := q.QueryRow(exists, existsArgs...).Scan(&dup); err != nil {
		return false, err
	}
	if !dup {
		return true, s.drop(q, key)
	}
	return false, nil
}

// OpenSQLite opens (creating if needed) the engagement database at path and
// applies the schema. A database written by an older silmap version whose
// tables lack what the current Schema relies on is refused with an error and
// left untouched: there are no in-place migrations, by design (see
// schemaRequirements).
func OpenSQLite(path string) (*SQLite, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// Single writer: the correlator is the only writer and SQLite dislikes
	// concurrent writes to one file.
	db.SetMaxOpenConns(1)
	// Read-only check first, so a refused file is never written to.
	problem, err := legacySchemaProblem(db)
	if err != nil {
		db.Close()
		return nil, err
	}
	if problem != "" {
		db.Close()
		return nil, fmt.Errorf("database %s uses an older silmap schema (%s); use a new -db file", path, problem)
	}
	// Only now that the file is accepted (a refused one stays untouched): WAL
	// makes each insert an append instead of a rollback-journal rewrite, and
	// synchronous=NORMAL is the safe setting for it (a crash loses at most the
	// last transactions, never corrupts the file). journal_mode is persistent
	// and answers with a row; an in-memory database keeps "memory", no error.
	var mode string
	if err := db.QueryRow(`PRAGMA journal_mode=WAL`).Scan(&mode); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA synchronous=NORMAL`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(Schema); err != nil {
		db.Close()
		return nil, err
	}
	// The checks and the schema above run in autocommit, before any batch.
	legacy, err := hostIPCapLegacy(db)
	if err != nil {
		db.Close()
		return nil, err
	}
	err = backfillIPMACs(db)
	if err != nil {
		db.Close()
		return nil, err
	}
	if err := backfillARPRequests(db); err != nil {
		db.Close()
		return nil, err
	}
	s := &SQLite{maxWrites: batchMaxWrites, maxAge: batchMaxAge, legacyHostIPs: legacy,
		facts: map[NetFact]bool{}, nfacts: map[string]int{}}
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM hosts), (SELECT COUNT(DISTINCT ip) FROM ip_macs), (SELECT COUNT(*) FROM observations), (SELECT COUNT(*) FROM arp_requests), (SELECT COUNT(DISTINCT name) FROM wanted_names), (SELECT COUNT(*) FROM vrrp_vips), (SELECT COUNT(*) FROM wanted_ips), (SELECT COUNT(DISTINCT ip) FROM routed_ips)`).Scan(&s.nhosts, &s.nips, &s.nobs, &s.narp, &s.nnames, &s.nvrrp, &s.nwanted, &s.nrouted); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.seedNetFacts(db); err != nil {
		db.Close()
		return nil, err
	}
	s.db = &sqlDB{DB: db, flush: s.flush}
	return s, nil
}

// seedNetFacts fills facts and nfacts from the net_facts table.
func (s *SQLite) seedNetFacts(db *sql.DB) error {
	rows, err := db.Query(`SELECT kind,value FROM net_facts`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var f NetFact
		if err := rows.Scan(&f.Kind, &f.Value); err != nil {
			return err
		}
		s.facts[f] = true
		s.nfacts[f.Kind]++
	}
	return rows.Err()
}

// backfillARPRequests records a pair with no requester for every wanted IPv4
// address that has no pair, as in a database filled by a silmap without
// arp_requests: somebody asked for it, nobody knows who. Without that row a
// later sweep would pass for its only requester. A wanted IPv6 address comes
// from NDP and never has a pair. On a database of this version it adds nothing,
// unless the cap refused pairs; those rows may then exceed the cap, by no more
// than the wanted addresses.
func backfillARPRequests(db *sql.DB) error {
	_, err := db.Exec(`INSERT INTO arp_requests(mac,ip,target,first_seen)
		SELECT '', '', ip, ? FROM wanted_ips
		WHERE ip NOT LIKE '%:%' AND ip NOT IN (SELECT target FROM arp_requests)`, ts(time.Unix(0, 0).UTC()))
	return err
}

// ipMACsMark is the meta row holding the watermark of ip_macs: the highest
// observation id whose (IP, MAC) binding ip_macs already reflects. A silmap
// without ip_macs (or this watermark) adds observations and leaves both
// behind, so on open everything above the watermark is folded in (see
// backfillIPMACs); this version moves the watermark in the same transaction as
// the bindings it writes (commitLocked).
const ipMACsMark = "ip_macs_upto"

// backfillIPMACs brings ip_macs up to date with the observation log, on every
// open: the bindings of observations above the watermark are recorded under the
// same rules as live writes (first come, first kept: a NEW IP only below
// maxConflictIPs, a NEW MAC only below maxMACsPerIP per IP), in observation
// order, so a database written before ip_macs existed, or later also written by
// an older silmap, keeps its conflicts.
//
// What it refuses is counted in truncated, but not on the same unit as live
// writes: live counting counts each refused FRAME, while the log only lets this
// count each distinct refused (IP, MAC) PAIR once. So the counter is not stable
// across sessions written by mixed versions (a refused pair can be counted again
// in a later stretch, once as frames and once as a pair); only "> 0" is
// meaningful, which is all the report uses. All in one transaction, watermark
// last.
func backfillIPMACs(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var mark, top int64
	if err := tx.QueryRow(`SELECT COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key=?), 0),
		COALESCE((SELECT MAX(id) FROM observations), 0)`, ipMACsMark).Scan(&mark, &top); err != nil {
		return err
	}
	if top <= mark {
		// Nothing new. A watermark above the log (the log was replaced or cut)
		// is lowered to it, so what is written later is not taken as reflected.
		if top < mark {
			if _, err := tx.Exec(`UPDATE meta SET value = ? WHERE key = ?`, strconv.FormatInt(top, 10), ipMACsMark); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	// The distinct pairs of the unreflected observations, oldest first, flagged
	// when ip_macs already holds them.
	counts := map[string]int{}
	rows, err := tx.Query(`SELECT ip, COUNT(*) FROM ip_macs GROUP BY ip`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var ip string
		var n int
		if err := rows.Scan(&ip, &n); err != nil {
			rows.Close()
			return err
		}
		counts[ip] = n
	}
	if err := rows.Close(); err != nil {
		return err
	}
	rows, err = tx.Query(`WITH pairs AS (
		   SELECT src_ip ip, src_mac mac, MIN(id) fid FROM observations
		   WHERE id > ? AND id <= ? AND src_ip != '' AND src_mac != '' GROUP BY src_ip, src_mac)
		 SELECT ip, mac FROM pairs
		 WHERE NOT EXISTS (SELECT 1 FROM ip_macs m WHERE m.ip = pairs.ip AND m.mac = pairs.mac)
		 ORDER BY fid`, mark, top)
	if err != nil {
		return err
	}
	var accept [][2]string
	dropped := map[string]int{}
	for rows.Next() {
		var ip, mac string
		if err := rows.Scan(&ip, &mac); err != nil {
			rows.Close()
			return err
		}
		n, known := counts[ip]
		switch {
		case !known && len(counts) >= maxConflictIPs:
			dropped[truncConflictIPs]++
		case n >= maxMACsPerIP:
			dropped[truncIPMACs]++
		default:
			counts[ip] = n + 1
			accept = append(accept, [2]string{ip, mac})
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, p := range accept {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO ip_macs(ip,mac) VALUES(?,?)`, p[0], p[1]); err != nil {
			return err
		}
	}
	for k, n := range dropped {
		if _, err := tx.Exec(`INSERT INTO truncated(key, n) VALUES(?, ?)
			 ON CONFLICT(key) DO UPDATE SET n = n + excluded.n`, k, n); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO meta(key,value) VALUES(?,?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, ipMACsMark, strconv.FormatInt(top, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

// hostIPCapMarker is the row of the meta table that says the database was
// created by a silmap that refuses a full host's new address whole
// (ErrHostIPsFull), so the data of a host comes only from addresses it
// records. Older versions merged the names, services and OS of an event whose
// address the cap refused, so a full host of such a database is not vouched
// for by its recorded addresses.
const hostIPCapMarker = "host_ip_cap"

// hostIPRefusals is the meta row counting the refusals of a new host address,
// moved in the same batch as Truncated()["host-ips"]. A silmap that predates
// the refusal rule (or this counter) moves only the latter, so a difference
// between the two shows the file was also written by one, even if it carries
// the marker.
const hostIPRefusals = "host_ip_refusals"

// hostIPCapLegacy reports whether the opened database is legacy: it holds
// hosts but not the marker, or its refusal counter and its stored host-ips
// drop count differ. A database with no hosts yet (a new file, or an old one
// that only held observations) gets the marker now, since every host it will
// ever hold is written by this version; a legacy one is left as it is, so its
// old rows stay unvouched on every later open.
func hostIPCapLegacy(db *sql.DB) (bool, error) {
	var marked, hosts bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM meta WHERE key=?)`, hostIPCapMarker).Scan(&marked); err != nil {
		return false, err
	}
	if !marked {
		if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM hosts)`).Scan(&hosts); err != nil {
			return false, err
		}
		if hosts {
			return true, nil
		}
		if _, err := db.Exec(`INSERT OR IGNORE INTO meta(key,value) VALUES(?,'1')`, hostIPCapMarker); err != nil {
			return false, err
		}
	}
	var counted, dropped int64
	if err := db.QueryRow(`SELECT COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key=?), 0)`, hostIPRefusals).Scan(&counted); err != nil {
		return false, err
	}
	if err := db.QueryRow(`SELECT COALESCE((SELECT n FROM truncated WHERE key=?), 0)`, truncHostIPs).Scan(&dropped); err != nil {
		return false, err
	}
	return counted != dropped, nil
}

// LegacyHostIPs reports whether this database was written, at least in part,
// by a silmap that did not refuse a full host's new address whole: a host with
// a full IP list read from it may hold data learnt at an address it dropped,
// which the report filter cannot check (see sensor.FilterReport). Fixed at
// open. A database created by this version and only ever written by it is
// never legacy; one an older silmap also wrote is (see hostIPCapLegacy).
// Hole: an older silmap whose count write failed leaves no trace.
func (s *SQLite) LegacyHostIPs() bool { return s.legacyHostIPs }

// schemaRequirement is a table shape the current Schema guarantees but that an
// older silmap version created differently. CREATE TABLE IF NOT EXISTS leaves
// an existing older table as it is, so writes would silently misbehave (an old
// UNIQUE key drops rows) or fail (a missing column). OpenSQLite checks these
// before applying Schema and refuses the file rather than migrating data.
type schemaRequirement struct {
	table     string
	columns   []string // columns that must exist
	uniqueKey []string // a non-partial UNIQUE index must cover exactly these columns (any order)
}

// schemaRequirements lists the known older-schema differences:
//   - os_guesses was keyed UNIQUE(host_id,family), without signal, which kept
//     only the first signal per family and breaks the ON CONFLICT upsert;
//   - wanted_names was (name UNIQUE), without the querier column.
//
// A table that does not exist yet is fine: Schema creates it. Older columns
// added later (hosts.vendor/device, os_guesses.confidence) are not checked
// separately: every schema that lacked them predates both changes above, so it
// is already refused by these two rules. A new incompatible change must add
// its own entry here.
var schemaRequirements = []schemaRequirement{
	{table: "os_guesses", columns: []string{"signal"}, uniqueKey: []string{"host_id", "family", "signal"}},
	{table: "wanted_names", columns: []string{"querier"}, uniqueKey: []string{"querier", "name"}},
}

// legacySchemaProblem describes the first schemaRequirement an existing table
// violates, or "" when the database is current (or new). It only reads, via the
// pragma_table_info / pragma_index_list / pragma_index_info table-valued
// functions with bound parameters.
func legacySchemaProblem(db *sql.DB) (string, error) {
	for _, r := range schemaRequirements {
		cols, err := queryStrings(db, `SELECT name FROM pragma_table_info(?)`, r.table)
		if err != nil {
			return "", err
		}
		if len(cols) == 0 {
			continue // table absent: Schema creates it
		}
		have := map[string]bool{}
		for _, c := range cols {
			have[c] = true
		}
		for _, c := range r.columns {
			if !have[c] {
				return fmt.Sprintf("table %s has no %s column", r.table, c), nil
			}
		}
		ok, err := hasUniqueKey(db, r.table, r.uniqueKey)
		if err != nil {
			return "", err
		}
		if !ok {
			return fmt.Sprintf("table %s lacks UNIQUE(%s)", r.table, strings.Join(r.uniqueKey, ",")), nil
		}
	}
	return "", nil
}

// hasUniqueKey reports whether table has a non-partial UNIQUE index (or
// constraint) over exactly the columns in key.
func hasUniqueKey(db *sql.DB, table string, key []string) (bool, error) {
	// Collect index names first: with one open connection, a nested query while
	// rows are still open would block.
	idx, err := queryStrings(db, `SELECT name FROM pragma_index_list(?) WHERE "unique"=1 AND partial=0`, table)
	if err != nil {
		return false, err
	}
	for _, name := range idx {
		cols, err := queryStrings(db, `SELECT name FROM pragma_index_info(?)`, name)
		if err != nil {
			return false, err
		}
		if sameColumns(cols, key) {
			return true, nil
		}
	}
	return false, nil
}

// sameColumns reports whether got and want hold the same column names,
// ignoring order. An expression column ("" from a NULL name) never matches.
func sameColumns(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	set := map[string]bool{}
	for _, c := range got {
		set[c] = true
	}
	for _, c := range want {
		if !set[c] {
			return false
		}
	}
	return true
}

// queryStrings runs a one-column query and returns its values (NULL as ""),
// closing the rows before returning.
func queryStrings(db *sql.DB, q string, args ...any) ([]string, error) {
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v sql.NullString
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v.String)
	}
	return out, rows.Err()
}

// Close commits the open write batch, then checkpoints the write-ahead log
// into the database and leaves it in rollback-journal mode, so the closed file
// is self-contained: a copy of the .db alone (as evidence) holds everything,
// and it opens on read-only media. The checkpoint and the mode switch are best
// effort; Close returns a failed batch commit (this one or an earlier one) and
// the close error.
func (s *SQLite) Close() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.closed = true
	if s.idle != nil {
		s.idle.Stop()
	}
	cerr := s.commitLocked()
	_, _ = s.db.DB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	_, _ = s.db.DB.Exec(`PRAGMA journal_mode=DELETE`)
	return errors.Join(cerr, s.db.DB.Close())
}

func ts(t time.Time) string { return t.Format(time.RFC3339Nano) }

// SaveObservation appends an event to the append-only observations table, up
// to MaxObservations rows (first rows kept). Past the cap only the row is
// skipped and counted (truncObservations); the bindings and VRRP pairs below
// are still recorded, so a late claimant of an IP still shows as a conflict.
func (s *SQLite) SaveObservation(e model.Event) error {
	return s.write(func(q execer) error {
		if s.nobs >= maxObservations {
			if err := s.drop(q, truncObservations); err != nil {
				return err
			}
		} else {
			if _, err := q.Exec(
				`INSERT INTO observations(ts,protocol,iface,src_ip,src_mac,hostname,service,domain,role,os_hint,summary)
				 VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
				ts(e.Timestamp), string(e.Protocol), e.Iface, e.SrcIP, e.SrcMAC,
				e.Hostname, e.Service, e.Domain, e.Role, e.OSHint, e.Summary); err != nil {
				return err
			}
			s.nobs++
		}
		// The binding Conflicts needs, bounded (whether or not the row was
		// logged); a refused one counts a drop in this same batch, like the
		// in-memory store.
		if e.SrcIP != "" && e.SrcMAC != "" {
			if err := s.addBinding(q, e.SrcIP, e.SrcMAC); err != nil {
				return err
			}
		}
		// ip_macs now reflects this observation: the watermark follows it at
		// commit, in the same transaction.
		s.markDirty = true
		// The VIPs of a VRRP advertisement are not in the observations row, so the
		// (VIP, sender MAC) pairs Conflicts needs are kept apart, bounded in total
		// at MaxFactsPerKind like the in-memory store.
		const pairExists = `SELECT EXISTS(SELECT 1 FROM vrrp_vips WHERE ip=? AND mac=?)`
		for _, p := range vrrpPairs(e) {
			if s.stmtFailed {
				// A failed drop may have rolled the batch back: write no
				// more, so nothing is autocommitted on its own, but still
				// count each new pair as dropped (only reading), so the
				// count matches the in-memory store's. (If the failure rolled
				// the batch back, a pair written earlier in it reads as new
				// and is counted too: that loss is reported by the commit.)
				var dup bool
				err := q.QueryRow(pairExists, p[0], p[1]).Scan(&dup)
				s.noteRead(err)
				if err != nil || !dup {
					s.mu.Lock()
					s.unsaved[truncVRRPPairs]++
					s.mu.Unlock()
				}
				continue
			}
			var dup bool
			if err := q.QueryRow(pairExists, p[0], p[1]).Scan(&dup); err != nil {
				return err
			}
			switch {
			case dup:
			case s.nvrrp >= MaxFactsPerKind:
				if err := s.drop(q, truncVRRPPairs); err != nil {
					return err
				}
			default:
				if _, err := q.Exec(`INSERT OR IGNORE INTO vrrp_vips(ip,mac) VALUES(?,?)`, p[0], p[1]); err != nil {
					return err
				}
				s.nvrrp++
			}
		}
		return nil
	})
}

// addBinding records one (IP, MAC) binding in ip_macs under the same rules as
// the in-memory store (addSighting): a NEW IP only while fewer than
// maxConflictIPs are tracked, a NEW MAC only while the IP holds fewer than
// maxMACsPerIP; otherwise the refusal is counted (per frame). q is the batch.
func (s *SQLite) addBinding(q execer, ip, mac string) error {
	var held int
	var known bool
	if err := q.QueryRow(`SELECT (SELECT COUNT(*) FROM ip_macs WHERE ip=?),
		EXISTS(SELECT 1 FROM ip_macs WHERE ip=? AND mac=?)`, ip, ip, mac).Scan(&held, &known); err != nil {
		return err
	}
	switch {
	case known:
		return nil
	case held == 0 && s.nips >= maxConflictIPs:
		return s.drop(q, truncConflictIPs)
	case held >= maxMACsPerIP:
		return s.drop(q, truncIPMACs)
	}
	if _, err := q.Exec(`INSERT INTO ip_macs(ip,mac) VALUES(?,?)`, ip, mac); err != nil {
		return err
	}
	if held == 0 {
		s.nips++
	}
	return nil
}

// RoutedSource, see Store.
func (s *SQLite) RoutedSource(ip, mac string, t time.Time) (bool, error) {
	var bound bool
	err := s.write(func(q execer) error {
		if err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM ip_macs WHERE ip=?)`, ip).Scan(&bound); err != nil || bound {
			return err
		}
		var held int
		var first, last sql.NullString
		if err := q.QueryRow(`SELECT (SELECT COUNT(*) FROM routed_ips WHERE ip=?),
			(SELECT first_seen FROM routed_ips WHERE ip=? AND mac=?),
			(SELECT last_seen FROM routed_ips WHERE ip=? AND mac=?)`, ip, ip, mac, ip, mac).Scan(&held, &first, &last); err != nil {
			return err
		}
		switch {
		case first.Valid:
			// Times are compared parsed, as in UpsertHost.
			ft, ferr := time.Parse(time.RFC3339Nano, first.String)
			lt, lerr := time.Parse(time.RFC3339Nano, last.String)
			from, to := first.String, last.String
			if ferr != nil || t.Before(ft) {
				from = ts(t)
			}
			if lerr != nil || t.After(lt) {
				to = ts(t)
			}
			if from == first.String && to == last.String {
				return nil
			}
			_, err := q.Exec(`UPDATE routed_ips SET first_seen=?, last_seen=? WHERE ip=? AND mac=?`, from, to, ip, mac)
			return err
		case held == 0 && s.nrouted >= maxConflictIPs:
			return s.drop(q, truncConflictIPs)
		case held >= maxMACsPerIP:
			return s.drop(q, truncIPMACs)
		}
		if _, err := q.Exec(`INSERT INTO routed_ips(ip,mac,first_seen,last_seen) VALUES(?,?,?,?)`, ip, mac, ts(t), ts(t)); err != nil {
			return err
		}
		if held == 0 {
			s.nrouted++
		}
		return nil
	})
	return bound, err
}

// UpsertHost creates or refreshes a host keyed by (IP, MAC). As in the
// in-memory store, LastSeen only moves forward and FirstSeen only backward, so
// out-of-order sightings never leave LastSeen before FirstSeen. The comparison
// is done on parsed times in Go: the stored RFC3339Nano text does not sort
// chronologically (trailing zeros are trimmed), so SQL MIN/MAX on it is wrong.
func (s *SQLite) UpsertHost(ip, mac, iface string, t time.Time) (int64, error) {
	// Identify by MAC when known (a NIC is unique), else by IP, so a MAC-only
	// sighting and a later IP+MAC sighting of the same machine merge.
	q, arg := `SELECT id,ip,first_seen,last_seen FROM hosts WHERE ip=? AND (mac IS NULL OR mac='')`, ip
	if mac != "" {
		// +? keeps SQLite from re-preparing on every bind to see whether the value
		// allows the partial index hosts_ip_nomac, which doubled an upsert's cost.
		q, arg = `SELECT id,ip,first_seen,last_seen FROM hosts WHERE mac=+?`, mac
	}
	var id int64
	var full, hostsFull bool
	err := s.write(func(x execer) error {
		// A new MAC at an address listed without one because it was only seen
		// routed takes that row over, as in the in-memory store.
		if mac != "" && ip != "" && s.nrouted > 0 {
			if _, err := x.Exec(`UPDATE hosts SET mac=?
				WHERE id=(SELECT id FROM hosts WHERE ip=? AND (mac IS NULL OR mac=''))
				AND NOT EXISTS(SELECT 1 FROM hosts WHERE mac=+?)
				AND EXISTS(SELECT 1 FROM routed_ips WHERE ip=?)`, mac, ip, mac, ip); err != nil {
				return err
			}
		}
		var curIP string
		var curFirst, curLast sql.NullString
		err := x.QueryRow(q, arg).Scan(&id, &curIP, &curFirst, &curLast)
		switch err {
		case nil:
			newIP := curIP
			if curIP == "" && ip != "" {
				newIP = ip
			}
			if ip != "" && ip != curIP {
				// A host from a database older than host_ips gets its first
				// address recorded before any new one, so it keeps its place and
				// counts against the cap.
				if curIP != "" {
					if _, err := s.addHostIP(x, id, curIP); err != nil {
						return err
					}
				}
				// The address goes first: when the cap refuses it, nothing of
				// the host changes (not even last_seen), as in the in-memory
				// store, and the caller skips the rest of the event.
				refused, err := s.addHostIP(x, id, ip)
				if err != nil {
					return err
				}
				if refused {
					full = true
					return nil
				}
			}
			first, last := ts(t), ts(t)
			if ft, perr := time.Parse(time.RFC3339Nano, curFirst.String); perr == nil && !t.Before(ft) {
				first = curFirst.String
			}
			if lt, perr := time.Parse(time.RFC3339Nano, curLast.String); perr == nil && !t.After(lt) {
				last = curLast.String
			}
			_, err = x.Exec(`UPDATE hosts SET ip=?, first_seen=?, last_seen=? WHERE id=?`, newIP, first, last, id)
			return err
		case sql.ErrNoRows:
			// A NEW host is stored only below maxHostsLimit. nhosts is the exact
			// row count (hosts are never deleted), so a refusal runs no SQL scan
			// beyond its counter.
			if s.nhosts >= maxHostsLimit {
				id, hostsFull = 0, true
				return s.drop(x, truncHosts)
			}
			res, err := x.Exec(
				`INSERT INTO hosts(ip,mac,iface,first_seen,last_seen) VALUES(?,?,?,?,?)`,
				ip, mac, iface, ts(t), ts(t))
			if err != nil {
				return err
			}
			s.nhosts++
			if id, err = res.LastInsertId(); err != nil {
				return err
			}
			_, err = s.addHostIP(x, id, ip)
			return err
		default:
			id = 0
			return err
		}
	})
	if err == nil && hostsFull {
		err = ErrHostsFull
	} else if err == nil && full {
		err = ErrHostIPsFull
	}
	return id, err
}

// addHostIP records one more address for a host, capped per host like the
// hostnames; rowid keeps the arrival order.
// refused reports a NEW address the cap turned away (counted as a drop).
func (s *SQLite) addHostIP(q execer, hostID int64, ip string) (refused bool, err error) {
	if ip == "" {
		return false, nil
	}
	return s.insertCappedDropped(q, truncHostIPs,
		`INSERT OR IGNORE INTO host_ips(host_id,ip)
		 SELECT ?,? WHERE (SELECT COUNT(*) FROM host_ips WHERE host_id=?) < ?`,
		[]any{hostID, ip, hostID, maxPerHost},
		`SELECT EXISTS(SELECT 1 FROM host_ips WHERE host_id=? AND ip=?)`, hostID, ip)
}

// AddHostname attaches a hostname to a host if not already present.
func (s *SQLite) AddHostname(hostID int64, name string) error {
	if name == "" {
		return nil
	}
	// Cap per host at write time, matching the in-memory store, so crafted
	// input (many distinct hostnames announced for one host) cannot grow the
	// on-disk DB without bound. UNIQUE(host_id,name) makes OR IGNORE dedupe; the
	// count guard bounds the distinct total at maxPerHost.
	return s.write(func(q execer) error {
		return s.insertCapped(q, truncHostNames,
			`INSERT OR IGNORE INTO hostnames(host_id,name)
			 SELECT ?,? WHERE (SELECT COUNT(*) FROM hostnames WHERE host_id=?) < ?`,
			[]any{hostID, name, hostID, maxPerHost},
			`SELECT EXISTS(SELECT 1 FROM hostnames WHERE host_id=? AND name=?)`, hostID, name)
	})
}

// AddService records a service a host offers.
func (s *SQLite) AddService(hostID int64, proto model.Protocol, name string) error {
	if name == "" {
		return nil
	}
	// Bounded per host at write time (as hostnames are) so a flood of crafted
	// distinct services cannot grow the DB without bound.
	// The duplicate check ignores the protocol: Hosts merges services by name
	// (as the in-memory store keeps them), so a name already held under another
	// protocol is not lost from the report and is not counted as a drop.
	return s.write(func(q execer) error {
		return s.insertCapped(q, truncHostServices,
			`INSERT OR IGNORE INTO services(host_id,protocol,name)
			 SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM services WHERE host_id=? AND name=?)
			    OR (SELECT COUNT(DISTINCT name) FROM services WHERE host_id=?) < ?`,
			[]any{hostID, string(proto), name, hostID, name, hostID, maxPerHost},
			`SELECT EXISTS(SELECT 1 FROM services WHERE host_id=? AND name=?)`, hostID, name)
	})
}

// AddOSGuess records an OS family inference with its confidence. A repeated
// (host, family, signal) keeps the highest confidence seen, matching the
// in-memory store (UPSERT, SQLite >= 3.24, bundled by modernc.org/sqlite).
// Like the in-memory store, a NEW family is dropped once the host holds
// maxOSFamilies, and a NEW signal once its family holds maxOSSignals; a known
// (family, signal) passes the guard and still upgrades its confidence.
func (s *SQLite) AddOSGuess(hostID int64, family string, confidence float64, signal string) error {
	if family == "" {
		return nil
	}
	return s.write(func(q execer) error {
		res, err := q.Exec(
			`INSERT INTO os_guesses(host_id,family,confidence,signal)
			 SELECT ?,?,?,? WHERE
			   (EXISTS(SELECT 1 FROM os_guesses WHERE host_id=? AND family=?)
			    OR (SELECT COUNT(DISTINCT family) FROM os_guesses WHERE host_id=?) < ?)
			   AND (EXISTS(SELECT 1 FROM os_guesses WHERE host_id=? AND family=? AND signal=?)
			    OR (SELECT COUNT(*) FROM os_guesses WHERE host_id=? AND family=?) < ?)
			 ON CONFLICT(host_id,family,signal) DO UPDATE SET confidence = MAX(confidence, excluded.confidence)`,
			hostID, family, confidence, signal,
			hostID, family,
			hostID, maxOSFamilies,
			hostID, family, signal,
			hostID, family, maxOSSignals)
		if err != nil {
			return err
		}
		// A known (family, signal) always passes the guard and the upsert changes
		// its row, so no changed row means a cap refused it: the signal cap when
		// the family is already held, else the family cap.
		if ok, err := changed(res); ok || err != nil {
			return err
		}
		var famKnown bool
		if err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM os_guesses WHERE host_id=? AND family=?)`,
			hostID, family).Scan(&famKnown); err != nil {
			return err
		}
		if famKnown {
			return s.drop(q, truncOSSignals)
		}
		return s.drop(q, truncOSFamilies)
	})
}

// AddDomainRel records the host's domain and/or role, first non-empty of each
// wins as in the in-memory store, except that role "dc" may follow a role of
// "server" or "workstation" (a DC's Browser role can be seen before its
// DOMAIN<1c> "dc", and the result must not depend on capture order). It never
// follows "network-device" or "phone". Only a value the host still lacks is stored, plus one "dc" row, so a
// host holds at most three rows however many (domain, role) pairs a flood
// announces; Hosts reads them in arrival order and applies the same upgrade.
// Trade-off: a forged late <1c> can relabel only a NetBIOS server or
// workstation; the spoofing power is unchanged in kind.
func (s *SQLite) AddDomainRel(hostID int64, domain, role string) error {
	if domain == "" && role == "" {
		return nil
	}
	return s.exec(
		`INSERT OR IGNORE INTO domain_rels(host_id,domain,role)
		 SELECT ?, d, r FROM (SELECT
		   CASE WHEN ? != '' AND NOT EXISTS(SELECT 1 FROM domain_rels WHERE host_id=? AND domain != '')
		        THEN ? ELSE '' END AS d,
		   CASE WHEN ? != '' AND (NOT EXISTS(SELECT 1 FROM domain_rels WHERE host_id=? AND role != '')
		        OR (? = 'dc' AND NOT EXISTS(SELECT 1 FROM domain_rels WHERE host_id=? AND role NOT IN ('', 'server', 'workstation'))))
		        THEN ? ELSE '' END AS r)
		 WHERE d != '' OR r != ''`,
		hostID,
		domain, hostID, domain,
		role, hostID, role, hostID, role)
}

// exec runs a single-statement write in the batch.
func (s *SQLite) exec(query string, args ...any) error {
	return s.write(func(q execer) error {
		_, err := q.Exec(query, args...)
		return err
	})
}

// SetVendor records the NIC vendor for a host if not already set.
func (s *SQLite) SetVendor(hostID int64, vendor string) error {
	if vendor == "" {
		return nil
	}
	return s.exec(`UPDATE hosts SET vendor=? WHERE id=? AND (vendor IS NULL OR vendor='')`, vendor, hostID)
}

// SetDevice records the hardware model for a host if not already set.
func (s *SQLite) SetDevice(hostID int64, device string) error {
	if device == "" {
		return nil
	}
	return s.exec(`UPDATE hosts SET device=? WHERE id=? AND (device IS NULL OR device='')`, device, hostID)
}

// AddSource records a protocol that observed the host.
func (s *SQLite) AddSource(hostID int64, proto string) error {
	if proto == "" {
		return nil
	}
	return s.exec(`INSERT OR IGNORE INTO host_sources(host_id,protocol) VALUES(?,?)`, hostID, proto)
}

// AddWantedName records that querier asked for name. Bounded like the
// in-memory store: a NEW name is dropped once MaxWantedNames distinct names
// are stored, and a NEW querier once the name has maxQueriersPerName (the
// unknown-querier "" row does not count). UNIQUE(querier,name) dedupes.
func (s *SQLite) AddWantedName(querier, name string) error {
	if name == "" {
		return nil
	}
	return s.write(func(q execer) error {
		var nameKnown, rowKnown bool
		if err := q.QueryRow(
			`SELECT EXISTS(SELECT 1 FROM wanted_names WHERE name=?),
			        EXISTS(SELECT 1 FROM wanted_names WHERE querier=? AND name=?)`,
			name, querier, name).Scan(&nameKnown, &rowKnown); err != nil {
			return err
		}
		switch {
		case rowKnown:
			return nil
		case !nameKnown && s.nnames >= wantedNameCap:
			return s.drop(q, truncWantedNames)
		}
		res, err := q.Exec(
			`INSERT OR IGNORE INTO wanted_names(querier,name)
			 SELECT ?,? WHERE ? = '' OR (SELECT COUNT(*) FROM wanted_names WHERE name=? AND querier != '') < ?`,
			querier, name, querier, name, querierCap)
		if err != nil {
			return err
		}
		ok, err := changed(res)
		switch {
		case err != nil:
			return err
		case !ok:
			// A new querier of a name that already has its share.
			return s.drop(q, truncWantedQueriers)
		case !nameKnown:
			s.nnames++
		}
		return nil
	})
}

// AddWantedIP records an ARP-requested IP; a NEW one is dropped once
// MaxWantedIPs are stored (OR IGNORE dedupes a known one).
func (s *SQLite) AddWantedIP(ip string) error {
	if ip == "" {
		return nil
	}
	return s.write(func(q execer) error {
		var known bool
		if err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM wanted_ips WHERE ip=?)`, ip).Scan(&known); err != nil {
			return err
		}
		switch {
		case known:
			return nil
		case s.nwanted >= wantedIPCap:
			return s.drop(q, truncWantedIPs)
		}
		if _, err := q.Exec(`INSERT OR IGNORE INTO wanted_ips(ip) VALUES(?)`, ip); err != nil {
			return err
		}
		s.nwanted++
		return nil
	})
}

// WantedIPs returns the ARP-requested IPs, sorted.
func (s *SQLite) WantedIPs() []string {
	var out []string
	s.each(`SELECT ip FROM wanted_ips ORDER BY ip`, func(r *sql.Rows) error {
		var ip string
		if err := r.Scan(&ip); err != nil {
			return err
		}
		out = append(out, ip)
		return nil
	})
	return out
}

// AddARPRequest records one requester asking for target (see Store). It runs
// on every ARP request and most repeat a known pair, so that pair is looked up
// first and a repeat writes nothing; the cap is checked against narp, not a
// COUNT(*). The times are compared parsed, as in UpsertHost: the stored text
// does not sort chronologically.
func (s *SQLite) AddARPRequest(mac, ip, target string, t time.Time) error {
	if ignoredARPRequest(mac, ip, target, t) {
		return nil
	}
	return s.write(func(q execer) error {
		var raw string
		switch err := q.QueryRow(`SELECT first_seen FROM arp_requests WHERE mac=? AND ip=? AND target=?`,
			mac, ip, target).Scan(&raw); err {
		case nil:
			if first, perr := time.Parse(time.RFC3339Nano, raw); perr == nil && !t.Before(first) {
				return nil
			}
			_, err = q.Exec(`UPDATE arp_requests SET first_seen=? WHERE mac=? AND ip=? AND target=?`,
				ts(t.UTC()), mac, ip, target)
			return err
		case sql.ErrNoRows:
			if s.narp >= arpRequestCap {
				return s.drop(q, truncARPRequests)
			}
			if _, err := q.Exec(`INSERT INTO arp_requests(mac,ip,target,first_seen) VALUES(?,?,?,?)`,
				mac, ip, target, ts(t.UTC())); err != nil {
				return err
			}
			s.narp++
			return nil
		default:
			return err
		}
	})
}

// ARPRequests returns the pairs, sorted by MAC, IP and Target. A row whose
// time does not parse is skipped and reported by ReadErr: a zero time would
// distort the request rate.
func (s *SQLite) ARPRequests() []ARPRequest {
	var out []ARPRequest
	s.each(`SELECT mac,ip,target,first_seen FROM arp_requests ORDER BY mac, ip, target`, func(r *sql.Rows) error {
		var a ARPRequest
		var raw string
		if err := r.Scan(&a.MAC, &a.IP, &a.Target, &raw); err != nil {
			return err
		}
		first, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return err
		}
		a.First = first.UTC()
		out = append(out, a)
		return nil
	})
	return out
}

// AddNetFact records a segment-level infrastructure fact. Bounded per kind at
// write time (like the in-memory store): once a kind already holds
// MaxFactsPerKind distinct values, a NEW value is dropped, so a crafted
// DHCP/RIP flood cannot grow the DB file without limit. One frame can carry
// over a hundred values, so what is stored is answered from facts and nfacts.
func (s *SQLite) AddNetFact(kind, value string) error {
	if kind == "" || value == "" {
		return nil
	}
	return s.write(func(q execer) error {
		f := NetFact{Kind: kind, Value: value}
		switch {
		case s.facts[f]:
			return nil
		case s.nfacts[kind] >= MaxFactsPerKind:
			return s.drop(q, truncFactKey(kind))
		}
		// OR IGNORE: a row facts does not know was written by another process.
		if _, err := q.Exec(`INSERT OR IGNORE INTO net_facts(kind,value) VALUES(?,?)`, kind, value); err != nil {
			return err
		}
		s.facts[f] = true
		s.nfacts[kind]++
		return nil
	})
}

// NetFacts returns the infrastructure facts, sorted by kind then value.
func (s *SQLite) NetFacts() []NetFact {
	var out []NetFact
	s.each(`SELECT kind,value FROM net_facts ORDER BY kind, value`, func(r *sql.Rows) error {
		var f NetFact
		if err := r.Scan(&f.Kind, &f.Value); err != nil {
			return err
		}
		out = append(out, f)
		return nil
	})
	return out
}

// unloggedBindingsSQL lists the (ip, mac) pairs of IPs with several MACs, or with
// a MAC in routed_ips, that the observation log has no row for. The NOT EXISTS repeats the terms of the
// partial index observations_ip_mac (non-empty src_ip and src_mac), without
// which SQLite cannot use it and scans the whole log once per pair.
const unloggedBindingsSQL = `SELECT m.ip, m.mac FROM ip_macs m
	 WHERE m.ip IN (SELECT ip FROM ip_macs GROUP BY ip HAVING COUNT(*) > 1
	     UNION SELECT ip FROM routed_ips)
	   AND NOT EXISTS (SELECT 1 FROM observations o
	     WHERE o.src_ip = m.ip AND o.src_mac = m.mac AND o.src_ip != '' AND o.src_mac != '')`

// Conflicts reports IPs bound to more than one MAC across the observation log,
// plus, once the log is capped, the ip_macs bindings that have no log row (see
// MaxObservations).
func (s *SQLite) Conflicts() []IPConflict {
	// pairs reads a two-column (ip, mac) query into a set per IP.
	pairs := func(q string) map[string]map[string]bool {
		set := map[string]map[string]bool{}
		s.each(q, func(r *sql.Rows) error {
			var ip, mac string
			if err := r.Scan(&ip, &mac); err != nil {
				return err
			}
			if set[ip] == nil {
				set[ip] = map[string]bool{}
			}
			set[ip][mac] = true
			return nil
		})
		return set
	}
	// The sighting window of each (ip, mac) binding, read only for the IPs that
	// have more than one MAC (the rest can be no conflict). The window is
	// computed in Go on parsed times, as in UpsertHost: the stored RFC3339Nano
	// text does not sort chronologically, so SQL MIN/MAX on ts would be wrong.
	// An unparseable ts counts as the zero time, which never reads as a
	// reassignment (the conflict stays contested).
	bindings := map[string]map[string]sighting{}
	// Only the bindings ip_macs records (at most maxMACsPerIP per IP).
	s.each(`SELECT o.src_ip, o.src_mac, o.ts FROM observations o
		 JOIN ip_macs m ON m.ip = o.src_ip AND m.mac = o.src_mac
		 WHERE o.src_ip != '' AND o.src_mac != '' AND o.src_ip IN (
		   SELECT ip FROM ip_macs GROUP BY ip HAVING COUNT(*) > 1
		   UNION SELECT ip FROM routed_ips)`, func(r *sql.Rows) error {
		var ip, mac, raw string
		if err := r.Scan(&ip, &mac, &raw); err != nil {
			return err
		}
		t, _ := time.Parse(time.RFC3339Nano, raw)
		addSighting(bindings, ip, mac, t) // never refused: the join already caps it
		return nil
	})
	// Only when the log lost events can ip_macs hold a binding the log has no row
	// for (an event that arrived after the cap): without truncation every pair
	// has one, so the query is skipped. Such a binding joins with a zero window:
	// it still counts as a claimant of the IP, but its window is unknown.
	capped := s.Truncated()[truncObservations] > 0
	if capped {
		s.each(unloggedBindingsSQL, func(r *sql.Rows) error {
			var ip, mac string
			if err := r.Scan(&ip, &mac); err != nil {
				return err
			}
			addSighting(bindings, ip, mac, time.Time{}) // never refused: ip_macs is capped
			return nil
		})
	}
	vrrp := pairs(`SELECT ip, mac FROM vrrp_vips`)
	infra := map[string]bool{}
	args := make([]any, len(conflictInfraKinds))
	for i, k := range conflictInfraKinds {
		args[i] = k
	}
	s.each(`SELECT value FROM net_facts WHERE kind IN (?`+strings.Repeat(",?", len(args)-1)+`)`, func(r *sql.Rows) error {
		var v string
		if err := r.Scan(&v); err != nil {
			return err
		}
		infra[infraFactIP(v)] = true
		return nil
	}, args...)
	routed := map[string]map[string]sighting{}
	s.each(`SELECT ip, mac, first_seen, last_seen FROM routed_ips`, func(r *sql.Rows) error {
		var ip, mac, first, last string
		if err := r.Scan(&ip, &mac, &first, &last); err != nil {
			return err
		}
		var w sighting
		w.first, _ = time.Parse(time.RFC3339Nano, first)
		w.last, _ = time.Parse(time.RFC3339Nano, last)
		if routed[ip] == nil {
			routed[ip] = map[string]sighting{}
		}
		routed[ip][mac] = w // never past the caps: RoutedSource applied them
		return nil
	})
	out := conflictsFrom(withRouted(bindings, routed), vrrp, infra)
	if capped {
		// The log lost events, so no window is known to be complete: a MAC that
		// looks to have been silent may just have had its later events dropped.
		for i := range out {
			out[i].Sequential, out[i].Seen = false, nil
		}
	}
	return out
}

// WantedNames returns the distinct queried names, sorted.
func (s *SQLite) WantedNames() []string {
	var out []string
	s.each(`SELECT DISTINCT name FROM wanted_names ORDER BY name`, func(r *sql.Rows) error {
		var n string
		if err := r.Scan(&n); err != nil {
			return err
		}
		out = append(out, n)
		return nil
	})
	return out
}

// WantedQueriers maps every queried name to the sorted querier IPs that asked
// for it (empty when only an unknown-source query was seen).
func (s *SQLite) WantedQueriers() map[string][]string {
	out := map[string][]string{}
	s.each(`SELECT name, querier FROM wanted_names ORDER BY name, querier`, func(r *sql.Rows) error {
		var name, q string
		if err := r.Scan(&name, &q); err != nil {
			return err
		}
		if _, ok := out[name]; !ok {
			out[name] = nil
		}
		if q != "" {
			out[name] = append(out[name], q)
		}
		return nil
	})
	return out
}

// Hosts assembles the host graph snapshot, sorted by IP.
func (s *SQLite) Hosts() []model.Host {
	hosts := map[int64]*model.Host{}
	var order []int64
	s.each(`SELECT id,ip,mac,iface,vendor,device,first_seen,last_seen FROM hosts ORDER BY ip`, func(r *sql.Rows) error {
		var h model.Host
		var fs, ls string
		var vendor, device sql.NullString
		if err := r.Scan(&h.ID, &h.IP, &h.MAC, &h.Iface, &vendor, &device, &fs, &ls); err != nil {
			return err
		}
		h.Vendor = vendor.String
		h.Device = device.String
		h.FirstSeen, _ = time.Parse(time.RFC3339Nano, fs)
		h.LastSeen, _ = time.Parse(time.RFC3339Nano, ls)
		hosts[h.ID] = &h
		order = append(order, h.ID)
		return nil
	})

	// ORDER BY rowid (rows are never deleted, so it is arrival order) keeps each
	// list in the order the values were first recorded, like the in-memory
	// store: Hostnames[0] is the first name announced, not the first by index.
	s.attach(`SELECT host_id,ip FROM host_ips ORDER BY rowid`, func(id int64, v string) {
		if h := hosts[id]; h != nil {
			h.IPs = addUnique(h.IPs, v)
		}
	})
	// A database written before host_ips existed lacks the host's own address
	// there (UpsertHost adds it back on the next sighting): it is still first.
	for _, h := range hosts {
		if h.IP != "" && !containsString(h.IPs, h.IP) {
			h.IPs = append([]string{h.IP}, h.IPs...)
		}
	}
	s.attach(`SELECT host_id,name FROM hostnames ORDER BY rowid`, func(id int64, v string) {
		if h := hosts[id]; h != nil {
			h.Hostnames = addUnique(h.Hostnames, v)
		}
	})
	s.attach(`SELECT host_id,name FROM services ORDER BY rowid`, func(id int64, v string) {
		if h := hosts[id]; h != nil {
			h.Services = addUnique(h.Services, v)
		}
	})
	s.attach(`SELECT host_id,protocol FROM host_sources ORDER BY rowid`, func(id int64, v string) {
		if h := hosts[id]; h != nil {
			h.Sources = addUnique(h.Sources, v)
		}
	})
	// Gather every (family, signal, confidence) per host, then project the
	// winning family with the same corroboration rule as the in-memory store.
	perHost := map[int64]map[string]map[string]float64{}
	s.each(`SELECT host_id,family,confidence,signal FROM os_guesses`, func(r *sql.Rows) error {
		var id int64
		var fam, sig string
		var conf float64
		if err := r.Scan(&id, &fam, &conf, &sig); err != nil {
			return err
		}
		fams := perHost[id]
		if fams == nil {
			fams = map[string]map[string]float64{}
			perHost[id] = fams
		}
		if fams[fam] == nil {
			fams[fam] = map[string]float64{}
		}
		if conf > fams[fam][sig] {
			fams[fam][sig] = conf
		}
		return nil
	})
	for id, fams := range perHost {
		if h := hosts[id]; h != nil {
			h.OS, h.OSConfidence, h.OSSignals = combineOSGuesses(fams)
		}
	}

	s.each(`SELECT host_id,domain,role FROM domain_rels ORDER BY rowid`, func(r *sql.Rows) error {
		var id int64
		var dom, role string
		if err := r.Scan(&id, &dom, &role); err != nil {
			return err
		}
		if h := hosts[id]; h != nil {
			if dom != "" && h.Domain == "" {
				h.Domain = dom
			}
			// First role wins, but "dc" upgrades server/workstation (as in Memory).
			if role != "" && (h.Role == "" || (role == "dc" && (h.Role == "server" || h.Role == "workstation"))) {
				h.Role = role
			}
		}
		return nil
	})

	out := make([]model.Host, 0, len(order))
	for _, id := range order {
		h := hosts[id]
		ipv4First(h)
		out = append(out, *h)
	}
	// Order numerically by IP (SQL ORDER BY ip is a lexical TEXT sort, which puts
	// 10.0.0.20 before 10.0.0.3), then by MAC, matching the in-memory store.
	sortHosts(out)
	return out
}

func (s *SQLite) attach(q string, f func(int64, string)) {
	s.each(q, func(r *sql.Rows) error {
		var id int64
		var v string
		if err := r.Scan(&id, &v); err != nil {
			return err
		}
		f(id, v)
		return nil
	})
}
