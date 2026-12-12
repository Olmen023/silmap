package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo), registers "sqlite"

	"silmap/internal/model"
)

// SQLite is a file-backed Store, one database per engagement. It uses the
// pure-Go modernc.org/sqlite driver so it builds and runs without cgo.
type SQLite struct {
	db *sql.DB
}

var _ Store = (*SQLite)(nil)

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
	return &SQLite{db: db}, nil
}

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

// Close closes the database.
// Close checkpoints the write-ahead log into the database and leaves it in
// rollback-journal mode, so the closed file is self-contained: a copy of the
// .db alone (as evidence) holds everything, and it opens on read-only media.
// Both steps are best effort; the close error is what is returned.
func (s *SQLite) Close() error {
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	_, _ = s.db.Exec(`PRAGMA journal_mode=DELETE`)
	return s.db.Close()
}

func ts(t time.Time) string { return t.Format(time.RFC3339Nano) }

// SaveObservation appends an event to the append-only observations table.
func (s *SQLite) SaveObservation(e model.Event) error {
	_, err := s.db.Exec(
		`INSERT INTO observations(ts,protocol,iface,src_ip,src_mac,hostname,service,domain,role,os_hint,summary)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		ts(e.Timestamp), string(e.Protocol), e.Iface, e.SrcIP, e.SrcMAC,
		e.Hostname, e.Service, e.Domain, e.Role, e.OSHint, e.Summary)
	if err != nil {
		return err
	}
	// The VIPs of a VRRP advertisement are not in the observations row, so the
	// (VIP, sender MAC) pairs Conflicts needs are kept apart, bounded in total
	// at MaxFactsPerKind like the in-memory store.
	for _, p := range vrrpPairs(e) {
		if _, err := s.db.Exec(
			`INSERT OR IGNORE INTO vrrp_vips(ip,mac)
			 SELECT ?,? WHERE (SELECT COUNT(*) FROM vrrp_vips) < ?`,
			p[0], p[1], MaxFactsPerKind); err != nil {
			return err
		}
	}
	return nil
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
		q, arg = `SELECT id,ip,first_seen,last_seen FROM hosts WHERE mac=?`, mac
	}
	var id int64
	var curIP string
	var curFirst, curLast sql.NullString
	err := s.db.QueryRow(q, arg).Scan(&id, &curIP, &curFirst, &curLast)
	switch err {
	case nil:
		newIP := curIP
		if curIP == "" && ip != "" {
			newIP = ip
		}
		first, last := ts(t), ts(t)
		if ft, perr := time.Parse(time.RFC3339Nano, curFirst.String); perr == nil && !t.Before(ft) {
			first = curFirst.String
		}
		if lt, perr := time.Parse(time.RFC3339Nano, curLast.String); perr == nil && !t.After(lt) {
			last = curLast.String
		}
		_, err = s.db.Exec(`UPDATE hosts SET ip=?, first_seen=?, last_seen=? WHERE id=?`, newIP, first, last, id)
		return id, err
	case sql.ErrNoRows:
		res, err := s.db.Exec(
			`INSERT INTO hosts(ip,mac,iface,first_seen,last_seen) VALUES(?,?,?,?,?)`,
			ip, mac, iface, ts(t), ts(t))
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	default:
		return 0, err
	}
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
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO hostnames(host_id,name)
		 SELECT ?,? WHERE (SELECT COUNT(*) FROM hostnames WHERE host_id=?) < ?`,
		hostID, name, hostID, maxPerHost)
	return err
}

// AddService records a service a host offers.
func (s *SQLite) AddService(hostID int64, proto model.Protocol, name string) error {
	if name == "" {
		return nil
	}
	// Bounded per host at write time (as hostnames are) so a flood of crafted
	// distinct services cannot grow the DB without bound.
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO services(host_id,protocol,name)
		 SELECT ?,?,? WHERE (SELECT COUNT(*) FROM services WHERE host_id=?) < ?`,
		hostID, string(proto), name, hostID, maxPerHost)
	return err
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
	_, err := s.db.Exec(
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
	return err
}

// AddDomainRel records the host's domain and/or role, first non-empty of each
// wins as in the in-memory store. Only a value the host still lacks is stored,
// so a host holds at most two rows however many (domain, role) pairs a flood
// announces; Hosts reads them in arrival order.
func (s *SQLite) AddDomainRel(hostID int64, domain, role string) error {
	if domain == "" && role == "" {
		return nil
	}
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO domain_rels(host_id,domain,role)
		 SELECT ?, d, r FROM (SELECT
		   CASE WHEN ? != '' AND NOT EXISTS(SELECT 1 FROM domain_rels WHERE host_id=? AND domain != '')
		        THEN ? ELSE '' END AS d,
		   CASE WHEN ? != '' AND NOT EXISTS(SELECT 1 FROM domain_rels WHERE host_id=? AND role != '')
		        THEN ? ELSE '' END AS r)
		 WHERE d != '' OR r != ''`,
		hostID,
		domain, hostID, domain,
		role, hostID, role)
	return err
}

// SetVendor records the NIC vendor for a host if not already set.
func (s *SQLite) SetVendor(hostID int64, vendor string) error {
	if vendor == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE hosts SET vendor=? WHERE id=? AND (vendor IS NULL OR vendor='')`, vendor, hostID)
	return err
}

// SetDevice records the hardware model for a host if not already set.
func (s *SQLite) SetDevice(hostID int64, device string) error {
	if device == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE hosts SET device=? WHERE id=? AND (device IS NULL OR device='')`, device, hostID)
	return err
}

// AddSource records a protocol that observed the host.
func (s *SQLite) AddSource(hostID int64, proto string) error {
	if proto == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO host_sources(host_id,protocol) VALUES(?,?)`, hostID, proto)
	return err
}

// AddWantedName records that querier asked for name. Bounded like the
// in-memory store: a NEW name is dropped once MaxWantedNames distinct names
// are stored, and a NEW querier once the name has maxQueriersPerName (the
// unknown-querier "" row does not count). UNIQUE(querier,name) dedupes.
func (s *SQLite) AddWantedName(querier, name string) error {
	if name == "" {
		return nil
	}
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO wanted_names(querier,name)
		 SELECT ?,? WHERE
		   (EXISTS(SELECT 1 FROM wanted_names WHERE name=?)
		    OR (SELECT COUNT(DISTINCT name) FROM wanted_names) < ?)
		   AND (? = '' OR (SELECT COUNT(*) FROM wanted_names WHERE name=? AND querier != '') < ?)`,
		querier, name,
		name, MaxWantedNames,
		querier, name, querierCap)
	return err
}

// AddWantedIP records an ARP-requested IP; a NEW one is dropped once
// MaxWantedIPs are stored (OR IGNORE dedupes a known one).
func (s *SQLite) AddWantedIP(ip string) error {
	if ip == "" {
		return nil
	}
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO wanted_ips(ip)
		 SELECT ? WHERE (SELECT COUNT(*) FROM wanted_ips) < ?`,
		ip, wantedIPCap)
	return err
}

// WantedIPs returns the ARP-requested IPs, sorted.
func (s *SQLite) WantedIPs() []string {
	rows, err := s.db.Query(`SELECT ip FROM wanted_ips ORDER BY ip`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil {
			out = append(out, ip)
		}
	}
	return out
}

// AddNetFact records a segment-level infrastructure fact. Bounded per kind at
// write time (like the in-memory store): once a kind already holds
// MaxFactsPerKind distinct values, a NEW value is dropped, so a crafted
// DHCP/RIP flood cannot grow the DB file without limit. UNIQUE(kind,value)
// makes OR IGNORE dedupe; the COUNT guard bounds the distinct total.
func (s *SQLite) AddNetFact(kind, value string) error {
	if kind == "" || value == "" {
		return nil
	}
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO net_facts(kind,value)
		 SELECT ?,? WHERE (SELECT COUNT(*) FROM net_facts WHERE kind=?) < ?`,
		kind, value, kind, MaxFactsPerKind)
	return err
}

// NetFacts returns the infrastructure facts, sorted by kind then value.
func (s *SQLite) NetFacts() []NetFact {
	rows, err := s.db.Query(`SELECT kind,value FROM net_facts ORDER BY kind, value`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []NetFact
	for rows.Next() {
		var f NetFact
		if rows.Scan(&f.Kind, &f.Value) == nil {
			out = append(out, f)
		}
	}
	return out
}

// Conflicts reports IPs bound to more than one MAC across the observation log.
func (s *SQLite) Conflicts() []IPConflict {
	rows, err := s.db.Query(
		`SELECT DISTINCT src_ip, src_mac FROM observations
		 WHERE src_ip != '' AND src_mac != ''`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	bindings := map[string]map[string]bool{}
	for rows.Next() {
		var ip, mac string
		if rows.Scan(&ip, &mac) == nil {
			if bindings[ip] == nil {
				bindings[ip] = map[string]bool{}
			}
			bindings[ip][mac] = true
		}
	}
	rows.Close() // one open connection: close before the next query
	vrrp := map[string]map[string]bool{}
	if vr, err := s.db.Query(`SELECT ip, mac FROM vrrp_vips`); err == nil {
		for vr.Next() {
			var ip, mac string
			if vr.Scan(&ip, &mac) == nil {
				if vrrp[ip] == nil {
					vrrp[ip] = map[string]bool{}
				}
				vrrp[ip][mac] = true
			}
		}
		vr.Close()
	}
	return conflictsFrom(bindings, vrrp)
}

// WantedNames returns the distinct queried names, sorted.
func (s *SQLite) WantedNames() []string {
	rows, err := s.db.Query(`SELECT DISTINCT name FROM wanted_names ORDER BY name`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil {
			out = append(out, n)
		}
	}
	return out
}

// WantedQueriers maps every queried name to the sorted querier IPs that asked
// for it (empty when only an unknown-source query was seen).
func (s *SQLite) WantedQueriers() map[string][]string {
	rows, err := s.db.Query(
		`SELECT name, querier FROM wanted_names ORDER BY name, querier`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var name, q string
		if rows.Scan(&name, &q) != nil {
			continue
		}
		if _, ok := out[name]; !ok {
			out[name] = nil
		}
		if q != "" {
			out[name] = append(out[name], q)
		}
	}
	return out
}

// Hosts assembles the host graph snapshot, sorted by IP.
func (s *SQLite) Hosts() []model.Host {
	rows, err := s.db.Query(`SELECT id,ip,mac,iface,vendor,device,first_seen,last_seen FROM hosts ORDER BY ip`)
	if err != nil {
		return nil
	}
	hosts := map[int64]*model.Host{}
	var order []int64
	for rows.Next() {
		var h model.Host
		var fs, ls string
		var vendor, device sql.NullString
		if err := rows.Scan(&h.ID, &h.IP, &h.MAC, &h.Iface, &vendor, &device, &fs, &ls); err != nil {
			continue
		}
		h.Vendor = vendor.String
		h.Device = device.String
		h.FirstSeen, _ = time.Parse(time.RFC3339Nano, fs)
		h.LastSeen, _ = time.Parse(time.RFC3339Nano, ls)
		hosts[h.ID] = &h
		order = append(order, h.ID)
	}
	rows.Close()

	// ORDER BY rowid (rows are never deleted, so it is arrival order) keeps each
	// list in the order the values were first recorded, like the in-memory
	// store: Hostnames[0] is the first name announced, not the first by index.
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
	if og, err := s.db.Query(`SELECT host_id,family,confidence,signal FROM os_guesses`); err == nil {
		for og.Next() {
			var id int64
			var fam, sig string
			var conf float64
			if og.Scan(&id, &fam, &conf, &sig) == nil {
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
			}
		}
		og.Close()
	}
	for id, fams := range perHost {
		if h := hosts[id]; h != nil {
			h.OS, h.OSConfidence, h.OSSignals = combineOSGuesses(fams)
		}
	}

	if dr, err := s.db.Query(`SELECT host_id,domain,role FROM domain_rels ORDER BY rowid`); err == nil {
		for dr.Next() {
			var id int64
			var dom, role string
			if dr.Scan(&id, &dom, &role) == nil {
				if h := hosts[id]; h != nil {
					if dom != "" && h.Domain == "" {
						h.Domain = dom
					}
					if role != "" && h.Role == "" {
						h.Role = role
					}
				}
			}
		}
		dr.Close()
	}

	out := make([]model.Host, 0, len(order))
	for _, id := range order {
		out = append(out, *hosts[id])
	}
	// Order numerically by IP (SQL ORDER BY ip is a lexical TEXT sort, which puts
	// 10.0.0.20 before 10.0.0.3), then by MAC, matching the in-memory store.
	sortHosts(out)
	return out
}

func (s *SQLite) attach(q string, f func(int64, string)) {
	rows, err := s.db.Query(q)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var v string
		if rows.Scan(&id, &v) == nil {
			f(id, v)
		}
	}
}
