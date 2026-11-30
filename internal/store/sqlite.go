package store

import (
	"database/sql"
	"sort"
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
// applies the schema.
func OpenSQLite(path string) (*SQLite, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// Single writer: the correlator is the only writer and SQLite dislikes
	// concurrent writes to one file.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		db.Close()
		return nil, err
	}
	return &SQLite{db: db}, nil
}

// Close closes the database.
func (s *SQLite) Close() error { return s.db.Close() }

func ts(t time.Time) string { return t.Format(time.RFC3339Nano) }

// SaveObservation appends an event to the append-only observations table.
func (s *SQLite) SaveObservation(e model.Event) error {
	_, err := s.db.Exec(
		`INSERT INTO observations(ts,protocol,iface,src_ip,src_mac,hostname,service,domain,role,os_hint,summary)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		ts(e.Timestamp), string(e.Protocol), e.Iface, e.SrcIP, e.SrcMAC,
		e.Hostname, e.Service, e.Domain, e.Role, e.OSHint, e.Summary)
	return err
}

// UpsertHost creates or refreshes a host keyed by (IP, MAC).
func (s *SQLite) UpsertHost(ip, mac, iface string, t time.Time) (int64, error) {
	// Identify by MAC when known (a NIC is unique), else by IP, so a MAC-only
	// sighting and a later IP+MAC sighting of the same machine merge.
	q, arg := `SELECT id,ip FROM hosts WHERE ip=? AND (mac IS NULL OR mac='')`, ip
	if mac != "" {
		q, arg = `SELECT id,ip FROM hosts WHERE mac=?`, mac
	}
	var id int64
	var curIP string
	err := s.db.QueryRow(q, arg).Scan(&id, &curIP)
	switch err {
	case nil:
		newIP := curIP
		if curIP == "" && ip != "" {
			newIP = ip
		}
		_, err = s.db.Exec(`UPDATE hosts SET ip=?, last_seen=? WHERE id=?`, newIP, ts(t), id)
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

// AddOSGuess records an OS family inference with its confidence.
func (s *SQLite) AddOSGuess(hostID int64, family string, confidence float64, signal string) error {
	if family == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO os_guesses(host_id,family,confidence,signal) VALUES(?,?,?,?)`,
		hostID, family, confidence, signal)
	return err
}

// AddDomainRel records the host's domain and/or role.
func (s *SQLite) AddDomainRel(hostID int64, domain, role string) error {
	if domain == "" && role == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO domain_rels(host_id,domain,role) VALUES(?,?,?)`, hostID, domain, role)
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

// AddWantedName records that querier asked for name.
func (s *SQLite) AddWantedName(querier, name string) error {
	if name == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO wanted_names(querier,name) VALUES(?,?)`, querier, name)
	return err
}

// AddWantedIP records an ARP-requested IP.
func (s *SQLite) AddWantedIP(ip string) error {
	if ip == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO wanted_ips(ip) VALUES(?)`, ip)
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
// maxFactsPerKind distinct values, a NEW value is dropped, so a crafted
// DHCP/RIP flood cannot grow the DB file without limit. UNIQUE(kind,value)
// makes OR IGNORE dedupe; the COUNT guard bounds the distinct total.
func (s *SQLite) AddNetFact(kind, value string) error {
	if kind == "" || value == "" {
		return nil
	}
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO net_facts(kind,value)
		 SELECT ?,? WHERE (SELECT COUNT(*) FROM net_facts WHERE kind=?) < ?`,
		kind, value, kind, maxFactsPerKind)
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
	return conflictsFrom(bindings)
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

	s.attach(`SELECT host_id,name FROM hostnames`, func(id int64, v string) {
		if h := hosts[id]; h != nil {
			h.Hostnames = addUnique(h.Hostnames, v)
		}
	})
	s.attach(`SELECT host_id,name FROM services`, func(id int64, v string) {
		if h := hosts[id]; h != nil {
			h.Services = addUnique(h.Services, v)
		}
	})
	s.attach(`SELECT host_id,protocol FROM host_sources`, func(id int64, v string) {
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

	if dr, err := s.db.Query(`SELECT host_id,domain,role FROM domain_rels`); err == nil {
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
	// 10.0.0.20 before 10.0.0.3), matching the in-memory store.
	sort.Slice(out, func(i, j int) bool { return lessIP(out[i].IP, out[j].IP) })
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
