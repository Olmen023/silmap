package store

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
)

// Tests of the SQLite error and refusal branches: a store whose database was
// altered under it (a table missing, a column holding a value of the wrong
// type, a trigger refusing a statement) must report the failure the way
// store.go/sqlite.go document it, not lose it. They use ":memory:" databases,
// so each costs milliseconds.

func brOpen(t *testing.T) *SQLite {
	t.Helper()
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// brExec runs direct statements on the store's database (committing the open
// batch first, see sqlDB).
func brExec(t *testing.T, db *SQLite, stmts ...string) {
	t.Helper()
	for _, q := range stmts {
		if _, err := db.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// TestSQLiteReadSkipsUnscannableRows: "a row whose scan fails is skipped" and
// the error is recorded for ReadErr, while the readable rows are still
// returned. A NULL (or a text in an integer column) is what an older or
// hand-edited database can hold.
func TestSQLiteReadSkipsUnscannableRows(t *testing.T) {
	const ts = "2026-03-04T09:00:00Z"
	cases := []struct {
		name  string
		setup func(t *testing.T, db *SQLite)
		check func(t *testing.T, db *SQLite)
	}{
		{"wanted IPs", func(t *testing.T, db *SQLite) {
			brExec(t, db, `DROP TABLE wanted_ips`, `CREATE TABLE wanted_ips(ip TEXT)`,
				`INSERT INTO wanted_ips VALUES('10.0.0.1'),(NULL)`)
		}, func(t *testing.T, db *SQLite) {
			if got := db.WantedIPs(); !reflect.DeepEqual(got, []string{"10.0.0.1"}) {
				t.Errorf("WantedIPs = %v, want only the readable [10.0.0.1]", got)
			}
		}},
		// An unreadable first_seen is skipped too: a zero time would distort the
		// request rate.
		{"ARP requests", func(t *testing.T, db *SQLite) {
			brExec(t, db, `DROP TABLE arp_requests`, `CREATE TABLE arp_requests(mac TEXT, ip TEXT, target TEXT, first_seen TEXT)`,
				`INSERT INTO arp_requests VALUES('a','10.0.0.1','10.0.0.2','`+ts+`'),(NULL,'10.0.0.1','10.0.0.3','`+ts+`'),('b','10.0.0.1','10.0.0.4','junk')`)
		}, func(t *testing.T, db *SQLite) {
			if got := db.ARPRequests(); len(got) != 1 || got[0].Target != "10.0.0.2" {
				t.Errorf("ARPRequests = %+v, want only the readable 10.0.0.2", got)
			}
		}},
		{"net facts", func(t *testing.T, db *SQLite) {
			brExec(t, db, `DROP TABLE net_facts`, `CREATE TABLE net_facts(kind TEXT, value TEXT)`,
				`INSERT INTO net_facts VALUES('dns','10.0.0.2'),('dns',NULL)`)
		}, func(t *testing.T, db *SQLite) {
			if got := db.NetFacts(); !reflect.DeepEqual(got, []NetFact{{Kind: "dns", Value: "10.0.0.2"}}) {
				t.Errorf("NetFacts = %v, want only the readable dns 10.0.0.2", got)
			}
		}},
		{"wanted names", func(t *testing.T, db *SQLite) {
			brExec(t, db, `DROP TABLE wanted_names`, `CREATE TABLE wanted_names(querier TEXT, name TEXT)`,
				`INSERT INTO wanted_names VALUES('','FILESRV'),('',NULL)`)
		}, func(t *testing.T, db *SQLite) {
			if got := db.WantedNames(); !reflect.DeepEqual(got, []string{"FILESRV"}) {
				t.Errorf("WantedNames = %v, want [FILESRV]", got)
			}
		}},
		{"wanted queriers", func(t *testing.T, db *SQLite) {
			brExec(t, db, `DROP TABLE wanted_names`, `CREATE TABLE wanted_names(querier TEXT, name TEXT)`,
				`INSERT INTO wanted_names VALUES('10.0.0.7','WPAD'),(NULL,'LOST')`)
		}, func(t *testing.T, db *SQLite) {
			got := db.WantedQueriers()
			if want := map[string][]string{"WPAD": {"10.0.0.7"}}; !reflect.DeepEqual(got, want) {
				t.Errorf("WantedQueriers = %v, want %v", got, want)
			}
		}},
		{"truncated counters", func(t *testing.T, db *SQLite) {
			brExec(t, db, `DROP TABLE truncated`, `CREATE TABLE truncated(key TEXT PRIMARY KEY, n)`,
				`INSERT INTO truncated VALUES('host-names',3),('wanted-ips','many')`)
		}, func(t *testing.T, db *SQLite) {
			if got := db.Truncated(); !reflect.DeepEqual(got, map[string]int{"host-names": 3}) {
				t.Errorf("Truncated = %v, want only the readable host-names:3", got)
			}
		}},
		{"hosts", func(t *testing.T, db *SQLite) {
			brExec(t, db,
				`INSERT INTO hosts(id,ip,mac,iface,first_seen,last_seen) VALUES(1,'10.0.0.1','aa:aa:aa:aa:aa:01','eth0','`+ts+`','`+ts+`')`,
				`INSERT INTO hosts(id,ip,mac,iface,first_seen,last_seen) VALUES(2,NULL,'aa:aa:aa:aa:aa:02','eth0','`+ts+`','`+ts+`')`)
		}, func(t *testing.T, db *SQLite) {
			h := db.Hosts()
			if len(h) != 1 || h[0].ID != 1 {
				t.Errorf("Hosts = %+v, want only host 1 (host 2 has a NULL ip)", h)
			}
		}},
		{"per-host lists", func(t *testing.T, db *SQLite) {
			brExec(t, db,
				`INSERT INTO hosts(id,ip,mac,iface,first_seen,last_seen) VALUES(1,'10.0.0.1','aa:aa:aa:aa:aa:01','eth0','`+ts+`','`+ts+`')`,
				`INSERT INTO hostnames(host_id,name) VALUES(1,'good.local'),('not-an-id','bad.local')`)
		}, func(t *testing.T, db *SQLite) {
			h := db.Hosts()
			if len(h) != 1 || !reflect.DeepEqual(h[0].Hostnames, []string{"good.local"}) {
				t.Errorf("Hosts = %+v, want host 1 with only good.local", h)
			}
		}},
		{"OS guesses", func(t *testing.T, db *SQLite) {
			brExec(t, db,
				`INSERT INTO hosts(id,ip,mac,iface,first_seen,last_seen) VALUES(1,'10.0.0.1','aa:aa:aa:aa:aa:01','eth0','`+ts+`','`+ts+`')`,
				`INSERT INTO os_guesses(host_id,family,confidence,signal) VALUES(1,'Windows',0.9,'dhcp'),(1,'Linux',NULL,'ttl')`)
		}, func(t *testing.T, db *SQLite) {
			h := db.Hosts()
			if len(h) != 1 || h[0].OS != "Windows" {
				t.Errorf("Hosts = %+v, want OS Windows (the Linux row has a NULL confidence)", h)
			}
		}},
		{"domain and role", func(t *testing.T, db *SQLite) {
			brExec(t, db,
				`INSERT INTO hosts(id,ip,mac,iface,first_seen,last_seen) VALUES(1,'10.0.0.1','aa:aa:aa:aa:aa:01','eth0','`+ts+`','`+ts+`')`,
				`INSERT INTO domain_rels(host_id,domain,role) VALUES(1,NULL,'dc'),(1,'CORP','')`)
		}, func(t *testing.T, db *SQLite) {
			h := db.Hosts()
			if len(h) != 1 || h[0].Domain != "CORP" || h[0].Role != "" {
				t.Errorf("Hosts = %+v, want Domain CORP and no role (the dc row is unreadable)", h)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := brOpen(t)
			c.setup(t, db)
			if err := db.ReadErr(); err != nil {
				t.Fatalf("ReadErr = %v before any read", err)
			}
			c.check(t, db)
			if db.ReadErr() == nil {
				t.Error("ReadErr is nil: the unreadable row was lost silently")
			}
		})
	}
}

// TestSQLiteConflictsSkipUnscannableRows: the three queries Conflicts runs
// (observations, VRRP pairs, infrastructure facts) each record a scan failure
// for ReadErr and keep using the readable rows.
func TestSQLiteConflictsSkipUnscannableRows(t *testing.T) {
	const ip, macA, macB = "10.0.0.5", "aa:aa:aa:aa:aa:0a", "bb:bb:bb:bb:bb:0b"
	seed := func(t *testing.T, db *SQLite) {
		for _, m := range []string{macA, macB} {
			noErr(t, db.SaveObservation(model.Event{
				Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: m, Timestamp: ctBase,
			}))
		}
	}
	t.Run("observations", func(t *testing.T) {
		db := brOpen(t)
		brExec(t, db, `DROP TABLE observations`, `CREATE TABLE observations(id INTEGER PRIMARY KEY, ts, protocol, iface, src_ip, src_mac,
			hostname, service, domain, role, os_hint, summary)`)
		seed(t, db)
		// Conflicts reads the bindings ip_macs records, so the unreadable row's
		// binding is recorded there too.
		brExec(t, db, `INSERT INTO observations(ts,src_ip,src_mac) VALUES(NULL,'`+ip+`','cc:cc:cc:cc:cc:0c')`,
			`INSERT INTO ip_macs(ip,mac) VALUES('`+ip+`','cc:cc:cc:cc:cc:0c')`)
		c := onlyConflict(t, db.Conflicts(), ip)
		if !reflect.DeepEqual(c.MACs, []string{macA, macB}) {
			t.Errorf("MACs = %v, want the two readable [A B]", c.MACs)
		}
		if db.ReadErr() == nil {
			t.Error("ReadErr is nil after an unreadable observation row")
		}
	})
	t.Run("vrrp pairs", func(t *testing.T) {
		db := brOpen(t)
		seed(t, db)
		brExec(t, db, `DROP TABLE vrrp_vips`, `CREATE TABLE vrrp_vips(ip, mac)`,
			`INSERT INTO vrrp_vips VALUES('`+ip+`','`+macA+`'),('`+ip+`','`+macB+`'),('`+ip+`',NULL)`)
		c := onlyConflict(t, db.Conflicts(), ip)
		if !reflect.DeepEqual(c.Expected, []string{macA, macB}) {
			t.Errorf("Expected = %v, want both VRRP nodes [A B] from the readable pairs", c.Expected)
		}
		if db.ReadErr() == nil {
			t.Error("ReadErr is nil after an unreadable VRRP row")
		}
	})
	t.Run("infrastructure facts", func(t *testing.T) {
		db := brOpen(t)
		// Sightings further apart than reassignGap: without the readable
		// gateway row this would be an IP reused over time (Sequential).
		noErr(t, db.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: macA, Timestamp: ctBase}))
		noErr(t, db.SaveObservation(model.Event{Protocol: model.ProtoARP, SrcIP: ip, SrcMAC: macB,
			Timestamp: ctBase.Add(reassignGap + time.Minute)}))
		brExec(t, db, `DROP TABLE net_facts`, `CREATE TABLE net_facts(kind, value)`,
			`INSERT INTO net_facts VALUES('gateway','`+ip+`'),('dns',NULL)`)
		c := onlyConflict(t, db.Conflicts(), ip)
		if c.Sequential {
			t.Errorf("conflict on the gateway %s marked Sequential", ip)
		}
		if db.ReadErr() == nil {
			t.Error("ReadErr is nil after an unreadable fact row")
		}
	})
}

// TestSQLiteMissingTableFailsWrite: a statement that fails is returned by its
// write method, ends the batch at once, and leaves the store usable (a missing
// table only undoes the statement).
func TestSQLiteMissingTableFailsWrite(t *testing.T) {
	vrrp := model.Event{Protocol: model.ProtoVRRP, SrcMAC: "00:11:22:33:44:55", Routers: []string{"10.0.0.1"}}
	cases := []struct {
		name  string
		drop  string
		setup func(t *testing.T, db *SQLite) // runs before the table is dropped
		write func(db *SQLite) error
	}{
		{"observation", "observations", nil, func(db *SQLite) error { return db.SaveObservation(model.Event{Protocol: model.ProtoARP}) }},
		{"VRRP pair", "vrrp_vips", nil, func(db *SQLite) error { return db.SaveObservation(vrrp) }},
		{"hostname", "hostnames", nil, func(db *SQLite) error { return db.AddHostname(1, "a.local") }},
		{"service", "services", nil, func(db *SQLite) error { return db.AddService(1, model.ProtoMDNS, "afp") }},
		{"OS guess", "os_guesses", nil, func(db *SQLite) error { return db.AddOSGuess(1, "Windows", 0.9, "dhcp") }},
		{"wanted name", "wanted_names", nil, func(db *SQLite) error { return db.AddWantedName("10.0.0.7", "WPAD") }},
		{"wanted IP", "wanted_ips", nil, func(db *SQLite) error { return db.AddWantedIP("10.0.0.9") }},
		{"ARP request", "arp_requests", nil, func(db *SQLite) error {
			return db.AddARPRequest("02:00:00:00:00:01", "10.0.0.1", "10.0.0.2", ctBase)
		}},
		{"net fact", "net_facts", nil, func(db *SQLite) error { return db.AddNetFact("dns", "10.0.0.2") }},
		{"new host", "hosts", nil, func(db *SQLite) error {
			_, err := db.UpsertHost("10.0.0.1", "aa:aa:aa:aa:aa:01", "eth0", ctBase)
			return err
		}},
		{"new host address", "host_ips", nil, func(db *SQLite) error {
			_, err := db.UpsertHost("10.0.0.1", "aa:aa:aa:aa:aa:01", "eth0", ctBase)
			return err
		}},
		{"known host new address", "host_ips", func(t *testing.T, db *SQLite) {
			_, err := db.UpsertHost("10.0.0.1", "aa:aa:aa:aa:aa:01", "eth0", ctBase)
			noErr(t, err)
		}, func(db *SQLite) error {
			_, err := db.UpsertHost("10.0.0.2", "aa:aa:aa:aa:aa:01", "eth0", ctBase)
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := brOpen(t)
			if c.setup != nil {
				c.setup(t, db)
			}
			brExec(t, db, `DROP TABLE `+c.drop)
			if err := c.write(db); err == nil {
				t.Fatalf("write with %s missing succeeded, want an error", c.drop)
			}
			// The failed statement ended the batch; the store still works (the
			// probe uses a table the case did not drop).
			if c.drop == "wanted_ips" {
				noErr(t, db.AddNetFact("dns", "10.9.9.9"))
				if got := db.NetFacts(); !reflect.DeepEqual(got, []NetFact{{Kind: "dns", Value: "10.9.9.9"}}) {
					t.Errorf("NetFacts = %v, want the later write", got)
				}
				return
			}
			noErr(t, db.AddWantedIP("10.9.9.9"))
			if got := db.WantedIPs(); !reflect.DeepEqual(got, []string{"10.9.9.9"}) {
				t.Errorf("WantedIPs = %v, want [10.9.9.9]", got)
			}
		})
	}
}

// TestSQLiteUpsertHostRefusedStatements: UpsertHost returns the error of a
// refused UPDATE or INSERT, and (0, error) when the existing row cannot be
// read, rather than a stale or invented id.
func TestSQLiteUpsertHostRefusedStatements(t *testing.T) {
	const mac = "aa:aa:aa:aa:aa:01"
	t.Run("update refused", func(t *testing.T) {
		db := brOpen(t)
		_, err := db.UpsertHost("10.0.0.1", mac, "eth0", ctBase)
		noErr(t, err)
		brExec(t, db, `CREATE TRIGGER no_upd BEFORE UPDATE ON hosts BEGIN SELECT RAISE(ABORT,'refused'); END`)
		if _, err := db.UpsertHost("10.0.0.1", mac, "eth0", ctBase.Add(time.Hour)); err == nil {
			t.Error("UpsertHost with a refused UPDATE succeeded, want an error")
		}
	})
	t.Run("insert refused", func(t *testing.T) {
		db := brOpen(t)
		brExec(t, db, `CREATE TRIGGER no_ins BEFORE INSERT ON hosts BEGIN SELECT RAISE(ABORT,'refused'); END`)
		if id, err := db.UpsertHost("10.0.0.1", mac, "eth0", ctBase); err == nil || id != 0 {
			t.Errorf("UpsertHost with a refused INSERT = (%d, %v), want (0, error)", id, err)
		}
		if h := db.Hosts(); len(h) != 0 {
			t.Errorf("Hosts = %+v, want none", h)
		}
	})
	t.Run("unreadable row", func(t *testing.T) {
		db := brOpen(t)
		brExec(t, db, `INSERT INTO hosts(id,ip,mac,iface,first_seen,last_seen) VALUES(7,NULL,'`+mac+`','eth0','x','x')`)
		if id, err := db.UpsertHost("10.0.0.1", mac, "eth0", ctBase); err == nil || id != 0 {
			t.Errorf("UpsertHost on a row with a NULL ip = (%d, %v), want (0, error)", id, err)
		}
	})
}

// TestSQLiteDropNeverFailsCaller: when the UPSERT into the truncated table
// fails, a refused element is still not an error for the caller (it would stop
// the capture): the drop is kept in memory and Truncated adds it, the rest of
// that observation's VRRP pairs are not written after the failed drop, and
// each of them is still counted, as the in-memory store counts them.
func TestSQLiteDropNeverFailsCaller(t *testing.T) {
	db := brOpen(t)
	brExec(t, db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < `+strconv.Itoa(MaxFactsPerKind)+`)
		INSERT INTO vrrp_vips SELECT '10.1.'||(i/256)||'.'||(i%256), '00:11:22:33:44:55' FROM n`,
		`DROP TABLE truncated`)
	db.nvrrp = MaxFactsPerKind // seeded at open; the rows above bypass it
	err := db.SaveObservation(model.Event{
		Protocol: model.ProtoVRRP, SrcMAC: "00:11:22:33:44:66", Timestamp: ctBase,
		Routers: []string{"10.2.0.1", "10.2.0.2", "10.2.0.3"},
	})
	if err != nil {
		t.Fatalf("SaveObservation at the VRRP cap with the truncated table gone = %v, want nil", err)
	}
	if n := db.Truncated()[truncVRRPPairs]; n != 3 {
		t.Errorf("Truncated[%s] = %d, want 3 (every refused pair, as Memory counts)", truncVRRPPairs, n)
	}
	var rows int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM vrrp_vips`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != MaxFactsPerKind {
		t.Errorf("vrrp_vips holds %d rows, want the cap %d", rows, MaxFactsPerKind)
	}
	if db.ReadErr() == nil {
		t.Error("ReadErr is nil though the truncated table could not be read")
	}
}

// TestOpenSQLiteSchemaConflictRefused: a file whose objects clash with the
// schema's (here a table named like one of its indexes) is an error from
// OpenSQLite, not a half-opened store.
func TestOpenSQLiteSchemaConflictRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clash.db")
	createLegacyDB(t, path, `CREATE TABLE observations_ip_mac(x)`)
	db, err := OpenSQLite(path)
	if err == nil {
		db.Close()
		t.Fatal("OpenSQLite on a file whose table clashes with a schema index succeeded, want an error")
	}
	if db != nil {
		t.Errorf("OpenSQLite returned a non-nil store alongside error %v", err)
	}
}

// TestLegacySchemaProblemUniqueKeyShape: only a non-partial UNIQUE index over
// exactly the required columns satisfies a schemaRequirement; a different
// column, a wider key or a partial index does not.
func TestLegacySchemaProblemUniqueKeyShape(t *testing.T) {
	cases := []struct {
		name, ddl string
		want      string // substring of the problem, "" when accepted
	}{
		{"exact key, other order", `CREATE TABLE wanted_names(querier, name, UNIQUE(name, querier))`, ""},
		{"other column", `CREATE TABLE wanted_names(querier, name, x, UNIQUE(querier, x))`, "lacks UNIQUE(querier,name)"},
		{"wider key", `CREATE TABLE wanted_names(querier, name, x, UNIQUE(querier, name, x))`, "lacks UNIQUE(querier,name)"},
		{"partial index", `CREATE TABLE wanted_names(querier, name); CREATE UNIQUE INDEX p ON wanted_names(querier, name) WHERE name != ''`, "lacks UNIQUE(querier,name)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1)
			if _, err := db.Exec(c.ddl); err != nil {
				t.Fatal(err)
			}
			got, err := legacySchemaProblem(db)
			noErr(t, err)
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Errorf("legacySchemaProblem = %q, want %q", got, c.want)
			}
		})
	}
}
