package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket/layers"

	"silmap/internal/store"
)

const (
	capVictimMAC = "02:00:00:00:00:30"
	capVictimIP  = "10.0.0.30"
)

// forgedNAFrames are n Neighbor Advertisements with the victim's MAC, each for
// its own link-local address (Override set, no target link-layer option, hop
// limit 255): what anyone on the segment can send.
func forgedNAFrames(t *testing.T, n int) [][]byte {
	t.Helper()
	var out [][]byte
	for i := 1; i <= n; i++ {
		target := net.ParseIP(fmt.Sprintf("fe80::%x", 0x100+i))
		na := append([]byte{136, 0, 0, 0, 0x20, 0, 0, 0}, target.To16()...)
		out = append(out, ipv6Frame(t, capVictimMAC, target.String(), layers.IPProtocolICMPv6, 255, na))
	}
	return out
}

// victimFrame is the victim's own DHCP ack: its real address and its hostname.
func victimFrame(t *testing.T) []byte {
	ip := net.ParseIP
	return leakDHCPAck(t, capVictimMAC, ip(capVictimIP).To4(), "ws30",
		[]net.IP{ip("10.0.0.1").To4()}, []net.IP{ip("10.0.0.2").To4()}, ip("10.0.0.1").To4())
}

type capReport struct {
	Hosts []struct {
		IP        string   `json:"ip"`
		IPs       []string `json:"ips"`
		MAC       string   `json:"mac"`
		Hostnames []string `json:"hostnames"`
	} `json:"hosts"`
	Truncated map[string]int `json:"truncated"`
	Removed   map[string]int `json:"out_of_scope_removed"`
}

func runCapReport(t *testing.T, roe, pcap, db string) capReport {
	t.Helper()
	outFile := filepath.Join(t.TempDir(), "out.json")
	o := options{roePath: roe, pcapPath: pcap, iface: "eth0", format: "json", outFile: outFile, outDir: t.TempDir(), dbPath: db}
	if err := run(o); err != nil {
		t.Fatalf("run: %v", err)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var rep capReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b)
	}
	return rep
}

// TestForgedNeighborAdvertisementsDoNotEraseVictim: an attacker on the segment
// sends 70 Neighbor Advertisements with the victim's MAC and as many link-local
// addresses. The victim must stay in the report, however the frames and the
// victim's own traffic are ordered, with only the addresses the store kept and
// the refusals counted; the forged addresses and the victim's own are in scope,
// so nothing is out of scope. Memory and a new SQLite database.
func TestForgedNeighborAdvertisementsDoNotEraseVictim(t *testing.T) {
	const forged = 70
	roe := writeROEContent(t, `{"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],`+
		`"in_scope_cidrs":["10.0.0.0/24"],"ipv6_link_local":true,"max_capture_minutes":30,`+
		`"expires_at":"2099-12-31T23:59:59Z"}`)
	cases := []struct {
		name         string
		victimFirst  bool
		wantHostname bool
		wantIPs      int
		wantRefused  int
	}{
		// The victim's address and name are in before the flood: both stay, and
		// the flood fills the 63 slots left.
		{"victim first", true, true, store.MaxPerHost, forged - (store.MaxPerHost - 1)},
		// The flood fills the list first: the victim's own address is refused and
		// with it the name that came along, but the host is still reported.
		{"flood first", false, false, store.MaxPerHost, forged - store.MaxPerHost + 1},
	}
	for _, c := range cases {
		backend := "memory"
		if !c.victimFirst {
			backend = "sqlite"
		}
		{
			t.Run(c.name+"/"+backend, func(t *testing.T) {
				frames := forgedNAFrames(t, forged)
				if c.victimFirst {
					frames = append([][]byte{victimFrame(t)}, frames...)
				} else {
					frames = append(frames, victimFrame(t))
				}
				db := ""
				if backend == "sqlite" {
					db = filepath.Join(t.TempDir(), "engagement.sqlite")
				}
				rep := runCapReport(t, roe, writeFramePcap(t, frames...), db)
				var found bool
				for _, h := range rep.Hosts {
					if h.MAC != capVictimMAC {
						continue
					}
					found = true
					if len(h.IPs) != c.wantIPs {
						t.Errorf("victim has %d addresses, want %d", len(h.IPs), c.wantIPs)
					}
					if hasName := len(h.Hostnames) == 1 && h.Hostnames[0] == "ws30"; hasName != c.wantHostname {
						t.Errorf("victim hostnames = %v, want ws30: %v", h.Hostnames, c.wantHostname)
					}
				}
				if !found {
					t.Fatalf("the victim is not in the report: %+v (removed %v)", rep.Hosts, rep.Removed)
				}
				if rep.Removed["host"] != 0 {
					t.Errorf("a host was removed from the report: %v", rep.Removed)
				}
				if got := rep.Truncated["host-ips"]; got != c.wantRefused {
					t.Errorf("truncated[host-ips] = %d, want %d", got, c.wantRefused)
				}
			})
		}
	}
}

// TestLegacyDatabaseFullHostStillDropped: a database written before the store
// refused a full host's new address whole (hosts but no marker) may hold, in a
// full host, data learnt at an address the cap dropped: the report drops such
// a host, counted. The same database with the marker keeps it.
func TestLegacyDatabaseFullHostStillDropped(t *testing.T) {
	roe := roeFor(t, `"10.0.0.0/24"`)
	db := filepath.Join(t.TempDir(), "legacy.sqlite")
	st, err := store.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	for i := 1; i <= store.MaxPerHost; i++ {
		if id, err = st.UpsertHost(fmt.Sprintf("10.0.0.%d", i), capVictimMAC, "eth0", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddHostname(id, "busy"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// A new database keeps the full host.
	if rep := runCapReport(t, roe, "", db); len(rep.Hosts) != 1 || rep.Removed["host"] != 0 || len(rep.Hosts[0].IPs) != store.MaxPerHost {
		t.Errorf("new database: hosts %+v, removed %v; want the full host kept", rep.Hosts, rep.Removed)
	}

	// Remove the marker: now the file is as an earlier version left it.
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP TABLE meta`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	if rep := runCapReport(t, roe, "", db); len(rep.Hosts) != 0 || rep.Removed["host"] != 1 {
		t.Errorf("legacy database: hosts %+v, removed %v; want the full host dropped and counted", rep.Hosts, rep.Removed)
	}
}
