package store

import (
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// TestIPv4IsPrimary: a host with any IPv4 address has an IPv4 IP, whatever
// address it was first seen with; the IPv6 ones follow, each group in order of
// arrival, and IPs[0] is IP. A host with no IPv4 keeps its first IPv6. Both
// backends.
func TestIPv4IsPrimary(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		ips     []string
		wantIP  string
		wantIPs []string
	}{
		{"link-local first, then ARP", []string{"fe80::10", "10.0.0.5"}, "10.0.0.5", []string{"10.0.0.5", "fe80::10"}},
		{"IPv6 only keeps the first", []string{"fe80::10", "2001:db8:1::10"}, "fe80::10", []string{"fe80::10", "2001:db8:1::10"}},
		{"second IPv4 does not replace the first", []string{"fe80::10", "10.0.0.5", "2001:db8:1::10", "10.0.0.6"},
			"10.0.0.5", []string{"10.0.0.5", "10.0.0.6", "fe80::10", "2001:db8:1::10"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, s Store) {
				for i, ip := range c.ips {
					_, err := s.UpsertHost(ip, "02:00:00:00:00:10", "eth0", t0.Add(time.Duration(i)*time.Second))
					noErr(t, err)
				}
				hs := s.Hosts()
				if len(hs) != 1 {
					t.Fatalf("hosts = %d, want 1", len(hs))
				}
				if hs[0].IP != c.wantIP || !reflect.DeepEqual(hs[0].IPs, c.wantIPs) {
					t.Errorf("IP %q IPs %v, want %q %v", hs[0].IP, hs[0].IPs, c.wantIP, c.wantIPs)
				}
			})
		})
	}
}

// TestIPv4IsPrimaryCapStillCounts: the per-host cap counts addresses, not which
// of them is primary: a full host of IPv6 addresses refuses an IPv4 one, and
// keeps its IPv6 primary.
func TestIPv4IsPrimaryCapStillCounts(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s Store) {
		t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		for i := 0; i < maxPerHost; i++ {
			_, err := s.UpsertHost("2001:db8:1::"+strconv.FormatInt(int64(i+1), 16), "02:00:00:00:00:11", "eth0", t0)
			noErr(t, err)
		}
		if _, err := s.UpsertHost("10.0.0.5", "02:00:00:00:00:11", "eth0", t0); err == nil {
			t.Fatal("a full host accepted a new address")
		}
		if h := s.Hosts()[0]; h.IP != "2001:db8:1::1" || len(h.IPs) != maxPerHost {
			t.Errorf("IP %q with %d addresses, want 2001:db8:1::1 with %d", h.IP, len(h.IPs), maxPerHost)
		}
	})
}

// TestIPv4IsPrimaryOldDatabase: the primary is worked out when hosts are read,
// so a database written before this rule (the host's first address, an IPv6
// one, in the hosts row) reads with its IPv4 primary, also when the host_ips
// rows are lacking the first address, as a database older than host_ips has.
func TestIPv4IsPrimaryOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := OpenSQLite(path)
	noErr(t, err)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	_, err = s.UpsertHost("fe80::10", "02:00:00:00:00:10", "eth0", t0)
	noErr(t, err)
	_, err = s.UpsertHost("10.0.0.5", "02:00:00:00:00:10", "eth0", t0.Add(time.Second))
	noErr(t, err)
	noErr(t, s.Close())

	s, err = OpenSQLite(path)
	noErr(t, err)
	if h := s.Hosts()[0]; h.IP != "10.0.0.5" || !reflect.DeepEqual(h.IPs, []string{"10.0.0.5", "fe80::10"}) {
		t.Errorf("reopened: IP %q IPs %v", h.IP, h.IPs)
	}
	// The stored row still has the first address, which the lookups use.
	var stored string
	noErr(t, s.db.QueryRow(`SELECT ip FROM hosts`).Scan(&stored))
	if stored != "fe80::10" {
		t.Errorf("stored ip = %q, want the first address unchanged", stored)
	}
	_, err = s.db.Exec(`DELETE FROM host_ips WHERE ip='fe80::10'`)
	noErr(t, err)
	if h := s.Hosts()[0]; h.IP != "10.0.0.5" || !reflect.DeepEqual(h.IPs, []string{"10.0.0.5", "fe80::10"}) {
		t.Errorf("without the first address in host_ips: IP %q IPs %v", h.IP, h.IPs)
	}
	noErr(t, s.Close())
}
