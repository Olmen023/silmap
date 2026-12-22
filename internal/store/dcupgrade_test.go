package store

import (
	"testing"
	"time"
)

// TestDCUpgrade guarantees the host role does not depend on capture order for
// a domain controller: "dc" upgrades only server/workstation (never
// network-device or phone) and is never downgraded; other roles stay
// first-wins. Both backends must agree.
func TestDCUpgrade(t *testing.T) {
	cases := []struct {
		name  string
		roles []string
		want  string
	}{
		{"workstation then server", []string{"workstation", "server"}, "workstation"},
		{"network-device then dc", []string{"network-device", "dc"}, "network-device"},
		{"server, workstation, dc, server", []string{"server", "workstation", "dc", "server"}, "dc"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, s Store) {
				id, err := s.UpsertHost("10.0.0.7", "aa:bb:cc:00:00:07", "eth0", time.Now())
				noErr(t, err)
				for _, r := range c.roles {
					noErr(t, s.AddDomainRel(id, "", r))
				}
				if got := s.Hosts()[0].Role; got != c.want {
					t.Errorf("roles %v: role = %q, want %q", c.roles, got, c.want)
				}
			})
		})
	}
}
