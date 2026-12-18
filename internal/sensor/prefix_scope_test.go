package sensor

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"silmap/internal/model"
	"silmap/internal/roe"
)

// prefixParser emits one event from an in-scope sender advertising a fixed
// list of IPv6 prefixes.
type prefixParser struct{ prefixes []string }

func (prefixParser) Protocol() model.Protocol { return "test" }
func (p prefixParser) Parse(f Frame) (*model.Event, bool) {
	return &model.Event{Protocol: "test", Iface: f.Iface, SrcMAC: "02:00:00:00:00:01", Summary: "ra", Prefixes: p.prefixes}, true
}

func loadROEWithCIDRs(t testing.TB, cidrs string) *roe.ROE {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roe.json")
	content := `{"engagement":"T","operator":"t","interfaces":["eth0"],` +
		`"in_scope_cidrs":` + cidrs + `,"max_capture_minutes":30,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// runPrefixParser drives one frame through a sensor with the parser and
// returns the single event and the per-field removal counts.
func runPrefixParser(t *testing.T, r *roe.ROE, prefixes []string) (model.Event, map[string]uint64) {
	t.Helper()
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	s := New(r, newFakeSource(Frame{Iface: "eth0"}), audit, prefixParser{prefixes: prefixes})
	go s.Run(context.Background())
	var got []model.Event
	for e := range s.Events() {
		got = append(got, e)
	}
	if len(got) != 1 {
		t.Fatalf("events = %+v, want the one event kept (only the sender's own address drops it)", got)
	}
	return got[0], s.Stats().OutOfScope
}

// TestSensorScopesPrefixes: an advertised IPv6 prefix stays only when it lies
// wholly inside the ROE scope; an out-of-scope one, a supernet whose base
// address is in scope, and one that does not parse are removed and counted,
// and the event itself survives.
func TestSensorScopesPrefixes(t *testing.T) {
	cases := []struct {
		name     string
		cidrs    string
		prefixes []string
		want     []string
		removed  uint64
	}{
		{"IPv4 scope", `["10.0.0.0/24"]`, []string{"10.0.0.0/25", "2001:db8:9::/64", "garbage"}, []string{"10.0.0.0/25"}, 2},
		{"IPv6 scope", `["10.0.0.0/24","2001:db8:1::/48"]`,
			[]string{"2001:db8:1::/64", "2001:db8:1:5::/64", "2001:db8::/32", "2001:db8:2::/64"},
			[]string{"2001:db8:1::/64", "2001:db8:1:5::/64"}, 2},
		{"supernet with its base in scope", `["2001:db8::/48"]`,
			[]string{"2001:db8::/32", "2001:db8::/48", "2001:db8:0:1::/64", "2001:db8:1::/48"},
			[]string{"2001:db8::/48", "2001:db8:0:1::/64"}, 2},
		{"nothing to remove", `["2001:db8:1::/48"]`, []string{"2001:db8:1::/64"}, []string{"2001:db8:1::/64"}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, removed := runPrefixParser(t, loadROEWithCIDRs(t, c.cidrs), c.prefixes)
			if !reflect.DeepEqual(ev.Prefixes, c.want) {
				t.Errorf("Prefixes = %v, want %v", ev.Prefixes, c.want)
			}
			if removed["prefix"] != c.removed {
				t.Errorf("OutOfScope[prefix] = %d, want %d (all: %v)", removed["prefix"], c.removed, removed)
			}
			// The summary is not touched by the prefix filter: it must not be
			// able to carry a count of what was removed (the NDP parser writes
			// none).
			if ev.Summary != "ra" {
				t.Errorf("Summary = %q, want it unchanged", ev.Summary)
			}
		})
	}
}
