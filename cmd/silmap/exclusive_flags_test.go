package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckExclusiveFlags: -list-ifaces stands alone, positional arguments are
// rejected, and any other flag combination passes.
func TestCheckExclusiveFlags(t *testing.T) {
	for _, tc := range []struct {
		name    string
		set     []string
		args    []string
		list    bool   // -list-ifaces' value
		wantErr string // substring; empty means no error
	}{
		{"nothing", nil, nil, false, ""},
		{"list-ifaces alone", []string{"list-ifaces"}, nil, true, ""},
		{"list-ifaces with others", []string{"roe", "list-ifaces", "live"}, nil, true,
			"-list-ifaces cannot be combined with -live, -roe"},
		{"list-ifaces=false with others", []string{"list-ifaces", "pcap"}, nil, false, ""},
		{"capture flags", []string{"roe", "pcap", "format", "o"}, nil, false, ""},
		{"stray arguments", []string{"pcap"}, []string{"extra", ""}, false,
			`unexpected argument(s): ["extra" ""]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkExclusiveFlags(tc.set, tc.args, tc.list)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("got %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestMainRejectsExclusiveFlags: main applies the check before touching the
// disk — with an absent ROE, a combined -list-ifaces is a usage error (exit 2),
// not a ROE load failure (exit 1).
func TestMainRejectsExclusiveFlags(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "absent.json")
	_, serr, code := runMain(t, "-list-ifaces", "-roe", absent)
	if code != 2 || !strings.Contains(serr, "-list-ifaces cannot be combined with -roe") {
		t.Errorf("code=%d stderr=%q, want exit 2 and the combination error", code, serr)
	}
}
