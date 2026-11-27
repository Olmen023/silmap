package sensor

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"silmap/internal/roe"
)

// readAuditLines parses every JSONL record in the audit file at path.
func readAuditLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var recs []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("audit line is not valid JSON: %v (%q)", err, sc.Text())
		}
		recs = append(recs, m)
	}
	return recs
}

// TestAuditLogRecords checks the append-only audit trail: every record type is
// written as one parseable JSON object with a timestamp and the right fields.
func TestAuditLogRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	r := &roe.ROE{
		Engagement: "ACME-2026", Operator: "hugo", Interfaces: []string{"eth0"},
		InScopeCIDRs: []string{"10.0.0.0/24"}, MaxCaptureMinutes: 30,
		ExpiresAt: time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC),
	}
	a.SessionStart(r)
	a.SweepStart("ACME-2026", 42)
	a.SweepStop(40)
	a.SessionStop(100, 5, 60, "deadline")
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	recs := readAuditLines(t, path)
	if len(recs) != 4 {
		t.Fatalf("got %d audit records, want 4: %+v", len(recs), recs)
	}
	for i, rec := range recs {
		if _, ok := rec["ts"].(string); !ok {
			t.Errorf("record %d has no string timestamp: %+v", i, rec)
		}
	}
	if recs[0]["event"] != "session_start" || recs[0]["engagement"] != "ACME-2026" || recs[0]["operator"] != "hugo" {
		t.Errorf("session_start = %+v", recs[0])
	}
	// The authorization context must be captured so the trail is self-contained.
	if recs[0]["max_capture_minutes"].(float64) != 30 || recs[0]["expires_at"] != "2099-12-31T23:59:59Z" {
		t.Errorf("session_start missing time-box/expiry: %+v", recs[0])
	}
	cidrs, ok := recs[0]["in_scope_cidrs"].([]any)
	if !ok || len(cidrs) != 1 || cidrs[0] != "10.0.0.0/24" {
		t.Errorf("session_start in_scope_cidrs = %+v, want [10.0.0.0/24]", recs[0]["in_scope_cidrs"])
	}
	if recs[1]["event"] != "active_sweep_start" || recs[1]["targets"].(float64) != 42 {
		t.Errorf("active_sweep_start = %+v", recs[1])
	}
	if recs[2]["event"] != "active_sweep_stop" || recs[2]["sent"].(float64) != 40 {
		t.Errorf("active_sweep_stop = %+v", recs[2])
	}
	if recs[3]["event"] != "session_stop" || recs[3]["frames"].(float64) != 100 ||
		recs[3]["dropped"].(float64) != 5 || recs[3]["events"].(float64) != 60 || recs[3]["reason"] != "deadline" {
		t.Errorf("session_stop = %+v", recs[3])
	}
}

// TestAuditLogAppends confirms reopening the same path appends rather than
// truncating: an engagement's history is never overwritten.
func TestAuditLogAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	a.SessionStop(1, 0, 1, "source_exhausted")
	a.Close()

	b, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	b.SessionStop(2, 0, 2, "source_exhausted")
	b.Close()

	if recs := readAuditLines(t, path); len(recs) != 2 {
		t.Errorf("got %d records after reopen, want 2 (append-only)", len(recs))
	}
}
