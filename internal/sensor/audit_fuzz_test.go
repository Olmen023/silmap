package sensor

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"silmap/internal/roe"
)

// auditWant mirrors what encoding/json does to a string: every invalid UTF-8
// byte becomes U+FFFD. That is the documented sanitisation of the audit log;
// anything else that differs from the input is a bug.
func auditWant(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		b.WriteRune(r)
	}
	return b.String()
}

func auditWantList(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = auditWant(s)
	}
	return out
}

// auditRecords splits the raw file on '\n' only and decodes each line as one
// JSON object (numbers kept exact with UseNumber).
func auditRecords(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		t.Fatalf("audit file does not end in a newline")
	}
	var recs []map[string]any
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		if len(raw) == 0 {
			break
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("line is not one JSON object: %v (%q)", err, line)
		}
		if _, err := dec.Token(); err != io.EOF {
			t.Fatalf("line holds more than one JSON value: %q", line)
		}
		recs = append(recs, m)
	}
	return recs
}

func auditKeys(t *testing.T, rec map[string]any, want ...string) {
	t.Helper()
	got := make([]string, 0, len(rec))
	for k := range rec {
		got = append(got, k)
	}
	if len(got) != len(want)+1 { // +ts
		t.Fatalf("record %v has keys %v, want %v + ts", rec["event"], got, want)
	}
	for _, k := range append([]string{"ts"}, want...) {
		if _, ok := rec[k]; !ok {
			t.Fatalf("record %v lacks key %q: %v", rec["event"], k, rec)
		}
	}
	ts, _ := rec["ts"].(string)
	if _, err := time.Parse(time.RFC3339, ts); err != nil {
		t.Fatalf("bad ts %q: %v", ts, err)
	}
}

func auditNum(t *testing.T, rec map[string]any, k string, want uint64) {
	t.Helper()
	n, ok := rec[k].(json.Number)
	if !ok || n.String() != strconv.FormatUint(want, 10) {
		t.Fatalf("%v.%s = %v, want %d", rec["event"], k, rec[k], want)
	}
}

// FuzzAuditLog drives every AuditLog record method with hostile strings and
// counters and checks, from the bytes on disk: one JSON object per line, no
// forged or merged records, exact field round-trip (modulo U+FFFD for invalid
// UTF-8), call order, and append-only behaviour across a reopen.
func FuzzAuditLog(f *testing.F) {
	// Past bufio.Scanner's default 64 KiB token, the limit around a reader
	// of the log; audit.go itself has no size threshold.
	long := strings.Repeat("A", 64<<10+1)
	f.Add("ACME", "analyst", "eth0", "deadline", uint64(1), uint64(2), uint64(3), 4, 5, 30, false)
	f.Add("a\nb", "c\rd", "e\r\nf", "g\n{\"event\":\"forged\"}", uint64(0), uint64(0), uint64(0), 0, 0, 1, false)
	f.Add("x y", "x y", "\u0085", "  ", uint64(1<<63), uint64(1<<64-1), uint64(1<<53+1), -1, -1, 1, true)
	f.Add("bad\xff\xfe", "\xc3\x28", "\xed\xa0\x80", "\xf0\x28\x8c\x28", uint64(1), uint64(1), uint64(1), 1, 1, 1, true)
	f.Add("q\"uote\\", "'`", "\"}\n{\"event\":\"session_stop\"", "\\\"", uint64(1), uint64(2), uint64(3), 1, 2, 3, false)
	f.Add("", "n\x00ul", "", long, uint64(9), uint64(9), uint64(9), 1<<30, -(1 << 30), 1<<30, true)

	f.Fuzz(func(t *testing.T, eng, op, iface, reason string, frames, dropped, events uint64, targets, sent, mins int, direct bool) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.jsonl")
		expires := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)

		var r *roe.ROE
		// roe.Load is the real entry point, but it rejects empty fields and
		// non-positive time-boxes; build the struct directly otherwise (the
		// exported fields are all SessionStart reads).
		if !direct && eng != "" && op != "" && iface != "" && mins > 0 && mins < 1<<20 &&
			utf8.ValidString(eng) && utf8.ValidString(op) && utf8.ValidString(iface) {
			doc, err := json.Marshal(map[string]any{
				"engagement": eng, "operator": op, "interfaces": []string{iface},
				"in_scope_cidrs": []string{"10.0.0.0/24"}, "max_capture_minutes": mins,
				"expires_at": expires.Format(time.RFC3339), "ipv6_link_local": mins%2 == 0,
			})
			if err != nil {
				t.Fatal(err)
			}
			rp := filepath.Join(dir, "roe.json")
			if err := os.WriteFile(rp, doc, 0o600); err != nil {
				t.Fatal(err)
			}
			if r, err = roe.Load(rp); err != nil {
				t.Fatalf("roe.Load: %v", err)
			}
		} else {
			r = &roe.ROE{
				Engagement: eng, Operator: op, Interfaces: []string{iface, op},
				InScopeCIDRs: []string{eng, iface}, MaxCaptureMinutes: mins, ExpiresAt: expires,
				IPv6LinkLocal: mins%2 == 0,
			}
		}

		a, err := NewAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		a.SessionStart(r)
		a.SweepStart(eng, targets)
		a.SweepStop(sent)
		a.SessionStop(frames, dropped, events, reason)
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		first, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		// Reopen: earlier bytes must survive and new records append after them.
		a2, err := NewAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		a2.SessionStart(r)
		a2.SessionStop(frames, dropped, events, reason)
		if err := a2.Close(); err != nil {
			t.Fatal(err)
		}
		all, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(all, first) {
			t.Fatalf("reopen did not preserve earlier audit bytes")
		}

		recs := auditRecords(t, all)
		if n := bytes.Count(all, []byte("\n")); n != 6 || len(recs) != 6 {
			t.Fatalf("got %d newlines / %d records, want exactly 6", n, len(recs))
		}
		events6 := []string{"session_start", "active_sweep_start", "active_sweep_stop", "session_stop", "session_start", "session_stop"}
		for i, want := range events6 {
			if recs[i]["event"] != want {
				t.Fatalf("record %d event = %v, want %s (order/forgery)", i, recs[i]["event"], want)
			}
		}
		for _, i := range []int{0, 4} {
			s := recs[i]
			auditKeys(t, s, "event", "engagement", "operator", "interfaces", "in_scope_cidrs", "max_capture_minutes", "expires_at", "ipv6_link_local")
			if s["ipv6_link_local"] != r.IPv6LinkLocal {
				t.Fatalf("ipv6_link_local = %v, want %v", s["ipv6_link_local"], r.IPv6LinkLocal)
			}
			if s["engagement"] != auditWant(r.Engagement) || s["operator"] != auditWant(r.Operator) {
				t.Fatalf("session_start strings changed: %v", s)
			}
			if !reflect.DeepEqual(s["interfaces"], auditWantList(r.Interfaces)) ||
				!reflect.DeepEqual(s["in_scope_cidrs"], auditWantList(r.InScopeCIDRs)) {
				t.Fatalf("session_start lists changed: %v", s)
			}
			if n, ok := s["max_capture_minutes"].(json.Number); !ok || n.String() != strconv.Itoa(r.MaxCaptureMinutes) {
				t.Fatalf("max_capture_minutes = %v, want %d", s["max_capture_minutes"], r.MaxCaptureMinutes)
			}
			if s["expires_at"] != "2099-01-02T03:04:05Z" {
				t.Fatalf("expires_at = %v", s["expires_at"])
			}
		}
		auditKeys(t, recs[1], "event", "engagement", "targets")
		if recs[1]["engagement"] != auditWant(eng) {
			t.Fatalf("sweep_start engagement changed: %v", recs[1])
		}
		if n, ok := recs[1]["targets"].(json.Number); !ok || n.String() != strconv.Itoa(targets) {
			t.Fatalf("targets = %v, want %d", recs[1]["targets"], targets)
		}
		auditKeys(t, recs[2], "event", "sent")
		if n, ok := recs[2]["sent"].(json.Number); !ok || n.String() != strconv.Itoa(sent) {
			t.Fatalf("sent = %v, want %d", recs[2]["sent"], sent)
		}
		for _, i := range []int{3, 5} {
			s := recs[i]
			auditKeys(t, s, "event", "frames", "dropped", "events", "reason")
			auditNum(t, s, "frames", frames)
			auditNum(t, s, "dropped", dropped)
			auditNum(t, s, "events", events)
			if s["reason"] != auditWant(reason) {
				t.Fatalf("reason changed: %q vs %q", s["reason"], auditWant(reason))
			}
		}
	})
}
