package sensor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestAuditLogEndsBrokenLine: a record cut short by a full disk or a power
// loss must not swallow the next session's session_start. Opening the log ends
// the broken line and changes nothing else: what was there stays byte for
// byte, and a new, empty or complete file gains no blank line.
func TestAuditLogEndsBrokenLine(t *testing.T) {
	const whole = `{"event":"session_stop","ts":"2026-01-02T03:04:05Z"}` + "\n"
	const cut = `{"event":"session_st`
	for _, c := range []struct {
		name, before, after string
		missing             bool
	}{
		{name: "new file", missing: true},
		{name: "empty file"},
		{name: "complete file", before: whole, after: whole},
		{name: "cut record", before: whole + cut, after: whole + cut + "\n"},
		{name: "only a cut record", before: cut, after: cut + "\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			if !c.missing {
				if err := os.WriteFile(path, []byte(c.before), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			a, err := NewAuditLog(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.SessionStart(loadTestROE(t)); err != nil {
				t.Fatal(err)
			}
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			rest, ok := strings.CutPrefix(string(b), c.after)
			if !ok || !strings.HasPrefix(rest, "{") || strings.Count(rest, "\n") != 1 || !strings.Contains(rest, `"event":"session_start"`) {
				t.Errorf("log = %q, want %q and then one session_start line", b, c.after)
			}
		})
	}
}

// TestAuditLogTwoOpeners: two processes opening a log with a cut record at once
// may both end the line. That can leave an empty line, never a glued record.
func TestAuditLogTwoOpeners(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(`{"event":"session_st`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := loadTestROE(t)
	const openers = 8
	var wg sync.WaitGroup
	for i := 0; i < openers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := NewAuditLog(path)
			if err != nil {
				t.Error(err)
				return
			}
			defer a.Close()
			if err := a.SessionStart(r); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	whole := 0
	for _, l := range strings.Split(string(b), "\n")[1:] {
		if strings.HasPrefix(l, "{") && strings.HasSuffix(l, "}") && strings.Count(l, "session_start") == 1 {
			whole++
		} else if l != "" {
			t.Errorf("glued line: %q", l)
		}
	}
	if whole != openers {
		t.Errorf("%d whole session_start lines, want %d:\n%s", whole, openers, b)
	}
}

// badWriter is an audit file whose writes fail.
type badWriter struct {
	err    error
	closed bool
}

func (b *badWriter) Write([]byte) (int, error) { return 0, b.err }
func (b *badWriter) Close() error              { b.closed = true; return nil }

// TestAuditLogRefusedWhenLineCannotEnd: if the broken line cannot be ended the
// log does not open, so no session starts on it, and the file is closed.
func TestAuditLogRefusedWhenLineCannotEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(`{"event":`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, werr := range map[string]error{"write error": errors.New("disk full"), "short write": nil} {
		w := &badWriter{err: werr}
		if a, err := openAuditLog(w, path); err == nil || a != nil || !w.closed {
			t.Errorf("%s: log = %v, err = %v, closed = %v", name, a, err, w.closed)
		}
	}
}
