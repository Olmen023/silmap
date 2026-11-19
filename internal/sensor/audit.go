package sensor

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"silmap/internal/roe"
)

// AuditLog is an append-only JSONL record of every capture session. It is
// both opsec hygiene and the engagement's legal/academic cover: there is a
// durable record of exactly what was captured, when, and under which ROE.
type AuditLog struct {
	mu sync.Mutex
	f  *os.File
}

// NewAuditLog opens (creating if needed) an append-only audit file.
func NewAuditLog(path string) (*AuditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &AuditLog{f: f}, nil
}

// Close closes the underlying file.
func (a *AuditLog) Close() error { return a.f.Close() }

func (a *AuditLog) write(rec map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec["ts"] = time.Now().UTC().Format(time.RFC3339)
	if b, err := json.Marshal(rec); err == nil {
		_, _ = a.f.Write(append(b, '\n'))
	}
}

// SessionStart records the opening of a capture session.
func (a *AuditLog) SessionStart(r *roe.ROE) {
	a.write(map[string]any{
		"event":      "session_start",
		"engagement": r.Engagement,
		"operator":   r.Operator,
		"interfaces": r.Interfaces,
	})
}

// SweepStart records the start of an active ARP sweep (opt-in) and how many
// in-scope targets it will probe.
func (a *AuditLog) SweepStart(engagement string, targets int) {
	a.write(map[string]any{
		"event":      "active_sweep_start",
		"engagement": engagement,
		"targets":    targets,
	})
}

// SweepStop records the end of an active ARP sweep with the number of probes
// actually sent.
func (a *AuditLog) SweepStop(sent int) {
	a.write(map[string]any{
		"event": "active_sweep_stop",
		"sent":  sent,
	})
}

// SessionStop records the close of a capture session with its counters.
func (a *AuditLog) SessionStop(frames, dropped, events uint64) {
	a.write(map[string]any{
		"event":   "session_stop",
		"frames":  frames,
		"dropped": dropped,
		"events":  events,
	})
}
