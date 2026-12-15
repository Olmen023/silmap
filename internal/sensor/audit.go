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

// Close closes the underlying file. It takes the lock, so a record being
// written concurrently is finished first rather than cut off.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Close()
}

func (a *AuditLog) write(rec map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec["ts"] = time.Now().UTC().Format(time.RFC3339)
	if b, err := json.Marshal(rec); err == nil {
		_, _ = a.f.Write(append(b, '\n'))
	}
}

// SessionStart records the opening of a capture session together with the full
// authorization context it ran under: not just the engagement and interfaces
// but the in-scope networks, the time-box and the expiry. The audit trail is
// the engagement's cover, so it must answer "which networks was this capture
// authorized for, and for how long?" without reference to an external file that
// may have changed since.
func (a *AuditLog) SessionStart(r *roe.ROE) {
	rec := map[string]any{
		"event":               "session_start",
		"engagement":          r.Engagement,
		"operator":            r.Operator,
		"interfaces":          r.Interfaces,
		"in_scope_cidrs":      r.InScopeCIDRs,
		"max_capture_minutes": r.MaxCaptureMinutes,
	}
	if !r.ExpiresAt.IsZero() {
		rec["expires_at"] = r.ExpiresAt.UTC().Format(time.RFC3339)
	}
	a.write(rec)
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

// SessionStop records the close of a capture session with its counters and why
// it ended: "deadline" (the ROE time-box or expiry elapsed), "interrupted" (the
// operator stopped it), "source_exhausted" (the pcap/live source ended) or
// "source_error" (the source failed: an adapter unplugged, a missing,
// truncated or unreadable pcap, or a non-Ethernet link type). The reason is
// evidence in its own right — it shows a capture closed within the
// authorized window rather than being cut off unexpectedly.
func (a *AuditLog) SessionStop(frames, dropped, events uint64, reason string) {
	a.write(map[string]any{
		"event":   "session_stop",
		"frames":  frames,
		"dropped": dropped,
		"events":  events,
		"reason":  reason,
	})
}
