package sensor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"silmap/internal/model"
	"silmap/internal/roe"
)

// ErrAudit is wrapped by the error an AuditLog returns once a write has
// failed, so callers can test for it with errors.Is.
var ErrAudit = errors.New("audit log write failed")

// AuditLog is an append-only JSONL record of every capture session. It is
// both opsec hygiene and the engagement's legal/academic cover: there is a
// durable record of exactly what was captured, when, and under which ROE.
//
// A failed write is sticky: once one record cannot be written (disk full, an
// I/O error), every later write returns the same error without
// touching the writer, and Failed is closed. The sensor and the active sweep
// both watch for that and stop (fail closed) rather than keep capturing or
// probing without a trail.
type AuditLog struct {
	mu     sync.Mutex
	w      io.WriteCloser
	err    error
	failed chan struct{}

	// Set by SetOUIFile; ouiSHA256 is empty when no -oui file was loaded.
	ouiFile, ouiSHA256 string
}

// NewAuditLog opens (creating if needed) an append-only audit file. A last line
// left unfinished is ended first (see endLine); if that fails the log is not
// opened, so no session can start on it.
func NewAuditLog(path string) (*AuditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return openAuditLog(f, path)
}

// openAuditLog ends the unfinished last line of the log at path, open for
// appending as w, and builds the AuditLog. It closes w if that fails.
func openAuditLog(w io.WriteCloser, path string) (*AuditLog, error) {
	if err := endLine(w, path); err != nil {
		w.Close()
		return nil, fmt.Errorf("audit log: %w", err)
	}
	return NewAuditLogWriter(w), nil
}

// endLine ends the last line of the log if a write cut short (a full disk, a
// power loss) left it without its newline: the next session_start would be
// glued to it and unreadable. It only ever appends that newline. If the ending
// cannot be read the newline is written anyway, and two processes may both
// write it: an empty line loses nothing, a glued record does.
func endLine(w io.Writer, path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return nil
	}
	if last, err := lastByte(path, fi.Size()); err == nil && last == '\n' {
		return nil
	}
	n, err := w.Write([]byte{'\n'})
	if err == nil && n != 1 {
		err = io.ErrShortWrite
	}
	return err
}

// lastByte reads the last byte of a file of the given size.
func lastByte(path string, size int64) (byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var b [1]byte
	_, err = f.ReadAt(b[:], size-1)
	return b[0], err
}

// NewAuditLogWriter builds an AuditLog over an existing writer, for tests and
// other sinks that are not plain files.
func NewAuditLogWriter(w io.WriteCloser) *AuditLog {
	return &AuditLog{w: w, failed: make(chan struct{})}
}

// Err returns the sticky first write error, or nil if no write has failed yet.
func (a *AuditLog) Err() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err
}

// Failed is closed when the first write fails, and never before. It lets the
// sensor and the sweep stop as soon as the trail is lost, without polling.
func (a *AuditLog) Failed() <-chan struct{} {
	return a.failed
}

// Close closes the underlying writer. It takes the lock, so a record being
// written concurrently is finished first rather than cut off.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.w.Close()
}

func (a *AuditLog) write(rec map[string]any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	rec["ts"] = time.Now().UTC().Format(time.RFC3339)
	b, err := json.Marshal(rec)
	if err != nil {
		a.fail(err)
		return a.err
	}
	line := append(b, '\n')
	n, err := a.w.Write(line)
	if err != nil {
		a.fail(err)
		return a.err
	}
	if n < len(line) {
		a.fail(io.ErrShortWrite)
		return a.err
	}
	return nil
}

// fail records the first write failure: it stores the wrapped error and closes
// failed. The caller holds the lock.
func (a *AuditLog) fail(cause error) {
	a.err = fmt.Errorf("%w: %w", ErrAudit, cause)
	close(a.failed)
}

// SetOUIFile makes the next SessionStart name the vendor listing (-oui) the
// session runs with: the file's base name and the hex SHA-256 of the bytes
// loaded. The directory is left out, as it can hold a user name; both kinds of
// separator are cut on every OS. The name is untrusted, so it is cleaned like
// any other text (JSON encoding already keeps it inside its own string). Call
// it before SessionStart; without it the record has neither field.
func (a *AuditLog) SetOUIFile(path, sha256 string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ouiFile = model.CleanText(path[strings.LastIndexAny(path, `/\`)+1:])
	a.ouiSHA256 = sha256
}

// SessionStart records the opening of a capture session together with the full
// authorization context it ran under: not just the engagement and interfaces
// but the in-scope networks, the time-box and the expiry. The audit trail is
// the engagement's cover, so it must answer "which networks was this capture
// authorized for, and for how long?" without reference to an external file that
// may have changed since.
func (a *AuditLog) SessionStart(r *roe.ROE) error {
	rec := map[string]any{
		"event":               "session_start",
		"engagement":          r.Engagement,
		"operator":            r.Operator,
		"interfaces":          r.Interfaces,
		"in_scope_cidrs":      r.InScopeCIDRs,
		"max_capture_minutes": r.MaxCaptureMinutes,
		// Always present, true or false: whether IPv6 link-local addresses
		// were authorized.
		"ipv6_link_local": r.IPv6LinkLocal,
	}
	if !r.ExpiresAt.IsZero() {
		rec["expires_at"] = r.ExpiresAt.UTC().Format(time.RFC3339)
	}
	a.mu.Lock()
	if a.ouiSHA256 != "" {
		rec["oui_file"] = a.ouiFile
		rec["oui_sha256"] = a.ouiSHA256
	}
	a.mu.Unlock()
	return a.write(rec)
}

// SweepStart records the start of an active ARP sweep (opt-in) and how many
// in-scope targets it will probe.
func (a *AuditLog) SweepStart(engagement string, targets int) error {
	return a.write(map[string]any{
		"event":      "active_sweep_start",
		"engagement": engagement,
		"targets":    targets,
	})
}

// SweepStop records the end of an active ARP sweep with the number of probes
// actually sent.
func (a *AuditLog) SweepStop(sent int) error {
	return a.write(map[string]any{
		"event": "active_sweep_stop",
		"sent":  sent,
	})
}

// SessionStop records the close of a capture session with its counters and why
// it ended: "deadline" (the ROE time-box or expiry elapsed), "interrupted" (the
// operator stopped it), "source_exhausted" (the pcap/live source ended),
// "source_error" (the source failed: an adapter unplugged, a missing,
// truncated or unreadable pcap, or a non-Ethernet link type) or "store_error"
// (the event consumer failed, e.g. a -db write error, and the capture stopped
// without waiting for the deadline). The reason is
// evidence in its own right — it shows a capture closed within the
// authorized window rather than being cut off unexpectedly.
func (a *AuditLog) SessionStop(frames, dropped, events uint64, reason string) error {
	return a.write(map[string]any{
		"event":   "session_stop",
		"frames":  frames,
		"dropped": dropped,
		"events":  events,
		"reason":  reason,
	})
}
