package sensor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// endedSource is a fake PacketSource whose channel is already closed and whose
// Err() reports no error: a source that simply ran out.
type endedSource struct{ ch chan Frame }

func newEndedSource(frames ...Frame) *endedSource {
	s := &endedSource{ch: make(chan Frame, len(frames))}
	for _, f := range frames {
		s.ch <- f
	}
	close(s.ch)
	return s
}

func (s *endedSource) Frames() <-chan Frame { return s.ch }
func (s *endedSource) Close() error         { return nil }
func (s *endedSource) Err() error           { return nil }

// TestRunSourceErrorReason: a live source whose reader fails after a frame
// ends the run with source_error in the audit (end to end, so it also checks
// that *LiveSource satisfies the Err() interface Run looks for at run time),
// while a source that ends without an error stays source_exhausted.
func TestRunSourceErrorReason(t *testing.T) {
	r := loadTestROE(t)
	for _, tc := range []struct {
		name string
		src  func() PacketSource
		want string
	}{
		{"live read error", func() PacketSource {
			return newLiveSource(&fakeReader{results: []readResult{
				frameResult([]byte("10.0.0.5")), {err: errors.New("boom")},
			}}, "eth0")
		}, "source_error"},
		{"exhausted", func() PacketSource {
			return newEndedSource(Frame{Iface: "eth0", Data: []byte("10.0.0.5")})
		}, "source_exhausted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			audit, err := NewAuditLog(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			defer audit.Close()

			s := New(r, tc.src(), audit, ipParser{})
			if err := s.Run(context.Background()); err != nil {
				t.Fatal(err)
			}

			recs := readAuditLines(t, auditPath)
			stop := recs[len(recs)-1]
			if stop["event"] != "session_stop" || stop["reason"] != tc.want {
				t.Errorf("session_stop = %+v, want reason %q", stop, tc.want)
			}
		})
	}
}

// TestRunTruncatedPcapSourceError: a truncated pcap (one good record, then a
// cut-off record header) ends the replay with a read error, so the audit
// records source_error rather than source_exhausted.
func TestRunTruncatedPcapSourceError(t *testing.T) {
	r := loadTestROE(t)
	path := filepath.Join(t.TempDir(), "trunc.pcap")
	data := join(globalHeader(le, magicMicro, 65535, linkEthernet),
		goodRecord(0x10), goodRecord(0x20)[:8])
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := NewAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	s := New(r, NewPcapFileSource(path, "eth0"), audit, ipParser{})
	if err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	recs := readAuditLines(t, auditPath)
	stop := recs[len(recs)-1]
	if stop["event"] != "session_stop" || stop["reason"] != "source_error" {
		t.Errorf("session_stop = %+v, want reason source_error for a truncated pcap", stop)
	}
}
