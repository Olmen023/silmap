package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"silmap/internal/activescan"
	"silmap/internal/model"
	"silmap/internal/sensor"
	"silmap/internal/store"
)

// liveStub stands in for a live capture: it delivers no frame and ends when the
// test closes ch, with err as its read error.
type liveStub struct {
	ch  chan sensor.Frame
	err error
}

func (s *liveStub) Frames() <-chan sensor.Frame { return s.ch }
func (s *liveStub) Err() error                  { return s.err }
func (s *liveStub) Close() error                { return s.err }

func seamAvailable(t *testing.T) {
	t.Helper()
	old := sweepAvailable
	sweepAvailable = true
	t.Cleanup(func() { sweepAvailable = old })
}

func seamSource(t *testing.T, src sensor.PacketSource) {
	t.Helper()
	old := newSource
	newSource = func(string, string, string, bool) (sensor.PacketSource, error) { return src, nil }
	t.Cleanup(func() { newSource = old })
}

// slowSender counts probes; each send takes d, and onSend sees the count.
type slowSender struct {
	n      atomic.Int64 // sends begun
	sent   atomic.Int64 // sends finished
	d      time.Duration
	onSend func(int64)
	closed atomic.Int32
}

func (s *slowSender) Send([]byte) error {
	time.Sleep(s.d)
	n := s.n.Add(1)
	if s.onSend != nil {
		s.onSend(n)
	}
	s.sent.Add(1)
	return nil
}
func (s *slowSender) Close() error { s.closed.Add(1); return nil }

// readHook runs fn when the report first reads the hosts from the store.
type readHook struct {
	store.Store
	fn func()
}

func (s readHook) Hosts() []model.Host { s.fn(); return s.Store.Hosts() }

// auditEvents returns the event names of the audit log in dir, in order.
func auditEvents(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, auditLogName))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var rec struct{ Event string }
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		names = append(names, rec.Event)
	}
	return strings.Join(names, " ")
}

const sweptSession = "session_start active_sweep_start active_sweep_stop session_stop"

// TestRunActiveARPRefusedWritesNothing: a sweep the interface or the sender
// cannot carry is refused before the audit log and the -db file exist.
func TestRunActiveARPRefusedWritesNothing(t *testing.T) {
	noHandle := errors.New("no handle")
	noIP := errors.New("no IPv4 address")
	for _, tc := range []struct {
		name               string
		lookupErr, openErr error
		mac                net.HardwareAddr
		want               error
		opens              int32
	}{
		{name: "no IPv4", lookupErr: noIP, want: noIP},
		{name: "no MAC", want: activescan.ErrBadSource},
		{name: "sender", openErr: noHandle, mac: net.HardwareAddr{2, 0, 0, 0, 0, 1}, want: noHandle, opens: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := seamSweep(t, &fakeSender{}, tc.openErr)
			localIface = func(string) (net.HardwareAddr, net.IP, error) {
				return tc.mac, net.IPv4(10, 0, 0, 250), tc.lookupErr
			}
			seamAvailable(t)
			seamSource(t, &liveStub{ch: make(chan sensor.Frame)})
			dir := t.TempDir()
			err := run(options{roePath: writeROE(t), live: "eth0", format: "json", activeARP: true,
				outDir: dir, dbPath: filepath.Join(dir, "inv.db")})
			if !errors.Is(err, tc.want) {
				t.Fatalf("run() = %v, want %v", err, tc.want)
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Errorf("refused run left %d file(s), first %q", len(ents), ents[0].Name())
			}
			if n := calls.Load(); n != tc.opens {
				t.Errorf("sender opened %d time(s), want %d", n, tc.opens)
			}
		})
	}
}

// runSwept runs a live session with the sweep over the given sender and source.
func runSwept(t *testing.T, roePath, outDir string, sender activescan.Sender, src sensor.PacketSource) (err error) {
	t.Helper()
	seamSweep(t, &fakeSender{}, nil)
	newSender = func(string) (activescan.Sender, error) { return sender, nil }
	seamAvailable(t)
	seamSource(t, src)
	captureStdout(t, func() {
		captureStderr(t, func() {
			err = run(options{roePath: roePath, live: "eth0", format: "json", activeARP: true,
				activeDelay: time.Millisecond, outDir: outDir})
		})
	})
	return err
}

// TestRunSweepStopsWhenSourceEnds: a capture that ends by itself stops the
// sweep before session_stop, so no probe goes out while the report is built.
func TestRunSweepStopsWhenSourceEnds(t *testing.T) {
	for name, srcErr := range map[string]error{"exhausted": nil, "error": errors.New("interface went down")} {
		t.Run(name, func(t *testing.T) {
			src := &liveStub{ch: make(chan sensor.Frame), err: srcErr}
			sender := &slowSender{d: 5 * time.Millisecond, onSend: func(n int64) {
				if n == 3 {
					close(src.ch)
				}
			}}
			var during int64
			old := openStore
			openStore = func(string) (store.Store, error) {
				return readHook{store.NewMemory(), func() {
					before := sender.n.Load()
					time.Sleep(100 * time.Millisecond)
					during = sender.n.Load() - before
				}}, nil
			}
			t.Cleanup(func() { openStore = old })
			dir := t.TempDir()
			// A source error before any frame fails the run; nil otherwise.
			if err := runSwept(t, writeROE(t), dir, sender, src); !errors.Is(err, srcErr) {
				t.Errorf("run() = %v, want %v", err, srcErr)
			}
			if n := sender.closed.Load(); n != 1 {
				t.Errorf("sender closed %d time(s), want once", n)
			}
			// The failed run writes no report, so only the other one reads the store.
			if srcErr == nil && during != 0 {
				t.Errorf("%d probe(s) sent after the capture ended", during)
			}
			if got := auditEvents(t, dir); got != sweptSession {
				t.Errorf("audit = %q, want %q", got, sweptSession)
			}
		})
	}
}

// stopWatch is an audit log file that reports the session_stop record as it is
// written.
type stopWatch struct {
	*os.File
	onStop func()
}

func (w stopWatch) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"event":"session_stop"`)) {
		w.onStop()
	}
	return w.File.Write(p)
}

// TestRunSweepStopsOnEveryEnding: however the capture is ended from outside the
// source, a probe in flight is finished and the sweep's stop recorded before
// session_stop, and no probe follows it.
func TestRunSweepStopsOnEveryEnding(t *testing.T) {
	storeErr := errors.New("injected store failure")
	for _, ending := range []string{"deadline", "interrupted", "store_error"} {
		t.Run(ending, func(t *testing.T) {
			expires := time.Now().Add(time.Hour)
			if ending == "deadline" {
				expires = time.Now().Add(3 * time.Second)
			}
			roePath := writeROEContent(t, `{"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],`+
				`"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,`+
				`"expires_at":"`+expires.UTC().Format(time.RFC3339Nano)+`"}`)

			interrupt := func() {}
			oldN := notifyContext
			notifyContext = func(parent context.Context, _ ...os.Signal) (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(parent)
				interrupt = cancel
				return ctx, cancel
			}
			t.Cleanup(func() { notifyContext = oldN })
			oldS := openStore
			openStore = func(string) (store.Store, error) {
				return &saveFailStore{Store: store.NewMemory(), err: storeErr}, nil
			}
			t.Cleanup(func() { openStore = oldS })

			// The first send ends the capture and stays in flight until
			// session_stop is written, or long enough to show it is not.
			src := &liveStub{ch: make(chan sensor.Frame)}
			stopped := make(chan struct{})
			sender := &slowSender{}
			sender.onSend = func(n int64) {
				if n != 1 {
					return
				}
				wait := 200 * time.Millisecond
				switch ending {
				case "deadline":
					wait += time.Until(expires)
				case "interrupted":
					interrupt()
				case "store_error":
					src.ch <- sensor.Frame{Iface: "eth0", Data: arpReplyFrame(t, 5), Time: time.Now()}
				}
				select {
				case <-stopped:
				case <-time.After(wait):
				}
			}
			probes := int64(-1) // sent when session_stop was written
			oldA := newAuditLog
			newAuditLog = func(path string) (*sensor.AuditLog, error) {
				f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
				if err != nil {
					return nil, err
				}
				return sensor.NewAuditLogWriter(stopWatch{f, func() {
					probes = sender.sent.Load()
					close(stopped)
				}}), nil
			}
			t.Cleanup(func() { newAuditLog = oldA })

			dir := t.TempDir()
			err := runSwept(t, roePath, dir, sender, src)
			var want error
			if ending == "store_error" {
				want = storeErr
			}
			if !errors.Is(err, want) {
				t.Errorf("run() = %v, want %v", err, want)
			}
			if got := auditEvents(t, dir); got != sweptSession {
				t.Errorf("audit = %q, want %q", got, sweptSession)
			}
			if n := sender.sent.Load(); n != probes {
				t.Errorf("%d probe(s) sent, %d when session_stop was written", n, probes)
			}
		})
	}
}
