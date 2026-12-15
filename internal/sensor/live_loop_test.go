package sensor

import (
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
)

// fakeReader is a packetReader double that replays a scripted sequence of
// results (in order, then io.EOF), or, when repeat is set, returns that one
// result forever. It records how many reads and closes it served.
type fakeReader struct {
	mu           sync.Mutex
	results      []readResult
	repeat       *readResult
	timeoutDelay time.Duration
	reads        int
	closes       int
	readsAtClose int
}

type readResult struct {
	data []byte
	ci   gopacket.CaptureInfo
	err  error
}

func (f *fakeReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	f.mu.Lock()
	f.reads++
	var r readResult
	switch {
	case f.repeat != nil:
		r = *f.repeat
	case len(f.results) > 0:
		r = f.results[0]
		f.results = f.results[1:]
	default:
		r = readResult{err: io.EOF}
	}
	f.mu.Unlock()
	if r.err == errTimeout && f.timeoutDelay > 0 {
		time.Sleep(f.timeoutDelay)
	}
	return r.data, r.ci, r.err
}

func (f *fakeReader) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closes++
	f.readsAtClose = f.reads
}

func timeoutResult() readResult { return readResult{err: errTimeout} }

func frameResult(data []byte) readResult {
	return readResult{data: data, ci: gopacket.CaptureInfo{Timestamp: time.Unix(1, 0)}}
}

// TestLiveLoopDeliversAfterTimeouts: the loop skips read timeouts and delivers
// the frames that follow, then closes the channel when the reader hits EOF.
func TestLiveLoopDeliversAfterTimeouts(t *testing.T) {
	fr := &fakeReader{results: []readResult{
		timeoutResult(), timeoutResult(),
		frameResult([]byte{1}), frameResult([]byte{2}),
	}}
	s := newLiveSource(fr, "eth0")
	var got []byte
	for f := range s.Frames() {
		got = append(got, f.Data[0])
	}
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("got %v, want [1 2]", got)
	}
	// io.EOF is a normal end, not a read error.
	if err := s.Close(); err != nil {
		t.Fatalf("Close() = %v, want nil after io.EOF", err)
	}
}

// TestLiveLoopCloseDuringTimeouts: Close signals done, waits for the loop and
// only then returns; the reader is closed exactly once, after its last read,
// and a second Close is a no-op rather than a panic.
func TestLiveLoopCloseDuringTimeouts(t *testing.T) {
	timeout := timeoutResult()
	fr := &fakeReader{repeat: &timeout, timeoutDelay: time.Millisecond}
	s := newLiveSource(fr, "eth0")
	start := time.Now()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v, want it to finish quickly", d)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	fr.mu.Lock()
	closes, readsAtClose, reads := fr.closes, fr.readsAtClose, fr.reads
	fr.mu.Unlock()
	if closes != 1 {
		t.Fatalf("reader closed %d time(s), want exactly 1", closes)
	}
	if readsAtClose != reads {
		t.Fatalf("reader closed at read %d but %d reads happened, want Close after the last read", readsAtClose, reads)
	}
}

// TestLiveLoopOtherErrorClosesChannel: a non-timeout read error ends the loop,
// closes the frames channel, and surfaces the error (wrapped with the interface
// name) via both Err() and Close().
func TestLiveLoopOtherErrorClosesChannel(t *testing.T) {
	boom := errors.New("boom")
	fr := &fakeReader{results: []readResult{{err: boom}}}
	s := newLiveSource(fr, "eth0")
	select {
	case _, ok := <-s.Frames():
		if ok {
			t.Fatal("unexpected frame")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("channel not closed after a non-timeout error")
	}
	if err := s.Err(); err == nil || !strings.Contains(err.Error(), "eth0") || !errors.Is(err, boom) {
		t.Fatalf("Err() = %v, want it to name eth0 and wrap boom", err)
	}
	if err := s.Close(); err == nil || !strings.Contains(err.Error(), "eth0") {
		t.Fatalf("Close() = %v, want it to name eth0", err)
	}
}

// TestLiveLoopCloseWithNoConsumer: Close does not block even when no goroutine
// is reading the frames channel and the loop is stuck trying to deliver one.
func TestLiveLoopCloseWithNoConsumer(t *testing.T) {
	frame := frameResult([]byte{1})
	fr := &fakeReader{repeat: &frame}
	s := newLiveSource(fr, "eth0")
	time.Sleep(50 * time.Millisecond) // let the loop read a frame and block on the send
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close blocked with no consumer reading frames")
	}
}
