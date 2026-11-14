package sensor

import "time"

// StubSource is a placeholder PacketSource used until the libpcap capture
// backend is wired in the next step. It yields no frames and closes shortly
// after creation, so the full pipeline runs end-to-end against an empty wire
// and the build stays dependency-free for now.
type StubSource struct {
	ch   chan Frame
	done chan struct{}
}

// NewStubSource returns a source that emits nothing and then closes.
func NewStubSource() *StubSource {
	s := &StubSource{ch: make(chan Frame), done: make(chan struct{})}
	go func() {
		select {
		case <-time.After(500 * time.Millisecond):
		case <-s.done:
		}
		close(s.ch)
	}()
	return s
}

// Frames implements PacketSource.
func (s *StubSource) Frames() <-chan Frame { return s.ch }

// Close implements PacketSource.
func (s *StubSource) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	return nil
}
