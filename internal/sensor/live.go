package sensor

import (
	"errors"

	"github.com/google/gopacket"
)

// errTimeout marks a read that timed out without delivering a packet. The live
// loop treats it as "no packets yet" and keeps reading; the pcap backend maps
// pcap.NextErrorTimeoutExpired onto it (see live_pcap.go) so the loop stays free
// of any pcap import and is testable on every platform.
var errTimeout = errors.New("silmap: live read timeout")

// packetReader is the minimal capture-handle contract the live loop needs. It
// is satisfied by the pcap handle wrapper in live_pcap.go and by the test
// doubles in live_loop_test.go.
type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	Close()
}

// IfaceInfo describes a local capture interface, as listed by -list-ifaces.
type IfaceInfo struct {
	Name        string
	Description string
	Addrs       []string
}

// LiveSource captures live frames from an interface. The reader loop owns the
// underlying handle: it is the only goroutine that calls ReadPacketData, and it
// closes the handle exactly once as it exits, so the handle is never closed
// while a read is still in flight.
type LiveSource struct {
	reader  packetReader
	ch      chan Frame
	done    chan struct{}
	stopped chan struct{}
	iface   string
}

// newLiveSource starts the reader loop on r and returns the source. r is owned
// by the loop and closed when the loop exits.
func newLiveSource(r packetReader, iface string) *LiveSource {
	s := &LiveSource{
		reader:  r,
		ch:      make(chan Frame),
		done:    make(chan struct{}),
		stopped: make(chan struct{}),
		iface:   iface,
	}
	go s.loop()
	return s
}

func (s *LiveSource) loop() {
	defer close(s.stopped)
	defer s.reader.Close()
	defer close(s.ch)
	for {
		data, ci, err := s.reader.ReadPacketData()
		if err != nil {
			if errors.Is(err, errTimeout) {
				select {
				case <-s.done:
					return
				default:
					continue
				}
			}
			return
		}
		select {
		case <-s.done:
			return
		case s.ch <- Frame{Iface: s.iface, Data: data, Time: ci.Timestamp}:
		}
	}
}

// Frames implements PacketSource.
func (s *LiveSource) Frames() <-chan Frame { return s.ch }

// Close stops the loop and returns once the handle has been released. It is
// idempotent: signalling done is a no-op after the first call, and waiting on
// stopped returns immediately once the loop has already exited.
func (s *LiveSource) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	<-s.stopped
	return nil
}
