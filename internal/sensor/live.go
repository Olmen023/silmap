package sensor

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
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
	mu      sync.Mutex // guards err: the loop writes it, Close/Err read it
	err     error
}

// checkLiveLinkType refuses a live capture whose link type is not Ethernet.
// Every parser decodes a frame as Ethernet (DecodeFrame), so on the Linux "any"
// pseudo-interface (cooked SLL/SLL2 headers), a tunnel (raw IP), a loopback
// adapter (NULL) or a Wi-Fi interface in monitor mode (radiotap) no frame would
// match a parser: the capture would run its whole time-box and report an empty
// segment. PcapFileSource refuses such a file for the same reason. gopacket
// holds the link type in a uint8, so a DLT above 255 (SLL2 is 276) arrives
// truncated: the message prints what the handle reports.
func checkLiveLinkType(iface string, lt layers.LinkType) error {
	if lt == layers.LinkTypeEthernet {
		return nil
	}
	return fmt.Errorf("silmap: live capture on %q refused: its link type is %d and only Ethernet (1) is supported; capture on one Ethernet interface, not on \"any\", a tunnel, a loopback or a monitor-mode interface", iface, uint8(lt))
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

// setErr records a read error under the lock. Only the loop calls it, at most
// once (it returns right after), so it holds the first qualifying error.
func (s *LiveSource) setErr(e error) {
	s.mu.Lock()
	s.err = e
	s.mu.Unlock()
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
			// A clean end of the stream (io.EOF) is not an error; a Close
			// signal is handled above, so it is not an error either. Anything
			// else (adapter unplugged, host suspended) is the first read error.
			if errors.Is(err, io.EOF) {
				return
			}
			// Written before the deferred close(s.ch) runs, so a reader that
			// sees the channel closed already sees the error (and Close reads
			// it under the mutex).
			s.setErr(fmt.Errorf("live capture on %q stopped: %w", s.iface, err))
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

// Err returns the read error that stopped the loop, or nil for a normal end
// (io.EOF or a Close signal). It is safe to call once the loop has ended; read
// under the lock because the loop may still be writing it.
func (s *LiveSource) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close stops the loop and returns once the handle has been released, then
// reports any read error the loop hit (Err). It is idempotent: signalling done
// is a no-op after the first call, and waiting on stopped returns immediately
// once the loop has already exited.
func (s *LiveSource) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	<-s.stopped
	return s.Err()
}
