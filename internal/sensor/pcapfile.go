package sensor

import (
	"io"
	"os"

	"github.com/google/gopacket/pcapgo"
)

// PcapFileSource replays a classic libpcap capture file through the sensor.
// It is pure Go (no cgo), so it runs anywhere silmap builds, and backs the
// "capture to file, analyze offline" workflow. Frames are labelled with the
// operator-supplied interface name so the ROE scope guard still applies.
type PcapFileSource struct {
	iface string
	path  string
	ch    chan Frame
	done  chan struct{}
	err   error
}

// NewPcapFileSource opens path and starts replaying it. The iface label is
// stamped on every frame and must match an ROE-authorized interface.
func NewPcapFileSource(path, iface string) *PcapFileSource {
	s := &PcapFileSource{
		iface: iface, path: path,
		ch: make(chan Frame), done: make(chan struct{}),
	}
	go s.loop()
	return s
}

func (s *PcapFileSource) loop() {
	defer close(s.ch)
	f, err := os.Open(s.path)
	if err != nil {
		s.err = err
		return
	}
	defer f.Close()

	r, err := pcapgo.NewReader(f)
	if err != nil {
		s.err = err
		return
	}
	for {
		data, ci, err := r.ReadPacketData()
		if err == io.EOF {
			return
		}
		if err != nil {
			s.err = err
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
func (s *PcapFileSource) Frames() <-chan Frame { return s.ch }

// Close stops the replay and returns any read error encountered.
func (s *PcapFileSource) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	return s.err
}
