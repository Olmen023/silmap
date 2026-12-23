package sensor

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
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
	mu    sync.Mutex // guards err: loop writes it, Close reads it, concurrently
	err   error
}

// setErr records a read error under the lock.
func (s *PcapFileSource) setErr(e error) {
	s.mu.Lock()
	s.err = e
	s.mu.Unlock()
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
		s.setErr(err)
		return
	}
	defer f.Close()

	br := bufio.NewReader(f)
	// A gzip-compressed pcapng (1f 8b) is not seen here and still gets pcapgo's
	// generic error.
	if h, _ := br.Peek(4); len(h) == 4 && bytes.Equal(h, pcapngMagic) {
		s.setErr(errors.New("pcapng files are not supported: convert the capture to classic pcap (e.g. editcap -F pcap in.pcapng out.pcap)"))
		return
	}
	raw, rawOK := headerLinkType(br)
	r, err := pcapgo.NewReader(br)
	if err != nil {
		s.setErr(err)
		return
	}
	// Every parser decodes frames as Ethernet; any other link type (raw IP,
	// Linux SLL/SLL2, 802.11...) would be misread silently as bogus MACs and
	// hosts. pcapgo keeps only the low 8 bits of the link type (257 would read
	// as Ethernet), so check the full field when the header is plain pcap; a
	// gzip-compressed file falls back on pcapgo's truncated value.
	lt := uint32(r.LinkType())
	if rawOK {
		lt = raw
	}
	if lt != uint32(layers.LinkTypeEthernet) {
		s.setErr(fmt.Errorf("unsupported pcap link type %d: only Ethernet (1) is supported; convert the capture (e.g. editcap -T ether) or capture on one Ethernet interface instead of \"any\"", lt))
		return
	}
	// The file is untrusted: its snaplen bounds the per-record allocation, so
	// a forged snaplen and incl_len of 0xFFFFFFFF would make pcapgo allocate
	// 4 GiB for one record. Use libpcap's MAXIMUM_SNAPLEN whatever it says: a
	// snaplen of 0, or below a record, is no reason to refuse the file.
	r.SetSnaplen(maxPcapSnaplen)
	for {
		data, ci, err := readPacket(r)
		if err == io.EOF {
			return
		}
		if err != nil {
			s.setErr(err)
			return
		}
		select {
		case <-s.done:
			return
		case s.ch <- Frame{Iface: s.iface, Data: data, Time: ci.Timestamp}:
		}
	}
}

// headerLinkType reads the link type from a classic pcap file header without
// consuming it: the low 16 bits of the 32-bit field (the upper bits carry the
// FCS flag and length, which do not change the frame format the parsers
// decode). ok is false when the header is not an uncompressed pcap header.
func headerLinkType(br *bufio.Reader) (lt uint32, ok bool) {
	h, err := br.Peek(24)
	if err != nil {
		return 0, false
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		switch order.Uint32(h[0:4]) {
		case 0xa1b2c3d4, 0xa1b23c4d: // microsecond, nanosecond resolution
			return order.Uint32(h[20:24]) & 0xffff, true
		}
	}
	return 0, false
}

// pcapngMagic is the block type of a pcapng Section Header Block, which opens
// every pcapng file (0x0A0D0D0A is a palindrome: byte order does not matter).
var pcapngMagic = []byte{0x0a, 0x0d, 0x0d, 0x0a}

// maxPcapSnaplen is libpcap's MAXIMUM_SNAPLEN, the largest record a capture
// file may legitimately hold; larger incl_len values are rejected.
const maxPcapSnaplen = 262144

// readPacket wraps pcapgo's ReadPacketData and turns a panic into an error. On
// 32-bit platforms pcapgo converts incl_len to a negative int when its top bit
// is set, which passes its length checks and panics in make. A file cut right
// after a record header makes pcapgo return io.EOF, the mark of a complete
// file, since no byte of the body was read: that is truncation too.
func readPacket(r *pcapgo.Reader) (data []byte, ci gopacket.CaptureInfo, err error) {
	defer func() {
		if p := recover(); p != nil {
			data, err = nil, fmt.Errorf("malformed pcap record: %v", p)
		}
	}()
	data, ci, err = r.ReadPacketData()
	if err == io.EOF && ci.CaptureLength > 0 {
		err = io.ErrUnexpectedEOF
	}
	return data, ci, err
}

// Frames implements PacketSource.
func (s *PcapFileSource) Frames() <-chan Frame { return s.ch }

// Err returns the read error encountered so far, or nil. It is read under the
// lock because the replay goroutine may still be writing it.
func (s *PcapFileSource) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close stops the replay and returns any read error encountered. The error is
// read under the lock because the replay goroutine may still be writing it when
// Close is called early (e.g. on a capture time-box or interrupt).
func (s *PcapFileSource) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	return s.Err()
}
