//go:build linux && cgo

package sensor

import "github.com/google/gopacket/pcap"

// LiveSource captures live frames from an interface via libpcap. It is built
// only on linux with cgo enabled; everywhere else the stub in live_other.go
// is used instead, so the default (non-cgo) build always compiles.
type LiveSource struct {
	handle *pcap.Handle
	ch     chan Frame
	done   chan struct{}
	iface  string
}

// NewLiveSource opens iface for capture, applies the BPF filter and starts
// reading. Promiscuous mode is deliberately OFF: ARP, mDNS, LLMNR, NBT-NS and
// DHCP are broadcast/multicast and reach the NIC without it, and staying out
// of promiscuous mode is quieter and narrower in scope.
func NewLiveSource(iface, bpf string, snaplen int32) (*LiveSource, error) {
	h, err := pcap.OpenLive(iface, snaplen, false, pcap.BlockForever)
	if err != nil {
		return nil, err
	}
	if bpf != "" {
		if err := h.SetBPFFilter(bpf); err != nil {
			h.Close()
			return nil, err
		}
	}
	s := &LiveSource{handle: h, ch: make(chan Frame), done: make(chan struct{}), iface: iface}
	go s.loop()
	return s, nil
}

func (s *LiveSource) loop() {
	defer close(s.ch)
	for {
		data, ci, err := s.handle.ReadPacketData()
		if err != nil {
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

// Close stops capture and releases the handle.
func (s *LiveSource) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	s.handle.Close()
	return nil
}
