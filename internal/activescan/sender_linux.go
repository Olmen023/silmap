//go:build linux && cgo

package activescan

import "github.com/google/gopacket/pcap"

// Available reports whether this build can transmit the active sweep: true
// here (linux + cgo), false in every other build.
const Available = true

// PcapSender transmits raw frames through libpcap. Built only on linux with
// cgo; elsewhere the stub in sender_other.go makes active sweeps unavailable,
// so the default (non-cgo) build still compiles and stays passive-only.
type PcapSender struct {
	handle *pcap.Handle
}

// NewPcapSender opens iface for injection.
func NewPcapSender(iface string) (*PcapSender, error) {
	h, err := pcap.OpenLive(iface, 65536, false, pcap.BlockForever)
	if err != nil {
		return nil, err
	}
	return &PcapSender{handle: h}, nil
}

// Send writes one raw frame to the wire.
func (s *PcapSender) Send(frame []byte) error { return s.handle.WritePacketData(frame) }

// Close releases the handle.
func (s *PcapSender) Close() error {
	s.handle.Close()
	return nil
}
