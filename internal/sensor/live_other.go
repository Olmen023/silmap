//go:build !linux || !cgo

package sensor

import "errors"

// LiveSource is unavailable on this platform/build. Live capture needs a
// linux build with CGO_ENABLED=1 and libpcap; on Windows and other non-cgo
// builds, use the offline PcapFileSource (-pcap) instead.
type LiveSource struct{}

// NewLiveSource reports that live capture is unavailable here.
func NewLiveSource(iface, bpf string, snaplen int32) (*LiveSource, error) {
	return nil, errors.New("silmap: live capture requires a linux build with CGO_ENABLED=1 and libpcap; use -pcap for offline analysis on this platform")
}

// Frames implements PacketSource (never yields on this build).
func (*LiveSource) Frames() <-chan Frame { return nil }

// Close implements PacketSource.
func (*LiveSource) Close() error { return nil }
