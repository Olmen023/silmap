//go:build !(linux && cgo)

package activescan

import "errors"

// PcapSender is a stub on non-(linux+cgo) builds: active injection needs
// libpcap and a cgo toolchain. The default Windows/offline build keeps no
// transmit path at all.
type PcapSender struct{}

// NewPcapSender reports that active sweeping is unavailable in this build.
func NewPcapSender(string) (*PcapSender, error) {
	return nil, errors.New("active ARP sweep requires a linux + cgo build with libpcap (see -live)")
}

// Send is never reachable in this build.
func (*PcapSender) Send([]byte) error { return errors.New("active sweep unavailable in this build") }

// Close is a no-op.
func (*PcapSender) Close() error { return nil }
