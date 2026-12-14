//go:build !(linux && cgo) && !(windows && npcap)

package sensor

import "errors"

// LiveBackend reports whether this build can capture live (-live).
const LiveBackend = false

// NewLiveSource reports that live capture is unavailable on this platform or
// build. Live capture needs a linux build with CGO_ENABLED=1 and libpcap, or a
// Windows build with -tags npcap and Npcap installed; everywhere else, use the
// offline PcapFileSource (-pcap).
func NewLiveSource(iface, bpf string, snaplen int32) (*LiveSource, error) {
	return nil, errors.New("silmap: live capture requires a linux build with CGO_ENABLED=1 and libpcap, or a Windows build with -tags npcap and Npcap installed; use -pcap for offline analysis on this platform")
}

// ListInterfaces reports that live capture is unavailable on this build.
func ListInterfaces() ([]IfaceInfo, error) {
	return nil, errors.New("silmap: listing interfaces requires a linux build with CGO_ENABLED=1 and libpcap, or a Windows build with -tags npcap and Npcap installed")
}
