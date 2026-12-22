//go:build (linux && cgo) || (windows && npcap)

package sensor

import (
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

// liveReadTimeout bounds each read so the loop notices Close's done signal on
// a quiet network: with BlockForever a read waits for the next packet, and
// closing the handle would wait with it. A read that returns nothing in this
// window yields NextErrorTimeoutExpired, which the loop treats as "no packets
// yet".
const liveReadTimeout = 250 * time.Millisecond

// LiveBackend reports whether this build can capture live (-live).
const LiveBackend = true

// pcapReader adapts a *pcap.Handle to packetReader, mapping the pcap read
// timeout onto the loop's errTimeout sentinel.
type pcapReader struct{ h *pcap.Handle }

func (r *pcapReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := r.h.ReadPacketData()
	if errors.Is(err, pcap.NextErrorTimeoutExpired) {
		return data, ci, errTimeout
	}
	return data, ci, err
}

func (r *pcapReader) Close() { r.h.Close() }

// NewLiveSource opens iface for capture, applies the BPF filter and starts
// reading. It refuses an interface whose link type is not Ethernet (see
// checkLiveLinkType). Promiscuous mode is deliberately OFF: broadcast traffic
// (ARP, DHCP, NBT-NS, Browser) always reaches the NIC; multicast reaches it
// only for groups the host has joined (see the README, Status). Staying out of
// promiscuous mode is quieter and narrower in scope.
func NewLiveSource(iface, bpf string, snaplen int32) (*LiveSource, error) {
	h, err := pcap.OpenLive(iface, snaplen, false, liveReadTimeout)
	if err != nil {
		return nil, liveOpenError(iface, err)
	}
	if err := checkLiveLinkType(iface, h.LinkType()); err != nil {
		h.Close()
		return nil, err
	}
	if bpf != "" {
		if err := h.SetBPFFilter(bpf); err != nil {
			h.Close()
			return nil, err
		}
	}
	return newLiveSource(&pcapReader{h: h}, iface), nil
}

// liveOpenError wraps an OpenLive failure, adding a Windows-specific hint to
// install Npcap and list the \Device\NPF_{...} names.
func liveOpenError(iface string, err error) error {
	if runtime.GOOS == "windows" {
		return fmt.Errorf("silmap: cannot open %q for live capture: %w; install Npcap (https://npcap.com) and use -list-ifaces to see the \\Device\\NPF_{...} names", iface, err)
	}
	return fmt.Errorf("silmap: cannot open %q for live capture: %w", iface, err)
}

// ListInterfaces returns the local capture interfaces and their addresses. It
// only reads the local configuration; it does not start a capture.
func ListInterfaces() ([]IfaceInfo, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	out := make([]IfaceInfo, 0, len(devs))
	for _, d := range devs {
		info := IfaceInfo{Name: d.Name, Description: d.Description}
		for _, a := range d.Addresses {
			if a.IP == nil {
				continue
			}
			info.Addrs = append(info.Addrs, a.IP.String())
		}
		out = append(out, info)
	}
	return out, nil
}
