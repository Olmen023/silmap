package protocols

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// STP parses Spanning Tree Protocol BPDUs (IEEE 802.1D, 802.3/LLC to multicast
// 01:80:c2:00:00:00). Switches flood BPDUs unprompted, so STP passively reveals
// the switched topology: the sending bridge is a network device, and every
// configuration BPDU names the root bridge — the logical center of the segment
// and a high-value target. silmap never sends a BPDU.
//
// gopacket's STP layer carries the raw BPDU bytes without decoding the fields,
// so the config-BPDU layout is parsed here directly.
type STP struct{}

// Protocol implements sensor.Parser.
func (STP) Protocol() model.Protocol { return model.ProtoSTP }

// Parse implements sensor.Parser.
func (STP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	l := pkt.Layer(layers.LayerTypeSTP)
	if l == nil {
		return nil, false
	}
	b := l.LayerContents()
	// Config/RST BPDU layout: protocolID(2)=0, version(1), type(1), flags(1),
	// then the 8-byte root bridge ID (priority(2) + MAC(6)). Both the legacy
	// Config BPDU (type 0x00) and the modern RSTP/MSTP BPDU (type 0x02) carry
	// the root ID at this same offset, so accept both — most live networks run
	// RSTP, not legacy STP. A TCN BPDU (type 0x80) carries no root, so it is
	// ignored.
	if len(b) < 13 || b[0] != 0 || b[1] != 0 || (b[3] != 0x00 && b[3] != 0x02) {
		return nil, false
	}
	rootPrio := binary.BigEndian.Uint16(b[5:7])
	rootMAC := net.HardwareAddr(append([]byte(nil), b[7:13]...))
	if rootMAC.String() == "00:00:00:00:00:00" {
		return nil, false
	}
	root := fmt.Sprintf("%s (priority %d)", rootMAC, rootPrio)

	mac := ""
	if e := pkt.Layer(layers.LayerTypeEthernet); e != nil {
		mac = e.(*layers.Ethernet).SrcMAC.String()
	}
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoSTP,
		Iface:     f.Iface,
		SrcMAC:    mac,
		Role:      "network-device", // the sender is a switch
		STPRoot:   root,
		Summary:   "stp bpdu, root " + root,
	}, true
}
