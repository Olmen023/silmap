package protocols

import (
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// ARP discovers live hosts (IP + MAC) from ARP requests and replies. ARP is
// broadcast, so every active host on the segment reveals itself over time
// without silmap sending anything.
type ARP struct{}

// Protocol implements sensor.Parser.
func (ARP) Protocol() model.Protocol { return model.ProtoARP }

// Parse implements sensor.Parser.
func (ARP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	l := pkt.Layer(layers.LayerTypeARP)
	if l == nil {
		return nil, false
	}
	a := l.(*layers.ARP)

	ip := net.IP(a.SourceProtAddress)
	if ip.IsUnspecified() {
		// ARP probe from 0.0.0.0 — no host identity to record.
		return nil, false
	}
	op := "request"
	if a.Operation == layers.ARPReply {
		op = "reply"
	}
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoARP,
		Iface:     f.Iface,
		SrcIP:     ip.String(),
		SrcMAC:    net.HardwareAddr(a.SourceHwAddress).String(),
		Summary:   fmt.Sprintf("arp %s", op),
	}, true
}
