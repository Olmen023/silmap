package protocols

import (
	"fmt"
	"net"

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
	pkt := f.Decoded()
	l := pkt.Layer(layers.LayerTypeARP)
	if l == nil {
		return nil, false
	}
	a := l.(*layers.ARP)
	// Only ARP for IPv4 with 6-byte MACs names a host. Other address sizes
	// decode into slices that are not addresses ("<nil>" for an empty one),
	// which would reach the inventory as a host "IP" the ROE scope check
	// cannot parse. The hardware type is not checked: Linux also accepts
	// IEEE 802 (6) ARP on Ethernet, and the sizes already pin the format.
	if a.HwAddressSize != 6 || a.Protocol != layers.EthernetTypeIPv4 || a.ProtAddressSize != 4 {
		return nil, false
	}

	ip := net.IP(a.SourceProtAddress)
	if ip.IsUnspecified() {
		// ARP probe from 0.0.0.0 — no host identity to record.
		return nil, false
	}
	op := fmt.Sprintf("op %d", a.Operation)
	wantedIP := ""
	switch a.Operation {
	case layers.ARPReply:
		op = "reply"
	case layers.ARPRequest:
		op = "request"
		// An ARP request "who-has <target>" names an IP the sender is trying to
		// reach. If that IP never announces itself, it is a silent host. A
		// gratuitous ARP (target == sender) is an announcement, not a query, so
		// it names no wanted host — the sender is announcing its own address.
		if t := net.IP(a.DstProtAddress); !t.IsUnspecified() && t.To4() != nil && !t.Equal(ip) {
			wantedIP = t.String()
		}
	default:
		// Any other operation (RARP, InARP, unknown) still names its sender,
		// but its target is not a who-has: nobody is looking for that IP.
	}
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoARP,
		Iface:     f.Iface,
		SrcIP:     ip.String(),
		SrcMAC:    net.HardwareAddr(a.SourceHwAddress).String(),
		WantedIP:  wantedIP,
		Summary:   fmt.Sprintf("arp %s", op),
	}, true
}
