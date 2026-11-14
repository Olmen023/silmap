package protocols

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// DHCP parses BOOTP/DHCP (UDP 67/68). It reports the client's identity from
// the DHCP fields (not the packet's own L2/L3 source): the hardware address,
// the leased/known IP, the requested hostname (option 12) and the vendor
// class (option 60), which is a useful OS fingerprint.
type DHCP struct{}

// Protocol implements sensor.Parser.
func (DHCP) Protocol() model.Protocol { return model.ProtoDHCP }

// Parse implements sensor.Parser.
func (DHCP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 67 && u.DstPort != 67 && u.SrcPort != 68 && u.DstPort != 68 {
		return nil, false
	}

	var d layers.DHCPv4
	if err := d.DecodeFromBytes(u.Payload, gopacket.NilDecodeFeedback); err != nil {
		return nil, false
	}

	hw := d.ClientHWAddr
	if d.HardwareLen > 0 && int(d.HardwareLen) <= len(hw) {
		hw = hw[:d.HardwareLen]
	}
	mac := ""
	if len(hw) > 0 {
		mac = hw.String()
	}

	ip := ""
	switch {
	case !d.ClientIP.IsUnspecified():
		ip = d.ClientIP.String()
	case !d.YourClientIP.IsUnspecified():
		ip = d.YourClientIP.String()
	}

	if mac == "" && ip == "" {
		return nil, false
	}
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoDHCP,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		Hostname:  dhcpOpt(&d, layers.DHCPOptHostname),
		OSHint:    dhcpOpt(&d, layers.DHCPOptClassID),
		Summary:   "dhcp " + dhcpMsgType(&d),
	}, true
}

func dhcpOpt(d *layers.DHCPv4, t layers.DHCPOpt) string {
	for _, o := range d.Options {
		if o.Type == t {
			return string(o.Data)
		}
	}
	return ""
}

func dhcpMsgType(d *layers.DHCPv4) string {
	for _, o := range d.Options {
		if o.Type == layers.DHCPOptMessageType && len(o.Data) == 1 {
			switch o.Data[0] {
			case 1:
				return "discover"
			case 2:
				return "offer"
			case 3:
				return "request"
			case 4:
				return "decline"
			case 5:
				return "ack"
			case 6:
				return "nak"
			case 7:
				return "release"
			case 8:
				return "inform"
			}
		}
	}
	return "msg"
}
