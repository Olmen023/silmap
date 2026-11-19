package protocols

import (
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// HSRP parses Cisco Hot Standby Router Protocol v1 (UDP 1985, multicast
// 224.0.0.2). HSRP speakers announce the VIRTUAL gateway IP that clients route
// through — often more useful than any physical router address — along with
// their own real address, so the sensor learns the real default gateway and
// which routers are redundant. Fully passive: silmap never joins the group.
type HSRP struct{}

// Protocol implements sensor.Parser.
func (HSRP) Protocol() model.Protocol { return model.ProtoHSRP }

// Parse implements sensor.Parser.
func (HSRP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 1985 && u.DstPort != 1985 {
		return nil, false
	}
	p := u.Payload
	// HSRPv1 is a fixed 20-byte PDU; byte 0 is the version (0).
	if len(p) < 20 || p[0] != 0 {
		return nil, false
	}
	vip := net.IP(p[16:20]).To4()
	if vip == nil || vip.Equal(net.IPv4zero.To4()) {
		return nil, false // no virtual IP → not useful
	}

	// Note: HSRP's IP TTL is protocol-fixed at 1 (link-local), not the sender's
	// initial TTL, so it is deliberately NOT passed on as a TTL OS signal.
	mac, ip, _ := srcAddrs(pkt)
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoHSRP,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		Role:      "network-device", // the speaker is a router
		Routers:   []string{vip.String()},
		Summary:   "hsrp group announce, vip " + vip.String(),
	}, true
}
