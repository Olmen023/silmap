package protocols

import (
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// VRRP parses Virtual Router Redundancy Protocol advertisements (IP protocol
// 112, multicast 224.0.0.18). VRRP is the open-standard equivalent of HSRP,
// used by many non-Cisco routers and load balancers. Each advertisement leaks
// the virtual gateway IP(s) clients route through plus the real address of the
// master, so the sensor learns the default gateway without touching the wire.
type VRRP struct{}

// Protocol implements sensor.Parser.
func (VRRP) Protocol() model.Protocol { return model.ProtoVRRP }

// Parse implements sensor.Parser.
func (VRRP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	l := pkt.Layer(layers.LayerTypeVRRP)
	if l == nil {
		return nil, false
	}
	if tunnelled(pkt) {
		return nil, false
	}
	v := l.(*layers.VRRPv2)
	// gopacket decodes VRRP addresses 4 bytes at a time, so a VRRPv3-over-IPv6
	// advert would yield bogus IPv4 "VIPs" that then become SrcIP. Only IPv4
	// VRRP is parsed.
	if pkt.Layer(layers.LayerTypeIPv4) == nil {
		return nil, false
	}

	var routers []string
	for _, ip := range v.IPAddress {
		if v4 := ip.To4(); v4 != nil && !v4.Equal(net.IPv4zero.To4()) {
			routers = append(routers, v4.String())
		}
	}
	if len(routers) == 0 {
		return nil, false
	}

	// VRRP's IP TTL is fixed at 255 by the RFC, not an initial-TTL OS signal,
	// so it is deliberately not passed on.
	mac, ip, _ := srcAddrs(pkt)
	// The master advertises from the virtual MAC with its real IP: attribute
	// the hello to the (first) virtual IP instead — see fhrpSource.
	srcIP, summary := fhrpSource(mac, ip, routers[0], "vrrp advertisement")
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoVRRP,
		Iface:     f.Iface,
		SrcIP:     srcIP,
		SrcMAC:    mac,
		Role:      "network-device", // the speaker is a router
		Routers:   routers,
		Summary:   summary,
	}, true
}
