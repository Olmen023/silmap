package protocols

import (
	"net"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// CDP parses Cisco Discovery Protocol frames (SNAP type 0x2000, multicast
// 01:00:0c:cc:cc:cc). Like LLDP it is multicast unprompted by Cisco switches,
// routers and IP phones, so it is a fully passive source of infrastructure
// intel — often richer than LLDP, carrying the exact platform/model string and
// the device's management IP. silmap never sends a CDP frame.
type CDP struct{}

// Protocol implements sensor.Parser.
func (CDP) Protocol() model.Protocol { return model.ProtoCDP }

// Parse implements sensor.Parser.
func (CDP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	l := pkt.Layer(layers.LayerTypeCiscoDiscoveryInfo)
	if l == nil {
		return nil, false
	}
	info := l.(*layers.CiscoDiscoveryInfo)

	mac := ""
	if e := pkt.Layer(layers.LayerTypeEthernet); e != nil {
		mac = e.(*layers.Ethernet).SrcMAC.String()
	}
	host := info.SysName
	if host == "" {
		host = info.DeviceID
	}
	ip := firstIPv4(append(append([]net.IP{}, info.MgmtAddresses...), info.Addresses...))
	if mac == "" && ip == "" && host == "" {
		return nil, false
	}
	// The advertised address goes to MgmtIP, never SrcIP: a switch sends CDP
	// from each port's MAC, while that IP (an SVI) answers ARP with another MAC.
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoCDP,
		Iface:     f.Iface,
		SrcMAC:    mac,
		MgmtIP:    ip,
		Hostname:  host,
		Device:    strings.TrimSpace(info.Platform),
		Role:      cdpRole(info.Capabilities),
		VLAN:      info.NativeVLAN,
		Summary:   "cdp " + host,
	}, true
}

// cdpRole maps the advertised CDP capabilities to a coarse device role; a
// router/switch/bridge is the segment's network infrastructure.
func cdpRole(c layers.CDPCapabilities) string {
	switch {
	case c.L3Router || c.L2Switch || c.TBBridge || c.SPBridge:
		return "network-device"
	case c.IsPhone:
		return "phone"
	case c.IsHost:
		return "workstation"
	}
	return ""
}

// firstIPv4 returns the dotted form of the first IPv4 address in ips, or "".
func firstIPv4(ips []net.IP) string {
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ""
}
