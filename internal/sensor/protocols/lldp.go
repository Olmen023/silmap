package protocols

import (
	"encoding/binary"
	"net"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// LLDP parses Link Layer Discovery Protocol frames (IEEE 802.1AB, EtherType
// 0x88cc). Switches, routers and VoIP phones multicast LLDP unprompted, so it
// is a fully passive source of infrastructure intel: the device's system name,
// its management IP and what the device is (a bridge/router vs a phone vs a
// station) from the advertised capabilities. silmap never sends an LLDP frame;
// it only reads the ones the segment already emits.
type LLDP struct{}

// Protocol implements sensor.Parser.
func (LLDP) Protocol() model.Protocol { return model.ProtoLLDP }

// Parse implements sensor.Parser.
func (LLDP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()
	lldp := pkt.Layer(layers.LayerTypeLinkLayerDiscovery)
	if lldp == nil {
		return nil, false
	}

	mac := ""
	if l := pkt.Layer(layers.LayerTypeEthernet); l != nil {
		mac = l.(*layers.Ethernet).SrcMAC.String()
	}

	var host, role, ip string
	var vlan uint16
	if l := pkt.Layer(layers.LayerTypeLinkLayerDiscoveryInfo); l != nil {
		info := l.(*layers.LinkLayerDiscoveryInfo)
		host = info.SysName
		role = lldpRole(info.SysCapabilities)
		ip = lldpFirstMgmtIP(lldp.(*layers.LinkLayerDiscovery).Values)
		// The port VLAN ID lives in the 802.1 organizationally-specific TLVs.
		// Not info.Decode8021: it panics on some malformed TLVs, which would
		// lose the neighbour.
		for _, o := range info.OrgTLVs {
			if o.OUI == layers.IEEEOUI8021 && o.SubType == layers.LLDP8021SubtypePortVLANID && len(o.Info) >= 2 {
				vlan = binary.BigEndian.Uint16(o.Info)
			}
		}
	}
	if mac == "" && ip == "" && host == "" {
		return nil, false
	}
	// The management address goes to MgmtIP, never SrcIP: a switch sends LLDP
	// from each port's MAC, while that IP (an SVI) answers ARP with another MAC.
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoLLDP,
		Iface:     f.Iface,
		SrcMAC:    mac,
		MgmtIP:    ip,
		Hostname:  host,
		Role:      role,
		VLAN:      vlan,
		Summary:   "lldp " + host,
	}, true
}

// lldpRole maps the advertised LLDP system capabilities to a coarse device
// role. Enabled capabilities are preferred; the advertised (system) set is the
// fallback. A router is network infrastructure, which is the most valuable
// LLDP find, so it is checked first. Phone and WLAN AP come before Bridge on
// purpose: an IP phone commonly advertises Bridge+Telephone (its PC port is a
// 2-port bridge) and an access point commonly advertises Bridge+WLAN, so
// testing Bridge first would report both as network infrastructure.
func lldpRole(c layers.LLDPSysCapabilities) string {
	caps := c.EnabledCap
	if !anyCap(caps) {
		caps = c.SystemCap
	}
	switch {
	case caps.Router:
		return "network-device"
	case caps.Phone:
		return "phone"
	case caps.WLANAP:
		return "wifi-ap"
	case caps.Bridge:
		return "network-device"
	case caps.StationOnly:
		return "workstation"
	}
	return ""
}

func anyCap(c layers.LLDPCapabilities) bool {
	return c.Other || c.Repeater || c.Bridge || c.WLANAP || c.Router ||
		c.Phone || c.DocSis || c.StationOnly || c.CVLAN || c.SVLAN || c.TMPR
}

// lldpFirstMgmtIP returns the first usable IPv4 management address, else the
// first usable IPv6 one. A device may send several Management Address TLVs
// (802.1AB 8.5.9) and gopacket keeps only the last, so the raw TLVs are read:
// address string length (subtype + address), subtype, address.
func lldpFirstMgmtIP(values []layers.LinkLayerDiscoveryValue) string {
	v6 := ""
	for _, val := range values {
		v := val.Value
		if val.Type != layers.LLDPTLVMgmtAddress || len(v) < 2 || v[0] < 1 || len(v) < 1+int(v[0]) {
			continue
		}
		m := layers.LLDPMgmtAddress{Subtype: layers.IANAAddressFamily(v[1]), Address: v[2 : 1+int(v[0])]}
		switch ip := lldpMgmtIP(m); {
		case ip == "":
		case m.Subtype == layers.IANAAddressFamilyIPV4:
			return ip
		case v6 == "":
			v6 = ip
		}
	}
	return v6
}

// lldpMgmtIP returns the dotted management address when LLDP advertises an
// IPv4 or IPv6 one, else "". LLDP is link-local L2, but the management-address
// TLV still carries the device's own IP. An unspecified (0.0.0.0, ::) or
// loopback address is no address.
func lldpMgmtIP(m layers.LLDPMgmtAddress) string {
	if a := net.IP(m.Address); a.IsUnspecified() || a.IsLoopback() {
		return ""
	}
	switch m.Subtype {
	case layers.IANAAddressFamilyIPV4:
		if len(m.Address) == 4 {
			return net.IP(m.Address).String()
		}
	case layers.IANAAddressFamilyIPV6:
		if len(m.Address) == 16 && !mapped6(m.Address) {
			return net.IP(m.Address).String()
		}
	}
	return ""
}
