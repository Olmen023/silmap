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
// its management IP and what the device is (a bridge/router vs a phone vs an
// access point) from the advertised capabilities. silmap never sends an LLDP frame;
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
	// Read from the raw TLVs, not from LinkLayerDiscoveryInfo: gopacket stops
	// filling it at the first TLV it rejects, and its 802.1 decoder panics on
	// some malformed ones, which would lose the name or the whole neighbour.
	values := lldp.(*layers.LinkLayerDiscovery).Values
	for _, val := range values {
		switch v := val.Value; val.Type {
		case layers.LLDPTLVSysName:
			host = string(v)
		case layers.LLDPTLVSysCapabilities:
			if len(v) >= 4 {
				role = lldpRole(binary.BigEndian.Uint16(v), binary.BigEndian.Uint16(v[2:]))
			}
		case layers.LLDPTLVOrgSpecific:
			// The port VLAN ID is an 802.1 TLV: OUI 00:80:c2, subtype 1. 0
			// means the port has none.
			if len(v) >= 6 && v[0] == 0x00 && v[1] == 0x80 && v[2] == 0xc2 && v[3] == layers.LLDP8021SubtypePortVLANID {
				if id := binary.BigEndian.Uint16(v[4:]); id != 0 {
					vlan = id
				}
			}
		}
	}
	ip = lldpFirstMgmtIP(values)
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
func lldpRole(system, enabled uint16) string {
	caps := enabled & lldpCapsKnown
	if caps == 0 {
		caps = system
	}
	switch {
	case caps&layers.LLDPCapsRouter != 0:
		return "network-device"
	case caps&layers.LLDPCapsPhone != 0:
		return "phone"
	case caps&layers.LLDPCapsWLANAP != 0:
		return "wifi-ap"
	case caps&layers.LLDPCapsBridge != 0:
		return "network-device"
	}
	// Station Only gives no role: the store keeps the first role a host gets,
	// and a Windows Server also advertises it, so "workstation" from here would
	// shadow the "server"/"dc" a later Browser or NetBIOS announcement carries.
	return ""
}

// lldpCapsKnown are the capability bits 802.1AB defines (0 to 10).
const lldpCapsKnown = 1<<11 - 1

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
