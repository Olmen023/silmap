package protocols

import (
	"encoding/binary"
	"net"
	"strings"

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
	pkt := f.Decoded()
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
	var values []layers.CiscoDiscoveryValue
	if cl := pkt.Layer(layers.LayerTypeCiscoDiscovery); cl != nil {
		values = cl.(*layers.CiscoDiscovery).Values
	}
	// The management-address TLV wins over the address TLV. 0.0.0.0 means "no
	// address yet" (a phone before DHCP, a switch with no SVI): it is skipped,
	// so the device is kept by MAC instead of being dropped as out of scope.
	ip := ""
	for _, a := range append(cdpIPv4Addrs(values, layers.CDPTLVMgmtAddresses), cdpIPv4Addrs(values, layers.CDPTLVAddress)...) {
		if !a.IsUnspecified() {
			ip = a.String()
			break
		}
	}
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

// cdpRole maps the advertised CDP capabilities to a coarse device role. A
// router is the segment's network infrastructure and is checked first. Phone
// comes before switch/bridge as a defensive ordering: Cisco phones usually
// advertise Host+Phone (plus a two-port MAC relay), not Switch/Bridge, but a
// phone that did carry a switch or bridge bit must not be reported as network
// infrastructure.
func cdpRole(c layers.CDPCapabilities) string {
	switch {
	case c.L3Router:
		return "network-device"
	case c.IsPhone:
		return "phone"
	case c.L2Switch || c.TBBridge || c.SPBridge:
		return "network-device"
	case c.IsHost:
		return "workstation"
	}
	return ""
}

// cdpIPv4Addrs returns the genuine IPv4 entries (NLPID 0xcc, 4-byte address) of
// the address TLVs of the given type. gopacket decodes an IPv4 entry with
// net.IPv4 (16-byte mapped form) and an IPv6 entry as the raw 16 bytes, so
// after decoding a forged IPv6 ::ffff:a.b.c.d entry is indistinguishable from
// a real IPv4 one and would be reported as the management IPv4 address; the
// raw TLV is read to tell them apart. Every slice is bounds-checked.
func cdpIPv4Addrs(values []layers.CiscoDiscoveryValue, typ layers.CDPTLVType) []net.IP {
	var out []net.IP
	for _, val := range values {
		v := val.Value
		if val.Type != typ || len(v) < 4 {
			continue
		}
		n := int(binary.BigEndian.Uint32(v[:4]))
		v = v[4:]
		for i := 0; i < n && len(v) >= 2; i++ {
			// Protocol type (1 = NLPID, 2 = 802.2), its length, the protocol.
			ptype, plen := v[0], int(v[1])
			if len(v) < 2+plen+2 {
				break
			}
			isIPv4 := ptype == layers.CDPProtocolTypeNLPID && plen == 1 && v[2] == 0xcc
			v = v[2+plen:]
			alen := int(binary.BigEndian.Uint16(v[:2]))
			if len(v) < 2+alen {
				break
			}
			if isIPv4 && alen == 4 {
				out = append(out, net.IP(append([]byte(nil), v[2:6]...)))
			}
			v = v[2+alen:]
		}
	}
	return out
}
