package protocols

import (
	"net"

	"github.com/google/gopacket/layers"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/sensor"
)

// HSRP parses Cisco Hot Standby Router Protocol v1, sent to UDP 1985 of
// 224.0.0.2. HSRP speakers announce the VIRTUAL gateway IP that clients route
// through — often more useful than any physical router address — along with
// their own real address, so the sensor learns the real default gateway and
// which routers are redundant. Fully passive: silmap never joins the group.
type HSRP struct{}

// hsrpGroup is the all-routers group every HSRPv1 message is sent to.
var hsrpGroup = net.IPv4(224, 0, 0, 2)

// Protocol implements sensor.Parser.
func (HSRP) Protocol() model.Protocol { return model.ProtoHSRP }

// Parse implements sensor.Parser.
func (HSRP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	// RFC 2281 section 5: HSRP is sent TO UDP port 1985. A datagram that only
	// leaves from port 1985 (an ephemeral source port, one side of a TFTP
	// transfer) is not HSRP.
	if u.DstPort != 1985 {
		return nil, false
	}
	if tunnelled(pkt) {
		return nil, false
	}
	// HSRP v1/v2 on UDP 1985 exist only over IPv4 (HSRP for IPv6 is UDP 2029).
	// Over IPv6 a virtual-MAC frame would take the payload VIP as SrcIP.
	ip4 := pkt.Layer(layers.LayerTypeIPv4)
	if ip4 == nil {
		return nil, false
	}
	// HSRPv1 messages go to the all-routers group 224.0.0.2 (RFC 2281 section
	// 5): unicast or broadcast traffic to port 1985 is something else.
	if !ip4.(*layers.IPv4).DstIP.Equal(hsrpGroup) {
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
	srcIP, summary := fhrpSource(mac, ip, vip.String(), "hsrp group announce")
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoHSRP,
		Iface:     f.Iface,
		SrcIP:     srcIP,
		SrcMAC:    mac,
		Role:      "network-device", // the speaker is a router
		Routers:   []string{vip.String()},
		Summary:   summary,
	}, true
}

// fhrpSource picks the IP an HSRP/VRRP hello is attributed to. The active
// router / master sends its hellos from the group's VIRTUAL MAC but with its
// own REAL IP as the IP source; binding that real IP to the virtual MAC would
// make the router's own ARP (from its burned-in MAC) look like a second
// claimant of its address — a false "possible ARP spoofing". So when the
// source MAC is an FHRP virtual MAC, the hello speaks for the virtual IP (the
// address that MAC legitimately answers for) and the real IP is kept only in
// the summary. A hello from a burned-in MAC (standby router, or HSRP use-bia)
// keeps the normal (real IP, real MAC) attribution.
func fhrpSource(mac, realIP, vip, what string) (srcIP, summary string) {
	summary = what + ", vip " + vip
	if _, virtual := fingerprint.FHRPVirtual(mac); !virtual {
		return realIP, summary
	}
	// The real IP is deliberately not kept, not even in the summary: only the
	// VIP goes through the ROE scope guard (as SrcIP), and the real address
	// may be outside scope. The router shows up under its real IP when it
	// talks from its burned-in MAC (ARP, OSPF, ...).
	return vip, summary
}
