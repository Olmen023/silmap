package protocols

import (
	"encoding/binary"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// OSPF parses OSPFv2 Hello packets (IP protocol 89, multicast 224.0.0.5).
// Every OSPF router multicasts Hellos on each enabled segment, so a passive
// listener learns a router's identity (router-id), its area, and — a classic
// pentest finding — whether OSPF authentication is disabled or cleartext,
// which invites route injection. silmap only decodes the received frame; it
// never speaks OSPF.
//
// The 24-byte OSPF header and Hello body are parsed here by hand. gopacket's
// OSPFv2 layer is deliberately not used: its Hello decoder is not length-safe
// and copies the authentication password into the layer, which silmap must
// never retain.
type OSPF struct{}

// Protocol implements sensor.Parser.
func (OSPF) Protocol() model.Protocol { return model.ProtoOSPF }

// Parse implements sensor.Parser.
func (OSPF) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	l := pkt.Layer(layers.LayerTypeIPv4)
	if l == nil {
		return nil, false
	}
	ip := l.(*layers.IPv4)
	if ip.Protocol != layers.IPProtocolOSPF {
		return nil, false
	}
	if tunnelled(pkt) {
		return nil, false
	}
	b := ip.Payload

	// OSPFv2 header: version(1)=2, type(1)=Hello, packet length(2), router ID(4),
	// area ID(4), checksum(2), AuType(2), authentication(8). Only the first 16
	// bytes are read; b[16:24] (the authentication key/digest) is never touched.
	if len(b) < 24 {
		return nil, false
	}
	if b[0] != 2 { // OSPF version 2
		return nil, false
	}
	if b[1] != 1 { // Hello
		return nil, false
	}
	routerID := net.IP(append([]byte(nil), b[4:8]...)).String()
	area := net.IP(append([]byte(nil), b[8:12]...)).String()

	// Record only the authentication TYPE, never the key/digest bytes.
	var auth string
	switch binary.BigEndian.Uint16(b[14:16]) {
	case 0:
		auth = "none"
	case 1:
		auth = "simple"
	case 2:
		auth = "crypto"
	default:
		auth = "unknown"
	}

	// Hello body (needs 44 bytes total): network mask, hello interval, options,
	// priority, dead interval, designated router, backup DR.
	dr := ""
	if len(b) >= 44 {
		if ip4 := net.IP(append([]byte(nil), b[36:40]...)).To4(); ip4 != nil && !ip4.Equal(net.IPv4zero.To4()) {
			dr = ip4.String()
		}
	}

	summary := "ospf hello, router-id " + routerID + ", area " + area + ", auth " + auth
	if dr != "" {
		summary += ", dr " + dr
	}

	// OSPF's IP TTL is protocol-fixed at 1 (link-local multicast), not an
	// initial-TTL OS signal, so it is deliberately not passed on.
	mac, srcIP, _ := srcAddrs(pkt)
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoOSPF,
		Iface:     f.Iface,
		SrcIP:     srcIP,
		SrcMAC:    mac,
		Role:      "network-device", // the speaker is a router
		// The auth mode rides in the service label (not only the Summary, which
		// no report shows), so "auth-none"/"auth-simple" surfaces as a finding.
		Service: "ospf-area-" + area + "/auth-" + auth,
		Summary: summary,
	}, true
}
