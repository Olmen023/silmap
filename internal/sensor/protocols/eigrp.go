package protocols

import (
	"encoding/binary"
	"fmt"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// EIGRP parses Cisco EIGRP Hello packets (IP protocol 88, multicast
// 224.0.0.10). Every EIGRP router multicasts Hellos on each enabled segment,
// so a passive listener learns a router's autonomous-system number, its
// IOS/EIGRP release, and — a classic pentest finding — whether EIGRP
// authentication is enabled; no authentication invites route injection.
// silmap only decodes the received frame; it never speaks EIGRP.
//
// The 20-byte EIGRP header and its TLVs are parsed here by hand. gopacket has
// no length-safe EIGRP layer, and the Authentication TLV carries the key ID
// and digest after the auth type, which silmap must never retain.
type EIGRP struct{}

// Protocol implements sensor.Parser.
func (EIGRP) Protocol() model.Protocol { return model.ProtoEIGRP }

// Parse implements sensor.Parser.
func (EIGRP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()
	l := pkt.Layer(layers.LayerTypeIPv4)
	if l == nil {
		return nil, false
	}
	ip := l.(*layers.IPv4)
	if ip.Protocol != layers.IPProtocol(88) { // EIGRP (gopacket has no named constant)
		return nil, false
	}
	if tunnelled(pkt) {
		return nil, false
	}
	b := ip.Payload

	// EIGRP header, 20 bytes: version(1)=2, opcode(1)=Hello, checksum(2),
	// flags(4), sequence(4), ack(4), virtual router id(2), autonomous system(2).
	if len(b) < 20 {
		return nil, false
	}
	if b[0] != 2 { // EIGRP version 2
		return nil, false
	}
	if b[1] != 5 { // Hello
		return nil, false
	}
	asn := binary.BigEndian.Uint16(b[18:20])

	// TLVs from offset 20. Every slice is bounds-checked, and a TLV header or
	// value that would run past the payload stops the loop, keeping what parsed
	// so far — the header alone is enough for a Hello.
	var (
		auth = "none"
		hold uint16
		ios  string
	)
	i := 20
	for n := 0; n < 64 && i+4 <= len(b); n++ {
		typ := binary.BigEndian.Uint16(b[i : i+2])
		length := binary.BigEndian.Uint16(b[i+2 : i+4])
		if length < 4 { // length includes the 4-byte header
			break
		}
		if i+int(length) > len(b) {
			break
		}
		val := b[i+4 : i+int(length)]
		i += int(length)
		switch typ {
		case 0x0001: // Parameters: K1..K5 (5), reserved (1), hold time (2)
			if len(val) >= 8 {
				hold = binary.BigEndian.Uint16(val[6:8])
			}
		case 0x0002: // Authentication: read only the auth type, never the key/digest
			// A TLV too short to hold its type is still authentication of an
			// unknown type: the sender did send one, so it is not "none".
			auth = "unknown"
			if len(val) >= 2 {
				switch binary.BigEndian.Uint16(val[0:2]) {
				case 2:
					auth = "md5"
				case 3:
					auth = "sha256"
				}
			}
		case 0x0004: // Software version: IOS release, then EIGRP TLV version
			if len(val) >= 4 {
				ios = fmt.Sprintf("ios %d.%d, eigrp tlv %d.%d", val[0], val[1], val[2], val[3])
			}
		}
	}

	// A packet cut or malformed at the Authentication TLV still shows that the
	// sender sent one: the auth type is unknown, not "none".
	if auth == "none" && i+2 <= len(b) && binary.BigEndian.Uint16(b[i:i+2]) == 0x0002 {
		auth = "unknown"
	}

	summary := fmt.Sprintf("eigrp hello, as %d, auth %s", asn, auth)
	if hold != 0 {
		summary += fmt.Sprintf(", hold %ds", hold)
	}
	if ios != "" {
		summary += ", " + ios
	}

	// EIGRP's IP TTL is protocol-fixed at 2 (multicast to 224.0.0.10), not an
	// initial-TTL OS signal, so it is deliberately not passed on.
	mac, srcIP, _ := srcAddrs(pkt)
	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoEIGRP,
		Iface:     f.Iface,
		SrcIP:     srcIP,
		SrcMAC:    mac,
		Role:      "network-device", // the speaker is a router
		// The auth mode rides in the service label (not only the Summary, which
		// no report shows), so "auth-none" surfaces as a route-injection finding.
		Service: fmt.Sprintf("eigrp-as-%d/auth-%s", asn, auth),
		Summary: summary,
	}
	// An ACK is a Hello opcode with a non-zero acknowledgment number and no
	// TLVs (RFC 7868 section 6), so its missing Authentication TLV says nothing.
	if auth == "none" && i == 20 && binary.BigEndian.Uint32(b[12:16]) != 0 {
		ev.Service = ""
		ev.Summary = fmt.Sprintf("eigrp ack, as %d", asn)
	}
	return ev, true
}
