package protocols

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// NBTNS parses the NetBIOS Name Service (UDP 137). NBT-NS is not DNS; it uses
// its own header plus first-level-encoded NetBIOS names. A name registration,
// refresh or response reveals the source host's own NetBIOS name and its
// service suffix; a query reveals a name the host is looking for.
type NBTNS struct{}

// Protocol implements sensor.Parser.
func (NBTNS) Protocol() model.Protocol { return model.ProtoNBTNS }

// Parse implements sensor.Parser.
func (NBTNS) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 137 && u.DstPort != 137 {
		return nil, false
	}
	p := u.Payload
	if len(p) < 13 {
		return nil, false
	}

	flags := binary.BigEndian.Uint16(p[2:4])
	response := flags&0x8000 != 0
	opcode := byte((flags >> 11) & 0xF)

	name, suffix, ok := decodeNBName(p[12:])
	if !ok {
		return nil, false
	}

	mac, ip, ttl := srcAddrs(pkt)
	label := fmt.Sprintf("%s<%02x>", name, suffix)
	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoNBTNS,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		TTL:       ttl,
	}
	owner, statName := false, ""
	if response {
		owner, statName = nbnsOwnerAnswer(p, ip)
	}
	if statName != "" {
		// A node-status answer: its queried name is usually "*", so report
		// the host's own <00> name from the answer's name table.
		name, suffix = statName, 0x00
		label = fmt.Sprintf("%s<%02x>", name, suffix)
	}
	switch {
	case opcode == 6:
		// Name release (RFC 1002), request or response: the owner gives the
		// name up, so it is neither a query nor a name the host still holds.
		// Keep only the live host (IP/MAC); attribute no name.
		ev.Summary = "nbt-ns release " + label
	case response && !owner:
		// A response that does not come from the name's owner: a WINS server
		// answering a query or a registration (positive, negative or WACK)
		// names some other host, so attribute nothing but the live host.
		ev.Summary = "nbt-ns response " + label
	case opcode == 5 || opcode == 8 || opcode == 9 || opcode == 15 || response:
		// Registration (5), refresh (8, or 9 as its alternate code) or
		// multi-homed registration (15) — all sent by the name's owner — or an
		// answer the owner gave about itself (nbnsOwnerAnswer). The service
		// suffix says whether the name is the host's own name or a
		// domain/workgroup, and what the announcing host is.
		switch suffix {
		case 0x1b, 0x1c:
			// Domain master browser (1b) or domain-controllers group (1c): the
			// name is the DOMAIN, and the announcing host is a domain controller.
			ev.Domain = name
			ev.Role = "dc"
			ev.Summary = "nbt-ns announce " + label + " (dc)"
		case 0x1d, 0x1e:
			// Master browser (1d) / browser elections (1e): the name is the
			// workgroup, not a host.
			ev.Domain = name
			ev.Summary = "nbt-ns announce " + label
		default:
			// A host service suffix (e.g. 00 workstation, 20 file server): the
			// name is the host's own NetBIOS name.
			ev.Hostname = name
			ev.Service = label
			if suffix == 0x20 { // file server service
				ev.Role = "server"
			}
			ev.Summary = "nbt-ns announce " + label
		}
	default:
		// Query: the name belongs to the host being looked for, not the source.
		ev.Query = name
		ev.Summary = "nbt-ns query for " + label
	}
	return ev, true
}

// nbnsOwnerAnswer reports whether the NBT-NS response p was sent by the owner
// of the name it carries: a positive name-query answer (opcode 0) whose NB
// record lists the sender's own IP srcIP, or a node-status (NBSTAT) answer,
// which only the queried host itself gives. Anything else — registration
// responses, WACKs, negative answers, or an answer naming other addresses (a
// WINS server answering for a host) — is not the owner's. A layout this does
// not recognise is treated as not the owner's.
//
// For NBSTAT the queried name is usually the wildcard "*", so the host's own
// name is taken from the answer's node name table instead: statName is its
// first unique (non-group) <00> workstation name, and an NBSTAT answer
// without one is not attributed.
func nbnsOwnerAnswer(p []byte, srcIP string) (owner bool, statName string) {
	opcode := byte((binary.BigEndian.Uint16(p[2:4]) >> 11) & 0xF)
	rcode := p[3] & 0x0F
	if opcode != 0 || rcode != 0 || binary.BigEndian.Uint16(p[6:8]) == 0 {
		return false, "" // not a positive query answer (ANCOUNT == 0)
	}
	// Skip the answer's name: the 32-byte encoded label plus any NetBIOS
	// scope labels, up to the terminating zero.
	rr := 12
	for rr < len(p) && p[rr] != 0 {
		if p[rr]&0xC0 != 0 {
			return false, "" // compressed name: not a layout owners send
		}
		rr += 1 + int(p[rr])
	}
	rr++ // the terminating zero
	if rr+10 > len(p) {
		return false, ""
	}
	rdlen := int(binary.BigEndian.Uint16(p[rr+8 : rr+10]))
	rdata := p[rr+10:]
	if rdlen < len(rdata) {
		rdata = rdata[:rdlen]
	}
	switch binary.BigEndian.Uint16(p[rr : rr+2]) {
	case 0x0021: // NBSTAT: NUM_NAMES, then 18-byte entries (name16, flags2)
		if len(rdata) < 1 {
			return false, ""
		}
		n := int(rdata[0])
		for i := 0; i < n && 1+18*(i+1) <= len(rdata); i++ {
			e := rdata[1+18*i : 1+18*(i+1)]
			// A unique (not group, 0x80) workstation <00> name the host holds:
			// skip names in conflict (CNF 0x08) or being deregistered (DRG 0x10).
			if e[15] != 0x00 || e[16]&(0x80|0x10|0x08) != 0 {
				continue
			}
			if name := nbRawName(e[:15]); name != "" {
				return true, name
			}
		}
		return false, ""
	case 0x0020: // NB: flags(2) + IPv4(4) per address
		for i := 0; i+6 <= len(rdata); i += 6 {
			if net.IP(rdata[i+2:i+6]).String() == srcIP {
				return true, ""
			}
		}
	}
	return false, ""
}

// decodeNBName decodes a first-level-encoded NetBIOS name field. The field is
// a length byte (0x20) followed by 32 encoded bytes that map to 16 raw bytes:
// 15 name characters plus a 1-byte service suffix.
func decodeNBName(p []byte) (name string, suffix byte, ok bool) {
	if len(p) < 1 {
		return "", 0, false
	}
	l := int(p[0])
	if l != 32 || len(p) < 1+l {
		return "", 0, false
	}
	enc := p[1 : 1+l]
	raw := make([]byte, 16)
	for i := 0; i < 16; i++ {
		hi := enc[2*i] - 'A'
		lo := enc[2*i+1] - 'A'
		if hi > 15 || lo > 15 {
			return "", 0, false
		}
		raw[i] = hi<<4 | lo
	}
	return nbRawName(raw[:15]), raw[15], true
}

// nbRawName turns the 15 raw name bytes of a NetBIOS name into its name,
// without the space/NUL padding.
func nbRawName(raw []byte) string {
	return strings.TrimRight(string(raw), " \x00")
}
