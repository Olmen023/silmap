package protocols

import (
	"encoding/binary"
	"net"
	"strings"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// MNDP parses MikroTik Neighbor Discovery Protocol announcements. RouterOS
// devices broadcast them every ~60 s on UDP port 5678 (IPv4 dst
// 255.255.255.255). Each announcement leaks the router's identity (hostname),
// its exact board model and its RouterOS version — the version maps straight to
// known RouterOS/Winbox CVEs, which is what a pentester wants. silmap only
// decodes the received frame; it never speaks MNDP.
type MNDP struct{}

// Protocol implements sensor.Parser.
func (MNDP) Protocol() model.Protocol { return model.ProtoMNDP }

// Parse implements sensor.Parser.
func (MNDP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()
	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 5678 && u.DstPort != 5678 {
		return nil, false
	}
	if tunnelled(pkt) || mappedSource(pkt) {
		return nil, false
	}
	// An unspecified IPv6 source is not attributable and must not bypass the
	// IPv6 scope gating (no IPv4 TLV fallback either).
	if l6 := pkt.Layer(layers.LayerTypeIPv6); l6 != nil && l6.(*layers.IPv6).SrcIP.IsUnspecified() {
		return nil, false
	}
	p := u.Payload

	// A Winbox/neighbor discovery REQUEST is a bare 4-byte payload (header +
	// sequence, no TLVs): that is a query, not an announcement.
	if len(p) == 4 {
		return nil, false
	}

	// Header (2 bytes) and sequence number (2 bytes) are ignored; the TLVs
	// follow. Every slice is bounds-checked, and a TLV header or value that
	// would run past the payload stops the loop, keeping what parsed so far.
	i := 4
	var (
		identity string
		version  string
		board    string
		tlvIPv4  string
	)
	for n := 0; n < 64 && i+4 <= len(p); n++ {
		typ := binary.BigEndian.Uint16(p[i : i+2])
		length := binary.BigEndian.Uint16(p[i+2 : i+4])
		valStart := i + 4
		valEnd := valStart + int(length)
		if valEnd > len(p) {
			break
		}
		val := p[valStart:valEnd]
		i = valEnd
		switch typ {
		case 5: // Identity (hostname)
			identity = string(val)
		case 7: // Version (e.g. "6.49.10 (long-term)")
			version = string(val)
		case 12: // Board (e.g. "RB951Ui-2HnD")
			board = string(val)
		case 17: // IPv4 address
			if len(val) == 4 {
				if v4 := net.IP(append([]byte(nil), val...)).To4(); v4 != nil && !v4.IsUnspecified() {
					tlvIPv4 = v4.String()
				}
			}
		}
	}

	// An announcement must leak at least one identifying field; a payload with
	// none (e.g. truncated past the header, or an unknown-only TLV set) is not
	// an announcement we can attribute.
	if identity == "" && board == "" && version == "" {
		return nil, false
	}

	// MNDP's IP TTL is protocol-fixed (broadcast announcements), not an
	// initial-TTL OS signal, so it is deliberately not passed on.
	mac, srcIP, _ := srcAddrs(pkt)
	// Some RouterOS announcements source from 0.0.0.0; when the packet carries
	// no usable source IP, fall back to the address the IPv4 TLV advertises.
	if (srcIP == "" || srcIP == "0.0.0.0") && tlvIPv4 != "" {
		srcIP = tlvIPv4
	}
	// Still 0.0.0.0: the interface has no IPv4 address. Keep the router by
	// MAC, as a DHCP Discover from 0.0.0.0 is kept, not as host "0.0.0.0".
	if srcIP == "0.0.0.0" {
		srcIP = ""
	}

	osHint := ""
	if version != "" {
		osHint = "RouterOS " + version
	}
	service := ""
	if version != "" {
		if tok := strings.Fields(version); len(tok) > 0 {
			service = "routeros-" + tok[0]
		}
	}

	var parts []string
	if identity != "" {
		parts = append(parts, identity)
	}
	if board != "" {
		parts = append(parts, "board "+board)
	}
	if version != "" {
		parts = append(parts, "routeros "+version)
	}

	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoMNDP,
		Iface:     f.Iface,
		SrcIP:     srcIP,
		SrcMAC:    mac,
		Hostname:  identity,
		Device:    board,
		Role:      "network-device", // the speaker is a router
		OSHint:    osHint,
		Service:   service,
		Summary:   "mndp " + strings.Join(parts, ", "),
	}, true
}
