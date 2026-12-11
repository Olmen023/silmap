package protocols

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// dtpSNAPType is the SNAP protocol ID Cisco assigns to DTP (CDP uses 0x2000).
const dtpSNAPType = 0x2004

// dtpMaxTLVs bounds the TLV walk so a crafted frame cannot make it loop long.
const dtpMaxTLVs = 32

// dtpMaxDomain caps the VTP domain name copied into the summary.
const dtpMaxDomain = 64

// DTP parses Cisco Dynamic Trunking Protocol frames (802.3/LLC/SNAP, OUI
// 00:00:0c, protocol 0x2004, multicast 01:00:0c:cc:cc:cc). Cisco switch ports
// that negotiate trunking send DTP unprompted; a port whose administrative mode
// is desirable or auto will form a trunk with anyone who answers, which lets an
// attacker spoof a switch and hop VLANs — a classic layer-2 pentest finding.
// DTP also leaks the VTP domain name. silmap only decodes the received frame;
// it never sends DTP.
type DTP struct{}

// Protocol implements sensor.Parser.
func (DTP) Protocol() model.Protocol { return model.ProtoDTP }

// Parse implements sensor.Parser.
func (DTP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	l := pkt.Layer(layers.LayerTypeSNAP)
	if l == nil {
		return nil, false
	}
	snap := l.(*layers.SNAP)
	// gopacket maps the SNAP type to an EtherType without checking the OUI, so
	// both the Cisco OUI and the DTP protocol ID are checked here.
	if !bytes.Equal(snap.OrganizationalCode, []byte{0x00, 0x00, 0x0c}) || snap.Type != dtpSNAPType {
		return nil, false
	}
	p := snap.Payload
	// p[0] is the DTP version; the header alone is enough for an event. The
	// version is not validated strictly: whatever TLVs parse are kept.
	if len(p) < 1 {
		return nil, false
	}

	var (
		domain    string
		status    byte
		hasStatus bool
		typ       byte
		hasType   bool
	)
	// TLVs: type(2) + length(2, including the 4-byte header) + value. A length
	// below 4 or past the payload stops the walk, keeping what parsed so far.
	i := 1
	for n := 0; n < dtpMaxTLVs && i+4 <= len(p); n++ {
		t := binary.BigEndian.Uint16(p[i : i+2])
		length := int(binary.BigEndian.Uint16(p[i+2 : i+4]))
		if length < 4 || i+length > len(p) {
			break
		}
		val := p[i+4 : i+length]
		i += length
		switch t {
		case 0x0001: // VTP domain name, possibly NUL-padded
			d := strings.TrimRight(string(val), "\x00")
			if len(d) > dtpMaxDomain {
				d = d[:dtpMaxDomain]
			}
			domain = d
		case 0x0002: // status: admin mode (bits 0-2) + trunk bit (0x80)
			if len(val) >= 1 {
				status, hasStatus = val[0], true
			}
		case 0x0003: // DTP type
			if len(val) >= 1 {
				typ, hasType = val[0], true
			}
		}
		// 0x0004 (neighbor MAC) is ignored: the sender MAC comes from Ethernet.
	}

	mode := "unknown"
	if hasStatus {
		mode = dtpMode(status)
	}
	oper := "access"
	if hasStatus && status&0x80 != 0 {
		oper = "trunk"
	}

	summary := "dtp, mode " + mode + ", " + oper
	if domain != "" {
		summary += ", vtp domain " + domain
	}
	if hasType {
		summary += fmt.Sprintf(", type 0x%02x", typ)
	}

	mac := ""
	if e := pkt.Layer(layers.LayerTypeEthernet); e != nil {
		mac = e.(*layers.Ethernet).SrcMAC.String()
	}
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoDTP,
		Iface:     f.Iface,
		SrcMAC:    mac,
		Role:      "network-device", // the sender is a switch port
		Service:   "dtp-" + mode + "/" + oper,
		Summary:   summary,
	}, true
}

// dtpMode maps the administrative-mode bits (0-2) of the DTP status byte.
func dtpMode(status byte) string {
	switch status & 0x07 {
	case 1:
		return "on"
	case 2:
		return "off"
	case 3:
		return "desirable"
	case 4:
		return "auto"
	case 5:
		return "nonegotiate"
	}
	return "unknown"
}
