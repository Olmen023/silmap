package protocols

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// vtpSNAPType is the SNAP protocol ID Cisco assigns to VTP (DTP is 0x2004).
const vtpSNAPType = 0x2003

// vtpMaxDomain is the size of the fixed VTP domain-name field.
const vtpMaxDomain = 32

// vtpMaxEntries bounds the Subset VLAN-entry walk.
const vtpMaxEntries = 1024

// vtpMaxNames caps how many VLAN names go into the summary.
const vtpMaxNames = 8

// vtpMaxName caps each VLAN name copied into the summary.
const vtpMaxName = 32

// VTP message codes.
const (
	vtpSummary = 1
	vtpSubset  = 2
	vtpRequest = 3
	vtpJoin    = 4
)

// VTP parses Cisco VLAN Trunking Protocol frames (802.3/LLC/SNAP, OUI
// 00:00:0c, protocol 0x2003, multicast 01:00:0c:cc:cc:cc). Switches send VTP
// on their trunks unprompted: the domain name, the configuration revision, the
// last updater's IP and, in Subset Advertisements, the domain's VLAN list — a
// passive VLAN inventory for planning an authorized engagement. A high revision
// marks the domain a rogue "VTP bombing" switch would wipe. silmap only
// decodes the received frame; it never sends VTP. The MD5 digest is never read.
// VTPv3 Summary and Subset use another layout and are not decoded: they yield
// a minimal event (the "vtp-v3" service and the switch role, no domain, VLANs or
// revision) so a v3-only switch still shows up. v3 Requests and Joins share the
// v1/v2 header and are decoded.
type VTP struct{}

// Protocol implements sensor.Parser.
func (VTP) Protocol() model.Protocol { return model.ProtoVTP }

// Parse implements sensor.Parser.
func (VTP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()
	l := pkt.Layer(layers.LayerTypeSNAP)
	if l == nil {
		return nil, false
	}
	snap := l.(*layers.SNAP)
	// gopacket maps the SNAP type to an EtherType without checking the OUI, so
	// both the Cisco OUI and the VTP protocol ID are checked here.
	if !bytes.Equal(snap.OrganizationalCode, []byte{0x00, 0x00, 0x0c}) || snap.Type != vtpSNAPType {
		return nil, false
	}
	p := snap.Payload
	if len(p) < 2 {
		return nil, false
	}
	ver, code := p[0], p[1]
	if ver < 1 || ver > 3 {
		return nil, false
	}
	prefix := fmt.Sprintf("vtp v%d", ver)

	var (
		summary    string
		vtpDomLine string
		vtpUpdater string
		vlans      []uint16
	)
	switch {
	case ver == 3 && (code == vtpSummary || code == vtpSubset):
		// VTPv3 lays out Summary and Subset differently and they are not
		// decoded: only the message kind is reported, nothing read past p[1].
		kind := "summary"
		if code == vtpSubset {
			kind = "subset"
		}
		summary = prefix + " " + kind
	case code == vtpSummary:
		if len(p) < 40 {
			return nil, false
		}
		dom := vtpDomain(p)
		rev := fmt.Sprintf("revision %d", binary.BigEndian.Uint32(p[36:40]))
		summary = prefix + " summary" + vtpDomainPart(dom) + ", " + rev
		// 0.0.0.0 means the domain has no recorded updater: it is no address,
		// so it is not reported (the scope filter would count it as removed).
		if len(p) >= 44 {
			if u := net.IP(p[40:44]); !u.IsUnspecified() {
				vtpUpdater = u.String()
				summary += ", updater " + vtpUpdater
			}
		}
		if dom != "" {
			vtpDomLine = dom + " (" + rev + ")"
		} else {
			vtpUpdater = "" // only reported as part of a domain line
		}
		// p[44:56] is the update timestamp and p[56:72] the MD5 digest; neither
		// is read (the digest must never be copied out of the frame).
	case code == vtpSubset:
		if len(p) < 40 {
			return nil, false
		}
		var names []string
		vlans, names = vtpEntries(p[40:])
		summary = prefix + " subset" + vtpDomainPart(vtpDomain(p))
		summary += fmt.Sprintf(", revision %d, %d vlans", binary.BigEndian.Uint32(p[36:40]), len(vlans))
		if len(names) > 0 {
			summary += ": " + strings.Join(names, ", ")
		}
	case code == vtpRequest, code == vtpJoin:
		kind := "request"
		if code == vtpJoin {
			kind = "join"
		}
		summary = prefix + " " + kind + vtpDomainPart(vtpDomain(p))
	default:
		return nil, false
	}

	mac := ""
	if e := pkt.Layer(layers.LayerTypeEthernet); e != nil {
		mac = e.(*layers.Ethernet).SrcMAC.String()
	}
	return &model.Event{
		Timestamp:  f.Time,
		Protocol:   model.ProtoVTP,
		Iface:      f.Iface,
		SrcMAC:     mac,
		Role:       "network-device", // the sender is a switch
		Service:    fmt.Sprintf("vtp-v%d", ver),
		VLANs:      vlans,
		VTPDomain:  vtpDomLine,
		VTPUpdater: vtpUpdater,
		Summary:    summary,
	}, true
}

// vtpDomain returns the domain name from p[3] (length) and p[4:36] (field),
// using only the first length bytes and dropping NUL padding. It returns ""
// when the bytes are missing.
func vtpDomain(p []byte) string {
	if len(p) < 4 {
		return ""
	}
	n := int(p[3])
	if n > vtpMaxDomain {
		n = vtpMaxDomain
	}
	if 4+n > len(p) {
		return ""
	}
	return vtpPrintable(p[4 : 4+n])
}

// vtpDomainPart renders the ", domain <d>" summary fragment, or "" when empty.
func vtpDomainPart(d string) string {
	if d == "" {
		return ""
	}
	return ", domain " + d
}

// vtpEntries walks the Subset VLAN-info entries. Each entry starts with its
// total length (including that byte); a length below the 12-byte fixed part or
// past the payload stops the walk, keeping what parsed so far. Only Ethernet
// entries (type 1) are kept. It returns their VLAN IDs in 1..4094,
// deduplicated and sorted, and up to vtpMaxNames names of those entries for
// the summary.
func vtpEntries(b []byte) ([]uint16, []string) {
	seen := map[uint16]bool{}
	var (
		ids   []uint16
		names []string
	)
	off := 0
	for n := 0; n < vtpMaxEntries && off+12 <= len(b); n++ {
		elen := int(b[off])
		if elen < 12 || off+elen > len(b) {
			break
		}
		e := b[off : off+elen]
		off += elen
		// Only Ethernet VLANs (type 1) count: the FDDI / Token Ring defaults
		// (1002–1005) every Catalyst carries would otherwise show everywhere.
		if e[2] != 1 {
			continue
		}
		id := binary.BigEndian.Uint16(e[4:6])
		if id < 1 || id > 4094 || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
		if len(names) < vtpMaxNames {
			end := 12 + int(e[3])
			if end > len(e) {
				end = len(e)
			}
			raw := e[12:end]
			if len(raw) > vtpMaxName {
				raw = raw[:vtpMaxName]
			}
			if name := vtpPrintable(raw); name != "" {
				names = append(names, name)
			}
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, names
}

// vtpPrintable keeps only the printable ASCII bytes of b (dropping NUL padding
// and control bytes).
func vtpPrintable(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}
