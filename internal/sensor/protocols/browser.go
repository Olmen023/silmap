package protocols

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// Browser parses Windows Computer Browser announcements, carried as mailslot
// writes inside NetBIOS datagrams (UDP 138). The robust signal is the source
// NetBIOS name in the datagram header (the announcing host). Best-effort, it
// also reads the ServerType flags from the browse payload to classify the
// host's role (dc / server / workstation).
type Browser struct{}

// Protocol implements sensor.Parser.
func (Browser) Protocol() model.Protocol { return model.ProtoBrowser }

// Parse implements sensor.Parser.
func (Browser) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 138 && u.DstPort != 138 {
		return nil, false
	}
	if tunnelled(pkt) || mappedSource(pkt) {
		return nil, false
	}
	p := u.Payload

	// NetBIOS datagram header is 14 bytes; the source NetBIOS name follows,
	// but only for the datagram message types (0x10-0x12).
	if len(p) < 15 || p[0] < 0x10 || p[0] > 0x12 {
		return nil, false
	}
	name, _, ok := decodeNBName(p[14:])
	if !ok {
		return nil, false
	}

	// The destination NetBIOS name (after the 34-byte source name field) is
	// the workgroup/domain the host announces into.
	// "__MSBROWSE__" is the master-browser group, not a workgroup. The name is
	// taken as the domain only when it names a group or domain (browserGroupDest):
	// a direct datagram to a host name (a DC's reply to CLIENT7<00>) is not the
	// sender's domain.
	domain := ""
	if len(p) >= 14+34 {
		if dn, suf, ok := decodeNBName(p[14+34:]); ok && !strings.Contains(dn, "__MSBROWSE__") && browserGroupDest(p[0], suf) {
			domain = dn
		}
	}

	mac, ip, ttl := srcAddrs(pkt)
	role, op, osHint := browseAnnounce(p, ttl)
	if op == "domain-announce" {
		// A DomainAnnouncement goes to __MSBROWSE__<01>; the workgroup or
		// domain it announces is carried in the payload's ServerName field.
		domain = browseDomainName(p)
	}
	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoBrowser,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		TTL:       ttl,
		Routed:    routed(pkt),
		Hostname:  name,
		Domain:    domain,
		Role:      role,
		OSHint:    osHint,
		Summary:   strings.TrimSpace("browser " + op + " " + role),
	}
	return ev, true
}

// browserGroupDest reports whether a datagram's destination NetBIOS name (type
// msgType, suffix suf) names a group or domain. The 0x1b, 0x1c, 0x1d and 0x1e
// suffixes always do; <00> is a workgroup name only for a group (0x11) or
// broadcast (0x12) datagram, since for a direct unique datagram (0x10) it is a
// host's name. Anything else (<20>, <03>, ...) names a host or a service.
func browserGroupDest(msgType, suf byte) bool {
	switch suf {
	case 0x1b, 0x1c, 0x1d, 0x1e:
		return true
	case 0x00:
		return msgType == 0x11 || msgType == 0x12
	}
	return false
}

// svTypeServerUnix is SV_TYPE_SERVER_UNIX (Unix or Samba server).
const svTypeServerUnix = 0x00000800

// browseRole is browseAnnounce without a known TTL (only the ServerType check
// can drop the OS hint).
func browseRole(p []byte) (role, op, osHint string) {
	return browseAnnounce(p, 0)
}

// browseAnnounce locates the mailslot browse payload and, for announcement
// opcodes, decodes the ServerType flags into a role and the announced OS
// major/minor version into an OS hint. The announced version looks like a
// Windows version number, but Samba announces 4.9 by default (configurable),
// so the hint is dropped when the announcer is not Windows: the IP TTL is
// 1..64 (the broadcast is normally not routed, and a Windows TTL of 128 stays
// above 64 across any realistic hop count; 0 means unknown) or ServerType
// carries SV_TYPE_SERVER_UNIX. Known limit, accepted: Windows 95 / NT 3.51
// (TTL 32) and Windows with DefaultTTL 64 lose the hint, since no claim beats
// a false one. Returns empty strings when the payload cannot be interpreted.
func browseAnnounce(p []byte, ttl uint8) (role, op, osHint string) {
	i := indexCI(p, "\\MAILSLOT\\BROWSE")
	if i < 0 {
		return "", "", ""
	}
	j := i + len("\\MAILSLOT\\BROWSE")
	for j < len(p) && p[j] == 0x00 { // skip null terminator + padding
		j++
	}
	if j >= len(p) {
		return "", "", ""
	}
	op = browseOp(p[j])
	switch p[j] {
	case 0x01, 0x0c, 0x0f: // host / domain / local-master announcement
		// opcode(1)+update(1)+period(4)+servername(16) → osver(2) → servertype(4)
		if j+24 <= len(p) {
			osHint = browseOSVersion(p[j+22], p[j+23])
		}
		if st := j + 24; st+4 <= len(p) {
			flags := binary.LittleEndian.Uint32(p[st : st+4])
			role = serverTypeRole(flags)
			if flags&svTypeServerUnix != 0 {
				osHint = ""
			}
		}
		if ttl >= 1 && ttl <= 64 {
			osHint = ""
		}
	}
	return role, op, osHint
}

// browseDomainName returns the ServerName field of a DomainAnnouncement
// (opcode 0x0c) — there it holds the announced workgroup/domain — or "" when
// the payload is not one or is cut short. The field is 16 bytes,
// NUL-terminated: opcode(1)+update(1)+period(4)+servername(16).
func browseDomainName(p []byte) string {
	i := indexCI(p, "\\MAILSLOT\\BROWSE")
	if i < 0 {
		return ""
	}
	j := i + len("\\MAILSLOT\\BROWSE")
	for j < len(p) && p[j] == 0x00 { // skip null terminator + padding
		j++
	}
	if j+22 > len(p) || p[j] != 0x0c {
		return ""
	}
	sn := p[j+6 : j+22]
	if k := bytes.IndexByte(sn, 0x00); k >= 0 {
		sn = sn[:k]
	}
	return strings.TrimSpace(string(sn))
}

// browseOSVersion renders the Windows version an announcement carries as an OS
// hint (a Windows family; non-Windows announcers are filtered earlier) with the marketing name when known. major 0
// means the field was absent.
func browseOSVersion(major, minor byte) string {
	if major == 0 {
		return ""
	}
	name := map[[2]byte]string{
		{5, 0}:  "Windows 2000",
		{5, 1}:  "Windows XP",
		{5, 2}:  "Windows Server 2003",
		{6, 0}:  "Windows Vista / Server 2008",
		{6, 1}:  "Windows 7 / Server 2008 R2",
		{6, 2}:  "Windows 8 / Server 2012",
		{6, 3}:  "Windows 8.1 / Server 2012 R2",
		{10, 0}: "Windows 10/11 / Server 2016+",
	}[[2]byte{major, minor}]
	if name == "" {
		return fmt.Sprintf("Windows %d.%d", major, minor)
	}
	return name
}

func browseOp(c byte) string {
	switch c {
	case 0x01:
		return "host-announce"
	case 0x02:
		return "announce-request"
	case 0x08:
		return "election"
	case 0x0c:
		return "domain-announce"
	case 0x0d:
		return "master-announce"
	case 0x0f:
		return "local-master-announce"
	}
	return "announce"
}

func serverTypeRole(flags uint32) string {
	const (
		svWorkstation = 0x00000001
		svServer      = 0x00000002
		// SV_TYPE_DOMAIN_CTRL and SV_TYPE_DOMAIN_BAKCTRL from lmserver.h
		// (MS-BRWS ServerType). 0x20 is SV_TYPE_TIME_SOURCE, not a DC.
		svDomainCtrl = 0x00000008
		svDomainBak  = 0x00000010
		// SV_TYPE_SERVER_NT: a Windows NT server edition. Windows desktops
		// also set the Server bit (Windows 10 announces 0x00011003), so the
		// bare Server bit says nothing about the host being a server.
		svServerNT = 0x00008000
	)
	switch {
	case flags&(svDomainCtrl|svDomainBak) != 0:
		return "dc"
	case flags&svServerNT != 0:
		return "server"
	case flags&svWorkstation != 0:
		return "workstation"
	case flags&svServer != 0:
		return "server" // Server bit alone (Server bit without Workstation, e.g. a non-Windows SMB server)
	}
	return ""
}

// indexCI is a case-insensitive ASCII substring search over a byte slice.
func indexCI(hay []byte, needle string) int {
	n := len(needle)
	if n == 0 || len(hay) < n {
		return -1
	}
	for i := 0; i+n <= len(hay); i++ {
		match := true
		for k := 0; k < n; k++ {
			a, b := hay[i+k], needle[k]
			if a >= 'a' && a <= 'z' {
				a -= 32
			}
			if b >= 'a' && b <= 'z' {
				b -= 32
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
