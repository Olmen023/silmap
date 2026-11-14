package protocols

import (
	"encoding/binary"
	"strings"

	"github.com/google/gopacket"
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
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 138 && u.DstPort != 138 {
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
	domain := ""
	if len(p) >= 14+34 {
		if dn, _, ok := decodeNBName(p[14+34:]); ok {
			domain = dn
		}
	}

	mac, ip, ttl := srcAddrs(pkt)
	role, op := browseRole(p)
	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoBrowser,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		TTL:       ttl,
		Hostname:  name,
		Domain:    domain,
		Role:      role,
		Summary:   strings.TrimSpace("browser " + op + " " + role),
	}
	return ev, true
}

// browseRole locates the mailslot browse payload and, for announcement
// opcodes, decodes the ServerType flags into a role. Returns empty strings
// when the payload cannot be interpreted.
func browseRole(p []byte) (role, op string) {
	i := indexCI(p, "\\MAILSLOT\\BROWSE")
	if i < 0 {
		return "", ""
	}
	j := i + len("\\MAILSLOT\\BROWSE")
	for j < len(p) && p[j] == 0x00 { // skip null terminator + padding
		j++
	}
	if j >= len(p) {
		return "", ""
	}
	op = browseOp(p[j])
	switch p[j] {
	case 0x01, 0x0c, 0x0f: // host / domain / local-master announcement
		st := j + 24 // opcode(1)+update(1)+period(4)+servername(16)+osver(2)
		if st+4 <= len(p) {
			role = serverTypeRole(binary.LittleEndian.Uint32(p[st : st+4]))
		}
	}
	return role, op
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
		svDomainCtrl  = 0x00000010
		svDomainBak   = 0x00000020
	)
	switch {
	case flags&(svDomainCtrl|svDomainBak) != 0:
		return "dc"
	case flags&svServer != 0:
		return "server"
	case flags&svWorkstation != 0:
		return "workstation"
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
