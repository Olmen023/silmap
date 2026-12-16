package protocols

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// DHCPv6 parses DHCPv6 (RFC 8415) client/server messages on UDP 546/547. It is
// the IPv6 counterpart of the DHCPv4 parser, with the same trust split:
//
//   - A client message (Solicit, Request, ...) names the CLIENT: its host name
//     (Client FQDN) and its OS (Vendor Class) come from it. Nothing about the
//     network (DNS servers, search domain, DHCP server) is taken from it, so a
//     crafted client packet cannot inject a fake resolver.
//   - A server message (Advertise, Reply) names the network infrastructure: the
//     DNS servers and the search domain it announces. DHCPServer is NOT set:
//     a relay agent answers from its own address and the Server ID (a DUID)
//     cannot tell it from a server, so the Service says "server or relay".
//
// The client's MAC is the Ethernet source, never the one inside a DUID-LL or
// DUID-LLT (it can name another interface, or be forged), and the addresses a
// server assigns (IA_NA, IA_TA, IA Address) are not turned into hosts: nothing
// binds them to the client. Relay-Forward and Relay-Reply (relay agents,
// 547 to 547) are not parsed.
//
// Only gopacket's Ethernet and fixed IPv6 header are used; the extension
// headers, the UDP header, the message and its options are parsed BY HAND with
// a bounds check before every slice.
type DHCPv6 struct{}

// Protocol implements sensor.Parser.
func (DHCPv6) Protocol() model.Protocol { return model.ProtoDHCPv6 }

// DHCPv6 UDP ports (client, server) and the caps on what one message yields.
const (
	dhcp6ClientPort = 546
	dhcp6ServerPort = 547
	dhcp6MaxOptions = 64
	dhcp6MaxDNS     = 8
	dhcp6MaxDUIDHex = 32 // bytes of a DUID kept in the Summary
	dhcp6MaxOSHint  = 64
)

// DHCPv6 option codes read here.
const (
	dhcp6OptClientID    = 1
	dhcp6OptServerID    = 2
	dhcp6OptVendorClass = 16
	dhcp6OptDNS         = 23
	dhcp6OptDomainList  = 24
	dhcp6OptClientFQDN  = 39
)

// dhcp6Names maps a message type to its name for the Summary.
var dhcp6Names = map[byte]string{
	1: "solicit", 2: "advertise", 3: "request", 4: "confirm", 5: "renew",
	6: "rebind", 7: "reply", 8: "release", 9: "decline", 10: "reconfigure",
	11: "information-request",
}

// dhcp6FromClient reports whether a message type is sent by a client.
func dhcp6FromClient(t byte) bool {
	switch t {
	case 1, 3, 4, 5, 6, 8, 9, 11:
		return true
	}
	return false
}

// dhcp6FromServer reports whether a message type is sent by a server.
func dhcp6FromServer(t byte) bool { return t == 2 || t == 7 || t == 10 }

// Parse implements sensor.Parser.
func (DHCPv6) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)
	ip6, sport, dport, msg, ok := udp6(pkt)
	if !ok || len(msg) < 4 {
		return nil, false
	}
	// Client to server is 546 to 547 and server to client 547 to 546; anything
	// else (547 to 547 between relays, another port) is not parsed.
	var fromClient bool
	switch {
	case sport == dhcp6ClientPort && dport == dhcp6ServerPort:
		fromClient = true
	case sport == dhcp6ServerPort && dport == dhcp6ClientPort:
	default:
		return nil, false
	}
	// The message type must belong to the direction: a server message on the
	// client ports (or the reverse) is forged or corrupt. Relay-Forward (12)
	// and Relay-Reply (13) fall out here too.
	typ := msg[0]
	if fromClient && !dhcp6FromClient(typ) || !fromClient && !dhcp6FromServer(typ) {
		return nil, false
	}
	// A multicast, loopback or unspecified source is never a sender; an
	// IPv4-mapped one (::ffff:a.b.c.d) is printed as plain "a.b.c.d" and would
	// pass for an IPv4 host.
	if ip6.SrcIP.IsMulticast() || ip6.SrcIP.IsLoopback() || ip6.SrcIP.IsUnspecified() || mapped6(ip6.SrcIP) {
		return nil, false
	}

	mac, _, _ := srcAddrs(pkt)
	srcIP := ip6.SrcIP.String()
	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoDHCPv6,
		Iface:     f.Iface,
		SrcIP:     srcIP,
		SrcMAC:    mac,
	}
	summary := "dhcpv6 " + dhcp6Names[typ]
	opts := dhcp6Options(msg[4:], dhcp6MaxOptions)

	// The DUID is only reported in the Summary, never bound to an address or
	// to a MAC.
	wantID := uint16(dhcp6OptServerID)
	if fromClient {
		wantID = dhcp6OptClientID
	}
	for _, o := range opts {
		if o.code == wantID && typ != 10 {
			if d := dhcp6DUID(o.value); d != "" {
				summary += ", " + d
				break
			}
		}
	}

	if fromClient {
		// The client's identity travels in any of its messages.
		for _, o := range opts {
			switch o.code {
			case dhcp6OptClientFQDN:
				if ev.Hostname == "" {
					ev.Hostname = dhcp6Hostname(o.value)
				}
			case dhcp6OptVendorClass:
				if ev.OSHint == "" {
					ev.OSHint = dhcp6VendorClass(o.value)
				}
			}
		}
	} else if typ != 10 {
		// Network infrastructure comes only from a server's Advertise or
		// Reply. A Reconfigure is summary only. The assigned addresses
		// (IA_NA, IA_TA, IA Address) are skipped on purpose.
		ev.Service = "dhcpv6-server-or-relay" // a relay agent sends from its own address, with no way to tell
		for _, o := range opts {
			switch o.code {
			case dhcp6OptDNS:
				if len(o.value)%net.IPv6len != 0 {
					continue
				}
				for i := 0; i+net.IPv6len <= len(o.value) && len(ev.Resolvers) < dhcp6MaxDNS; i += net.IPv6len {
					if a := o.value[i : i+net.IPv6len]; dhcp6HostAddr(a) {
						ev.Resolvers = append(ev.Resolvers, ipv6String(a))
					}
				}
			case dhcp6OptDomainList:
				if ev.NetDomain == "" {
					ev.NetDomain = dnsLabelName(o.value)
				}
			}
		}
	}
	ev.Summary = summary
	return ev, true
}

// dhcp6Option is one option: its code and the value bytes after the 4-byte
// code/length header.
type dhcp6Option struct {
	code  uint16
	value []byte
}

// dhcp6Options walks the option region of a message. A length that runs past
// the end stops parsing (what was read before is kept); at most max options
// are returned.
func dhcp6Options(b []byte, max int) []dhcp6Option {
	var opts []dhcp6Option
	for i := 0; i+4 <= len(b) && len(opts) < max; {
		n := int(binary.BigEndian.Uint16(b[i+2 : i+4]))
		if i+4+n > len(b) {
			break
		}
		opts = append(opts, dhcp6Option{code: binary.BigEndian.Uint16(b[i : i+2]), value: b[i+4 : i+4+n]})
		i += 4 + n
	}
	return opts
}

// dhcp6DUID renders a DUID for the Summary: its type name and up to 32 bytes
// of hex without colons (the sensor's IP-literal scrubber could take
// "00:01:..." for an IPv6 address). It returns "" for a DUID too short to carry
// a type.
func dhcp6DUID(v []byte) string {
	if len(v) < 2 {
		return ""
	}
	kind := "other"
	switch binary.BigEndian.Uint16(v[:2]) {
	case 1:
		kind = "llt"
	case 2:
		kind = "en"
	case 3:
		kind = "ll"
	case 4:
		kind = "uuid"
	}
	if len(v) > dhcp6MaxDUIDHex {
		v = v[:dhcp6MaxDUIDHex]
	}
	return "duid-" + kind + " " + hex.EncodeToString(v)
}

// dhcp6Hostname decodes a Client FQDN option value (flags byte, then a possibly
// partial DNS-label name) into the whole name ("pc1.corp.example", or "pc1"),
// as mDNS and LLMNR report theirs. It is not split: Event.Domain is the NetBIOS
// workgroup or domain, which a DNS suffix is not.
func dhcp6Hostname(v []byte) string {
	if len(v) < 2 {
		return ""
	}
	labels, ok := dnsLabels(v[1:], true)
	if !ok {
		return ""
	}
	for _, l := range labels {
		if strings.Contains(l, ".") { // a dot inside a label would make the name ambiguous
			return ""
		}
	}
	return strings.Join(labels, ".")
}

// dhcp6VendorClass returns the first data item of a Vendor Class option value
// (4-byte enterprise number, then 2-byte length + data items): at most 64
// bytes, printable ASCII only, trimmed. It returns "" when the item is
// missing, runs past the end or holds anything else.
func dhcp6VendorClass(v []byte) string {
	if len(v) < 6 {
		return ""
	}
	n := int(binary.BigEndian.Uint16(v[4:6]))
	if n == 0 || 6+n > len(v) {
		return ""
	}
	item := v[6 : 6+n]
	if len(item) > dhcp6MaxOSHint {
		item = item[:dhcp6MaxOSHint]
	}
	for _, c := range item {
		if c < 0x20 || c > 0x7e {
			return ""
		}
	}
	return strings.TrimSpace(string(item))
}

// dhcp6HostAddr reports whether a 16-byte address can be a host's own address.
func dhcp6HostAddr(b []byte) bool {
	ip := net.IP(b)
	return !ip.IsMulticast() && !ip.IsLoopback() && !ip.IsUnspecified() && !mapped6(b)
}
