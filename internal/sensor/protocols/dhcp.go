package protocols

import (
	"bytes"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// DHCP parses BOOTP/DHCP (UDP 67/68). It reports the client's identity from
// the DHCP fields (not the packet's own L2/L3 source): the hardware address,
// the leased/known IP, the requested hostname (option 12) and the vendor
// class (option 60), which is a useful OS fingerprint.
type DHCP struct{}

// Protocol implements sensor.Parser.
func (DHCP) Protocol() model.Protocol { return model.ProtoDHCP }

// Parse implements sensor.Parser.
func (DHCP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 67 && u.DstPort != 67 && u.SrcPort != 68 && u.DstPort != 68 {
		return nil, false
	}
	if tunnelled(pkt) {
		return nil, false
	}
	// DHCPv4 exists only over IPv4 (DHCPv6 is UDP 546/547); its payload fields
	// would otherwise be attributed to an IPv6 frame.
	if pkt.Layer(layers.LayerTypeIPv4) == nil {
		return nil, false
	}

	var d layers.DHCPv4
	if !safeDecodeDHCP(&d, u.Payload) {
		return nil, false
	}

	// A message with giaddr != 0 sent to port 67 (relay->server, or the server's
	// reply to the relay) describes a client on another subnet: its chaddr,
	// hostname and vendor are out of scope, and with no ciaddr/ACK the event has
	// no SrcIP, so the sensor's scope check would not filter it. The relay's
	// reply to the client (dst 68, RFC 1542 section 4.1.2) keeps giaddr but
	// describes a client on the local segment, so it is kept.
	if len(d.RelayAgentIP) > 0 && !d.RelayAgentIP.IsUnspecified() && u.DstPort == 67 {
		return nil, false
	}

	dhcpOverload(&d)

	hw := d.ClientHWAddr
	if d.HardwareLen > 0 && int(d.HardwareLen) <= len(hw) {
		hw = hw[:d.HardwareLen]
	}
	mac := ""
	if len(hw) > 0 {
		mac = hw.String()
	}

	msg := dhcpMsgType(&d)
	// yiaddr is only the client's address once a server ACKs it. An OFFER the
	// client may still decline (with two servers, split scope, it takes one
	// OFFER and ignores the other) must not set the host's IP. A plain BOOTP
	// reply (no option 53) has no OFFER phase: it is the assignment itself.
	ip := ""
	switch {
	case dhcpHostAddr(d.ClientIP):
		ip = d.ClientIP.String()
	case d.Operation == layers.DHCPOpReply && (msg == "ack" || !dhcpHasMsgType(&d)) && dhcpHostAddr(d.YourClientIP):
		ip = d.YourClientIP.String()
	}

	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoDHCP,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		// Client identity travels in both directions (the client sets option 12
		// and 60), so take it from any message.
		Hostname: dhcpOpt(&d, layers.DHCPOptHostname),
		OSHint:   dhcpOpt(&d, layers.DHCPOptClassID),
		Summary:  "dhcp " + msg,
	}
	// Segment infrastructure (gateway, DNS, domain, DHCP server) is authoritative
	// only in a server reply (OFFER / ACK). A client DISCOVER or REQUEST could
	// carry those same options, so trusting them from any message would let a
	// crafted client packet inject a fake gateway or DNS server into the report.
	// The message type alone is not enough: a client BOOTREQUEST (op=1) can
	// claim to be an OFFER or ACK, so the BOOTP op must also say server reply.
	if d.Operation == layers.DHCPOpReply && (msg == "offer" || msg == "ack") {
		ev.Routers = dhcpIPs(&d, layers.DHCPOptRouter)
		ev.Resolvers = dhcpIPs(&d, layers.DHCPOptDNS)
		ev.NetDomain = dhcpOpt(&d, layers.DHCPOptDomainName)
		ev.DHCPServer = first(dhcpIPs(&d, layers.DHCPOptServerID))
	}
	// A server reply describes the segment even when it names no client.
	if mac == "" && ip == "" && len(ev.Routers)+len(ev.Resolvers) == 0 && ev.NetDomain == "" && ev.DHCPServer == "" {
		return nil, false
	}
	return ev, true
}

// dhcpIPs decodes a DHCP option whose value is a sequence of 4-byte IPv4
// addresses (e.g. option 3 routers, option 6 DNS servers) into dotted strings.
// A value whose length is not a multiple of 4 is ignored.
func dhcpIPs(d *layers.DHCPv4, t layers.DHCPOpt) []string {
	for _, o := range d.Options {
		if o.Type != t {
			continue
		}
		if len(o.Data) == 0 || len(o.Data)%4 != 0 {
			return nil
		}
		var out []string
		for i := 0; i+4 <= len(o.Data); i += 4 {
			if a := net.IP(o.Data[i : i+4]); dhcpHostAddr(a) {
				out = append(out, a.String())
			}
		}
		return out
	}
	return nil
}

// dhcpHostAddr reports whether a 4-byte address can be a host's own address:
// not unspecified (0.0.0.0), limited broadcast, multicast or loopback. A
// directed broadcast would need the subnet mask and is not detected.
func dhcpHostAddr(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return !ip4.IsUnspecified() && !ip4.IsMulticast() && !ip4.IsLoopback() &&
		!ip4.Equal(net.IPv4bcast)
}

// safeDecodeDHCP decodes a DHCPv4 payload, recovering from a panic. gopacket's
// DHCPv4 option parser can panic (slice bounds) on a malformed length byte in
// untrusted traffic; a crafted packet must not crash the sensor. A hardware
// address longer than the 16-byte chaddr field is left out: gopacket would read
// it from the fields after it, or past the end of data. The rest is kept, so
// the length cannot hide a rogue server.
func safeDecodeDHCP(d *layers.DHCPv4, data []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(data) > 2 && data[2] > 16 {
		data = bytes.Clone(data)
		data[2] = 0
	}
	// Clip the capacity so gopacket cannot read past the message (see safeDecodeDNS).
	return d.DecodeFromBytes(data[:len(data):len(data)], gopacket.NilDecodeFeedback) == nil
}

// dhcpOverload appends to d the options that option 52 says are in `file` and
// `sname`, in that order (RFC 2131 section 4.1). Earlier options still win; a
// nested option 52 is dropped, and END or a bad length ends a field.
func dhcpOverload(d *layers.DHCPv4) {
	o := dhcpOpt(d, 52)
	if len(o) != 1 || o[0] < 1 || o[0] > 3 {
		return
	}
	for bit, b := range [][]byte{d.File, d.ServerName} {
		if o[0]&(1<<bit) == 0 {
			continue
		}
		for len(b) > 0 && b[0] != byte(layers.DHCPOptEnd) {
			if b[0] == byte(layers.DHCPOptPad) {
				b = b[1:]
				continue
			}
			if len(b) < 2 || len(b) < 2+int(b[1]) {
				break
			}
			if b[0] != 52 {
				d.Options = append(d.Options, layers.NewDHCPOption(layers.DHCPOpt(b[0]), b[2:2+int(b[1])]))
			}
			b = b[2+int(b[1]):]
		}
	}
}

// first returns the first element of s, or "" when s is empty.
func first(s []string) string {
	if len(s) > 0 {
		return s[0]
	}
	return ""
}

func dhcpOpt(d *layers.DHCPv4, t layers.DHCPOpt) string {
	for _, o := range d.Options {
		if o.Type == t {
			return string(o.Data)
		}
	}
	return ""
}

// dhcpHasMsgType reports whether the packet carries a DHCP message-type
// option (53); without it, it is plain BOOTP.
func dhcpHasMsgType(d *layers.DHCPv4) bool {
	for _, o := range d.Options {
		if o.Type == layers.DHCPOptMessageType {
			return true
		}
	}
	return false
}

func dhcpMsgType(d *layers.DHCPv4) string {
	for _, o := range d.Options {
		if o.Type == layers.DHCPOptMessageType && len(o.Data) == 1 {
			switch o.Data[0] {
			case 1:
				return "discover"
			case 2:
				return "offer"
			case 3:
				return "request"
			case 4:
				return "decline"
			case 5:
				return "ack"
			case 6:
				return "nak"
			case 7:
				return "release"
			case 8:
				return "inform"
			}
		}
	}
	return "msg"
}
