package protocols

import (
	"net"
	"strings"

	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// LLMNR parses Link-Local Multicast Name Resolution (UDP 5355). The payload is
// DNS wire format, which gopacket only auto-decodes on port 53, so it is
// decoded here manually. A response carries the responder's own name; a query
// carries a name the source host is looking for (recorded as a signal, not as
// the source's hostname).
//
// Windows also resolves addresses in reverse over LLMNR: it asks for
// "<ip>.in-addr.arpa" / "<nibbles>.ip6.arpa" and the owner of that IP answers
// with a PTR. A ".arpa" name is never a hostname nor a looked-up name (it is
// no poisoning candidate); a PTR answer names the responder only when the
// reversed address is the responder's own source IP.
type LLMNR struct{}

// llmnrTypeANY is QTYPE ANY (255), which gopacket does not name.
const llmnrTypeANY = layers.DNSType(255)

// Protocol implements sensor.Parser.
func (LLMNR) Protocol() model.Protocol { return model.ProtoLLMNR }

// Parse implements sensor.Parser.
func (LLMNR) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := f.Decoded()

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 5355 && u.DstPort != 5355 {
		return nil, false
	}
	if tunnelled(pkt) || mappedSource(pkt) {
		return nil, false
	}

	var dns layers.DNS
	if !safeDecodeDNS(&dns, u.Payload) {
		return nil, false
	}

	// LLMNR uses a protocol-fixed link-local TTL, not the sender's initial TTL,
	// so it is not taken as an OS signal.
	mac, ip, _ := srcAddrs(pkt)
	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoLLMNR,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
	}
	switch {
	case dns.QR && len(dns.Answers) > 0 && isReverseResponse(&dns):
		// Reverse response: only a PTR for the responder's own address names it.
		ev.Hostname = ptrOwnHostname(&dns, ip)
		ev.Summary = "llmnr reverse response"
		if ev.Hostname != "" {
			ev.Summary += " " + ev.Hostname
		}
	case dns.QR && len(dns.Answers) > 0:
		// Response: the answer names the responder (this host) — unless its
		// address records carry another address (a proxy, or Responder -e),
		// which must not name the sender. The evidence stays in the Summary.
		// mixed is ignored: LLMNR carries no services or model to split.
		own, foreign, _ := mdnsAddrOwner(&dns, ip)
		switch {
		case foreign:
			ev.Summary = "llmnr response for another address"
			if name, addr := firstForeignAddr(&dns, ip); name != "" {
				ev.Summary += ": " + name + " -> " + addr
			}
		case own != "":
			ev.Hostname = own
			ev.Summary = "llmnr response " + ev.Hostname
		default:
			if n := firstHostname(&dns); !isArpaName(n) {
				ev.Hostname = n
			}
			ev.Summary = "llmnr response " + ev.Hostname
		}
	case !dns.QR && len(dns.Questions) > 0 && isArpaName(string(dns.Questions[0].Name)):
		// Reverse query: it asks who owns an address. That is no name the host
		// expects to exist, so it is not a Query (no poisoning candidate).
		ev.Summary = "llmnr reverse query for " + string(dns.Questions[0].Name)
	case !dns.QR && len(dns.Questions) > 0 && dns.Questions[0].Type == llmnrTypeANY:
		// Uniqueness verification (RFC 4795 section 4.1): at start-up, on wake
		// or on a new address a responder queries its OWN name to check that
		// nobody else holds it, and implementations send that query with type
		// ANY. Resolvers look names up with A/AAAA, so this is no lookup:
		// answering it yields a name conflict, not a connection. It is not a Query (no poisoning candidate). The name is
		// not taken as the Hostname either: the claim is still tentative.
		ev.Summary = "llmnr uniqueness probe for " + string(dns.Questions[0].Name)
	case !dns.QR && len(dns.Questions) > 0:
		// Query (QR=0): a name the host expects to exist on the segment. The
		// QR guard matters — a negative/empty response (QR=1, no answer) can echo
		// its question, and attributing that to the responder as a lookup would
		// invent a poisoning candidate.
		ev.Query = string(dns.Questions[0].Name)
		ev.Summary = "llmnr query for " + ev.Query
	default:
		ev.Summary = "llmnr"
	}
	return ev, true
}

// firstForeignAddr returns the name and address of the first A/AAAA record of
// srcIP's family (answers, then additionals) that carries another address.
func firstForeignAddr(d *layers.DNS, srcIP string) (name, addr string) {
	src := net.ParseIP(srcIP)
	if src == nil {
		return "", ""
	}
	want := layers.DNSTypeAAAA
	if src.To4() != nil {
		want = layers.DNSTypeA
	}
	for _, rr := range append(append([]layers.DNSResourceRecord{}, d.Answers...), d.Additionals...) {
		if rr.Type == want && !rr.IP.Equal(src) {
			return string(rr.Name), rr.IP.String()
		}
	}
	return "", ""
}

// isArpaName reports whether name lies under the reverse-mapping ".arpa"
// tree (in-addr.arpa, ip6.arpa, ...), case-insensitively and with or without
// a trailing dot.
func isArpaName(name string) bool {
	s := strings.ToLower(strings.TrimSuffix(name, "."))
	return s == "arpa" || strings.HasSuffix(s, ".arpa")
}

// isReverseResponse reports whether a response is about a ".arpa" name: its
// question or any answer's owner name is under ".arpa".
func isReverseResponse(d *layers.DNS) bool {
	for _, q := range d.Questions {
		if isArpaName(string(q.Name)) {
			return true
		}
	}
	for _, a := range d.Answers {
		if isArpaName(string(a.Name)) {
			return true
		}
	}
	return false
}

// ptrOwnHostname (shared with mDNS) returns the host name a reverse (PTR)
// response gives for the responder, or "". It is accepted only when the PTR
// owner name maps back to the responder's own source IP — the owner of an
// address answers for it — and the target is a plain host name (not ".arpa",
// not a service name).
// Anything else (a PTR for another address, e.g. answered over the other IP
// family, or a malformed reverse name) leaves the responder unnamed.
func ptrOwnHostname(d *layers.DNS, srcIP string) string {
	src := net.ParseIP(srcIP)
	if src == nil {
		return ""
	}
	for _, a := range d.Answers {
		if a.Type != layers.DNSTypePTR {
			continue
		}
		owner := reverseAddr(string(a.Name))
		if owner == nil || !owner.Equal(src) {
			continue
		}
		n := strings.TrimSuffix(string(a.PTR), ".")
		if n == "" || isArpaName(n) || isServiceName(n) {
			continue
		}
		return n
	}
	return ""
}

// reverseAddr decodes a reverse-mapping name ("4.3.2.1.in-addr.arpa" or the
// 32-nibble ".ip6.arpa" form) into the IP it stands for, or nil when the name
// is not a complete, well-formed single-address reverse name.
func reverseAddr(name string) net.IP {
	s := strings.ToLower(strings.TrimSuffix(name, "."))
	switch {
	case strings.HasSuffix(s, ".in-addr.arpa"):
		labels := strings.Split(strings.TrimSuffix(s, ".in-addr.arpa"), ".")
		if len(labels) != 4 {
			return nil
		}
		for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
			labels[i], labels[j] = labels[j], labels[i]
		}
		ip := net.ParseIP(strings.Join(labels, "."))
		if ip == nil || ip.To4() == nil {
			return nil
		}
		return ip
	case strings.HasSuffix(s, ".ip6.arpa"):
		labels := strings.Split(strings.TrimSuffix(s, ".ip6.arpa"), ".")
		if len(labels) != 32 {
			return nil
		}
		var b strings.Builder
		for i := len(labels) - 1; i >= 0; i-- {
			l := labels[i]
			if len(l) != 1 || !strings.Contains("0123456789abcdef", l) {
				return nil
			}
			b.WriteString(l)
			if i%4 == 0 && i != 0 {
				b.WriteByte(':')
			}
		}
		return net.ParseIP(b.String())
	}
	return nil
}
