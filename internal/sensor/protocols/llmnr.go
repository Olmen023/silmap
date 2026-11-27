package protocols

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// LLMNR parses Link-Local Multicast Name Resolution (UDP 5355). The payload is
// DNS wire format, which gopacket only auto-decodes on port 53, so it is
// decoded here manually. A response carries the responder's own name; a query
// carries a name the source host is looking for (recorded as a signal, not as
// the source's hostname).
type LLMNR struct{}

// Protocol implements sensor.Parser.
func (LLMNR) Protocol() model.Protocol { return model.ProtoLLMNR }

// Parse implements sensor.Parser.
func (LLMNR) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 5355 && u.DstPort != 5355 {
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
	case dns.QR && len(dns.Answers) > 0:
		// Response: the answer names the responder (this host).
		ev.Hostname = firstHostname(&dns)
		ev.Summary = "llmnr response " + ev.Hostname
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
