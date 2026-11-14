package protocols

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// MDNS extracts hostnames from multicast DNS traffic (UDP 5353). Hosts
// announce their .local names and services unprompted, which makes mDNS a
// rich, fully passive source of inventory.
type MDNS struct{}

// Protocol implements sensor.Parser.
func (MDNS) Protocol() model.Protocol { return model.ProtoMDNS }

// Parse implements sensor.Parser.
func (MDNS) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 5353 && u.DstPort != 5353 {
		return nil, false
	}

	// gopacket only auto-decodes DNS on port 53, so decode the mDNS payload
	// (UDP 5353) from the UDP payload bytes directly.
	var dns layers.DNS
	if err := dns.DecodeFromBytes(u.Payload, gopacket.NilDecodeFeedback); err != nil {
		return nil, false
	}

	mac, ip := srcAddrs(pkt)
	host := firstHostname(&dns)
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoMDNS,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		Hostname:  host,
		Summary:   "mdns " + host,
	}, true
}

// firstHostname prefers an A/AAAA record name (the host itself), then any
// answer name, then the first question name.
func firstHostname(d *layers.DNS) string {
	for _, a := range d.Answers {
		if (a.Type == layers.DNSTypeA || a.Type == layers.DNSTypeAAAA) && len(a.Name) > 0 {
			return string(a.Name)
		}
	}
	for _, a := range d.Answers {
		if len(a.Name) > 0 {
			return string(a.Name)
		}
	}
	for _, q := range d.Questions {
		if len(q.Name) > 0 {
			return string(q.Name)
		}
	}
	return ""
}
