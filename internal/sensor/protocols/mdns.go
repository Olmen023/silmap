package protocols

import (
	"strings"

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
	if !safeDecodeDNS(&dns, u.Payload) {
		return nil, false
	}

	// mDNS mandates IP TTL 255 (RFC 6762), so the observed TTL is protocol-fixed,
	// not the sender's initial TTL — it is not taken as an OS signal.
	mac, ip, _ := srcAddrs(pkt)
	ev := &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoMDNS,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
	}
	// Only a response (QR=1) carries the sender's OWN records: its hostname,
	// the services it offers and its device model. A query (QR=0) asks about
	// names/services the sender is LOOKING FOR — attributing those to the
	// querier would mislabel every host that merely browses the network (which
	// Apple devices do constantly). A query still proves the host is live.
	if dns.QR {
		ev.Hostname = firstHostname(&dns)
		ev.Service = mdnsService(&dns)
		ev.Device = mdnsDevice(&dns)
		ev.Summary = "mdns " + ev.Hostname
	} else {
		// A query for a specific .local host (an A/AAAA question, not a
		// _service._tcp browse) that never answers is an mDNS-spoofing /
		// poisoning candidate, like an unanswered LLMNR/NBT-NS lookup.
		ev.Query = mdnsNameQuery(&dns)
		ev.Summary = "mdns query"
	}
	return ev, true
}

// mdnsNameQuery returns the first A/AAAA question for a specific host name
// (not a "_service._tcp" browse), or "". It is the name the sender is trying to
// resolve — a spoofing target when nothing answers.
func mdnsNameQuery(d *layers.DNS) string {
	for _, q := range d.Questions {
		if q.Type != layers.DNSTypeA && q.Type != layers.DNSTypeAAAA {
			continue
		}
		name := string(q.Name)
		if name != "" && !strings.HasPrefix(name, "_") {
			return name
		}
	}
	return ""
}

// mdnsDevice returns the hardware model advertised in a device-info TXT record
// (the "model=" / "md=" key, e.g. "Macmini8,1" or a Google "md=Chromecast"),
// or "". These keys carry an exact device model, far more specific than the
// hostname. Only the model is read; other TXT keys are ignored.
func mdnsDevice(d *layers.DNS) string {
	for _, rr := range append(append([]layers.DNSResourceRecord{}, d.Answers...), d.Additionals...) {
		if rr.Type != layers.DNSTypeTXT {
			continue
		}
		for _, txt := range rr.TXTs {
			kv := string(txt)
			lower := strings.ToLower(kv)
			for _, key := range []string{"model=", "md="} {
				if strings.HasPrefix(lower, key) {
					if v := strings.TrimSpace(kv[len(key):]); v != "" {
						return v
					}
				}
			}
		}
	}
	return ""
}

// mdnsService returns a normalized label for the first recognizable service
// type advertised or queried in the packet (e.g. "afp", "printer"), or "".
func mdnsService(d *layers.DNS) string {
	for _, q := range d.Questions {
		if lbl := serviceLabel(string(q.Name)); lbl != "" {
			return lbl
		}
	}
	for _, a := range d.Answers {
		if lbl := serviceLabel(string(a.Name)); lbl != "" {
			return lbl
		}
	}
	return ""
}

func serviceLabel(name string) string {
	s := strings.ToLower(name)
	if !strings.Contains(s, "._tcp") && !strings.Contains(s, "._udp") {
		return ""
	}
	switch {
	case strings.Contains(s, "_afpovertcp"):
		return "afp"
	case strings.Contains(s, "_smb"):
		return "smb"
	case strings.Contains(s, "_sftp"), strings.Contains(s, "_ssh"):
		return "ssh"
	case strings.Contains(s, "_airplay"):
		return "airplay"
	case strings.Contains(s, "_raop"):
		return "raop"
	case strings.Contains(s, "_googlecast"):
		return "googlecast"
	case strings.Contains(s, "_ipp"), strings.Contains(s, "_printer"), strings.Contains(s, "_pdl-datastream"):
		return "printer"
	case strings.Contains(s, "_device-info"):
		return "device-info"
	case strings.Contains(s, "_companion-link"):
		return "apple-companion"
	case strings.Contains(s, "_homekit"), strings.Contains(s, "_hap"):
		return "homekit"
	case strings.Contains(s, "_workstation"):
		return "workstation"
	case strings.Contains(s, "_rfb"):
		return "vnc"
	case strings.Contains(s, "_http"):
		return "http"
	}
	// Generic: return the leading "_service" token without the underscore.
	if i := strings.Index(s, "_"); i >= 0 {
		rest := s[i+1:]
		if j := strings.IndexByte(rest, '.'); j > 0 {
			return rest[:j]
		}
	}
	return ""
}

// firstHostname prefers an A/AAAA record name (the host itself), then any
// non-service answer or question name. Service-type names (e.g.
// "_afpovertcp._tcp.local" or a "host._service._tcp.local" instance) are
// skipped in the fallback: they identify a service, not the host's own name, so
// recording one as a hostname would mislabel the host.
func firstHostname(d *layers.DNS) string {
	for _, a := range d.Answers {
		if (a.Type == layers.DNSTypeA || a.Type == layers.DNSTypeAAAA) && len(a.Name) > 0 {
			return string(a.Name)
		}
	}
	for _, a := range d.Answers {
		if n := string(a.Name); n != "" && !isServiceName(n) {
			return n
		}
	}
	for _, q := range d.Questions {
		if n := string(q.Name); n != "" && !isServiceName(n) {
			return n
		}
	}
	return ""
}

// isServiceName reports whether a DNS name is a mDNS service type or instance
// (starts with "_" or contains a "._tcp"/"._udp" label) rather than a plain
// host name.
func isServiceName(name string) bool {
	s := strings.ToLower(name)
	return strings.HasPrefix(s, "_") || strings.Contains(s, "._tcp") || strings.Contains(s, "._udp")
}
