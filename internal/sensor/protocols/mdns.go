package protocols

import (
	"net"
	"strings"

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
	pkt := f.Decoded()

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 5353 && u.DstPort != 5353 {
		return nil, false
	}
	if tunnelled(pkt) || mappedSource(pkt) {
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
		own, foreign, mixed := mdnsAddrOwner(&dns, ip)
		if foreign {
			// A Bonjour Sleep Proxy (an Apple TV answering for a sleeping Mac)
			// or an mDNS reflector (Avahi, UniFi) repeating another VLAN's
			// announcements: the address records name some other host, so its
			// hostname, services and model are not the sender's.
			ev.Summary = "mdns response for another host"
			return ev, true
		}
		ev.Hostname = own
		if ev.Hostname == "" {
			// A reverse PTR names the sender only when it maps back to the
			// sender's own IP; a ".arpa" name is never a hostname.
			ev.Hostname = ptrOwnHostname(&dns, ip)
		}
		if ev.Hostname == "" {
			ev.Hostname = firstHostname(&dns)
		}
		// With both the sender's own address and another host's in one
		// response, services and model cannot be told apart: keep only the
		// hostname taken from the sender's own record.
		if !mixed {
			ev.Service = mdnsService(&dns)
			ev.Device = mdnsDevice(&dns)
		}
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

// mdnsAddrOwner compares the response's address records (answers and
// additionals) with the sender's IP srcIP. Only records of the sender's own
// address family are considered (A for an IPv4 sender, AAAA for IPv6), so a
// host that lists its other-family addresses is not mistaken for a proxy.
// own is the name of a record carrying srcIP; foreign is true when such
// records exist but none carries srcIP — the response describes another
// host; mixed is true when records carry srcIP and others give a different
// address to a different name (a host may list several addresses under its
// own). With no record of that family all are zero and the caller keeps
// its usual attribution. An IPv6 link-local sender whose AAAA records list no
// link-local address (only global/ULA ones) is not judged: hosts need not
// publish their fe80 address.
func mdnsAddrOwner(d *layers.DNS, srcIP string) (own string, foreign, mixed bool) {
	src := net.ParseIP(srcIP)
	if src == nil {
		return "", false, false
	}
	want := layers.DNSTypeAAAA
	if src.To4() != nil {
		want = layers.DNSTypeA
	}
	seen, matched, linkLocal := false, false, false
	ownNames := map[string]bool{} // names holding srcIP, lower-cased
	var others []string           // names holding another address
	for _, rr := range append(append([]layers.DNSResourceRecord{}, d.Answers...), d.Additionals...) {
		if rr.Type != want {
			continue
		}
		seen = true
		if rr.IP.IsLinkLocalUnicast() {
			linkLocal = true
		}
		if rr.IP.Equal(src) {
			matched = true
			ownNames[strings.ToLower(string(rr.Name))] = true
			if own == "" && len(rr.Name) > 0 && !isArpaName(string(rr.Name)) {
				own = string(rr.Name)
			}
		} else {
			others = append(others, strings.ToLower(string(rr.Name)))
		}
	}
	if !matched && want == layers.DNSTypeAAAA && src.IsLinkLocalUnicast() && !linkLocal {
		return "", false, false
	}
	for _, n := range others {
		mixed = mixed || matched && !ownNames[n]
	}
	return own, seen && !matched, mixed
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
		if name != "" && !strings.HasPrefix(name, "_") && !isArpaName(name) {
			return name
		}
	}
	return ""
}

// mdnsDevice returns the hardware model advertised in a device-info TXT record
// (the "model=" / "md=" key, e.g. "Macmini8,1" or a Google "md=Chromecast"),
// or "". These keys carry an exact device model, far more specific than the
// hostname. Only the model is read; other TXT keys are ignored. In a RAOP
// (AirPlay audio) record "md" lists metadata types instead.
func mdnsDevice(d *layers.DNS) string {
	for _, rr := range append(append([]layers.DNSResourceRecord{}, d.Answers...), d.Additionals...) {
		if rr.Type != layers.DNSTypeTXT {
			continue
		}
		raop := strings.Contains(strings.ToLower(string(rr.Name)), "_raop._tcp")
		for _, txt := range rr.TXTs {
			kv := string(txt)
			for _, key := range []string{"model=", "md="} {
				if hasPrefixFold(kv, key) && !(raop && key == "md=") {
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
	// RFC 6763 §9 service-type enumeration (_services._dns-sd._udp) and §11
	// domain enumeration (b/db/lb/r/dr._dns-sd._udp) are meta-queries, not a
	// service the sender offers; "dns-sd" must not be recorded, and mdnsService
	// moves on to the next name.
	if strings.HasPrefix(s, "_dns-sd._udp") || strings.Contains(s, "._dns-sd._udp") {
		return ""
	}
	// Only the service type counts: the "_service" label right before
	// the last "._tcp"/"._udp", with its subtype ("_printer._sub._http._tcp") if any.
	// The instance name before it is free text ("office_printer").
	k := max(strings.LastIndex(s, "._tcp"), strings.LastIndex(s, "._udp"))
	if k < 0 {
		return ""
	}
	s = s[:k]
	svc := s[strings.LastIndexByte(s, '.')+1:]
	if !strings.HasPrefix(svc, "_") {
		return ""
	}
	if sub, ok := strings.CutSuffix(s, "._sub."+svc); ok {
		s = sub[strings.LastIndexByte(sub, '.')+1:] + "." + svc
	} else {
		s = svc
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
	// Generic: return the service label without the underscore, but only when
	// it is a plausible DNS-SD service name. The token comes from the
	// sender, and a free-form one such as "ospf-x/auth-none" would otherwise
	// pass for a label another parser builds. A valid name cannot contain "/",
	// so it can never take the "<proto>-…/auth-…" or "dtp-<mode>/<oper>" shape
	// of the OSPF/EIGRP/RIP/RIPng/DTP labels the report turns into findings; a name
	// such as "ospf-x" or "dtp-y" is therefore kept as an ordinary service.
	if validServiceName(svc[1:]) {
		return svc[1:]
	}
	return ""
}

// validServiceName reports whether s is a plausible DNS-SD service name: 1–63
// characters from [a-z0-9_-] (s is already lower-cased), with at least one
// letter. Looser than RFC 6335 (real services such as "androidtvremote2" or
// "nvstream_dbd" break its 15-character, no-underscore rule), but never a "/",
// so it cannot take the shape of a routing or DTP label.
func validServiceName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	letter := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z':
			letter = true
		case c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return letter
}

// firstHostname prefers an A/AAAA record name (the host itself), then any
// non-service answer or question name. Service-type names (e.g.
// "_afpovertcp._tcp.local" or a "host._service._tcp.local" instance) are
// skipped in the fallback: they identify a service, not the host's own name, so
// recording one as a hostname would mislabel the host.
func firstHostname(d *layers.DNS) string {
	for _, a := range d.Answers {
		if (a.Type == layers.DNSTypeA || a.Type == layers.DNSTypeAAAA) && len(a.Name) > 0 && !isArpaName(string(a.Name)) {
			return string(a.Name)
		}
	}
	for _, a := range d.Answers {
		if n := string(a.Name); n != "" && !isServiceName(n) && !isArpaName(n) {
			return n
		}
	}
	for _, q := range d.Questions {
		if n := string(q.Name); n != "" && !isServiceName(n) && !isArpaName(n) {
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
