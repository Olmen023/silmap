package protocols

import (
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// WSD parses WS-Discovery traffic (UDP 3702), the SOAP-over-multicast protocol
// Windows (Function Discovery), printers, NAS boxes and IP cameras use to
// announce themselves. A Hello / ProbeMatch / ResolveMatch reveals the sending
// host (from the IP layer) and a device type in the SOAP <Types> element, which
// classifies it (computer, printer, scanner, camera). Fully passive: silmap
// never sends a Probe, it only reads the multicast announcements.
type WSD struct{}

// Protocol implements sensor.Parser.
func (WSD) Protocol() model.Protocol { return model.ProtoWSD }

// Parse implements sensor.Parser.
func (WSD) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 3702 && u.DstPort != 3702 {
		return nil, false
	}
	payload := string(u.Payload)
	low := strings.ToLower(payload)
	// Guard against non-WSD traffic on the port: require a SOAP envelope.
	if !strings.Contains(low, "envelope") {
		return nil, false
	}

	// WS-Discovery uses a small, protocol-fixed multicast TTL, not the host's
	// initial TTL, so it is not taken as an OS signal.
	mac, ip, _ := srcAddrs(pkt)
	action := wsdAction(low)
	// A Probe or Resolve is a QUERY: its <Types> is the device type the sender
	// is searching for, not one it offers, so it must not become a service. A
	// Hello / ProbeMatch / ResolveMatch announces the sender's own type.
	service := ""
	if action != "probe" && action != "resolve" {
		service = wsdLabel(wsdTypes(payload))
	}
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoWSD,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		Service:   service,
		Summary:   strings.TrimSpace("wsd " + action),
	}, true
}

// wsdTypes returns the text content of the first <Types> element (namespace
// prefix ignored), e.g. "pub:Computer wsdp:Device" or "wprt:PrintDeviceType".
func wsdTypes(payload string) string {
	low := strings.ToLower(payload)
	i := strings.Index(low, "types>")
	if i < 0 {
		return ""
	}
	rest := payload[i+len("types>"):]
	if j := strings.IndexByte(rest, '<'); j >= 0 {
		return strings.TrimSpace(rest[:j])
	}
	return strings.TrimSpace(rest)
}

// wsdLabel normalizes a WS-Discovery <Types> value into a short service label.
func wsdLabel(types string) string {
	s := strings.ToLower(types)
	switch {
	case s == "":
		return ""
	case strings.Contains(s, "print"):
		return "printer"
	case strings.Contains(s, "scan"):
		return "scanner"
	case strings.Contains(s, "camera"), strings.Contains(s, "networkvideo"):
		return "camera"
	case strings.Contains(s, "computer"):
		return "wsd-computer"
	}
	return "wsd-device"
}

// wsdAction returns a short label for the WS-Discovery action, for the summary.
func wsdAction(low string) string {
	switch {
	case strings.Contains(low, "/hello"):
		return "hello"
	case strings.Contains(low, "/bye"):
		return "bye"
	case strings.Contains(low, "probematch"):
		return "probematch"
	case strings.Contains(low, "resolvematch"):
		return "resolvematch"
	case strings.Contains(low, "/probe"):
		return "probe"
	case strings.Contains(low, "/resolve"):
		return "resolve"
	}
	return ""
}
