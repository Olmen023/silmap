package protocols

import (
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// SSDP parses Simple Service Discovery Protocol / UPnP traffic (UDP 1900).
// Devices announce themselves (smart TVs, DLNA media servers, routers, IoT)
// with a SERVER header (an OS/product hint) and a device type. The SERVER
// string is fed through the shared OS fingerprinter.
type SSDP struct{}

// Protocol implements sensor.Parser.
func (SSDP) Protocol() model.Protocol { return model.ProtoSSDP }

// Parse implements sensor.Parser.
func (SSDP) Parse(f sensor.Frame) (*model.Event, bool) {
	pkt := gopacket.NewPacket(f.Data, layers.LayerTypeEthernet, gopacket.Lazy)

	ul := pkt.Layer(layers.LayerTypeUDP)
	if ul == nil {
		return nil, false
	}
	u := ul.(*layers.UDP)
	if u.SrcPort != 1900 && u.DstPort != 1900 {
		return nil, false
	}
	payload := string(u.Payload)
	isNotify := strings.HasPrefix(payload, "NOTIFY")   // device announcement
	isResponse := strings.HasPrefix(payload, "HTTP/")  // M-SEARCH reply
	isSearch := strings.HasPrefix(payload, "M-SEARCH") // query
	if !isNotify && !isResponse && !isSearch {
		return nil, false
	}

	// A NOTIFY's NT and an M-SEARCH reply's ST both name the SENDER's own device
	// type, so they map to an offered service. An M-SEARCH *request*'s ST is the
	// type the sender is looking FOR, not offering, so it must not be recorded
	// as a service — only the host's liveness is taken from it.
	var devType string
	switch {
	case isNotify:
		devType = ssdpHeader(payload, "NT")
	case isResponse:
		devType = ssdpHeader(payload, "ST")
	}

	// SSDP uses a small, configurable multicast TTL, not the host's initial
	// TTL, so it is not taken as an OS signal.
	mac, ip, _ := srcAddrs(pkt)
	summary := "ssdp notify"
	switch {
	case isSearch:
		summary = "ssdp m-search"
	case isResponse:
		summary = "ssdp response"
	}
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoSSDP,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		OSHint:    ssdpHeader(payload, "SERVER"),
		Service:   ssdpDeviceLabel(devType),
		Summary:   strings.TrimSpace(summary + " " + devType),
	}, true
}

// ssdpHeader returns the value of an HTTP-style header (case-insensitive) in
// an SSDP payload, or "".
func ssdpHeader(payload, name string) string {
	prefix := strings.ToLower(name) + ":"
	for _, line := range strings.Split(payload, "\n") {
		l := strings.TrimRight(line, "\r")
		if strings.HasPrefix(strings.ToLower(l), prefix) {
			return strings.TrimSpace(l[len(prefix):])
		}
	}
	return ""
}

func ssdpDeviceLabel(nt string) string {
	s := strings.ToLower(nt)
	switch {
	case strings.Contains(s, "mediaserver"):
		return "dlna-mediaserver"
	case strings.Contains(s, "mediarenderer"):
		return "dlna-renderer"
	case strings.Contains(s, "internetgatewaydevice"):
		return "igd-router"
	case strings.Contains(s, "printer"):
		return "printer"
	case nt != "":
		return "upnp"
	}
	return ""
}
