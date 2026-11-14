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
	if !strings.HasPrefix(payload, "NOTIFY") &&
		!strings.HasPrefix(payload, "HTTP/") &&
		!strings.HasPrefix(payload, "M-SEARCH") {
		return nil, false
	}

	nt := ssdpHeader(payload, "NT")
	if nt == "" {
		nt = ssdpHeader(payload, "ST")
	}
	mac, ip, ttl := srcAddrs(pkt)
	return &model.Event{
		Timestamp: f.Time,
		Protocol:  model.ProtoSSDP,
		Iface:     f.Iface,
		SrcIP:     ip,
		SrcMAC:    mac,
		TTL:       ttl,
		OSHint:    ssdpHeader(payload, "SERVER"),
		Service:   ssdpDeviceLabel(nt),
		Summary:   strings.TrimSpace("ssdp " + nt),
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
