// Package core correlates normalized events into the host graph.
package core

import (
	"errors"
	"strconv"
	"strings"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/store"
)

// Correlator consumes events, persists them append-only and projects their
// signals onto the derived host graph through the store. Host identity is
// (IP, MAC).
type Correlator struct {
	store store.Store
}

// New returns a correlator backed by s.
func New(s store.Store) *Correlator { return &Correlator{store: s} }

// cleanText drops control and invisible reordering characters from an
// untrusted string and caps it at 255 runes (model.CleanText). The sensor
// applies the same function before its ROE scrub, so an address split by an
// invisible character cannot pass the scrub and be joined back here.
func cleanText(s string) string { return model.CleanText(s) }

// vtpFact renders a "vtp-domain" fact value: the domain line, with the
// updater IP joined in before its closing parenthesis when known ("LAB
// (revision 42, updater 10.0.0.3)", the shape the report parses). The updater
// arrives apart so the sensor can drop it when it is outside the ROE.
func vtpFact(line, updater string) string {
	line, updater = cleanText(line), cleanText(updater)
	if line == "" || updater == "" || !strings.HasSuffix(line, ")") {
		return line
	}
	return strings.TrimSuffix(line, ")") + ", updater " + updater + ")"
}

// mgmtFact renders a "mgmt-ip" fact value: the management IP, followed by the
// advertising device's name in parentheses when known ("10.0.0.3 (core-sw)").
// It returns "" when there is no IP. The report splits it back at the first
// space (an IP never contains one).
func mgmtFact(ip, device string) string {
	ip = cleanText(ip)
	if ip == "" {
		return ""
	}
	if device = cleanText(device); device != "" {
		return ip + " (" + device + ")"
	}
	return ip
}

// Consume reads events until the channel closes, projecting each one into the
// store. It returns the first persistence error, if any.
func (c *Correlator) Consume(events <-chan model.Event) error {
	for e := range events {
		// Names come straight off the wire, so strip control characters and cap
		// their length before they reach the store or any report — a hostname
		// with an embedded newline would otherwise corrupt the text/Markdown
		// output or break the host-graph row.
		e.Hostname = cleanText(e.Hostname)
		e.Service = cleanText(e.Service)
		e.Device = cleanText(e.Device)
		e.Domain = cleanText(e.Domain)
		e.NetDomain = cleanText(e.NetDomain)
		e.Query = cleanText(e.Query)
		e.OSHint = cleanText(e.OSHint)
		e.STPRoot = cleanText(e.STPRoot)

		if err := c.store.SaveObservation(e); err != nil {
			return err
		}
		// Segment-level infrastructure (DHCP opt 3/6/15) is network-wide and
		// recorded even when the event carries no host identity of its own.
		for _, r := range e.Routers {
			_ = c.store.AddNetFact("gateway", r)
		}
		for _, r := range e.Resolvers {
			_ = c.store.AddNetFact("dns", r)
		}
		if e.NetDomain != "" {
			_ = c.store.AddNetFact("domain", e.NetDomain)
		}
		if e.DHCPServer != "" {
			_ = c.store.AddNetFact("dhcp-server", e.DHCPServer)
		}
		if e.VLAN != 0 {
			_ = c.store.AddNetFact("vlan", strconv.Itoa(int(e.VLAN)))
		}
		// The VLANs of a VTP domain are network-wide too, but kept apart from
		// the link's native VLAN ("vlan"): VTP is unauthenticated, so a large or
		// forged Subset must not crowd the native VLAN out of its fact slots.
		// The store keeps at most store.MaxFactsPerKind per kind, so stop
		// there instead of amplifying writes.
		for i, v := range e.VLANs {
			if i >= store.MaxFactsPerKind {
				break
			}
			_ = c.store.AddNetFact("vtp-vlan", strconv.Itoa(int(v)))
		}
		if d := vtpFact(e.VTPDomain, e.VTPUpdater); d != "" {
			_ = c.store.AddNetFact("vtp-domain", d)
		}
		if e.STPRoot != "" {
			_ = c.store.AddNetFact("stp-root", e.STPRoot)
		}
		// A CDP/LLDP management address is kept as a fact, never as the
		// sender's IP: the frame comes from a port MAC while the address lives
		// on another interface (an SVI), so it must not feed host identity or
		// the IP-conflict check. The advertising device's name rides along so
		// the report can say whose address it is.
		if v := mgmtFact(e.MgmtIP, e.Hostname); v != "" {
			_ = c.store.AddNetFact("mgmt-ip", v)
		}
		// Advertised routes (RIP, RIPng) are network-wide too: the subnets a router
		// says are reachable beyond this segment.
		for _, r := range e.Routes {
			_ = c.store.AddNetFact("route", cleanText(r))
		}
		// Advertised IPv6 on-link prefixes (NDP Router Advertisement), likewise
		// network-wide. The report renders this fact kind in a later commit.
		for _, p := range e.Prefixes {
			_ = c.store.AddNetFact("ipv6-prefix", cleanText(p))
		}
		if e.SrcIP == "" && e.SrcMAC == "" {
			continue
		}
		// Wanted names and IPs hang on the querier IP and the target, not on a
		// host record, and the report scopes them on their own: a refused host
		// address must not let a flood erase them.
		if e.Query != "" {
			_ = c.store.AddWantedName(e.SrcIP, e.Query)
		}
		if e.WantedIP != "" {
			_ = c.store.AddWantedIP(e.WantedIP)
		}
		id, err := c.store.UpsertHost(e.SrcIP, e.SrcMAC, e.Iface, e.Timestamp)
		if errors.Is(err, store.ErrHostsFull) {
			// The store already holds store.MaxHosts hosts and this event came
			// from a new one: all its host data is skipped, like the full-list
			// case below. The network-wide facts and wanted names above were
			// already recorded, and the hosts already known keep updating.
			continue
		}
		if errors.Is(err, store.ErrHostIPsFull) {
			// The host's address list is full and this event came from a new
			// address: the host data it carries (source, names, services, OS,
			// device, domain, vendor) was learnt at an address the host does
			// not record, so none of it is kept. The network-wide facts and
			// wanted names above were already recorded. Not an error: the
			// capture goes on.
			continue
		}
		if err != nil {
			return err
		}
		_ = c.store.AddSource(id, string(e.Protocol))
		if e.Hostname != "" {
			_ = c.store.AddHostname(id, e.Hostname)
		}
		if e.Service != "" {
			_ = c.store.AddService(id, e.Protocol, e.Service)
		}
		if fam, conf := fingerprint.OS(e.OSHint); fam != "" {
			// Keep the raw hint in the signal, like the ttl/mdns/model signals do,
			// so the vendor class or specific OS version (e.g. a DHCP
			// "android-dhcp-11" or a Browser "Windows 7 / Server 2008 R2") is
			// visible in os_signals, not flattened to just the protocol name.
			signal := string(e.Protocol)
			if e.OSHint != "" {
				signal += ":" + e.OSHint
			}
			_ = c.store.AddOSGuess(id, fam, conf, signal)
		}
		if fam, conf := fingerprint.OSFromTTL(e.TTL); fam != "" {
			_ = c.store.AddOSGuess(id, fam, conf, "ttl:"+strconv.Itoa(int(e.TTL)))
		}
		if e.Protocol == model.ProtoMDNS && e.Service != "" {
			if fam, conf := fingerprint.OSFromService(e.Service); fam != "" {
				_ = c.store.AddOSGuess(id, fam, conf, "mdns:"+e.Service)
			}
		}
		if e.Device != "" {
			_ = c.store.SetDevice(id, e.Device)
			if fam, conf := fingerprint.OSFromDevice(e.Device); fam != "" {
				_ = c.store.AddOSGuess(id, fam, conf, "model:"+e.Device)
			}
		}
		if e.Domain != "" || e.Role != "" {
			_ = c.store.AddDomainRel(id, e.Domain, e.Role)
		}
		// A first-hop redundancy virtual MAC is not a NIC vendor: it is the
		// well-known address a standby group answers for the virtual gateway
		// IP. Label it as such (e.g. "HSRP virtual, group 10") instead of the
		// OUI vendor, which would just read "Cisco" and hide the fact that
		// this is the *expected* claimant of a gateway address.
		if label, ok := fingerprint.FHRPVirtual(e.SrcMAC); ok {
			_ = c.store.SetVendor(id, label)
		} else if v := fingerprint.Vendor(e.SrcMAC); v != "" {
			_ = c.store.SetVendor(id, v)
		} else if fingerprint.IsLocallyAdministered(e.SrcMAC) {
			// No OUI match and the U/L bit is set: the host is using a
			// locally-administered (typically randomized) MAC, so its real
			// vendor is hidden. Surface that rather than leaving the vendor
			// blank, which would read the same as a merely-unknown OUI.
			_ = c.store.SetVendor(id, fingerprint.LocallyAdministered)
		}
	}
	return nil
}
