// Package model holds the normalized data types shared across silmap.
//
// Everything the tool knows derives from Event: the single, append-only
// unit that a protocol parser emits and the store persists. Hosts,
// Services, OSGuesses and DomainRels are projections built from Events.
package model

import "time"

// Protocol identifies the passive source of an observation. silmap never
// solicits these; it only reports what hosts broadcast or query on their own.
type Protocol string

const (
	ProtoARP     Protocol = "arp"
	ProtoMDNS    Protocol = "mdns"
	ProtoLLMNR   Protocol = "llmnr"
	ProtoNBTNS   Protocol = "nbt-ns"
	ProtoDHCP    Protocol = "dhcp"
	ProtoBrowser Protocol = "browser"
	ProtoSSDP    Protocol = "ssdp"
	ProtoWSD     Protocol = "wsd"
	ProtoLLDP    Protocol = "lldp"
	ProtoCDP     Protocol = "cdp"
	ProtoHSRP    Protocol = "hsrp"
	ProtoVRRP    Protocol = "vrrp"
	ProtoSTP     Protocol = "stp"
	ProtoOSPF    Protocol = "ospf"
	ProtoEIGRP   Protocol = "eigrp"
	ProtoMNDP    Protocol = "mndp"
	ProtoRIP     Protocol = "rip"
	ProtoDTP     Protocol = "dtp"
	ProtoVTP     Protocol = "vtp"
	ProtoNDP     Protocol = "ndp"
	ProtoDHCPv6  Protocol = "dhcpv6"
	ProtoRIPng   Protocol = "ripng"
	ProtoMLD     Protocol = "mld"
)

// Event is a normalized observation emitted by a protocol parser. It flows
// across the sensor event bus and is persisted append-only. Raw packet bytes
// are never stored here, only a short human-readable Summary.
type Event struct {
	Timestamp time.Time
	Protocol  Protocol
	Iface     string
	SrcIP     string
	SrcMAC    string
	// Hostname announced or queried, when the protocol carries one.
	Hostname string
	// Optional protocol-specific hints.
	Service string // a service the host offers (e.g. NetBIOS suffix)
	Device  string // hardware model from an mDNS device-info TXT (e.g. Macmini8,1)
	Domain  string // workgroup/domain the host belongs to
	Role    string // dc / server / workstation (from Browser)
	OSHint  string // OS fingerprint hint (e.g. DHCP vendor class)
	TTL     uint8  // observed IP TTL / IPv6 hop limit (0 when not an IP packet)
	// Routed marks a NetBIOS datagram that reached the sensor through a router,
	// so SrcMAC is the router's and not SrcIP's: unicast destination MAC and IP,
	// and a TTL 1 to 16 below 64, 128 or 255. A guess from forgeable fields; see
	// core.Correlator for what it changes. Only the NBT-NS and Browser parsers
	// set it.
	Routed   bool
	Query    string // a name the source host is querying for (LLMNR / NBT-NS)
	WantedIP string // an IP the source host is ARP-requesting (who-has target)
	VLAN     uint16 // native VLAN advertised by a switch (CDP); 0 when none
	// VLANs are the VLAN IDs of a domain a switch advertises (VTP): network-wide
	// intel, not tied to the source host.
	VLANs []uint16
	// VTPDomain is the readable VTP domain line ("LAB (revision 42)"):
	// network-wide intel, not tied to the source host. VTPUpdater is the IP of
	// the switch that last updated the domain, kept apart so the sensor can
	// check it against the ROE; the correlator joins the two into the fact
	// ("LAB (revision 42, updater 10.0.0.3)").
	VTPDomain  string
	VTPUpdater string
	// Segment-level infrastructure (network-wide, not tied to the source host):
	// default gateways — DHCP routers (opt 3) or an HSRP virtual IP — plus DNS
	// servers (DHCP opt 6) and the DHCP domain name (opt 15).
	Routers []string
	// Routes are the prefixes a router advertises (RIP, RIPng), e.g. "10.20.0.0/16":
	// the subnets reachable beyond this segment, network-wide intel for planning
	// an authorized engagement.
	Routes    []string
	Resolvers []string
	NetDomain string
	// Prefixes are the IPv6 on-link prefixes a router advertises (NDP Router
	// Advertisement Prefix Information), in "2001:db8:1::/64" form: network-wide
	// intel like Routes.
	Prefixes []string
	// DHCPServer is the DHCP server's own IP (option 54), a high-value target
	// (often the domain controller) distinct from the gateway it hands out.
	DHCPServer string
	// STPRoot is the spanning-tree root bridge ("mac (priority N)") a BPDU
	// names: the logical center of the switched segment.
	STPRoot string
	// MgmtIP is the management address a device advertises over CDP/LLDP. It is
	// deliberately NOT SrcIP: a switch sends CDP/LLDP from each port's own MAC
	// while the management IP lives on an SVI answering ARP with another MAC, so
	// binding the two would fake an IP conflict and attach an address to the
	// port that may not even be on this segment. Recorded as a "mgmt-ip" fact.
	MgmtIP string
	// Summary is a one-line description, never full packet contents.
	Summary string
}

// Host is a discovered endpoint. Identity is (IP, MAC). The derived fields
// (Hostnames, Services, OS, Domain, Role) are assembled from the observation
// stream by the correlator.
type Host struct {
	ID int64  `json:"-"` // internal store id, not part of the report
	IP string `json:"ip"`
	// IPs is every address seen for the host, without duplicates (bounded like
	// the other per-host lists): a MAC that answers for several addresses keeps
	// them all. IPv4 addresses come first, then IPv6 ones (link-local or
	// global), each group in order of arrival. IPs[0] is IP, kept on its own for
	// compatibility: a host with any IPv4 address has an IPv4 IP, whatever it
	// was first seen with; the IPv6 addresses are secondary.
	IPs          []string `json:"ips,omitempty"`
	MAC          string   `json:"mac"`
	Hostnames    []string `json:"hostnames,omitempty"`
	Services     []string `json:"services,omitempty"`
	Sources      []string `json:"sources,omitempty"`
	OS           string   `json:"os,omitempty"`
	OSConfidence float64  `json:"os_confidence,omitempty"`
	// OSSignals are the distinct signals backing the winning OS family (e.g.
	// "dhcp", "ttl:120"); more than one means independent corroboration.
	OSSignals []string `json:"os_signals,omitempty"`
	// Device is the hardware model advertised over mDNS (e.g. "Macmini8,1").
	Device    string    `json:"device,omitempty"`
	Vendor    string    `json:"vendor,omitempty"`
	Domain    string    `json:"domain,omitempty"`
	Role      string    `json:"role,omitempty"`
	Iface     string    `json:"iface,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Service is a passively observed service on a host.
type Service struct {
	ID       int64
	HostID   int64
	Protocol Protocol
	Name     string
	Port     int
}

// OSGuess is a low-confidence OS inference from a passive signal.
type OSGuess struct {
	HostID     int64
	Family     string
	Confidence float64
	Signal     string
}

// DomainRel links a host to an observed domain and its apparent role
// (dc, server, workstation), inferred only from broadcast traffic.
type DomainRel struct {
	HostID int64
	Domain string
	Role   string
}
