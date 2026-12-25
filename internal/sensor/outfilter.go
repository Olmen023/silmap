package sensor

import (
	"net"
	"regexp"
	"slices"
	"strings"

	"silmap/internal/model"
	"silmap/internal/report"
	"silmap/internal/roe"
	"silmap/internal/store"
)

// ReportData is everything the report is built from, as read from the store:
// the input and the output of FilterReport.
type ReportData struct {
	Hosts     []model.Host
	Queriers  map[string][]string // queried name -> the hosts that asked
	WantedIPs []string
	Facts     []store.NetFact
	Conflicts []store.IPConflict
	// ARPRequests is who ARP-requested whom, and when first.
	ARPRequests []store.ARPRequest
	// LegacyHostIPs marks hosts read from a database written by a silmap that
	// merged the data of an event whose address a full host refused (see
	// store.LegacyHostIPs). Input only; not set in the filtered output.
	LegacyHostIPs bool
}

// FilterReport is the report-time ROE filter. The sensor filters at ingest,
// but a database reused with -db may have been filled under a wider ROE, so
// whatever the report reads from the store passes through the CURRENT run's
// ROE again, with the very rules and scrubber the sensor applies at ingest
// (scopeFacts: scoped, scrubName, scrubStable, scrubNamed, the inet_aton
// rules, the OSPF area exception). On a fresh database it removes nothing.
//
// It never touches the store: it works on copies and returns the filtered
// data plus the removals it made, per field, as numbers only (the same map
// shape as Stats.OutOfScope, to be merged into it; nil when none). The fields:
//
//	host          a host dropped: its interface is not authorised, or its IP,
//	              or any IP it was seen at, is out of scope (or unparseable)
//	host-ip       an out-of-scope address of a dropped host
//	hostname, service, domain, role, device, os, os-signal, host-source
//	              text of a host (an address, or a whole name that is one,
//	              redacted or dropped), counted like the ingest counts texts
//	query         a wanted name redacted, or dropped (an address, or every
//	              querier out of scope: its events would not have been kept;
//	              or a name only a dropped host holds, which did announce)
//	querier       an out-of-scope host removed from a wanted name's queriers
//	wanted-ip     an out-of-scope ARP who-has target, or an address of a
//	              dropped host (it announced: not a silent host)
//	arp-request   an ARP (requester, target) pair, once per pair: dropped for
//	              its out-of-scope target, or left without its requester, whose
//	              IP is out of scope or whose host was dropped
//	gateway, dns, dhcp-server, route, mgmt-ip, vtp-updater
//	              an address or prefix of a network fact taken out (a mgmt-ip
//	              fact is dropped whole, as its event is at ingest)
//	prefix        an out-of-scope NDP prefix ("ipv6-prefix" fact) taken out,
//	              under the key the capture-time filter counts it
//	net-domain, vtp-domain, stp-root, fact
//	              a text fact redacted or dropped ("fact": any other kind)
//	conflict      an IP conflict dropped for its out-of-scope IP
//
// A host seen at any out-of-scope IP is dropped whole, not trimmed: the store
// merges a host by MAC, so its names, services, sources, OS and signals,
// domain, role and device accumulate whatever each event carried, and the
// in-scope part cannot be told from what was learnt at the out-of-scope one.
// A host whose IP list is full keeps its data: the store refuses a new address
// of a full host together with everything its event carried (store.ErrHostIPsFull),
// so every piece of a host's data comes from an address it records, and the
// scope check of those addresses covers it. Only for in.LegacyHostIPs, a
// database written before that rule, is a full host still dropped whole (it
// may hold data learnt at a dropped, possibly out-of-scope, address).
// (Keeping the host with its in-scope IPs, MAC and vendor, and only the
// attributes cleared, was weighed: it needs a per-host note in the model and in
// every renderer, so that an empty host is not read as a quiet one; dropping
// it, counted, is the simpler fail-closed rule.)
//
// The OSPF area ID in a Service ("ospf-area-0.0.0.0/auth-none") is not an
// address and is kept, as at ingest, on a host with the "ospf" source; a
// forged service of that shape from another protocol on such a host is kept
// too (the area is not an address, and the store does not keep which protocol
// wrote a service).
//
// Limit: the store keeps no sender for a fact, a wanted name or IP, or a
// conflict, nor an interface for them, so these can only be judged by their
// content (an address in them), not by who sent them or on which interface:
// a gateway or DNS server announced by an out-of-scope DHCP server, a who-has
// target from an out-of-scope sender, a text fact, and the VRRP-derived
// Expected/Sequential marks of a conflict stay when they hold no out-of-scope
// address. Closing that needs a sender per fact (a schema change, pending the
// owner's decision). An ARP request pair does keep its requester, so both its
// addresses are checked, and its interface through the requester's host. A fact kind this version does not
// know goes through the text scrub.
func FilterReport(r *roe.ROE, in ReportData) (ReportData, map[string]uint64) {
	s := &Sensor{roe: r, legacyHostIPs: in.LegacyHostIPs}
	var out ReportData

	dropped := map[string]bool{}    // MACs of the hosts dropped whole
	droppedIPs := map[string]bool{} // every address of those hosts
	var droppedHosts []model.Host
	for _, h := range in.Hosts {
		if h, ok := s.filterHost(h); ok {
			out.Hosts = append(out.Hosts, h)
		} else {
			droppedHosts = append(droppedHosts, h)
			if h.MAC != "" {
				dropped[h.MAC] = true
			}
			for _, ip := range append([]string{h.IP}, h.IPs...) {
				droppedIPs[ip] = true
			}
		}
	}

	for _, ip := range in.WantedIPs {
		if a := s.scoped(ip); a != "" {
			// An address of a host that was seen but is set aside by scope is
			// not one that "never announced": without the host in the report it
			// would be listed as silent. Not counted as a host removal; the
			// address is counted as removed like any other filtered target.
			if droppedIPs[a] {
				s.countRemoved("wanted-ip", 1)
				continue
			}
			out.WantedIPs = append(out.WantedIPs, a)
		} else {
			s.countRemoved("wanted-ip", 1)
		}
	}

	for _, a := range in.ARPRequests {
		if s.scoped(a.Target) == "" {
			s.countRemoved("arp-request", 1)
			continue
		}
		// A requester known by MAC only is judged by its target. One that may
		// not be shown is taken out, but that somebody asked stays: otherwise
		// a sweep could pass for the only requester of the target.
		if a.IP != "" && s.scoped(a.IP) == "" || dropped[a.MAC] {
			s.countRemoved("arp-request", 1)
			a.MAC, a.IP = "", ""
		}
		out.ARPRequests = append(out.ARPRequests, a)
	}

	if in.Queriers != nil {
		out.Queriers = map[string][]string{}
	}
	// A name only a dropped host holds did announce: without that host in the
	// report, it would pass for a name that never did (and a poisoning
	// candidate). A name a kept host also holds stays, so that host's own
	// answers still count.
	heldOnlyByDropped := map[string]bool{}
	for _, h := range droppedHosts {
		// The report never counts a poisoner suspect's names as announced, so
		// the queries for them must stay to be reported as unseen.
		if report.IsNamePoisoner(h, in.Queriers) {
			continue
		}
		for _, n := range h.Hostnames {
			for _, k := range nameKeys(n) {
				heldOnlyByDropped[k] = true
			}
		}
	}
	for _, h := range out.Hosts {
		for _, n := range h.Hostnames {
			for _, k := range nameKeys(n) {
				delete(heldOnlyByDropped, k)
			}
		}
	}
	for name, qs := range in.Queriers {
		if heldOnlyByDropped[nameKeys(name)[0]] {
			s.countRemoved("query", 1)
			continue
		}
		var kept []string
		for _, q := range qs {
			if a := s.scoped(q); a != "" {
				kept = append(kept, a)
			} else {
				s.countRemoved("querier", 1)
			}
		}
		clean, _ := s.scrubNameField("query", name)
		// Every querier was out of scope: the name came from events the sensor
		// would have dropped, so it goes with them.
		if clean == "" || len(qs) > 0 && len(kept) == 0 {
			if clean != "" {
				s.countRemoved("query", 1)
			}
			continue
		}
		out.Queriers[clean] = append(out.Queriers[clean], kept...)
	}
	// Once per name: many stored names may have been redacted to one.
	for name, qs := range out.Queriers {
		slices.Sort(qs)
		out.Queriers[name] = slices.Compact(qs)
	}

	seen := map[store.NetFact]bool{}
	for _, f := range in.Facts {
		f, ok := s.filterFact(f)
		if !ok || seen[f] {
			continue
		}
		seen[f] = true
		out.Facts = append(out.Facts, f)
	}

	for _, c := range in.Conflicts {
		if s.scoped(c.IP) == "" {
			s.countRemoved("conflict", 1)
			continue
		}
		out.Conflicts = append(out.Conflicts, c)
	}
	return out, s.removed
}

// nameKeys returns the keys a hostname answers to in the report: the name
// lower-cased without a trailing dot or ".local" (as the report compares them),
// first, then its first label when it is a dotted name (a lookup for "pc1" is
// answered by "pc1.corp.example").
func nameKeys(n string) []string {
	n = strings.ToLower(n)
	n = strings.TrimSuffix(n, ".")
	n = strings.TrimSuffix(n, ".local")
	keys := []string{n}
	if label, _, dotted := strings.Cut(n, "."); dotted && label != "" {
		keys = append(keys, label)
	}
	return keys
}

// scrubField is scrubName for a text with no inet_aton rule, counted.
func (s *Sensor) scrubField(field, v string) string {
	s.tally = 0
	out := s.scrubName(v)
	s.countRemoved(field, s.tally)
	return out
}

// filterHost returns h with its text scrubbed, or false when the host is
// dropped: its interface is not authorised, or its IP (or any of its IPs) is
// out of scope or does not parse. A host with no address at all (known by
// MAC only) is kept.
func (s *Sensor) filterHost(h model.Host) (model.Host, bool) {
	if h.Iface != "" && !s.roe.InterfaceAllowed(h.Iface) {
		s.countRemoved("host", 1)
		return h, false
	}
	// The store merges a host by MAC: its names, services, sources and OS
	// signals are whatever its events carried, from any address. One that was
	// seen at an out-of-scope address may hold what it learnt there, so it
	// goes whole instead of keeping the in-scope part (fail closed).
	out := 0
	for i, ip := range append([]string{h.IP}, h.IPs...) {
		if ip != "" && (i == 0 || ip != h.IP) && s.scoped(ip) == "" {
			out++ // IPs[0] repeats IP: one address, counted once
		}
	}
	if out > 0 {
		s.countRemoved("host-ip", out)
		s.countRemoved("host", 1)
		return h, false
	}
	// In a database from before the store refused a full host's new address
	// whole, a full IP list may have dropped further addresses, an out-of-scope
	// one among them, whose data the host kept: the rule above cannot be
	// checked, so drop it (fail closed). With the current store the full host's
	// data all comes from addresses it records, and is checked above.
	if s.legacyHostIPs && len(h.IPs) >= store.MaxPerHost {
		s.countRemoved("host", 1)
		return h, false
	}

	var named []string
	add := func(list *[]string, v string) { *list = appendUnique(*list, v) }

	hostnames := h.Hostnames
	h.Hostnames = nil
	for _, n := range hostnames {
		v, nm := s.scrubNameField("hostname", n)
		if nm != "" {
			named = append(named, nm)
		}
		add(&h.Hostnames, v)
	}
	var nm string
	h.Domain, nm = s.scrubNameField("domain", h.Domain)
	if nm != "" {
		named = append(named, nm)
	}
	h.Role = s.scrubField("role", h.Role)
	h.Device = s.scrubField("device", h.Device)
	h.OS = s.scrubField("os", h.OS)

	// An NBT-NS service repeats the NetBIOS name ("3232235777<20>"): a name
	// that is, whole, an out-of-scope address goes from every text.
	for _, svc := range h.Services {
		for _, m := range nbtLabel.FindAllStringSubmatch(model.CleanText(visible(svc)), -1) {
			if s.outAtonName(m[1]) {
				named = append(named, atonWhole(m[1]))
			}
		}
	}
	ospf := false
	for _, src := range h.Sources {
		ospf = ospf || src == string(model.ProtoOSPF)
	}
	services := h.Services
	h.Services = nil
	for _, svc := range services {
		if ospf && ospfService.MatchString(svc) {
			add(&h.Services, svc)
			continue
		}
		s.tally = 0
		if len(named) > 0 {
			svc = unpadded(svc) // before the cap, as at ingest
		}
		v := s.scrubNamed(s.scrubName(svc), named)
		s.countRemoved("service", s.tally)
		add(&h.Services, v)
	}

	signals := h.OSSignals
	h.OSSignals = nil
	for _, sig := range signals {
		// "protocol:hint": the hint alone is scrubbed, as at ingest. Scrubbing
		// the joined text would cap it, cutting through an address that fit,
		// and could read a hint starting with ":" as part of an IPv6 address.
		tag := signalTag.FindString(sig)
		rest := sig[len(tag):]
		s.tally = 0
		v := s.scrubName(rest)
		if v == "" && rest != "" {
			// A hint that was nothing but an out-of-scope address leaves no
			// signal, as at ingest.
			s.countRemoved("os-signal", max(s.tally, 1))
			continue
		}
		s.countRemoved("os-signal", s.tally)
		add(&h.OSSignals, tag+v)
	}

	sources := h.Sources
	h.Sources = nil
	for _, src := range sources {
		add(&h.Sources, s.scrubField("host-source", src))
	}
	return h, true
}

// signalTag is the "protocol:" prefix of an OS signal. It needs a letter that
// is no hex digit and allows no dot, so it never takes the start of an
// address; a signal without it is scrubbed whole.
var signalTag = regexp.MustCompile(`^[a-z0-9]*[g-z][a-z0-9]*:`)

// vtpUpdater finds the updater joined into a "vtp-domain" fact value.
var vtpUpdater = regexp.MustCompile(`, updater ([^)]*)\)$`)

// filterFact returns f with its out-of-scope content removed, or false when
// the fact is dropped.
func (s *Sensor) filterFact(f store.NetFact) (store.NetFact, bool) {
	switch f.Kind {
	case "gateway", "dns", "dhcp-server":
		if s.scoped(f.Value) == "" {
			s.countRemoved(f.Kind, 1)
			return f, false
		}
	case "route":
		if _, n, err := net.ParseCIDR(f.Value); err != nil || !s.roe.PrefixInScope(n) {
			s.countRemoved("route", 1)
			return f, false
		}
	case "ipv6-prefix":
		// An NDP prefix is kept like a route, by the ROE's prefix rule, and
		// counted under the key the capture-time filter uses for it.
		if _, n, err := net.ParseCIDR(f.Value); err != nil || !s.roe.PrefixInScope(n) {
			s.countRemoved("prefix", 1)
			return f, false
		}
	case "mgmt-ip":
		// "IP (device)": an out-of-scope IP drops the fact, as it drops the
		// event at ingest; the device name is scrubbed.
		ip, rest, hasDev := strings.Cut(f.Value, " (")
		if s.scoped(ip) == "" {
			s.countRemoved("mgmt-ip", 1)
			return f, false
		}
		f.Value = ip
		if hasDev {
			// The device is the advertiser's hostname at ingest: the
			// whole-name inet_aton rule applies.
			if dev, _ := s.scrubNameField("hostname", strings.TrimSuffix(rest, ")")); dev != "" {
				f.Value = ip + " (" + dev + ")"
			}
		}
	case "vtp-domain":
		// "LAB (revision 42, updater 10.0.0.3)": an out-of-scope updater is
		// taken out, as the sensor drops it before the correlator joins it.
		v := f.Value
		if m := vtpUpdater.FindStringSubmatchIndex(v); m != nil && s.scoped(v[m[2]:m[3]]) == "" {
			v = v[:m[0]] + ")"
			s.countRemoved("vtp-updater", 1)
		}
		if f.Value = s.scrubField("vtp-domain", v); f.Value == "" {
			return f, false
		}
	case "domain":
		v, _ := s.scrubNameField("net-domain", f.Value)
		if f.Value = v; v == "" {
			return f, false
		}
	case "stp-root":
		if f.Value = s.scrubField("stp-root", f.Value); f.Value == "" {
			return f, false
		}
	default: // vlan and vtp-vlan are numbers; the scrub leaves them as they are
		if f.Value = s.scrubField("fact", f.Value); f.Value == "" {
			return f, false
		}
	}
	return f, true
}

// appendUnique appends v unless it is empty or already in list.
func appendUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
