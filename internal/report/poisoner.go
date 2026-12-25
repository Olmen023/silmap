package report

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"silmap/internal/model"
)

// poisonerMinNames is how many distinct hostnames of one host must have been
// queried by some other host before the host is a name-poisoning suspect. A
// handful of aliases is normal for a server; four or more names answered by
// one single-IPv4 host is what Responder looks like.
const poisonerMinNames = 4

// netbiosNameLen is the NetBIOS name length: the comparison key of a name is
// cut to it, so "fileserver0123456" and its NBT-NS form compare equal.
const netbiosNameLen = 15

// NamePoisoner is a host that holds, as hostnames, at least poisonerMinNames
// names other hosts had queried for: the signature of an LLMNR/NBT-NS/mDNS
// poisoner (Responder) answering every query with its own address. A
// heuristic with a known false positive (a legitimate server with several
// aliases looks the same), not a verdict.
type NamePoisoner struct {
	MAC string `json:"mac"`
	IP  string `json:"ip,omitempty"`
	// Names are the host's hostnames that counted as queried by others (one
	// per distinct comparison key), in their original spelling, sorted.
	Names []string `json:"names"`
}

// nameKey is the comparison key of a hostname or queried name: normalized,
// first label, first 15 bytes. "fs01", "FS01.corp.example" and a truncated
// NetBIOS form of a long name count as one.
func nameKey(n string) string {
	n = normalizeName(n)
	if label, _, dotted := strings.Cut(n, "."); dotted {
		n = label
	}
	if len(n) > netbiosNameLen {
		n = n[:netbiosNameLen]
	}
	return n
}

// ownAddrs returns the addresses that identify a host as a querier of itself.
// Queriers are always IPs; the MAC is kept only as a defence.
func ownAddrs(h model.Host) map[string]bool {
	own := map[string]bool{}
	if h.IP != "" {
		own[h.IP] = true
	}
	for _, ip := range h.IPs {
		own[ip] = true
	}
	if h.MAC != "" {
		own[h.MAC] = true
	}
	return own
}

// ipv4Count counts the distinct IPv4 addresses of a host.
func ipv4Count(h model.Host) int {
	seen := map[netip.Addr]bool{}
	for _, s := range append([]string{h.IP}, h.IPs...) {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			seen[a] = true
		}
	}
	return len(seen)
}

// queriersByKey pools the queriers per comparison key, so the FQDN, short and
// 15-byte forms of a queried name share their askers, each listed once: forged
// names sharing a key would otherwise be scanned over and over.
func queriersByKey(queriers map[string][]string) map[string][]string {
	byKey := map[string][]string{}
	for name, qs := range queriers {
		if k := nameKey(name); k != "" {
			byKey[k] = append(byKey[k], qs...)
		}
	}
	for k, qs := range byKey {
		slices.Sort(qs)
		byKey[k] = slices.Compact(qs)
	}
	return byKey
}

// suspectNamePoisoners flags the hosts with at least poisonerMinNames distinct
// hostname keys queried by a host other than themselves, holding at most one
// IPv4 address (a MAC fronting several machines, a NAT or proxy, would pool
// their names), unless the host is also an ARP-spoofing suspect (arpMACs): that
// one needs two addresses by definition, and Responder plus ARP spoofing is
// the combination worth reporting. queriers maps each queried name to the hosts that asked for
// it; an empty querier, or one of the host's own addresses, does not count. The
// result is sorted by MAC then IP.
func suspectNamePoisoners(hosts []model.Host, queriers map[string][]string, arpMACs map[string]bool) []NamePoisoner {
	if len(queriers) == 0 {
		return nil
	}
	byKey := queriersByKey(queriers)
	var out []NamePoisoner
	for _, h := range hosts {
		if len(h.Hostnames) < poisonerMinNames || (ipv4Count(h) > 1 && !arpMACs[h.MAC]) {
			continue
		}
		own := ownAddrs(h)
		counted := map[string]string{} // key → first hostname spelling
		for _, n := range h.Hostnames {
			k := nameKey(n)
			if k == "" {
				continue
			}
			if _, dup := counted[k]; dup {
				continue
			}
			for _, q := range byKey[k] {
				if q != "" && !own[q] {
					counted[k] = n
					break
				}
			}
		}
		if len(counted) < poisonerMinNames {
			continue
		}
		names := make([]string, 0, len(counted))
		for _, n := range counted {
			names = append(names, n)
		}
		sort.Strings(names)
		out = append(out, NamePoisoner{MAC: h.MAC, IP: h.IP, Names: names})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MAC != out[j].MAC {
			return out[i].MAC < out[j].MAC
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// IsNamePoisoner reports whether h matches the name-poisoner profile given the
// names others asked for (the criterion the report applies when it decides
// which names count as announced).
func IsNamePoisoner(h model.Host, queriers map[string][]string) bool {
	return len(suspectNamePoisoners([]model.Host{h}, queriers, nil)) > 0
}

// poisonerSet marks the suspects by host identity (MAC and primary IP).
func poisonerSet(ps []NamePoisoner) map[[2]string]bool {
	set := make(map[[2]string]bool, len(ps))
	for _, p := range ps {
		set[[2]string{p.MAC, p.IP}] = true
	}
	return set
}

// namePoisonerNote renders the evidence of one suspect for the text and
// Markdown reports; each value passes through f (listValue for text, mdCode
// for Markdown).
func namePoisonerNote(p NamePoisoner, f func(string) string) string {
	who := f(p.MAC)
	switch {
	case p.MAC == "": // seen only routed
		who = f(p.IP)
	case p.IP != "":
		who += " (" + f(p.IP) + ")"
	}
	names := make([]string, len(p.Names))
	for i, n := range p.Names {
		names[i] = f(n)
	}
	return fmt.Sprintf("%s holds %d names other hosts queried for: %s", who, len(p.Names), strings.Join(names, ", "))
}

// namePoisonerCaveat is the standing caveat of every suspect line.
const namePoisonerCaveat = "possible LLMNR/NBT-NS/mDNS poisoner, but a server legitimately holding several aliases looks the same; a suspect, not a verdict"
