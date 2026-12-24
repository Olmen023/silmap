package report

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/store"
)

// ARPSuspect is a host (one MAC) whose addresses fit an ARP-spoofing
// impersonation of a gateway: it claims a known gateway IP and at least one
// other address. See suspectARPSpoofing for the heuristic and its limits.
type ARPSuspect struct {
	MAC string `json:"mac"`
	// IP is the host's primary address (it may itself be the gateway IP, or an
	// IPv6 address that is not counted as evidence).
	IP string `json:"ip,omitempty"`
	// GatewayIPs are the inventory gateway IPs this MAC claims.
	GatewayIPs []string `json:"gateway_ips"`
	// OtherIPs are the rest of the counted addresses of the MAC (IPv4 ones; see
	// countsAsEvidence), not every address it holds.
	OtherIPs []string `json:"other_ips"`
	// ClaimedByOthers are the MAC's counted addresses, gateway ones included,
	// that a different MAC also claims (an IP conflict, or another host's
	// primary address): the stronger evidence, because the MAC is answering for
	// addresses that belong to someone else — the textbook case is the real
	// router owning the gateway IP the suspect answers for too.
	ClaimedByOthers []string `json:"claimed_by_others,omitempty"`
}

// suspectARPSpoofing applies the (deliberately simple) impersonation
// heuristic: a host is suspect when its counted addresses (primary IP, IPs
// and the ones it contests in an IP conflict) hold at least one inventory gateway IP and at least one address that is
// not a gateway. A MAC holding gateway IPs only (a VRRP virtual MAC with
// several VIPs, a router listed twice in DHCP option 3) is not suspect. Nor is
// an FHRP virtual MAC (fingerprint.FHRPVirtual: one standby group serving
// several virtual addresses) while no other MAC claims any of its addresses;
// as soon as one does, it is judged like any MAC. It
// flags the host, never confirms an attack, and the report must not name the
// gateway after it (annotateIPs, BuildGraph).
//
// Which addresses count (countsAsEvidence): every IPv4 address, because ARP
// binds IPv4; an IPv6 address only when it is itself an inventory gateway and
// the inventory has an IPv4 gateway. So a dual-stack router also seen from
// fe80:: or a global IPv6 is not suspect, while a station at 10.0.0.66 that
// sends Router Advertisements as fe80::a (the mitm6 pattern) still is.
//
// Known false positives, accepted on purpose (a passive sensor cannot tell
// them apart from the attack):
//   - proxy ARP: a router answering ARP for hosts behind it;
//   - a router seen from both sides (SPAN port, several VLANs), which forwards
//     the traffic of hosts that are also seen directly;
//   - a router or firewall with several addresses on one segment (secondary
//     addresses; VRRP/HSRP/CARP running with the real MAC, not the virtual one;
//     or a virtual MAC where another MAC also claims one of its addresses);
//   - a separate IPv6 router (an RA gateway) that also has its own non-gateway
//     IPv4 address;
//   - an open question: Apple's Bonjour Sleep Proxy answers ARP for sleeping
//     hosts, and whether that shows up here as a gateway MAC is unverified.
//
// Known false negatives, also accepted:
//   - a rogue RA is missed when no IPv4 gateway was observed (its IPv6 address
//     is then not counted), and the gateway line may name it after the station;
//   - an attacker whose only IPv4 address is the forged gateway one has no
//     second counted address;
//   - an attacker using a virtual-format MAC whose addresses no other MAC
//     claims (the real gateway silent for the whole capture) is not flagged;
//   - routed NetBIOS (model.Event.Routed) adds no address to the frame's MAC
//     while the source address is bound to none: an attacker whose only other
//     address is a victim seen through them alone looks like its router, and
//     someone who forges the TTL can keep their MAC out of that event.
//
// The ClaimedByOthers evidence separates the strong cases (another MAC owns
// that address too) from the plain multi-address router.
func suspectARPSpoofing(hosts []model.Host, gateways []string, conflicts []store.IPConflict) []ARPSuspect {
	if len(gateways) == 0 {
		return nil
	}
	gw := map[string]bool{}
	v4gw := false
	for _, g := range gateways {
		gw[g] = true
		v4gw = v4gw || isIPv4(g)
	}
	claims := claimants(hosts, conflicts)
	// An address a MAC contests is one it uses, even when the host does not hold
	// it: a routed datagram seen before the address's owner (model.Event.Routed).
	contested := map[string][]string{}
	for _, c := range conflicts {
		for _, m := range c.MACs {
			contested[m] = append(contested[m], c.IP)
		}
	}
	var out []ARPSuspect
	for _, h := range hosts {
		set := map[string]bool{}
		if countsAsEvidence(h.IP, gw, v4gw) {
			set[h.IP] = true
		}
		for _, ip := range h.IPs {
			if countsAsEvidence(ip, gw, v4gw) {
				set[ip] = true
			}
		}
		for _, ip := range contested[h.MAC] {
			// Bounded like the host's own list; a gateway always counts.
			if countsAsEvidence(ip, gw, v4gw) && (gw[ip] || len(set) < store.MaxPerHost) {
				set[ip] = true
			}
		}
		held := 0 // gateways among them
		for ip := range set {
			if gw[ip] {
				held++
			}
		}
		// A suspect holds a gateway and another address.
		if held == 0 || held == len(set) {
			continue
		}
		s := ARPSuspect{MAC: h.MAC, IP: h.IP}
		for ip := range set {
			if gw[ip] {
				s.GatewayIPs = append(s.GatewayIPs, ip)
			} else {
				s.OtherIPs = append(s.OtherIPs, ip)
			}
			if claimedByOther(claims, ip, h.MAC) {
				s.ClaimedByOthers = append(s.ClaimedByOthers, ip)
			}
		}
		s.GatewayIPs = sortIPs(s.GatewayIPs)
		s.OtherIPs = sortIPs(s.OtherIPs)
		s.ClaimedByOthers = sortIPs(s.ClaimedByOthers)
		if _, virtual := fingerprint.FHRPVirtual(h.MAC); virtual && len(s.ClaimedByOthers) == 0 {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MAC != out[j].MAC {
			return out[i].MAC < out[j].MAC
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// isIPv4 reports whether s is a plain IPv4 address. An IPv4-mapped IPv6
// address (::ffff:a.b.c.d) is IPv6 here (not normalized), and an unparseable
// string is not IPv4.
func isIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// countsAsEvidence reports whether ip enters the impersonation heuristic: any
// IPv4 address, or an IPv6 gateway address when an IPv4 gateway exists too
// (hasV4GW). Other IPv6 addresses (link-local from MLD/NS/mDNS, global) are
// ignored, as are empty and unparseable strings.
func countsAsEvidence(ip string, gw map[string]bool, hasV4GW bool) bool {
	if isIPv4(ip) {
		return true
	}
	if !hasV4GW || !gw[ip] {
		return false
	}
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Is6()
}

// claimants indexes the MACs (lower-cased) that claim each IP: those of the
// conflicts on it and of the hosts whose primary IP it is.
func claimants(hosts []model.Host, conflicts []store.IPConflict) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(ip, mac string) {
		if out[ip] == nil {
			out[ip] = map[string]bool{}
		}
		out[ip][strings.ToLower(mac)] = true
	}
	for _, c := range conflicts {
		for _, m := range c.MACs {
			add(c.IP, m)
		}
	}
	for _, h := range hosts {
		// A host without a MAC (seen only routed, say) is not "another MAC".
		if h.MAC != "" {
			add(h.IP, h.MAC)
		}
	}
	return out
}

// claimedByOther reports whether a MAC other than mac also claims ip.
func claimedByOther(claims map[string]map[string]bool, ip, mac string) bool {
	macs := claims[ip]
	return len(macs) > 1 || len(macs) == 1 && !macs[strings.ToLower(mac)]
}

// suspectGateways maps each suspect MAC to the gateway IPs it must not be
// named after.
func suspectGateways(inv Inventory) map[string]map[string]bool {
	if len(inv.SuspectedARPSpoofing) == 0 {
		return nil
	}
	m := map[string]map[string]bool{}
	for _, s := range inv.SuspectedARPSpoofing {
		// A host without a MAC is keyed by its single IP in the store, so it
		// is never a suspect; skipped so it could never bar another one.
		if s.MAC == "" {
			continue
		}
		if m[s.MAC] == nil {
			m[s.MAC] = map[string]bool{}
		}
		for _, ip := range s.GatewayIPs {
			m[s.MAC][ip] = true
		}
	}
	return m
}

// arpSuspectNote renders the evidence of one suspect, shared by the text and
// Markdown reports; each value is passed through f (identity for text, mdCode
// for Markdown).
func arpSuspectNote(s ARPSuspect, f func(string) string) string {
	join := func(ips []string) string {
		v := make([]string, len(ips))
		for i, ip := range ips {
			v[i] = f(ip)
		}
		return strings.Join(v, ", ")
	}
	note := fmt.Sprintf("%s claims gateway %s and also %s", f(s.MAC), join(s.GatewayIPs), join(s.OtherIPs))
	if len(s.ClaimedByOthers) > 0 {
		note += "; also claimed by another MAC: " + join(s.ClaimedByOthers)
	}
	return note
}

// arpSuspectCaveat is the standing caveat of every suspect line.
const arpSuspectCaveat = "possible impersonation, but proxy ARP, a multi-address router or a rogue/second IPv6 router looks the same"
