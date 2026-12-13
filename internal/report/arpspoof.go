package report

import (
	"fmt"
	"sort"
	"strings"

	"silmap/internal/model"
	"silmap/internal/store"
)

// ARPSuspect is a host (one MAC) whose addresses fit an ARP-spoofing
// impersonation of a gateway: it claims a known gateway IP and at least one
// other address. See suspectARPSpoofing for the heuristic and its limits.
type ARPSuspect struct {
	MAC string `json:"mac"`
	// IP is the host's primary address (it may itself be the gateway IP).
	IP string `json:"ip,omitempty"`
	// GatewayIPs are the inventory gateway IPs this MAC claims.
	GatewayIPs []string `json:"gateway_ips"`
	// OtherIPs are the rest of the MAC's addresses.
	OtherIPs []string `json:"other_ips"`
	// ClaimedByOthers are the MAC's addresses, gateway ones included, that a
	// different MAC also claims (an IP conflict, or another host's primary
	// address): the stronger evidence, because the MAC is answering for
	// addresses that belong to someone else — the textbook case is the real
	// router owning the gateway IP the suspect answers for too.
	ClaimedByOthers []string `json:"claimed_by_others,omitempty"`
}

// suspectARPSpoofing applies the (deliberately simple) impersonation
// heuristic: a host is suspect when its address set (primary IP plus IPs)
// holds at least one inventory gateway IP and at least one address that is
// not a gateway. A MAC holding gateway IPs only (a VRRP virtual MAC with
// several VIPs, a router listed twice in DHCP option 3) is not suspect. It
// flags the host, never confirms an attack, and the report must not name the
// gateway after it (annotateIPs, BuildGraph).
//
// Known false positives, accepted on purpose (a passive sensor cannot tell
// them apart from the attack):
//   - proxy ARP: a router answering ARP for hosts behind it;
//   - a router or firewall with several addresses on one segment (secondary
//     addresses; VRRP/HSRP/CARP running with the real MAC, not the virtual one);
//   - an open question: Apple's Bonjour Sleep Proxy answers ARP for sleeping
//     hosts, and whether that shows up here as a gateway MAC is unverified.
//
// The ClaimedByOthers evidence separates the strong cases (another MAC owns
// that address too) from the plain multi-address router.
func suspectARPSpoofing(hosts []model.Host, gateways []string, conflicts []store.IPConflict) []ARPSuspect {
	if len(gateways) == 0 {
		return nil
	}
	gw := map[string]bool{}
	for _, g := range gateways {
		gw[g] = true
	}
	var out []ARPSuspect
	for _, h := range hosts {
		set := map[string]bool{}
		if h.IP != "" {
			set[h.IP] = true
		}
		for _, ip := range h.IPs {
			if ip != "" {
				set[ip] = true
			}
		}
		if len(set) < 2 {
			continue
		}
		s := ARPSuspect{MAC: h.MAC, IP: h.IP}
		for ip := range set {
			if gw[ip] {
				s.GatewayIPs = append(s.GatewayIPs, ip)
			} else {
				s.OtherIPs = append(s.OtherIPs, ip)
			}
			if claimedByOther(ip, h.MAC, hosts, conflicts) {
				s.ClaimedByOthers = append(s.ClaimedByOthers, ip)
			}
		}
		if len(s.GatewayIPs) == 0 || len(s.OtherIPs) == 0 {
			continue
		}
		s.GatewayIPs = sortIPs(s.GatewayIPs)
		s.OtherIPs = sortIPs(s.OtherIPs)
		s.ClaimedByOthers = sortIPs(s.ClaimedByOthers)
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

// claimedByOther reports whether a MAC other than mac also claims ip: a
// conflict on that IP naming another MAC, or another host whose primary IP it is.
func claimedByOther(ip, mac string, hosts []model.Host, conflicts []store.IPConflict) bool {
	for _, c := range conflicts {
		if c.IP != ip {
			continue
		}
		for _, m := range c.MACs {
			if !strings.EqualFold(m, mac) {
				return true
			}
		}
	}
	for _, h := range hosts {
		if h.IP == ip && !strings.EqualFold(h.MAC, mac) {
			return true
		}
	}
	return false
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
const arpSuspectCaveat = "possible impersonation, but proxy ARP or a multi-address router looks the same"
