package report

import (
	"fmt"
	"sort"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// The default sweep thresholds. A scan of a /24 asks for up to 254 addresses
// in seconds; a host normally asks for a handful of neighbours; a gateway asks
// for many, but spread over its ARP cache lifetime, except after a restart or
// when somebody scans through it.
const (
	DefaultSweepTargets = 32
	DefaultSweepWindow  = 10 * time.Second
)

// ARPSweep is one requester (MAC and IP) that ARP-requested many different
// addresses in a short time. A heuristic with known false positives (a gateway,
// a monitoring server), not a verdict.
type ARPSweep struct {
	MAC string `json:"mac"`
	IP  string `json:"ip,omitempty"`
	// Targets counts the distinct addresses of the burst; FirstSeen/LastSeen
	// bound it and FirstTarget/LastTarget are its numerically lowest and
	// highest address. A requester with several bursts has them pooled here,
	// so the two times can be far apart; Bursts says how many there were.
	Targets     int       `json:"targets"`
	Bursts      int       `json:"bursts"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	FirstTarget string    `json:"first_target"`
	LastTarget  string    `json:"last_target"`
	// OnlyRequestedBySweep are the addresses of the burst that were never seen
	// and that nothing but sweeps asked for: taken out of SilentHosts.
	OnlyRequestedBySweep []string `json:"only_requested_by_sweep,omitempty"`
}

// sweepRequester identifies who sent ARP requests.
type sweepRequester struct{ mac, ip string }

// ApplyARPSweeps fills inv.SuspectedARPSweeps from the ARP requests and takes
// out of inv.SilentHosts the addresses nothing but sweeps asked for. Call it
// right after BuildInventory. A requester is a suspect when some window of the
// given length (inclusive) holds at least minTargets different targets; its
// burst is the union of all such windows. A request with neither MAC nor IP
// comes from an unknown host: it is no suspect, but somebody asked. minTargets <= 0 or window <= 0 leaves
// the inventory untouched. reqs is not modified.
//
// SilentHosts is left as it is when the request list was truncated: a normal
// host that asked for one of the addresses may be missing from it.
func (inv *Inventory) ApplyARPSweeps(reqs []store.ARPRequest, minTargets int, window time.Duration) {
	if minTargets <= 0 || window <= 0 {
		return
	}
	// requester → target → earliest request.
	byReq := map[sweepRequester]map[string]time.Time{}
	for _, r := range reqs {
		k := sweepRequester{r.MAC, r.IP}
		if byReq[k] == nil {
			byReq[k] = map[string]time.Time{}
		}
		if at, ok := byReq[k][r.Target]; !ok || r.First.Before(at) {
			byReq[k][r.Target] = r.First
		}
	}

	var sweeps []ARPSweep
	burst := map[sweepRequester][]string{} // targets of each suspect's burst
	outside := map[string]bool{}           // target → asked outside a burst
	requested := map[string]bool{}
	for k, targets := range byReq {
		if k == (sweepRequester{}) {
			for t := range targets {
				requested[t], outside[t] = true, true
			}
			continue
		}
		order := make([]string, 0, len(targets))
		for t := range targets {
			order = append(order, t)
			requested[t] = true
		}
		sort.Slice(order, func(i, j int) bool {
			a, b := targets[order[i]], targets[order[j]]
			if !a.Equal(b) {
				return a.Before(b)
			}
			return order[i] < order[j]
		})
		var in []string
		bursts := 0
		covered, end := 0, 0 // order[:covered] is classified; end closes the window
		for i := range order {
			for end < len(order) && targets[order[end]].Sub(targets[order[i]]) <= window {
				end++
			}
			if end-i < minTargets {
				continue
			}
			if bursts == 0 || i >= covered {
				bursts++ // shares no request with the window before
			}
			for j := max(covered, i); j < end; j++ {
				in = append(in, order[j])
			}
			for j := covered; j < i; j++ {
				outside[order[j]] = true
			}
			covered = end
		}
		for _, t := range order[covered:] {
			outside[t] = true
		}
		if len(in) == 0 {
			continue
		}
		byIP := sortIPs(in)
		sweeps = append(sweeps, ARPSweep{
			MAC: k.mac, IP: k.ip, Targets: len(in), Bursts: bursts,
			FirstSeen: targets[in[0]].UTC(), LastSeen: targets[in[len(in)-1]].UTC(),
			FirstTarget: byIP[0], LastTarget: byIP[len(byIP)-1],
		})
		burst[k] = byIP
	}
	sort.Slice(sweeps, func(i, j int) bool {
		if sweeps[i].MAC != sweeps[j].MAC {
			return sweeps[i].MAC < sweeps[j].MAC
		}
		return ipLess(sweeps[i].IP, sweeps[j].IP)
	})
	inv.SuspectedARPSweeps = sweeps

	if inv.Truncated[arpRequestsCap] > 0 {
		return
	}
	removed := map[string]bool{}
	var silent []string // stays nil when emptied, so the JSON key disappears
	for _, ip := range inv.SilentHosts {
		if requested[ip] && !outside[ip] {
			removed[ip] = true
		} else {
			silent = append(silent, ip)
		}
	}
	if len(removed) == 0 {
		return
	}
	inv.SilentHosts = silent
	for i := range sweeps {
		for _, t := range burst[sweepRequester{sweeps[i].MAC, sweeps[i].IP}] {
			if removed[t] {
				sweeps[i].OnlyRequestedBySweep = append(sweeps[i].OnlyRequestedBySweep, t)
			}
		}
	}
}

// arpRequestsCap is the Truncated key of the ARP request list.
const arpRequestsCap = "arp-requests"

// sweeperMatcher reports whether a host is one of the suspected requesters: the
// same MAC owning the requester address (any host of the MAC when the requests
// carried none).
func sweeperMatcher(sweeps []ARPSweep) func(model.Host) bool {
	set := make(map[sweepRequester]bool, len(sweeps))
	for _, s := range sweeps {
		set[sweepRequester{s.MAC, s.IP}] = true
	}
	return func(h model.Host) bool {
		if set[sweepRequester{h.MAC, ""}] || set[sweepRequester{h.MAC, h.IP}] {
			return true
		}
		for _, ip := range h.IPs {
			if set[sweepRequester{h.MAC, ip}] {
				return true
			}
		}
		return false
	}
}

// arpSweepNote renders the evidence of one suspect for the text and Markdown
// reports; each value off the wire passes through f. The addresses are only
// counted here: the JSON report lists them.
func arpSweepNote(s ARPSweep, truncated bool, f func(string) string) string {
	who := f(s.MAC)
	if s.IP != "" {
		who += " (" + f(s.IP) + ")"
	}
	bursts := ""
	if s.Bursts > 1 {
		bursts = fmt.Sprintf(" in %d bursts", s.Bursts)
	}
	note := fmt.Sprintf("%s asked for %d addresses (%s-%s)%s over %s from %s; ",
		who, s.Targets, f(s.FirstTarget), f(s.LastTarget), bursts,
		s.LastSeen.Sub(s.FirstSeen).Round(time.Millisecond), s.FirstSeen.UTC().Format(time.RFC3339))
	if truncated {
		return note + "silent hosts left unchanged, the ARP request list is truncated"
	}
	return note + fmt.Sprintf("%d of them never seen and asked for only by sweeps, so not listed as silent hosts",
		len(s.OnlyRequestedBySweep))
}

// arpSweepCaveat is the standing caveat of every suspect line.
const arpSweepCaveat = "possible scanner, but a gateway or a monitoring server can ask for many addresses at once; a suspect, not a verdict"
