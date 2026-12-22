// Package activescan is silmap's optional, opt-in active layer. It is kept
// deliberately apart from the passive sensor, whose PacketSource seam is
// receive-only by construction: nothing here is reachable unless the operator
// explicitly asks for an active sweep, and every probe is still gated by the
// Rules of Engagement.
//
// The only technique implemented is a slow ARP sweep ("who-has") of the
// in-scope CIDRs. ARP stays on the local segment (layer 2, never routed) and
// carries no port-scan signature, so a paced sweep is about the quietest way
// to confirm liveness for hosts that never broadcast on their own. The pacing
// (Delay) and the hard target cap (MaxTargets) keep it gentle by default.
package activescan

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"slices"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/roe"
)

// Defaults keep the sweep gentle: a probe every 200ms and no more than 1024
// targets unless the operator raises the cap.
const (
	DefaultDelay      = 200 * time.Millisecond
	DefaultMaxTargets = 1024
)

// ErrBadSource is returned by Sweep, before anything is audited or sent, when
// the probing interface's own address cannot form a valid ARP sender: SrcMAC
// must be 6 bytes and SrcIP an IPv4 address.
var ErrBadSource = errors.New("activescan: invalid source address (need a 6-byte MAC and an IPv4 IP)")

// ErrROEExpired is wrapped by the error Sweep returns when the engagement's
// ROE has expired, either before the sweep starts (refused) or between probes
// (stopped). Test for it with errors.Is.
var ErrROEExpired = errors.New("activescan: ROE expired")

// errAuditFailed stops a sweep whose auditor reports a lost trail; the
// auditor's own error (from the SweepStop that follows) is joined to it.
var errAuditFailed = errors.New("activescan: audit log failed, sweep stopped")

// CheckSource reports ErrBadSource unless mac is a 6-byte MAC and ip an IPv4
// address — what an ARP request needs as its sender. Callers can run it
// before announcing a sweep so a bad interface (a tun device with no MAC, an
// InfiniBand port) is refused up front rather than inside the sweep.
func CheckSource(mac net.HardwareAddr, ip net.IP) error {
	if len(mac) != 6 || ip.To4() == nil {
		return ErrBadSource
	}
	return nil
}

// Sender transmits a raw link-layer frame. It is the active layer's transmit
// seam — intentionally the only place in silmap that puts a packet on the
// wire, and it has a real implementation only on a linux + cgo build.
type Sender interface {
	Send(frame []byte) error
	Close() error
}

// Auditor records the sweep in the engagement's audit trail. Both methods
// report a failure to write the trail, so the sweep can fail closed: without
// an audit record it must not send a probe.
type Auditor interface {
	SweepStart(engagement string, targets int) error
	SweepStop(sent int) error
}

// Options parameterizes a sweep. SrcMAC/SrcIP are the probing interface's own
// address (used as the ARP sender fields); Delay paces the probes; MaxTargets
// caps how many are sent; no probe goes out from Deadline on (zero: none).
type Options struct {
	SrcMAC     net.HardwareAddr
	SrcIP      net.IP
	Delay      time.Duration
	MaxTargets int
	Deadline   time.Time
}

// maxEnumerate bounds how many in-scope hosts are materialized before sampling,
// so an implausibly large scope cannot exhaust memory. Realistic engagement
// scopes (a handful of /24s, or a /16) are far below it.
const maxEnumerate = 1 << 20

// Targets returns up to max usable IPv4 host addresses to probe inside the
// ROE's in-scope CIDRs, de-duplicated. The network and broadcast addresses of
// each block (for masks shorter than /31) are skipped, and IPv6 CIDRs are
// ignored because ARP is IPv4-only; an IPv4-mapped block
// ("::ffff:10.0.0.0/120") is swept as its IPv4 equivalent. When the scope has more usable hosts than
// max, the targets are sampled evenly across the whole range rather than taken
// from its bottom, so a capped sweep still covers the full segment instead of
// only its lowest addresses. The selection is deterministic, so an
// -active-dry-run preview lists the same addresses the sweep will probe.
func Targets(r *roe.ROE, max int) []net.IP {
	if max <= 0 {
		max = DefaultMaxTargets
	}
	all := inScopeHosts(r)
	if len(all) <= max {
		return all
	}
	out := make([]net.IP, 0, max)
	for i := 0; i < max; i++ {
		// int64: the product overflows a 32-bit int with a large cap.
		out = append(out, all[int64(i)*int64(len(all))/int64(max)])
	}
	return out
}

// Without removes own, the sensor's address, from targets: it is never probed,
// so it must not be counted. It works on the capped list, so no other address
// takes its place.
func Without(targets []net.IP, own net.IP) []net.IP {
	return slices.DeleteFunc(targets, own.Equal)
}

// inScopeHosts enumerates every usable IPv4 host address in the ROE's in-scope
// CIDRs, de-duplicated, skipping each block's network and broadcast (for masks
// shorter than /31). Enumeration stops at maxEnumerate.
func inScopeHosts(r *roe.ROE) []net.IP {
	seen := map[string]bool{}
	var out []net.IP
	for _, cidr := range r.InScopeCIDRs {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil || ip.To4() == nil {
			continue // skip malformed or IPv6 blocks
		}
		if len(n.Mask) == net.IPv6len {
			// An IPv4-mapped block ("::ffff:10.0.0.0/120") carries a 16-byte
			// mask. Reduce it to its IPv4 form, as net.IPNet.Contains does, so
			// the network/broadcast skip below sees the real IPv4 mask. A mask
			// shorter than /96 wipes the ::ffff: marker; such a block holds no
			// IPv4 address (roe.InScope matches none), so skip it.
			v4 := n.IP.To4()
			if v4 == nil {
				continue
			}
			n = &net.IPNet{IP: v4, Mask: n.Mask[12:]}
		}
		ones, bits := n.Mask.Size()
		skipEnds := bits-ones >= 2 // /31 and /32 have no network/broadcast to skip
		network := n.IP.Mask(n.Mask).To4()
		for cur := cloneIP(network); n.Contains(cur); incIP(cur) {
			if skipEnds && (cur.Equal(network) || isBroadcast(cur, n)) {
				continue
			}
			key := cur.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, cloneIP(cur))
			if len(out) >= maxEnumerate {
				return out
			}
		}
	}
	return out
}

// BuildARPRequest builds a broadcast Ethernet frame carrying an ARP request
// "who-has dstIP, tell srcIP".
func BuildARPRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) ([]byte, error) {
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte(srcMAC),
		SourceProtAddress: srcIP.To4(),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    dstIP.To4(),
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, arp); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Sweep sends one ARP request per in-scope target, pausing Delay between
// probes, until every target is done or ctx is cancelled. It never probes an
// address outside the ROE (defense in depth: Targets already filters) nor the
// source IP itself. The target order is randomized so the sweep is not a
// detectable sequential scan across the CIDR. It returns the number of probes
// actually sent.
//
// It fails closed on its own, without relying on the caller: an expired ROE
// is refused before anything is audited or sent, and expiry is re-checked
// before every probe so a sweep that outlives the engagement stops (auditing
// what it sent) instead of probing on. An invalid source address returns
// ErrBadSource before the sweep is audited or anything is sent. A failed audit
// write is refused too: if SweepStart cannot be recorded the sweep sends
// nothing, and a SweepStop error is joined into the returned error.
func Sweep(ctx context.Context, r *roe.ROE, sender Sender, opts Options, audit Auditor) (int, error) {
	if r.Expired() {
		return 0, fmt.Errorf("%w, sweep refused", ErrROEExpired)
	}
	if err := CheckSource(opts.SrcMAC, opts.SrcIP); err != nil {
		return 0, err
	}
	if opts.Delay <= 0 {
		opts.Delay = DefaultDelay
	}
	if opts.MaxTargets <= 0 {
		opts.MaxTargets = DefaultMaxTargets
	}
	targets := Without(Targets(r, opts.MaxTargets), opts.SrcIP)
	rand.Shuffle(len(targets), func(i, j int) { targets[i], targets[j] = targets[j], targets[i] })
	if audit != nil {
		if err := audit.SweepStart(r.Engagement, len(targets)); err != nil {
			return 0, fmt.Errorf("audit log: %w, sweep refused", err)
		}
	}
	sent := 0
	for _, t := range targets {
		select {
		case <-ctx.Done():
			return sent, auditStop(audit, sent, ctx.Err())
		default:
		}
		if r.Expired() {
			return sent, auditStop(audit, sent,
				fmt.Errorf("%w, sweep stopped after %d probe(s)", ErrROEExpired, sent))
		}
		// ctx's timer is monotonic and stands still while a Linux machine is
		// suspended; Round(0) makes this a wall-clock comparison.
		if !opts.Deadline.IsZero() && !time.Now().Before(opts.Deadline.Round(0)) {
			return sent, auditStop(audit, sent,
				fmt.Errorf("capture time-box elapsed, sweep stopped after %d probe(s): %w", sent, context.DeadlineExceeded))
		}
		if !r.InScope(t) {
			continue
		}
		frame, err := BuildARPRequest(opts.SrcMAC, opts.SrcIP, t)
		if err != nil {
			continue
		}
		// An auditor that can report a lost trail (the sensor's AuditLog) is
		// checked right before each probe, so none goes out once the log has
		// failed, without waiting for the caller to cancel ctx.
		if f, ok := audit.(interface{ Failed() <-chan struct{} }); ok {
			select {
			case <-f.Failed():
				return sent, auditStop(audit, sent, errAuditFailed)
			default:
			}
		}
		if err := sender.Send(frame); err != nil {
			return sent, auditStop(audit, sent, err)
		}
		sent++
		select {
		case <-ctx.Done():
			return sent, auditStop(audit, sent, ctx.Err())
		case <-time.After(opts.Delay):
		}
	}
	return sent, auditStop(audit, sent, nil)
}

// auditStop records the sweep's end and joins a failed audit write into the
// error being returned, so the sent count is preserved but the caller still
// sees that the trail was lost. With a nil auditor it returns err unchanged.
func auditStop(audit Auditor, sent int, err error) error {
	if audit != nil {
		if serr := audit.SweepStop(sent); serr != nil {
			return errors.Join(err, serr)
		}
	}
	return err
}

func cloneIP(ip net.IP) net.IP {
	c := make(net.IP, len(ip))
	copy(c, ip)
	return c
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func isBroadcast(ip net.IP, n *net.IPNet) bool {
	bc := make(net.IP, len(n.IP.To4()))
	base := n.IP.Mask(n.Mask).To4()
	for i := range bc {
		bc[i] = base[i] | ^n.Mask[i]
	}
	return ip.Equal(bc)
}
