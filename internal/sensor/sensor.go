// Package sensor is silmap's only network-facing layer. It reads frames
// from a capture backend, runs them through protocol parsers, applies the
// ROE scope guard and emits normalized events.
//
// Passive-only invariant: the sensor has no transmit path. The PacketSource
// seam is receive-only by construction (no Send method exists anywhere in
// this package), so there is no code path that can put a packet on the wire.
package sensor

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"silmap/internal/model"
	"silmap/internal/roe"
)

// Frame is a raw link-layer frame handed to parsers. The sensor only ever
// receives frames; it never constructs or sends them.
type Frame struct {
	Iface string
	Data  []byte
	Time  time.Time
}

// PacketSource is the seam to a capture backend (libpcap wiring is added in
// the next step). It is receive-only: a source yields frames and can be
// closed, and that is the whole contract.
type PacketSource interface {
	Frames() <-chan Frame
	Close() error
}

// Parser turns a raw frame into a normalized Event for one protocol.
type Parser interface {
	Protocol() model.Protocol
	// Parse returns (event, true) when the frame belongs to this protocol.
	Parse(Frame) (*model.Event, bool)
}

// Sensor wires a PacketSource through the registered parsers onto an event
// channel, enforcing the ROE scope guard and writing the audit trail.
type Sensor struct {
	roe     *roe.ROE
	source  PacketSource
	parsers []Parser
	audit   *AuditLog
	out     chan model.Event
	stats   Stats
}

// Stats are the capture counters a run produced, available after Run returns.
type Stats struct {
	Frames  uint64 // frames pulled off the source
	Dropped uint64 // frames dropped (wrong interface or out-of-scope source)
	Events  uint64 // normalized events emitted
	// ByProtocol counts the emitted events per protocol — a view of what is
	// chatty on the segment (e.g. many ARP, some mDNS, a little DHCP).
	ByProtocol map[model.Protocol]uint64
}

// New builds a sensor. Parsers are registered here as they are implemented.
func New(r *roe.ROE, src PacketSource, audit *AuditLog, parsers ...Parser) *Sensor {
	return &Sensor{
		roe:     r,
		source:  src,
		parsers: parsers,
		audit:   audit,
		out:     make(chan model.Event, 256),
	}
}

// Events is the read-only stream of normalized observations.
func (s *Sensor) Events() <-chan model.Event { return s.out }

// Stats returns the capture counters. It is valid once Run has returned.
func (s *Sensor) Stats() Stats { return s.stats }

// safeParse runs a parser over a frame, recovering from any panic so a single
// malformed frame (e.g. one that trips a gopacket decoder bug) can never crash
// the sensor. Defense in depth: the parsers also guard their own decoders.
func safeParse(p Parser, f Frame) (ev *model.Event, matched bool) {
	defer func() {
		if recover() != nil {
			ev, matched = nil, false
		}
	}()
	return p.Parse(f)
}

// stopReason maps the context error that ended a capture to an audit reason:
// a deadline (the ROE time-box or expiry) versus an operator interrupt.
func stopReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	return "interrupted"
}

// Run captures until the context is cancelled or the ROE time-box elapses,
// whichever comes first, then closes the event channel.
func (s *Sensor) Run(ctx context.Context) error {
	defer close(s.out)
	defer s.source.Close()

	// Bound the capture by the ROE deadline: the earlier of the time-box and
	// the engagement expiry, so capture never outlives the authorized window.
	ctx, cancel := context.WithDeadline(ctx, s.roe.CaptureDeadline(time.Now()))
	defer cancel()

	var frames, dropped, events uint64
	byProto := map[model.Protocol]uint64{}
	reason := "source_exhausted"
	s.audit.SessionStart(s.roe)
	defer func() {
		s.stats = Stats{Frames: frames, Dropped: dropped, Events: events, ByProtocol: byProto}
		s.audit.SessionStop(frames, dropped, events, reason)
	}()

	for {
		select {
		case <-ctx.Done():
			reason = stopReason(ctx.Err())
			return nil
		case f, ok := <-s.source.Frames():
			if !ok {
				return nil
			}
			frames++
			if !s.roe.InterfaceAllowed(f.Iface) {
				dropped++
				continue
			}
			for _, p := range s.parsers {
				ev, matched := safeParse(p, f)
				if !matched || ev == nil {
					continue
				}
				// An address that does not parse cannot be checked against the
				// scope, so it is dropped too: fail closed.
				if ev.SrcIP != "" {
					if ip := net.ParseIP(ev.SrcIP); ip == nil || !s.roe.InScope(ip) {
						dropped++
						continue
					}
				}
				// A CDP/LLDP management IP describes the device as much as a
				// source IP would: an out-of-scope one drops the event, exactly
				// as it did when it was carried as SrcIP.
				if ev.MgmtIP != "" {
					if ip := net.ParseIP(ev.MgmtIP); ip == nil || !s.roe.InScope(ip) {
						dropped++
						continue
					}
				}
				s.scopeFacts(ev)
				events++
				byProto[ev.Protocol]++
				select {
				case s.out <- *ev:
				case <-ctx.Done():
					reason = stopReason(ctx.Err())
					return nil
				}
			}
		}
	}
}

// scopeFacts removes from an event's network facts every address outside the
// ROE scope, or that does not parse (fail closed): the ARP who-has target, the
// DHCP server, the gateways, the DNS resolvers and the VTP updater. Unlike
// SrcIP and MgmtIP, which describe the sender and drop the whole event, these
// name other machines, so only the offending address goes and the rest of the
// event (and the in-scope addresses of a list) is kept. The free-text Summary,
// which a parser may build from any of them (an HSRP VIP, an OSPF DR, a VTP
// updater) and which the SQLite store keeps, has each out-of-scope IP literal
// replaced with "[out of scope]".
//
// It runs here, in the sensor, because this is the one place holding the ROE:
// nothing out of scope then reaches the correlator, the store (an engagement
// database is itself an output file) or any report format.
func (s *Sensor) scopeFacts(ev *model.Event) {
	ev.WantedIP = s.scoped(ev.WantedIP)
	ev.DHCPServer = s.scoped(ev.DHCPServer)
	ev.VTPUpdater = s.scoped(ev.VTPUpdater)
	ev.Routers = s.scopedList(ev.Routers)
	ev.Resolvers = s.scopedList(ev.Resolvers)
	ev.Summary = s.scrubText(ev.Summary)
}

// ipLiteral matches candidate addresses in free text, leftmost alternative
// first: a reverse-lookup name (in-addr.arpa / ip6.arpa), a dotted quad, or an
// IPv6-looking run of hex digits, dots and colons.
var ipLiteral = regexp.MustCompile(`(?i:[0-9a-z.]+\.(?:in-addr|ip6)\.arpa)|(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*[0-9A-Fa-f]`)

// ipv4Literal finds dotted quads inside a candidate that is not an address as
// a whole ("mgmt:1.2.3.4", "1.2.3.4:80").
var ipv4Literal = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)

// scrubText replaces every address in txt that is outside the ROE scope with
// "[out of scope]". A reverse-lookup name is checked as the address it names,
// and replaced when it does not decode to one (fail closed). A candidate that
// does not parse as an IP (a MAC, a time) is kept, minus any out-of-scope
// dotted quad inside it.
func (s *Sensor) scrubText(txt string) string {
	const redacted = "[out of scope]"
	out := func(ip net.IP) bool { return ip == nil || !s.roe.InScope(ip) }
	return ipLiteral.ReplaceAllStringFunc(txt, func(m string) string {
		if strings.HasSuffix(strings.ToLower(m), ".arpa") {
			if out(arpaAddr(m)) {
				return redacted
			}
			return m
		}
		if ip := net.ParseIP(m); ip != nil {
			if out(ip) {
				return redacted
			}
			return m
		}
		return ipv4Literal.ReplaceAllStringFunc(m, func(q string) string {
			if ip := net.ParseIP(q); ip != nil && out(ip) {
				return redacted
			}
			return q
		})
	})
}

// arpaAddr decodes a full reverse-lookup name ("4.3.2.1.in-addr.arpa", or the
// 32 nibbles of an ip6.arpa name) into the address it names, or nil.
func arpaAddr(name string) net.IP {
	name = strings.ToLower(name)
	var labels []string
	switch {
	case strings.HasSuffix(name, ".in-addr.arpa"):
		labels = strings.Split(strings.TrimSuffix(name, ".in-addr.arpa"), ".")
		if len(labels) != 4 {
			return nil
		}
		for i, j := 0, 3; i < j; i, j = i+1, j-1 {
			labels[i], labels[j] = labels[j], labels[i]
		}
		return net.ParseIP(strings.Join(labels, ".")).To4()
	case strings.HasSuffix(name, ".ip6.arpa"):
		labels = strings.Split(strings.TrimSuffix(name, ".ip6.arpa"), ".")
		if len(labels) != 32 {
			return nil
		}
		var b strings.Builder
		for i := 31; i >= 0; i-- {
			if len(labels[i]) != 1 {
				return nil
			}
			b.WriteString(labels[i])
			if i%4 == 0 && i > 0 {
				b.WriteByte(':')
			}
		}
		return net.ParseIP(b.String())
	}
	return nil
}

// scoped returns addr when it parses and is in scope, else "".
func (s *Sensor) scoped(addr string) string {
	if addr == "" {
		return ""
	}
	if ip := net.ParseIP(addr); ip != nil && s.roe.InScope(ip) {
		return addr
	}
	return ""
}

// scopedList keeps the addresses of list that scoped keeps, in order; nil when
// none remain.
func (s *Sensor) scopedList(list []string) []string {
	var out []string
	for _, a := range list {
		if a = s.scoped(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}
