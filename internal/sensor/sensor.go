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
// ErrStoreFailed is the cancellation cause a caller passes (via
// context.WithCancelCause) when it stops the capture because persisting
// events failed; the audit trail then records "store_error", not an operator
// interruption.
var ErrStoreFailed = errors.New("store failed")

// stopReason names why ctx ended, from its cancellation cause.
func stopReason(ctx context.Context) string {
	cause := context.Cause(ctx)
	switch {
	case errors.Is(cause, ErrStoreFailed):
		return "store_error"
	case errors.Is(cause, context.DeadlineExceeded):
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
			reason = stopReason(ctx)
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
				// An address that does not parse cannot be checked against
				// the ROE, so it is dropped rather than let through.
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
				events++
				byProto[ev.Protocol]++
				select {
				case s.out <- *ev:
				case <-ctx.Done():
					reason = stopReason(ctx)
					return nil
				}
			}
		}
	}
}
