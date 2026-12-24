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
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/roe"
)

// Frame is a raw link-layer frame handed to parsers. The sensor only ever
// receives frames; it never constructs or sends them.
//
// Data belongs to the frame: a PacketSource must hand out a fresh buffer per
// frame and never reuse or modify it afterwards, and parsers must only read it.
// The parsers decode it with gopacket's NoCopy option, so they rely on this.
// Both sources comply: LiveSource reads with pcap.Handle.ReadPacketData and
// PcapFileSource with pcapgo.Reader.ReadPacketData, which allocate a new slice
// per packet (unlike their ZeroCopyReadPacketData variants, which reuse one
// and must not be used here).
//
// Packet is the frame decoded once by Run before the parsers see it, so they
// share one decode instead of each decoding Data again. It is nil in a Frame a
// source hands out and in unit tests that call Parse directly; Decoded then
// decodes Data on demand with the same options. The decode is NoCopy: the
// packet's layers alias Data, so the read-only and no-retain rules above cover
// Packet too.
type Frame struct {
	Iface  string
	Data   []byte
	Time   time.Time
	Packet gopacket.Packet
}

// decodeOpts are the options every frame is decoded with. The decode is eager
// (not Lazy): every layer is decoded once, here, rather than on first access
// inside a parser. Measured per parser on an ordinary TCP frame, eager and Lazy
// cost about the same (roughly 48 vs 51 us for 23 parsers), so the shared decode
// uses the eager one, which keeps all decoding ahead of the parsers.
// NoCopy skips the defensive copy of Data (see Frame). That is safe because:
//   - every Frame producer hands out a buffer of its own, never reused while
//     the parsers read it;
//   - no parser writes to Data (nocopy_test.go and FuzzParsers check it);
//   - nothing outlives Parse holding a sub-slice of Data: model.Event carries
//     only strings, integers and []uint16 built value by value.
var decodeOpts = gopacket.DecodeOptions{NoCopy: true}

// DecodeFrame decodes a raw Ethernet frame the way the sensor does for its
// parsers. It is the only place a frame is decoded.
func DecodeFrame(data []byte) gopacket.Packet {
	return gopacket.NewPacket(untagLLC(data), layers.LayerTypeEthernet, decodeOpts)
}

// untagLLC returns an 802.3 frame behind 802.1Q/802.1ad tags (CDP, DTP, VTP,
// STP on a trunk) without them, in a new buffer: gopacket reads the length
// after a tag as an EtherType and stops there. Any other frame, one cut inside
// its tags included, is returned as is. No parser reads the tag.
func untagLLC(data []byte) []byte {
	off := 12
	for len(data) >= off+6 {
		if t := layers.EthernetType(binary.BigEndian.Uint16(data[off:])); t != layers.EthernetTypeDot1Q && t != layers.EthernetTypeQinQ {
			break
		}
		off += 4
	}
	if off == 12 || len(data) < off+2 || binary.BigEndian.Uint16(data[off:]) >= 0x600 {
		return data
	}
	return append(data[:12:12], data[off:]...) // the full slice forces a copy
}

// Decoded returns the frame's decoded packet: the shared one set by Run, or a
// fresh decode of Data when none was set.
func (f Frame) Decoded() gopacket.Packet {
	if f.Packet != nil {
		return f.Packet
	}
	return DecodeFrame(f.Data)
}

// safeDecode decodes data once for all the parsers, recovering from a panic
// and returning nil (the frame is then dropped). With the current options the
// panic branch is unreachable defense in depth: gopacket already recovers a
// panicking decoder and records a DecodeFailure layer instead.
func safeDecode(data []byte) (pkt gopacket.Packet) {
	defer func() {
		if recover() != nil {
			pkt = nil
		}
	}()
	return DecodeFrame(data)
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
	// removed counts the ROE filter's removals per field (see
	// Stats.OutOfScope); it is only touched by Run's goroutine. tally counts
	// the "[out of scope]" labels the scrub of the current text inserts.
	removed map[string]uint64
	tally   int
	// legacyHostIPs is set only by FilterReport (see ReportData.LegacyHostIPs).
	legacyHostIPs bool
	// started is set once Start has recorded session_start.
	started bool
	// now is the wall clock Run checks the capture window against; tests
	// replace it.
	now func() time.Time
	// BeforeStop, if set, is called once as Run ends, on every exit after
	// session_start and before session_stop is written: for what must be on
	// record ahead of it, such as the active sweep's stop.
	BeforeStop func()
}

// Stats are the capture counters a run produced, available after Run returns.
type Stats struct {
	// StopReason is why Run ended, as recorded in the audit session_stop:
	// StopDeadline, "source_exhausted", "source_error", "store_error" or
	// "interrupted". Empty until Run returns; not meaningful when Run returns
	// an error from Start or the audit log (no stop was recorded).
	StopReason string
	Frames     uint64 // frames pulled off the source
	Dropped    uint64 // frames dropped (wrong interface or out-of-scope source)
	Events     uint64 // normalized events emitted
	// ByProtocol counts the emitted events per protocol — a view of what is
	// chatty on the segment (e.g. many ARP, some mDNS, a little DHCP).
	ByProtocol map[model.Protocol]uint64
	// OutOfScope counts, per field, the removals the ROE filter made: an
	// event dropped for its out-of-scope sender ("source") or management IP
	// ("mgmt-ip"), an address taken out of a fact ("gateway", "dns",
	// "route", …) or redacted or dropped from a text ("hostname",
	// "summary", …). A text counts the "[out of scope]" labels the scrub
	// inserted, not distinct addresses: an address written twice counts
	// twice, overlapping ones redacted together once, and one repeated in two
	// fields counts in each. Numbers only: no removed address is kept
	// anywhere. nil when none.
	OutOfScope map[string]uint64
}

// New builds a sensor. Parsers are registered here as they are implemented.
func New(r *roe.ROE, src PacketSource, audit *AuditLog, parsers ...Parser) *Sensor {
	return &Sensor{
		roe:     r,
		source:  src,
		parsers: parsers,
		audit:   audit,
		out:     make(chan model.Event, 256),
		now:     time.Now,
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

// ErrConsumer is the cancellation cause a caller gives the context (with
// context.WithCancelCause) when the consumer of the event channel fails and so
// stops draining it. Run then records the stop as store_error instead of
// interrupted, and does not wait for the ROE deadline on a full channel.
var ErrConsumer = errors.New("event consumer failed")

// StopDeadline is the stop reason of a capture ended by the ROE deadline.
const StopDeadline = "deadline"

// stopReason maps the cancellation cause of the capture context to an audit
// reason: a deadline (the ROE time-box or expiry), a failed event consumer
// (store_error) or anything else, an operator interrupt.
func stopReason(cause error) string {
	switch {
	case errors.Is(cause, ErrConsumer):
		// First: the store's own error may itself wrap a deadline.
		return "store_error"
	case errors.Is(cause, context.DeadlineExceeded):
		return StopDeadline
	}
	return "interrupted"
}

// Start records the session_start audit record, which carries the ROE the
// capture runs under. Run calls it if the caller has not; a caller that also
// runs the active sweep calls it first, so no probe can go out before the
// session and its authorized scope are on record. A failure is sticky in the
// audit log: the capture must not run.
func (s *Sensor) Start() error {
	if s.started {
		return nil
	}
	if err := s.audit.SessionStart(s.roe); err != nil {
		return fmt.Errorf("capture not started: %w", err)
	}
	s.started = true
	return nil
}

// Run captures until the context is cancelled or the ROE time-box elapses,
// whichever comes first, then closes the event channel. A failure to write
// the audit trail — SessionStart at the outset, or any record while running —
// ends the capture with an error and no further records: without a trail the
// sensor must not keep capturing, so no further events are emitted and no
// session_stop is recorded (a failed log cannot record it).
func (s *Sensor) Run(ctx context.Context) (err error) {
	defer close(s.out)
	defer s.source.Close()

	// Bound the capture by the ROE deadline: the earlier of the time-box and
	// the engagement expiry, so capture never outlives the authorized window.
	deadline := s.roe.CaptureDeadline(time.Now())
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// The context timer is monotonic and, on Linux, stands still while the
	// machine is suspended: each frame is also checked against the wall clock
	// (Round(0) drops the monotonic reading of the time-box). Frame timestamps
	// play no part. The check runs when a frame arrives: after a suspend on a
	// quiet network the capture stays open until the next frame or the timer,
	// processing nothing.
	wall := deadline.Round(0)

	var frames, dropped, events uint64
	byProto := map[model.Protocol]uint64{}
	reason := "source_exhausted"
	// No session_start record means no audit trail: refuse to capture. The
	// error is sticky, so no SessionStop is attempted.
	if err := s.Start(); err != nil {
		return err
	}
	defer func() {
		s.stats = Stats{Frames: frames, Dropped: dropped, Events: events, ByProtocol: byProto, OutOfScope: s.removed, StopReason: reason}
		if s.BeforeStop != nil {
			s.BeforeStop()
		}
		// The audit error is sticky: once it is already being returned, the
		// failed SessionStop repeats it and is not joined a second time.
		if serr := s.audit.SessionStop(frames, dropped, events, reason); serr != nil && !errors.Is(err, serr) {
			err = errors.Join(err, serr)
		}
	}()

	for {
		// Fail closed as soon as the trail is lost, even between iterations.
		select {
		case <-s.audit.Failed():
			return fmt.Errorf("capture stopped: %w", s.audit.Err())
		default:
		}
		select {
		case <-s.audit.Failed():
			return fmt.Errorf("capture stopped: %w", s.audit.Err())
		case <-ctx.Done():
			reason = stopReason(context.Cause(ctx))
			return nil
		case f, ok := <-s.source.Frames():
			if !ok {
				// The source ended on its own. A source that exposes Err() and
				// reports a read error (adapter unplugged, truncated/unreadable
				// pcap) ended abnormally, so the audit says source_error rather
				// than source_exhausted.
				if e, has := s.source.(interface{ Err() error }); has && e.Err() != nil {
					reason = "source_error"
				}
				return nil
			}
			// A frame read after the failure must not produce an event, even
			// if the select above picked the frame case over Failed.
			select {
			case <-s.audit.Failed():
				return fmt.Errorf("capture stopped: %w", s.audit.Err())
			default:
			}
			// A queued frame can win the select over a closed window.
			if ctx.Err() != nil {
				reason = stopReason(context.Cause(ctx))
				return nil
			}
			if s.now().After(wall) {
				reason = StopDeadline
				return nil
			}
			frames++
			if !s.roe.InterfaceAllowed(f.Iface) {
				dropped++
				continue
			}
			// Decode once for every parser. A decode that panics drops the
			// frame without an event, as a panicking parser does today.
			if f.Packet = safeDecode(f.Data); f.Packet == nil {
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
						s.countRemoved("source", 1)
						continue
					}
				}
				// A CDP/LLDP management IP describes the device as much as a
				// source IP would: an out-of-scope one drops the event, exactly
				// as it did when it was carried as SrcIP.
				if ev.MgmtIP != "" {
					if ip := net.ParseIP(ev.MgmtIP); ip == nil || !s.roe.InScope(ip) {
						dropped++
						s.countRemoved("mgmt-ip", 1)
						continue
					}
				}
				s.scopeFacts(ev)
				// The out channel is buffered, so the send below is almost
				// always ready: a failure during this frame's parse must win
				// over it, not tie with it in the select.
				select {
				case <-s.audit.Failed():
					return fmt.Errorf("capture stopped: %w", s.audit.Err())
				default:
				}
				select {
				case s.out <- *ev:
					events++
					byProto[ev.Protocol]++
				case <-s.audit.Failed():
					return fmt.Errorf("capture stopped: %w", s.audit.Err())
				case <-ctx.Done():
					reason = stopReason(context.Cause(ctx))
					return nil
				}
			}
		}
	}
}

// scopeFacts removes from an event's network facts every address outside the
// ROE scope, or that does not parse (fail closed): the ARP who-has target, the
// DHCP server, the gateways, the DNS resolvers, the VTP updater, the RIP and
// RIPng routes and the NDP prefixes (a prefix stays only when it lies wholly
// inside an in-scope network; the RIP summary's route count is recomputed and
// the RIPng summary has none; neither parser reads next hops, so none can
// leak). Unlike
// SrcIP and MgmtIP, which describe the sender and drop the whole event, these
// name other machines, so only the offending address goes and the rest of the
// event (and the in-scope addresses of a list) is kept. In the free-text
// fields — the Summary, which a parser may build from any of them (an HSRP
// VIP, an OSPF DR, a VTP updater) and which the SQLite store keeps, and the
// names, domains and hints read off the wire — each out-of-scope IP literal
// or reverse-lookup name is replaced with "[out of scope]". A version string
// shaped like an address (an SSDP "Linux/2.6.36.4" OS hint) is replaced too:
// it cannot be told apart, and failing closed is the rule.
//
// It runs here, in the sensor, because this is the one place holding the ROE:
// nothing out of scope then reaches the correlator, the store (an engagement
// database is itself an output file) or any report format.
func (s *Sensor) scopeFacts(ev *model.Event) {
	before := *ev // its slices are replaced below, never written to
	defer s.countScope(&before, ev)
	ev.WantedIP = s.scoped(ev.WantedIP)
	ev.DHCPServer = s.scoped(ev.DHCPServer)
	ev.VTPUpdater = s.scoped(ev.VTPUpdater)
	ev.Routers = s.scopedList(ev.Routers)
	ev.Resolvers = s.scopedList(ev.Resolvers)
	ev.Prefixes = s.scopedPrefixes(ev.Prefixes)
	if n := len(ev.Routes); n > 0 {
		ev.Routes = s.scopedRoutes(ev.Routes)
		// The per-event count of routes, out-of-scope ones included, would
		// tell how many were filtered from this router: the summary counts
		// the routes kept (the run's total is reported, as a number only,
		// in Stats.OutOfScope).
		if ev.Protocol == model.ProtoRIP {
			ev.Summary = strings.Replace(ev.Summary, fmt.Sprintf(", %d routes", n),
				fmt.Sprintf(", %d routes", len(ev.Routes)), 1)
		}
	}
	// A name, domain or hint that was nothing but an out-of-scope address is
	// dropped rather than kept as the "[out of scope]" label, which the
	// correlator would record as a hostname, a queried name or a domain.
	for _, f := range []struct {
		name string
		v    *string
	}{{"device", &ev.Device}, {"os-hint", &ev.OSHint}, {"vtp-domain", &ev.VTPDomain}} {
		s.tally = 0
		*f.v = s.scrubName(*f.v)
		s.countRemoved(f.name, s.tally)
	}
	// A host name, query, domain or DHCP domain name (option 15, a search
	// domain) is resolved by the tools that read it, and
	// the BSD inet_aton they share reads a bare number or an abbreviated or
	// hexadecimal form as an address ("3232235777", "192.168.257" and
	// "0xC0A80101" are all 192.168.1.1). In these fields alone such a whole
	// value is an address too: there, a number is not a revision or a port.
	// The Summary and an NBT-NS Service ("3232235777<20>"), which repeat
	// them, lose each one dropped this way.
	var named []string
	for _, f := range []struct {
		name string
		v    *string
	}{{"hostname", &ev.Hostname}, {"query", &ev.Query}, {"domain", &ev.Domain}, {"net-domain", &ev.NetDomain}} {
		out, nm := s.scrubNameField(f.name, *f.v)
		*f.v = out
		if nm != "" {
			named = append(named, nm)
		}
	}
	// An NBT-NS release or a non-owner response fills no Hostname or Domain,
	// yet its Summary repeats the NetBIOS name ("nbt-ns release
	// 134744072<20>"): a name that is, whole, an out-of-scope inet_aton
	// address is replaced in its label whatever the opcode (counted under
	// "summary"). Only the name is replaced, so the "<20>" suffix is never
	// read as an address of its own.
	nbtRemoved := 0
	if ev.Protocol == model.ProtoNBTNS {
		text := model.CleanText(visible(ev.Summary))
		var b strings.Builder
		last := 0
		for _, m := range nbtLabel.FindAllStringSubmatchIndex(text, -1) {
			if s.outAtonName(text[m[2]:m[3]]) {
				b.WriteString(text[last:m[2]])
				b.WriteString(outOfScope)
				last = m[3]
				nbtRemoved++
			}
		}
		if nbtRemoved > 0 {
			b.WriteString(text[last:])
			ev.Summary = b.String()
		}
	}
	// Free text from the wire can carry an address too: a name query for
	// "192.168.9.9" or "9.9.168.192.in-addr.arpa", a hostname, a domain.
	// The OSPF parser writes the area ID, a dotted quad that is not an
	// address, into its summary ("area 0.0.0.0") and its Service
	// ("ospf-area-0.0.0.0/auth-none"): both keep it, and every other
	// parser's Service is scrubbed like the rest.
	// With a dropped name to find, the padding goes before the 255-rune cap:
	// counted in it, it could cut the name short of being recognised.
	sum, service := ev.Summary, ev.Service
	if len(named) > 0 {
		sum, service = unpadded(sum), unpadded(service)
	}
	summary, area := model.CleanText(sum), ""
	if ev.Protocol == model.ProtoOSPF {
		if m := ospfArea.FindStringSubmatchIndex(summary); m != nil {
			area = summary[m[2]:m[3]]
			summary = summary[:m[2]] + ospfAreaMark + summary[m[3]:]
		}
	}
	s.tally = 0
	summary = capText(s.scrubNamed(s.scrubStable(summary), named))
	if area != "" {
		summary = strings.Replace(summary, ospfAreaMark, area, 1)
	}
	ev.Summary = summary
	s.countRemoved("summary", s.tally+nbtRemoved)
	if ev.Protocol != model.ProtoOSPF {
		s.tally = 0
		ev.Service = s.scrubNamed(s.scrubName(service), named)
		s.countRemoved("service", s.tally)
	}
}

// scrubNameField scrubs a name the way scopeFacts scrubs a hostname, query or
// domain: scrubName, plus the inet_aton rule that a whole value which is an
// out-of-scope address in any spelling is dropped. It counts under field and
// returns the value (possibly "") and, for a name dropped by the inet_aton
// rule, that name, for scrubNamed to remove from the texts that repeat it.
func (s *Sensor) scrubNameField(field, v string) (out, named string) {
	whole := atonWhole(model.CleanText(visible(v)))
	s.tally = 0
	out = s.scrubName(v)
	if ip := atonAddr(whole); ip != nil && !s.roe.InScope(ip) {
		out, named = "", whole
		s.tally = max(s.tally, 1)
	}
	s.countRemoved(field, s.tally)
	return out, named
}

// outAtonName reports whether n is, whole, an out-of-scope address written
// the inet_aton way ("3232235777", "0xC0A80101"): the name of an NBT-NS label.
func (s *Sensor) outAtonName(n string) bool {
	ip := atonAddr(atonWhole(n))
	return ip != nil && !s.roe.InScope(ip)
}

// countRemoved adds n removals to the counter of field.
func (s *Sensor) countRemoved(field string, n int) {
	if n <= 0 {
		return
	}
	if s.removed == nil {
		s.removed = map[string]uint64{}
	}
	s.removed[field] += uint64(n)
}

// ospfArea finds the area ID in an OSPF summary, and ospfAreaMark holds its
// place while the summary is scrubbed (letters the scrub never reads as an
// address).
var ospfArea = regexp.MustCompile(`, area (` + dottedQuad + `),`)

// dottedQuad is the shape of an OSPF area ID, which is not an address.
const dottedQuad = `[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}`

// ospfService is the Service label the OSPF parser writes
// ("ospf-area-0.0.0.0/auth-none"); see FilterReport.
var ospfService = regexp.MustCompile(`^ospf-area-` + dottedQuad + `/auth-[0-9A-Za-z-]+$`)

const ospfAreaMark = "OSPFAREA"

// nbtLabel finds the "NAME<xx>" labels an NBT-NS summary carries.
var nbtLabel = regexp.MustCompile(`(?:^|\s)([0-9A-Za-z.]+)<[0-9A-Fa-f]{2}>`)

// countScope counts what scopeFacts removed from an event's facts, comparing
// it before and after: each address taken out of a fact. Texts are counted
// as they are scrubbed (Sensor.tally).
func (s *Sensor) countScope(before, after *model.Event) {
	for _, f := range []struct {
		name    string
		in, out string
	}{
		{"wanted-ip", before.WantedIP, after.WantedIP},
		{"dhcp-server", before.DHCPServer, after.DHCPServer},
		{"vtp-updater", before.VTPUpdater, after.VTPUpdater},
	} {
		if f.in != "" && f.out == "" {
			s.countRemoved(f.name, 1)
		}
	}
	s.countRemoved("gateway", len(before.Routers)-len(after.Routers))
	s.countRemoved("dns", len(before.Resolvers)-len(after.Resolvers))
	s.countRemoved("route", len(before.Routes)-len(after.Routes))
	s.countRemoved("prefix", len(before.Prefixes)-len(after.Prefixes))
}

// scrubName cleans an untrusted name the way the correlator will
// (model.CleanText: an invisible character cannot split an address to hide
// it from the scrub), scrubs it, and returns "" when nothing but an
// out-of-scope address was left.
func (s *Sensor) scrubName(v string) string {
	v = capText(s.scrubStable(model.CleanText(v)))
	if onlyOutOfScope(v) {
		return ""
	}
	return v
}

// onlyOutOfScope reports whether v holds a "[out of scope]" label and nothing
// else but dots and the ".local" / ".arpa" suffixes ("8.8.8.8." and the mDNS
// name "8.8.8.8.local" become "[out of scope]." and "[out of scope].local"):
// such a name says nothing and, kept, would be one shared name for every
// out-of-scope address (a single poisoning candidate in the graph).
func onlyOutOfScope(v string) bool {
	if !strings.Contains(v, outOfScope) {
		return false
	}
	rest := strings.ReplaceAll(visible(v), outOfScope, "")
	for _, p := range strings.Split(rest, ".") {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "", "local", "arpa":
		default:
			return false
		}
	}
	return true
}

// scrubStable applies scrubText until the text stops changing: a redaction
// can split an in-scope address, uncovering an out-of-scope one it held. A
// text still changing after a few rounds is dropped (fail closed).
func (s *Sensor) scrubStable(v string) string {
	for range 8 {
		next := s.scrubVisible(v)
		if next == v {
			return v
		}
		// The scrub only adds labels (one never reads as an address), so the
		// difference is what this round redacted; a label already in the
		// text off the wire is not counted.
		s.tally += strings.Count(next, outOfScope) - strings.Count(v, outOfScope)
		v = next
	}
	s.tally++
	return outOfScope
}

// scrubVisible is scrubText for what a reader sees too.
func (s *Sensor) scrubVisible(v string) string { return asRead(v, s.scrubText) }

// asRead applies scrub to v as written, which keeps the joiners emoji and some
// scripts need. When v without its undrawn characters holds something to
// redact and the first result, read the same way, is not that redaction (an
// invisible character split an address), the redacted bare text replaces v.
func asRead(v string, scrub func(string) string) string {
	out := scrub(v)
	bare := visible(v)
	if bare == v {
		return out
	}
	if seen := scrub(bare); seen != bare && seen != visible(out) {
		return seen
	}
	return out
}

// visible is v as a reader takes it for an address: without the characters
// that are not drawn (see drawn) and the marks set on a digit (keycaps,
// underlines), with every decimal digit as 0-9, other full stops and colons as
// "." and ":", and the full-width hex letters and x as ASCII. The result is only what the scrub checks: a text
// with nothing to redact is kept as written.
func visible(v string) string {
	return strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf {
			return r
		}
		switch r = drawn(r); {
		case r >= 0x0300 && r <= 0x036f, unicode.Is(unicode.Me, r):
			return -1
		case unicode.IsDigit(r):
			// Decimal digits come in contiguous sets of ten, from zero (the
			// mathematical ones, five sets in a row).
			zero := r
			for unicode.IsDigit(zero - 1) {
				zero--
			}
			return '0' + (r-zero)%10
		case r == '\u3002', r == '\uff0e', r == '\uff61', r == '\u2024', r == '\ufe52':
			return '.'
		case r == '\uff1a', r == '\u2236', r == '\ua789', r == '\ufe55':
			return ':'
		case r >= '\uff21' && r <= '\uff26', r >= '\uff41' && r <= '\uff46',
			r == '\uff38', r == '\uff58':
			return r - 0xfee0 // the full-width forms sit at a fixed offset
		}
		return r
	}, v)
}

// drawn is r, or -1 for a character that is not drawn or is drawn blank:
// format controls, variation selectors, the rest of Unicode's
// default-ignorable code points (the combining grapheme joiner, Hangul
// fillers, reserved ones) and four blank characters of other categories.
func drawn(r rune) rune {
	switch {
	case unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point),
		r == 0x2800, r == 0x1d159, r == 0x16fe4, r == 0x13440:
		return -1
	}
	return r
}

// outOfScope replaces an out-of-scope address in free text.
const outOfScope = "[out of scope]"

// maxText is the length, in runes, model.CleanText caps text at.
const maxText = 255

// capText brings a scrubbed text back within maxText runes (the scrub may
// lengthen it) by cutting at the last separator, so the correlator's own cap
// never cuts through an address and leaves a different one. A text with no
// separator to cut at is dropped: no legitimate name is that long.
func capText(v string) string {
	r := []rune(v)
	if len(r) <= maxText {
		return v
	}
	v = string(r[:maxText])
	if i := strings.LastIndexAny(v, " ,;\t"); i >= 0 {
		return strings.TrimRight(v[:i], " ,;\t")
	}
	return ""
}

// arpaLiteral matches a reverse-lookup name (in-addr.arpa / ip6.arpa) and
// the labels before it.
var arpaLiteral = regexp.MustCompile(`(?i:[0-9a-z.]+\.(?:in-addr|ip6)\.arpa)`)

// ipLiteral matches what scrubText checks once reverse-lookup names are done:
// one it kept, or a run of address characters.
var ipLiteral = regexp.MustCompile(`(?i:[0-9a-z.]+\.(?:in-addr|ip6)\.arpa)|[0-9A-Fa-f.:]+`)

// maxIPText is the longest an IP is written ("::ffff:255.255.255.255" and
// the full IPv6 forms are under it), bounding the search inside a candidate.
const maxIPText = 45

// scrubText replaces every address in txt that is outside the ROE scope with
// "[out of scope]". A reverse-lookup name is checked as the address it names,
// and replaced when it does not decode to one (fail closed). A candidate that
// does not parse as an IP (a MAC, a time) is kept, minus any out-of-scope
// address inside it ("mgmt:1.2.3.4", "1.2.3.4:80", "host.2001:db8::1").
func (s *Sensor) scrubText(txt string) string {
	out := func(ip net.IP) bool { return ip == nil || !s.roe.InScope(ip) }
	// Cloud default host names first, while the digits after them are whole.
	txt = scrubCloudNames(txt, out)
	// Out-of-scope reverse-lookup names first, so a run of address characters
	// before one cannot take part of it and leave the rest for a later pass.
	// (A run can still eat into a kept in-scope one: that over-redacts.)
	txt = arpaLiteral.ReplaceAllStringFunc(txt, func(m string) string {
		if out(arpaAddr(m)) {
			return outOfScope
		}
		return m
	})
	// Dotted inet_aton forms with a hexadecimal part ("0xC0.0xA8.1.1") next:
	// their letters would split the runs below.
	if strings.Contains(txt, "0x") || strings.Contains(txt, "0X") {
		txt = atonRun.ReplaceAllStringFunc(txt, func(m string) string {
			return scrubHexDotted(m, out)
		})
	}
	return ipLiteral.ReplaceAllStringFunc(txt, func(m string) string {
		if strings.HasSuffix(strings.ToLower(m), ".arpa") {
			if out(arpaAddr(m)) {
				return outOfScope
			}
			return m
		}
		if !strings.ContainsAny(m, ".:") {
			return m // a word or a number, never an address
		}
		if ip := net.ParseIP(m); ip != nil && !out(ip) {
			return m // one in-scope address
		}
		return scrubInside(m, out)
	})
}

// scrubCloudNames redacts the out-of-scope addresses written as a cloud default
// host name, "ip-192-168-5-9": "ip-" in any case, not after a letter, digit or
// hyphen, then four decimal octets without leading zeros joined by hyphens, not
// before a letter, a digit or "-" and a digit. It is this narrow so that other
// names with numbers ("sw-10-20-30-40", "vip-1-2-3-4") stay. When the last octet
// also starts an address ("ip-1-2-3-192.168.5.9"), that one goes with it if it
// is out of scope, instead of being left without its first part.
func scrubCloudNames(txt string, out func(net.IP) bool) string {
	var b strings.Builder
	done := 0
	for i := 0; ; i++ {
		h := strings.IndexByte(txt[i:], '-')
		if h < 0 {
			break
		}
		i += h
		// |0x20 lowers an ASCII letter; no other byte becomes 'i' or 'p'.
		if i < 2 || txt[i-2]|0x20 != 'i' || txt[i-1]|0x20 != 'p' {
			continue
		}
		start := i - 2
		r, size := utf8.DecodeLastRuneInString(txt[:start])
		for before := start; unicode.IsMark(r); { // the letter under an accent
			before -= size
			r, size = utf8.DecodeLastRuneInString(txt[:before])
		}
		if r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		ip, last, end := dashedQuad(txt, i+1)
		if ip == nil || !out(ip) {
			continue
		}
		run := end
		for run < len(txt) && run-last < maxIPText && strings.IndexByte("0123456789abcdefABCDEF.:", txt[run]) >= 0 {
			run++
		}
		// The longest address there, whatever follows it (":80", ".com").
		for ; run > end; run-- {
			a := net.ParseIP(txt[last:run])
			if a == nil && !zeroPaddedQuad(txt[last:run]) {
				continue
			}
			if a == nil || out(a) {
				end = run
			}
			break
		}
		b.WriteString(txt[done:start])
		b.WriteString(outOfScope)
		done, i = end, end-1
	}
	if done == 0 {
		return txt
	}
	b.WriteString(txt[done:])
	return b.String()
}

// dashedQuad reads four hyphen-joined octets at txt[i:], as scrubCloudNames
// wants them. It returns the address (nil when they are not so written), where
// the last octet starts and where it ends.
func dashedQuad(txt string, i int) (ip net.IP, last, end int) {
	var oct [4]byte
	for k := range oct {
		if k > 0 {
			if i >= len(txt) || txt[i] != '-' {
				return nil, 0, 0
			}
			i++
		}
		j := i
		for j < len(txt) && txt[j] >= '0' && txt[j] <= '9' {
			j++
		}
		n, err := strconv.ParseUint(txt[i:j], 10, 8)
		if err != nil || j-i > 1 && txt[i] == '0' {
			return nil, 0, 0
		}
		oct[k], last, i = byte(n), i, j
	}
	r, size := utf8.DecodeRuneInString(txt[i:])
	if r == '-' {
		r, _ = utf8.DecodeRuneInString(txt[i+size:])
		if unicode.IsDigit(r) {
			return nil, 0, 0
		}
	} else if unicode.IsLetter(r) || unicode.IsDigit(r) {
		return nil, 0, 0
	}
	return net.IPv4(oct[0], oct[1], oct[2], oct[3]), last, i
}

// scrubInside replaces the out-of-scope addresses written inside m, a run of
// address characters that is not an address as a whole. Every substring that
// parses as an out-of-scope IP, or is a dotted quad with a zero-padded octet
// (which Go refuses but other tools read, often as octal), is redacted; the
// one exception is a match strictly inside an in-scope address ("0.0.0.50"
// in "10.0.0.50"). Overlapping matches redact their union, so an in-scope
// address cannot hide an out-of-scope one that starts inside it
// ("10.0.0.58.8.8.8"). Extending a substring stops as soon as it can no
// longer be an IP, which keeps the scan linear in practice.
func scrubInside(m string, out func(net.IP) bool) string {
	var bad, good []span
	for i := 0; i < len(m); i++ {
		dots, colons, group, hexLetters := 0, 0, 0, false
		for j := i + 1; j <= len(m) && j-i <= maxIPText; j++ {
			switch c := m[j-1]; {
			case c == '.':
				dots, group, hexLetters = dots+1, 0, false
			case c == ':':
				colons, group, hexLetters = colons+1, 0, false
			default:
				group++
				hexLetters = hexLetters || c > '9'
			}
			// An IPv6 group has at most four hex digits; a decimal part of a
			// dotted quad may be zero-padded to any length ("00000").
			if dots > 3 || colons > 8 || group > 4 && (colons > 0 || hexLetters) {
				break // no longer than this can be an IP
			}
			if colons < 2 && (colons != 0 || dots != 3) {
				continue // not shaped like an IPv4 or IPv6 yet
			}
			sub := m[i:j]
			if !ipEdges(sub) {
				continue
			}
			// netip parses without allocating; most candidates fail.
			if a, err := netip.ParseAddr(sub); err == nil && a.Zone() == "" {
				if out(net.IP(a.AsSlice())) {
					bad = append(bad, span{i, j})
				} else {
					good = append(good, span{i, j})
				}
			} else if colons == 0 && zeroPaddedQuad(sub) {
				bad = append(bad, span{i, j})
			}
		}
	}
	return redactSpans(m, bad, good)
}

// ipEdges reports whether v could be an IP judging by its ends alone: an IP
// never starts or ends with a dot, and a colon at either end is half of "::".
func ipEdges(v string) bool {
	n := len(v)
	if v[0] == '.' || v[n-1] == '.' {
		return false
	}
	if v[0] == ':' && v[1] != ':' || v[n-1] == ':' && v[n-2] != ':' {
		return false
	}
	return true
}

type span struct{ i, j int }

// atonRun matches a run of the characters an inet_aton address is written
// with: digits, letters (for 0x and hex digits) and dots.
var atonRun = regexp.MustCompile(`[0-9A-Za-z.]+`)

// atonPart reports whether p is written as one part of an inet_aton address:
// decimal, octal with a leading zero, or hexadecimal with 0x.
func atonPart(p string) bool {
	if atonHex(p) {
		// glibc wants a digit after 0x: "0x" alone is not a part.
		return len(p) > 2 && strings.Trim(p[2:], "0123456789abcdefABCDEF") == ""
	}
	return p != "" && strings.Trim(p, "0123456789") == ""
}

func atonHex(p string) bool { return len(p) >= 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') }

// atonAddr decodes v the way BSD and glibc inet_aton do: one to four dotted
// parts, each decimal, octal (leading 0) or hexadecimal (0x), the last one
// filling the bytes left ("192.168.257" is 192.168.1.1, "3232235777" too). It
// returns nil when v is not written so or a part is too large.
func atonAddr(v string) net.IP {
	parts := strings.Split(v, ".")
	if len(parts) > 4 {
		return nil
	}
	var n uint64
	for k, p := range parts {
		if !atonPart(p) {
			return nil
		}
		base, digits := 10, p
		switch {
		case atonHex(p):
			base, digits = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, digits = 8, p[1:]
		}
		var x uint64
		if digits != "" { // "0" is octal with no digits left
			var err error
			if x, err = strconv.ParseUint(digits, base, 32); err != nil {
				return nil
			}
		}
		if k < len(parts)-1 {
			if x > 255 {
				return nil
			}
			n = n<<8 | x
			continue
		}
		bits := 8 * uint(5-len(parts))
		if bits < 32 && x >= 1<<bits {
			return nil
		}
		n = n<<bits | x
	}
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

// atonWhole is a name field as it would be resolved: trimmed, without the
// root dot of a fully qualified name.
func atonWhole(v string) string {
	return strings.TrimSuffix(strings.TrimSpace(v), ".")
}

// scrubHexDotted redacts, in m (a run of letters, digits and dots), every
// two to four consecutive dot-separated parts that are written as an
// inet_aton address with at least one hexadecimal part and decode to an
// out-of-scope address, or do not decode at all (fail closed); as in
// scrubInside, one strictly inside an in-scope address is part of it.
// Plain dotted decimals are left to the IP scan: an abbreviated one
// ("10.0.19041") is too often a version to read as an address everywhere.
func scrubHexDotted(m string, out func(net.IP) bool) string {
	if !strings.Contains(m, "0x") && !strings.Contains(m, "0X") {
		return m
	}
	var starts, ends []int // byte offsets of each part
	for i := 0; i <= len(m); {
		j := strings.IndexByte(m[i:], '.')
		if j < 0 {
			j = len(m) - i
		}
		starts, ends = append(starts, i), append(ends, i+j)
		i += j + 1
	}
	var bad, good []span
	for a := range starts {
		hex := false
		for b := a; b < len(starts) && b < a+4; b++ {
			p := m[starts[b]:ends[b]]
			if !atonPart(p) {
				break
			}
			hex = hex || atonHex(p)
			if b == a || !hex {
				continue
			}
			sp := span{starts[a], ends[b]}
			if ip := atonAddr(m[sp.i:sp.j]); ip != nil && !out(ip) {
				good = append(good, sp)
			} else {
				bad = append(bad, sp)
			}
		}
	}
	return redactSpans(m, bad, good)
}

// unpadded is v without undrawn characters and with each run of spaces as one.
func unpadded(v string) string { return strings.Join(strings.Fields(strings.Map(drawn, v)), " ") }

// scrubNamed is the package scrubNamed, counting its replacements.
func (s *Sensor) scrubNamed(txt string, named []string) string {
	out := scrubNamed(txt, named)
	s.tally += strings.Count(out, outOfScope) - strings.Count(txt, outOfScope)
	return out
}

// scrubNamed replaces, in a scrubbed text, each run that repeats one of the
// names dropped as inet_aton addresses: the same address in any spelling
// ("3232235777" and "0XC0A80101"), or a long leading piece of the name, as
// the 255-rune cap may cut a long zero-padded one at a different point.
func scrubNamed(txt string, named []string) string {
	if len(named) == 0 {
		return txt
	}
	addrs := map[string]bool{} // decoded once, not once for every run
	for _, n := range named {
		if ip := atonAddr(n); ip != nil {
			addrs[string(ip.To16())] = true
		}
	}
	return asRead(txt, func(t string) string { return replaceNamed(t, named, addrs) })
}

// replaceNamed is scrubNamed on the text as written; addrs holds the addresses
// the names read as.
func replaceNamed(txt string, named []string, addrs map[string]bool) string {
	return atonRun.ReplaceAllStringFunc(txt, func(m string) string {
		w := strings.TrimSuffix(m, ".")
		ip := atonAddr(w)
		if ip != nil && addrs[string(ip.To16())] ||
			len(w) >= 16 && slices.ContainsFunc(named, func(n string) bool { return strings.HasPrefix(n, w) }) {
			return outOfScope
		}
		return m
	})
}

// containedIn reports whether the out-of-scope match b lies strictly inside
// the in-scope address g of m, so it is part of g, not an address of its own.
// The dotted IPv4 tail of an IPv6 address ("2001:db8::192.168.1.1") is the
// exception: a reader sees that IPv4 address, so it does not count as inside.
func containedIn(m string, b, g span) bool {
	if g.i > b.i || b.j > g.j || g.i == b.i && b.j == g.j {
		return false
	}
	tail := b.j == g.j && b.i > g.i && m[b.i-1] == ':' && !strings.Contains(m[b.i:b.j], ":")
	return !tail
}

// redactSpans replaces in m the union of the bad spans, except those strictly
// inside a good one (containedIn), with "[out of scope]".
func redactSpans(m string, bad, good []span) string {
	if len(bad) == 0 {
		return m
	}
	redact := make([]bool, len(m))
	for _, b := range bad {
		inside := false
		for _, g := range good {
			if containedIn(m, b, g) {
				inside = true
				break
			}
		}
		if !inside {
			for k := b.i; k < b.j; k++ {
				redact[k] = true
			}
		}
	}
	var sb strings.Builder
	for k := 0; k < len(m); k++ {
		if !redact[k] {
			sb.WriteByte(m[k])
			continue
		}
		if k == 0 || !redact[k-1] {
			sb.WriteString(outOfScope)
		}
	}
	return sb.String()
}

// zeroPaddedQuad reports whether v is four numeric parts with at least one
// written with a leading zero ("192.168.001.001", "010.0.0.5",
// "0300.0250.0001.0001", which inet_aton reads in octal as 192.168.1.1).
func zeroPaddedQuad(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 4 {
		return false
	}
	padded := false
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
		if len(p) > 1 && p[0] == '0' {
			padded = true
		}
	}
	return padded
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

// scopedRoutes keeps the advertised prefixes ("10.0.0.128/25") that lie
// wholly inside an in-scope network, in order: a supernet of the scope
// ("10.0.0.0/8") goes, although its address is in scope, and so does one that
// does not parse (fail closed). nil when none remain.
func (s *Sensor) scopedRoutes(routes []string) []string {
	var out []string
	for _, r := range routes {
		if _, n, err := net.ParseCIDR(r); err == nil && s.roe.PrefixInScope(n) {
			out = append(out, r)
		}
	}
	return out
}

// scopedPrefixes keeps the advertised IPv6 prefixes ("2001:db8:1::/64") that
// lie wholly inside an in-scope network, in order: a supernet of the scope, or
// one that does not parse, goes (fail closed). The same prefix rule as
// scopedRoutes, applied to the NDP Router Advertisement Prefixes field.
func (s *Sensor) scopedPrefixes(prefixes []string) []string {
	var out []string
	for _, p := range prefixes {
		if _, n, err := net.ParseCIDR(p); err == nil && s.roe.PrefixInScope(n) {
			out = append(out, p)
		}
	}
	return out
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
