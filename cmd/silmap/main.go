// Command silmap is a passive internal-network inventory sensor for
// authorized red-team engagements. It listens on authorized interfaces (or
// replays a capture file), correlates broadcast/announcement traffic into a
// host graph, and never transmits. A valid, unexpired ROE is required.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"silmap/internal/activescan"
	"silmap/internal/core"
	"silmap/internal/fingerprint"
	"silmap/internal/model"
	"silmap/internal/report"
	"silmap/internal/roe"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
	"silmap/internal/store"
)

// version is overridable at build time with -ldflags "-X main.version=...".
var version = "0.3.0-dev"

// activeMaxUsage is the -active-max help. 0 does not mean "send none": the
// sweep replaces a value of 0 or less with its default, so it says so.
const activeMaxUsage = "max active ARP probes to send; 0 or less means the default, not none (use -active-dry-run to preview)"

type options struct {
	roePath, outDir, live, pcapPath, iface string
	dbPath, format, outFile                string
	ouiPath                                string
	summary                                bool
	activeARP                              bool
	activeDryRun                           bool
	activeDelay                            time.Duration
	activeMax                              int
	sweepIPs                               int           // -arp-sweep-ips: distinct addresses that make a sweep; 0 is off
	sweepWindow                            time.Duration // -arp-sweep-window
}

func main() {
	var o options
	flag.StringVar(&o.roePath, "roe", "configs/roe.json", "path to the Rules of Engagement file")
	flag.StringVar(&o.outDir, "out", ".", "directory for the audit log (silmap-audit.jsonl); -db and -o are used as given")
	flag.StringVar(&o.live, "live", "", "interface to capture live (linux + cgo build, or a Windows -tags npcap build with Npcap)")
	flag.StringVar(&o.pcapPath, "pcap", "", "pcap file to analyze offline")
	flag.StringVar(&o.iface, "iface", "eth0", "interface label for offline frames (must match an ROE interface)")
	flag.StringVar(&o.ouiPath, "oui", "", "IEEE OUI listing (CSV you download yourself) that extends the MAC-vendor lookup; curated labels win")
	flag.StringVar(&o.dbPath, "db", "", "SQLite file to persist the inventory (default: in-memory)")
	flag.StringVar(&o.format, "format", "text", "output format: text, json, md, csv, graph or graphml")
	flag.StringVar(&o.outFile, "o", "", "write the report to this file instead of stdout")
	flag.BoolVar(&o.summary, "summary", false, "print a grouped targets summary after a text report")
	flag.BoolVar(&o.activeARP, "active-arp", false, "OPT-IN active ARP sweep of in-scope CIDRs (sends packets; requires -live)")
	flag.BoolVar(&o.activeDryRun, "active-dry-run", false, "with -active-arp: print the targets the sweep would probe and exit, sending nothing")
	flag.DurationVar(&o.activeDelay, "active-delay", activescan.DefaultDelay, "delay between active ARP probes")
	flag.IntVar(&o.activeMax, "active-max", activescan.DefaultMaxTargets, activeMaxUsage)
	flag.IntVar(&o.sweepIPs, "arp-sweep-ips", report.DefaultSweepTargets, "report a possible ARP sweep when one host asks for at least this many addresses within -arp-sweep-window (0 turns it off)")
	flag.DurationVar(&o.sweepWindow, "arp-sweep-window", report.DefaultSweepWindow, "time window for -arp-sweep-ips")
	asJSON := flag.Bool("json", false, "shortcut for -format json")
	showVersion := flag.Bool("version", false, "print version and exit")
	listIfaces := flag.Bool("list-ifaces", false, "list the local capture interfaces and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("silmap", version)
		return
	}
	var set []string
	flag.Visit(func(f *flag.Flag) { set = append(set, f.Name) })
	if err := checkExclusiveFlags(set, flag.Args(), *listIfaces); err != nil {
		fmt.Fprintln(os.Stderr, "silmap:", err)
		os.Exit(2)
	}
	if err := checkJSONFormat(set, *asJSON, o.format); err != nil {
		fmt.Fprintln(os.Stderr, "silmap:", err)
		os.Exit(2)
	}
	if !*listIfaces {
		note, err := checkSources(o)
		if err != nil {
			fmt.Fprintln(os.Stderr, "silmap:", err)
			os.Exit(2)
		}
		if note != "" {
			fmt.Fprintln(os.Stderr, "silmap:", note)
		}
	}
	if *asJSON {
		o.format = "json"
	}
	if *listIfaces {
		if err := runListInterfaces(); err != nil {
			fmt.Fprintln(os.Stderr, "silmap:", err)
			os.Exit(1)
		}
		return
	}

	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "silmap:", err)
		os.Exit(1)
	}
}

// checkExclusiveFlags rejects command lines whose extra parts would otherwise
// be silently ignored: positional arguments (silmap takes none), and
// -list-ifaces combined with any other flag, since it lists the interfaces and
// exits without reading the ROE or capturing. set holds the names of the
// flags given on the command line (flag.Visit); list is -list-ifaces' value,
// so an explicit -list-ifaces=false is no conflict. It runs before anything
// touches the disk; -version is handled earlier and ignores other flags.
func checkExclusiveFlags(set, args []string, list bool) error {
	if len(args) > 0 {
		return fmt.Errorf("unexpected argument(s): %q", args)
	}
	var others []string
	for _, name := range set {
		if name != "list-ifaces" {
			others = append(others, "-"+name)
		}
	}
	if list && len(others) > 0 {
		sort.Strings(others)
		return fmt.Errorf("-list-ifaces cannot be combined with %s", strings.Join(others, ", "))
	}
	return nil
}

// checkJSONFormat rejects -json together with a -format other than json: the
// shortcut would win and the report would come out as JSON, not in the format
// asked for (e.g. into an inventory.csv). set holds the names of the flags
// given on the command line; asJSON is -json's value, so -json=false is no
// conflict, and format is -format's value.
func checkJSONFormat(set []string, asJSON bool, format string) error {
	if asJSON && slices.Contains(set, "format") && format != "json" {
		return fmt.Errorf("-json and -format %s contradict each other: -json is a shortcut for -format json; drop one of them", format)
	}
	return nil
}

// checkSources rejects a command line whose source selection is wrong, before
// anything touches the disk: -live together with -pcap (buildSource would use
// -live and silently ignore the file), and no source at all, which would write
// an empty report over whatever -o names (a forgotten -pcap). A run with only
// -db is a re-export of that database and is allowed when the file exists (a
// new path would only create an empty database); the note it returns says
// so. The active-sweep preview (-active-arp -active-dry-run) reads no source;
// a real sweep (-active-arp without -active-dry-run) needs -live, and is
// refused here otherwise, ahead of the generic "no capture source" error.
func checkSources(o options) (note string, err error) {
	switch {
	case o.live != "" && o.pcapPath != "":
		return "", errors.New("-live and -pcap are mutually exclusive: -live captures from an interface, -pcap analyzes a file offline")
	case o.activeARP && !o.activeDryRun && o.live == "":
		// The sweep transmits on a live interface. Refused here, ahead of the
		// generic refusal below and before anything is created.
		return "", errors.New("-active-arp requires live capture (-live <iface>); add -active-dry-run to preview the sweep without one")
	case o.live != "" || o.pcapPath != "":
		return "", nil
	case o.activeDryRun:
		// With -active-arp it previews the sweep and reads no source; without
		// it run() refuses with its own, more precise message.
		return "", nil
	case o.dbPath != "":
		// -db may be a "file:" URI: stat the file it names, not the raw
		// string. An in-memory form names no file and has nothing to
		// re-export, so it is refused like a missing one.
		p, ok := dbFilePath(o.dbPath)
		if !ok {
			return "", fmt.Errorf("-db %s is an in-memory database: it has nothing to re-export; give -live or -pcap to capture into it", o.dbPath)
		}
		if _, serr := os.Stat(p); serr != nil {
			return "", fmt.Errorf("-db %s does not exist: give -live or -pcap to capture into it", o.dbPath)
		}
		return "no capture source: the report is built from the database " + o.dbPath, nil
	}
	return "", errors.New("no capture source: give -live <iface>, -pcap <file> or -db <file> (a run without one would write an empty report)")
}

func run(o options) (err error) {
	r, err := roe.Load(o.roePath)
	if err != nil {
		// A missing file is the usual first-run mistake (the default -roe is
		// configs/roe.json, which the repository does not ship): say how to
		// get one instead of only "file not found".
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w\nsilmap: check the -roe path; if you have no Rules of Engagement file yet, write one from configs/roe.example.json and pass it with -roe <file>", err)
		}
		return err
	}
	fmt.Fprintf(os.Stderr, "silmap: engagement %q, operator %q, up to %d min on %v\n",
		r.Engagement, r.Operator, r.MaxCaptureMinutes, r.Interfaces)

	// The sweep replaces a non-positive delay or cap with its default; apply
	// the same here so the dry run and the banner show what will really be
	// sent, not "-1s" or "cap -5".
	if o.activeDelay <= 0 {
		o.activeDelay = activescan.DefaultDelay
	}
	if o.activeMax <= 0 {
		o.activeMax = activescan.DefaultMaxTargets
	}

	// Fail closed: a live capture on an interface the ROE does not authorize
	// would only drop every frame, so refuse it before opening the interface
	// or writing anything, the -active-dry-run preview included (offline
	// -pcap keeps -iface as a frame label).
	if o.live != "" {
		if err := checkInterfaceAllowed(r, "-live", o.live); err != nil {
			return err
		}
	}

	// Dry run: show exactly what the active sweep would probe (and the cap's
	// effect) without sending anything or capturing. A pure-Go path independent
	// of the report format, so an operator can preview the active scope on any
	// build before committing.
	if o.activeARP && o.activeDryRun {
		if o.ouiPath != "" {
			fmt.Fprintln(os.Stderr, "silmap: -oui has no effect with -active-dry-run")
		}
		return activeDryRun(r, o)
	}
	// -active-dry-run previews the active sweep, so it only means something with
	// -active-arp. Erroring here is friendlier than silently running an ordinary
	// capture when the operator expected a preview.
	if o.activeDryRun {
		return fmt.Errorf("-active-dry-run requires -active-arp (it previews the active sweep)")
	}

	// A build with live capture but no sweep sender (the Windows -tags npcap
	// build) would open the capture and only then fail for lack of a sender.
	// Refuse here. Without -live the later "requires live capture" refusal
	// stays as it is. The dry run has already returned above, so the
	// preview still works on every build.
	if o.activeARP && o.live != "" && !sweepAvailable {
		return errors.New("-active-arp is not available in this build: the active ARP sweep needs a linux + cgo build with libpcap; add -active-dry-run to preview it")
	}

	// Reject a mistyped -format before a capture starts (but after the dry run,
	// which produces no report).
	if !report.ValidFormat(o.format) {
		return fmt.Errorf("unknown output format %q (want text, json, md, csv, graph or graphml)", o.format)
	}

	if o.sweepIPs < 0 || o.sweepIPs > 0 && o.sweepWindow <= 0 {
		return errors.New("-arp-sweep-ips must be 0 (off) or more, and -arp-sweep-window must be positive")
	}

	// Two flags naming one file would let the report overwrite the audit log,
	// the ROE or the capture: refuse before anything is created or opened.
	if err := checkPathClash(o); err != nil {
		return err
	}

	// Fail on an unwritable -o before a capture that may last hours, not
	// after it, when the inventory would only live in memory.
	if err := checkOutWritable(o.outFile); err != nil {
		return err
	}

	// Optional IEEE OUI listing: load it before any frame is correlated, so
	// every host is labelled from it as it is captured. A file that does not
	// load stops the run here, before the source, audit log or database exist.
	var ouiSum string
	if o.ouiPath != "" {
		if ouiSum, err = loadOUIFile(o.ouiPath, o.live != "" || o.pcapPath != ""); err != nil {
			return err
		}
	}

	src, err := newSource(o.live, o.pcapPath, o.iface, r.IPv6LinkLocal)
	if err != nil {
		return err
	}
	// Always release the source, including on an early error return (e.g. the
	// active-sweep guard) before s.Run would otherwise close it. Close is
	// idempotent, so the later explicit close and s.Run's own close are fine.
	defer src.Close()

	// Whatever can refuse the sweep does so here, before the audit log or the
	// database exists: nothing after session_start may leave the session open.
	// After the source, whose own refusals (privileges, "any") say more.
	var sender activescan.Sender
	var sweepOpts activescan.Options
	if o.activeARP {
		if sender, sweepOpts, err = prepareActiveSweep(r, o); err != nil {
			return err
		}
		// Deferred first, so it runs after the sweep has been waited for.
		defer sender.Close()
	}

	audit, err := newAuditLog(filepath.Join(o.outDir, auditLogName))
	if err != nil {
		return err
	}
	defer closeInto(&err, "audit log", audit)
	if ouiSum != "" {
		audit.SetOUIFile(o.ouiPath, ouiSum)
	}

	if err := checkDBNotAudit(o); err != nil {
		return err
	}
	st, err := openStore(o.dbPath)
	if err != nil {
		return err
	}
	defer closeInto(&err, "inventory store", st)

	parsers := sweepParsers(o, protocols.Default(r.IPv6LinkLocal))
	s := sensor.New(r, src, audit, parsers...)

	ctx, stop := notifyContext(context.Background(), captureSignals(signal.Ignored(syscall.SIGHUP))...)
	defer stop()
	// Bind the ROE capture deadline here so it applies to the active sweep too,
	// not only to the passive capture loop: the sweep transmits, so it must not
	// outlive the authorized window. The deadline is the earlier of the time-box
	// and the engagement expiry.
	ctx, cancelDeadline := context.WithDeadline(ctx, r.CaptureDeadline(time.Now()))
	defer cancelDeadline()
	// A store write failure must stop the capture and the active sweep at once:
	// nobody drains the event channel once the correlator has returned, so the
	// capture would otherwise block until the deadline. The cause lets Run tell
	// the audit trail why it stopped (store_error).
	ctx, cancelCause := context.WithCancelCause(ctx)
	cancel := func() { cancelCause(nil) }
	defer cancel()

	// Fail closed on the audit trail: if it is lost, the passive loop and an
	// active sweep both stop.
	go cancelOnAuditFailure(ctx, audit, cancel)

	// Record the session, and the ROE it runs under, before anything else can
	// happen: the active sweep below transmits, so no probe may go out before
	// session_start is on record. If it cannot be written, nothing runs.
	if err := s.Start(); err != nil {
		return err
	}

	// Start the (opt-in) active sweep. The capture handle is already open, so
	// replies elicited before s.Run starts are buffered, not lost.
	if o.activeARP {
		sweepCtx, cancelSweep := context.WithCancel(ctx)
		wait := startActiveSweep(sweepCtx, r, o, sender, sweepOpts, audit)
		// The sweep records its stop in the audit log: however the capture
		// ends, it is cancelled and waited for before session_stop, so no probe
		// follows that record. Sweep checks ctx between probes, so this waits
		// at most for one send in flight. The deferred call covers a return
		// before s.Run, ahead of the deferred audit.Close.
		stopSweep := func() {
			cancelSweep()
			wait()
		}
		s.BeforeStop = stopSweep
		defer stopSweep()
	}

	corr := core.New(st)
	errc := make(chan error, 1)
	go func() {
		err := corr.Consume(s.Events())
		if err != nil {
			cancelCause(fmt.Errorf("%w: %w", sensor.ErrConsumer, err))
		}
		errc <- err
	}()

	// An audit failure must not be returned before the correlator has drained
	// the (now closed) event channel and the report is written: the captured
	// results still stand, so the report goes out with an error that flags the
	// missing trail. A non-audit Run error keeps today's fail-fast behaviour.
	runErr := s.Run(ctx)
	if runErr != nil && !errors.Is(runErr, sensor.ErrAudit) {
		return runErr
	}
	if err := <-errc; err != nil {
		return errors.Join(runErr, err)
	}

	st2 := s.Stats()
	fmt.Fprintf(os.Stderr, "silmap: %d frame(s) processed, %d dropped (out of scope / wrong iface), %d event(s)\n",
		st2.Frames, st2.Dropped, st2.Events)
	if b := protoBreakdown(st2.ByProtocol); b != "" {
		fmt.Fprintf(os.Stderr, "silmap: by protocol: %s\n", b)
	}
	if runErr != nil {
		fmt.Fprintln(os.Stderr, "silmap: warning: audit log write failed, the audit trail is incomplete; writing the report with what was captured")
	}
	// A capture read error with no frame read at all (missing, unreadable or
	// non-pcap file) is a failure: an empty report would look like a quiet
	// segment. After at least one frame (e.g. a truncated pcap) it is a warning:
	// the results so far still stand, but the capture was incomplete.
	if cerr := src.Close(); cerr != nil {
		if st2.Frames == 0 {
			return errors.Join(runErr, fmt.Errorf("capture source error, no frame read: %w", cerr))
		}
		fmt.Fprintf(os.Stderr, "silmap: warning: capture source error (results may be incomplete): %v\n", cerr)
	}

	if w := partialPcapWarning(o.pcapPath != "", st2.StopReason); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}

	meta := report.Meta{Tool: "silmap " + version, Engagement: r.Engagement, Operator: r.Operator, Generated: time.Now().UTC(), IPv6LinkLocal: r.IPv6LinkLocal}
	// The store may hold more than this run's ROE allows (-db reuses a
	// database filled under a wider one): nothing outside the ROE reaches
	// the report, so what it reads passes through the ROE filter again. Only
	// the output is filtered; the database is left as it is.
	// With -arp-sweep-ips 0 the ARP requests stay out of the report altogether,
	// their removal and truncation counts included.
	truncated := st.Truncated()
	var requests []store.ARPRequest
	if o.sweepIPs > 0 {
		requests = st.ARPRequests()
	} else {
		delete(truncated, "arp-requests")
	}
	data, filtered := sensor.FilterReport(r, sensor.ReportData{
		Hosts: st.Hosts(), Queriers: st.WantedQueriers(), WantedIPs: st.WantedIPs(), ARPRequests: requests,
		Facts: st.NetFacts(), Conflicts: st.Conflicts(),
		LegacyHostIPs: st.LegacyHostIPs(),
	})
	removed := mergeRemoved(st2.OutOfScope, filtered)
	if err := emit(o, meta, data.Hosts, data.Queriers, data.WantedIPs, data.ARPRequests, data.Facts, data.Conflicts, truncated, removed); err != nil {
		return errors.Join(runErr, err)
	}
	// The store reads return what they could read: a database read error
	// leaves a short or empty inventory that would pass for a quiet segment.
	// The report is still written (what was read stands), but the run fails so
	// the exit status flags it as incomplete.
	if rerr := st.ReadErr(); rerr != nil {
		return errors.Join(runErr, fmt.Errorf("reading the inventory store failed, the report may be incomplete: %w", rerr))
	}
	return runErr
}

// partialPcapWarning is the stderr warning for an offline analysis the ROE
// deadline cut short: the file was not read to its end, so the report is
// partial (the exit status stays 0, as for a truncated file). Empty otherwise.
func partialPcapWarning(isPcap bool, stopReason string) string {
	if !isPcap || stopReason != sensor.StopDeadline {
		return ""
	}
	return "silmap: warning: the ROE capture deadline ended the analysis before the pcap was read to its end; the report is partial"
}

// closeInto closes c and, if that fails, joins the error into *err with
// what as context, so a deferred close can't drop it. An error *err already
// carries (the SQLite store returns its sticky commit error from reads and
// from Close alike) is not added twice, also when Close returns it inside an
// errors.Join. Other wrappers of several errors are kept whole, text and all.
func closeInto(err *error, what string, c io.Closer) {
	cerr := c.Close()
	parts := []error{cerr}
	if j, ok := cerr.(interface{ Unwrap() []error }); ok {
		if joined := errors.Join(j.Unwrap()...); joined != nil && joined.Error() == cerr.Error() {
			parts = j.Unwrap()
		}
	}
	for _, e := range parts {
		if e != nil && !errors.Is(*err, e) {
			*err = errors.Join(*err, fmt.Errorf("closing the %s failed: %w", what, e))
		}
	}
}

// mergeRemoved adds the removal counts of the report-time filter to those of
// the capture, into a new map (neither input is modified).
func mergeRemoved(a, b map[string]uint64) map[string]uint64 {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make(map[string]uint64, len(a)+len(b))
	for _, m := range []map[string]uint64{a, b} {
		for k, n := range m {
			out[k] += n
		}
	}
	return out
}

// captureSignals lists the signals that end a capture. SIGHUP is what a dropped
// SSH session sends; a process started with it ignored (nohup) keeps capturing,
// so it is left alone.
func captureSignals(hupIgnored bool) []os.Signal {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !hupIgnored {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return sigs
}

// notifyContext is how run watches for those signals; tests replace it to
// interrupt a run without sending one.
var notifyContext = signalContext

// signalContext is signal.NotifyContext with its own handling of SIGHUP. After a
// hangup the terminal is gone, and Go ends a process that writes to a broken
// pipe on stdout or stderr: that would lose the report just before it is
// written. So SIGPIPE is taken over first, which makes such writes return an
// error, and only then is the capture cancelled. Without a hangup SIGPIPE stays
// as it was ("silmap ... | head" ends quietly). Notify is used rather than
// Ignore because it is the behaviour os/signal documents; on Windows neither
// signal is ever delivered.
//
// SIGHUP is never released, not even by stop: a hangup is often delivered twice
// (by the kernel and by the shell), and may also arrive after the capture has
// already ended, while the report is being written.
func signalContext(parent context.Context, sigs ...os.Signal) (context.Context, context.CancelFunc) {
	var others []os.Signal
	hangup := false
	for _, s := range sigs {
		if s == syscall.SIGHUP {
			hangup = true
		} else {
			others = append(others, s)
		}
	}
	parent, cancel := context.WithCancel(parent)
	ctx, stop := signal.NotifyContext(parent, others...)
	if hangup {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		go func() {
			<-hup
			signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
			cancel()
		}()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}

// renderReport is the renderer emit uses; tests replace it to fail half way.
var renderReport = report.Render

// newSource is the source constructor run uses; tests replace it to run a live
// session without opening an interface.
var newSource = buildSource

// buildSource selects the capture backend: live (linux+cgo), an offline pcap
// file, or the stub when neither is requested.
func buildSource(live, pcapPath, iface string, ipv6LinkLocal bool) (sensor.PacketSource, error) {
	switch {
	case live != "":
		filter := sensor.DefaultFilter(ipv6LinkLocal)
		ls, err := sensor.NewLiveSource(live, filter, sensor.DefaultSnaplen)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "silmap: live capture on %s (filter: %s)\n", live, filter)
		return ls, nil
	case pcapPath != "":
		fmt.Fprintf(os.Stderr, "silmap: offline analysis of %s (iface label %q)\n", pcapPath, iface)
		return sensor.NewPcapFileSource(pcapPath, iface), nil
	default:
		fmt.Fprintln(os.Stderr, "silmap: no capture source (stub); the report comes from the database only")
		return sensor.NewStubSource(), nil
	}
}

// listInterfaces is the interface-listing backend runListInterfaces uses; tests
// replace it to avoid calling the real pcap.
var listInterfaces = sensor.ListInterfaces

// runListInterfaces prints one line per local capture interface
// (name<TAB>description<TAB>comma-separated addresses) and returns nil. It
// reads the local configuration only: no capture starts, no ROE is required
// and no audit trail is written.
func runListInterfaces() error {
	ifaces, err := listInterfaces()
	if err != nil {
		return err
	}
	w := bufio.NewWriter(os.Stdout)
	for _, ifc := range ifaces {
		fmt.Fprintf(w, "%s\t%s\t%s\n", ifc.Name, ifc.Description, strings.Join(ifc.Addrs, ","))
	}
	return w.Flush()
}

// activeDryRun prints the in-scope targets the active sweep would probe, one IP
// per line to stdout (so it can be piped), with a count to stderr. It sends
// nothing and needs no cgo, so the operator can preview the active scope and the
// cap's effect on any build.
func activeDryRun(r *roe.ROE, o options) error {
	targets := activescan.Targets(r, o.activeMax)
	// The sweep never probes the sensor's own address.
	const skipped = "silmap: the sensor's own address will be skipped by the sweep, but is unknown to this preview"
	if o.live == "" {
		fmt.Fprintln(os.Stderr, skipped+" (give -live <iface> to leave it out)")
	} else if _, own, err := localIface(o.live); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", skipped, err)
	} else {
		targets = activescan.Without(targets, own)
	}
	est := time.Duration(len(targets)) * o.activeDelay
	fmt.Fprintf(os.Stderr, "silmap: active sweep DRY RUN — would probe %d in-scope target(s) (cap %d, delay %s, ~%s total); sending nothing\n",
		len(targets), o.activeMax, o.activeDelay, est.Round(time.Second))
	warnUnprobed(r, o.activeMax)
	// Warn against the actual remaining window — the earlier of the time-box and
	// the engagement expiry — not just the time-box, so a sweep previewed near
	// expiry is flagged even when it would fit the time-box.
	now := time.Now()
	window := r.CaptureDeadline(now).Sub(now)
	if est > window {
		bound := "time-box"
		if r.ExpiresAt.Before(now.Add(r.MaxCaptureDuration())) {
			bound = "engagement expiry"
		}
		fmt.Fprintf(os.Stderr, "silmap: warning: ~%s exceeds the remaining ROE window of %s (bounded by the %s), so the sweep would be cut short — lower -active-delay or -active-max\n",
			est.Round(time.Second), window.Round(time.Second), bound)
	}
	w := bufio.NewWriter(os.Stdout)
	for _, t := range targets {
		fmt.Fprintln(w, t.String())
	}
	return w.Flush()
}

// warnUnprobed says when the cap is too small to reach every network.
func warnUnprobed(r *roe.ROE, max int) {
	if n := activescan.Unprobed(r, max); n > 0 {
		fmt.Fprintf(os.Stderr, "silmap: warning: -active-max %d is below the number of in-scope networks: %d in-scope network(s) get no probe\n", max, n)
	}
}

// checkInterfaceAllowed refuses an interface the ROE does not authorize. flagName
// is the option being refused, so the message names it.
func checkInterfaceAllowed(r *roe.ROE, flagName, iface string) error {
	if !r.InterfaceAllowed(iface) {
		return fmt.Errorf("%s refused: interface %q is not in the ROE's authorized interfaces %v", flagName, iface, r.Interfaces)
	}
	return nil
}

// newSender and localIface are the sweep's only contact with the host network
// stack; tests replace them to drive the sweep without opening a handle
// or sending anything. The defaults are the real implementations.
var (
	newSender = func(iface string) (activescan.Sender, error) {
		s, err := activescan.NewPcapSender(iface)
		if err != nil {
			return nil, err // not the typed-nil *PcapSender
		}
		return s, nil
	}
	localIface = activescan.LocalIface
	// sweepAvailable is whether this build can transmit the sweep; tests
	// replace it.
	sweepAvailable = activescan.Available
)

// prepareActiveSweep refuses a sweep that cannot run and opens its sender,
// which the caller closes. It sends nothing and writes nothing, so run calls it
// before the audit log and the database exist.
func prepareActiveSweep(r *roe.ROE, o options) (activescan.Sender, activescan.Options, error) {
	var opts activescan.Options
	if o.live == "" {
		return nil, opts, fmt.Errorf("-active-arp requires live capture (-live <iface>)")
	}
	// Fail closed: never transmit on an interface the ROE does not authorize,
	// even though passive capture would silently drop its frames.
	if err := checkInterfaceAllowed(r, "-active-arp", o.live); err != nil {
		return nil, opts, err
	}
	mac, srcIP, err := localIface(o.live)
	if err == nil {
		err = activescan.CheckSource(mac, srcIP)
	}
	if err != nil {
		return nil, opts, fmt.Errorf("-active-arp refused on %q: %w", o.live, err)
	}
	sender, err := newSender(o.live)
	if err != nil {
		return nil, opts, err
	}
	opts = activescan.Options{SrcMAC: mac, SrcIP: srcIP, Delay: o.activeDelay, MaxTargets: o.activeMax,
		Deadline: r.CaptureDeadline(time.Now())} // never later than run's context deadline
	return sender, opts, nil
}

// startActiveSweep launches the opt-in active ARP sweep in the background so
// it overlaps passive capture (the elicited ARP replies flow back through the
// sensor). The sweep is the only part of silmap that transmits, and it stays
// gated by the ROE scope. sender and opts come from prepareActiveSweep.
func startActiveSweep(ctx context.Context, r *roe.ROE, o options, sender activescan.Sender, opts activescan.Options, audit *sensor.AuditLog) (wait func()) {
	fmt.Fprintf(os.Stderr, "silmap: ACTIVE ARP sweep on %s (delay %s, up to %d targets) — this transmits\n",
		o.live, o.activeDelay, o.activeMax)
	warnUnprobed(r, opts.MaxTargets)
	done := make(chan struct{})
	go func() {
		defer close(done)
		n, err := activescan.Sweep(ctx, r, sender, opts, audit)
		if err != nil && (ctx.Err() == nil || errors.Is(err, activescan.ErrROEExpired) || errors.Is(err, sensor.ErrAudit)) {
			fmt.Fprintln(os.Stderr, "silmap: active sweep:", err)
		}
		fmt.Fprintf(os.Stderr, "silmap: active sweep sent %d probe(s)\n", n)
	}()
	return func() { <-done }
}

// sweepParsers returns the parsers for the run. With the sweep, the live
// handle also captures the ARP probes this host sends. They still show the
// sensor as a host, so they are kept; only the address each one asks for is
// taken off (see ownProbes), or every probed address that does not answer
// would be listed as a silent host. The ARP parser is wrapped with the
// sweeping interface's MAC and IPv4 address; without a usable MAC or IPv4
// address parsers is returned unchanged, and the sweep itself refuses that
// interface in prepareActiveSweep.
func sweepParsers(o options, parsers []sensor.Parser) []sensor.Parser {
	if !o.activeARP || o.live == "" {
		return parsers
	}
	mac, ip, err := localIface(o.live)
	if err != nil || len(mac) != 6 {
		return parsers
	}
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsUnspecified() {
		return parsers
	}
	return markOwnProbes(parsers, mac.String(), ip4.String())
}

// ownProbes wraps the ARP parser: with -active-arp the live handle also
// captures the probes this host sends. Their sender is a real host (the
// sensor), so the event is kept, but the address a probe asks for is the
// sweep's target, not a host on the segment looking for a silent peer. mac
// and ip are the sweeping interface's addresses in net.HardwareAddr.String
// and net.IP.String form, the forms the ARP parser gives SrcMAC and SrcIP.
type ownProbes struct {
	sensor.Parser
	mac, ip string
}

// Parse clears WantedIP on the requests sent from the sweeping interface (its
// MAC and its IP as the ARP sender, in a frame from that same MAC); the event
// itself, and every other frame, is kept as the ARP parser gives it. A frame
// from another MAC is somebody writing the sensor's addresses inside the ARP
// message, and taking it for a probe would hide that scan.
func (p ownProbes) Parse(f sensor.Frame) (*model.Event, bool) {
	ev, ok := p.Parser.Parse(f)
	if ok && ev != nil && ev.SrcMAC == p.mac && ev.SrcIP == p.ip && ev.WantedIP != "" && frameSource(f) == p.mac {
		c := *ev
		c.WantedIP = ""
		return &c, true
	}
	return ev, ok
}

// frameSource is the source MAC of an Ethernet frame, "" when it is too short.
func frameSource(f sensor.Frame) string {
	if len(f.Data) < 12 {
		return ""
	}
	return net.HardwareAddr(f.Data[6:12]).String()
}

// markOwnProbes returns a copy of parsers with the ARP parser wrapped in
// ownProbes for mac and ip; the other parsers are kept as they are.
func markOwnProbes(parsers []sensor.Parser, mac, ip string) []sensor.Parser {
	out := make([]sensor.Parser, len(parsers))
	for i, p := range parsers {
		if p.Protocol() == model.ProtoARP {
			p = ownProbes{p, mac, ip}
		}
		out[i] = p
	}
	return out
}

// protoBreakdown renders the per-protocol event counts as a stable, sorted
// one-line summary, e.g. "arp:3 dhcp:1 mdns:2" — a quick view of what is chatty
// on the segment. Returns "" when nothing was observed.
func protoBreakdown(m map[model.Protocol]uint64) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for p := range m {
		keys = append(keys, string(p))
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s:%d", k, m[model.Protocol(k)])
	}
	return strings.Join(parts, " ")
}

// cancelOnAuditFailure cancels the capture when the audit log fails, so the
// passive loop and an active sweep stop without a trail. It returns when the
// log fails or ctx is done (run's deferred cancel always ends ctx, so it
// cannot outlive run).
func cancelOnAuditFailure(ctx context.Context, audit *sensor.AuditLog, cancel context.CancelFunc) {
	select {
	case <-audit.Failed():
		cancel()
	case <-ctx.Done():
	}
}

// newAuditLog is the audit-log constructor run uses; tests replace it to
// inject a log whose writes fail.
var newAuditLog = sensor.NewAuditLog

// openStore is the store constructor run uses; tests replace it to inject a
// store whose reads fail.
var openStore = buildStore

func buildStore(dbPath string) (store.Store, error) {
	if dbPath == "" {
		return store.NewMemory(), nil
	}
	// The database holds the inventory: create it owner-only, like the audit
	// log (SQLite gives its journal the database file's mode). An existing
	// file keeps its mode; ":memory:" and "file:" URIs are not paths.
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if f, err := os.OpenFile(dbPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			f.Close()
		}
	}
	sq, err := store.OpenSQLite(dbPath)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "silmap: persisting inventory to %s\n", dbPath)
	return sq, nil
}

// stdStream reports whether the -o path names one of the process's open
// descriptors on a Unix system (/dev/stdout, /dev/stderr, /dev/fd/N,
// /proc/self/fd/N), and which.
func stdStream(goos, p string) (fd int, ok bool) {
	if goos == "windows" {
		return 0, false
	}
	switch p = path.Clean(p); p {
	case "/dev/stdout":
		return 1, true
	case "/dev/stderr":
		return 2, true
	}
	for _, dir := range []string{"/dev/fd/", "/proc/self/fd/", "/proc/thread-self/fd/"} {
		if n, found := strings.CutPrefix(p, dir); found {
			u, err := strconv.ParseUint(n, 10, 31)
			return int(u), err == nil
		}
	}
	return 0, false
}

// outStream is stdStream for a -o path as given, which may be relative.
func outStream(p string) (fd int, ok bool) {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return stdStream(runtime.GOOS, p)
}

// outDirect reports whether the -o path is written to directly: an existing
// non-regular file (a device such as /dev/null, a FIFO), which replacing by
// rename would swap for a regular file, or an open descriptor (stdStream),
// whatever it is redirected to. A directory is an error, and so is a descriptor
// that cannot be resolved. Any other path is
// resolved through symlinks, so a link to a regular file still takes the
// atomic path.
func outDirect(path string) (bool, error) {
	_, stream := outStream(path)
	fi, err := os.Stat(path)
	if err != nil && stream {
		return false, fmt.Errorf("-o %s cannot be written: %w", path, err)
	}
	if err != nil {
		return false, nil // absent (or unreadable): the atomic path reports it
	}
	if fi.IsDir() {
		return false, fmt.Errorf("-o %s is a directory", path)
	}
	return stream || !fi.Mode().IsRegular(), nil
}

// checkOutWritable verifies a report can be written to path ("" means
// stdout) before the capture: a directory is refused, and for a regular or
// new file a temporary file is created and removed next to it. A device or
// FIFO is not probed (opening a FIFO for writing blocks until a reader comes).
func checkOutWritable(path string) error {
	if path == "" {
		return nil
	}
	if direct, err := outDirect(path); err != nil || direct {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".silmap-report-*")
	if err != nil {
		return fmt.Errorf("cannot write the report next to %s: %w", path, err)
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// errWriter remembers the first write error, since the renderers do not all
// check every write: a full disk must fail the run, not leave a truncated
// report behind an exit status of 0.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}

// emit writes the inventory in the requested format, to a file or stdout. A
// file is written owner-only (it is a sensitive inventory) to a temporary file
// in the same directory and renamed into place only once complete, so a failed
// run never leaves a truncated report, and an existing symlink at the path is
// replaced rather than followed.
func emit(o options, meta report.Meta, hosts []model.Host, queriers map[string][]string, wantedIPs []string, requests []store.ARPRequest, facts []store.NetFact, conflicts []store.IPConflict, truncated map[string]int, removed map[string]uint64) error {
	inv := report.BuildInventory(hosts, queriers, wantedIPs, facts, conflicts, truncated)
	inv.ApplyARPSweeps(requests, o.sweepIPs, o.sweepWindow)
	inv.Meta = &meta
	// The ROE filter's removal counts (this run's capture plus the report
	// filter over the store): numbers only.
	for k, n := range removed {
		if n == 0 {
			continue
		}
		if inv.OutOfScope == nil {
			inv.OutOfScope = map[string]int{}
		}
		inv.OutOfScope[k] = int(min(n, math.MaxInt32))
	}
	if o.outFile == "" {
		ew := &errWriter{w: os.Stdout}
		if err := renderReport(ew, o.format, inv, hosts, o.summary); err != nil {
			return err
		}
		return ew.err
	}
	direct, err := outDirect(o.outFile)
	if err != nil {
		return err
	}
	if direct {
		// An open descriptor is written to as it is: opening its path again
		// would start at the top of a redirected file (or truncate it), losing
		// what ">>" or an earlier command left there.
		var f *os.File
		switch fd, stream := outStream(o.outFile); {
		case !stream:
			if f, err = os.OpenFile(o.outFile, os.O_WRONLY, 0); err != nil {
				return err
			}
		case fd == 1:
			f = os.Stdout
		case fd == 2:
			f = os.Stderr
		default:
			f = os.NewFile(uintptr(fd), o.outFile)
		}
		ew := &errWriter{w: f}
		err = renderReport(ew, o.format, inv, hosts, o.summary)
		if err == nil {
			err = ew.err
		}
		if f != os.Stdout && f != os.Stderr {
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			return fmt.Errorf("writing report %s: %w", o.outFile, err)
		}
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(o.outFile), ".silmap-report-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	bw := bufio.NewWriter(f)
	ew := &errWriter{w: bw}
	err = renderReport(ew, o.format, inv, hosts, o.summary)
	if err == nil {
		err = ew.err
	}
	if err == nil {
		err = bw.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("writing report %s: %w", o.outFile, err)
	}
	// The report is complete: if only the rename fails (Windows: the target
	// is open in another program or read-only), keep it and say where.
	if err := os.Rename(tmp, o.outFile); err != nil {
		return fmt.Errorf("report complete but not moved to %s (kept at %s): %w", o.outFile, tmp, err)
	}
	return nil
}

// loadOUIFile loads the IEEE OUI listing named by -oui into the vendor lookup
// and reports what it took. Any failure names the file. Without a capture
// source (a database re-export) the table is loaded, to validate the file, but
// no host is labelled from it, and the report says so. It returns the hex
// SHA-256 of the bytes loaded, for the audit log.
func loadOUIFile(path string, capturing bool) (sum string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("-oui: %w", err)
	}
	defer f.Close()
	// Hash what the loader reads, not a second read of a file that may have
	// changed. LoadOUI only succeeds after reading up to the end of the file.
	h := sha256.New()
	n, skipped, err := fingerprint.LoadOUI(io.TeeReader(f, h))
	if err != nil {
		return "", fmt.Errorf("-oui %s: %w", path, err)
	}
	fmt.Fprintf(os.Stderr, "silmap: loaded %d OUI vendor entries from %s (%d rows skipped)\n", n, path, skipped)
	if !capturing {
		fmt.Fprintln(os.Stderr, "silmap: -oui has no effect without -pcap or -live (vendors are set at capture time)")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
