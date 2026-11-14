// Command silmap is a passive internal-network inventory sensor for
// authorized red-team engagements. It listens on authorized interfaces (or
// replays a capture file), correlates broadcast/announcement traffic into a
// host graph, and never transmits. A valid, unexpired ROE is required.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"

	"silmap/internal/core"
	"silmap/internal/report"
	"silmap/internal/roe"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
	"silmap/internal/store"
)

func main() {
	roePath := flag.String("roe", "configs/roe.json", "path to the Rules of Engagement file")
	outDir := flag.String("out", ".", "output directory for the store and audit log")
	live := flag.String("live", "", "interface to capture live (linux + cgo build only)")
	pcapPath := flag.String("pcap", "", "pcap file to analyze offline")
	iface := flag.String("iface", "eth0", "interface label for offline frames (must match an ROE interface)")
	asJSON := flag.Bool("json", false, "emit the inventory as JSON")
	dbPath := flag.String("db", "", "SQLite file to persist the inventory (default: in-memory)")
	summary := flag.Bool("summary", false, "print a grouped targets summary after the inventory")
	flag.Parse()

	if err := run(*roePath, *outDir, *live, *pcapPath, *iface, *asJSON, *dbPath, *summary); err != nil {
		fmt.Fprintln(os.Stderr, "silmap:", err)
		os.Exit(1)
	}
}

func run(roePath, outDir, live, pcapPath, iface string, asJSON bool, dbPath string, summary bool) error {
	r, err := roe.Load(roePath)
	if err != nil {
		return err
	}
	fmt.Printf("silmap: engagement %q, operator %q, up to %d min on %v\n",
		r.Engagement, r.Operator, r.MaxCaptureMinutes, r.Interfaces)

	src, err := buildSource(live, pcapPath, iface)
	if err != nil {
		return err
	}

	audit, err := sensor.NewAuditLog(filepath.Join(outDir, "silmap-audit.jsonl"))
	if err != nil {
		return err
	}
	defer audit.Close()

	var st store.Store
	if dbPath != "" {
		sq, err := store.OpenSQLite(dbPath)
		if err != nil {
			return err
		}
		fmt.Printf("silmap: persisting inventory to %s\n", dbPath)
		st = sq
	} else {
		st = store.NewMemory()
	}
	defer st.Close()

	s := sensor.New(r, src, audit,
		protocols.ARP{},
		protocols.MDNS{},
		protocols.LLMNR{},
		protocols.NBTNS{},
		protocols.DHCP{},
		protocols.Browser{},
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	corr := core.New(st)
	errc := make(chan error, 1)
	go func() { errc <- corr.Consume(s.Events()) }()

	if err := s.Run(ctx); err != nil {
		return err
	}
	if err := <-errc; err != nil {
		return err
	}

	hosts := st.Hosts()
	if asJSON {
		return report.JSON(os.Stdout, hosts)
	}
	report.Text(os.Stdout, hosts)
	if summary {
		report.Summary(os.Stdout, hosts)
	}
	return nil
}

// buildSource selects the capture backend: live (linux+cgo), an offline pcap
// file, or the stub when neither is requested.
func buildSource(live, pcapPath, iface string) (sensor.PacketSource, error) {
	switch {
	case live != "":
		ls, err := sensor.NewLiveSource(live, sensor.DefaultBPF, sensor.DefaultSnaplen)
		if err != nil {
			return nil, err
		}
		fmt.Printf("silmap: live capture on %s (filter: %s)\n", live, sensor.DefaultBPF)
		return ls, nil
	case pcapPath != "":
		fmt.Printf("silmap: offline analysis of %s (iface label %q)\n", pcapPath, iface)
		return sensor.NewPcapFileSource(pcapPath, iface), nil
	default:
		fmt.Println("silmap: no source selected (stub); use -live <iface> or -pcap <file>")
		return sensor.NewStubSource(), nil
	}
}
