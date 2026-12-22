package main

import (
	"database/sql"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"silmap/internal/report"
)

// whoHas is one ARP request of a synthetic capture.
type whoHas struct {
	at       time.Duration // since the start of the capture
	from     byte          // 10.0.0.<from>, MAC 02:00:00:00:00:<from>
	toSubnet byte          // 10.0.<toSubnet>.<to>
	to       byte
}

func writeWhoHasPcap(t *testing.T, reqs []whoHas) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "arp.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, r := range reqs {
		mac := net.HardwareAddr{2, 0, 0, 0, 0, r.from}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{},
			&layers.Ethernet{SrcMAC: mac, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeARP},
			&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
				Operation: layers.ARPRequest, SourceHwAddress: mac, SourceProtAddress: []byte{10, 0, 0, r.from},
				DstHwAddress: make([]byte, 6), DstProtAddress: []byte{10, 0, r.toSubnet, r.to}}); err != nil {
			t.Fatal(err)
		}
		b := buf.Bytes()
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: start.Add(r.at), CaptureLength: len(b), Length: len(b)}, b); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

type sweepReport struct {
	Silent []string          `json:"silent_hosts"`
	Sweeps []report.ARPSweep `json:"suspected_arp_sweeps"`
}

func runSweepReport(t *testing.T, o options) sweepReport {
	t.Helper()
	o.roePath, o.iface, o.format = writeROE(t), "eth0", "json"
	o.outDir, o.outFile = t.TempDir(), filepath.Join(t.TempDir(), "out.json")
	captureStderr(t, func() {
		if err := run(o); err != nil {
			t.Fatalf("run: %v", err)
		}
	})
	b, err := os.ReadFile(o.outFile)
	if err != nil {
		t.Fatal(err)
	}
	var rep sweepReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// TestRunARPSweep replays a scanner (.200) asking for 60 addresses in 3 s, a
// gateway (.1) asking for 40 over 40 minutes and a station (.50) asking for
// one address, through the whole program, in memory and on SQLite. Only the
// scanner is reported, and only the addresses nobody else wanted leave the
// silent hosts. An out-of-scope target never reaches the report.
func TestRunARPSweep(t *testing.T) {
	var reqs []whoHas
	for i := 0; i < 60; i++ {
		reqs = append(reqs, whoHas{at: time.Duration(i) * 50 * time.Millisecond, from: 200, to: byte(100 + i)})
	}
	reqs = append(reqs, whoHas{at: 4 * time.Second, from: 50, to: 110},
		whoHas{at: 5 * time.Second, from: 200, toSubnet: 9, to: 9}) // outside 10.0.0.0/24
	for i := 0; i < 40; i++ {
		reqs = append(reqs, whoHas{at: time.Duration(i) * time.Minute, from: 1, to: byte(2 + i)})
	}
	pcap := writeWhoHasPcap(t, reqs)
	db := filepath.Join(t.TempDir(), "inv.db")
	base := options{sweepIPs: report.DefaultSweepTargets, sweepWindow: report.DefaultSweepWindow}

	check := func(t *testing.T, rep sweepReport) {
		t.Helper()
		if len(rep.Sweeps) != 1 {
			t.Fatalf("sweeps = %+v, want the scanner alone", rep.Sweeps)
		}
		s := rep.Sweeps[0]
		if s.IP != "10.0.0.200" || s.Targets != 60 || s.FirstTarget != "10.0.0.100" || s.LastTarget != "10.0.0.159" ||
			s.LastSeen.Sub(s.FirstSeen) != 59*50*time.Millisecond || len(s.OnlyRequestedBySweep) != 59 {
			t.Errorf("sweep = %+v", s)
		}
		silent := strings.Join(rep.Silent, " ") + " "
		// The gateway's 40 targets and the one the station wanted too.
		if len(rep.Silent) != 41 || !strings.Contains(silent, "10.0.0.110 ") || strings.Contains(silent, "10.0.0.111 ") {
			t.Errorf("%d silent hosts: %s", len(rep.Silent), silent)
		}
	}
	t.Run("memory", func(t *testing.T) {
		o := base
		o.pcapPath = pcap
		check(t, runSweepReport(t, o))
	})
	t.Run("sqlite and re-export", func(t *testing.T) {
		o := base
		o.pcapPath, o.dbPath = pcap, db
		check(t, runSweepReport(t, o))
		o.pcapPath = ""
		check(t, runSweepReport(t, o))
	})
	t.Run("off", func(t *testing.T) {
		if rep := runSweepReport(t, options{pcapPath: pcap}); len(rep.Sweeps) != 0 || len(rep.Silent) != 100 {
			t.Errorf("off: %d sweeps, %d silent hosts, want 0 and 100", len(rep.Sweeps), len(rep.Silent))
		}
	})
	// Off, the report has no trace of the requests, not even in the counters of
	// what the cap refused or the ROE filter removed.
	t.Run("off, narrower ROE", func(t *testing.T) {
		o := options{dbPath: db, roePath: filepath.Join(t.TempDir(), "roe.json"), iface: "eth0", format: "json",
			outDir: t.TempDir(), outFile: filepath.Join(t.TempDir(), "out.json")}
		b, err := os.ReadFile(writeROE(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(o.roePath, []byte(strings.Replace(string(b), "10.0.0.0/24", "10.0.0.0/26", 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		sq, err := sql.Open("sqlite", db)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sq.Exec(`INSERT INTO truncated(key, n) VALUES('arp-requests', 5), ('names', 5)`); err != nil {
			t.Fatal(err)
		}
		if err := sq.Close(); err != nil {
			t.Fatal(err)
		}
		captureStderr(t, func() {
			if err := run(o); err != nil {
				t.Fatalf("run: %v", err)
			}
		})
		out, err := os.ReadFile(o.outFile)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), `"names"`) || !strings.Contains(string(out), "wanted-ip") || strings.Contains(string(out), "arp-request") {
			t.Errorf("report:\n%s", out)
		}
	})
	t.Run("threshold above the scan", func(t *testing.T) {
		if rep := runSweepReport(t, options{pcapPath: pcap, sweepIPs: 61, sweepWindow: time.Minute}); len(rep.Sweeps) != 0 {
			t.Errorf("sweeps = %+v", rep.Sweeps)
		}
	})
	t.Run("bad values", func(t *testing.T) {
		for _, o := range []options{{sweepIPs: -1, sweepWindow: time.Second}, {sweepIPs: 5}, {sweepIPs: 5, sweepWindow: -time.Second}} {
			o.pcapPath, o.roePath, o.iface, o.format, o.outDir = pcap, writeROE(t), "eth0", "json", t.TempDir()
			if err := run(o); err == nil || !strings.Contains(err.Error(), "-arp-sweep-") {
				t.Errorf("%d/%v: err = %v", o.sweepIPs, o.sweepWindow, err)
			}
		}
	})
}
