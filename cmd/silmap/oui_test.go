package main

import (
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

	"silmap/internal/fingerprint"
)

const ouiSamplePath = "../../internal/fingerprint/testdata/oui_sample.csv"

// writeARPPcap writes a one-frame capture: an ARP reply from 10.0.0.5 sent
// from the given MAC.
func writeARPPcap(t *testing.T, mac string) string {
	t.Helper()
	srcMAC, err := net.ParseMAC(mac)
	if err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(srcMAC), SourceProtAddress: net.IP{10, 0, 0, 5}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 1}.To4()}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cap.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frame := buf.Bytes()
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
		t.Fatal(err)
	}
	return path
}

// vendorFromRun replays a one-host capture through run() with the given -oui
// value and returns the host's vendor in the JSON report and stderr.
func vendorFromRun(t *testing.T, mac, ouiPath string) (vendor, stderr string) {
	t.Helper()
	t.Cleanup(fingerprint.ResetOUI)
	out := filepath.Join(t.TempDir(), "out.json")
	stderr = captureStderr(t, func() {
		if err := run(options{roePath: writeROE(t), pcapPath: writeARPPcap(t, mac), iface: "eth0",
			format: "json", outFile: out, outDir: t.TempDir(), ouiPath: ouiPath}); err != nil {
			t.Fatalf("run: %v", err)
		}
	})
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Hosts []struct {
			Vendor string `json:"vendor"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(b, &rep); err != nil || len(rep.Hosts) != 1 {
		t.Fatalf("report: %v, %d hosts\n%s", err, len(rep.Hosts), b)
	}
	return rep.Hosts[0].Vendor, stderr
}

// TestRunOUIFile: a valid -oui file names the vendor of a host whose OUI is
// not curated, and says so on stderr; without the flag the vendor stays empty.
func TestRunOUIFile(t *testing.T) {
	const mac = "a0:b2:c3:d4:e5:05"
	if v, _ := vendorFromRun(t, mac, ""); v != "" {
		t.Fatalf("without -oui vendor = %q, want empty", v)
	}
	v, stderr := vendorFromRun(t, mac, ouiSamplePath)
	if v != "Example Micro Devices SA" {
		t.Errorf("vendor with -oui = %q", v)
	}
	if want := "silmap: loaded 6 OUI vendor entries from " + ouiSamplePath + " (11 rows skipped)"; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr, want)
	}
}

// TestRunOUIFileErrors: an unreadable or non-CSV -oui file stops run() with an
// error that names the file, before anything is captured or audited.
func TestRunOUIFileErrors(t *testing.T) {
	notCSV := filepath.Join(t.TempDir(), "not-oui.txt")
	if err := os.WriteFile(notCSV, []byte("just some text\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing.csv")
	for _, p := range []string{missing, notCSV} {
		t.Run(filepath.Base(p), func(t *testing.T) {
			t.Cleanup(fingerprint.ResetOUI)
			outDir := t.TempDir()
			err := run(options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0",
				format: "json", outDir: outDir, ouiPath: p})
			if err == nil || !strings.Contains(err.Error(), p) {
				t.Fatalf("err = %v, want it to name %s", err, p)
			}
			if _, serr := os.Stat(filepath.Join(outDir, auditLogName)); serr == nil {
				t.Error("the audit log was created before the -oui file was checked")
			}
		})
	}
}

// TestPathClashOUI: -o must not overwrite the -oui file.
func TestPathClashOUI(t *testing.T) {
	p := filepath.Join(t.TempDir(), "oui.csv")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := checkPathClash(options{roePath: "roe.json", outDir: t.TempDir(), outFile: p, ouiPath: p})
	if err == nil || !strings.Contains(err.Error(), "-oui") {
		t.Fatalf("err = %v, want a -o/-oui clash", err)
	}
}

// TestRunOUIWarnings: -oui is accepted but has no effect with
// -active-dry-run or with a database-only run, and silmap says so.
func TestRunOUIWarnings(t *testing.T) {
	t.Cleanup(fingerprint.ResetOUI)
	t.Run("dry run", func(t *testing.T) {
		stderr := captureStderr(t, func() {
			captureStdout(t, func() {
				if err := run(options{roePath: writeROE(t), iface: "eth0", format: "json", outDir: t.TempDir(),
					activeARP: true, activeDryRun: true, ouiPath: ouiSamplePath}); err != nil {
					t.Fatalf("run: %v", err)
				}
			})
		})
		if want := "silmap: -oui has no effect with -active-dry-run"; !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})
	t.Run("db only", func(t *testing.T) {
		db := filepath.Join(t.TempDir(), "inv.db")
		out := filepath.Join(t.TempDir(), "out.json")
		captureStderr(t, func() {
			if err := run(options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
				outFile: out, outDir: t.TempDir(), dbPath: db}); err != nil {
				t.Fatalf("fill: %v", err)
			}
		})
		stderr := captureStderr(t, func() {
			if err := run(options{roePath: writeROE(t), iface: "eth0", format: "json", outFile: out,
				outDir: t.TempDir(), dbPath: db, ouiPath: ouiSamplePath}); err != nil {
				t.Fatalf("re-export: %v", err)
			}
		})
		if want := "silmap: -oui has no effect without -pcap or -live (vendors are set at capture time)"; !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})
}
