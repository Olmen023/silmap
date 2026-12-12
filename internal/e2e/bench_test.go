package e2e

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"silmap/internal/core"
	"silmap/internal/demo"
	"silmap/internal/roe"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
	"silmap/internal/store"
)

// benchFrames is the size of the synthetic capture each pipeline benchmark
// replays: the demo frames, cycled and rewritten onto benchHosts distinct
// hosts.
const benchFrames = 20_000

// benchHosts are the numbers of distinct (MAC, IP) sources simulated.
var benchHosts = []int{10, 1_000, 10_000}

// benchStores opens a fresh store for one pipeline run. Every iteration gets
// its own SQLite file so it never measures appends to a previous run's data.
var benchStores = []struct {
	name string
	open func(b *testing.B, dir string, iter int) store.Store
}{
	{"memory", func(*testing.B, string, int) store.Store { return store.NewMemory() }},
	{"sqlite", func(b *testing.B, dir string, iter int) store.Store {
		st, err := store.OpenSQLite(filepath.Join(dir, fmt.Sprintf("bench-%d.db", iter)))
		if err != nil {
			b.Fatal(err)
		}
		return st
	}},
}

// BenchmarkPipeline replays a large synthetic capture through the same path
// cmd/silmap uses for -pcap: PcapFileSource -> sensor (ROE scope guard, every
// parser) -> correlator -> store, for the Memory and the SQLite store.
//
//	BenchmarkPipeline/hosts=<n>/<store>
//
// The capture is generated in b.TempDir() before the timer starts and is not
// part of the measurement. It reports frames/s; each iteration takes seconds,
// so it is skipped under -short.
func BenchmarkPipeline(b *testing.B) {
	if testing.Short() {
		b.Skip("pipeline benchmark replays 200,000 frames per iteration; skipped with -short")
	}
	r := benchROE(b)
	for _, hosts := range benchHosts {
		b.Run(fmt.Sprintf("hosts=%d", hosts), func(b *testing.B) {
			pcap, size := writeSyntheticCapture(b, hosts, benchFrames)
			for _, sk := range benchStores {
				b.Run(sk.name, func(b *testing.B) {
					dir := b.TempDir()
					b.ReportAllocs()
					b.SetBytes(size)
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						st := sk.open(b, dir, i)
						stats := runPipeline(b, r, pcap, st, dir, i)
						b.StopTimer()
						if stats.Frames != benchFrames {
							b.Fatalf("sensor read %d frames, want %d", stats.Frames, benchFrames)
						}
						if i == 0 {
							b.ReportMetric(float64(len(st.Hosts())), "hosts")
							b.ReportMetric(float64(stats.Events)/benchFrames, "events/frame")
							if err := st.ReadErr(); err != nil {
								b.Fatal(err)
							}
						}
						if err := st.Close(); err != nil {
							b.Fatal(err)
						}
						b.StartTimer()
					}
					b.ReportMetric(float64(benchFrames)*float64(b.N)/b.Elapsed().Seconds(), "frames/s")
				})
			}
		})
	}
}

// runPipeline wires one offline capture exactly as cmd/silmap does and returns
// the sensor counters once the correlator has drained every event.
func runPipeline(b *testing.B, r *roe.ROE, pcap string, st store.Store, dir string, iter int) sensor.Stats {
	b.Helper()
	audit, err := sensor.NewAuditLog(filepath.Join(dir, fmt.Sprintf("audit-%d.jsonl", iter)))
	if err != nil {
		b.Fatal(err)
	}
	defer audit.Close()

	src := sensor.NewPcapFileSource(pcap, "eth0")
	s := sensor.New(r, src, audit,
		protocols.ARP{}, protocols.MDNS{}, protocols.LLMNR{},
		protocols.NBTNS{}, protocols.DHCP{}, protocols.Browser{}, protocols.SSDP{},
		protocols.WSD{}, protocols.LLDP{}, protocols.CDP{}, protocols.HSRP{}, protocols.VRRP{},
		protocols.STP{}, protocols.OSPF{}, protocols.EIGRP{}, protocols.MNDP{}, protocols.RIP{},
		protocols.DTP{}, protocols.VTP{},
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- s.Run(ctx) }()
	cerr := core.New(st).Consume(s.Events())
	cancel() // on a Consume error, unblock a sensor still sending events
	if err := <-runErr; err != nil {
		b.Fatal(err)
	}
	if cerr != nil {
		b.Fatal(cerr)
	}
	if err := src.Close(); err != nil {
		b.Fatal(err)
	}
	if err := st.ReadErr(); err != nil {
		b.Fatal(err)
	}
	return s.Stats()
}

// benchROE is a synthetic ROE authorizing eth0 and all of 10.0.0.0/8: the
// demo's own 10.0.0.0/24 and 10.0.1.0/24 and the 10.100.0.0/16 block the
// synthetic hosts are numbered from.
func benchROE(b *testing.B) *roe.ROE {
	b.Helper()
	p := filepath.Join(b.TempDir(), "roe.json")
	const content = `{"engagement":"BENCH","operator":"bench","interfaces":["eth0"],` +
		`"in_scope_cidrs":["10.0.0.0/8"],"max_capture_minutes":60,` +
		`"expires_at":"2099-12-31T23:59:59Z"}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		b.Fatal(err)
	}
	r, err := roe.Load(p)
	if err != nil {
		b.Fatal(err)
	}
	return r
}

// writeSyntheticCapture writes a pcap of n frames to b.TempDir(): frame k is
// the demo frame k mod len(demo.Frames()) sent by host k mod hosts, so every
// host stays one consistent (MAC, IP) pair across its frames. It returns the
// file path and its size in bytes.
func writeSyntheticCapture(b *testing.B, hosts, n int) (string, int64) {
	b.Helper()
	templates := demo.Frames()
	path := filepath.Join(b.TempDir(), fmt.Sprintf("synthetic-%d.pcap", hosts))
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	bw := bufio.NewWriterSize(f, 1<<20)
	w := pcapgo.NewWriter(bw)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		b.Fatal(err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	buf := make([]byte, 0, 2048)
	for k := 0; k < n; k++ {
		buf = append(buf[:0], templates[k%len(templates)]...)
		rewriteSource(buf, k%hosts)
		ci := gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(k) * time.Millisecond), CaptureLength: len(buf), Length: len(buf)}
		if err := w.WritePacket(ci, buf); err != nil {
			b.Fatal(err)
		}
	}
	if err := bw.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		b.Fatal(err)
	}
	return path, fi.Size()
}

// rewriteSource rewrites frame in place so it comes from synthetic host h:
// source MAC 02:00:00:hh:hh:hh (locally administered, never a real vendor) and,
// for IPv4 and ARP, source IP 10.100.0.0 + h + 1 (private, inside the bench
// ROE). The IPv4 header checksum is recomputed and an IPv4/UDP checksum is
// cleared (0 = "no checksum", valid for UDP over IPv4); OSPF/EIGRP/VRRP
// checksums do not cover the IP header. Addresses inside payloads (an ARP
// target, an LLDP/CDP management IP, DHCP yiaddr) are left as they are.
func rewriteSource(frame []byte, h int) {
	if len(frame) < 14 {
		return
	}
	id := uint32(h + 1)
	mac := [6]byte{0x02, 0x00, 0x00, byte(id >> 16), byte(id >> 8), byte(id)}
	ip := [4]byte{10, 100 + byte(id>>16), byte(id >> 8), byte(id)} // inside 10/8 up to ~10M hosts
	copy(frame[6:12], mac[:])

	switch binary.BigEndian.Uint16(frame[12:14]) {
	case 0x0806: // ARP: sender hardware/protocol address
		if len(frame) >= 14+18 {
			copy(frame[14+8:14+14], mac[:])
			copy(frame[14+14:14+18], ip[:])
		}
	case 0x0800: // IPv4
		if len(frame) < 14+20 {
			return
		}
		ihl := int(frame[14]&0x0f) * 4
		if ihl < 20 || len(frame) < 14+ihl {
			return
		}
		hdr := frame[14 : 14+ihl]
		copy(hdr[12:16], ip[:])
		hdr[10], hdr[11] = 0, 0
		binary.BigEndian.PutUint16(hdr[10:12], ipChecksum(hdr))
		if hdr[9] == 17 && len(frame) >= 14+ihl+8 { // UDP
			frame[14+ihl+6], frame[14+ihl+7] = 0, 0
		}
	}
}

// ipChecksum is the RFC 791 header checksum of hdr (checksum field zeroed).
func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
