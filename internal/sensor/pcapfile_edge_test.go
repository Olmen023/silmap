package sensor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Synthetic pcap building blocks. A capture file handed to -pcap is untrusted
// input, so these tests forge headers byte by byte to pin how
// PcapFileSource reacts to every malformed or unusual shape.

const (
	magicMicro   = 0xa1b2c3d4
	magicNano    = 0xa1b23c4d
	magicPcapng  = 0x0a0d0d0a
	linkEthernet = 1
	linkRaw      = 101
	linkSLL      = 113
)

// globalHeader returns a 24-byte pcap file header written in order (the magic
// is written in the same order, so big-endian files carry swapped bytes).
func globalHeader(order binary.ByteOrder, magic, snaplen, linktype uint32) []byte {
	b := make([]byte, 24)
	order.PutUint32(b[0:4], magic)
	order.PutUint16(b[4:6], 2) // version 2.4
	order.PutUint16(b[6:8], 4)
	// thiszone and sigfigs stay zero.
	order.PutUint32(b[16:20], snaplen)
	order.PutUint32(b[20:24], linktype)
	return b
}

// pcapRecord returns a 16-byte record header followed by body. incl and orig
// are written verbatim so they can disagree with len(body).
func pcapRecord(order binary.ByteOrder, sec, frac, incl, orig uint32, body []byte) []byte {
	b := make([]byte, 16, 16+len(body))
	order.PutUint32(b[0:4], sec)
	order.PutUint32(b[4:8], frac)
	order.PutUint32(b[8:12], incl)
	order.PutUint32(b[12:16], orig)
	return append(b, body...)
}

// ethFrame is a minimal 14-byte Ethernet header with a recognisable pattern.
func ethFrame(seed byte) []byte {
	f := make([]byte, 14)
	for i := range f {
		f[i] = seed + byte(i)
	}
	return f
}

func goodRecord(seed byte) []byte {
	return pcapRecord(binary.LittleEndian, 1700000000, 0, 14, 14, ethFrame(seed))
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

var le = binary.LittleEndian

// replayAll drains a PcapFileSource with a deadline: a hang fails the test
// instead of blocking the suite. A panic in the replay goroutine crashes the
// test binary, so simply finishing proves there was none.
func replayAll(t *testing.T, path string) ([]Frame, error) {
	t.Helper()
	src := NewPcapFileSource(path, "eth0")
	var frames []Frame
	done := make(chan struct{})
	go func() {
		defer close(done)
		for fr := range src.Frames() {
			frames = append(frames, fr)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		src.Close()
		t.Fatal("replay did not finish within 5s (hang)")
	}
	return frames, src.Close()
}

func TestPcapFileSourceEdgeCases(t *testing.T) {
	ts := time.Unix(1700000000, 0).UTC()

	cases := []struct {
		name string
		// data is written to a fresh file; path overrides it when set.
		data []byte
		path func(dir string) string

		wantFrames int
		wantErr    bool
		errIs      error  // optional errors.Is target
		errHas     string // optional substring of the error
		// maxAlloc bounds the bytes allocated during the replay (0 = unchecked).
		maxAlloc uint64
		check    func(t *testing.T, frames []Frame)
	}{
		{
			name: "empty file", data: []byte{},
			wantErr: true, errIs: io.EOF,
		},
		{
			name: "global header only", data: globalHeader(le, magicMicro, 65535, linkEthernet),
		},
		{
			name:       "header snaplen 0",
			data:       join(globalHeader(le, magicMicro, 0, linkEthernet), goodRecord(0x10)),
			wantFrames: 1,
		},
		{
			name: "global header of one byte", data: []byte{0xd4},
			wantErr: true, errIs: io.EOF,
		},
		{
			name: "global header truncated", data: globalHeader(le, magicMicro, 65535, linkEthernet)[:10],
			wantErr: true, errIs: io.ErrUnexpectedEOF,
		},
		{
			name: "record header truncated after a good record",
			data: join(globalHeader(le, magicMicro, 65535, linkEthernet), goodRecord(0x10),
				goodRecord(0x20)[:8]),
			wantFrames: 1, wantErr: true, errIs: io.ErrUnexpectedEOF,
			check: func(t *testing.T, fr []Frame) {
				if !bytes.Equal(fr[0].Data, ethFrame(0x10)) {
					t.Errorf("first frame corrupted: % x", fr[0].Data)
				}
			},
		},
		{
			// pcapgo reports a body with no bytes at all as a plain io.EOF.
			name: "cut right after a record header",
			data: join(globalHeader(le, magicMicro, 65535, linkEthernet), goodRecord(0x10),
				goodRecord(0x20)[:16]),
			wantFrames: 1, wantErr: true, errIs: io.ErrUnexpectedEOF,
		},
		{
			name: "record body shorter than incl_len",
			data: join(globalHeader(le, magicMicro, 65535, linkEthernet), goodRecord(0x10),
				pcapRecord(le, 1700000001, 0, 60, 60, make([]byte, 20))),
			wantFrames: 1, wantErr: true, errIs: io.ErrUnexpectedEOF,
			check: func(t *testing.T, fr []Frame) {
				if !bytes.Equal(fr[0].Data, ethFrame(0x10)) {
					t.Errorf("first frame corrupted: % x", fr[0].Data)
				}
			},
		},
		{
			// The file's own snaplen no longer licenses a 4 GiB allocation:
			// it is capped at libpcap's 256 KiB maximum.
			name: "incl_len 0xFFFFFFFF with forged snaplen 0xFFFFFFFF",
			data: join(globalHeader(le, magicMicro, 0xFFFFFFFF, linkEthernet),
				pcapRecord(le, 1700000000, 0, 0xFFFFFFFF, 0xFFFFFFFF, nil)),
			wantErr: true, maxAlloc: 64 << 20,
		},
		{
			name: "incl_len just above the 256 KiB cap with forged snaplen",
			data: join(globalHeader(le, magicMicro, 0xFFFFFFFF, linkEthernet),
				pcapRecord(le, 1700000000, 0, maxPcapSnaplen+1, maxPcapSnaplen+1, nil)),
			wantErr: true, errHas: "exceeds snap length",
		},
		{
			name: "incl_len greater than orig_len",
			data: join(globalHeader(le, magicMicro, 65535, linkEthernet), goodRecord(0x10),
				pcapRecord(le, 1700000001, 0, 20, 14, make([]byte, 20))),
			wantFrames: 1, wantErr: true, errHas: "exceeds original packet length",
		},
		{
			name: "incl_len greater than snaplen",
			data: join(globalHeader(le, magicMicro, 64, linkEthernet),
				pcapRecord(le, 1700000000, 0, 100, 100, make([]byte, 100))),
			wantFrames: 1, // the header's snaplen is not what bounds a record
		},
		{
			// Delivered as an empty frame; the Ethernet parsers see no layers.
			name: "zero-length frame",
			data: join(globalHeader(le, magicMicro, 65535, linkEthernet),
				pcapRecord(le, 1700000000, 0, 0, 0, nil), goodRecord(0x10)),
			wantFrames: 2,
			check: func(t *testing.T, fr []Frame) {
				if len(fr[0].Data) != 0 {
					t.Errorf("zero-length record delivered %d bytes", len(fr[0].Data))
				}
				if !bytes.Equal(fr[1].Data, ethFrame(0x10)) {
					t.Errorf("frame after the empty one corrupted: % x", fr[1].Data)
				}
			},
		},
		{
			name: "zero-length record at the end",
			data: join(globalHeader(le, magicMicro, 65535, linkEthernet),
				pcapRecord(le, 1700000000, 0, 0, 0, nil)),
			wantFrames: 1,
		},
		{
			name: "big-endian nanosecond magic",
			data: join(globalHeader(binary.BigEndian, magicNano, 65535, linkEthernet),
				pcapRecord(binary.BigEndian, 1700000000, 5, 14, 14, ethFrame(0x50))),
			wantFrames: 1,
			check: func(t *testing.T, fr []Frame) {
				if want := ts.Add(5); !fr[0].Time.Equal(want) {
					t.Errorf("Time = %v, want %v", fr[0].Time, want)
				}
			},
		},
		{
			// pcapng is not supported: rejected at the header with a clear error.
			name: "pcapng section header",
			data: join([]byte{0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a},
				make([]byte, 16)),
			wantErr: true, errHas: "pcapng files are not supported",
		},
		{
			name:    "LINKTYPE_RAW rejected",
			data:    join(globalHeader(le, magicMicro, 65535, linkRaw), goodRecord(0x10)),
			wantErr: true, errHas: "link type 101",
		},
		{
			name:    "Linux SLL rejected",
			data:    join(globalHeader(le, magicMicro, 65535, linkSLL), goodRecord(0x10)),
			wantErr: true, errHas: "link type 113: only Ethernet (1) is supported; capture on one Ethernet interface",
		},
		{
			// pcapgo keeps only 8 bits of the link type (257 reads as 1); the
			// full field is checked, so this is refused, not misread.
			name:    "link type 257 rejected",
			data:    join(globalHeader(le, magicMicro, 65535, 257), goodRecord(0x10)),
			wantErr: true, errHas: "link type 257",
		},
		{
			// tcpdump -i any with libpcap >= 1.10 writes LINUX_SLL2 (276),
			// which pcapgo would report as 20.
			name:    "Linux SLL2 rejected with its real number",
			data:    join(globalHeader(le, magicMicro, 65535, 276), goodRecord(0x10)),
			wantErr: true, errHas: "link type 276",
		},
		{
			// The FCS flag and length live in the upper bits; the frame is
			// still Ethernet.
			name:       "Ethernet with the FCS bits set accepted",
			data:       join(globalHeader(le, magicMicro, 65535, 0x24000001), goodRecord(0x10)),
			wantFrames: 1,
		},
		{
			// Frames are replayed in file order; no reordering, no rejection.
			name: "timestamps out of order",
			data: join(globalHeader(le, magicMicro, 65535, linkEthernet),
				pcapRecord(le, 1700000100, 0, 14, 14, ethFrame(0x10)),
				pcapRecord(le, 1700000000, 0, 14, 14, ethFrame(0x20))),
			wantFrames: 2,
			check: func(t *testing.T, fr []Frame) {
				if !fr[0].Time.After(fr[1].Time) {
					t.Errorf("order changed: %v then %v", fr[0].Time, fr[1].Time)
				}
			},
		},
		{
			name: "path is a directory",
			path: func(dir string) string {
				d := filepath.Join(dir, "adir.pcap")
				if err := os.Mkdir(d, 0o700); err != nil {
					panic(err) // t.TempDir is fresh; this cannot fail in practice
				}
				return d
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var path string
			if tc.path != nil {
				path = tc.path(dir)
			} else {
				path = filepath.Join(dir, "cap.pcap")
				if err := os.WriteFile(path, tc.data, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			var before runtime.MemStats
			if tc.maxAlloc > 0 {
				runtime.ReadMemStats(&before)
			}
			frames, err := replayAll(t, path)
			if tc.maxAlloc > 0 {
				var after runtime.MemStats
				runtime.ReadMemStats(&after)
				if d := after.TotalAlloc - before.TotalAlloc; d > tc.maxAlloc {
					t.Errorf("replay allocated %d bytes, want <= %d", d, tc.maxAlloc)
				}
			}

			if len(frames) != tc.wantFrames {
				t.Fatalf("got %d frames, want %d (err %v)", len(frames), tc.wantFrames, err)
			}
			for _, fr := range frames {
				if fr.Iface != "eth0" {
					t.Errorf("Iface = %q, want eth0", fr.Iface)
				}
			}
			if tc.wantErr && err == nil {
				t.Fatal("want an error from Close(), got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.errIs != nil && !errors.Is(err, tc.errIs) {
				t.Errorf("error %v, want errors.Is %v", err, tc.errIs)
			}
			if tc.errHas != "" && (err == nil || !strings.Contains(err.Error(), tc.errHas)) {
				t.Errorf("error %v, want it to contain %q", err, tc.errHas)
			}
			if tc.check != nil {
				tc.check(t, frames)
			}
		})
	}
}
