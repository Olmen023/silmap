package sensor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestPcapFileSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cap.pcap")

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 14) // minimal ethernet header
	ci := gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame), Length: len(frame)}
	for i := 0; i < 3; i++ {
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()

	src := NewPcapFileSource(path, "eth0")
	n := 0
	for fr := range src.Frames() {
		if fr.Iface != "eth0" {
			t.Errorf("Iface = %q, want eth0", fr.Iface)
		}
		n++
	}
	if err := src.Close(); err != nil {
		t.Fatalf("source error: %v", err)
	}
	if n != 3 {
		t.Fatalf("read %d frames, want 3", n)
	}
}

// TestPcapFileSourceCloseDuringReplay closes the source while the replay
// goroutine is still running (as the sensor's deferred Close does on a capture
// time-box or interrupt), without first draining every frame. It must return
// cleanly, and under the race detector it exercises the concurrent access to
// the error field that Close and the replay goroutine share.
func TestPcapFileSourceCloseDuringReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "many.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 14)
	ci := gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame), Length: len(frame)}
	for i := 0; i < 100; i++ {
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()

	src := NewPcapFileSource(path, "eth0")
	<-src.Frames() // take one frame, leave the rest buffered in the goroutine
	if err := src.Close(); err != nil {
		t.Errorf("Close during replay returned %v, want nil", err)
	}
}

// TestPcapFileSourceErrors checks graceful handling of bad capture files: a
// missing file and a file with no valid pcap header both yield no frames and
// surface the error via Close(), rather than hanging or panicking.
func TestPcapFileSourceErrors(t *testing.T) {
	// Missing file.
	miss := NewPcapFileSource(filepath.Join(t.TempDir(), "nope.pcap"), "eth0")
	for range miss.Frames() {
		t.Error("missing file should yield no frames")
	}
	if miss.Close() == nil {
		t.Error("missing file should surface an error via Close()")
	}

	// A file that exists but is not a pcap (bad magic / truncated header).
	bad := filepath.Join(t.TempDir(), "bad.pcap")
	if err := os.WriteFile(bad, []byte("not a pcap file"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := NewPcapFileSource(bad, "eth0")
	for range src.Frames() {
		t.Error("a non-pcap file should yield no frames")
	}
	if src.Close() == nil {
		t.Error("a non-pcap file should surface an error via Close()")
	}
}
