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
