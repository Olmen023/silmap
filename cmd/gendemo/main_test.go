package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// TestFramesAreValidEthernet checks every demo frame decodes as an Ethernet
// frame, so the showcase capture cannot silently become malformed.
func TestFramesAreValidEthernet(t *testing.T) {
	fr := frames()
	if len(fr) < 8 {
		t.Fatalf("got %d demo frames, want several", len(fr))
	}
	for i, f := range fr {
		pkt := gopacket.NewPacket(f, layers.LayerTypeEthernet, gopacket.Lazy)
		if pkt.Layer(layers.LayerTypeEthernet) == nil {
			t.Errorf("frame %d does not decode as Ethernet", i)
		}
		if pkt.ErrorLayer() != nil {
			t.Errorf("frame %d has a decode error: %v", i, pkt.ErrorLayer().Error())
		}
	}
}

// TestWriteProducesReadablePcap writes the demo capture and reads it back with
// a pcap reader, asserting the packet count round-trips.
func TestWriteProducesReadablePcap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "demo.pcap")
	if err := write(path); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("demo pcap is not readable: %v", err)
	}
	n := 0
	for {
		if _, _, err := r.ReadPacketData(); err != nil {
			break
		}
		n++
	}
	if n != len(frames()) {
		t.Errorf("read %d packets, want %d (all demo frames)", n, len(frames()))
	}
}
