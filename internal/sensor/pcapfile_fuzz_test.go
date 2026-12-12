package sensor

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// FuzzPcapFileSource replays arbitrary bytes as a capture file: the reader
// must finish (no hang, no panic) and every frame it hands out must fit the
// snap-length cap, whatever the file claims. Seeds are well-formed,
// truncated, forged-length and non-Ethernet files from the edge-case table.
func FuzzPcapFileSource(f *testing.F) {
	hdr := globalHeader(le, magicMicro, 65535, linkEthernet)
	f.Add(join(hdr, goodRecord(0x10), goodRecord(0x20)))
	f.Add(join(globalHeader(binary.BigEndian, magicNano, 65535, linkEthernet), pcapRecord(binary.BigEndian, 1, 2, 14, 14, ethFrame(1))))
	f.Add(join(globalHeader(le, magicMicro, 0xFFFFFFFF, linkEthernet), pcapRecord(le, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, nil)))
	f.Add(join(hdr, goodRecord(0x10))[:30])
	f.Add(join(globalHeader(le, magicMicro, 65535, 276), goodRecord(0x10)))
	f.Add(join(hdr, pcapRecord(le, 0, 0, 0, 0, nil)))

	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "fuzz.pcap")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		frames, _ := replayAll(t, path)
		for i, fr := range frames {
			if len(fr.Data) > maxPcapSnaplen {
				t.Fatalf("frame %d has %d bytes, over the %d cap", i, len(fr.Data), maxPcapSnaplen)
			}
			if fr.Iface != "eth0" {
				t.Fatalf("frame %d iface = %q", i, fr.Iface)
			}
		}
	})
}
