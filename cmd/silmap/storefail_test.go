package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/store"
)

// saveFailStore is a working store whose SaveObservation fails from the
// (after+1)-th call on.
type saveFailStore struct {
	store.Store
	err   error
	after int
	calls int
}

func (s *saveFailStore) SaveObservation(e model.Event) error {
	s.calls++
	if s.calls > s.after {
		return s.err
	}
	return s.Store.SaveObservation(e)
}

// arpReplyFrame is an ARP reply from 10.0.0.<host> (synthetic).
func arpReplyFrame(t *testing.T, host byte) []byte {
	t.Helper()
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0, 0, host}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: []byte(mac), SourceProtAddress: net.IP{10, 0, 0, host}.To4(),
			DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: net.IP{10, 0, 0, 1}.To4()}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestRunStoreWriteFailStopsCapture: a store write failure must end the
// capture at once. Nobody drains the event channel after the correlator
// returns, so without the cancel the capture blocked on a full channel until
// the ROE time-box (60 minutes here) ended. run must return the store error,
// write no report, and the audit must end with session_stop / store_error.
func TestRunStoreWriteFailStopsCapture(t *testing.T) {
	storeErr := errors.New("injected store write failure")
	old := openStore
	openStore = func(string) (store.Store, error) {
		return &saveFailStore{Store: store.NewMemory(), err: storeErr, after: 3}, nil
	}
	t.Cleanup(func() { openStore = old })

	// More events than the sensor's event buffer (256) holds.
	var frames [][]byte
	for i := 0; i < 3; i++ {
		for h := byte(2); h < 254; h++ {
			frames = append(frames, arpReplyFrame(t, h))
		}
	}
	roePath := writeROEContent(t, `{"engagement":"CMD-TEST","operator":"t","interfaces":["eth0"],`+
		`"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":60,"expires_at":"2099-12-31T23:59:59Z"}`)
	outDir := t.TempDir()
	out := filepath.Join(t.TempDir(), "o.json")
	o := options{roePath: roePath, pcapPath: writeFramePcap(t, frames...), iface: "eth0", format: "json",
		outFile: out, outDir: outDir}

	done := make(chan error, 1)
	go func() { done <- run(o) }()
	var err error
	select {
	case err = <-done:
		// run builds its own context internally (no way to cancel it from
		// here), so on a timeout the goroutine cannot be stopped or joined; it
		// only sends on the buffered channel and never touches t. The limit is
		// generous because it only guards a stall, which would last until the
		// 60-minute ROE deadline.
	case <-time.After(60 * time.Second):
		t.Fatal("run did not return after a store write failure: the capture is stalled until the ROE deadline")
	}
	if !errors.Is(err, storeErr) {
		t.Fatalf("run() = %v, want an error wrapping the store error", err)
	}
	if _, serr := os.Stat(out); serr == nil {
		t.Error("a report was written after a store failure")
	}

	f, oerr := os.Open(filepath.Join(outDir, "silmap-audit.jsonl"))
	if oerr != nil {
		t.Fatal(oerr)
	}
	defer f.Close()
	var last map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		last = nil
		if jerr := json.Unmarshal(sc.Bytes(), &last); jerr != nil {
			t.Fatal(jerr)
		}
	}
	if last["event"] != "session_stop" || last["reason"] != "store_error" {
		t.Errorf("last audit record = %+v, want session_stop with reason store_error", last)
	}
}
