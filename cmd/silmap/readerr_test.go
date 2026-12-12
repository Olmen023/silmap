package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"silmap/internal/store"
)

// readFailStore is a working store whose ReadErr reports a failed read, as a
// SQLite store does after a Query, Scan or iteration error.
type readFailStore struct {
	store.Store
	err error
}

func (s readFailStore) ReadErr() error { return s.err }

// TestRunReadErrWritesReportAndFails: when the store reports a read error,
// run still writes the report (what was read stands) but returns an error
// wrapping it, so the exit status flags the inventory as incomplete.
func TestRunReadErrWritesReportAndFails(t *testing.T) {
	readErr := errors.New("injected read failure")
	old := openStore
	openStore = func(string) (store.Store, error) {
		return readFailStore{Store: store.NewMemory(), err: readErr}, nil
	}
	t.Cleanup(func() { openStore = old })

	out := filepath.Join(t.TempDir(), "o.json")
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: out, outDir: t.TempDir()}
	err := run(o)
	if !errors.Is(err, readErr) {
		t.Fatalf("run() = %v, want an error wrapping the store read error", err)
	}
	b, rerr := os.ReadFile(out)
	if rerr != nil || len(b) == 0 || b[0] != '{' {
		t.Fatalf("report = %.40q, %v; want the JSON report written despite the read error", b, rerr)
	}
}
