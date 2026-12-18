package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"silmap/internal/store"
)

// fakeCloser is an io.Closer that returns a fixed error.
type fakeCloser struct{ err error }

func (f fakeCloser) Close() error { return f.err }

// closeFailStore is a working store whose Close reports a failed close, as a
// SQLite store does when its final batch commit or close fails.
type closeFailStore struct {
	store.Store
	err error
}

func (s closeFailStore) Close() error { return s.err }

// TestCloseInto covers the three cases of closeInto: a clean close leaves a nil
// err, a failed close wraps the close error with the context, and a failed
// close when err is already set keeps both errors.
func TestCloseInto(t *testing.T) {
	t.Run("close ok leaves nil", func(t *testing.T) {
		var err error
		closeInto(&err, "X", fakeCloser{err: nil})
		if err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
	})

	t.Run("close fail wraps", func(t *testing.T) {
		closeErr := errors.New("boom")
		var err error
		closeInto(&err, "X", fakeCloser{err: closeErr})
		if !errors.Is(err, closeErr) {
			t.Fatalf("err = %v, want it to wrap %v", err, closeErr)
		}
		if !strings.Contains(err.Error(), "closing the X failed") {
			t.Fatalf("err = %v, want message containing %q", err, "closing the X failed")
		}
	})

	t.Run("close fail joins existing", func(t *testing.T) {
		first := errors.New("first")
		closeErr := errors.New("boom")
		err := first
		closeInto(&err, "X", fakeCloser{err: closeErr})
		if !errors.Is(err, first) || !errors.Is(err, closeErr) {
			t.Fatalf("err = %v, want both %v and %v", err, first, closeErr)
		}
	})

	t.Run("close fail already reported is not repeated", func(t *testing.T) {
		closeErr := errors.New("boom")
		err := fmt.Errorf("reading failed: %w", closeErr)
		want := err
		closeInto(&err, "X", fakeCloser{err: closeErr})
		if err != want {
			t.Fatalf("err = %v, want it unchanged (%v)", err, want)
		}
	})
}

// TestRunStoreCloseErrWritesReportAndFails: when the store's Close fails, run
// still writes the report (what was read stands) but returns an error wrapping
// it, so the exit status flags the last batch as possibly lost.
func TestRunStoreCloseErrWritesReportAndFails(t *testing.T) {
	closeErr := errors.New("injected close failure")
	old := openStore
	openStore = func(string) (store.Store, error) {
		return closeFailStore{Store: store.NewMemory(), err: closeErr}, nil
	}
	t.Cleanup(func() { openStore = old })

	out := filepath.Join(t.TempDir(), "o.json")
	o := options{roePath: writeROE(t), pcapPath: writeDemoPcap(t), iface: "eth0", format: "json",
		outFile: out, outDir: t.TempDir()}
	err := run(o)
	if !errors.Is(err, closeErr) {
		t.Fatalf("run() = %v, want an error wrapping the store close error", err)
	}
	b, rerr := os.ReadFile(out)
	if rerr != nil || len(b) == 0 || b[0] != '{' {
		t.Fatalf("report = %.40q, %v; want the JSON report written despite the close error", b, rerr)
	}
}
