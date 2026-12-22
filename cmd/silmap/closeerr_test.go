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

// emptyMulti unwraps to no errors, yet is one.
type emptyMulti struct{}

func (emptyMulti) Error() string   { return "close failed with no parts" }
func (emptyMulti) Unwrap() []error { return nil }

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

	t.Run("joined close error already reported is not repeated", func(t *testing.T) {
		// SQLite.Close returns errors.Join(commitErr, dbCloseErr): a new error
		// value around the commit error that reads already reported.
		closeErr := errors.New("boom")
		err := fmt.Errorf("reading failed: %w", closeErr)
		want := err
		closeInto(&err, "X", fakeCloser{err: errors.Join(closeErr)})
		if err != want {
			t.Fatalf("err = %v, want it unchanged (%v)", err, want)
		}
		other := errors.New("close of the file failed")
		closeInto(&err, "X", fakeCloser{err: errors.Join(closeErr, other)})
		if !errors.Is(err, other) || strings.Count(err.Error(), "boom") != 1 {
			t.Fatalf("err = %v, want %v added and %v once", err, other, closeErr)
		}
	})

	t.Run("other multi-errors stay whole", func(t *testing.T) {
		closeErr := errors.New("boom")
		for _, cerr := range []error{
			fmt.Errorf("flushing %w, then %w", closeErr, closeErr),
			errors.Join(), // nil: nothing to report
			emptyMulti{},
		} {
			var err error
			closeInto(&err, "X", fakeCloser{err: cerr})
			if cerr == nil {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), cerr.Error()) {
				t.Fatalf("err = %v, want it to keep %q", err, cerr)
			}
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
