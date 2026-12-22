package main

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// auditLogName is the audit log's file name inside -out.
const auditLogName = "silmap-audit.jsonl"

// pathUse is one file path the run touches: the flag that names it, and
// whether the run writes it (-roe and -pcap are only read).
type pathUse struct {
	label string
	path  string
	write bool
}

// checkPathClash refuses a command line in which two of -o, the audit log
// (<-out>/silmap-audit.jsonl), -db, -roe, -oui and -pcap name the same file and at
// least one of the two is written. Without it the report would be renamed over
// the append-only audit log, the ROE or the capture, or SQLite would
// initialise a database inside the audit log. It must run before anything is
// created or opened. Empty paths, an in-memory -db and a -o that is a device or
// FIFO are not files of the run and are skipped. A -o that is a symlink to one
// of the other files is refused too: emit would replace the link by rename
// instead of following it, but a name that resolves to an input or to the audit
// log is almost certainly a mistake, so the check stays conservative.
func checkPathClash(o options) error {
	var uses []pathUse
	if o.outFile != "" {
		if direct, _ := outDirect(o.outFile); !direct {
			uses = append(uses, pathUse{"-o", o.outFile, true})
		}
	}
	uses = append(uses, pathUse{"the audit log (-out)", filepath.Join(o.outDir, auditLogName), true})
	if p, ok := dbFilePath(o.dbPath); ok {
		uses = append(uses, pathUse{"-db", p, true})
	}
	uses = append(uses, pathUse{"-roe", o.roePath, false})
	if o.ouiPath != "" {
		uses = append(uses, pathUse{"-oui", o.ouiPath, false})
	}
	if o.pcapPath != "" {
		uses = append(uses, pathUse{"-pcap", o.pcapPath, false})
	}
	for i := range uses {
		for j := i + 1; j < len(uses); j++ {
			a, b := uses[i], uses[j]
			if (a.write || b.write) && sameFile(a.path, b.path) {
				return fmt.Errorf("%s and %s name the same file: %s", a.label, b.label, a.path)
			}
		}
	}
	return nil
}

// dbFilePath returns the file -db opens, and false when it is not a file: empty
// (in memory), ":memory:", or a "file:" URI for an in-memory database. The
// path goes to SQLite as is, which reads "file:" as a URI, so the path part is
// extracted the way SQLite does: no "//host", no "?query", percent-decoded.
func dbFilePath(db string) (string, bool) {
	if db == "" || db == ":memory:" {
		return "", false
	}
	rest, isURI := strings.CutPrefix(db, "file:")
	if !isURI {
		return db, true
	}
	rest, query, _ := strings.Cut(rest, "?")
	for _, kv := range strings.Split(query, "&") {
		if kv == "mode=memory" {
			return "", false
		}
	}
	if auth, ok := strings.CutPrefix(rest, "//"); ok {
		i := strings.IndexByte(auth, '/')
		if i < 0 {
			return "", false
		}
		rest = auth[i:]
	}
	if u, err := url.PathUnescape(rest); err == nil {
		rest = u
	}
	if rest == "" || rest == ":memory:" {
		return "", false
	}
	// file:///C:/x names C:/x, not /C:/x.
	if runtime.GOOS == "windows" && len(rest) > 2 && rest[0] == '/' && rest[2] == ':' {
		rest = rest[1:]
	}
	return rest, true
}

// sameFile reports whether two paths name the same file: os.SameFile when both
// exist (symlinks and hard links included), otherwise the absolute, cleaned
// paths with the parent directory's symlinks resolved, compared
// case-insensitively on Windows.
func sameFile(a, b string) bool {
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(fa, fb)
	}
	return normPath(a) == normPath(b)
}

func normPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	// A dangling symlink has no file to compare with os.SameFile, but it will
	// resolve to its target once that exists (e.g. the future audit log).
	for range 8 {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			break
		}
		target, err := os.Readlink(p)
		if err != nil {
			break
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p), target)
		}
		p = filepath.Clean(target)
	}
	dir, base := filepath.Split(p)
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	switch runtime.GOOS {
	case "windows":
		// Win32 drops trailing dots and spaces from the final element.
		base = strings.TrimRight(base, ". ")
		return strings.ToLower(filepath.Join(dir, base))
	case "darwin":
		return strings.ToLower(filepath.Join(dir, base))
	}
	return filepath.Join(dir, base)
}
