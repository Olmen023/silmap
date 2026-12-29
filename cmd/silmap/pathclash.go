package main

import (
	"encoding/hex"
	"fmt"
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
// FIFO are not files of the run and are skipped (an open descriptor such as
// /dev/stdout is compared: it may be a file). A -o that is a symlink to one
// of the other files is refused too: emit would replace the link by rename
// instead of following it, but a name that resolves to an input or to the audit
// log is almost certainly a mistake, so the check stays conservative.
func checkPathClash(o options) error {
	// The driver cuts a plain path at "?", which would open a file other than
	// the one compared below ("<audit log>?x").
	if strings.Contains(o.dbPath, "?") && !strings.HasPrefix(o.dbPath, "file:") {
		return fmt.Errorf(`-db %s contains "?": SQLite would open the path cut there; to pass parameters use a "file:" URI (file:inv.db?...), or rename the file`, o.dbPath)
	}
	var uses []pathUse
	if o.outFile != "" {
		// /dev/stdout and the like may be redirected into one of those files.
		_, stream := outStream(o.outFile)
		if direct, _ := outDirect(o.outFile); !direct || stream {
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

// checkDBNotAudit repeats the -db comparison once the audit log exists and
// before the store opens: some spellings (on Windows, device and UNC paths)
// only compare as the same file when there is a file to compare.
func checkDBNotAudit(o options) error {
	audit := filepath.Join(o.outDir, auditLogName)
	if p, ok := dbFilePath(o.dbPath); ok && sameFile(audit, p) {
		return fmt.Errorf("the audit log (-out) and -db name the same file: %s", p)
	}
	return nil
}

// dbFilePath returns the file -db opens, and false when it is not a file: empty
// (in memory), ":memory:", or a "file:" URI for an in-memory database. The
// path goes to SQLite as is, which reads "file:" as a URI, so the path part is
// extracted the way SQLite does: no "#fragment", no "?query", no "//host",
// percent-decoded; the last "mode" parameter wins.
func dbFilePath(db string) (string, bool) {
	if db == "" || db == ":memory:" {
		return "", false
	}
	rest, isURI := strings.CutPrefix(db, "file:")
	if !isURI {
		return sqlitePath(db), true
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	memory := false
	for _, kv := range strings.Split(query, "&") {
		if k, v, _ := strings.Cut(kv, "="); uriDecode(k) == "mode" {
			memory = uriDecode(v) == "memory"
		}
	}
	if memory {
		return "", false
	}
	if auth, ok := strings.CutPrefix(rest, "//"); ok {
		i := strings.IndexByte(auth, '/')
		if i < 0 {
			return "", false
		}
		rest = auth[i:]
	}
	rest = uriDecode(rest)
	if rest == "" || rest == ":memory:" {
		return "", false
	}
	return sqlitePath(rest), true
}

// uriDecode decodes one part of a URI as SQLite does: a "%" not followed by
// two hex digits stays as is, and "%00" drops the rest of the part.
func uriDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				if c[0] == 0 {
					break
				}
				b.WriteByte(c[0])
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// sqlitePath is the file SQLite opens for a path: on Windows it reads "/C:/x"
// (and so "file:///C:/x") as C:/x.
func sqlitePath(p string) string {
	if runtime.GOOS == "windows" && len(p) > 2 && p[0] == '/' && p[2] == ':' {
		return p[1:]
	}
	return p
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
		// Win32 drops trailing dots and spaces from the final element, and
		// "x::$DATA" is the file x.
		base = strings.TrimSuffix(strings.ToLower(base), "::$data")
		base = strings.TrimRight(base, ". ")
		return strings.ToLower(filepath.Join(dir, base))
	case "darwin":
		return strings.ToLower(filepath.Join(dir, base))
	}
	return filepath.Join(dir, base)
}
