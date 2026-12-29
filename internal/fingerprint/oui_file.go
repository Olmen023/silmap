package fingerprint

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"

	"silmap/internal/model"
)

// Limits on the operator-supplied OUI file. The file is untrusted input: it is
// read through a size cap, a row cap and a name-length cap, and a bad row is
// skipped rather than trusted. ouiMaxBytes and ouiMaxRows are variables only
// so tests can lower them. A line is read whole only up to ouiMaxLine bytes.
const (
	ouiMaxName = 128
	ouiMaxLine = 64 << 10
)

// ouiSplitBlock is the organization the lists name for a block that is
// assigned in smaller pieces (an MA-L block split into MA-M and MA-S).
const ouiSplitBlock = "IEEE Registration Authority"

var (
	ouiMaxBytes int64 = 32 << 20
	ouiMaxRows        = 200000
)

var errOUIHeader = errors.New(`not an IEEE OUI CSV: the first line must be the header "Registry,Assignment,Organization Name,Organization Address"`)

// ouiTbl is the extended OUI table: one map per IEEE registry, keyed by the
// assignment in upper-case hex (6, 7 or 9 digits for MA-L, MA-M and MA-S). It
// is immutable once published.
type ouiTbl struct{ m24, m28, m36 map[string]string }

// ouiTable holds the table loaded by LoadOUI, or nil. It is set once before a
// capture starts and read concurrently afterwards.
var ouiTable atomic.Pointer[ouiTbl]

// ResetOUI drops any table loaded by LoadOUI. Tests use it to keep one test's
// file from leaking into another.
func ResetOUI() { ouiTable.Store(nil) }

// extendedVendor looks mac up in the loaded table, longest prefix first
// (36, 28, then 24 bits). It returns "" when no table is loaded or nothing
// matches. mac uses the colon form silmap prints (aa:bb:cc:dd:ee:ff).
func extendedVendor(mac string) string {
	t := ouiTable.Load()
	if t == nil {
		return ""
	}
	if len(mac) > 13 {
		mac = mac[:13] // 9 hex digits are the most any registry uses
	}
	var digits [9]byte
	k := 0
	for i := 0; i < len(mac) && k < len(digits); i++ {
		c := mac[i]
		if c == ':' {
			continue
		}
		if c >= 'a' && c <= 'f' {
			c -= 'a' - 'A'
		}
		digits[k] = c
		k++
	}
	if k >= 9 {
		if v, ok := t.m36[string(digits[:9])]; ok {
			return v
		}
	}
	if k >= 7 {
		if v, ok := t.m28[string(digits[:7])]; ok {
			return v
		}
	}
	if k >= 6 {
		return t.m24[string(digits[:6])]
	}
	return ""
}

// reservedOUIName reports whether name could impersonate a label silmap
// assigns itself: the locally administered label, a virtualization platform
// (IsVirtualVendor), or an FHRP virtual label (see FHRPVirtual). A file row
// with such a name is skipped, so a crafted file cannot mark a host as a VM or
// as a virtual gateway.
func reservedOUIName(name string) bool {
	if strings.EqualFold(name, LocallyAdministered) {
		return true
	}
	for v := range virtualVendors {
		if strings.EqualFold(name, v) {
			return true
		}
	}
	l := strings.ToLower(name)
	for _, p := range []string{"hsrp", "vrrp", "glbp"} {
		if strings.HasPrefix(l, p) && strings.Contains(l, " virtual") {
			return true
		}
	}
	return false
}

// ouiRegistry maps the IEEE registry name to its assignment length in hex
// digits.
var ouiRegistry = map[string]int{"MA-L": 6, "MA-M": 7, "MA-S": 9}

// LoadOUI reads the IEEE Registration Authority public OUI listing (CSV with
// the header "Registry,Assignment,Organization Name,Organization Address";
// MA-L, MA-M and MA-S rows may be mixed) and installs it as the extended table
// that Vendor consults after the curated map. It returns the entries stored
// and the rows skipped (wrong registry, malformed or duplicate assignment,
// empty or reserved name, the IEEE's own split blocks, or an assignment that is not a globally
// administered unicast address). On any error nothing is installed and the
// previous table is kept. Call it before a capture starts.
func LoadOUI(r io.Reader) (n, skipped int, err error) {
	lr := &io.LimitedReader{R: r, N: ouiMaxBytes + 1}
	br := bufio.NewReaderSize(lr, ouiMaxLine)

	tbl := &ouiTbl{m24: map[string]string{}, m28: map[string]string{}, m36: map[string]string{}}
	maps := map[int]map[string]string{6: tbl.m24, 7: tbl.m28, 9: tbl.m36}

	rows := 0
	sawHeader := false
	for {
		line, tooLong, rerr := readLine(br)
		if lr.N <= 0 {
			return 0, 0, fmt.Errorf("OUI file is larger than %d bytes", ouiMaxBytes)
		}
		if rerr != nil && rerr != io.EOF {
			return 0, 0, fmt.Errorf("read OUI file: %w", rerr)
		}
		if len(line) > 0 || tooLong {
			if !sawHeader {
				sawHeader = true
				// Before parsing: after it, a quoted first field is no longer
				// read as one.
				line = strings.TrimPrefix(line, "\ufeff")
				if tooLong || !ouiHeader(parseLine(line)) {
					return 0, 0, errOUIHeader
				}
			} else {
				if rows++; rows > ouiMaxRows {
					return 0, 0, fmt.Errorf("OUI file has more than %d rows", ouiMaxRows)
				}
				if !tooLong && ouiAdd(maps, parseLine(line)) {
					n++
				} else {
					skipped++
				}
			}
		}
		if rerr == io.EOF {
			break
		}
	}
	if !sawHeader {
		return 0, 0, errOUIHeader
	}
	if n == 0 {
		return 0, 0, errors.New("OUI file has no valid rows")
	}
	ouiTable.Store(tbl)
	return n, skipped, nil
}

// readLine returns the next line without its line terminator. A line longer
// than the reader's buffer is discarded up to its end and reported with
// tooLong set. The error is io.EOF with the final line (possibly empty).
func readLine(br *bufio.Reader) (line string, tooLong bool, err error) {
	b, err := br.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		for err == bufio.ErrBufferFull {
			_, err = br.ReadSlice('\n')
		}
		return "", true, err
	}
	return strings.TrimRight(string(b), "\r\n"), false, err
}

// parseLine parses one line as one CSV record, so that a bad quote can only
// spoil its own line. A line that does not parse yields no fields and is
// skipped. A quote inside an unquoted field (an organization name such as
// Foo "Bar" Ltd) is tolerated by a lazy second try. An unterminated quoted
// field is an error, unless such a bare quote came before it on the line; the
// lazy try then accepts both, and still reads nothing past the line.
func parseLine(line string) []string {
	cr := csv.NewReader(strings.NewReader(line))
	cr.FieldsPerRecord = -1
	rec, err := cr.Read()
	var pe *csv.ParseError
	if errors.As(err, &pe) && errors.Is(pe.Err, csv.ErrBareQuote) {
		cr = csv.NewReader(strings.NewReader(line))
		cr.FieldsPerRecord = -1
		cr.LazyQuotes = true
		rec, err = cr.Read()
	}
	if err != nil {
		return nil
	}
	return rec
}

// ouiHeader reports whether rec starts with the IEEE header (case-insensitive,
// a byte-order mark inside a quoted field tolerated).
func ouiHeader(rec []string) bool {
	if len(rec) < 3 {
		return false
	}
	want := []string{"registry", "assignment", "organization name"}
	for i, w := range want {
		f := strings.TrimSpace(strings.TrimPrefix(rec[i], "\ufeff"))
		if !strings.EqualFold(f, w) {
			return false
		}
	}
	return true
}

// ouiAdd validates one data row and stores it; it reports whether it did.
func ouiAdd(maps map[int]map[string]string, rec []string) bool {
	if len(rec) < 3 {
		return false
	}
	size, ok := ouiRegistry[strings.ToUpper(strings.TrimSpace(rec[0]))]
	if !ok {
		return false
	}
	key := strings.ToUpper(strings.TrimSpace(rec[1]))
	if len(key) != size {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	// The first octet must be a globally administered unicast address: an IEEE
	// assignment never has the U/L or I/G bit set, and a row that does would
	// override the locally administered label.
	if b, _ := strconv.ParseUint(key[:2], 16, 8); b&0x03 != 0 {
		return false
	}
	name := strings.TrimSpace(model.CleanText(rec[2]))
	if r := []rune(name); len(r) > ouiMaxName {
		name = strings.TrimSpace(string(r[:ouiMaxName]))
	}
	if name == "" || reservedOUIName(name) {
		return false
	}
	// A block split into smaller assignments is listed under the IEEE's own
	// name. It is not the maker of any device, and the first vendor label a
	// host gets is kept, so no label is better.
	if strings.EqualFold(name, ouiSplitBlock) {
		return false
	}
	m := maps[size]
	if _, dup := m[key]; dup {
		return false
	}
	m[key] = name
	return true
}
