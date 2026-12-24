package fingerprint

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"silmap/internal/model"
)

const sampleHeader = "Registry,Assignment,Organization Name,Organization Address\n"

// loadSample loads testdata/oui_sample.csv and registers a cleanup that drops
// the table again, so no test sees another test's file.
func loadSample(t *testing.T) (n, skipped int) {
	t.Helper()
	t.Cleanup(ResetOUI)
	f, err := os.Open("testdata/oui_sample.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, skipped, err = LoadOUI(f)
	if err != nil {
		t.Fatalf("LoadOUI(sample): %v", err)
	}
	return n, skipped
}

func TestLoadOUISampleCounts(t *testing.T) {
	n, skipped := loadSample(t)
	// Loaded: A0B2C3 (L), A0B2C3D (M), A0B2C3D4E (S), A0B2C4, 000C29, A0B2C5.
	if n != 6 {
		t.Errorf("loaded = %d, want 6", n)
	}
	// Skipped: duplicate, CID, short, MA-M wrong length, not hex, empty name,
	// one-column row, locally administered prefix, multicast prefix, VMware,
	// HSRP virtual.
	if skipped != 11 {
		t.Errorf("skipped = %d, want 11", skipped)
	}
}

// TestVendorLongestPrefix: the MA-S, MA-M and MA-L entries nest under one
// 24-bit prefix and the longest match wins.
func TestVendorLongestPrefix(t *testing.T) {
	loadSample(t)
	cases := map[string]string{
		"a0:b2:c3:d4:e5:00": "Example Micro Devices SA", // 36-bit
		"a0:b2:c3:d4:f5:00": "Example Sensors GmbH",     // 28-bit (A0B2C3D)
		"a0:b2:c3:e4:e5:00": "Example Networks Ltd",     // 24-bit only
		"A0:B2:C4:00:00:01": "Example Controls, Inc.",   // quoted comma, upper case
		"a0:b2:c5:00:00:01": "Lowercase Example Co",     // lower-case assignment
		"a0:b2:c3":          "Example Networks Ltd",     // bare OUI still resolves
		"a0:b2:c3:d":        "Example Sensors GmbH",     // 28 bits available
		"a0:b2:cf:00:00:01": "",                         // not listed
	}
	for mac, want := range cases {
		if got := Vendor(mac); got != want {
			t.Errorf("Vendor(%q) = %q, want %q", mac, got, want)
		}
	}
}

// TestVendorCuratedWins: a file row for a curated OUI never replaces the
// curated label, and a hostile file cannot mint VM or FHRP labels.
func TestVendorCuratedWins(t *testing.T) {
	loadSample(t)
	if got := Vendor("00:0c:29:11:22:33"); got != "VMware" {
		t.Errorf("curated OUI = %q, want VMware", got)
	}
	for _, mac := range []string{"a0:b2:c9:00:00:01", "a0:b2:ca:00:00:01", "02:aa:bb:00:00:01"} {
		if got := Vendor(mac); got != "" {
			t.Errorf("Vendor(%q) = %q, want empty (row must be skipped)", mac, got)
		}
	}
}

func TestVendorWithoutFile(t *testing.T) {
	ResetOUI()
	if got := Vendor("a0:b2:c3:00:00:01"); got != "" {
		t.Errorf("no file loaded, Vendor = %q, want empty", got)
	}
}

func TestLoadOUIErrors(t *testing.T) {
	t.Cleanup(ResetOUI)
	cases := []struct{ name, in, want string }{
		{"empty", "", "header"},
		{"no header", "MA-L,A0B2C3,Example Networks Ltd,x\n", "header"},
		{"random text", "hello world\n", "header"},
		{"header only", sampleHeader, "no valid"},
		{"all rows bad", sampleHeader + "CID,A0B2C3,X,y\nMA-L,zz,X,y\n", "no valid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ResetOUI()
			_, _, err := LoadOUI(strings.NewReader(c.in))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
			if got := Vendor("a0:b2:c3:00:00:01"); got != "" {
				t.Errorf("a failed load left a table behind: %q", got)
			}
		})
	}
}

// TestLoadOUIHeaderLenient: BOM, case and spacing in the header are accepted.
func TestLoadOUIHeaderLenient(t *testing.T) {
	t.Cleanup(ResetOUI)
	in := "\ufeffregistry, assignment ,ORGANIZATION NAME\nMA-L,a0b2c3,Example Networks Ltd\n"
	n, _, err := LoadOUI(strings.NewReader(in))
	if err != nil || n != 1 {
		t.Fatalf("n = %d, err = %v, want 1 entry", n, err)
	}
}

func TestLoadOUISizeCap(t *testing.T) {
	t.Cleanup(ResetOUI)
	old := ouiMaxBytes
	ouiMaxBytes = 1024
	t.Cleanup(func() { ouiMaxBytes = old })
	big := sampleHeader + "MA-L,A0B2C3,Example Networks Ltd," + strings.Repeat("x", 4096) + "\n"
	_, _, err := LoadOUI(strings.NewReader(big))
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v, want a size-cap error", err)
	}
	// Exactly at the cap is fine.
	ok := sampleHeader + "MA-L,A0B2C3,Example Networks Ltd,y\n"
	ouiMaxBytes = int64(len(ok))
	if _, _, err := LoadOUI(strings.NewReader(ok)); err != nil {
		t.Fatalf("input of exactly the cap size: %v", err)
	}
}

func TestLoadOUIRowCap(t *testing.T) {
	t.Cleanup(ResetOUI)
	old := ouiMaxRows
	ouiMaxRows = 10
	t.Cleanup(func() { ouiMaxRows = old })
	var b strings.Builder
	b.WriteString(sampleHeader)
	for i := 0; i <= ouiMaxRows; i++ { // one row more than the cap
		fmt.Fprintf(&b, "MA-L,%06X,Example Org %d,y\n", 0x100000+i, i)
	}
	_, _, err := LoadOUI(strings.NewReader(b.String()))
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("err = %v, want a row-cap error", err)
	}
}

func TestLoadOUINameCap(t *testing.T) {
	t.Cleanup(ResetOUI)
	long := strings.Repeat("\u00e9", 300) // multi-byte runes: cap is in runes
	in := sampleHeader + "MA-L,A0B2C3,  " + long + "\x07\u202e  ,y\n"
	if _, _, err := LoadOUI(strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	got := Vendor("a0:b2:c3:00:00:01")
	if utf8.RuneCountInString(got) != ouiMaxName {
		t.Errorf("name has %d runes, want %d", utf8.RuneCountInString(got), ouiMaxName)
	}
	if model.CleanText(got) != got || strings.TrimSpace(got) != got {
		t.Errorf("name %q is not clean", got)
	}
}

// TestLoadOUIReservedNames: names that equal silmap's own labels (any case,
// padded) are skipped, so a crafted file cannot mark a host as a VM or as a
// virtual gateway.
func TestLoadOUIReservedNames(t *testing.T) {
	t.Cleanup(ResetOUI)
	names := []string{"vmware", " VirtualBox ", "microsoft hyper-v", "Xen", "qemu/kvm", "PARALLELS",
		LocallyAdministered, "HSRP virtual, group 1", "hsrpv2 Virtual, group 4000",
		"VRRP virtual", "VRRPv6 virtual, VRID 3", "GLBP virtual, group 1"}
	for i, name := range names {
		ResetOUI()
		in := sampleHeader + fmt.Sprintf("MA-L,B0B2%02X,%q,y\nMA-L,B0B3C0,Example Networks Ltd,y\n", i, name)
		n, skipped, err := LoadOUI(strings.NewReader(in))
		if err != nil || n != 1 || skipped != 1 {
			t.Errorf("%q: n=%d skipped=%d err=%v, want 1/1/nil", name, n, skipped, err)
		}
		if got := Vendor(fmt.Sprintf("b0:b2:%02x:00:00:01", i)); got != "" {
			t.Errorf("%q was loaded as %q", name, got)
		}
	}
	// A name that merely contains a reserved word is a real vendor name.
	ResetOUI()
	if _, _, err := LoadOUI(strings.NewReader(sampleHeader + "MA-L,B0B2C3,\"VMware, Inc.\",y\n")); err != nil {
		t.Fatal(err)
	}
	if got := Vendor("b0:b2:c3:00:00:01"); got != "VMware, Inc." {
		t.Errorf("got %q", got)
	}
}

func TestLoadOUIReplacesTable(t *testing.T) {
	loadSample(t)
	in := sampleHeader + "MA-L,C0C2C3,Another Example Ltd,y\n"
	if _, _, err := LoadOUI(strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	if got := Vendor("a0:b2:c3:00:00:01"); got != "" {
		t.Errorf("old table still answers: %q", got)
	}
	if got := Vendor("c0:c2:c3:00:00:01"); got != "Another Example Ltd" {
		t.Errorf("new table: %q", got)
	}
}

// TestVendorConcurrentRead: Vendor is safe to call from many goroutines while
// the table is in place (meaningful under -race).
func TestVendorConcurrentRead(t *testing.T) {
	loadSample(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				if Vendor("a0:b2:c3:d4:e5:00") != "Example Micro Devices SA" || Vendor("00:50:56:00:00:01") != "VMware" {
					t.Error("wrong vendor under concurrent reads")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzLoadOUI(f *testing.F) {
	sample, err := os.ReadFile("testdata/oui_sample.csv")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sample)
	f.Add([]byte(sampleHeader + "MA-L,A0B2C3,\"quoted \"\"name\"\"\",y\n"))
	f.Add([]byte("\ufeffRegistry,Assignment,Organization Name\r\nMA-S,A0B2C3D4E,x\r\n"))
	f.Add([]byte(sampleHeader + "MA-L,A0B2C3,\xff\xfe\x00bad\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		ResetOUI()
		defer ResetOUI()
		n, skipped, err := LoadOUI(strings.NewReader(string(data)))
		if err != nil {
			return
		}
		rows := strings.Count(string(data), "\n") + 1
		if n < 1 || n+skipped > rows {
			t.Fatalf("n=%d skipped=%d with %d line(s)", n, skipped, rows)
		}
		tbl := ouiTable.Load()
		for _, m := range []map[string]string{tbl.m24, tbl.m28, tbl.m36} {
			for k, name := range m {
				if name == "" || strings.TrimSpace(name) != name {
					t.Fatalf("entry %q has name %q", k, name)
				}
				if utf8.RuneCountInString(name) > ouiMaxName {
					t.Fatalf("entry %q: name too long", k)
				}
				if model.CleanText(name) != name {
					t.Fatalf("entry %q: name %q is not clean", k, name)
				}
				if reservedOUIName(name) {
					t.Fatalf("entry %q: reserved name %q", k, name)
				}
			}
		}
	})
}

type failingReader struct{ sent bool }

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		return copy(p, sampleHeader+"MA-L,A0B2C3,Example Networks Ltd,y\n"), nil
	}
	return 0, fmt.Errorf("disk on fire")
}

// TestLoadOUIReadError: an I/O error mid-file is an error, not a partial table.
func TestLoadOUIReadError(t *testing.T) {
	t.Cleanup(ResetOUI)
	_, _, err := LoadOUI(&failingReader{})
	if err == nil || !strings.Contains(err.Error(), "disk on fire") {
		t.Fatalf("err = %v, want the read error", err)
	}
	if got := Vendor("a0:b2:c3:00:00:01"); got != "" {
		t.Errorf("a failed load left a table behind: %q", got)
	}
}

// TestLoadOUIBrokenQuote: an unclosed quote spoils only its own line. The two
// valid rows after it load, the broken row is skipped and counted, and none of
// the swallowed text becomes a vendor name.
func TestLoadOUIBrokenQuote(t *testing.T) {
	t.Cleanup(ResetOUI)
	in := sampleHeader + "MA-L,A0B2C3,Org One,\"1 Road\r\n" +
		"MA-L,A0B2C4,Org Two,y\r\nMA-L,A0B2C5,Org Three,y\r\n"
	n, skipped, err := LoadOUI(strings.NewReader(in))
	if err != nil || n != 2 || skipped != 1 {
		t.Fatalf("n=%d skipped=%d err=%v, want 2/1/nil", n, skipped, err)
	}
	for mac, want := range map[string]string{"a0:b2:c3:00:00:01": "", "a0:b2:c4:00:00:01": "Org Two", "a0:b2:c5:00:00:01": "Org Three"} {
		if got := Vendor(mac); got != want {
			t.Errorf("Vendor(%q) = %q, want %q", mac, got, want)
		}
	}
}

// TestLoadOUIOverlongLine: a line longer than the per-line cap is one skipped
// row; the valid rows around it still load.
func TestLoadOUIOverlongLine(t *testing.T) {
	t.Cleanup(ResetOUI)
	in := sampleHeader + "MA-L,A0B2C3,Org One,y\n" +
		"MA-L,A0B2C4,Org Two," + strings.Repeat("x", 200<<10) + "\n" +
		"MA-L,A0B2C5,Org Three,y"
	n, skipped, err := LoadOUI(strings.NewReader(in))
	if err != nil || n != 2 || skipped != 1 {
		t.Fatalf("n=%d skipped=%d err=%v, want 2/1/nil", n, skipped, err)
	}
	if Vendor("a0:b2:c3:00:00:01") != "Org One" || Vendor("a0:b2:c5:00:00:01") != "Org Three" || Vendor("a0:b2:c4:00:00:01") != "" {
		t.Error("wrong entries around an overlong line")
	}
}

// TestLoadOUIBareQuote: a quote inside an unquoted name (real registry names
// have them) is kept, unlike an unterminated quoted field.
func TestLoadOUIBareQuote(t *testing.T) {
	t.Cleanup(ResetOUI)
	if _, _, err := LoadOUI(strings.NewReader(sampleHeader + "MA-L,A0B2C6,Foo \"Bar\" Ltd,y\n")); err != nil {
		t.Fatal(err)
	}
	if got := Vendor("a0:b2:c6:00:00:01"); got != `Foo "Bar" Ltd` {
		t.Errorf("got %q", got)
	}
}

// TestLoadOUIRegistryOwnBlocks: the MA-L list gives the 24-bit blocks split
// into MA-M and MA-S to the IEEE itself. That is not a vendor: the row is
// skipped, and the longer assignments inside the block still answer.
func TestLoadOUIRegistryOwnBlocks(t *testing.T) {
	t.Cleanup(ResetOUI)
	in := sampleHeader + "MA-L,A0B2C3,IEEE Registration Authority,y\n" +
		"MA-M,A0B2C3D,Example Sensors GmbH,y\n"
	n, skipped, err := LoadOUI(strings.NewReader(in))
	if err != nil || n != 1 || skipped != 1 {
		t.Fatalf("n=%d skipped=%d err=%v, want 1/1/nil", n, skipped, err)
	}
	if got := Vendor("a0:b2:c3:e0:00:01"); got != "" {
		t.Errorf("unlisted part of a split block = %q, want empty", got)
	}
	if got := Vendor("a0:b2:c3:d0:00:01"); got != "Example Sensors GmbH" {
		t.Errorf("MA-M inside a split block = %q", got)
	}
}

// TestLoadOUIOverlongEdges: an overlong header is not a header, an overlong
// last line without a newline is one skipped row, and the size cap also holds
// while an overlong line is being discarded.
func TestLoadOUIOverlongEdges(t *testing.T) {
	t.Cleanup(ResetOUI)
	long := strings.Repeat("x", 3*ouiMaxLine)
	if _, _, err := LoadOUI(strings.NewReader("Registry,Assignment,Organization Name," + long + "\nMA-L,A0B2C3,Org One,y\n")); err != errOUIHeader {
		t.Errorf("overlong header: err = %v, want errOUIHeader", err)
	}
	in := sampleHeader + "MA-L,A0B2C3,Org One,y\nMA-L,A0B2C4,Org Two," + long
	n, skipped, err := LoadOUI(strings.NewReader(in))
	if err != nil || n != 1 || skipped != 1 {
		t.Errorf("overlong last line: n=%d skipped=%d err=%v, want 1/1/nil", n, skipped, err)
	}
	old := ouiMaxBytes
	ouiMaxBytes = 2 * ouiMaxLine
	t.Cleanup(func() { ouiMaxBytes = old })
	if _, _, err := LoadOUI(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("size cap inside an overlong line: err = %v", err)
	}
}

// A list saved with a byte-order mark and every field quoted (a spreadsheet or
// PowerShell export) loads like the same text without the mark.
func TestLoadOUIQuotedHeaderWithBOM(t *testing.T) {
	t.Cleanup(ResetOUI)
	body := "\"Registry\",\"Assignment\",\"Organization Name\",\"Organization Address\"\r\n" +
		"\"MA-L\",\"A0B2C3\",\"Example, Inc.\",\"1 Road, Town\"\r\n"
	for name, in := range map[string]string{"no BOM": body, "BOM": "\ufeff" + body, "BOM in the quotes": "\"\ufeff" + body[1:]} {
		ResetOUI()
		n, _, err := LoadOUI(strings.NewReader(in))
		if err != nil || n != 1 || Vendor("a0:b2:c3:00:00:01") != "Example, Inc." {
			t.Errorf("%s: n=%d err=%v vendor=%q", name, n, err, Vendor("a0:b2:c3:00:00:01"))
		}
	}
}
