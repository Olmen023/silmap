package report

import (
	"bytes"
	"encoding/csv"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"silmap/internal/model"
)

// csvHostnames renders one host and returns its hostnames cell.
func csvHostnames(t testing.TB, names []string) string {
	t.Helper()
	var b bytes.Buffer
	if err := CSV(&b, []model.Host{{IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:05", Hostnames: names}}); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatalf("CSV does not parse: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("CSV has %d records, want 2", len(records))
	}
	return records[1][2]
}

// splitCSVList splits a list cell on every "|" not escaped by a backslash and
// unescapes each element, as docs/output-formats.md tells consumers to.
func splitCSVList(cell string) []string {
	if cell == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	for i := 0; i < len(cell); i++ {
		switch c := cell[i]; {
		case c == '\\' && i+1 < len(cell):
			i++
			cur.WriteByte(cell[i])
		case c == '|':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(out, cur.String())
}

func TestCSVListEscapesSeparatorAndBackslash(t *testing.T) {
	if got := csvHostnames(t, []string{"ws1|dc01.corp.local"}); got != `ws1\|dc01.corp.local` {
		t.Errorf("hostname with a pipe = %q, want it escaped", got)
	}
	if got := csvHostnames(t, []string{`a\b`, "c"}); got != `a\\b|c` {
		t.Errorf("hostname with a backslash = %q, want %q", got, `a\\b|c`)
	}
	// A trailing backslash must not escape the real separator.
	if got := splitCSVList(csvHostnames(t, []string{`a\`, "b"})); !reflect.DeepEqual(got, []string{`a\`, "b"}) {
		t.Errorf("round trip of a trailing backslash = %q", got)
	}
	// Plain values stay byte-identical.
	if got := csvHostnames(t, []string{"pc", "ws1"}); got != "pc|ws1" {
		t.Errorf("plain list = %q, want pc|ws1", got)
	}
}

func TestCSVListFormulaInNonFirstElement(t *testing.T) {
	for _, trig := range []string{"=", "+", "-", "@", "\t", "\r", "＝", "＋", "－", "＠", "﹦", "﹢", "﹣", "−"} {
		name := trig + "HYPERLINK(1)"
		cell := csvHostnames(t, []string{"pc", name})
		if cell != "pc|'"+name {
			t.Errorf("second hostname %q: cell = %q, want it neutralized", name, cell)
		}
		for _, el := range splitCSVList(cell) {
			if r, _ := utf8.DecodeRuneInString(el); strings.ContainsRune("=+-@\t\r＝＋－＠﹦﹢﹣−", r) {
				t.Errorf("element %q of %q starts with a formula trigger", el, cell)
			}
		}
	}
}

// FuzzCSVList checks that splitting a list cell on unescaped "|" and
// unescaping returns exactly the elements (after csvSafe), none of which
// starts with a formula trigger. Run with seeds only in regular test runs.
func FuzzCSVList(f *testing.F) {
	for _, s := range []string{"ws1|dc01", `a\`, `\|`, `\\|`, "pc", "=cmd", "|", "", "a\x00b"} {
		f.Add(s, "=HYPERLINK(1)")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		a, b = model.CleanText(a), model.CleanText(b)
		names := []string{a, b}
		if a == "" || b == "" || !utf8.ValidString(a) || !utf8.ValidString(b) {
			return
		}
		cell := csvHostnames(t, names)
		got := splitCSVList(cell)
		want := []string{csvSafe(a), csvSafe(b)}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("hostnames %q: cell %q splits to %q, want %q", names, cell, got, want)
		}
		for _, el := range got {
			if r, _ := utf8.DecodeRuneInString(el); el != "" && strings.ContainsRune("=+-@\t\r＝＋－＠﹦﹢﹣−", r) {
				t.Fatalf("hostnames %q: element %q starts with a formula trigger", names, el)
			}
		}
	})
}
