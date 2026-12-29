package roe

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

const bom = "\xef\xbb\xbf"

// utf16File is s as a UTF-16 file with its byte order mark.
func utf16File(order binary.ByteOrder, s string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune("\ufeff" + s)) {
		var w [2]byte
		order.PutUint16(w[:], u)
		b = append(b, w[:]...)
	}
	return string(b)
}

// TestLoadUTF8BOM: one UTF-8 byte order mark at the start of the file (Windows
// PowerShell 5.1 writes it) is skipped, and changes nothing else.
func TestLoadUTF8BOM(t *testing.T) {
	want, err := Load(write(t, validROE))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Load(write(t, bom+validROE))
	if err != nil {
		t.Fatalf("ROE with a BOM rejected: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ROE with a BOM = %+v, want %+v", got, want)
	}
}

// TestLoadBOMRelaxesNothing: every refusal stands behind a BOM, and only one
// BOM, at offset 0, in UTF-8, is skipped.
func TestLoadBOMRelaxesNothing(t *testing.T) {
	edit := func(old, new string) string { return strings.Replace(validROE, old, new, 1) }
	for name, tc := range map[string]struct{ content, want string }{
		"unknown key":      {bom + edit("{", `{"extra": 1,`), "unknown field"},
		"mis-cased key":    {bom + edit(`"operator"`, `"Operator"`), "must be written"},
		"duplicate key":    {bom + edit("{", `{"operator": "x",`), "duplicate key"},
		"trailing data":    {bom + validROE + "{}", "trailing data"},
		"expired":          {bom + edit("2099", "2000"), "expired"},
		"BOM only":         {bom, "parse roe"},
		"two BOMs":         {bom + bom + validROE, "parse roe"},
		"BOM after space":  {" " + bom + validROE, "parse roe"},
		"BOM inside":       {edit("{", "{"+bom), "parse roe"},
		"BOM after object": {validROE + bom, "trailing data"},
		"UTF-16 LE":        {utf16File(binary.LittleEndian, validROE), "parse roe"},
		"UTF-16 BE":        {utf16File(binary.BigEndian, validROE), "parse roe"},
	} {
		if _, err := Load(write(t, tc.content)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Load = %v, want an error with %q", name, err, tc.want)
		}
	}
}
