package model

import "strings"

// UnsafeRune reports whether r is a control or an invisible
// layout/reordering character: C0, DEL, C1 (U+0080–U+009F), the Unicode line
// and paragraph separators (U+2028, U+2029), the bidi controls (U+061C,
// U+200E, U+200F, U+202A–U+202E, U+2066–U+2069), the deprecated format
// controls (U+206A–U+206F, which have no legitimate use and switch how the
// digits and Arabic letters after them are drawn) and the invisible zero-width
// space, word joiner and invisible operators, BOM, soft hyphen, Mongolian vowel
// separator and tag characters (U+200B, U+2060–U+2064, U+FEFF, U+00AD, U+180E,
// U+E0000–U+E007F). ZWNJ/ZWJ (U+200C/D) are kept: emoji and several scripts
// need them. Such characters could break a report line or make a name read
// differently from what it is.
func UnsafeRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
		return true
	case r == 0x2028, r == 0x2029:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x206f:
		return true
	case r == 0x200b, r >= 0x2060 && r <= 0x2064, r == 0xfeff, r == 0x00ad, r == 0x180e:
		return true
	case r >= 0xe0000 && r <= 0xe007f: // tag characters: hidden ASCII
		return true
	}
	return false
}

// CleanText drops control and invisible reordering characters (UnsafeRune)
// from an untrusted string and caps it at 255 runes, so a crafted name cannot
// corrupt a report or the host graph.
func CleanText(s string) string {
	if s == "" {
		return s
	}
	s = strings.Map(func(r rune) rune {
		if UnsafeRune(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 255 {
		s = string(r[:255])
	}
	return s
}
