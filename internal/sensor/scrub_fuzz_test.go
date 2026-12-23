package sensor

import (
	"net"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"silmap/internal/model"
)

// arpaName is a reverse-lookup name and the labels before it.
var arpaName = regexp.MustCompile(`(?i)[0-9a-z.]+\.(in-addr|ip6)\.arpa`)

// FuzzScrubText checks the sensor's free-text scrub, the ROE barrier for
// names and summaries: the result of scrubName is stable when scrubbed again,
// fits the correlator's cap, no reverse-lookup name left in it decodes to an
// out-of-scope address, and no substring of it is an out-of-scope IP or a
// zero-padded dotted quad — unless strictly inside an in-scope address
// ("0.0.0.50" in "10.0.0.50"). The oracle tries every substring, by brute
// force, rather than the scrub's own runs. Dotted inet_aton forms with a
// hexadecimal part ("0xC0.0xA8.1.1") are checked the same way, between any
// two non-alphanumeric boundaries. The same input is also fed as a host name
// repeated in a summary: neither may keep it when it is, whole, an inet_aton
// address out of scope ("3232235777"). The scope is 10.0.0.0/24.
func FuzzScrubText(f *testing.F) {
	for _, s := range []string{
		"vip 192.168.1.1, dr 10.0.0.1",
		"mgmt:192.168.1.2 192.168.1.4:80 [2001:db8::1] ::ffff:8.8.8.8",
		"9.9.168.192.in-addr.arpa 5.0.0.10.in-addr.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
		"192.168.9\x00.7 linux 192.168.\u200b9.6",
		"Linux/2.6.36.4, UPnP/1.0",
		"fe80::1%eth0 aa:bb:cc:dd:ee:ff 10.0.0.5",
		strings.Repeat("a", 250) + " 192.168.1.1",
		"host.2001:db8::1 abc.2001:db8::2 .0::0",              // glued to text
		"10.0.0.58.8.8.8 10.0.0.1:2:3:4:5:6:7:8 10.0.0.50:80", // overlaps
		"192.168.001.001 010.0.0.5 ::ffff:8.8.8.8",            // padded, mapped
		"::ffff:10.0.0.58.8.8.8 0300.0250.0001.0001",          // two rounds; octal
		"0xC0.0xA8.1.1 0xa.0.0.5 10.0.0x5 flags 0x0002",       // inet_aton hex
		"3232235777", "192.168.257.", "167772165", "0xC0A80101", // whole names
		"gw 8.8.8\u200d.8 2001:db9:\ufe0f:1 [8.8\u034f.8.8]:80", // invisible splits
		"3232\u200c235777", "0xC0\U000e0100.0xA8.1.1", "9.9.168.192.in-addr\u3164.arpa",
		"10.0.0\u206a.58.8\u200d\u200d.8.8 aa:bb 10.0.0.\ufe00\u115f50",
		"\U0001F468\u200d\U0001F469 \u0645\u06cc\u200c\u062e 1\u200d0.0.0.5",
		"ip-192-168-5-9.ec2.internal IP-10-0-0-5 ip-1-2-3-192.168.5.9", // cloud names
	} {
		f.Add(s)
	}
	s := &Sensor{roe: loadTestROE(f)}
	f.Fuzz(func(t *testing.T, in string) {
		out := s.scrubName(in)
		if again := s.scrubName(out); again != out {
			t.Fatalf("scrub not stable: %q -> %q -> %q", in, out, again)
		}
		if n := utf8.RuneCountInString(out); n > maxText {
			t.Fatalf("scrubbed %q is %d runes, over the cap %d", in, n, maxText)
		}
		checkScrubbed(t, s, out, in)
		checkScrubbed(t, s, visible(out), in) // nor hidden by invisible characters
		ev := model.Event{Hostname: in, Summary: "llmnr query " + in + " from 10.0.0.9"}
		s.scopeFacts(&ev)
		if _, out := refWholeOut(s, visible(ev.Hostname)); out {
			t.Fatalf("hostname %q kept as an out-of-scope inet_aton address (from %q)", ev.Hostname, in)
		}
		checkScrubbed(t, s, ev.Summary, in)
		checkScrubbed(t, s, visible(ev.Summary), in)
		// The dropped name may not come back in the summary in any spelling.
		if n, out := refWholeOut(s, visible(model.CleanText(in))); out {
			for _, w := range strings.FieldsFunc(visible(ev.Summary), func(r rune) bool {
				return r > 127 || !alnum(byte(r)) && r != '.'
			}) {
				if m, ok := refAton(strings.TrimSuffix(w, ".")); ok && m == n {
					t.Fatalf("summary %q repeats the dropped name %q as %q", ev.Summary, in, w)
				}
			}
		}
	})
}

// refAton is the oracle's own inet_aton, written apart from atonAddr after
// glibc: per part, 0x/0X then at least one hex digit, or 0 then octal
// digits, or decimal; at most four parts, the last filling the rest. It
// returns the address as a uint32 and whether v decodes.
func refAton(v string) (uint32, bool) {
	var vals []uint64
	for p := range strings.SplitSeq(v, ".") {
		base, i := uint64(10), 0
		if len(p) > 1 && p[0] == '0' {
			base, i = 8, 1
			if p[1] == 'x' || p[1] == 'X' {
				base, i = 16, 2
				if len(p) == 2 {
					return 0, false
				}
			}
		}
		if p == "" {
			return 0, false
		}
		var x uint64
		for ; i < len(p); i++ {
			var d uint64
			switch c := p[i]; {
			case '0' <= c && c <= '9':
				d = uint64(c - '0')
			case 'a' <= c && c <= 'f':
				d = uint64(c-'a') + 10
			case 'A' <= c && c <= 'F':
				d = uint64(c-'A') + 10
			default:
				return 0, false
			}
			if d >= base {
				return 0, false
			}
			if x = x*base + d; x > 0xFFFFFFFF {
				return 0, false
			}
		}
		vals = append(vals, x)
	}
	if len(vals) > 4 {
		return 0, false
	}
	var n uint64
	for k, x := range vals {
		if k < len(vals)-1 {
			if x > 255 {
				return 0, false
			}
			n = n<<8 | x
			continue
		}
		if room := uint(8 * (5 - len(vals))); room < 32 && x>>room != 0 {
			return 0, false
		} else {
			n = n<<room | x
		}
	}
	return uint32(n), true
}

// refHexDotted reports whether v is two to four dot parts, one of them
// written 0x..., and if so whether it decodes in scope.
func refHexDotted(s *Sensor, v string) (hexDotted, inScope bool) {
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return false, false
	}
	for _, p := range parts {
		// A part is digits, or 0x and at least one hex digit.
		if len(p) > 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') {
			if strings.Trim(p[2:], "0123456789abcdefABCDEF") != "" {
				return false, false
			}
			hexDotted = true
		} else if p == "" || strings.Trim(p, "0123456789") != "" {
			return false, false
		}
	}
	if !hexDotted {
		return false, false
	}
	n, ok := refAton(v)
	return true, ok && s.roe.InScope(net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)))
}

// refWholeOut reports whether a name, trimmed and without a root dot, is an
// inet_aton address out of scope, and returns it.
func refWholeOut(s *Sensor, name string) (uint32, bool) {
	n, ok := refAton(strings.TrimSuffix(strings.TrimSpace(name), "."))
	return n, ok && !s.roe.InScope(net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)))
}

// alnum reports whether c is an ASCII letter or digit.
func alnum(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// checkScrubbed is FuzzScrubText's oracle for one scrubbed text out.
func checkScrubbed(t *testing.T, s *Sensor, out, in string) {
	t.Helper()
	// A reverse-lookup name holds its address backwards: it is checked
	// below as the address it names, not as digits.
	plain := arpaName.ReplaceAllString(out, " ")
	var bad, good, hexBad, hexGood []span
	for i := range len(plain) {
		for j := i + 2; j <= len(plain); j++ {
			sub := plain[i:j]
			if j-i <= maxIPText {
				if ip := net.ParseIP(sub); ip != nil {
					if s.roe.InScope(ip) {
						good = append(good, span{i, j})
					} else {
						bad = append(bad, span{i, j})
					}
				} else if zeroPaddedQuad(sub) {
					bad = append(bad, span{i, j})
				}
			}
			// inet_aton forms have no length limit (zero padding): all
			// substrings between two non-alphanumeric boundaries.
			if i > 0 && alnum(plain[i-1]) || j < len(plain) && alnum(plain[j]) {
				continue
			}
			if hex, in := refHexDotted(s, sub); hex && in {
				hexGood = append(hexGood, span{i, j})
			} else if hex {
				hexBad = append(hexBad, span{i, j})
			}
		}
	}
	for _, set := range [][2][]span{{bad, good}, {hexBad, hexGood}} {
	next:
		for _, b := range set[0] {
			for _, g := range set[1] {
				if containedIn(plain, b, g) {
					continue next
				}
			}
			t.Fatalf("out-of-scope address %q left in %q (from %q)", plain[b.i:b.j], out, in)
		}
	}
	for _, name := range arpaName.FindAllString(out, -1) {
		if ip := arpaAddr(name); ip == nil || !s.roe.InScope(ip) {
			t.Fatalf("out-of-scope or undecodable reverse name %q left in %q (from %q)", name, out, in)
		}
	}
}

// TestAtonAddr checks the inet_aton decoder against the forms BSD and glibc
// accept and refuse.
func TestAtonAddr(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.1": "192.168.1.1", "3232235777": "192.168.1.1",
		"192.168.257": "192.168.1.1", "192.11010305": "192.168.1.1",
		"0xC0.0xA8.1.1": "192.168.1.1", "0xC0A80101": "192.168.1.1",
		"0300.0250.0001.0001": "192.168.1.1", "4294967295": "255.255.255.255",
		"4294967296": "", "1.2.3.256": "", "256.1": "", "08": "", "0x": "",
		"1.2.3.4.5": "", "1..2": "",
	} {
		got := ""
		if ip := atonAddr(in); ip != nil {
			got = ip.String()
		}
		if got != want {
			t.Errorf("atonAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestScrubInetAton: inet_aton forms are redacted where only an address is
// written so, and in a name a resolver reads, but a number elsewhere stays.
func TestScrubInetAton(t *testing.T) {
	s := &Sensor{roe: loadTestROE(t)}
	for in, want := range map[string]string{
		"via 0xC0.0xA8.1.1 and 0xa.0.0.5":  "via [out of scope] and 0xa.0.0.5",
		"host.0x8.0x8.8.8.lan":             "host.[out of scope].lan",
		"flags 0x0002, rev 42, 0xC0A80101": "flags 0x0002, rev 42, 0xC0A80101",
		"Windows 10.0.19041":               "Windows 10.0.19041",
	} {
		if got := s.scrubName(in); got != want {
			t.Errorf("scrubName(%q) = %q, want %q", in, got, want)
		}
	}
	for host, keep := range map[string]bool{
		"0XC0A80101": false, "192.168.257.": false, "167772165": true, "99999999999": true,
	} {
		ev := model.Event{Hostname: host, Query: host, Device: "2960", Service: host + "<20>",
			Summary: "llmnr query " + host + " for 2960, also 3232235777"}
		s.scopeFacts(&ev)
		if keep != (ev.Hostname == host) || keep != (ev.Query == host) {
			t.Errorf("%q: hostname %q, query %q, want kept=%v", host, ev.Hostname, ev.Query, keep)
		}
		if keep != strings.Contains(ev.Summary, host) || ev.Device != "2960" ||
			keep != strings.Contains(ev.Service, host) {
			t.Errorf("%q: summary %q, service %q, device %q", host, ev.Summary, ev.Service, ev.Device)
		}
		// Another spelling of a dropped address (both are 192.168.1.1) goes too.
		if again := strings.Contains(ev.Summary, "3232235777"); again != keep {
			t.Errorf("%q: summary %q", host, ev.Summary)
		}
	}
}

// TestScrubIPv6Tail: with an IPv6 scope, an out-of-scope IPv4 written as the
// tail of an in-scope IPv6 address is still redacted (a reader sees it), while
// the rest of an in-scope address is kept.
func TestScrubIPv6Tail(t *testing.T) {
	_, scope, _ := net.ParseCIDR("2001:db8::/32")
	out := func(ip net.IP) bool { return !scope.Contains(ip) }
	if got := scrubInside("2001:db8::192.168.1.1", out); !strings.Contains(got, outOfScope) || strings.Contains(got, "192.168.1.1") {
		t.Errorf("scrubInside = %q, want the IPv4 tail redacted", got)
	}
	if got := scrubInside("2001:db8::1:80", out); got != "2001:db8::1:80" {
		t.Errorf("scrubInside = %q, want an in-scope address kept", got)
	}
}
