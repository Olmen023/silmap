package sensor

import (
	"net"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// arpaName is a reverse-lookup name and the labels before it.
var arpaName = regexp.MustCompile(`(?i)[0-9a-z.]+\.(in-addr|ip6)\.arpa`)

// FuzzScrubText checks the sensor's free-text scrub, the ROE barrier for
// names and summaries: the result of scrubName is stable when scrubbed again,
// fits the correlator's cap, no reverse-lookup name left in it decodes to an
// out-of-scope address, and no substring of it is an out-of-scope IP or a
// zero-padded dotted quad — unless strictly inside an in-scope address
// ("0.0.0.50" in "10.0.0.50"). The oracle tries every substring, by brute
// force, rather than the scrub's own runs. The scope is 10.0.0.0/24.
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
		// A reverse-lookup name holds its address backwards: it is checked
		// below as the address it names, not as digits.
		plain := arpaName.ReplaceAllString(out, " ")
		var bad, good []span
		for i := range len(plain) {
			for j := i + 2; j <= len(plain) && j-i <= maxIPText; j++ {
				sub := plain[i:j]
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
		}
	next:
		for _, b := range bad {
			for _, g := range good {
				if containedIn(plain, b, g) {
					continue next
				}
			}
			t.Fatalf("out-of-scope address %q left in %q (from %q)", plain[b.i:b.j], out, in)
		}
		for _, name := range arpaName.FindAllString(out, -1) {
			if ip := arpaAddr(name); ip == nil || !s.roe.InScope(ip) {
				t.Fatalf("out-of-scope or undecodable reverse name %q left in %q (from %q)", name, out, in)
			}
		}
	})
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
