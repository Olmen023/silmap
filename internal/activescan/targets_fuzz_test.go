package activescan

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"silmap/internal/roe"
)

// FuzzTargets builds up to three small in-scope blocks, written as plain IPv4,
// IPv4-mapped IPv6 or pure IPv6, and checks Targets against an independent
// netip reference. Every target must be a unique IPv4 host of some block,
// never a block's network or broadcast address (for masks shorter than /31),
// at most max of them, and all of them when the scope fits under max.
func FuzzTargets(f *testing.F) {
	f.Add([]byte{10, 0, 0, 0, 6, 0}, uint8(0))                            // 10.0.0.0/26
	f.Add([]byte{10, 0, 0, 0, 4, 1}, uint8(0))                            // ::ffff:10.0.0.0/120
	f.Add([]byte{10, 0, 0, 0, 0, 0, 10, 0, 0, 128, 7, 1}, uint8(20))      // overlap, capped
	f.Add([]byte{192, 168, 1, 7, 11, 0, 192, 168, 1, 9, 12, 2}, uint8(1)) // /31, /32, IPv6
	f.Fuzz(func(t *testing.T, spec []byte, maxByte uint8) {
		var cidrs []string
		var ref []netip.Prefix // IPv4 prefixes Targets must cover
		for i := 0; i+6 <= len(spec) && len(cidrs) < 3; i += 6 {
			b := spec[i : i+6]
			addr := netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
			bits := 20 + int(b[4])%13 // /20../32 keeps each block small
			switch b[5] % 3 {
			case 0:
				cidrs = append(cidrs, fmt.Sprintf("%s/%d", addr, bits))
				ref = append(ref, netip.PrefixFrom(addr, bits).Masked())
			case 1:
				cidrs = append(cidrs, fmt.Sprintf("::ffff:%s/%d", addr, bits+96))
				ref = append(ref, netip.PrefixFrom(addr, bits).Masked())
			case 2: // pure IPv6: an ARP sweep must ignore it
				cidrs = append(cidrs, fmt.Sprintf("2001:db8::%x/%d", b[0], 96+bits))
			}
		}
		if len(cidrs) == 0 {
			return
		}

		want := map[netip.Addr]bool{}
		for _, p := range ref {
			first := p.Addr()
			last := lastAddr(p)
			for a := first; p.Contains(a); a = a.Next() {
				if p.Bits() < 31 && (a == first || a == last) {
					continue
				}
				want[a] = true
				if a == last {
					break
				}
			}
		}

		max := int(maxByte)
		got := Targets(&roe.ROE{InScopeCIDRs: cidrs}, max)
		if max <= 0 {
			max = DefaultMaxTargets
		}
		if len(got) > max {
			t.Fatalf("%v: %d targets exceed max %d", cidrs, len(got), max)
		}
		seen := map[netip.Addr]bool{}
		for _, ip := range got {
			if len(ip) != net.IPv4len {
				t.Fatalf("%v: target %v is not a 4-byte IPv4 address", cidrs, ip)
			}
			a, _ := netip.AddrFromSlice(ip)
			if seen[a] {
				t.Fatalf("%v: duplicate target %v", cidrs, a)
			}
			seen[a] = true
			if !want[a] {
				t.Fatalf("%v: target %v is not a usable host of any block", cidrs, a)
			}
		}
		if len(want) <= max && len(got) != len(want) {
			t.Fatalf("%v: %d targets, want all %d usable hosts (max %d)", cidrs, len(got), len(want), max)
		}
		if len(want) > max && len(got) != max {
			t.Fatalf("%v: %d targets, want exactly max %d of %d hosts", cidrs, len(got), max, len(want))
		}
	})
}

// lastAddr returns the highest address of an IPv4 prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	for i := range a {
		host := 32 - p.Bits() - 8*(3-i)
		switch {
		case host >= 8:
			a[i] = 0xff
		case host > 0:
			a[i] |= byte(1<<host - 1)
		}
	}
	return netip.AddrFrom4(a)
}
