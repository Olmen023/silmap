package activescan

import (
	"fmt"
	"math"
	"math/rand"
	"net"
	"testing"

	"silmap/internal/roe"
)

// perNet counts the targets inside each block.
func perNet(t *testing.T, targets []net.IP, cidrs ...string) []int {
	t.Helper()
	out := make([]int, len(cidrs))
	for i, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, ip := range targets {
			if n.Contains(ip) {
				out[i]++
			}
		}
	}
	return out
}

// TestTargetsSharesCapAmongNetworks: every authorized network gets a share of
// the cap, whatever its size or place in the list; a small one is covered whole
// and what it leaves goes to the others. Counts are per CIDR, nested ones
// included in the outer block's.
func TestTargetsSharesCapAmongNetworks(t *testing.T) {
	for _, tc := range []struct {
		cap, total int
		cidrs      []string
		want       []int
	}{
		{1024, 1024, []string{"10.0.0.0/8", "192.168.1.0/24"}, []int{770, 254}},
		{1024, 1024, []string{"192.168.1.0/24", "10.0.0.0/8"}, []int{254, 770}},
		{100, 100, []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, []int{34, 33, 33}},
		// Nested: the /24 has its own share next to the /16 that holds it.
		{100, 100, []string{"10.0.0.0/16", "10.0.200.0/24"}, []int{100, 50}},
		// Repeated and IPv4-mapped spellings are one network.
		{10, 10, []string{"10.0.0.0/24", "10.0.0.0/24", "::ffff:10.0.0.0/120", "10.1.0.0/24"}, []int{5, 5, 5, 5}},
		// The /30's broadcast address is a host of the /29, and still swept.
		{100, 6, []string{"10.0.0.0/30", "10.0.0.0/29"}, []int{3, 6}},
		{3, 3, []string{"10.0.0.0/31", "10.0.1.5/32", "10.0.2.0/24"}, []int{1, 1, 1}},
		{10, 10, []string{"0.0.0.0/0", "255.255.255.0/24"}, []int{10, 5}},
		{1024, 254, []string{"255.255.255.0/24"}, []int{254}},
	} {
		got := Targets(roeForCIDRs(t, tc.cidrs...), tc.cap)
		if n := perNet(t, got, tc.cidrs...); len(got) != tc.total || fmt.Sprint(n) != fmt.Sprint(tc.want) {
			t.Errorf("cap %d %v: %d targets %v, want %d %v", tc.cap, tc.cidrs, len(got), n, tc.total, tc.want)
		}
	}
}

// TestTargetsCeiling: a huge cap over a huge scope stops at maxEnumerate, and
// the whole scope is still sampled.
func TestTargetsCeiling(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates ~1M addresses; skipped in -short mode")
	}
	got := Targets(roeFor(t, "0.0.0.0/0"), math.MaxInt32)
	if len(got) != maxEnumerate || got[len(got)-1][0] != 255 {
		t.Errorf("%d targets ending at %v, want %d reaching the top of the space", len(got), got[len(got)-1], maxEnumerate)
	}
}

// TestTargetsAgainstNaiveReference compares random small scopes with a set
// built address by address.
func TestTargetsAgainstNaiveReference(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for range 250 {
		cidrs := make([]string, 1+rng.Intn(5))
		usable := make([]map[string]bool, len(cidrs))
		all := map[string]bool{}
		for i := range cidrs {
			bits := 24 + rng.Intn(9)
			ip := net.IPv4(10, 0, byte(rng.Intn(2)), byte(rng.Intn(256))).To4()
			cidrs[i] = fmt.Sprintf("%s/%d", ip, bits)
			_, n, _ := net.ParseCIDR(cidrs[i])
			usable[i] = map[string]bool{}
			for cur := cloneIP(n.IP); n.Contains(cur); incIP(cur) {
				if bits < 31 && (cur.Equal(n.IP) || isBroadcast(cur, n)) {
					continue
				}
				usable[i][cur.String()], all[cur.String()] = true, true
			}
		}
		r, max := roeForCIDRs(t, cidrs...), 1+rng.Intn(300)
		got := Targets(r, max)
		if len(got) != min(max, len(all)) {
			t.Fatalf("cap %d %v: %d targets, want %d", max, cidrs, len(got), min(max, len(all)))
		}
		seen := map[string]bool{}
		for _, ip := range got {
			if k := ip.String(); seen[k] || !all[k] || !r.InScope(ip) {
				t.Fatalf("cap %d %v: target %s repeated or not a usable host", max, cidrs, k)
			} else {
				seen[k] = true
			}
		}
		for i := range cidrs {
			n := 0
			for k := range usable[i] {
				if seen[k] {
					n++
				}
			}
			if floor := min(len(usable[i]), max/len(cidrs)); n < floor {
				t.Fatalf("cap %d %v: %s has %d targets, want at least %d", max, cidrs, cidrs[i], n, floor)
			}
		}
	}
}

// cloneIP, incIP and isBroadcast are the naive walk of a block.
func cloneIP(ip net.IP) net.IP {
	c := make(net.IP, len(ip))
	copy(c, ip)
	return c
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func isBroadcast(ip net.IP, n *net.IPNet) bool {
	bc := make(net.IP, len(n.IP.To4()))
	base := n.IP.Mask(n.Mask).To4()
	for i := range bc {
		bc[i] = base[i] | ^n.Mask[i]
	}
	return ip.Equal(bc)
}

// TestUnprobed: nested networks are judged by the targets they hold, whichever
// network those were chosen for, and a repeated one counts once.
func TestUnprobed(t *testing.T) {
	for _, tc := range []struct {
		cap, want int
		cidrs     []string
	}{
		{2, 0, []string{"10.0.0.0/24", "10.0.0.0/25", "10.0.0.128/25"}},
		{1, 1, []string{"10.0.0.0/24", "10.0.0.0/25", "10.0.0.128/25"}},
		{1, 2, []string{"10.0.0.0/30", "10.0.1.0/30", "10.0.1.0/30", "10.0.2.0/30"}},
		{4, 0, []string{"10.0.0.0/30", "10.0.1.0/30", "fe80::/64"}},
		{4, 0, nil},
	} {
		if got := Unprobed(&roe.ROE{InScopeCIDRs: tc.cidrs}, tc.cap); got != tc.want {
			t.Errorf("Unprobed(%v, %d) = %d; want %d", tc.cidrs, tc.cap, got, tc.want)
		}
	}
}
