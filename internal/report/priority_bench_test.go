package report

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"silmap/internal/model"
)

// syntheticInventory builds n hosts (documentation/private addresses,
// locally administered MACs); every host is a server or network device so the
// priority list has n entries, and every fifth one has a hostname and OS.
func syntheticInventory(n int) Inventory {
	hosts := make([]model.Host, n)
	for i := range hosts {
		h := model.Host{
			IP:   fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff),
			MAC:  fmt.Sprintf("02:00:%02x:%02x:%02x:%02x", (i>>24)&0xff, (i>>16)&0xff, (i>>8)&0xff, i&0xff),
			Role: "server",
		}
		if i%2 == 1 {
			h.Role = "network-device"
		}
		if i%5 == 0 {
			h.Hostnames = []string{fmt.Sprintf("host%d", i)}
			h.OS = "Linux"
		}
		hosts[i] = h
	}
	return Inventory{
		Hosts:       hosts,
		Gateways:    []string{hosts[0].IP},
		DNSServers:  []string{hosts[5].IP},
		DHCPServers: []string{"192.0.2.1"},
	}
}

// TestPriorityTargetsMatchesPerIPAnnotation proves, line by line, that the
// single annotateIPs call gives the same text as annotating each IP on its own
// (the old behaviour): a misaligned annotated[i] / order[i] would fail here.
func TestPriorityTargetsMatchesPerIPAnnotation(t *testing.T) {
	inv := syntheticInventory(200)
	got := priorityTargets(inv)
	if len(got) != len(inv.Hosts)+1 { // every host plus the DHCP-only 192.0.2.1
		t.Fatalf("got %d lines, want %d", len(got), len(inv.Hosts)+1)
	}
	// Expected order: gateway, DHCP, DNS, then the remaining hosts.
	order := []string{inv.Gateways[0], inv.DHCPServers[0], inv.DNSServers[0]}
	for _, h := range inv.Hosts {
		if h.IP != order[0] && h.IP != order[2] {
			order = append(order, h.IP)
		}
	}
	for i, line := range got {
		ip, _, _ := strings.Cut(line, " ")
		if ip != order[i] {
			t.Fatalf("line %d starts with %q, want %q", i, ip, order[i])
		}
		want := annotateIPs([]string{ip}, inv, mdText, mdText)[0] + " — "
		if !strings.HasPrefix(line, want) {
			t.Fatalf("line %d = %q, want prefix %q", i, line, want)
		}
	}
}

func BenchmarkRender(b *testing.B) {
	inv := syntheticInventory(10000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Render(io.Discard, "markdown", inv, inv.Hosts, false); err != nil {
			b.Fatal(err)
		}
	}
}
