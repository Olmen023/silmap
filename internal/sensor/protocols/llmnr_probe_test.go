package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket/layers"
)

// TestLLMNRUniquenessProbeNotQuery checks that a type-ANY query (RFC 4795
// section 4.1 uniqueness verification of the sender's own name) is neither a
// Query — it is no poisoning candidate — nor the sender's hostname, while an
// A/AAAA lookup of the same name still is a Query and a reverse name keeps
// its reverse-query handling.
func TestLLMNRUniquenessProbeNotQuery(t *testing.T) {
	src := net.IP{10, 0, 0, 57}
	question := func(name string, typ layers.DNSType) *layers.DNS {
		return &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte(name), Type: typ, Class: layers.DNSClassIN}}}
	}

	t.Run("ANY probe", func(t *testing.T) {
		ev := llmnrEvent(t, src, 50001, 5355, question("wkstn-07", llmnrTypeANY))
		if ev.Query != "" {
			t.Errorf("Query = %q, want empty (a uniqueness probe is no poisoning candidate)", ev.Query)
		}
		if ev.Hostname != "" {
			t.Errorf("Hostname = %q, want empty (the claim is still tentative)", ev.Hostname)
		}
		if want := "llmnr uniqueness probe for wkstn-07"; ev.Summary != want {
			t.Errorf("Summary = %q, want %q", ev.Summary, want)
		}
		if ev.SrcIP != "10.0.0.57" {
			t.Errorf("SrcIP = %q, want 10.0.0.57", ev.SrcIP)
		}
		if ev.SrcMAC != "22:33:44:55:66:aa" {
			t.Errorf("SrcMAC = %q, want 22:33:44:55:66:aa", ev.SrcMAC)
		}
	})

	for _, typ := range []layers.DNSType{layers.DNSTypeA, layers.DNSTypeAAAA} {
		t.Run("lookup "+typ.String(), func(t *testing.T) {
			ev := llmnrEvent(t, src, 50001, 5355, question("wkstn-07", typ))
			if ev.Query != "wkstn-07" {
				t.Errorf("Query = %q, want wkstn-07", ev.Query)
			}
			if want := "llmnr query for wkstn-07"; ev.Summary != want {
				t.Errorf("Summary = %q, want %q", ev.Summary, want)
			}
		})
	}

	t.Run("reverse ANY", func(t *testing.T) {
		const name = "57.0.0.10.in-addr.arpa"
		ev := llmnrEvent(t, src, 50001, 5355, question(name, llmnrTypeANY))
		if ev.Query != "" {
			t.Errorf("Query = %q, want empty", ev.Query)
		}
		if want := "llmnr reverse query for " + name; ev.Summary != want {
			t.Errorf("Summary = %q, want %q", ev.Summary, want)
		}
	})
}
