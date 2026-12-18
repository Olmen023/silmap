package protocols

import (
	"sort"
	"testing"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

func protoSet(ps []sensor.Parser) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, string(p.Protocol()))
	}
	sort.Strings(out)
	return out
}

// TestFuzzCasesCoverDefault fails when a parser is registered in Default
// without fuzz seeds in fuzzCases (or the other way round), so a new parser
// cannot ship unfuzzed.
func TestFuzzCasesCoverDefault(t *testing.T) {
	var fuzzed []sensor.Parser
	for _, c := range fuzzCases(t) {
		fuzzed = append(fuzzed, c.parser)
	}
	got, want := protoSet(fuzzed), protoSet(Default(true))
	if len(got) != len(want) {
		t.Fatalf("fuzzCases has %d parsers, Default(true) has %d\nfuzz: %v\ndefault: %v", len(got), len(want), got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("fuzzCases and Default(true) differ\nfuzz: %v\ndefault: %v", got, want)
		}
	}
}

// TestDefaultIPv6Gate pins that exactly the four IPv6 parsers appear, and only
// with the opt-in: swapping one of them into the base list must fail.
func TestDefaultIPv6Gate(t *testing.T) {
	v6 := map[string]bool{
		string(model.ProtoNDP): true, string(model.ProtoDHCPv6): true,
		string(model.ProtoRIPng): true, string(model.ProtoMLD): true,
	}
	off := map[string]bool{}
	for _, p := range protoSet(Default(false)) {
		if v6[p] {
			t.Errorf("Default(false) contains IPv6 parser %q", p)
		}
		off[p] = true
	}
	added := map[string]bool{}
	for _, p := range protoSet(Default(true)) {
		if !off[p] {
			added[p] = true
		}
	}
	if len(added) != len(v6) {
		t.Fatalf("Default(true) adds %v, want exactly %v", added, v6)
	}
	for p := range v6 {
		if !added[p] {
			t.Fatalf("Default(true) adds %v, want exactly %v", added, v6)
		}
	}
}
