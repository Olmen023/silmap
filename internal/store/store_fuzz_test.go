package store

import (
	"reflect"
	"sort"
	"testing"
)

// FuzzWantedCapsAndStrings drives a stream of AddWantedName, AddWantedIP and
// AddNetFact calls, with hostile strings (invalid UTF-8, NUL, bidi controls,
// SQL-looking text) and the caps lowered to a handful, into Memory and an
// in-memory SQLite database (same SQL, no disk), and checks that both agree
// and match a hand-written tally of the cap rules. That tally mirrors
// Memory's AddWantedName logic, so it is a parity check between the two
// backends and a byte-exact round-trip check, not an independent model:
//
//   - the stored strings come back byte for byte, in both backends (a hostile
//     name is never altered or merged with another by the database);
//   - never more than the cap is stored: names, queriers per name, wanted IPs;
//   - Truncated() counts exactly the NEW elements refused at the cap, with no
//     count for a duplicate, an empty value or an unrelated key;
//   - Memory and SQLite agree on everything they report.
//
// The core parity fuzzer covers the event path with small alphabets; this one
// covers the Store API directly with arbitrary strings and the caps hit.
func FuzzWantedCapsAndStrings(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17}, "FILESRV", "10.0.0.9")
	f.Add([]byte{0, 0, 0, 8, 8, 16, 24, 32, 40, 48, 56, 64, 72}, "wpad\x00", "x'); DROP TABLE wanted_names;--")
	f.Add([]byte{1, 1, 1, 2, 9, 17, 25, 33, 41, 49, 57, 65, 73}, "\xff\xfe\xc0\x80", "\u202ename")
	f.Add([]byte{2, 10, 18, 26, 34, 42, 50, 58, 66, 74, 82}, "gateway", "10.0.0.1")
	f.Add([]byte{0, 3, 3, 3, 11, 11, 19, 19, 27, 27, 35, 35, 43}, "Name", "name")
	f.Add([]byte{}, "", "")

	f.Fuzz(func(t *testing.T, ops []byte, a, b string) {
		if len(ops) > 24 {
			ops = ops[:24]
		}
		lowerCap(t, &wantedNameCap, 3)
		lowerCap(t, &querierCap, 2)
		lowerCap(t, &wantedIPCap, 4)

		// The pool mixes the fuzzed strings with fixed short ones, so the
		// caps are reached and values repeat.
		pool := []string{a, b, a + b, "", "n1", "n2", "n3", "N1"}
		pick := func(x byte) string { return pool[int(x>>3)%len(pool)] }

		mem := NewMemory()
		defer mem.Close()
		sq, err := OpenSQLite(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer sq.Close()

		// Tally of the cap rules, mirroring Memory (see the doc comment).
		wanted := map[string]map[string]bool{}
		ips := map[string]bool{}
		facts := map[NetFact]bool{}
		trunc := map[string]int{}

		for i, op := range ops {
			v := pick(op)
			w := pick(ops[(i+1)%len(ops)])
			switch op % 3 {
			case 0: // querier v asks for name w
				for _, s := range []Store{mem, sq} {
					if err := s.AddWantedName(v, w); err != nil {
						t.Fatalf("AddWantedName(%q,%q): %v", v, w, err)
					}
				}
				if w == "" {
					break
				}
				qs := wanted[w]
				if qs == nil {
					if len(wanted) >= wantedNameCap {
						trunc[truncWantedNames]++
						break
					}
					qs = map[string]bool{}
					wanted[w] = qs
				}
				if v != "" && !qs[v] {
					if len(qs) >= querierCap {
						trunc[truncWantedQueriers]++
						break
					}
					qs[v] = true
				}
			case 1:
				for _, s := range []Store{mem, sq} {
					if err := s.AddWantedIP(v); err != nil {
						t.Fatalf("AddWantedIP(%q): %v", v, err)
					}
				}
				if v == "" || ips[v] {
					break
				}
				if len(ips) >= wantedIPCap {
					trunc[truncWantedIPs]++
					break
				}
				ips[v] = true
			default: // fact kind v = value w (kind cap is the 256 const: only dedupe)
				for _, s := range []Store{mem, sq} {
					if err := s.AddNetFact(v, w); err != nil {
						t.Fatalf("AddNetFact(%q,%q): %v", v, w, err)
					}
				}
				if v != "" && w != "" {
					facts[NetFact{Kind: v, Value: w}] = true
				}
			}
		}

		wantNames := make([]string, 0, len(wanted))
		wantQueriers := map[string][]string{}
		for n, qs := range wanted {
			wantNames = append(wantNames, n)
			l := []string{}
			for q := range qs {
				l = append(l, q)
			}
			sort.Strings(l)
			wantQueriers[n] = l
		}
		sort.Strings(wantNames)
		wantIPs := make([]string, 0, len(ips))
		for ip := range ips {
			wantIPs = append(wantIPs, ip)
		}
		sort.Strings(wantIPs)
		wantFacts := make([]NetFact, 0, len(facts))
		for nf := range facts {
			wantFacts = append(wantFacts, nf)
		}
		sort.Slice(wantFacts, func(i, j int) bool {
			if wantFacts[i].Kind != wantFacts[j].Kind {
				return wantFacts[i].Kind < wantFacts[j].Kind
			}
			return wantFacts[i].Value < wantFacts[j].Value
		})
		if len(trunc) == 0 {
			trunc = nil
		}

		if len(wantNames) > wantedNameCap || len(wantIPs) > wantedIPCap {
			t.Fatalf("tally exceeds the caps: %d names, %d ips", len(wantNames), len(wantIPs))
		}
		for name, s := range map[string]Store{"memory": mem, "sqlite": sq} {
			if got := sortedCopy(s.WantedNames()); !sameStrings(got, wantNames) {
				t.Errorf("%s WantedNames = %q, want %q", name, got, wantNames)
			}
			gotQ := s.WantedQueriers()
			if len(gotQ) != len(wantQueriers) {
				t.Errorf("%s WantedQueriers = %q, want %q", name, gotQ, wantQueriers)
			}
			for n, want := range wantQueriers {
				got := sortedCopy(gotQ[n])
				if !sameStrings(got, want) {
					t.Errorf("%s queriers of %q = %q, want %q", name, n, got, want)
				}
				if len(got) > querierCap {
					t.Errorf("%s stores %d queriers of %q, cap %d", name, len(got), n, querierCap)
				}
			}
			if got := sortedCopy(s.WantedIPs()); !sameStrings(got, wantIPs) {
				t.Errorf("%s WantedIPs = %q, want %q", name, got, wantIPs)
			}
			gotF := s.NetFacts()
			if len(gotF) != len(wantFacts) || (len(gotF) > 0 && !reflect.DeepEqual(sortFacts(gotF), wantFacts)) {
				t.Errorf("%s NetFacts = %q, want %q", name, gotF, wantFacts)
			}
			if got := s.Truncated(); !reflect.DeepEqual(got, trunc) {
				t.Errorf("%s Truncated = %v, want %v", name, got, trunc)
			}
			if err := s.ReadErr(); err != nil {
				t.Errorf("%s ReadErr = %v", name, err)
			}
		}
	})
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sortFacts(in []NetFact) []NetFact {
	out := append([]NetFact{}, in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}
