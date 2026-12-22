package roe

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// write drops content into a temp ROE file and returns its path.
func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "roe.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A valid ROE that expires far in the future.
const validROE = `{
  "engagement": "ACME-2026",
  "operator": "analyst",
  "interfaces": ["eth0", "eth1"],
  "in_scope_cidrs": ["10.0.0.0/24", "192.168.1.0/24"],
  "max_capture_minutes": 30,
  "expires_at": "2099-12-31T23:59:59Z"
}`

func TestLoadValid(t *testing.T) {
	r, err := Load(write(t, validROE))
	if err != nil {
		t.Fatalf("valid ROE rejected: %v", err)
	}
	if r.Engagement != "ACME-2026" || r.Operator != "analyst" {
		t.Errorf("fields = %q/%q, want ACME-2026/analyst", r.Engagement, r.Operator)
	}
	if r.MaxCaptureDuration() != 30*time.Minute {
		t.Errorf("MaxCaptureDuration = %v, want 30m", r.MaxCaptureDuration())
	}
}

// TestValidateFailClosed checks that every missing-required-field variant and
// an expired engagement are rejected: the gate fails closed.
func TestValidateFailClosed(t *testing.T) {
	cases := map[string]string{
		"missing engagement": `{"operator":"h","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`,
		"missing operator":   `{"engagement":"E","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`,
		"no interfaces":      `{"engagement":"E","operator":"h","interfaces":[],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`,
		"no cidrs":           `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":[],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`,
		// ipv6_link_local adds to a scope, it is not one.
		"no cidrs, link-local on": `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":[],"ipv6_link_local":true,"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`,
		"zero minutes":            `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":0,"expires_at":"2099-12-31T23:59:59Z"}`,
		"no expiry":               `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30}`,
		"expired":                 `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2000-01-01T00:00:00Z"}`,
		"time-box overflow":       `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":153722868,"expires_at":"2099-12-31T23:59:59Z"}`,
	}
	for name, body := range cases {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: expected ROE to be rejected, but Load succeeded", name)
		}
	}
}

// TestTimeBoxLimit checks the largest max_capture_minutes that still fits in
// a time.Duration is accepted and gives a positive time-box; one more is
// rejected by TestValidateFailClosed.
func TestTimeBoxLimit(t *testing.T) {
	r, err := Load(write(t, `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":153722867,"expires_at":"2099-12-31T23:59:59Z"}`))
	if err != nil {
		t.Fatalf("largest valid time-box rejected: %v", err)
	}
	if d := r.MaxCaptureDuration(); d <= 0 {
		t.Fatalf("MaxCaptureDuration = %v, want > 0", d)
	}
}

// TestStrictDecodeRejectsUnknownAndTrailing checks the gate refuses an ROE
// with an unknown/misspelled key (which could otherwise silently widen the
// effective scope), one with stray data after the object, a document that is
// not an object, and a field of an unexpected type.
func TestStrictDecodeRejectsUnknownAndTrailing(t *testing.T) {
	cases := map[string]string{
		// A directive the operator believes restricts scope, but silmap does not
		// support: it must error, not be silently ignored.
		"unknown field": `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z","out_of_scope_cidrs":["10.0.0.5/32"]}`,
		// A misspelled required key leaves the real field at its zero value.
		"misspelled key": `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidr":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`,
		// Stray second object after the ROE.
		"trailing data": `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}{"engagement":"X"}`,
		// Not an object at all.
		"array document": `[` + validROE + `]`,
	}
	// A field of an unexpected type must fail to decode, never be coerced:
	// one case per decoder involved (an int, a time.Time, a string list).
	for _, c := range [][2]string{
		{`"max_capture_minutes": 30`, `"max_capture_minutes": "30"`},
		{`"expires_at": "2099-12-31T23:59:59Z"`, `"expires_at": "2099-12-31"`},
		{`"interfaces": ["eth0", "eth1"]`, `"interfaces": "eth0"`},
	} {
		body := strings.Replace(validROE, c[0], c[1], 1)
		if body == validROE {
			t.Fatalf("type case %q does not match validROE", c[0])
		}
		cases["wrong type: "+c[1]] = body
	}
	for name, body := range cases {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: expected ROE to be rejected, but Load succeeded", name)
		}
	}
}

// TestCaptureDeadline checks the capture deadline is the earlier of the
// time-box and the engagement expiry, so a session cannot run past the
// authorized window even when the time-box would allow more.
func TestCaptureDeadline(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

	// Expiry far in the future: the 30-minute time-box governs.
	far := &ROE{MaxCaptureMinutes: 30, ExpiresAt: now.Add(24 * time.Hour)}
	if got := far.CaptureDeadline(now); !got.Equal(now.Add(30 * time.Minute)) {
		t.Errorf("deadline = %v, want time-box %v", got, now.Add(30*time.Minute))
	}

	// Expiry sooner than the time-box: expiry governs, so capture stops early.
	soon := &ROE{MaxCaptureMinutes: 30, ExpiresAt: now.Add(5 * time.Minute)}
	if got := soon.CaptureDeadline(now); !got.Equal(now.Add(5 * time.Minute)) {
		t.Errorf("deadline = %v, want expiry %v", got, now.Add(5*time.Minute))
	}
}

func TestInvalidCIDRRejected(t *testing.T) {
	body := `{"engagement":"E","operator":"h","interfaces":["eth0"],"in_scope_cidrs":["not-a-cidr"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`
	if _, err := Load(write(t, body)); err == nil {
		t.Error("expected an invalid CIDR to be rejected at compile time")
	}
}

func TestMalformedJSONAndMissingFile(t *testing.T) {
	if _, err := Load(write(t, `{not json`)); err == nil {
		t.Error("malformed JSON should be rejected")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.json")); err == nil {
		t.Error("a missing ROE file should be an error")
	}
}

func TestInScope(t *testing.T) {
	r, err := Load(write(t, validROE))
	if err != nil {
		t.Fatal(err)
	}
	in := []string{"10.0.0.1", "10.0.0.254", "192.168.1.50"}
	out := []string{"10.0.1.1", "192.168.2.1", "8.8.8.8"}
	for _, s := range in {
		if !r.InScope(net.ParseIP(s)) {
			t.Errorf("InScope(%s) = false, want true", s)
		}
	}
	for _, s := range out {
		if r.InScope(net.ParseIP(s)) {
			t.Errorf("InScope(%s) = true, want false", s)
		}
	}
}

// TestInScopeIPv6 checks that an ROE with an IPv6 CIDR scopes IPv6 addresses,
// so a dual-stack engagement works (mDNS/LLMNR can arrive over IPv6).
func TestInScopeIPv6(t *testing.T) {
	const dual = `{
	  "engagement": "ACME-2026", "operator": "analyst",
	  "interfaces": ["eth0"],
	  "in_scope_cidrs": ["10.0.0.0/24", "fd00:dead:beef::/48"],
	  "max_capture_minutes": 30, "expires_at": "2099-12-31T23:59:59Z"
	}`
	r, err := Load(write(t, dual))
	if err != nil {
		t.Fatalf("dual-stack ROE rejected: %v", err)
	}
	for _, s := range []string{"fd00:dead:beef::1", "fd00:dead:beef:1234::abcd", "10.0.0.5"} {
		if !r.InScope(net.ParseIP(s)) {
			t.Errorf("InScope(%s) = false, want true", s)
		}
	}
	for _, s := range []string{"fd00:dead:beer::1", "2001:db8::1", "10.0.1.1"} {
		if r.InScope(net.ParseIP(s)) {
			t.Errorf("InScope(%s) = true, want false", s)
		}
	}
}

func TestInterfaceAllowed(t *testing.T) {
	r, err := Load(write(t, validROE))
	if err != nil {
		t.Fatal(err)
	}
	if !r.InterfaceAllowed("eth0") || !r.InterfaceAllowed("eth1") {
		t.Error("authorized interfaces eth0/eth1 should be allowed")
	}
	if r.InterfaceAllowed("eth2") || r.InterfaceAllowed("") {
		t.Error("unauthorized interface should be rejected")
	}
}

func TestExpired(t *testing.T) {
	r := &ROE{ExpiresAt: time.Now().Add(-time.Hour)}
	if !r.Expired() {
		t.Error("a past expiry should report Expired() == true")
	}
	r.ExpiresAt = time.Now().Add(time.Hour)
	if r.Expired() {
		t.Error("a future expiry should report Expired() == false")
	}
}

// TestPrefixInScope: a route prefix is in scope only when it lies wholly
// inside one authorized network.
func TestPrefixInScope(t *testing.T) {
	r := &ROE{}
	for _, c := range []string{"10.0.0.0/24", "10.0.1.0/24", "2001:db8::/32"} {
		_, n, _ := net.ParseCIDR(c)
		r.nets = append(r.nets, n)
	}
	for prefix, want := range map[string]bool{
		"10.0.0.0/24": true, "10.0.0.128/25": true, "10.0.1.7/32": true,
		"10.0.0.0/8": false, "10.0.0.0/23": false, "172.16.0.0/12": false,
		"2001:db8:1::/48": true, "2001::/16": false, "::ffff:10.0.0.0/120": false,
	} {
		_, n, err := net.ParseCIDR(prefix)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.PrefixInScope(n); got != want {
			t.Errorf("PrefixInScope(%s) = %v, want %v", prefix, got, want)
		}
	}
}

// TestIPv6LinkLocalOptIn: ipv6_link_local is off by default (an existing ROE
// keeps its scope) and, when set, authorizes fe80::/10 only — not IPv4
// link-local, not IPv4-mapped addresses, not other IPv6 — while the CIDRs
// still apply.
func TestIPv6LinkLocalOptIn(t *testing.T) {
	const base = `{
	  "engagement": "ACME-2026", "operator": "analyst",
	  "interfaces": ["eth0"],
	  "in_scope_cidrs": ["10.0.0.0/24"],
	  "max_capture_minutes": 30, "expires_at": "2099-12-31T23:59:59Z"%s
	}`
	off, err := Load(write(t, strings.Replace(base, "%s", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	on, err := Load(write(t, strings.Replace(base, "%s", `, "ipv6_link_local": true`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if off.IPv6LinkLocal || !on.IPv6LinkLocal {
		t.Fatalf("IPv6LinkLocal = %v/%v, want false (absent) / true", off.IPv6LinkLocal, on.IPv6LinkLocal)
	}
	for _, s := range []string{"fe80::1", "fe80::200:5eff:fe00:53", "febf:ffff::1"} {
		if off.InScope(net.ParseIP(s)) {
			t.Errorf("off: InScope(%s) = true, want false", s)
		}
		if !on.InScope(net.ParseIP(s)) {
			t.Errorf("on: InScope(%s) = false, want true", s)
		}
	}
	for _, s := range []string{"169.254.1.1", "::ffff:169.254.1.1", "fec0::1", "fe7f::1", "2001:db8::1", "ff02::1", "::1", "10.0.1.1"} {
		if on.InScope(net.ParseIP(s)) {
			t.Errorf("on: InScope(%s) = true, want false", s)
		}
	}
	if !on.InScope(net.ParseIP("10.0.0.7")) {
		t.Error("on: an address in in_scope_cidrs is no longer in scope")
	}
	for _, c := range []struct {
		cidr   string
		on, in bool
	}{
		{"fe80::/64", true, true},
		{"fe80::/10", true, true},
		{"fe80::/9", true, false}, // wider than fe80::/10
		{"fe80::/64", false, false},
		{"2001:db8::/64", true, false},
	} {
		_, n, err := net.ParseCIDR(c.cidr)
		if err != nil {
			t.Fatal(err)
		}
		r := off
		if c.on {
			r = on
		}
		if got := r.PrefixInScope(n); got != c.in {
			t.Errorf("PrefixInScope(%s) with ipv6_link_local=%v = %v, want %v", c.cidr, c.on, got, c.in)
		}
	}
}

// TestKeysMustBeExactAndUnique: encoding/json matches keys without regard to
// case (Unicode folds too) and lets the last duplicate win; the loader must
// refuse both, since an ROE read differently from how it was written could
// widen the scope.
func TestKeysMustBeExactAndUnique(t *testing.T) {
	const tail = `"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"`
	const head = `"engagement":"E","operator":"o"`
	cases := []struct{ name, body, want string }{
		{"duplicate, same case", `{` + head + `,"interfaces":["eth0"],"interfaces":["eth1"],` + tail + `}`, `duplicate key "interfaces"`},
		{"mis-cased key", `{` + head + `,"INTERFACES":["eth0"],` + tail + `}`, `key "INTERFACES" must be written "interfaces"`},
		{"unicode fold (long s)", `{` + head + `,"interface` + "\u017f" + `":["eth0"],` + tail + `}`, `must be written "interfaces"`},
		{"null document", `null`, "ROE must be a JSON object"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(write(t, c.body))
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.HasPrefix(err.Error(), "parse roe: ") {
				t.Fatalf("Load error = %v, want one containing %q", err, c.want)
			}
		})
	}
	// Every key the struct declares is accepted when written exactly once.
	all := `{` + head + `,"interfaces":["eth0"],"ipv6_link_local":true,` + tail + `}`
	if _, err := Load(write(t, all)); err != nil {
		t.Fatalf("exact keys rejected: %v", err)
	}
	// The shipped example still loads.
	if _, err := Load(filepath.Join("..", "..", "configs", "roe.example.json")); err != nil && !strings.Contains(err.Error(), "expired") {
		t.Fatalf("configs/roe.example.json: %v", err)
	}
}
