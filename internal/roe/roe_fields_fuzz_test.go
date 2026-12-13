package roe

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

// FuzzROEFields builds the ROE document from typed fields, so nearly every
// input is well-formed JSON and reaches compile and Validate (odd CIDRs,
// empty names, non-positive or overflowing time-boxes, past and future
// expiry), which FuzzLoad's byte mutations mostly fail to reach. Checked:
//
//   - fields that are plainly invalid are rejected: empty engagement or
//     operator, max_capture_minutes <= 0 or above what a time.Duration holds,
//     an expiry at least an hour in the past, a CIDR net.ParseCIDR refuses;
//   - an accepted ROE expires after the instant taken before parsing, and
//     every listed CIDR parses and has its network address in scope.
//
// It does not re-check the capture deadline or the required-field promises
// that FuzzLoad already covers.
func FuzzROEFields(f *testing.F) {
	f.Add("E", "o", "eth0", "10.0.0.0/30", "10.0.0.8/29", 30, int64(24))
	f.Add("E", "o", "", "10.0.0.0/30", "10.0.0.8/30", 30, int64(24))
	f.Add("E", "o", "eth0", "10.0.0.0/30", "fe80::/10", 1, int64(1))
	f.Add("E", "o", "eth0", "10.0.0.5/32", "::ffff:10.0.0.6/127", 153722867, int64(24))
	f.Add("E", "o", "eth0", "10.0.0.0/24", "10.0.1.0/24", 30, int64(-2))
	f.Add("", "o", "eth0", "10.0.0.0/24", "10.0.1.0/24", 30, int64(24))
	f.Add("E", "", "eth0", "10.0.0.0/24", "10.0.1.0/24", -5, int64(24))
	f.Add("E", "o", "eth0", "10.0.0.0/24", "not-a-cidr", 30, int64(24))

	f.Fuzz(func(t *testing.T, eng, op, iface, cidr1, cidr2 string, minutes int, hours int64) {
		if hours > 1<<20 || hours < -(1<<20) {
			return // keep the timestamp inside RFC 3339's year range
		}
		before := time.Now()
		data, err := json.Marshal(map[string]any{
			"engagement":          eng,
			"operator":            op,
			"interfaces":          []string{iface},
			"in_scope_cidrs":      []string{cidr1, cidr2},
			"max_capture_minutes": minutes,
			"expires_at":          before.UTC().Add(time.Duration(hours) * time.Hour).Format(time.RFC3339),
		})
		if err != nil {
			t.Fatal(err)
		}
		r, err := parse(data)
		if err != nil {
			if r != nil {
				t.Fatalf("parse returned an ROE together with error %v", err)
			}
			return
		}
		switch {
		case eng == "" || op == "":
			t.Fatalf("accepted an ROE with engagement %q, operator %q", eng, op)
		case minutes <= 0 || int64(minutes) > maxCaptureMinutes:
			t.Fatalf("accepted max_capture_minutes=%d", minutes)
		case hours <= -1:
			t.Fatalf("accepted an expiry %d h in the past", -hours)
		}
		if !r.ExpiresAt.After(before) {
			t.Fatalf("accepted ROE expires at %v, not after %v", r.ExpiresAt, before)
		}
		for _, c := range r.InScopeCIDRs {
			_, n, err := net.ParseCIDR(c)
			if err != nil {
				t.Fatalf("accepted unparsable CIDR %q: %v", c, err)
			}
			if n.Contains(n.IP) && !r.InScope(n.IP) {
				t.Fatalf("%v is inside %q but InScope says no", n.IP, c)
			}
		}
	})
}
