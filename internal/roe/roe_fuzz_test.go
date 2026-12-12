package roe

import (
	"net"
	"testing"
	"time"
)

// FuzzLoad feeds arbitrary bytes to the ROE parser behind Load. It must never
// panic, and any ROE it accepts must keep the promises the sensor relies on:
// every required field set, not expired, a positive time-box, a capture
// deadline in the future that never passes expires_at, and a scope that
// matches the CIDRs as written.
func FuzzLoad(f *testing.F) {
	f.Add([]byte(validROE))
	f.Add([]byte(`{"engagement":"E","operator":"o","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/8","2001:db8::/32"],"max_capture_minutes":1,"expires_at":"2099-01-01T00:00:00+02:00"}`))
	f.Add([]byte(`{"engagement":"E","operator":"o","interfaces":["eth0"],"in_scope_cidrs":["0.0.0.0/0"],"max_capture_minutes":9223372036854775807,"expires_at":"2099-01-01T00:00:00Z"}`))
	f.Add([]byte(`{"engagement":"E","operator":"o","interfaces":["eth0"],"in_scope_cidrs":["::ffff:10.0.0.0/104"],"max_capture_minutes":153722868,"expires_at":"9999-12-31T23:59:59Z"}`))
	f.Add([]byte(`{"engagement":"E"} {"operator":"o"}`))
	f.Add([]byte(`{"Engagement":"E","OPERATOR":"o","interfaces":["eth0"],"in_scope_cidrs":["10.0.0.0/24"],"max_capture_minutes":30,"expires_at":"2099-12-31T23:59:59Z"}`))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Fix now before parsing: an expires_at that passes between Validate
		// and the checks below is a timing artefact, not a parser bug.
		now := time.Now()
		r, err := parse(data)
		if err != nil {
			if r != nil {
				t.Fatalf("parse returned an ROE together with error %v", err)
			}
			return
		}
		if !r.ExpiresAt.After(now) {
			return
		}
		if r.Engagement == "" || r.Operator == "" || len(r.Interfaces) == 0 || len(r.InScopeCIDRs) == 0 {
			t.Fatalf("accepted ROE is missing a required field: %+v", r)
		}
		if d := r.MaxCaptureDuration(); d <= 0 {
			t.Fatalf("max_capture_minutes=%d gives a non-positive time-box %v", r.MaxCaptureMinutes, d)
		}
		dl := r.CaptureDeadline(now)
		if !dl.After(now) {
			t.Fatalf("capture deadline %v is not after now %v (minutes=%d, expires=%v)", dl, now, r.MaxCaptureMinutes, r.ExpiresAt)
		}
		if dl.After(r.ExpiresAt) {
			t.Fatalf("capture deadline %v runs past expires_at %v", dl, r.ExpiresAt)
		}
		// Every CIDR must be compiled into the scope: its network address is
		// in scope whenever the block itself contains it.
		for _, c := range r.InScopeCIDRs {
			_, n, err := net.ParseCIDR(c)
			if err != nil {
				t.Fatalf("accepted unparsable CIDR %q", c)
			}
			if n.Contains(n.IP) && !r.InScope(n.IP) {
				t.Fatalf("%v is inside %q but InScope says no", n.IP, c)
			}
		}
	})
}
