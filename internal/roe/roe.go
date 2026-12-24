// Package roe loads and enforces the Rules of Engagement that gate silmap.
//
// The sensor refuses to start without a valid, unexpired ROE. The ROE pins
// the tool to authorized interfaces and in-scope networks and caps how long
// it may capture. This is infrastructure, not decoration: it is the seam
// where authorization is turned into a runtime constraint.
package roe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

// ROE is the parsed Rules of Engagement for one engagement.
type ROE struct {
	Engagement        string    `json:"engagement"`
	Operator          string    `json:"operator"`
	Interfaces        []string  `json:"interfaces"`
	InScopeCIDRs      []string  `json:"in_scope_cidrs"`
	MaxCaptureMinutes int       `json:"max_capture_minutes"`
	ExpiresAt         time.Time `json:"expires_at"`
	// IPv6LinkLocal (opt-in, off by default) authorizes IPv6 link-local
	// addresses (fe80::/10) seen through an authorized interface, in addition
	// to InScopeCIDRs. A link-local source address never leaves its link, so
	// it names a machine on that interface's segment; one carried inside a
	// payload (an LLDP management address, an mDNS record) may belong to
	// another link of the same device. The ROE does not bind addresses to
	// interfaces, so the same fe80:: address seen on two authorized segments is
	// one address to it. Global IPv6 addresses stay in scope only through an
	// IPv6 entry in InScopeCIDRs. Off, the ROE behaves as before this field
	// existed.
	IPv6LinkLocal bool `json:"ipv6_link_local,omitempty"`

	nets []*net.IPNet
}

// linkLocal6 is fe80::/10, the IPv6 link-local unicast range.
var linkLocal6 = &net.IPNet{IP: net.ParseIP("fe80::"), Mask: net.CIDRMask(10, 128)}

// isLinkLocal6 reports whether ip is an IPv6 (not IPv4 or IPv4-mapped)
// link-local unicast address. net.IP.IsLinkLocalUnicast is not used: it is
// also true for IPv4 169.254.0.0/16, which the ROE must not authorize here.
// The length and To4 checks are defence in depth: linkLocal6.Contains already
// refuses IPv4 and IPv4-mapped addresses.
func isLinkLocal6(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip.To4() == nil && linkLocal6.Contains(ip)
}

// Load reads, compiles and validates an ROE file. A returned ROE is safe
// to enforce; any error means the sensor must not start.
func Load(path string) (*ROE, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read roe: %w", err)
	}
	return parse(b)
}

// parse decodes, compiles and validates the bytes of an ROE file.
func parse(b []byte) (*ROE, error) {
	// Windows PowerShell 5.1 writes a UTF-8 byte order mark, which
	// encoding/json refuses. One, at the start, is dropped before every check,
	// so they all read the same bytes; anything else still fails.
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	var r ROE
	// Decode strictly: an unknown or misspelled key is rejected rather than
	// silently ignored. This is a fail-closed gate, so an operator who adds a
	// field they believe narrows the scope (a typo'd key, or an unsupported
	// directive like "out_of_scope_cidrs") must get an error, not a silent
	// capture that is broader than they intended.
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("parse roe: %w", err)
	}
	// Reject trailing content after the JSON object: a second object or stray
	// data means the file is not what it appears, so refuse rather than enforce
	// only the first value.
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("parse roe: unexpected trailing data after the ROE object")
	}
	if err := checkKeys(b); err != nil {
		return nil, err
	}
	if err := r.compile(); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// roeKeys lists the JSON keys of the ROE, taken from the struct tags so the
// list cannot drift from the struct.
var roeKeys = func() []string {
	t := reflect.TypeOf(ROE{})
	var keys []string
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			keys = append(keys, name)
		}
	}
	return keys
}()

// checkKeys rejects a top-level key that is not a ROE key written exactly (byte
// for byte, after JSON unescaping: "\u0069nterfaces" is the same key), and a key
// that appears twice. encoding/json matches keys without
// regard to case (Unicode folds included: the long s for s, the Kelvin sign for
// k) and lets the last duplicate win, so a key not written as intended could
// silently change the scope. It runs after the strict decode, which has already
// refused unknown keys and so fixed the error text for them; the ROE has no
// nested objects, so only the top level is walked.
func checkKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil {
		return fmt.Errorf("parse roe: %w", err)
	} else if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("parse roe: ROE must be a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("parse roe: %w", err)
		}
		key, _ := tok.(string)
		if !slices.Contains(roeKeys, key) {
			for _, k := range roeKeys {
				if strings.EqualFold(key, k) {
					return fmt.Errorf("parse roe: key %q must be written %q", key, k)
				}
			}
			return fmt.Errorf("parse roe: unknown key %q", key)
		}
		if seen[key] {
			return fmt.Errorf("parse roe: duplicate key %q", key)
		}
		seen[key] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil { // the value
			return fmt.Errorf("parse roe: %w", err)
		}
	}
	return nil
}

func (r *ROE) compile() error {
	r.nets = nil
	for _, c := range r.InScopeCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return fmt.Errorf("invalid in_scope_cidr %q: %w", c, err)
		}
		r.nets = append(r.nets, n)
	}
	return nil
}

// maxCaptureMinutes is the largest time-box, in minutes, that fits in a
// time.Duration (about 292 years).
const maxCaptureMinutes = int64(math.MaxInt64 / time.Minute)

// Validate fails closed: every required field must be present and the
// engagement must not be expired.
func (r *ROE) Validate() error {
	switch {
	case r.Engagement == "":
		return fmt.Errorf("roe: engagement is required")
	case r.Operator == "":
		return fmt.Errorf("roe: operator is required")
	case len(r.Interfaces) == 0:
		return fmt.Errorf("roe: at least one authorized interface is required")
	case len(r.nets) == 0:
		return fmt.Errorf("roe: at least one in_scope_cidr is required")
	case r.MaxCaptureMinutes <= 0:
		return fmt.Errorf("roe: max_capture_minutes must be > 0")
	case int64(r.MaxCaptureMinutes) > maxCaptureMinutes:
		// Larger values overflow time.Duration and wrap to a negative or
		// arbitrary time-box, so refuse them instead of enforcing garbage.
		return fmt.Errorf("roe: max_capture_minutes must be at most %d", maxCaptureMinutes)
	case r.ExpiresAt.IsZero():
		return fmt.Errorf("roe: expires_at is required")
	case r.Expired():
		return fmt.Errorf("roe: engagement expired at %s", r.ExpiresAt.Format(time.RFC3339))
	}
	return nil
}

// Expired reports whether the engagement window has closed.
func (r *ROE) Expired() bool { return time.Now().After(r.ExpiresAt) }

// InterfaceAllowed reports whether iface is on the authorized list.
func (r *ROE) InterfaceAllowed(iface string) bool {
	for _, i := range r.Interfaces {
		if i == iface {
			return true
		}
	}
	return false
}

// InScope reports whether ip falls inside any authorized network, or is an
// IPv6 link-local address when IPv6LinkLocal is set.
func (r *ROE) InScope(ip net.IP) bool {
	if r.IPv6LinkLocal && isLinkLocal6(ip) {
		return true
	}
	for _, n := range r.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// PrefixInScope reports whether the whole of prefix lies inside one
// authorized network: "10.0.0.128/25" under 10.0.0.0/24 does, the supernet
// "10.0.0.0/8" does not, although its address is in scope. A prefix that
// spans two adjacent authorized networks is not inside either one and is
// refused (fail closed), as is an IPv4 prefix under an IPv4-mapped IPv6 ROE
// entry ("::ffff:10.0.0.0/120"), whose mask is 128 bits long. With
// IPv6LinkLocal, a prefix inside fe80::/10 is in scope too.
func (r *ROE) PrefixInScope(prefix *net.IPNet) bool {
	pOnes, pBits := prefix.Mask.Size()
	if r.IPv6LinkLocal && pBits == 8*net.IPv6len && pOnes >= 10 && isLinkLocal6(prefix.IP) {
		return true
	}
	for _, n := range r.nets {
		nOnes, nBits := n.Mask.Size()
		if nBits == pBits && nOnes <= pOnes && n.Contains(prefix.IP) {
			return true
		}
	}
	return false
}

// MaxCaptureDuration is the hard time-box for a capture session.
func (r *ROE) MaxCaptureDuration() time.Duration {
	return time.Duration(r.MaxCaptureMinutes) * time.Minute
}

// CaptureDeadline is the instant a capture started at now must stop: the
// earlier of the time-box (now + MaxCaptureDuration) and the engagement's own
// expiry. The time-box caps a single session, but authorization ends at
// ExpiresAt regardless, so a capture must never run past it even when the
// time-box would allow more. Fail-closed: the tighter bound wins.
func (r *ROE) CaptureDeadline(now time.Time) time.Time {
	box := now.Add(r.MaxCaptureDuration())
	if r.ExpiresAt.Before(box) {
		return r.ExpiresAt
	}
	return box
}
