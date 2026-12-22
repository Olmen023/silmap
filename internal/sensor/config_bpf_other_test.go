//go:build linux && cgo

package sensor_test

import "testing"

// requirePcap is a no-op: libpcap is linked in.
func requirePcap(t *testing.T) { t.Helper() }
