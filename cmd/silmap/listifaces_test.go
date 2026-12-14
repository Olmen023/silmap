package main

import (
	"errors"
	"strings"
	"testing"

	"silmap/internal/sensor"
)

// TestRunListInterfaces checks the -list-ifaces output: one line per interface,
// name<TAB>description<TAB>addresses, without touching the real pcap backend.
func TestRunListInterfaces(t *testing.T) {
	orig := listInterfaces
	t.Cleanup(func() { listInterfaces = orig })
	listInterfaces = func() ([]sensor.IfaceInfo, error) {
		return []sensor.IfaceInfo{
			{Name: `\Device\NPF_{0001}`, Description: "Ethernet", Addrs: []string{"10.0.0.5", "fe80::1"}},
			{Name: `\Device\NPF_{0002}`, Description: "Loopback", Addrs: []string{"127.0.0.1"}},
			{Name: `\Device\NPF_{0003}`, Description: "", Addrs: nil},
		}, nil
	}
	out := captureStdout(t, func() {
		if err := runListInterfaces(); err != nil {
			t.Fatal(err)
		}
	})
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3:\n%s", len(lines), out)
	}
	want := []string{
		"\\Device\\NPF_{0001}\tEthernet\t10.0.0.5,fe80::1",
		"\\Device\\NPF_{0002}\tLoopback\t127.0.0.1",
		"\\Device\\NPF_{0003}\t\t",
	}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("line %d = %q, want %q", i, lines[i], w)
		}
	}
}

// TestRunListInterfacesError: a failing listing surfaces the error (the caller
// exits non-zero).
func TestRunListInterfacesError(t *testing.T) {
	orig := listInterfaces
	t.Cleanup(func() { listInterfaces = orig })
	listInterfaces = func() ([]sensor.IfaceInfo, error) {
		return nil, errors.New("no pcap backend")
	}
	if err := runListInterfaces(); err == nil || !strings.Contains(err.Error(), "no pcap backend") {
		t.Fatalf("err = %v, want the listing error", err)
	}
}
