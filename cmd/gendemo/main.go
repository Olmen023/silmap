// Command gendemo writes a small, self-contained demo capture that exercises
// silmap's main features offline: several hosts, an OS guess, a flagged VM, the
// DHCP-leaked infrastructure, an HSRP virtual gateway, an IP conflict (possible
// ARP spoofing) and an LLMNR poisoning candidate. It is a development/demo aid,
// not part of the silmap binary. The frames themselves live in internal/demo,
// shared with the README example test.
//
//	go run ./cmd/gendemo testdata/demo.pcap
//
// With -ipv6 it writes the synthetic IPv6 sample capture instead (a router and
// a dual-stack workstation: Router Advertisement, Neighbor Discovery, ARP and
// DHCPv6), to try the opt-in ipv6_link_local scope:
//
//	go run ./cmd/gendemo -ipv6 testdata/demo-ipv6.pcap
package main

import (
	"fmt"
	"os"
	"strings"

	"silmap/internal/demo"
)

const usage = "usage: gendemo [-ipv6] [path]"

// parseArgs reads the documented forms only: gendemo [path] and
// gendemo -ipv6 [path]. Anything else (extra arguments, another flag, -ipv6
// after the path, -ipv6=true) is an error.
func parseArgs(args []string) (write func(string) error, out string, err error) {
	write, out = demo.Write, "testdata/demo.pcap"
	if len(args) > 0 && args[0] == "-ipv6" {
		write, out, args = demo.WriteIPv6, "testdata/demo-ipv6.pcap", args[1:]
	}
	switch {
	case len(args) > 1:
		return nil, "", fmt.Errorf("unexpected argument %q\n%s", args[1], usage)
	case len(args) == 1 && strings.HasPrefix(args[0], "-"):
		return nil, "", fmt.Errorf("unknown option %q\n%s", args[0], usage)
	case len(args) == 1:
		out = args[0]
	}
	return write, out, nil
}

func main() {
	write, out, err := parseArgs(os.Args[1:])
	if err == nil {
		err = write(out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gendemo:", err)
		os.Exit(1)
	}
	fmt.Println("gendemo: wrote", out)
}
