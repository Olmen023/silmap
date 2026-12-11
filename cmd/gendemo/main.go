// Command gendemo writes a small, self-contained demo capture that exercises
// silmap's main features offline: several hosts, an OS guess, a flagged VM, the
// DHCP-leaked infrastructure, an HSRP virtual gateway, an IP conflict (possible
// ARP spoofing) and an LLMNR poisoning candidate. It is a development/demo aid,
// not part of the silmap binary. The frames themselves live in internal/demo,
// shared with the README example test.
//
//	go run ./cmd/gendemo testdata/demo.pcap
package main

import (
	"fmt"
	"os"

	"silmap/internal/demo"
)

func main() {
	out := "testdata/demo.pcap"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	if err := demo.Write(out); err != nil {
		fmt.Fprintln(os.Stderr, "gendemo:", err)
		os.Exit(1)
	}
	fmt.Println("gendemo: wrote", out)
}
