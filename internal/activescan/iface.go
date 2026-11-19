package activescan

import (
	"fmt"
	"net"
)

// LocalIface returns the hardware address and first IPv4 address of the named
// interface, for use as the ARP sender fields. It fails if the interface has
// no usable IPv4 address.
func LocalIface(name string) (net.HardwareAddr, net.IP, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, nil, fmt.Errorf("interface %q: %w", name, err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, nil, fmt.Errorf("addresses of %q: %w", name, err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if v4 := ipn.IP.To4(); v4 != nil {
				return ifi.HardwareAddr, v4, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("interface %q has no IPv4 address", name)
}
