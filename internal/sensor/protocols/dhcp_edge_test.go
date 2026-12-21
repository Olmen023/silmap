package protocols

import (
	"testing"

	"github.com/google/gopacket/layers"
)

// TestDHCPEdgeNoIdentity checks that a Discover with hardware length 0 and no
// ciaddr/yiaddr yields neither a MAC nor an IP, and is dropped.
func TestDHCPEdgeNoIdentity(t *testing.T) {
	data := dhcpFrame(t, layers.DHCPOpRequest, layers.DHCPMsgTypeDiscover, nil, nil, nil)
	if ev, ok := parseDHCP(t, data); !ok || ev.SrcMAC == "" {
		t.Fatalf("the base Discover is not accepted with a MAC: ok=%v ev=%+v", ok, ev)
	}
	const dhcpHlen = 14 + 20 + 8 + 2 // Ethernet + IPv4 + UDP + op/htype
	data[dhcpHlen] = 0
	if ev, ok := parseDHCP(t, data); ok {
		t.Errorf("Discover with no MAC or IP was accepted: %+v", ev)
	}
}
