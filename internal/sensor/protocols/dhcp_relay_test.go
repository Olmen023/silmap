package protocols

import (
	"net"
	"slices"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/model"
	"silmap/internal/sensor"
)

// dhcpRelayDropped mirrors the parser's relay rule (RFC 1542 section 4.1.2):
// giaddr != 0 sent to UDP port 67 is dropped; relay->client (port 68) is kept.
func dhcpRelayDropped(d *layers.DHCPv4, dstPort uint16) bool {
	return len(d.RelayAgentIP) > 0 && !d.RelayAgentIP.IsUnspecified() && dstPort == 67
}

// udpDstPort returns the UDP destination port of an Ethernet frame, or 0.
func udpDstPort(data []byte) uint16 {
	pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Lazy)
	if u, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP); ok {
		return uint16(u.DstPort)
	}
	return 0
}

// dhcpFrame serializes a DHCPv4 message (op, type, giaddr, ciaddr, yiaddr and
// extra options) inside Ethernet/IPv4/UDP. Ports follow the op (request 68->67,
// reply 67->68); dhcpFrameTo overrides the destination port.
func dhcpFrame(t *testing.T, op layers.DHCPOp, msg layers.DHCPMsgType, giaddr, ciaddr, yiaddr net.IP, opts ...layers.DHCPOption) []byte {
	t.Helper()
	dst := layers.UDPPort(68)
	if op == layers.DHCPOpRequest {
		dst = 67
	}
	return dhcpFrameTo(t, dst, op, msg, giaddr, ciaddr, yiaddr, opts...)
}

func dhcpFrameTo(t *testing.T, dst layers.UDPPort, op layers.DHCPOp, msg layers.DHCPMsgType, giaddr, ciaddr, yiaddr net.IP, opts ...layers.DHCPOption) []byte {
	t.Helper()
	mac, _ := net.ParseMAC("de:ad:be:ef:00:90")
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0x11, 0x22, 0x33, 0x44, 0x55}, DstMAC: mac, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 90}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 67, DstPort: dst}
	if op == layers.DHCPOpRequest {
		udp.SrcPort = 68
	}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	d := &layers.DHCPv4{
		Operation: op, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		RelayAgentIP: giaddr, ClientIP: ciaddr, YourClientIP: yiaddr, ClientHWAddr: mac,
		Options: append(layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(msg)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("remote01")),
		}, opts...),
	}
	return serialize(t, eth, ip, udp, d)
}

func parseDHCP(t *testing.T, data []byte) (*model.Event, bool) {
	t.Helper()
	return DHCP{}.Parse(sensor.Frame{Iface: "eth0", Data: data})
}

// Relay rule (RFC 1542 section 4.1.2): giaddr != 0 to port 67 (relay->server
// and server->relay) describes a client on another subnet and is dropped;
// relay->client (dst 68) describes a local client and is kept, as is any
// message with giaddr 0 (local client->relay/server, checked by the second
// parse of every case).
func TestDHCPRelayedMessagesDropped(t *testing.T) {
	relay := net.IP{192, 168, 9, 1}.To4()
	zero := net.IP{0, 0, 0, 0}
	your := net.IP{192, 168, 9, 50}.To4()
	cases := []struct {
		name     string
		dst      layers.UDPPort
		op       layers.DHCPOp
		msg      layers.DHCPMsgType
		yi       net.IP
		wantDrop bool
	}{
		{"discover relay->server", 67, layers.DHCPOpRequest, layers.DHCPMsgTypeDiscover, zero, true},
		{"offer server->relay", 67, layers.DHCPOpReply, layers.DHCPMsgTypeOffer, your, true},
		{"nak server->relay", 67, layers.DHCPOpReply, layers.DHCPMsgTypeNak, zero, true},
		{"offer relay->client", 68, layers.DHCPOpReply, layers.DHCPMsgTypeOffer, your, false},
		{"ack relay->client", 68, layers.DHCPOpReply, layers.DHCPMsgTypeAck, your, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, ok := parseDHCP(t, dhcpFrameTo(t, c.dst, c.op, c.msg, relay, zero, c.yi))
			if ok == c.wantDrop {
				t.Fatalf("relayed %s: parsed=%v, want dropped=%v (%+v)", c.name, ok, c.wantDrop, ev)
			}
			if !c.wantDrop && c.msg == layers.DHCPMsgTypeAck && ev.SrcIP != "192.168.9.50" {
				t.Errorf("relay->client ack SrcIP = %q, want yiaddr 192.168.9.50", ev.SrcIP)
			}
			ev, ok = parseDHCP(t, dhcpFrameTo(t, c.dst, c.op, c.msg, zero, zero, c.yi))
			if !ok {
				t.Fatalf("non-relayed %s dropped", c.name)
			}
			if ev.SrcMAC != "de:ad:be:ef:00:90" || ev.Hostname != "remote01" {
				t.Errorf("non-relayed %s identity = %q/%q", c.name, ev.SrcMAC, ev.Hostname)
			}
		})
	}
}

// Router, DNS and server-id options must not publish addresses that cannot be
// a host: 0.0.0.0, 255.255.255.255, multicast and loopback are filtered, the
// real ones next to them are kept.
func TestDHCPInfraDropsNonHostAddresses(t *testing.T) {
	bad := [][]byte{{0, 0, 0, 0}, {255, 255, 255, 255}, {224, 0, 0, 251}, {239, 1, 2, 3}, {127, 0, 0, 1}}
	for _, b := range bad {
		good := []byte{10, 0, 0, 1}
		list := slices.Concat(b, good)
		zero := net.IP{0, 0, 0, 0}
		data := dhcpFrame(t, layers.DHCPOpReply, layers.DHCPMsgTypeOffer, zero, zero, net.IP{10, 0, 0, 90}.To4(),
			layers.NewDHCPOption(layers.DHCPOptRouter, list),
			layers.NewDHCPOption(layers.DHCPOptDNS, list),
			layers.NewDHCPOption(layers.DHCPOptServerID, b),
		)
		ev, ok := parseDHCP(t, data)
		if !ok {
			t.Fatalf("%v: offer not parsed", net.IP(b))
		}
		if !slices.Equal(ev.Routers, []string{"10.0.0.1"}) || !slices.Equal(ev.Resolvers, []string{"10.0.0.1"}) {
			t.Errorf("%v: routers=%v dns=%v, want only 10.0.0.1", net.IP(b), ev.Routers, ev.Resolvers)
		}
		if ev.DHCPServer != "" {
			t.Errorf("%v: DHCPServer = %q, want empty", net.IP(b), ev.DHCPServer)
		}
	}
}

// A ciaddr/yiaddr that is unspecified, broadcast, multicast or loopback must
// not become SrcIP (the MAC identity is still reported).
func TestDHCPBogusClientAddressNotSrcIP(t *testing.T) {
	zero := net.IP{0, 0, 0, 0}
	for _, a := range []net.IP{{255, 255, 255, 255}, {224, 0, 0, 251}, {127, 0, 0, 1}} {
		a = a.To4()
		ev, ok := parseDHCP(t, dhcpFrame(t, layers.DHCPOpRequest, layers.DHCPMsgTypeRequest, zero, a, zero))
		if !ok || ev.SrcIP != "" || ev.SrcMAC == "" {
			t.Errorf("ciaddr %v: ok=%v ev=%+v, want MAC only", a, ok, ev)
		}
		ev, ok = parseDHCP(t, dhcpFrame(t, layers.DHCPOpReply, layers.DHCPMsgTypeAck, zero, zero, a))
		if !ok || ev.SrcIP != "" || ev.SrcMAC == "" {
			t.Errorf("yiaddr %v: ok=%v ev=%+v, want MAC only", a, ok, ev)
		}
	}
}
