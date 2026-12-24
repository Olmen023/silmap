package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"silmap/internal/sensor"
)

func ptrRec(name, ptr string) layers.DNSResourceRecord {
	return layers.DNSResourceRecord{Name: []byte(name), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 4500, PTR: []byte(ptr)}
}

func txtRec(name string, kv ...string) layers.DNSResourceRecord {
	rr := layers.DNSResourceRecord{Name: []byte(name), Type: layers.DNSTypeTXT, Class: 0x8001, TTL: 4500}
	for _, s := range kv {
		rr.TXTs = append(rr.TXTs, []byte(s))
	}
	return rr
}

// In a RAOP (AirPlay audio) record "md" lists metadata types, not the model.
func TestMDNSRAOPMetadataIsNotAModel(t *testing.T) {
	raop := txtRec("A1B2C3D4E5F6@Lounge._RAOP._tcp.local", "cn=0,1,2,3", "md=0,1,2", "am=AppleTV5,3")
	airplay := txtRec("Lounge._airplay._tcp.local", "model=AppleTV5,3")
	cast := txtRec("Chromecast-1._googlecast._tcp.local", "md=Chromecast")
	own := []layers.DNSResourceRecord{aRec("Lounge.local", net.IP{10, 9, 0, 5})}
	for _, c := range []struct {
		name string
		ans  []layers.DNSResourceRecord
		want string
	}{
		{"raop only", []layers.DNSResourceRecord{raop}, ""},
		{"raop then airplay", []layers.DNSResourceRecord{raop, airplay}, "AppleTV5,3"},
		{"googlecast", []layers.DNSResourceRecord{cast}, "Chromecast"},
	} {
		ev, ok := edgeParse(MDNS{}, attribMDNS(t, c.ans, own))
		if !ok || ev.Device != c.want {
			t.Errorf("%s: ok=%v Device = %q, want %q", c.name, ok, ev.Device, c.want)
		}
	}
}

// A host listing two of its own addresses under its name is still one host;
// another name in the response makes the services ambiguous.
func TestMDNSOneNameSeveralAddresses(t *testing.T) {
	ans := []layers.DNSResourceRecord{ptrRec("_ipp._tcp.local", "nas._ipp._tcp.local")}
	for _, c := range []struct{ other, service string }{{"nas.local", "printer"}, {"NAS.local", "printer"}, {"mac.local", ""}} {
		for _, extra := range [][]layers.DNSResourceRecord{
			{aRec("nas.local", net.IP{10, 9, 0, 5}), aRec(c.other, net.IP{10, 9, 0, 6})},
			{aRec(c.other, net.IP{10, 9, 0, 6}), aRec("nas.local", net.IP{10, 9, 0, 5})},
		} {
			ev, ok := edgeParse(MDNS{}, attribMDNS(t, ans, extra))
			if !ok || ev.Hostname != "nas.local" || ev.Service != c.service {
				t.Errorf("second address of %s: ok=%v host=%q service=%q, want nas.local and %q", c.other, ok, ev.Hostname, ev.Service, c.service)
			}
		}
	}
}

func TestMDNSLinkLocalAndGlobalAddress(t *testing.T) {
	aaaa := func(ip string) layers.DNSResourceRecord {
		return layers.DNSResourceRecord{Name: []byte("mac.local"), Type: layers.DNSTypeAAAA, Class: 0x8001, TTL: 120, IP: net.ParseIP(ip)}
	}
	d := &layers.DNS{QR: true, AA: true,
		Answers:     []layers.DNSResourceRecord{ptrRec("_smb._tcp.local", "mac._smb._tcp.local"), txtRec("mac._device-info._tcp.local", "model=MacBookPro18,3")},
		Additionals: []layers.DNSResourceRecord{aaaa("fe80::5"), aaaa("2001:db8:1::5")}}
	mac, _ := net.ParseMAC(ndpEthSrc)
	eth := &layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0xfb}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, NextHeader: layers.IPProtocolUDP, HopLimit: 255, SrcIP: net.ParseIP("fe80::5"), DstIP: net.ParseIP("ff02::fb")}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	ev, ok := MDNS{}.Parse(sensor.Frame{Iface: "eth0", Data: serialize(t, eth, ip, udp, gopacket.Payload(serialize(t, d)))})
	if !ok || ev.Hostname != "mac.local" || ev.Service != "smb" || ev.Device != "MacBookPro18,3" {
		t.Errorf("ok=%v event=%+v, want mac.local, smb, MacBookPro18,3", ok, ev)
	}
}

// The service comes from the service type, never from the instance name.
func TestServiceLabelIgnoresInstanceName(t *testing.T) {
	for in, want := range map[string]string{
		"office_printer._http._tcp.local":    "http",
		"backup_smb._nfs._tcp.local":         "nfs",
		"a._ipp.b._http._tcp.local":          "http",
		"x._printer._tcp.y._http._tcp.local": "http",
		"My._tcp box._ipp._udp.local":        "printer",
		"_printer._sub._http._tcp.local":     "printer",
		"_universal._sub._ipp._tcp.local":    "printer",
	} {
		if got := serviceLabel(in); got != want {
			t.Errorf("serviceLabel(%q) = %q, want %q", in, got, want)
		}
	}
}
