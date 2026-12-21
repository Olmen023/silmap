package protocols

import (
	"net"
	"testing"

	"github.com/google/gopacket/layers"
)

func TestLLDPMgmtIP(t *testing.T) {
	v4 := lldpMgmtIP(layers.LLDPMgmtAddress{Subtype: layers.IANAAddressFamilyIPV4, Address: []byte{10, 0, 0, 2}})
	if v4 != "10.0.0.2" {
		t.Errorf("IPv4 mgmt = %q, want 10.0.0.2", v4)
	}
	v6addr := net.ParseIP("fe80::1").To16()
	v6 := lldpMgmtIP(layers.LLDPMgmtAddress{Subtype: layers.IANAAddressFamilyIPV6, Address: []byte(v6addr)})
	if v6 != "fe80::1" {
		t.Errorf("IPv6 mgmt = %q, want fe80::1", v6)
	}
	// An IPv4-mapped IPv6 address would read as the IPv4 host 10.0.0.5.
	mapped := net.ParseIP("::ffff:10.0.0.5").To16()
	if got := lldpMgmtIP(layers.LLDPMgmtAddress{Subtype: layers.IANAAddressFamilyIPV6, Address: []byte(mapped)}); got != "" {
		t.Errorf("IPv4-mapped IPv6 mgmt = %q, want empty", got)
	}
	// Wrong length and unknown family yield "".
	if got := lldpMgmtIP(layers.LLDPMgmtAddress{Subtype: layers.IANAAddressFamilyIPV4, Address: []byte{1, 2}}); got != "" {
		t.Errorf("malformed IPv4 mgmt = %q, want empty", got)
	}
	if got := lldpMgmtIP(layers.LLDPMgmtAddress{Subtype: layers.IANAAddressFamilyDNS}); got != "" {
		t.Errorf("non-IP mgmt = %q, want empty", got)
	}
}

func TestMDNSHostnameAndService(t *testing.T) {
	// firstHostname prefers an A/AAAA record over other answers and questions.
	d := &layers.DNS{
		Questions: []layers.DNSQuestion{{Name: []byte("_afpovertcp._tcp.local")}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("_afpovertcp._tcp.local"), Type: layers.DNSTypePTR},
			{Name: []byte("nas.local"), Type: layers.DNSTypeA},
		},
	}
	if got := firstHostname(d); got != "nas.local" {
		t.Errorf("firstHostname = %q, want nas.local (A record preferred)", got)
	}
	if got := mdnsService(d); got != "afp" {
		t.Errorf("mdnsService = %q, want afp (from the question)", got)
	}
	// A service-type enumeration question does not shadow the real service after it.
	enum := &layers.DNS{
		Questions: []layers.DNSQuestion{{Name: []byte("_services._dns-sd._udp.local")}},
		Answers:   []layers.DNSResourceRecord{{Name: []byte("_ipp._tcp.local"), Type: layers.DNSTypePTR}},
	}
	if got := mdnsService(enum); got != "printer" {
		t.Errorf("mdnsService past enumeration = %q, want printer", got)
	}

	// Falls back to the first question name when there is no A/AAAA answer.
	q := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte("host.local")}}}
	if got := firstHostname(q); got != "host.local" {
		t.Errorf("firstHostname(question-only) = %q, want host.local", got)
	}
	// With no A/AAAA answer and no question, a non-service answer name is the
	// host; a service-type answer name is skipped.
	ans := &layers.DNS{Answers: []layers.DNSResourceRecord{
		{Name: []byte("_ipp._tcp.local"), Type: layers.DNSTypePTR},
		{Name: []byte("nas.local"), Type: layers.DNSTypeTXT},
	}}
	if got := firstHostname(ans); got != "nas.local" {
		t.Errorf("firstHostname(answers-only) = %q, want nas.local", got)
	}
	// No names at all → empty.
	if got := firstHostname(&layers.DNS{}); got != "" {
		t.Errorf("firstHostname(empty) = %q, want empty", got)
	}
}

// These exercise the pure classification helpers each parser relies on, across
// their branches, independently of frame decoding.

func TestServiceLabel(t *testing.T) {
	cases := map[string]string{
		"_afpovertcp._tcp.local":  "afp",
		"_smb._tcp.local":         "smb",
		"_ssh._tcp.local":         "ssh",
		"_sftp-ssh._tcp.local":    "ssh",
		"_airplay._tcp.local":     "airplay",
		"_raop._tcp.local":        "raop",
		"_googlecast._tcp.local":  "googlecast",
		"_ipp._tcp.local":         "printer",
		"_pdl-datastream._tcp":    "printer",
		"_device-info._tcp.local": "device-info",
		"_companion-link._tcp":    "apple-companion",
		"_hap._tcp.local":         "homekit",
		"_workstation._tcp.local": "workstation",
		"_rfb._tcp.local":         "vnc",
		"_http._tcp.local":        "http",
		"_custom._tcp.local":      "custom", // generic leading token
		"b._dns-sd._udp.local":    "",       // RFC 6763 domain enumeration
		"_dns-sd._udp.local":      "",       // leading label (HasPrefix branch)
		"host.local":              "",       // not a service type
		"":                        "",
	}
	for in, want := range cases {
		if got := serviceLabel(in); got != want {
			t.Errorf("serviceLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLLDPRole(t *testing.T) {
	cases := []struct {
		caps layers.LLDPCapabilities
		want string
	}{
		{layers.LLDPCapabilities{Router: true}, "network-device"},
		{layers.LLDPCapabilities{Bridge: true}, "network-device"},
		{layers.LLDPCapabilities{WLANAP: true}, "wifi-ap"},
		{layers.LLDPCapabilities{Phone: true}, "phone"},
		{layers.LLDPCapabilities{StationOnly: true}, "workstation"},
		{layers.LLDPCapabilities{Bridge: true, Phone: true}, "phone"},
		{layers.LLDPCapabilities{Bridge: true, WLANAP: true}, "wifi-ap"},
		{layers.LLDPCapabilities{Router: true, Phone: true}, "network-device"},
		{layers.LLDPCapabilities{}, ""},
	}
	for _, c := range cases {
		// Enabled caps preferred; also check the system-cap fallback.
		if got := lldpRole(layers.LLDPSysCapabilities{EnabledCap: c.caps}); got != c.want {
			t.Errorf("lldpRole(enabled %+v) = %q, want %q", c.caps, got, c.want)
		}
		if got := lldpRole(layers.LLDPSysCapabilities{SystemCap: c.caps}); got != c.want {
			t.Errorf("lldpRole(system %+v) = %q, want %q", c.caps, got, c.want)
		}
	}
}

func TestCDPRole(t *testing.T) {
	cases := []struct {
		caps layers.CDPCapabilities
		want string
	}{
		{layers.CDPCapabilities{L3Router: true}, "network-device"},
		{layers.CDPCapabilities{L2Switch: true}, "network-device"},
		{layers.CDPCapabilities{TBBridge: true}, "network-device"},
		{layers.CDPCapabilities{IsPhone: true}, "phone"},
		{layers.CDPCapabilities{IsHost: true}, "workstation"},
		{layers.CDPCapabilities{L2Switch: true, IsPhone: true}, "phone"},
		{layers.CDPCapabilities{L3Router: true, IsPhone: true}, "network-device"},
		{layers.CDPCapabilities{}, ""},
	}
	for _, c := range cases {
		if got := cdpRole(c.caps); got != c.want {
			t.Errorf("cdpRole(%+v) = %q, want %q", c.caps, got, c.want)
		}
	}
}

func TestWSDLabelAndAction(t *testing.T) {
	labels := map[string]string{
		"wprt:PrintDeviceType": "printer",
		"scan:ScannerType":     "scanner",
		"NetworkVideoDevice":   "camera",
		"pub:Computer":         "wsd-computer",
		"wsdp:Device":          "wsd-device",
		"":                     "",
	}
	for in, want := range labels {
		if got := wsdLabel(in); got != want {
			t.Errorf("wsdLabel(%q) = %q, want %q", in, got, want)
		}
	}
	actions := map[string]string{
		"a/hello":          "hello",
		"a/bye":            "bye",
		"x probematch y":   "probematch",
		"x resolvematch y": "resolvematch",
		"nothing":          "",
	}
	for in, want := range actions {
		if got := wsdAction(in); got != want {
			t.Errorf("wsdAction(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSSDPDeviceLabel(t *testing.T) {
	cases := map[string]string{
		"urn:schemas-upnp-org:device:MediaServer:1":           "dlna-mediaserver",
		"urn:schemas-upnp-org:device:MediaRenderer:1":         "dlna-renderer",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1": "igd-router",
		"urn:schemas-upnp-org:device:Printer:1":               "printer",
		"urn:schemas-upnp-org:device:Basic:1":                 "upnp",
		"":                                                    "",
	}
	for in, want := range cases {
		if got := ssdpDeviceLabel(in); got != want {
			t.Errorf("ssdpDeviceLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestParserProtocols checks every parser reports a non-empty, distinct
// protocol name — covering the Protocol() methods and guarding the registry
// against a duplicate or empty identifier.
func TestParserProtocols(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range allParsers() {
		proto := string(p.Protocol())
		if proto == "" {
			t.Errorf("%T reports an empty protocol", p)
		}
		if seen[proto] {
			t.Errorf("duplicate protocol identifier %q", proto)
		}
		seen[proto] = true
	}
	if len(seen) != len(allParsers()) {
		t.Errorf("got %d distinct protocols for %d parsers", len(seen), len(allParsers()))
	}
}

func TestBrowseOp(t *testing.T) {
	cases := map[byte]string{
		0x01: "host-announce",
		0x02: "announce-request",
		0x08: "election",
		0x0c: "domain-announce",
		0x0d: "master-announce",
		0x0f: "local-master-announce",
		0x55: "announce", // unknown opcode → generic
	}
	for op, want := range cases {
		if got := browseOp(op); got != want {
			t.Errorf("browseOp(%#x) = %q, want %q", op, got, want)
		}
	}
}

func TestBrowseOSVersionAndRole(t *testing.T) {
	versions := map[[2]byte]string{
		{5, 1}:  "Windows XP",
		{6, 1}:  "Windows 7 / Server 2008 R2",
		{10, 0}: "Windows 10/11 / Server 2016+",
		{7, 9}:  "Windows 7.9", // unknown -> numeric
		{0, 0}:  "",            // absent
	}
	for v, want := range versions {
		if got := browseOSVersion(v[0], v[1]); got != want {
			t.Errorf("browseOSVersion(%d,%d) = %q, want %q", v[0], v[1], got, want)
		}
	}
	roles := map[uint32]string{
		0x00000008: "dc",          // SV_TYPE_DOMAIN_CTRL
		0x00000010: "dc",          // SV_TYPE_DOMAIN_BAKCTRL
		0x0000000a: "dc",          // PDC also announces the server bit
		0x00000020: "",            // SV_TYPE_TIME_SOURCE alone is no role
		0x00000022: "server",      // time source + server is a plain server
		0x00000002: "server",      // server
		0x00000001: "workstation", // workstation
		0x00000000: "",            // nothing
		0x00011003: "workstation", // Windows 10 desktop: Server bit too, but no SERVER_NT
		0x00009003: "server",      // Windows Server: SV_TYPE_SERVER_NT wins over Workstation
	}
	for flags, want := range roles {
		if got := serverTypeRole(flags); got != want {
			t.Errorf("serverTypeRole(%#x) = %q, want %q", flags, got, want)
		}
	}
}
