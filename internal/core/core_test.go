package core

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// failingStore embeds a real store but fails to persist observations, to check
// the correlator propagates a store error instead of swallowing it.
type failingStore struct {
	*store.Memory
}

var errPersist = errors.New("disk full")

func (failingStore) SaveObservation(model.Event) error { return errPersist }

func TestCorrelatorPropagatesStoreError(t *testing.T) {
	c := New(failingStore{store.NewMemory()})
	ch := make(chan model.Event, 1)
	ch <- model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.5", SrcMAC: "aa:bb:cc:00:00:05", Timestamp: time.Now()}
	close(ch)
	if err := c.Consume(ch); !errors.Is(err, errPersist) {
		t.Errorf("Consume error = %v, want %v (store error must propagate)", err, errPersist)
	}
}

func findHost(hosts []model.Host, ip string) *model.Host {
	for i := range hosts {
		if hosts[i].IP == ip {
			return &hosts[i]
		}
	}
	return nil
}

// TestCorrelatorCorroboratesOS feeds three independent OS signals for one host
// — a DHCP vendor class, a Windows Browser announcement and the initial TTL —
// and checks they corroborate into a single high-confidence Windows guess.
func TestCorrelatorCorroboratesOS(t *testing.T) {
	st := store.NewMemory()
	c := New(st)

	now := time.Now()
	mac := "de:ad:be:ef:00:70"
	ch := make(chan model.Event, 4)
	ch <- model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: "10.0.0.70", SrcMAC: mac, Timestamp: now}
	// DHCP vendor class "MSFT 5.0" (Windows 0.9) AND initial TTL 128 (Windows 0.5).
	ch <- model.Event{Protocol: model.ProtoDHCP, Iface: "eth0", SrcIP: "10.0.0.70", SrcMAC: mac, OSHint: "MSFT 5.0", TTL: 128, Timestamp: now}
	// Browser announcement carrying a Windows version (Windows 0.9).
	ch <- model.Event{Protocol: model.ProtoBrowser, Iface: "eth0", SrcIP: "10.0.0.70", SrcMAC: mac, OSHint: "Windows 7 / Server 2008 R2", Timestamp: now}
	close(ch)

	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}

	h := findHost(st.Hosts(), "10.0.0.70")
	if h == nil {
		t.Fatal("host 10.0.0.70 not found")
	}
	if h.OS != "Windows" {
		t.Errorf("OS = %q, want Windows", h.OS)
	}
	// Three distinct signals back the family: dhcp, browser and ttl:128.
	if len(h.OSSignals) != 3 {
		t.Errorf("OS signals = %v, want 3 (dhcp, browser, ttl:128)", h.OSSignals)
	}
	// The vendor-class/version detail is kept in the signal, not flattened.
	joined := strings.Join(h.OSSignals, " ")
	if !strings.Contains(joined, "dhcp:MSFT 5.0") || !strings.Contains(joined, "browser:Windows 7") {
		t.Errorf("OS signals = %v, want the vendor class and OS version kept in the signal", h.OSSignals)
	}
	// Noisy-OR of agreeing signals must exceed any single one (0.9).
	if h.OSConfidence <= 0.9 {
		t.Errorf("OS confidence = %.3f, want > 0.9 after corroboration", h.OSConfidence)
	}
}

// TestCorrelatorSanitizesNames checks that control characters in an untrusted
// hostname are stripped before it reaches the host graph.
func TestCorrelatorSanitizesNames(t *testing.T) {
	st := store.NewMemory()
	c := New(st)
	ch := make(chan model.Event, 1)
	ch <- model.Event{Protocol: model.ProtoMDNS, SrcIP: "10.0.0.5", SrcMAC: "aa:bb:cc:00:00:05",
		Hostname: "evil\r\nINJECTED\x00.local", Timestamp: time.Now()}
	close(ch)
	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}
	h := findHost(st.Hosts(), "10.0.0.5")
	if h == nil || len(h.Hostnames) != 1 {
		t.Fatalf("host/hostnames = %+v", h)
	}
	if strings.ContainsAny(h.Hostnames[0], "\r\n\x00") {
		t.Errorf("hostname still has control chars: %q", h.Hostnames[0])
	}
	if h.Hostnames[0] != "evilINJECTED.local" {
		t.Errorf("hostname = %q, want evilINJECTED.local (control chars dropped)", h.Hostnames[0])
	}

	// A pathologically long name is capped.
	st2 := store.NewMemory()
	ch2 := make(chan model.Event, 1)
	ch2 <- model.Event{Protocol: model.ProtoMDNS, SrcIP: "10.0.0.6", SrcMAC: "aa:bb:cc:00:00:06",
		Hostname: strings.Repeat("a", 5000), Timestamp: time.Now()}
	close(ch2)
	if err := New(st2).Consume(ch2); err != nil {
		t.Fatal(err)
	}
	h2 := findHost(st2.Hosts(), "10.0.0.6")
	if h2 == nil || len(h2.Hostnames) != 1 || len([]rune(h2.Hostnames[0])) != 255 {
		t.Errorf("long hostname not capped to 255 runes: len=%d", len([]rune(h2.Hostnames[0])))
	}
}

// TestCleanTextInvisible checks cleanText also drops C1 controls, the Unicode
// line/paragraph separators and the bidi controls, while keeping ordinary
// non-ASCII text and the code points right next to the dropped ranges. The
// strings are built from code points so this source stays plain ASCII.
func TestCleanTextInvisible(t *testing.T) {
	u := func(rs ...rune) string { return string(rs) }
	for _, tc := range []struct{ in, want string }{
		{"a" + u(0x80) + "b" + u(0x85) + "c" + u(0x9f) + "d", "abcd"},                          // C1, including NEL
		{"line" + u(0x2028) + "sep" + u(0x2029) + "par", "lineseppar"},                         // LS / PS
		{"a" + u(0x061c) + "b" + u(0x200b) + "c" + u(0x2060) + "d" + u(0xfeff) + "e", "abcde"}, // ALM, zero-width
		{"P" + u(0x2062) + "C" + u(0x00ad) + "1" + u(0x180e) + u(0xe0041) + "!", "PC1!"},       // invisible operator, soft hyphen, MVS, tag char
		{u(0x200e) + "ltr" + u(0x200f) + "rtl", "ltrrtl"},                                      // LRM / RLM
		{"evil" + u(0x202e) + "gnp.exe", "evilgnp.exe"},                                        // RLO
		{u(0x202a, 0x202b, 0x202c, 0x202d) + "x", "x"},                                         // LRE RLE PDF LRO
		{u(0x2066, 0x2067, 0x2068) + "y" + u(0x2069), "y"},                                     // LRI RLI FSI PDI
		{u(0x206a, 0x206b, 0x206c) + "z" + u(0x206d, 0x206e, 0x206f), "z"},                     // deprecated format controls
		{"tab" + u(0x09) + "here" + u(0x7f), "tabhere"},                                        // C0 and DEL still dropped
		// Accents and the neighbours of the dropped ranges are kept.
		{"caf" + u(0xe9, 0xa0, 0x7e, 0xa1, 0x2027, 0x202f, 0x2065, 0x2070, 0x200d), "caf" + u(0xe9, 0xa0, 0x7e, 0xa1, 0x2027, 0x202f, 0x2065, 0x2070, 0x200d)},
	} {
		if got := cleanText(tc.in); got != tc.want {
			t.Errorf("cleanText(%+q) = %+q, want %+q", tc.in, got, tc.want)
		}
	}
}

// TestCorrelatorInfraAndDevice covers the network-wide infrastructure fact
// loops (gateways, DNS, domain, DHCP server, VLAN) and the device-model
// projection (which also seeds an OS guess).
func TestCorrelatorInfraAndDevice(t *testing.T) {
	st := store.NewMemory()
	c := New(st)
	now := time.Now()

	ch := make(chan model.Event, 4)
	// DHCP ack leaking the segment infrastructure.
	ch <- model.Event{Protocol: model.ProtoDHCP, Iface: "eth0", SrcIP: "10.0.0.70", SrcMAC: "de:ad:be:ef:00:70",
		Routers: []string{"10.0.0.1"}, Resolvers: []string{"10.0.0.2"}, NetDomain: "corp.local",
		DHCPServer: "10.0.0.3", Timestamp: now}
	// CDP from a switch carrying the native VLAN and the exact platform model.
	ch <- model.Event{Protocol: model.ProtoCDP, Iface: "eth0", SrcIP: "10.0.0.5", SrcMAC: "00:11:22:33:44:55",
		Device: "cisco WS-C2960", Role: "network-device", VLAN: 10, Timestamp: now}
	// mDNS device-info whose model maps to an OS family (iPhone -> iOS).
	ch <- model.Event{Protocol: model.ProtoMDNS, Iface: "eth0", SrcIP: "10.0.0.80", SrcMAC: "aa:bb:cc:00:00:80",
		Device: "iPhone12,1", Timestamp: now}
	close(ch)

	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}

	facts := map[string]string{}
	for _, f := range st.NetFacts() {
		facts[f.Kind] = f.Value
	}
	for kind, want := range map[string]string{
		"gateway": "10.0.0.1", "dns": "10.0.0.2", "domain": "corp.local",
		"dhcp-server": "10.0.0.3", "vlan": "10",
	} {
		if facts[kind] != want {
			t.Errorf("net fact %q = %q, want %q", kind, facts[kind], want)
		}
	}

	sw := findHost(st.Hosts(), "10.0.0.5")
	if sw == nil || sw.Device != "cisco WS-C2960" || sw.Role != "network-device" {
		t.Errorf("switch = %+v, want device=cisco WS-C2960 role=network-device", sw)
	}
	phone := findHost(st.Hosts(), "10.0.0.80")
	if phone == nil || phone.Device != "iPhone12,1" || phone.OS != "iOS" {
		t.Errorf("phone = %+v, want device=iPhone12,1 OS=iOS", phone)
	}
}

// TestCorrelatorRoutesFact checks advertised routes (RIP) are projected into
// the network-wide "route" facts, with each value cleaned of control characters
// first.
func TestCorrelatorRoutesFact(t *testing.T) {
	st := store.NewMemory()
	c := New(st)
	ch := make(chan model.Event, 1)
	ch <- model.Event{Protocol: model.ProtoRIP, Iface: "eth0", SrcIP: "10.0.1.2", SrcMAC: "52:54:00:00:01:02",
		Routes: []string{"10.20.0.0/16", "10.30.5.0/24", "172.16.0.0/12\r\n"}, Timestamp: time.Now()}
	close(ch)
	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range st.NetFacts() {
		if f.Kind == "route" {
			got[f.Value] = true
		}
	}
	if len(got) != 3 {
		t.Fatalf("route facts = %v, want 3", got)
	}
	if !got["10.20.0.0/16"] || !got["10.30.5.0/24"] {
		t.Errorf("route facts = %v, missing advertised prefixes", got)
	}
	if !got["172.16.0.0/12"] {
		t.Errorf("route fact = %v, want the control characters stripped (172.16.0.0/12)", got)
	}
}

// TestCorrelatorVLANsFact checks the VLANs of a VTP domain are projected into
// their own "vtp-vlan" facts, apart from the CDP native VLAN ("vlan"), and the
// VTP domain line into a "vtp-domain" fact with control characters stripped.
func TestCorrelatorVLANsFact(t *testing.T) {
	st := store.NewMemory()
	c := New(st)
	now := time.Now()
	ch := make(chan model.Event, 3)
	ch <- model.Event{Protocol: model.ProtoCDP, Iface: "eth0", SrcIP: "10.0.0.5", SrcMAC: "00:11:22:33:44:55",
		Role: "network-device", VLAN: 10, Timestamp: now}
	ch <- model.Event{Protocol: model.ProtoVTP, Iface: "eth0", SrcMAC: "00:1b:0d:00:00:03",
		Role: "network-device", VLANs: []uint16{1, 10, 20, 99}, Timestamp: now}
	ch <- model.Event{Protocol: model.ProtoVTP, Iface: "eth0", SrcMAC: "00:1b:0d:00:00:03",
		Role: "network-device", VTPDomain: "LAB\n (revision 42)", VTPUpdater: "10.0.0.3", Timestamp: now}
	close(ch)
	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]int{}
	for _, f := range st.NetFacts() {
		if got[f.Kind] == nil {
			got[f.Kind] = map[string]int{}
		}
		got[f.Kind][f.Value]++
	}
	if want := map[string]int{"10": 1}; !reflect.DeepEqual(got["vlan"], want) {
		t.Errorf("vlan facts = %v, want only the native VLAN %v", got["vlan"], want)
	}
	if want := map[string]int{"1": 1, "10": 1, "20": 1, "99": 1}; !reflect.DeepEqual(got["vtp-vlan"], want) {
		t.Errorf("vtp-vlan facts = %v, want %v", got["vtp-vlan"], want)
	}
	if want := map[string]int{"LAB (revision 42, updater 10.0.0.3)": 1}; !reflect.DeepEqual(got["vtp-domain"], want) {
		t.Errorf("vtp-domain facts = %v, want %v", got["vtp-domain"], want)
	}
}

// TestCorrelatorVTPVLANsCapped checks a huge (possibly forged) VTP VLAN list
// stops at the per-kind cap and never displaces the native VLAN.
func TestCorrelatorVTPVLANsCapped(t *testing.T) {
	st := store.NewMemory()
	c := New(st)
	now := time.Now()
	var many []uint16
	for v := uint16(1); v <= 1000; v++ {
		many = append(many, v)
	}
	ch := make(chan model.Event, 2)
	ch <- model.Event{Protocol: model.ProtoVTP, Iface: "eth0", SrcMAC: "00:1b:0d:00:00:03",
		Role: "network-device", VLANs: many, Timestamp: now}
	ch <- model.Event{Protocol: model.ProtoCDP, Iface: "eth0", SrcIP: "10.0.0.5", SrcMAC: "00:11:22:33:44:55",
		Role: "network-device", VLAN: 77, Timestamp: now}
	close(ch)
	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}
	vtp, native := 0, []string(nil)
	for _, f := range st.NetFacts() {
		switch f.Kind {
		case "vtp-vlan":
			vtp++
		case "vlan":
			native = append(native, f.Value)
		}
	}
	if vtp != store.MaxFactsPerKind {
		t.Errorf("vtp-vlan facts = %d, want capped at %d", vtp, store.MaxFactsPerKind)
	}
	if want := []string{"77"}; !reflect.DeepEqual(native, want) {
		t.Errorf("vlan facts = %v, want %v", native, want)
	}
}

// TestCorrelatorVendorFromMAC checks the NIC-vendor projection: a known OUI
// maps to its vendor, while an unknown-OUI host whose MAC is locally
// administered is flagged as randomized rather than left blank (which would
// read the same as a merely-unknown vendor).
func TestCorrelatorVendorFromMAC(t *testing.T) {
	st := store.NewMemory()
	c := New(st)
	now := time.Now()

	ch := make(chan model.Event, 3)
	// Known OUI -> concrete vendor.
	ch <- model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: "10.0.0.5", SrcMAC: "00:0c:29:ab:cd:ef", Timestamp: now}
	// Unknown OUI, U/L bit set -> locally administered (randomized).
	ch <- model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: "10.0.0.6", SrcMAC: "a2:7f:11:22:33:44", Timestamp: now}
	// Unknown OUI, globally administered -> no vendor claim.
	ch <- model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: "10.0.0.7", SrcMAC: "3c:fd:11:22:33:44", Timestamp: now}
	close(ch)

	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}

	for ip, want := range map[string]string{
		"10.0.0.5": "VMware",
		"10.0.0.6": "locally administered",
		"10.0.0.7": "",
	} {
		h := findHost(st.Hosts(), ip)
		if h == nil {
			t.Errorf("host %s missing", ip)
			continue
		}
		if h.Vendor != want {
			t.Errorf("host %s vendor = %q, want %q", ip, h.Vendor, want)
		}
	}
}

// TestCorrelatorFHRPVendor checks that a host whose source MAC is a first-hop
// redundancy virtual MAC is tagged with the FHRP label rather than the OUI
// vendor (which would just read "Cisco" and hide that this is the expected
// claimant of a gateway address).
func TestCorrelatorFHRPVendor(t *testing.T) {
	st := store.NewMemory()
	c := New(st)
	now := time.Now()

	ch := make(chan model.Event, 1)
	ch <- model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: "10.0.0.1", SrcMAC: "00:00:0c:07:ac:0a", Timestamp: now}
	close(ch)

	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}

	h := findHost(st.Hosts(), "10.0.0.1")
	if h == nil {
		t.Fatal("host 10.0.0.1 not found")
	}
	if want := "HSRP virtual, group 10"; h.Vendor != want {
		t.Errorf("vendor = %q, want %q (FHRP label, not the Cisco OUI)", h.Vendor, want)
	}
}

// TestCorrelatorMgmtIPFact checks that a CDP/LLDP management address becomes
// a "mgmt-ip" fact naming the device (bare IP when unnamed) and never the
// port host's IP, so it cannot feed an IP conflict.
func TestCorrelatorMgmtIPFact(t *testing.T) {
	st := store.NewMemory()
	ch := make(chan model.Event, 3)
	ch <- model.Event{Protocol: model.ProtoCDP, Iface: "eth0", SrcMAC: "00:1b:0d:00:00:11", MgmtIP: "10.0.0.3", Hostname: "sw\ncore", Timestamp: time.Now()}
	ch <- model.Event{Protocol: model.ProtoLLDP, Iface: "eth0", SrcMAC: "00:1b:0d:00:00:12", MgmtIP: "10.0.0.4", Timestamp: time.Now()}
	ch <- model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: "10.0.0.3", SrcMAC: "00:1b:0d:00:00:01", Timestamp: time.Now()}
	close(ch)
	if err := New(st).Consume(ch); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range st.NetFacts() {
		if f.Kind == "mgmt-ip" {
			got = append(got, f.Value)
		}
	}
	// The device name is cleaned like any hostname (the newline is dropped).
	if want := []string{"10.0.0.3 (swcore)", "10.0.0.4"}; !reflect.DeepEqual(got, want) {
		t.Errorf("mgmt-ip facts = %q, want %q", got, want)
	}
	for _, h := range st.Hosts() {
		if h.MAC != "00:1b:0d:00:00:01" && h.IP != "" {
			t.Errorf("port host %s got IP %q, want none", h.MAC, h.IP)
		}
	}
	if cs := st.Conflicts(); len(cs) != 0 {
		t.Errorf("conflicts = %+v, want none", cs)
	}
}

// TestCorrelatorProjects feeds a stream of events through the correlator and
// checks that hostnames, services, sources and queried names land on the
// right places in the host graph.
func TestCorrelatorProjects(t *testing.T) {
	st := store.NewMemory()
	c := New(st)

	now := time.Now()
	ch := make(chan model.Event, 4)
	ch <- model.Event{Protocol: model.ProtoARP, Iface: "eth0", SrcIP: "10.0.0.5", SrcMAC: "aa:bb:cc:00:00:05", Timestamp: now}
	ch <- model.Event{Protocol: model.ProtoMDNS, Iface: "eth0", SrcIP: "10.0.0.5", SrcMAC: "aa:bb:cc:00:00:05", Hostname: "host.local", Service: "afp", Timestamp: now}
	ch <- model.Event{Protocol: model.ProtoLLMNR, Iface: "eth0", SrcIP: "10.0.0.6", SrcMAC: "aa:bb:cc:00:00:06", Query: "WANTED01", Timestamp: now}
	close(ch)

	if err := c.Consume(ch); err != nil {
		t.Fatal(err)
	}

	hosts := st.Hosts()
	h5 := findHost(hosts, "10.0.0.5")
	if h5 == nil {
		t.Fatal("host 10.0.0.5 not found")
	}
	if len(h5.Hostnames) != 1 || h5.Hostnames[0] != "host.local" {
		t.Errorf("hostnames = %v, want [host.local]", h5.Hostnames)
	}
	if len(h5.Services) != 1 || h5.Services[0] != "afp" {
		t.Errorf("services = %v, want [afp]", h5.Services)
	}
	if len(h5.Sources) != 2 { // arp + mdns
		t.Errorf("sources = %v, want 2", h5.Sources)
	}
	if h5.OS != "" { // afp is not an Apple hint: a NAS speaks it too
		t.Errorf("OS = %q, want empty", h5.OS)
	}

	if w := st.WantedNames(); len(w) != 1 || w[0] != "WANTED01" {
		t.Errorf("wanted names = %v, want [WANTED01]", w)
	}
}
