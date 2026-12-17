package e2e

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"silmap/internal/core"
	"silmap/internal/demo"
	"silmap/internal/report"
	"silmap/internal/roe"
	"silmap/internal/sensor"
	"silmap/internal/sensor/protocols"
	"silmap/internal/store"
)

// sliceSource is an in-memory PacketSource that yields a fixed list of frames.
type sliceSource struct{ ch chan sensor.Frame }

func newSliceSource(frames []sensor.Frame) *sliceSource {
	ch := make(chan sensor.Frame, len(frames))
	for _, f := range frames {
		ch <- f
	}
	close(ch)
	return &sliceSource{ch: ch}
}

func (s *sliceSource) Frames() <-chan sensor.Frame { return s.ch }
func (s *sliceSource) Close() error                { return nil }

// fuzzMaxFrames bounds one input, keeping each run fast.
const fuzzMaxFrames = 64

// encodeFrames packs frames as a 2-byte big-endian length followed by the
// bytes, the layout decodeFrames reads back.
func encodeFrames(frames [][]byte) []byte {
	var out []byte
	for _, f := range frames {
		out = binary.BigEndian.AppendUint16(out, uint16(len(f)))
		out = append(out, f...)
	}
	return out
}

// decodeFrames splits fuzz input into frames, one second apart. A short
// trailing length or body is taken as it is: the frame is what is left.
func decodeFrames(data []byte) []sensor.Frame {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var out []sensor.Frame
	for len(data) >= 2 && len(out) < fuzzMaxFrames {
		n := int(binary.BigEndian.Uint16(data))
		data = data[2:]
		if n > len(data) {
			n = len(data)
		}
		out = append(out, sensor.Frame{Iface: "eth0", Data: data[:n], Time: base.Add(time.Duration(len(out)) * time.Second)})
		data = data[n:]
	}
	return out
}

// FuzzCaptureToReport runs arbitrary frame sequences, seeded with the demo
// capture and the IPv6 sample capture, through the whole offline pipeline: the
// ROE guard (IPv4 only with 19 parsers, and with ipv6_link_local and all 23),
// the correlator, the in-memory store, and every report format. No
// stage may error or panic; every address in the inventory (hosts, ARP
// who-has targets, queriers, conflicts, the address facts and the advertised
// IPv6 prefixes) must be inside the ROE scope, and a host with an IPv4 address
// has an IPv4 primary address (with the IPv4-only ROE, no IPv6 address may
// appear at all); and the structured formats must parse (JSON, graph JSON,
// GraphML, and a CSV with one row per host and a fixed number of columns).
func FuzzCaptureToReport(f *testing.F) {
	f.Add(encodeFrames(demo.Frames()))
	f.Add([]byte{})
	// The IPv6 sample, and its frames on their own (the DAD, the NA, the ARP
	// reply, the DHCPv6 Solicit and Advertise), and Router Advertisements with
	// an in-scope and an out-of-scope prefix and DNS server, one with only
	// out-of-scope ones.
	v6 := demo.IPv6Frames()
	f.Add(encodeFrames(v6))
	for _, fr := range v6[1:] {
		f.Add(encodeFrames([][]byte{fr}))
	}
	f.Add(encodeFrames([][]byte{demo.IPv6RouterAdvertisement(
		[]string{"2001:db8:1::/64", "2001:db8:2::/64", "2001:db8::/32"}, "2001:db8:1::53", "2001:db8:2::53")}))
	f.Add(encodeFrames([][]byte{demo.IPv6RouterAdvertisement([]string{"2001:db8:2::/64"}, "2001:db8:2::53"), v6[2]}))
	// A RIPng response with an in-scope prefix, an out-of-scope one and a
	// supernet of the scope.
	f.Add(encodeFrames([][]byte{demo.IPv6RIPng("2001:db8:1:1::/64", "2001:db8:2::/64", "2001:db8::/32")}))
	// An MLD query and a report that joins the host's solicited-node group
	// and the mDNS and LLMNR groups.
	f.Add(encodeFrames([][]byte{demo.IPv6MLDQuery(), demo.IPv6MLDReport("ff02::1:ff00:2", "ff02::fb", "ff02::1:3")}))

	// Every input runs under two ROEs: the default one (IPv4 only, the IPv6
	// parsers not registered, as main.go does when ipv6_link_local is off), where
	// no IPv6 address may reach the inventory, and one with ipv6_link_local and
	// an IPv6 network in scope.
	dir := f.TempDir()
	load := func(name, cidrs, extra string) (*roe.ROE, *sensor.AuditLog) {
		p := filepath.Join(dir, name+"-roe.json")
		roeJSON := `{"engagement":"FUZZ","operator":"t","interfaces":["eth0"],` +
			`"in_scope_cidrs":` + cidrs + extra + `,"max_capture_minutes":30,` +
			`"expires_at":"2099-12-31T23:59:59Z"}`
		if err := os.WriteFile(p, []byte(roeJSON), 0o600); err != nil {
			f.Fatal(err)
		}
		r, err := roe.Load(p)
		if err != nil {
			f.Fatal(err)
		}
		audit, err := sensor.NewAuditLog(filepath.Join(dir, name+"-audit.jsonl"))
		if err != nil {
			f.Fatal(err)
		}
		f.Cleanup(func() { audit.Close() })
		return r, audit
	}
	r4, audit4 := load("v4", `["10.0.0.0/23"]`, "")
	r6, audit6 := load("v6", `["10.0.0.0/23","2001:db8:1::/48"]`, `,"ipv6_link_local":true`)

	check := func(t *testing.T, data []byte, r *roe.ROE, audit *sensor.AuditLog, withIPv6 bool) {
		parsers := []sensor.Parser{
			protocols.ARP{}, protocols.MDNS{}, protocols.LLMNR{},
			protocols.NBTNS{}, protocols.DHCP{}, protocols.Browser{}, protocols.SSDP{},
			protocols.WSD{}, protocols.LLDP{}, protocols.CDP{}, protocols.HSRP{}, protocols.VRRP{},
			protocols.STP{}, protocols.OSPF{}, protocols.EIGRP{}, protocols.MNDP{}, protocols.RIP{},
			protocols.DTP{}, protocols.VTP{},
		}
		if withIPv6 {
			parsers = append(parsers, protocols.NDP{}, protocols.DHCPv6{}, protocols.RIPng{}, protocols.MLD{})
		}
		st := store.NewMemory()
		s := sensor.New(r, newSliceSource(decodeFrames(data)), audit, parsers...)
		runErr := make(chan error, 1)
		go func() { runErr <- s.Run(context.Background()) }()
		if err := core.New(st).Consume(s.Events()); err != nil {
			t.Fatalf("consume: %v", err)
		}
		if err := <-runErr; err != nil {
			t.Fatalf("sensor: %v", err)
		}
		if err := st.ReadErr(); err != nil {
			t.Fatalf("store: %v", err)
		}

		// No address in the inventory, host or fact, may be outside the ROE.
		inScope := func(what, addr string) {
			if ip := net.ParseIP(addr); ip == nil || !r.InScope(ip) {
				t.Fatalf("%s %q is outside the ROE scope", what, addr)
			}
			if ip := net.ParseIP(addr); !withIPv6 && ip.To4() == nil {
				t.Fatalf("%s %q is an IPv6 address with ipv6_link_local off", what, addr)
			}
		}
		hosts := st.Hosts()
		for _, h := range hosts {
			if h.IP != "" {
				inScope("host", h.IP)
			}
			for _, ip := range h.IPs {
				inScope("address of host "+h.MAC, ip)
			}
			for _, n := range h.Hostnames {
				if net.ParseIP(n) != nil {
					inScope("hostname", n)
				}
			}
			if len(h.IPs) > 0 && h.IPs[0] != h.IP {
				t.Fatalf("host %s: IPs %v do not start with IP %q", h.MAC, h.IPs, h.IP)
			}
			// IPv4 first: a host with an IPv4 address has an IPv4 primary, and no
			// IPv6 address precedes an IPv4 one.
			seenV6 := false
			for _, ip := range h.IPs {
				if p := net.ParseIP(ip); p != nil && p.To4() == nil {
					seenV6 = true
				} else if seenV6 {
					t.Fatalf("host %s: IPv4 address %s after an IPv6 one in %v", h.MAC, ip, h.IPs)
				}
			}
		}
		for _, ip := range st.WantedIPs() {
			inScope("ARP who-has target", ip)
		}
		for _, n := range st.WantedNames() {
			if net.ParseIP(n) != nil {
				inScope("queried name", n)
			}
		}
		for name, qs := range st.WantedQueriers() {
			for _, q := range qs {
				inScope("querier of "+name, q)
			}
		}
		for _, c := range st.Conflicts() {
			inScope("conflict", c.IP)
		}
		for _, fact := range st.NetFacts() {
			switch v := fact.Value; fact.Kind {
			case "gateway", "dns", "dhcp-server":
				inScope(fact.Kind, v)
			case "route": // "a.b.c.d/len", wholly inside one in-scope network
				if _, n, err := net.ParseCIDR(v); err != nil || !r.PrefixInScope(n) {
					t.Fatalf("route %q is not wholly in scope", v)
				}
			case "ipv6-prefix": // an NDP prefix, wholly inside one in-scope network
				if _, n, err := net.ParseCIDR(v); err != nil || !r.PrefixInScope(n) {
					t.Fatalf("ipv6-prefix %q is not wholly in scope", v)
				}
			case "mgmt-ip": // "ip (device)"
				inScope(fact.Kind, strings.SplitN(v, " ", 2)[0])
			case "vtp-domain": // "domain (revision n[, updater ip])"
				// The updater is the last item; a domain name may itself
				// contain ", updater ".
				if i := strings.LastIndex(v, ", updater "); i >= 0 && strings.HasSuffix(v, ")") {
					if upd := strings.TrimSuffix(v[i+len(", updater "):], ")"); net.ParseIP(upd) != nil {
						inScope("vtp updater", upd)
					}
				}
			}
		}

		inv := report.BuildInventory(hosts, st.WantedQueriers(), st.WantedIPs(), st.NetFacts(), st.Conflicts(), st.Truncated())
		for _, p := range inv.IPv6Prefixes {
			if _, n, err := net.ParseCIDR(p); err != nil || !r.PrefixInScope(n) {
				t.Fatalf("inventory ipv6 prefix %q is not wholly in scope", p)
			}
		}
		if !withIPv6 {
			// IPv4-only ROE: no IPv6 prefix in the inventory (the addresses are
			// checked where they are read, in inScope above).
			if len(inv.IPv6Prefixes) > 0 {
				t.Fatalf("IPv6 prefixes %v with ipv6_link_local off", inv.IPv6Prefixes)
			}
		}
		out := map[string][]byte{}
		for _, format := range []string{"text", "json", "md", "csv", "graph", "graphml"} {
			var b bytes.Buffer
			if err := report.Render(&b, format, inv, hosts, true); err != nil {
				t.Fatalf("render %s: %v", format, err)
			}
			out[format] = b.Bytes()
		}
		for _, format := range []string{"json", "graph"} {
			if !json.Valid(out[format]) {
				t.Fatalf("%s output is not valid JSON:\n%s", format, out[format])
			}
		}
		dec := xml.NewDecoder(bytes.NewReader(out["graphml"]))
		for {
			if _, err := dec.Token(); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("graphml is not well-formed: %v\n%s", err, out["graphml"])
			}
		}
		rows, err := csv.NewReader(bytes.NewReader(out["csv"])).ReadAll()
		if err != nil {
			t.Fatalf("csv does not parse: %v\n%s", err, out["csv"])
		}
		if len(rows) != len(hosts)+1 {
			t.Fatalf("csv has %d rows, want a header and %d hosts", len(rows), len(hosts))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		check(t, data, r4, audit4, false)
		check(t, data, r6, audit6, true)
	})
}
