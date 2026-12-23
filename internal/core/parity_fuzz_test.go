package core

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// The differential fuzzer below drives the same event stream through the
// correlator into both backends and requires every read-back to match: the
// in-memory store and SQLite must build the same inventory, whatever the
// order, timing or mix of events. Each event is decoded from 8 input bytes
// over small alphabets, so the fuzzer quickly hits shared IPs and MACs (IP
// conflicts, sighting windows, out-of-order timestamps, FHRP virtual MACs,
// VRRP pairs) and every infrastructure-fact kind instead of wandering through
// distinct values. The alphabets are far below the store caps, so the
// truncation counts are covered by the store's own cap tests, not here.

var (
	parityProtos = []model.Protocol{
		model.ProtoARP, model.ProtoDHCP, model.ProtoMDNS, model.ProtoLLMNR,
		model.ProtoNBTNS, model.ProtoBrowser, model.ProtoVRRP, model.ProtoHSRP,
		model.ProtoCDP, model.ProtoSSDP,
	}
	parityIPs  = []string{"", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.254", "192.0.2.7"}
	parityMACs = []string{
		"",
		"00:11:22:33:44:01",
		"00:11:22:33:44:02",
		"00:00:0c:07:ac:0a", // HSRP virtual MAC
		"00:00:5e:00:01:01", // VRRP virtual MAC
		"02:aa:bb:cc:dd:ee", // locally administered
		"3c:22:fb:00:00:01",
	}
	parityNames  = []string{"FILESRV", "wpad", "printer", "DC01", "laptop"}
	parityHints  = []string{"MSFT 5.0", "android-dhcp-11", "dhcpcd-9.4.1", "udhcp 1.36"}
	parityTTLs   = []uint8{0, 64, 128, 255}
	paritySvcs   = []string{"device-info", "afp", "20", "1c"} // as the mDNS/NBT-NS parsers emit them
	parityDevice = []string{"Macmini8,1", "iPhone14,2", "WS-C2960"}
	parityDomain = []string{"", "CORP", "LAB"}
	parityRole   = []string{"", "server", "dc"}
)

// parityRecord is the number of input bytes decoded into one event.
const parityRecord = 8

// parityEvent decodes one parityRecord-byte record into an event.
func parityEvent(b []byte) model.Event {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	e := model.Event{
		Protocol: parityProtos[int(b[0])%len(parityProtos)],
		Iface:    "eth0",
		SrcIP:    parityIPs[int(b[1])%len(parityIPs)],
		SrcMAC:   parityMACs[int(b[2])%len(parityMACs)],
		// Whole minutes (for the sighting-window gap) plus a sub-second part
		// with trailing non-zero digits, so the stored precision is exercised.
		Timestamp: base.Add(time.Duration(b[3])*time.Minute + time.Duration(b[7])*1_000_003),
	}
	// A high protocol byte makes a NetBIOS or Browser event a routed one.
	e.Routed = b[0] >= 128 && (e.Protocol == model.ProtoNBTNS || e.Protocol == model.ProtoBrowser)
	flags, v, more, w := b[4], int(b[5]), b[6], int(b[7])
	pick := func(s []string) string { return s[v%len(s)] }
	if flags&0x01 != 0 {
		e.Hostname = pick(parityNames)
	}
	if flags&0x02 != 0 {
		e.Service = pick(paritySvcs)
	}
	if flags&0x04 != 0 {
		e.OSHint = pick(parityHints)
	}
	e.TTL = parityTTLs[int(flags>>3)%len(parityTTLs)]
	if flags&0x20 != 0 {
		e.Query = pick(parityNames)
		// As the parsers emit it: only an ARP request, whose sender is always
		// known, wants an IPv4 address (reopening a database relies on it, see
		// backfillARPRequests); any other wanted address is IPv6, from NDP.
		e.WantedIP = "2001:db8::" + strconv.Itoa(1+v%5)
		if e.Protocol == model.ProtoARP && e.SrcMAC+e.SrcIP != "" {
			e.WantedIP = parityIPs[1+v%(len(parityIPs)-1)]
		}
	}
	if flags&0x40 != 0 {
		// A gateway: for HSRP/VRRP this is the advertised virtual IP.
		e.Routers = []string{parityIPs[1+v%(len(parityIPs)-1)]}
	}
	if flags&0x80 != 0 {
		e.Device = pick(parityDevice)
		e.MgmtIP = parityIPs[1+(v>>2)%(len(parityIPs)-1)]
	}
	// Domain and role vary independently, empty included, so the first
	// non-empty value per field must win on both backends.
	e.Domain = parityDomain[w%len(parityDomain)]
	e.Role = parityRole[(w/3)%len(parityRole)]
	infraIP := parityIPs[1+(w>>4)%(len(parityIPs)-1)]
	if more&0x01 != 0 {
		e.Resolvers = []string{infraIP}
	}
	if more&0x02 != 0 {
		e.NetDomain = parityDomain[1+w%2]
	}
	if more&0x04 != 0 {
		e.VLAN = uint16(1 + w%3)
	}
	if more&0x08 != 0 {
		e.VLANs = []uint16{10, uint16(20 + w%3)}
	}
	if more&0x10 != 0 {
		e.VTPDomain = parityDomain[1+w%2] + " (revision 1)"
	}
	if more&0x20 != 0 {
		e.STPRoot = parityMACs[1+w%(len(parityMACs)-1)] + " (priority 32768)"
	}
	if more&0x40 != 0 {
		e.Routes = []string{"10.20.0.0/16", "0.0.0.0/0"}[w%2:]
	}
	if more&0x80 != 0 {
		e.DHCPServer = infraIP // not tied to MgmtIP, so mgmt-ip is tested on its own
	}
	return e
}

// paritySnapshot reads everything a report is built from, as JSON: times
// compare by their RFC 3339 text, as the JSON report shows them, and the
// internal host IDs are left out.
func paritySnapshot(t *testing.T, s store.Store) string {
	t.Helper()
	snap := struct {
		Hosts     []model.Host
		Conflicts []store.IPConflict
		Facts     []store.NetFact
		Names     []string
		Queriers  map[string][]string
		WantedIPs []string
		ARP       []store.ARPRequest
		Truncated map[string]int
	}{s.Hosts(), s.Conflicts(), s.NetFacts(), s.WantedNames(), s.WantedQueriers(), s.WantedIPs(), s.ARPRequests(), s.Truncated()}
	// An empty list may come back nil from one backend and empty from the
	// other; the report treats both alike, so compare them as equal.
	if len(snap.Hosts) == 0 {
		snap.Hosts = nil
	}
	if len(snap.Conflicts) == 0 {
		snap.Conflicts = nil
	}
	if len(snap.Facts) == 0 {
		snap.Facts = nil
	}
	if len(snap.Names) == 0 {
		snap.Names = nil
	}
	for name, qs := range snap.Queriers {
		if len(qs) == 0 {
			snap.Queriers[name] = nil // a name asked only by unknown hosts
		}
	}
	if len(snap.Queriers) == 0 {
		snap.Queriers = nil
	}
	if len(snap.WantedIPs) == 0 {
		snap.WantedIPs = nil
	}
	if len(snap.ARP) == 0 {
		snap.ARP = nil
	}
	if len(snap.Truncated) == 0 {
		snap.Truncated = nil
	}
	if err := s.ReadErr(); err != nil {
		t.Fatalf("read error: %v", err)
	}
	out, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func feed(t *testing.T, s store.Store, events []model.Event) {
	t.Helper()
	ch := make(chan model.Event, len(events))
	for _, e := range events {
		ch <- e
	}
	close(ch)
	if err := New(s).Consume(ch); err != nil {
		t.Fatalf("Consume: %v", err)
	}
}

func FuzzBackendParity(f *testing.F) {
	// An IP held by one MAC, then by another after a quiet gap (sequential).
	f.Add([]byte{0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 0, 0, 1, 2, 40, 0, 0, 0, 0})
	// The same IP claimed by two MACs at once, plus an HSRP virtual gateway.
	f.Add([]byte{0, 4, 1, 3, 0, 0, 0, 0, 0, 4, 2, 4, 0, 0, 0, 0, 7, 4, 3, 5, 0x40, 3, 0, 4})
	// Out-of-order timestamps, names, OS hints, queries and device facts.
	f.Add([]byte{2, 2, 6, 90, 0xff, 1, 0, 7, 3, 3, 5, 10, 0x27, 2, 0, 200, 1, 2, 6, 2, 0x8d, 4, 0, 13})
	// VRRP advertisements for one VIP from two nodes, then both claim it.
	f.Add([]byte{6, 1, 1, 0, 0x40, 3, 0, 0, 6, 2, 2, 0, 0x40, 3, 0, 0, 0, 4, 1, 1, 0, 0, 0, 0, 0, 4, 2, 2, 0, 0, 0, 0})

	// Every infrastructure-fact kind, a management IP on its own, then a
	// quiet-gap conflict on that IP (mgmt-ip alone must keep it contested).
	f.Add([]byte{8, 0, 1, 0, 0x80, 0, 0x7f, 0x30, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1, 2, 60, 0, 0, 0, 0})

	// Routed NetBIOS before and after its address is bound to another MAC,
	// and a routed-only address later seen with a MAC (b[0] 134 and 135 are
	// NBT-NS and Browser, routed).
	f.Add([]byte{134, 1, 1, 0, 1, 0, 0, 0, 0, 1, 2, 5, 0, 0, 0, 0, 135, 1, 1, 90, 1, 1, 0, 0,
		134, 2, 1, 9, 1, 2, 0, 0, 135, 3, 2, 9, 1, 3, 0, 0, 134, 3, 1, 1, 1, 3, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		const rec, maxEvents = parityRecord, 64
		var events []model.Event
		for i := 0; i+rec <= len(data) && len(events) < maxEvents; i += rec {
			events = append(events, parityEvent(data[i:i+rec]))
		}
		if len(events) == 0 {
			return
		}
		mem := store.NewMemory()
		db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "parity.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		feed(t, mem, events)
		feed(t, db, events)
		if m, s := paritySnapshot(t, mem), paritySnapshot(t, db); m != s {
			t.Errorf("backends diverge for %d events\nmemory: %s\nsqlite: %s", len(events), m, s)
		}
	})
}
