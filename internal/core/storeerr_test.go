package core

import (
	"errors"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

var errStoreWrite = errors.New("synthetic store write failure")

// faultStore wraps a real Memory store, counts every store write call (the
// observation log and the host upsert included) and fails the failAt-th one
// (1-based; 0 never fails). It records the calls that arrive after the failure.
type faultStore struct {
	*store.Memory
	failAt int

	n         int
	failed    bool
	afterFail []string
}

func newFaultStore(failAt int) *faultStore {
	return &faultStore{Memory: store.NewMemory(), failAt: failAt}
}

// hit records a call and returns the injected error when it is the failAt-th.
func (f *faultStore) hit(name string) error {
	if f.failed {
		f.afterFail = append(f.afterFail, name)
	}
	f.n++
	if f.n == f.failAt && !f.failed {
		f.failed = true
		return errStoreWrite
	}
	return nil
}

func (f *faultStore) SaveObservation(e model.Event) error {
	if err := f.hit("SaveObservation"); err != nil {
		return err
	}
	return f.Memory.SaveObservation(e)
}

func (f *faultStore) UpsertHost(ip, mac, iface string, t time.Time) (int64, error) {
	if err := f.hit("UpsertHost"); err != nil {
		return 0, err
	}
	return f.Memory.UpsertHost(ip, mac, iface, t)
}

func (f *faultStore) AddNetFact(kind, value string) error {
	if err := f.hit("AddNetFact"); err != nil {
		return err
	}
	return f.Memory.AddNetFact(kind, value)
}

func (f *faultStore) AddWantedName(querier, name string) error {
	if err := f.hit("AddWantedName"); err != nil {
		return err
	}
	return f.Memory.AddWantedName(querier, name)
}

func (f *faultStore) AddWantedIP(ip string) error {
	if err := f.hit("AddWantedIP"); err != nil {
		return err
	}
	return f.Memory.AddWantedIP(ip)
}

func (f *faultStore) AddARPRequest(mac, ip, target string, t time.Time) error {
	if err := f.hit("AddARPRequest"); err != nil {
		return err
	}
	return f.Memory.AddARPRequest(mac, ip, target, t)
}

func (f *faultStore) AddSource(id int64, proto string) error {
	if err := f.hit("AddSource"); err != nil {
		return err
	}
	return f.Memory.AddSource(id, proto)
}

func (f *faultStore) AddHostname(id int64, name string) error {
	if err := f.hit("AddHostname"); err != nil {
		return err
	}
	return f.Memory.AddHostname(id, name)
}

func (f *faultStore) AddService(id int64, p model.Protocol, name string) error {
	if err := f.hit("AddService"); err != nil {
		return err
	}
	return f.Memory.AddService(id, p, name)
}

func (f *faultStore) AddOSGuess(id int64, fam string, conf float64, sig string) error {
	if err := f.hit("AddOSGuess"); err != nil {
		return err
	}
	return f.Memory.AddOSGuess(id, fam, conf, sig)
}

func (f *faultStore) SetDevice(id int64, device string) error {
	if err := f.hit("SetDevice"); err != nil {
		return err
	}
	return f.Memory.SetDevice(id, device)
}

func (f *faultStore) AddDomainRel(id int64, domain, role string) error {
	if err := f.hit("AddDomainRel"); err != nil {
		return err
	}
	return f.Memory.AddDomainRel(id, domain, role)
}

func (f *faultStore) SetVendor(id int64, vendor string) error {
	if err := f.hit("SetVendor"); err != nil {
		return err
	}
	return f.Memory.SetVendor(id, vendor)
}

// sweepEvents are synthetic events that together reach every store write call
// site in Consume: the eleven segment facts (gateway, dns, domain,
// dhcp-server, vlan, vtp-vlan, vtp-domain, stp-root, mgmt-ip, route,
// ipv6-prefix), the wanted name and IP, the host writes (source, hostname,
// service, device, domain), the four OS-guess sources (OS hint, TTL, mDNS
// service, device model) and the three vendor labels (FHRP virtual MAC, OUI,
// locally administered MAC), the last two on their own ARP events, the first
// of which also makes a request (wanted IP and ARP request).
func sweepEvents() []model.Event {
	ts := time.Unix(1700000000, 0)
	return []model.Event{
		{
			Protocol:   model.ProtoMDNS,
			Timestamp:  ts,
			SrcIP:      "192.0.2.10",
			SrcMAC:     "00:00:0c:07:ac:0a", // HSRP virtual MAC: SetVendor (FHRP)
			Iface:      "eth0",
			Routers:    []string{"192.0.2.1"},
			Resolvers:  []string{"192.0.2.2"},
			NetDomain:  "lab.example",
			DHCPServer: "192.0.2.3",
			VLAN:       10,
			VLANs:      []uint16{20},
			VTPDomain:  "LAB (revision 42)",
			VTPUpdater: "192.0.2.4",
			STPRoot:    "8000.020000000001",
			MgmtIP:     "192.0.2.5",
			Routes:     []string{"198.51.100.0/24"},
			Prefixes:   []string{"2001:db8::/64"},
			Query:      "fileserver",
			WantedIP:   "192.0.2.77",
			Hostname:   "host-a",
			Service:    "apple-companion", // OSFromService (mDNS)
			OSHint:     "linux",           // OS
			TTL:        128,               // OSFromTTL
			Device:     "iPhone1,1",
			Domain:     "LAB",
		},
		{Protocol: model.ProtoARP, Timestamp: ts, SrcIP: "192.0.2.11", SrcMAC: "00:0c:29:00:00:01", WantedIP: "192.0.2.78"}, // SetVendor (OUI), AddARPRequest
		{Protocol: model.ProtoARP, Timestamp: ts, SrcIP: "192.0.2.12", SrcMAC: "02:00:00:00:00:01"},                         // SetVendor (locally administered)
	}
}

// minSweepCalls is how many store calls the events above must provoke at
// least: 25 on the first (one observation, eleven facts, two wanted, one
// upsert, source, hostname, service, four OS guesses, device, domain and
// vendor), 6 on the second (observation, wanted IP, ARP request, upsert,
// source, vendor) and 4 on the third (the same without the request). If a call
// site is added to Consume without extending sweepEvents, or an event stops
// reaching one, the sweep would silently shrink: this guard fails first.
const minSweepCalls = 25 + 6 + 4

func runSweep(fs *faultStore) error {
	evs := sweepEvents()
	ch := make(chan model.Event, len(evs))
	for _, e := range evs {
		ch <- e
	}
	close(ch)
	return New(fs).Consume(ch)
}

// TestConsumeStopsOnAnyStoreWriteError fails each store call in turn, counted
// over the whole run: every write of every event, not only the first call of
// each method. Whichever one fails, Consume must return that exact error and
// the store must see no call afterwards (so no further observation either).
func TestConsumeStopsOnAnyStoreWriteError(t *testing.T) {
	clean := newFaultStore(0)
	if err := runSweep(clean); err != nil {
		t.Fatalf("clean run: %v", err)
	}
	total := clean.n
	if total < minSweepCalls {
		t.Fatalf("clean run made %d store calls, want at least %d: the sweep no longer reaches every write site", total, minSweepCalls)
	}
	for i := 1; i <= total; i++ {
		fs := newFaultStore(i)
		err := runSweep(fs)
		if !errors.Is(err, errStoreWrite) {
			t.Fatalf("call %d of %d failing: Consume = %v, want the injected error", i, total, err)
		}
		if len(fs.afterFail) != 0 {
			t.Errorf("call %d of %d failing: store calls after the failure: %v", i, total, fs.afterFail)
		}
	}
}
