package core

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// TestConsumeSkipsHostDataOfRefusedAddress: when the store refuses a new
// address because the host's list is full (store.ErrHostIPsFull), the event
// contributes nothing to the host (source, name, service, OS, device, domain,
// role), Consume does not abort, the segment-level facts,
// wanted name and wanted IP of that very event are still recorded, and the events after it are processed
// as usual, on both backends.
func TestConsumeSkipsHostDataOfRefusedAddress(t *testing.T) {
	const mac = "02:00:00:00:00:77"
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	run := func(t *testing.T, st store.Store) {
		var evs []model.Event
		for i := 0; i < store.MaxPerHost; i++ {
			evs = append(evs, model.Event{Protocol: model.ProtoARP, SrcIP: fmt.Sprintf("10.0.1.%d", i), SrcMAC: mac, Timestamp: t0})
		}
		evs = append(evs,
			// The 65th address: refused, with all it carries.
			model.Event{
				Protocol: model.ProtoDHCP, SrcIP: "10.0.9.9", SrcMAC: mac, Timestamp: t0.Add(time.Hour),
				Hostname: "forged-name", Service: "forged-svc", OSHint: "MSFT 5.0", Device: "forged-model",
				Domain: "forged.example", Role: "domain-controller", Query: "forged-query", WantedIP: "10.0.0.250",
				Routers: []string{"10.0.0.1"},
			},
			// The next events are processed: a recorded address of the same host,
			// and another host.
			model.Event{Protocol: model.ProtoMDNS, SrcIP: "10.0.1.3", SrcMAC: mac, Timestamp: t0.Add(2 * time.Hour), Hostname: "real-name"},
			model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.8", SrcMAC: "02:00:00:00:00:78", Timestamp: t0.Add(3 * time.Hour)},
		)
		consume(t, st, evs...)

		hosts := st.Hosts()
		if len(hosts) != 2 {
			t.Fatalf("%d hosts, want 2: %+v", len(hosts), hosts)
		}
		var h model.Host
		for _, x := range hosts {
			if x.MAC == mac {
				h = x
			}
		}
		if len(h.IPs) != store.MaxPerHost {
			t.Errorf("%d addresses, want %d", len(h.IPs), store.MaxPerHost)
		}
		if !reflect.DeepEqual(h.Hostnames, []string{"real-name"}) {
			t.Errorf("hostnames = %v, want only the one of the recorded address", h.Hostnames)
		}
		if len(h.Services) != 0 || h.OS != "" || len(h.OSSignals) != 0 || h.Device != "" || h.Domain != "" || h.Role != "" ||
			!reflect.DeepEqual(h.Sources, []string{"arp", "mdns"}) {
			t.Errorf("host kept data of the refused event: %+v", h)
		}
		if !h.LastSeen.Equal(t0.Add(2 * time.Hour)) {
			t.Errorf("last_seen = %v, want %v (the refused event's time does not count)", h.LastSeen, t0.Add(2*time.Hour))
		}
		// Not host data: the wanted name and IP are kept.
		if got := st.WantedNames(); !reflect.DeepEqual(got, []string{"forged-query"}) {
			t.Errorf("wanted names = %v, want the refused event's kept", got)
		}
		if got := st.WantedIPs(); !reflect.DeepEqual(got, []string{"10.0.0.250"}) {
			t.Errorf("wanted IPs = %v, want the refused event's kept", got)
		}
		if got := factsOf(st, "gateway"); !reflect.DeepEqual(got, []string{"10.0.0.1"}) {
			t.Errorf("gateway facts = %v, want the refused event's router still recorded", got)
		}
		if got := st.Truncated()["host-ips"]; got != 1 {
			t.Errorf("Truncated[host-ips] = %d, want 1", got)
		}
	}
	t.Run("memory", func(t *testing.T) { run(t, store.NewMemory()) })
	t.Run("sqlite", func(t *testing.T) {
		st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "cap.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		run(t, st)
	})
}
