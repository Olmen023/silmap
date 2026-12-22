package core

import (
	"reflect"
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

// hostsFullStore refuses every host with the refused MAC as a full store does
// (id 0, store.ErrHostsFull) and behaves normally for the rest.
type hostsFullStore struct {
	*store.Memory
	refused string
}

func (s hostsFullStore) UpsertHost(ip, mac, iface string, ts time.Time) (int64, error) {
	if mac == s.refused {
		return 0, store.ErrHostsFull
	}
	return s.Memory.UpsertHost(ip, mac, iface, ts)
}

// TestConsumeSkipsHostDataOfRefusedHost: when the store refuses a NEW host
// (store.ErrHostsFull), the event adds no host data (source, name, service, OS,
// device), Consume does not abort, the network-wide facts, wanted name and
// wanted IP of that very event are still recorded, and the events after it,
// from a known host, are processed as usual. (The real store refusal is tested
// in store, with a lowered cap.)
func TestConsumeSkipsHostDataOfRefusedHost(t *testing.T) {
	const known, refused = "02:00:00:00:00:01", "02:00:00:00:00:02"
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	st := hostsFullStore{Memory: store.NewMemory(), refused: refused}
	consume(t, st,
		model.Event{Protocol: model.ProtoARP, SrcIP: "10.0.0.1", SrcMAC: known, Timestamp: t0},
		model.Event{
			Protocol: model.ProtoDHCP, SrcIP: "10.0.0.2", SrcMAC: refused, Timestamp: t0.Add(time.Hour),
			Hostname: "forged-name", Service: "forged-svc", OSHint: "MSFT 5.0", Device: "forged-model",
			Query: "forged-query", WantedIP: "10.0.0.250", Routers: []string{"10.0.0.254"},
		},
		model.Event{Protocol: model.ProtoMDNS, SrcIP: "10.0.0.1", SrcMAC: known, Timestamp: t0.Add(2 * time.Hour), Hostname: "real-name"},
	)
	hosts := st.Hosts()
	if len(hosts) != 1 || hosts[0].MAC != known {
		t.Fatalf("hosts = %+v, want only the known one", hosts)
	}
	h := hosts[0]
	if !reflect.DeepEqual(h.Hostnames, []string{"real-name"}) || len(h.Services) != 0 || h.OS != "" || h.Device != "" ||
		!h.LastSeen.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("known host = %+v, want only the later event's data", h)
	}
	if got := st.WantedNames(); !reflect.DeepEqual(got, []string{"forged-query"}) {
		t.Errorf("wanted names = %v, want the refused event's kept", got)
	}
	if got := st.WantedIPs(); !reflect.DeepEqual(got, []string{"10.0.0.250"}) {
		t.Errorf("wanted IPs = %v, want the refused event's kept", got)
	}
	if got := factsOf(st, "gateway"); !reflect.DeepEqual(got, []string{"10.0.0.254"}) {
		t.Errorf("gateway facts = %v, want the refused event's router still recorded", got)
	}
}
