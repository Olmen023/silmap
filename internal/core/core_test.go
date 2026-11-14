package core

import (
	"testing"
	"time"

	"silmap/internal/model"
	"silmap/internal/store"
)

func findHost(hosts []model.Host, ip string) *model.Host {
	for i := range hosts {
		if hosts[i].IP == ip {
			return &hosts[i]
		}
	}
	return nil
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
	if h5.OS != "Apple" { // derived from the afp service
		t.Errorf("OS = %q, want Apple", h5.OS)
	}

	if w := st.WantedNames(); len(w) != 1 || w[0] != "WANTED01" {
		t.Errorf("wanted names = %v, want [WANTED01]", w)
	}
}
