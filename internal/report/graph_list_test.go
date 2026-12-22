package report

import (
	"encoding/json"
	"encoding/xml"
	"testing"

	"silmap/internal/model"
)

// graphListHost is the host the list-escaping tests render.
func graphListHost(names []string) Inventory {
	return Inventory{Hosts: []model.Host{{
		IP: "192.0.2.5", MAC: "02:00:00:00:00:05", Hostnames: names,
		Services: names, Sources: names, IPs: []string{"192.0.2.5", "192.0.2.6"},
	}}}
}

// TestGraphListEscapesCommaAndBackslash: a hostname with a comma (DHCP option
// 12 is free-form) must not read as two names, in the graph JSON nor in
// GraphML, and a plain list is joined exactly as before.
func TestGraphListEscapesCommaAndBackslash(t *testing.T) {
	const want = `a\,b,c\\d`
	inv := graphListHost([]string{"a,b", `c\d`})

	var node map[string]any
	var g struct {
		Nodes []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(renderString(t, "graph", inv)), &g); err != nil {
		t.Fatal(err)
	}
	node = g.Nodes[0]
	for _, k := range []string{"hostnames", "services", "sources"} {
		if got, _ := node[k].(string); got != want {
			t.Errorf("graph %s = %q, want %q", k, got, want)
		}
	}

	var doc graphmlDoc
	if err := xml.Unmarshal([]byte(renderString(t, "graphml", inv)), &doc); err != nil {
		t.Fatal(err)
	}
	data := map[string]string{}
	for _, d := range doc.Graph.Nodes[0].Data {
		data[d.Key] = d.Value
	}
	for _, k := range []string{"n_hostnames", "n_services", "n_sources"} {
		if data[k] != want {
			t.Errorf("GraphML %s = %q, want %q", k, data[k], want)
		}
	}

	if got, _ := node["ips"].(string); got != "192.0.2.5,192.0.2.6" {
		t.Errorf("graph ips = %q", got)
	}
}
