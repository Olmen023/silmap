package report

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"silmap/internal/model"
)

// Graph is the host graph as a node-link structure: hosts, queried-but-unseen
// names, infrastructure/silent/contested IPs and orphan MACs become nodes, and
// the queried and IP-claim relationships become edges. It is the single model
// behind the GraphML and node-link JSON exporters, so the two formats never
// drift.
type Graph struct {
	Meta  *Meta
	Nodes []Node
	Edges []Edge
}

// Node is one vertex of the graph. Type is one of "host", "name", "ip" or
// "mac"; the remaining attributes are type-specific and stored in Attr.
type Node struct {
	ID   string
	Type string
	Attr map[string]string
}

// Edge is one directed relationship between two node IDs.
type Edge struct {
	ID     string
	Source string
	Target string
	Type   string
	Attr   map[string]string
}

// BuildGraph assembles the host graph from an inventory. The node and edge sets
// are deterministic (sorted by id / (source, target, type)) so a given
// inventory always yields the same graph, independent of slice order.
func BuildGraph(inv Inventory) Graph {
	g := Graph{Meta: inv.Meta}

	// kindForIP collects, per IP, the roles it plays across the whole picture:
	// infrastructure, silent, querier and (from conflicts) contested. A role
	// only matters here if there is something to say about that IP.
	kindForIP := map[string]map[string]bool{}
	addKind := func(ip, kind string) {
		if ip == "" {
			return
		}
		ip = idText(ip)
		if kindForIP[ip] == nil {
			kindForIP[ip] = map[string]bool{}
		}
		kindForIP[ip][kind] = true
	}
	for _, ip := range inv.Gateways {
		addKind(ip, "gateway")
	}
	for _, ip := range inv.DNSServers {
		addKind(ip, "dns")
	}
	for _, ip := range inv.DHCPServers {
		addKind(ip, "dhcp-server")
	}
	mgmtIPs := map[string]bool{}
	for _, m := range inv.MgmtIPs {
		mgmtIPs[m.IP] = true
		addKind(m.IP, "mgmt")
	}
	for _, ip := range inv.SilentHosts {
		addKind(ip, "silent")
	}
	for _, u := range inv.QueriedUnseen {
		for _, q := range u.Queriers {
			addKind(q, "querier")
		}
	}
	// A "contested" node is always materialized. A Sequential conflict stays
	// "contested": non-overlapping sightings do not rule out a takeover of a
	// quiet host (the JSON report carries the windows).
	for _, c := range inv.Conflicts {
		addKind(c.IP, "contested")
	}

	hostByIP := map[string][]string{} // idText(IP) → ids of the hosts holding it
	hostByIPMAC := map[string]bool{}
	hostByMAC := map[string]string{} // MAC → lowest host id carrying it
	// owned lists the addresses a host owns: its primary IP, plus each other
	// address it answered for that is no host's primary (a primary wins).
	primary := map[string]bool{}
	for _, h := range inv.Hosts {
		if h.IP != "" {
			primary[h.IP] = true
		}
	}
	// A host suspected of ARP-spoofing a gateway (inv.SuspectedARPSpoofing)
	// owns no gateway IP it claims: the address then materializes as an "ip:"
	// node carrying the gateway role, and the host is marked "suspect" instead.
	// Ownership (hostByIP, which the queried edges use) is not affected by
	// conflicts; only the infrastructure role is: a contested IP gives the
	// infra role solely to a host whose MAC is Expected in the conflict
	// (contestedNamer), so no claimant is credited with it.
	barred := suspectGateways(inv)
	poisoners := poisonerSet(inv.SuspectedNamePoisoning)
	sweeper := sweeperMatcher(inv.SuspectedARPSweeps)
	mayName := contestedNamer(inv.Conflicts)
	owned := func(h model.Host) []string {
		var out []string
		if h.IP != "" && !barred[h.MAC][h.IP] {
			out = append(out, h.IP)
		}
		for _, ip := range otherIPs(h) {
			if !primary[ip] && !barred[h.MAC][ip] {
				out = append(out, ip)
			}
		}
		return out
	}
	for _, h := range inv.Hosts {
		id := "host:" + idText(h.IP+"|"+h.MAC)
		node := Node{ID: id, Type: "host", Attr: map[string]string{}}
		set := func(k, v string) {
			if v != "" {
				node.Attr[k] = v
			}
		}
		set("ip", h.IP)
		if len(h.IPs) > 1 {
			set("ips", graphList(h.IPs))
		}
		set("mac", h.MAC)
		set("hostnames", graphList(h.Hostnames))
		set("os", h.OS)
		if h.OSConfidence > 0 {
			node.Attr["os_confidence"] = strconv.FormatFloat(h.OSConfidence, 'f', -1, 64)
		}
		set("vendor", h.Vendor)
		set("device", h.Device)
		set("role", h.Role)
		set("domain", h.Domain)
		set("services", graphList(h.Services))
		set("sources", graphList(h.Sources))
		ips := owned(h)
		var infraIPs []string
		for _, ip := range ips {
			if mayName(h.MAC, ip) {
				infraIPs = append(infraIPs, ip)
			}
		}
		var infra []string
		if anyIn(inv.Gateways, infraIPs) {
			infra = append(infra, "gateway")
		}
		if anyIn(inv.DNSServers, infraIPs) {
			infra = append(infra, "dns")
		}
		if anyIn(inv.DHCPServers, infraIPs) {
			infra = append(infra, "dhcp-server")
		}
		for _, ip := range infraIPs {
			if mgmtIPs[ip] {
				infra = append(infra, "mgmt")
				break
			}
		}
		set("infra", strings.Join(infra, ","))
		var suspect []string
		if len(barred[h.MAC]) > 0 {
			suspect = append(suspect, "arp-spoofing")
		}
		if poisoners[[2]string{h.MAC, h.IP}] {
			suspect = append(suspect, "name-poisoning")
		}
		if sweeper(h) {
			suspect = append(suspect, "arp-sweep")
		}
		set("suspect", strings.Join(suspect, ","))

		g.Nodes = append(g.Nodes, node)
		for _, ip := range ips {
			hostByIP[idText(ip)] = append(hostByIP[idText(ip)], id)
		}
		hostByIPMAC[keyOf(h.IP, h.MAC)] = true
		if h.MAC != "" {
			if cur, ok := hostByMAC[h.MAC]; !ok || id < cur {
				hostByMAC[h.MAC] = id
			}
		}
	}

	// Name nodes: one per queried-but-unseen name. Names with the same id
	// (lowercased, XML-invalid characters stripped) are kept once (the names
	// come sorted by name, so the first wins), except that a later high-value
	// name takes the node over: a junk spelling must not hide the mark.
	nameNode := map[string]int{} // id → index in g.Nodes
	for _, u := range inv.QueriedUnseen {
		id := nameID(u.Name)
		if i, ok := nameNode[id]; ok {
			if a := g.Nodes[i].Attr; u.HighValue != "" && a["high_value"] == "" {
				a["name"], a["high_value"] = u.Name, u.HighValue
			}
			continue
		}
		nameNode[id] = len(g.Nodes)
		node := Node{ID: id, Type: "name", Attr: map[string]string{}}
		if u.Name != "" {
			node.Attr["name"] = u.Name
		}
		if u.HighValue != "" {
			node.Attr["high_value"] = u.HighValue
		}
		g.Nodes = append(g.Nodes, node)
	}

	// IP nodes: an IP that is not any host's own address but still plays a role
	// (infrastructure, silent or querier). A contested IP is the one exception:
	// it is always materialized, even when a host owns the address, because the
	// contested IP is a shared resource the claims edges point at.
	// A querier address that several hosts hold is materialized too: which of
	// them asked is not known, and an edge from each would be hosts x names.
	// First and last are enough: a host adds its ids together, and the store
	// never yields two hosts with one id.
	shared := func(ip string) bool {
		ids := hostByIP[ip]
		return len(ids) > 1 && ids[0] != ids[len(ids)-1]
	}
	for ip, kinds := range kindForIP {
		if len(hostByIP[ip]) > 0 && !kinds["contested"] && !(kinds["querier"] && shared(ip)) {
			continue
		}
		node := Node{ID: "ip:" + ip, Type: "ip", Attr: map[string]string{}}
		node.Attr["ip"] = ip
		node.Attr["kind"] = joinKinds(kinds)
		g.Nodes = append(g.Nodes, node)
	}

	// claimSource is the node a conflict claim comes from: the host owning the
	// exact (IP, MAC), else the host carrying that MAC under another IP (the
	// store keys hosts by MAC, so a MAC that claims a second IP — e.g. an HSRP
	// router answering for the virtual gateway — is still one host), else "".
	claimSource := func(ip, mac string) string {
		if hostByIPMAC[keyOf(ip, mac)] {
			return "host:" + idText(ip+"|"+mac)
		}
		return hostByMAC[mac]
	}

	// MAC nodes: a conflict MAC that no host carries at all.
	seenMac := map[string]bool{}
	for _, c := range inv.Conflicts {
		for _, mac := range c.MACs {
			if mac == "" || claimSource(c.IP, mac) != "" {
				continue
			}
			id := "mac:" + idText(mac)
			if seenMac[id] {
				continue
			}
			seenMac[id] = true
			g.Nodes = append(g.Nodes, Node{ID: id, Type: "mac", Attr: map[string]string{}})
		}
	}

	// Edges.
	var edges []Edge
	// Queried: the host that asked for a name links to its name node; when no
	// host or more than one holds the querier IP, the "ip:" node links instead.
	for _, u := range inv.QueriedUnseen {
		target := nameID(u.Name)
		linked := map[string]bool{} // a host asking from two of its IPs links once
		for _, q := range u.Queriers {
			if q == "" {
				continue
			}
			if ids := hostByIP[idText(q)]; len(ids) > 0 && !shared(idText(q)) {
				for _, src := range ids {
					if !linked[src] {
						linked[src] = true
						edges = append(edges, Edge{Source: src, Target: target, Type: "queried"})
					}
				}
			} else {
				edges = append(edges, Edge{Source: "ip:" + idText(q), Target: target, Type: "queried"})
			}
		}
	}
	// Claims: each MAC that claimed a contested IP links to that IP's node.
	for _, c := range inv.Conflicts {
		target := "ip:" + idText(c.IP)
		gw := containsString(inv.Gateways, c.IP)
		expected := map[string]bool{}
		for _, mac := range c.Expected {
			expected[mac] = true
		}
		for _, mac := range c.MACs {
			if mac == "" {
				continue
			}
			src := claimSource(c.IP, mac)
			if src == "" {
				src = "mac:" + idText(mac)
			}
			e := Edge{Source: src, Target: target, Type: "claims"}
			attr := map[string]string{}
			if gw {
				attr["gateway"] = "true"
			}
			if expected[mac] {
				attr["expected"] = "true"
			}
			if len(attr) > 0 {
				e.Attr = attr
			}
			edges = append(edges, e)
		}
	}

	// Hosts with neither IP nor MAC share an id: the attributes order them.
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.ID < b.ID || a.ID == b.ID && fmt.Sprint(a.Attr) < fmt.Sprint(b.Attr)
	})
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Type < b.Type
	})
	// One edge per (source, target, type): two entries may share a node.
	edges = slices.CompactFunc(edges, func(a, b Edge) bool {
		return a.Source == b.Source && a.Target == b.Target && a.Type == b.Type
	})
	for i := range edges {
		edges[i].ID = "e" + strconv.Itoa(i)
	}
	g.Edges = edges

	return g
}

// idText makes untrusted text safe for a node id: what XML cannot carry is
// removed here, before ids are compared, so the GraphML writer cannot turn two
// ids into one and both exporters use the same ids.
func idText(s string) string { return sanitizeXML(strings.ToValidUTF8(s, "\uFFFD")) }

// nameID is the id of a queried name's node.
func nameID(name string) string { return "name:" + idText(strings.ToLower(name)) }

// keyOf joins an IP and MAC into a single lookup key, unambiguous even for the
// empty-string edge cases.
func keyOf(ip, mac string) string { return ip + "\x00" + mac }

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// kindOrder is the canonical rendering order for an IP node's "kind" list, so
// the comma-joined string is stable.
var kindOrder = []string{"gateway", "dns", "dhcp-server", "mgmt", "silent", "querier", "contested", "reused"}

// graphListEscaper escapes the list separator and its own escape character.
var graphListEscaper = strings.NewReplacer(`\`, `\\`, `,`, `\,`)

// graphList joins a list attribute with ",", escaping "\" as "\\" and "," as
// "\," in each element, because a hostname may legitimately contain a comma
// (DHCP option 12 is free-form). A list without either character is joined
// exactly as before.
func graphList(vals []string) string {
	esc := make([]string, len(vals))
	for i, v := range vals {
		esc[i] = graphListEscaper.Replace(v)
	}
	return strings.Join(esc, ",")
}

func joinKinds(kinds map[string]bool) string {
	var out []string
	for _, k := range kindOrder {
		if kinds[k] {
			out = append(out, k)
		}
	}
	return strings.Join(out, ",")
}

// nodeAttrKeys and edgeAttrKeys are the full attribute schema each format
// declares, in a stable order. GraphML key ids must be unique across the whole
// document, so the writer prefixes them by scope (n_ node, e_ edge, g_ graph)
// while attr.name keeps the plain attribute name. Values that end up empty are omitted as <data>,
// but the keys stay so a consumer can rely on a fixed schema.
var nodeAttrKeys = []string{
	"device", "domain", "high_value", "hostnames", "infra", "ip", "ips", "kind",
	"mac", "name", "os", "os_confidence", "role", "services", "sources",
	"suspect", "type", "vendor",
}

var edgeAttrKeys = []string{"expected", "gateway", "type"}

// graphml types -------------------------------------------------------------

type graphmlDoc struct {
	XMLName xml.Name     `xml:"graphml"`
	Xmlns   string       `xml:"xmlns,attr"`
	Keys    []graphmlKey `xml:"key"`
	Graph   graphmlGraph `xml:"graph"`
}

type graphmlKey struct {
	ID       string `xml:"id,attr"`
	For      string `xml:"for,attr"`
	AttrName string `xml:"attr.name,attr"`
	AttrType string `xml:"attr.type,attr"`
}

type graphmlGraph struct {
	ID          string        `xml:"id,attr"`
	EdgeDefault string        `xml:"edgedefault,attr"`
	Data        []graphmlData `xml:"data"`
	Nodes       []graphmlNode `xml:"node"`
	Edges       []graphmlEdge `xml:"edge"`
}

type graphmlData struct {
	Key   string `xml:"key,attr"`
	Value string `xml:",chardata"`
}

type graphmlNode struct {
	ID   string        `xml:"id,attr"`
	Data []graphmlData `xml:"data"`
}

type graphmlEdge struct {
	ID     string        `xml:"id,attr"`
	Source string        `xml:"source,attr"`
	Target string        `xml:"target,attr"`
	Data   []graphmlData `xml:"data"`
}

// GraphML writes the host graph as GraphML, loadable by Gephi, yEd, Cytoscape
// and networkx.read_graphml. Values are escaped via encoding/xml and stripped
// of XML-1.0-invalid characters first, since they originate in untrusted
// network traffic.
func GraphML(w io.Writer, inv Inventory) error {
	g := BuildGraph(inv)

	var keys []graphmlKey
	for _, name := range nodeAttrKeys {
		typ := "string"
		if name == "os_confidence" {
			typ = "double"
		}
		keys = append(keys, graphmlKey{ID: "n_" + name, For: "node", AttrName: name, AttrType: typ})
	}
	for _, name := range edgeAttrKeys {
		keys = append(keys, graphmlKey{ID: "e_" + name, For: "edge", AttrName: name, AttrType: "string"})
	}

	graph := graphmlGraph{ID: "silmap", EdgeDefault: "directed"}

	// Engagement metadata, when present, rides on the <graph> element.
	if m := g.Meta; m != nil {
		if m.Engagement != "" {
			keys = append(keys, graphmlKey{ID: "g_engagement", For: "graph", AttrName: "engagement", AttrType: "string"})
			graph.Data = append(graph.Data, graphmlData{Key: "g_engagement", Value: sanitizeXML(m.Engagement)})
		}
		if m.Operator != "" {
			keys = append(keys, graphmlKey{ID: "g_operator", For: "graph", AttrName: "operator", AttrType: "string"})
			graph.Data = append(graph.Data, graphmlData{Key: "g_operator", Value: sanitizeXML(m.Operator)})
		}
		if !m.Generated.IsZero() {
			keys = append(keys, graphmlKey{ID: "g_generated_at", For: "graph", AttrName: "generated_at", AttrType: "string"})
			graph.Data = append(graph.Data, graphmlData{Key: "g_generated_at", Value: m.Generated.UTC().Format(time.RFC3339)})
		}
		// Always present with the metadata, true or false: the scope the
		// graph was produced under.
		keys = append(keys, graphmlKey{ID: "g_ipv6_link_local", For: "graph", AttrName: "ipv6_link_local", AttrType: "boolean"})
		graph.Data = append(graph.Data, graphmlData{Key: "g_ipv6_link_local", Value: strconv.FormatBool(m.IPv6LinkLocal)})
	}

	for _, n := range g.Nodes {
		gn := graphmlNode{ID: sanitizeXML(n.ID)}
		gn.Data = append(gn.Data, graphmlData{Key: "n_type", Value: sanitizeXML(n.Type)})
		for _, k := range sortedKeys(n.Attr) {
			if v := n.Attr[k]; v != "" {
				gn.Data = append(gn.Data, graphmlData{Key: "n_" + k, Value: sanitizeXML(v)})
			}
		}
		graph.Nodes = append(graph.Nodes, gn)
	}

	for _, e := range g.Edges {
		ge := graphmlEdge{ID: e.ID, Source: sanitizeXML(e.Source), Target: sanitizeXML(e.Target)}
		ge.Data = append(ge.Data, graphmlData{Key: "e_type", Value: sanitizeXML(e.Type)})
		for _, k := range sortedKeys(e.Attr) {
			if v := e.Attr[k]; v != "" {
				ge.Data = append(ge.Data, graphmlData{Key: "e_" + k, Value: sanitizeXML(v)})
			}
		}
		graph.Edges = append(graph.Edges, ge)
	}

	doc := graphmlDoc{Xmlns: "http://graphml.graphdrawing.org/xmlns", Keys: keys, Graph: graph}

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	return enc.Flush()
}

// GraphJSON writes the host graph as node-link JSON: {"nodes":[...],
// "edges":[...]} with an optional "meta" object. Node attributes are flattened
// onto each node object alongside "id" and "type".
func GraphJSON(w io.Writer, inv Inventory) error {
	g := BuildGraph(inv)

	nodes := make([]map[string]any, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		m := map[string]any{"id": n.ID, "type": n.Type}
		for _, k := range sortedKeys(n.Attr) {
			v := n.Attr[k]
			if v == "" {
				continue
			}
			if k == "os_confidence" {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					m[k] = f
					continue
				}
			}
			m[k] = v
		}
		nodes = append(nodes, m)
	}

	edges := make([]map[string]any, 0, len(g.Edges))
	for _, e := range g.Edges {
		m := map[string]any{"id": e.ID, "source": e.Source, "target": e.Target, "type": e.Type}
		for _, k := range sortedKeys(e.Attr) {
			if v := e.Attr[k]; v != "" {
				m[k] = v
			}
		}
		edges = append(edges, m)
	}

	out := map[string]any{"nodes": nodes, "edges": edges}
	if m := g.Meta; m != nil {
		meta := map[string]any{}
		if m.Engagement != "" {
			meta["engagement"] = m.Engagement
		}
		if m.Operator != "" {
			meta["operator"] = m.Operator
		}
		if !m.Generated.IsZero() {
			meta["generated_at"] = m.Generated.UTC().Format(time.RFC3339)
		}
		// Always written with the metadata, true or false, so meta is never
		// empty once Meta is set.
		meta["ipv6_link_local"] = m.IPv6LinkLocal
		out["meta"] = meta
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// sortedKeys returns the keys of m in sorted order.
func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// isValidXMLRune reports whether r is a character XML 1.0 permits (tab, LF, CR,
// and the printable planes; no other control characters).
func isValidXMLRune(r rune) bool {
	return r == 0x9 || r == 0xA || r == 0xD ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

// sanitizeXML strips characters invalid in XML 1.0 (control characters other
// than tab/LF/CR) from a value before it is written, so no crafted hostname can
// produce malformed GraphML. encoding/xml then escapes the remaining markup.
func sanitizeXML(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return !isValidXMLRune(r) }) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isValidXMLRune(r) {
			return r
		}
		return -1
	}, s)
}

// anyIn reports whether any of ips is in list.
func anyIn(list, ips []string) bool {
	for _, ip := range ips {
		if containsString(list, ip) {
			return true
		}
	}
	return false
}
