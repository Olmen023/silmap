# silmap

[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
![Parsers](https://img.shields.io/badge/passive%20parsers-23-informational)
![Passive capture packets sent](https://img.shields.io/badge/passive%20capture%20packets%20sent-0-success)

**TL;DR** — run silmap on a host inside a network you are authorized to assess
and it builds an inventory of hosts, switches, routers, VLANs and gateways
purely from the broadcast and multicast traffic already on the segment. The
passive capture sends no packets (only the optional, ROE-gated active ARP
sweep does), every parser is fuzzed, every session is bound to a Rules of
Engagement file and an append-only audit log.

> Stability: until 1.0, flags, the ROE format, the JSON and CSV output and the
> SQLite schema may change between minor versions (see the
> [CHANGELOG](CHANGELOG.md)).

Passive internal-network inventory sensor for **authorized** red-team and
pentest engagements. silmap builds a map of an internal segment from the
traffic hosts broadcast on their own — ARP, mDNS, LLMNR, NBT-NS, DHCP, the
Windows Browser protocol, SSDP, WS-Discovery, LLDP, CDP, HSRP, VRRP, OSPF,
EIGRP, MNDP, RIP, DTP, VTP and STP, plus IPv6 Neighbor Discovery, DHCPv6,
RIPng and MLD when the ROE opts in — and correlates it into a host graph,
**without putting a packet on the wire** in passive mode.

> Authorized use only. silmap refuses to start without a valid, unexpired
> Rules of Engagement file that pins it to specific interfaces and in-scope
> networks. Every capture session is recorded in an append-only audit log.

silmap is passive by default and by construction. An optional, opt-in active
ARP sweep (`-active-arp`) exists as a separate, ROE-gated module for when an
engagement authorizes light active discovery; it stays off unless you ask for
it. See [Active sweep](#active-sweep-opt-in).

## Why passive

Active discovery (ping sweeps, SYN scans, broad SMB/LDAP enumeration) is what
trips NDR, SIEM volume rules and AD telemetry. silmap optimizes for the other
path: listen to what the segment already leaks and emit nothing identifiable,
so the sensor stays below detection thresholds by construction.

## Handling untrusted input

Everything silmap parses is attacker-controllable traffic, so it is treated as
hostile: every parser runs behind a panic-recovering wrapper (and the DHCP/DNS
decoders are guarded individually) so a crafted packet cannot crash the sensor;
names taken off the wire are stripped of control characters, length-capped and
bounded per host; the CSV export neutralizes spreadsheet formula injection; and
all SQL uses parameterized queries. The parser set is fuzzed (`make fuzz`), with
the crashing inputs it has found kept as regression seeds.

## Features

- Nineteen passive parsers by default, plus IPv6 NDP, DHCPv6, RIPng and MLD when the ROE opts in: ARP, mDNS, LLMNR, NBT-NS, DHCP, Windows Browser,
  SSDP/UPnP, WS-Discovery (printers, NAS, cameras, Windows hosts), LLDP and CDP
  (switches, routers and VoIP phones: system name, management IP, capabilities;
  CDP also carries the exact platform/model string), HSRP + VRRP (the virtual
  gateway IP clients route through, Cisco and open-standard), OSPF (router-id,
  area and authentication mode), EIGRP (autonomous-system number, IOS/EIGRP
  release and authentication mode), MNDP (MikroTik routers: identity, exact
  board model and RouterOS version), RIP (routers advertising the prefixes
  reachable beyond the segment and whether RIP authentication is on), DTP
  (switch ports open to trunking), VTP (the VTP domain, its configuration
  revision and every VLAN of the domain), and STP (the spanning-tree root
  bridge — the core of the switched segment).
- Correlated host graph: hostnames, services, domain/role, OS family with a
  confidence score (from DHCP vendor class, mDNS service types, the initial
  IP TTL and the Windows version in a Browser announcement; independent signals
  that agree corroborate and raise confidence; text, Markdown and CSV never
  print more than 99%, JSON and graph outputs keep the exact value), and
  NIC vendor from the MAC OUI (flags VMs, and flags a locally-administered /
  randomized MAC whose real vendor is deliberately hidden).
- Device model intel: exact hardware model from mDNS device-info TXT records
  (e.g. `Macmini8,1`), which also corroborates the OS family.
- Poisoning candidates: names hosts look up over LLMNR/NBT-NS (and specific
  `.local` hosts over mDNS) that never announce, each annotated with the hosts
  that asked — concrete Responder / spoofing targets, not just a list of
  missing names. A domain or workgroup that a host announced counts as known,
  and so does a longer name without dots whose first 15 bytes are the hostname
  of a host seen over NetBIOS (which cuts names there). Neither applies to WPAD or
  ISATAP, nor on the word of a name-poisoning suspect. Known limit: an
  attacker who announces a domain hides that name from the candidates, and long
  names that share their first 15 bytes look the same.
- Silent hosts: in-scope IPs the segment ARP-requests (who-has) that never
  announce themselves — silent or down hosts, and candidate targets, found
  from what the segment itself asks. A DHCP server's address and a management
  address a switch advertised over CDP/LLDP are not listed (the latter is
  under Infrastructure). Addresses that only a suspected ARP sweep asked for
  are listed with the sweep instead.
- Advertised routes: RIP (and, with IPv6 link-local scope, RIPng) responses
  reveal the prefixes a router advertises — the
  subnets reachable beyond this segment — useful context for planning; a
  prefix that is not wholly inside one of the ROE's in-scope CIDRs (a
  foreign prefix, or a supernet such as 10.0.0.0/8) is removed by the sensor
  and never reported.
- Out-of-scope removals, counted: the summary, the Markdown report and the
  JSON (`out_of_scope_removed`) give, per field, how many removals the ROE
  filter made during the run — events dropped for an out-of-scope sender
  (`source`) or management IP, addresses taken out of facts (`gateway`,
  `route`, …) and the `[out of scope]` labels the scrub put in texts
  (`hostname`, `summary`, …: labels, not distinct addresses). Numbers only:
  the removed addresses are kept nowhere. With a reused `-db` database, the
  report is filtered again by the current ROE (its CIDRs and interfaces), and
  what that removes is counted under the same keys plus `host` (a host seen at
  an out-of-scope IP or on an unauthorised interface is dropped whole; so is
  a host with a full IP list in a database written, even in part, by an
  earlier silmap, see below), `host-ip`, `querier`, `conflict`, `role`, `os`,
  `os-signal`, `host-source`, `stp-root` and `fact`. A host dropped that way
  also takes its addresses out of the silent hosts and the names only it
  holds out of the queried-but-unseen names (counted under `wanted-ip` and
  `query`), since it did announce. Limits: the database
  keeps no sender or interface for a fact, a wanted name or IP or a conflict,
  so those are judged by their content only, and a host's interface is the
  first one its MAC was seen on.
- What the scope filter hides in names and texts: out-of-scope IPv4 and IPv6
  addresses written as such (non-ASCII decimal digits and zero-padded octets
  included), reverse-lookup names, dotted forms with a hexadecimal part,
  host, query and domain names that are wholly a number a resolver reads as an
  address (`3232235777`), and cloud default host names (`ip-192-168-5-9`,
  where the domain after it is kept). It does not hide addresses encoded any
  other way (`sw-192-168-5-9`, `192-168-5-9`, `ip_192_168_5_9`,
  `ip-c0a80509`, `ec2-192-168-5-9`, or non-ASCII letters or hyphens in the cloud
  form), nor names that identify a machine
  without an address.
- Primary address: a host seen at both IPv4 and IPv6 addresses is listed by
  its first IPv4 address; its IPv6 addresses (link-local `fe80::` and global)
  follow as secondary addresses (`ips` in JSON and graph outputs), whichever
  family was seen first. A host seen only over IPv6 keeps its first IPv6
  address, and so does a host whose address list filled up with IPv6
  addresses before any IPv4 one was seen (the cap below refuses the IPv4
  address). The order is applied when the inventory is read, so databases
  written by earlier versions are reported the same way.
- Per-host address cap: a host keeps at most 64 addresses. Once full, it
  takes no new address, and the event that brought the refused address adds
  nothing else to the host (no name, service, OS hint, timestamps), so all of
  a host's data comes from addresses it records or from sightings with no
  address, and the scope check covers it. What that event says about the
  network (gateways, DNS servers, names it looked up) is still recorded. A
  flood of forged ARP replies or IPv6 Neighbor Advertisements with a
  victim's MAC therefore cannot erase the victim from the report, but if the
  flood comes first the victim may be listed with forged addresses only and
  without its real address or name: a full list (see the truncated line) is
  a sign of exactly that. The refusals are counted in the
  `Truncated (cap reached, oldest kept)` line (`host-ips`), with no address.
  A database written, even in part, by an earlier silmap carries no proof
  that it followed this rule, so a full host read from one is still dropped
  whole and counted under `host`; use a new `-db` file to lift that.
- Flood caps: at most 65,536 hosts, 65,536 IPs tracked for conflicts and 16
  MACs per IP (counted apart for the MACs of routed NetBIOS), on top of the per-host (64 addresses) and per-fact-kind (256)
  caps. Past a cap the first entries are kept and new ones are dropped and
  counted in the `Truncated` line (`hosts`, `conflict-ips`, `ip-macs`). With
  `-db` the SQLite observation log is capped at 2,000,000 rows, first rows
  kept; past it events are counted under `observations` instead of logged,
  while hosts, names, facts and IP/MAC bindings keep updating. Once that cap
  is hit no conflict is labelled sequential, since the windows come from the
  log. Use a new `-db` file per engagement. Tested with lowered caps and with
  the real host cap in memory; not measured under a live flood.
- Layer-2 and routing findings: routers whose OSPF/EIGRP/RIP/RIPng
  authentication is `none` or cleartext (route injection) and switch ports whose DTP mode is
  `desirable` or `auto` (a host that answers gets a trunk to every VLAN), or
  that already trunk on the sensor's link, are
  counted in the findings line, listed in the summary and Markdown report and
  ranked in the priority targets. A router with several IPv4 addresses is
  listed with the others too ("10.0.10.1 (also 10.0.20.1)"), since the weak
  packet may have come from any of them.
- Routed NetBIOS: an NBT-NS or Browser datagram sent unicast from another
  subnet reaches the sensor with the router's MAC. When it looks routed
  (unicast destination MAC and IPv4 address, TTL 1 to 16 below 64, 128 or 255)
  and its source address is bound to no MAC, that MAC is left out, so the
  remote host is listed by its IP and the router does not take its name or
  look like a spoofer. If the address is already bound to a MAC, the event is
  recorded as usual, so forwarding a neighbour's traffic still shows as an IP
  conflict; a MAC left out earlier counts in it too. Known limits: whoever
  forges the TTL of a unicast NetBIOS frame can keep their MAC out of that
  event; an attacker relaying a victim never seen directly looks like its
  router; other protocols routed unicast are not judged, and one that binds the
  remote address to the router's MAC ends the exception for that address; a
  host listed by IP alone is taken over only by a MAC first seen at that
  address, so an already known MAC that claims it gives a second row.
- Grouped targets summary (`-summary`): DCs, servers, network devices, phones,
  VMs, an OS breakdown,
  the segment infrastructure (gateways, DNS servers, the DHCP server itself and
  the domain) leaked by DHCP — each cross-referenced against the host graph, so
  an infrastructure IP that also announced itself is shown with its identity,
  and IP-conflict warnings (one IP on several MACs — possible ARP spoofing,
  flagged when the IP is a known gateway). First-hop redundancy virtual MACs
  (HSRP/VRRP/GLBP) are recognized and labelled, so in a gateway conflict the
  legitimate virtual MAC is annotated *expected* and the other claimant
  *suspect* — at a glance you know which MAC is the standby group and which one
  to scrutinize. *Expected* means the MAC has the reserved virtual format, not
  proof of legitimacy: an attacker can also forge the virtual MAC itself.
  When the MACs of a non-infrastructure IP were seen one after another (each
  sighting window disjoint, at least 10 minutes apart) the conflict is still
  a warning but carries each MAC's window and a note that it may be a DHCP
  lease reassignment: a passive sensor cannot tell that from the takeover of
  a quiet host.
  **ARP spoofing with several IPs** (heuristic): a MAC whose addresses
  include a known gateway IP and at least one non-gateway address is listed
  as a
  *suspected ARP spoofing* host (text/Markdown warning, `suspected_arp_spoofing`
  in the JSON, a `suspect` attribute on its graph node). The report never
  names the gateway after that host: the gateway line shows the bare IP and the
  graph gives the role to an `ip:` node. Its addresses that a different MAC
  also claims (an IP conflict, or another host's own IP — typically the real
  router owning the gateway) are listed as the stronger evidence. A MAC
  holding gateway IPs only (a VRRP virtual MAC with several VIPs) is not
  flagged, nor is an FHRP virtual MAC with other addresses while no other MAC
  claims any of them. Known limit: whoever uses a virtual MAC that nobody else
  contests is not flagged. Only IPv4 addresses count, plus an IPv6 address that is itself a
  known gateway when an IPv4 gateway is also known: a dual-stack router seen
  from its fe80:: address is not flagged, while a station sending rogue IPv6
  Router Advertisements next to its own IPv4 is. A rogue RA is missed when no
  IPv4 gateway was seen, and a second IPv6 router with its own IPv4 is
  flagged. Known false positives: proxy ARP (a router answering for hosts
  behind it), a router seen from both sides (a SPAN port or several VLANs, where
  the hosts it forwards for are also seen directly), routers or firewalls with
  several addresses on one segment
  (secondary addresses, VRRP/HSRP/CARP running with the real MAC), and similar
  devices that answer ARP on behalf of others. A passive sensor cannot tell
  these from an attack: treat the line as a lead to verify (switch CAM/ARP
  tables), not a verdict.
  **Name poisoning** (heuristic): a host holding four or more names that
  other hosts queried over LLMNR, NBT-NS or mDNS is listed as a *name-poisoning
  suspect* (text/Markdown warning, `suspected_name_poisoning` in the JSON,
  `suspect=name-poisoning` on its graph node), which is what a Responder-style
  poisoner answering with its own address looks like. Names that differ only
  in case, a `.local` or domain suffix, or NetBIOS truncation to 15 bytes
  count once. The host must have at most one IPv4 address (a MAC fronting
  several machines is not judged), unless it is also an ARP-spoofing suspect.
  Its hostnames no longer count as announced, so the names it answered stay
  in `queried_unseen` with `answered_by` naming it (the first 16 addresses in
  text order, the rest counted; every suspect is in
  `suspected_name_poisoning`), and the WPAD note is kept.
  A server legitimately holding several aliases looks the same: it is a lead,
  not a verdict. LLMNR and NBT-NS answers are unicast to the querier, so a
  sensor without a SPAN port mostly sees mDNS answers: no suspect does not
  mean no poisoning.
  **ARP sweep** (heuristic): a host that asks for 32 or more different
  addresses within 10 seconds is listed as an *ARP-sweep suspect*
  (text/Markdown warning, `suspected_arp_sweeps` in the JSON,
  `suspect=arp-sweep` on its graph node), with how many addresses, their
  range, and the time between the first and the last one: what `arp-scan` or `nmap -sn` look like from the
  segment. Ordinary hosts ask for a handful of neighbours, and a gateway for
  many but spread over time. A gateway after a restart, one that somebody
  scans through, or a monitoring server can still pass the threshold, so it is
  a lead, not a verdict. Change it with `-arp-sweep-ips` and
  `-arp-sweep-window`; a scan slower than that is not reported. The
  addresses nobody else asked for leave the silent hosts and are listed in
  the JSON under the sweep. The probes of silmap's own `-active-arp` are not
  counted. ARP is not authenticated, so somebody on the segment can abuse
  this: forge requests in another host's name to make it look like the
  scanner, and with that move an address only that host asked for out of the
  silent hosts (check `only_requested_by_sweep`); change MAC or IP on every
  request, or use `0.0.0.0` or an address outside the ROE, to go unreported;
  or send 131072 different requests so that later ones are not recorded (the
  report then shows `arp-requests` as truncated). No suspect does not mean no scan.
- An IP in a conflict is never named after a claimant: the DNS, DHCP and
  gateway lists, the Markdown priority targets and the graph's infrastructure
  roles show it bare (the conflict line lists the claimants), unless the MAC
  is expected there (an FHRP virtual MAC or a VRRP node). With a single
  claimant and a silent real server there is no conflict, so a name next to an
  infrastructure IP only means that host claimed the address; it does not
  prove the host is the server.
- Output as text, JSON, Markdown (`-format md`, or its alias `markdown`) or
  CSV, to stdout or a file (JSON and CSV fields:
  [docs/output-formats.md](docs/output-formats.md)). The Markdown
  report is engagement-ready: it leads with a ranked "Priority targets"
  shortlist (DCs, gateways, DHCP/DNS servers, network devices, servers,
  CDP/LLDP management IPs; a phone's management IP is labelled separately and
  listed after the others), then the host table, infrastructure and
  conflicts. Exports are self-documenting: the engagement, operator and
  generation time are stamped into the Markdown header and the JSON `meta`
  object.
- SQLite persistence, one database per engagement.
- ROE enforcement (interfaces, in-scope CIDRs, time-box, expiry) and an
  append-only audit log of every capture session. The audit log fails closed:
  the session and its ROE are recorded before any frame is processed or any
  probe is sent; if that record cannot be written (disk full, I/O error)
  nothing starts. A write that fails later stops the capture and the active
  sweep (no event is emitted and no new probe starts after it), then silmap writes the report with
  what it already captured, says so on stderr and exits 1.

## Architecture

```
sensor (capture + scope guard, passive-only)  ──events──▶  core (correlation)
                                                               │
                                                        store (SQLite / mem)
                                                               │
                                                        report (inventory)
```

- `internal/model`  — normalized `Event` and entity types; everything derives
  from the append-only observation stream (provenance), up to the observation
  cap (2,000,000 rows): past it, hosts and facts keep updating without a
  logged observation row, and the report's truncated section says so.
- `internal/roe`    — loads and enforces the Rules of Engagement (authorized
  interfaces, in-scope CIDRs, capture time-box, expiry). Fails closed.
- `internal/sensor` — the only network-facing layer. The `PacketSource` seam
  is receive-only by construction: the sensor package has no transmit path.
  The only code that transmits is the separate, opt-in `internal/activescan`
  module (see [Active sweep](#active-sweep-opt-in)). Its
  scope guard drops an event whose source or management address is outside
  the ROE (or does not parse), and strips out-of-scope addresses from the rest
  — ARP who-has targets, gateways, DNS servers, the DHCP server and the VTP
  updater — so nothing outside the ROE reaches the store or any report.
- `internal/store`  — persistence; an in-memory store and a pure-Go SQLite
  backend (`-db`), both in use.
- `internal/core`   — correlates events into the host graph.
- `internal/report` — renders the inventory (text / JSON / Markdown / CSV).

## Status

Working passive pipeline. gopacket capture is wired with two backends behind
the `PacketSource` seam:

- **Offline** (`-pcap`): pure-Go `pcapgo` replay of a capture file. Builds and
  runs anywhere, including Windows without Npcap. Only classic pcap files with
  Ethernet framing are read: a capture taken with `tcpdump -i any` (Linux
  SLL/SLL2) or of raw IP is refused rather than misread; capture on one
  Ethernet interface, or convert it with `editcap -T ether`. Records over
  256 KiB, libpcap's maximum snap length, are rejected.
- **Live** (`-live`): `gopacket/pcap`, built on linux with cgo, or on
  Windows with `-tags npcap` (pure Go, loading Npcap's `wpcap.dll` at run time;
  `//go:build (linux && cgo) || (windows && npcap)`); non-promiscuous and
  narrowed by a BPF filter (printed at start-up). The filter widens to
  IPv6 link-local/multicast ICMPv6 (NDP, MLD), DHCPv6 and RIPng traffic only
  when the ROE sets `"ipv6_link_local": true`; otherwise it is the default one,
  unchanged. The capture is not promiscuous, so the network card may drop
  multicast frames for groups the sensor host has not joined, at layer 2 and in
  IPv4 as much as in IPv6: STP, CDP/DTP/VTP, LLDP, OSPF, EIGRP, HSRP, VRRP,
  RIPv2, and SSDP, WS-Discovery, mDNS or LLMNR when the host runs nothing that
  listens to them, as well as ff02::1:2, ff02::9, ff02::16 and other hosts'
  solicited-node groups. What reliably arrives is broadcast (ARP requests, DHCP
  client broadcasts, NBT-NS, Browser, RIPv1, MNDP), ff02::1 (Router
  Advertisements, MLD queries) and unicast to the sensor. A live report with no
  network devices is therefore not proof the segment has none. To read those
  protocols, analyze with `-pcap` a capture taken in promiscuous mode (tcpdump's
  default), or, where the engagement allows it, capture live on an interface
  already set to all-multicast or promiscuous mode (on Linux, `ip link set dev
  eth0 allmulticast on`); silmap never changes the interface mode itself. Only
  Ethernet interfaces are captured: `any`, tunnels and monitor-mode interfaces
  are refused. The default Windows build leaves the live backend out, so offline
  analysis loads no DLL at all.

Nineteen passive parsers feed the correlator by default, and four more (NDP,
DHCPv6, RIPng and MLD) when the ROE opts in to IPv6 link-local scope:

- **ARP** — host IP + MAC (liveness).
- **mDNS** / **LLMNR** — hostnames, mDNS service types and device models.
- **NBT-NS** — NetBIOS names, classifying the service suffix (1b/1c → a domain
  controller announcing its domain; 20 → the file-server service label only,
  since every Windows desktop registers it, so it sets no role).
- **DHCP** — hostname, vendor/OS hint, MAC→IP binding, and the segment's
  gateways, DNS servers, DHCP server and domain.
- **Browser** — the announcing host, its dc/server/workstation role (a server
  needs the NT-server bit or the Server bit without the Workstation bit; a
  Windows desktop sets both Server and Workstation and counts as a
  workstation) and its Windows version. A server that sends no Browser
  announcements (e.g. a Windows Server with SMB1/Computer Browser removed)
  gets no role: no claim is better than listing every desktop as a server.
- **SSDP/UPnP** — media servers, routers (IGD), printers and generic UPnP.
- **WS-Discovery** (UDP 3702) — SOAP announcements from Windows Function
  Discovery, printers, NAS boxes and IP cameras, classified by `<Types>`.
- **LLDP** (EtherType 0x88cc) — switch/router/phone system name, management IP,
  role from the advertised capabilities (router, bridge, phone or access
  point; "Station Only" gives no role, since a Windows Server sends it too)
  and the 802.1 port VLAN. The
  management IP (from LLDP or CDP) is reported as such, not as the sending
  port's address: a switch sends from each port's MAC while its SVI answers ARP
  from another.
- **CDP** (SNAP 0x2000) — the Cisco equivalent, plus the exact platform/model
  string (e.g. `cisco WS-C2960`) and the native VLAN.
- **HSRP** (UDP 1985) / **VRRP** (IP proto 112) — the virtual gateway IP
  clients route through, Cisco-proprietary and open-standard respectively. A
  hello sent from the virtual MAC is attributed to the virtual IP, not to the
  active router's real address (which is not recorded from it), so the router
  talking from its burned-in MAC raises no false IP conflict. Only HSRPv1 and
  IPv4 VRRP are decoded. HSRP is read only from datagrams sent to UDP port
  1985 of the all-routers group 224.0.0.2.
- **STP** (802.1D Config and 802.1w/MSTP BPDUs) — the spanning-tree root
  bridge, the logical center of the switched segment.
- **OSPF** (IP proto 89) — OSPFv2 Hello packets leak a router's router-id, area
  and whether OSPF authentication is off (`none`), cleartext (`simple`) or
  cryptographic (`crypto`); no/plaintext auth flags a route-injection risk.
- **EIGRP** (IP proto 88) — Cisco EIGRP Hello packets leak a router's
  autonomous-system number, its IOS/EIGRP release and whether EIGRP
  authentication is on (`none`/`md5`/`sha256`); only the authentication *type*
  is recorded, never the key or digest, and `none` flags a route-injection risk.
- **MNDP** (UDP 5678) — MikroTik Neighbor Discovery Protocol broadcasts leak a
  RouterOS device's identity, exact board model and RouterOS version; the
  version maps straight to known RouterOS/Winbox CVEs.
- **RIP** (UDP 520) — RIP v1/v2 routing responses leak a router and the
  prefixes it advertises (the subnets reachable beyond the segment), and
  whether RIP authentication is on (`none`/`simple`/`md5`); only the
  authentication *type* is recorded, never the password or digest, and `none`
  or `simple` (cleartext) flags a route-injection risk. RIP v1 carries no
  mask: an address that is exactly a classful network is listed as that
  network, and one with bits past its class (`10.20.1.0`) is left out, since
  its mask is unknown.
- **DTP** (SNAP 0x2004 to the Cisco multicast) — Dynamic Trunking Protocol
  frames show a switch port's trunk-negotiation mode; a port in `desirable` or
  `auto` mode trunks with anyone who answers, the classic switch-spoofing /
  VLAN-hopping finding. silmap only listens: it never sends DTP.
- **VTP** (SNAP 0x2003 to the Cisco multicast) — VLAN Trunking Protocol
  advertisements give the VTP domain, its configuration revision, the IP of
  the switch that last updated it (one "VTP domain:" line per domain, at its
  highest revision seen; the text and Markdown reports show the first eight
  domains by name plus an "… and N more" line, the JSON keeps them all) and,
  in Subset advertisements, every Ethernet VLAN of the domain (a "VTP VLANs:"
  line, kept apart from the native VLAN CDP/LLDP report so a large or forged
  advert cannot crowd it out). VTPv3 Summary/Subset adverts are not decoded beyond marking
  the sender a VTPv3 switch. The MD5 digest is never read.
- **NDP** (ICMPv6 133–137; only with `"ipv6_link_local": true` in the ROE) —
  IPv6 Neighbor Discovery: Router Advertisements name the IPv6 default
  gateway, whether hosts get addresses from DHCPv6 (`ndp-ra/managed`) or other
  settings from it (`/other`), the advertised prefixes (kept only when
  they lie inside an in-scope network; listed as "Advertised IPv6 prefixes
  (NDP)" in the summary and Markdown report and as `ipv6_prefixes` in the
  JSON inventory), RDNSS resolvers and the DNSSL search
  domain; Neighbor Solicitations and Duplicate Address Detection reveal hosts
  and the addresses they are about to use; Neighbor Advertisements bind a MAC
  to its link-local, global and privacy addresses, but only when the
  advertisement is backed by the frame's own MAC and is authoritative (a
  proxy's advertisement binds nothing). Messages with a hop limit other than
  255 (possibly from off-link), Router Advertisements and Redirects not sent
  from a link-local address, fragmented ones, and unspecified, multicast,
  loopback or IPv4-mapped addresses where a host's own address belongs are
  dropped; the extension-header chain and options are parsed by hand, with
  caps on headers, options, prefixes and resolvers. Live, the capture filter
  takes ICMPv6 only with this opt-in.
- **DHCPv6** (UDP 546/547; only with `"ipv6_link_local": true` in the ROE) —
  client messages (Solicit, Request, Confirm, Renew, Rebind, Release,
  Decline, Information-request) give the host's name (the Client FQDN, kept
  whole as a hostname, like mDNS and LLMNR names; it never fills the NetBIOS
  domain/workgroup field) and its vendor class (e.g. `MSFT 5.0`, an OS hint);
  server Advertise/Reply messages give the DNS servers and search domain
  handed out, taken only from server messages, so a crafted client packet
  cannot inject them. The on-link sender of an Advertise/Reply is labelled
  `dhcpv6-server-or-relay`, not listed as a DHCP server: with a relay agent
  it is the relay, and the server's own identity (a DUID) carries no
  address. The client and server DUIDs go
  to the event log only; the MAC inside a DUID is never trusted, the host's
  MAC is the frame's own source. Addresses a server assigns are not turned
  into hosts (nothing binds them to a MAC). Relay messages, mismatched
  message types and ports, and multicast, loopback, unspecified or
  IPv4-mapped sources are dropped; options are parsed by hand and capped.
- **RIPng** (UDP 521; only with `"ipv6_link_local": true` in the ROE) — RIPng
  responses leak an IPv6 router (by its link-local address and MAC) and the
  IPv6 prefixes it advertises, listed with the RIP routes and kept only when
  wholly inside an in-scope network, like them. Only responses from port 521
  to port 521, sent from a link-local address with hop limit 255 (as RFC
  2080 requires), are read; the default route, unreachable routes (metric
  16), next-hop entries and non-routable prefixes are skipped, and at most
  72 entries (a full 1500-byte packet) are read. Requests are ignored.
  RIPng has no authentication of its own: it relies on IPsec, and packets
  protected by IPsec (AH or ESP) are not parsed, so every RIPng response
  silmap reads travelled unprotected. The router is listed as
  `ripng/auth-none`, which flags a route-injection risk like RIP's `none`.
- **MLD** (ICMPv6 130/131/132/143; only with `"ipv6_link_local": true` in the
  ROE) — Multicast Listener Discovery (v1 and v2): every IPv6 host reports
  the multicast groups it listens to, so reports reveal hosts by link-local
  address and MAC even when they say nothing else, and queries reveal the
  querier (a router or switch, `mld-querier`). Joined link-local groups from
  a fixed table become one hint per report, e.g. `mld-joined-llmnr+mdns`
  (mDNS, LLMNR, SSDP, DHCPv6 agents, all-routers, OSPF, RIPng, EIGRP, PIM,
  VRRP); "joined" because clients listen to mDNS and LLMNR too. A host that
  reports its groups in several messages can carry several such hints
  (subject to the per-host service cap).
  Solicited-node and other groups give no hint, and source addresses in
  MLDv2 records are never read. Only messages with hop limit 1, the Router
  Alert option and a link-local unicast source are read (reports sent from
  `::` during address configuration are dropped: NDP covers that step);
  MLDv2 records are bounds-checked and capped at 64, and records of an unknown
  type are skipped, as RFC 3810 requires.

The correlator projects hostnames, services, domain/role, a normalized OS
family with a confidence score (corroborated across the DHCP vendor class, mDNS
service types and device model, the Browser version, and the initial IP TTL of
NetBIOS broadcasts — 64 → Unix-like, 128 → Windows, 255 → network device. The
TTL is read only from protocols that broadcast with the host's own default TTL,
NBT-NS and Browser; the multicast discovery protocols — mDNS, LLMNR, SSDP,
WS-Discovery — set a protocol-fixed TTL that is not an OS signal), and the NIC
vendor from the MAC OUI
(`internal/fingerprint`, which flags virtualization vendors, and marks a
locally-administered / randomized MAC — the U/L bit set, no real OUI — so a
privacy-randomizing client or a forged/spoofed address stands out) into the host
graph. Persistence is available via a pure-Go SQLite backend (`-db`); without
it the store is in-memory. A reused database is read through the current ROE:
the report never shows what lies outside it, and that filter removes nothing
from the file (it filters the report only).

## Active sweep (opt-in)

silmap's capture path is strictly passive: the `PacketSource` seam has no
transmit path. The single exception is a deliberately separate module (`internal/
activescan`) that, only when `-active-arp` is passed, sends a slow ARP sweep of
the in-scope CIDRs. ARP stays on the local segment (layer 2, never routed) and
has no port-scan signature, so a paced sweep is about the quietest way to
confirm liveness for hosts that never broadcast. It stays fully gated by the
ROE: it probes only in-scope CIDRs, refuses to transmit on an interface the ROE
does not authorize, and is bound by the same `max_capture_minutes` time-box as
the passive capture — so it cannot outlive the authorized window. It is also
capped (`-active-max`), paced (`-active-delay`, default 200ms), probed in a
randomized order (not a sequential walk of the range), recorded in the audit
log, and built only on linux + cgo (unlike the passive `-live` capture, which
also builds on Windows with `-tags npcap`). The elicited ARP replies
flow back through the normal passive pipeline.
When the hosts do not fit under the cap, it is shared equally among the
in-scope networks (a smaller one is covered whole and the rest goes to the
others), and the sample is spread evenly inside each. An address in nested
networks counts for the most specific one. With a cap below the number of
networks only the largest get a probe, and a warning on stderr says how many get
none.

```sh
# preview what the sweep would probe, sending nothing (any build); add
# -live <iface> to leave out the sensor's own address, which is never probed
./silmap -roe configs/roe.json -active-arp -active-dry-run

# passive capture + a gentle active ARP sweep (linux + cgo build)
sudo ./silmap -roe configs/roe.json -live eth0 -active-arp -active-delay 300ms
```

## Download

Each tagged release on GitHub carries ready-made binaries and a
`SHA256SUMS` file (the arm64 binaries and the provenance attestations are
available since 0.2.0):

| Binary | Runs on | Can do |
|---|---|---|
| `silmap_<v>_linux_amd64`, `silmap_<v>_linux_arm64` | Linux | offline analysis (`-pcap`) |
| `silmap_<v>_linux_amd64_live`, `silmap_<v>_linux_arm64_live` | Linux with libpcap, glibc 2.39+ | also live capture and the opt-in ARP sweep |
| `silmap_<v>_windows_amd64.exe` | Windows | offline analysis; loads no DLL |
| `silmap_<v>_windows_amd64_npcap.exe` | Windows with Npcap | also live capture |

Check a download against the checksums, and against the signed build
provenance that ties it to the release workflow and the tagged commit
(needs the GitHub CLI; `<owner>` is the account hosting the repository):

```sh
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify silmap_<v>_linux_amd64 --repo <owner>/silmap
```

## Install the capture library

Offline analysis (`-pcap`) needs nothing beyond the binary. Live capture
(`-live`) needs a build with a live backend and the packet-capture library:

```sh
# Debian / Ubuntu
sudo apt install libpcap-dev        # headers, to build; running a _live binary needs only the libpcap runtime package
# Fedora
sudo dnf install libpcap-devel
```

The `_live` release binaries need only the libpcap runtime library. Building
the live backend from source needs the headers above and `CGO_ENABLED=1`.
macOS has no live backend: a macOS build is offline-only (`-pcap`).

On Windows install [Npcap](https://npcap.com) and use the `_npcap` release
binary, or build with `-tags npcap`. silmap loads `wpcap.dll` at run time
through gopacket, which also looks in Npcap's own folder, so Npcap's optional
"WinPcap API-compatible mode" is not needed (not tested with that mode off or
on separately).

## Quick start

```sh
git clone <this repository> && cd silmap
make demo                                        # synthetic capture, no wire access needed
cp configs/roe.example.json configs/roe.json     # edit: engagement, interfaces, in_scope_cidrs
go build -o silmap ./cmd/silmap
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0 -summary
```

For a live capture, build with libpcap as described above, list the
interfaces with `./silmap -list-ifaces`, put the one you will use in the ROE
and run `sudo ./silmap -roe configs/roe.json -live eth0`. Capture needs
privileges: run it as root (e.g. with `sudo`).

## Build & run

```sh
# see it work immediately on a synthetic capture (no wire access needed)
make demo

go build -o silmap ./cmd/silmap
cp configs/roe.example.json configs/roe.json     # edit for your engagement

# offline analysis of a capture file (works on Windows)
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0

# grouped targets summary (DCs, servers, VMs, OS breakdown)
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0 -summary

# export the inventory (text | json | md | csv | graph | graphml) to a file
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0 -format csv -o inventory.csv

# engagement-ready Markdown report (host table + infrastructure + conflicts)
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0 -format md -o inventory.md

# host graph for analysis tools (Gephi, yEd, Cytoscape, networkx)
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0 -format graphml -o inventory.graphml

# a plain target list for the next (authorized) tool, via the JSON output
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0 -json | jq -r '.hosts[]?.ip'

# live capture (linux + cgo build)
CGO_ENABLED=1 go build -o silmap ./cmd/silmap
sudo ./silmap -roe configs/roe.json -live eth0

# live capture on Windows (Npcap installed; an administrator console if Npcap
# was installed admin-only); the ROE must authorize the exact \Device\NPF_{...}
# name, escaped in roe.json as "\\Device\\NPF_{...}"
go build -tags npcap -o silmap.exe ./cmd/silmap
.\silmap.exe -list-ifaces
.\silmap.exe -roe configs\roe.json -live "\Device\NPF_{...}"
```

Requires Go 1.26+ (the pinned `modernc.org/sqlite` sets the floor). Live
capture requires libpcap and a cgo build on Linux, or a `-tags npcap` build
and Npcap on Windows (loaded at runtime — no SDK or cgo needed); `-list-ifaces`
(on a build with a live backend) shows the local
interface names (`\Device\NPF_{...}` on Windows).
A `Makefile` wraps the common targets: `make build`, `make test`, `make live`,
`make demo` (the one-command showcase above, which exercises the nineteen
parsers that run by default) and `make fuzz` (fuzz the parsers).
`go run ./cmd/gendemo -ipv6 <file>` writes a second synthetic capture with
IPv6 traffic (a Router Advertisement, Duplicate Address Detection, a Neighbor
Advertisement and a DHCPv6 exchange) for an ROE with `"ipv6_link_local":
true` and an IPv6 network such as `2001:db8:1::/48` in `in_scope_cidrs`.

### Rules of Engagement file

The ROE (`configs/roe.example.json` is a starting point) is strict JSON: an
unknown key is an error, so a typo can never widen the scope silently. Keys
must also be written exactly as documented (letter case included) and appear
once: `"INTERFACES"` or a repeated `"in_scope_cidrs"` is rejected, so the
file is always read the way a person reads it. One UTF-8 byte order mark at
the start of the file (Windows PowerShell 5.1 writes it) is skipped; any other
encoding, UTF-16 included, is rejected.

| Field | Meaning |
|---|---|
| `engagement`, `operator` | Required. Who and what the capture is for; stamped into the audit log and the report |
| `interfaces` | Required, at least one. The only interfaces silmap may capture on (and the active sweep may transmit on) |
| `in_scope_cidrs` | Required, at least one. The authorized networks, IPv4 or IPv6; anything outside is dropped or scrubbed, unless `ipv6_link_local` admits it |
| `max_capture_minutes` | Required, greater than 0 and at most 153722867 (the largest value that fits a Go duration). Time-box of one capture session |
| `expires_at` | Required, RFC 3339 (e.g. `2027-12-31T23:59:59Z`). End of the engagement; silmap refuses to start after it |
| `ipv6_link_local` | Optional, default `false`. `true` also authorizes IPv6 link-local addresses (`fe80::/10`) seen through an authorized interface, so what the parsers see over IPv6 link-local (mDNS, SSDP, LLDP management addresses) is kept instead of dropped, and turns on the NDP, DHCPv6, RIPng and MLD parsers. Global IPv6 addresses still need an IPv6 entry in `in_scope_cidrs` |

`engagement`, `operator`, `interfaces`, `in_scope_cidrs`,
`max_capture_minutes` and `expires_at` are required: a missing or empty one is
an error (for example `roe: engagement is required` or
`roe: max_capture_minutes must be > 0`), as is an expired
`expires_at`. Only `ipv6_link_local` is optional.

Every `session_start` record in the audit log repeats these fields, including
`ipv6_link_local` (true or false), so the trail shows the scope each capture
ran under. The report metadata carries `ipv6_link_local` too, true or false:
the `meta` object of the JSON report and of the JSON graph, a `<graph>`
attribute in GraphML, and the header line of the Markdown report ("IPv6
link-local in scope: yes/no"). The text and CSV formats have no metadata and
are unchanged.

### Stopping a capture and dropped SSH sessions

A live capture ends at the ROE deadline, or earlier on Ctrl-C (SIGINT),
SIGTERM or SIGHUP, which is what a dropped SSH session with a terminal sends
(without one, `ssh host silmap ...`, no signal may arrive). All of them end
it the same way: the active sweep stops, the audit log gets `session_stop` and
the report is written.

After a hangup the terminal is usually gone, so give `-o <file>`: a report
printed to stdout is then lost and silmap exits with a non-zero status. The
file at `-o` is either the whole report or is not written (a temporary file is
renamed into place; a device, a FIFO or `/dev/stdout` is written directly, and
a FIFO waits for its reader).
Messages on stderr that can no longer be written are dropped and do not stop
the report.

To keep capturing after the session drops, start silmap under `nohup` (or in
`tmux`/`screen`): when SIGHUP is already ignored at start, silmap leaves it
ignored. Under `nohup`, send stderr to a file and not through a pipe: if the
program reading the pipe dies with the session, the next message kills silmap
(SIGPIPE, as for any command) before the report is written.

## Example output

```
Passive inventory — 13 host(s)
10.0.0.1        00:00:0c:07:ac:0a  [vendor=HSRP virtual, group 10 role=network-device via=2]
10.0.0.1        66:66:66:66:66:66  [vendor=locally administered]
10.0.0.2        00:00:0c:00:00:02  [vendor=Cisco role=network-device svc=ospf-area-0.0.0.0/auth-none]
10.0.0.3        00:1b:0d:00:00:03 core-sw  [model=cisco WS-C2960 role=network-device svc=eigrp-as-100/auth-none,dtp-desirable/access,vtp-v2 via=6]
10.0.0.4        4c:5e:0c:00:00:04 edge-rtr  [os=network-device(90%) model=RB951Ui-2HnD vendor=MikroTik role=network-device svc=routeros-6.49.10]
10.0.0.20       00:0c:29:00:00:20  [vendor=VMware]
10.0.0.45       00:17:c8:00:00:45  [svc=printer]
10.0.0.50       00:03:93:00:00:50 nas.local  [vendor=Apple svc=afp via=2]
10.0.0.55       b8:27:eb:00:00:55  [os=Linux(70%) vendor=Raspberry Pi svc=dlna-mediaserver]
10.0.0.60       00:14:22:00:00:60 FILESRV01  [os=Windows(95%)[browser:Windows 10/11 / Server 2016++ttl:128] vendor=Dell role=server@CORP svc=FILESRV01<20> via=2]
10.0.0.65       00:14:22:00:00:65 DESKTOP07  [os=Windows(95%)[browser:Windows 10/11 / Server 2016++ttl:128] vendor=Dell role=workstation@CORP]
10.0.0.70       00:14:22:00:00:70 laptop01  [os=Windows(90%) vendor=Dell via=3]
10.0.1.2        52:54:00:00:01:02  [vendor=QEMU/KVM role=network-device svc=rip-v2/auth-none via=2]

Summary — 13 host(s)
  Findings: 2 poisoning candidates, 1 IP conflict, 1 silent host, 3 routers with weak routing auth, 1 DTP port open to trunking
  Removed as out of scope (this run, per field): route=2
  OS: Linux=1 Windows=3 network-device=1 unknown=8
  Domain controllers: (none)
  Servers: 10.0.0.60 FILESRV01 (Dell)
  Network devices: 10.0.0.1 (HSRP virtual, group 10), 10.0.0.2 (Cisco), 10.0.0.3 core-sw, 10.0.0.4 edge-rtr (MikroTik), 10.0.1.2 (QEMU/KVM)
  Virtual machines: 10.0.0.20 (VMware), 10.0.1.2 (QEMU/KVM)
  Randomized / locally-administered MACs: 10.0.0.1 (locally administered)
  Gateways: 10.0.0.1, 10.0.1.1
  DNS servers: 10.0.0.2
  DHCP servers: 10.0.0.2
  DHCP domain: corp.local
  VLANs: 10
  VTP VLANs: 1, 10, 20, 99
  VTP domain: LAB (revision 42, updater 10.0.0.3)
  STP root bridge: 00:1b:0d:00:00:03 (priority 32768)
  Management IPs (CDP/LLDP): 10.0.0.3 (core-sw)
  Advertised routes (RIP/RIPng): 10.0.0.0/24
  Weak routing auth (route injection risk): 10.0.0.2 ospf-area-0.0.0.0/auth-none
  Weak routing auth (route injection risk): 10.0.0.3 eigrp-as-100/auth-none
  Weak routing auth (route injection risk): 10.0.1.2 rip-v2/auth-none
  DTP trunk negotiation (VLAN hopping risk): 00:1b:0d:00:00:03 (10.0.0.3) dtp-desirable/access
  IP conflict (gateway!): 10.0.0.1 claimed by 00:00:0c:07:ac:0a (HSRP virtual, group 10 — expected), 66:66:66:66:66:66 (suspect)
  Poisoning candidate (queried, unseen): BACKUP01 (asked by 10.0.0.70)
  Poisoning candidate (queried, unseen): WPAD [HIGH-VALUE: WPAD → NTLM relay] (asked by 10.0.0.70)
  Silent hosts (ARP-requested, unseen): 10.0.0.42
```

## Graph export

Two `-format` values export the correlated host graph for analysis tools:

- `-format graphml` — GraphML, loadable by **Gephi**, **yEd**, **Cytoscape** and
  `networkx.read_graphml`.
- `-format graph` — node-link JSON (`{"nodes":[...],"edges":[...]}` plus an
  optional `meta`), with each node's attributes flattened onto the node object.

Both are the same model; only the serialization differs. Output is
deterministic: nodes are sorted by id and edges by `(source, target, type)`, so
a given inventory always yields the same graph.

### Node types

Every node also carries a `type` attribute (`n_type` in GraphML). Attributes are
omitted when empty.

| Type | id pattern | Attributes |
|------|-----------|------------|
| `host` | `host:<ip>\|<mac>` | `ip`, `ips` (every address, when more than one), `mac`, `hostnames`, `os`, `os_confidence`, `vendor`, `device`, `role`, `domain`, `services`, `sources`, `infra`, `suspect` |
| `name` | `name:<lowercased name>` | `name`, `high_value` |
| `ip` | `ip:<ip>` | `ip`, `kind` |
| `mac` | `mac:<mac>` | _(none)_ |

The list attributes of a `host` node (`hostnames`, `services`, `sources`, `ips`)
are joined with `,`, each element escaped first: `\` becomes `\\` and `,`
becomes `\,`, because a hostname may legitimately contain a comma (DHCP option
12 accepts any bytes). To read one, split on every `,` not preceded by an odd
number of backslashes, then turn `\\` into `\` and `\,` into `,`. A host
named `a,b` is stored as `a\,b`: one element, not two. This mirrors the CSV
list escaping (`|`, see [output formats](docs/output-formats.md#csv)). The
`infra`, `kind` and `suspect` lists hold fixed words and are not escaped
(`suspect` is one or more of `arp-spoofing`, `name-poisoning` and `arp-sweep`).

An `ip` node is materialized only for an address that no host owns but still
plays a role (`kind` = `gateway`, `dns`, `dhcp-server`, `mgmt` — a CDP/LLDP
management address —, `silent`, `querier`, `contested`), for a contested IP, or
for a querier address that several hosts hold. A `mac` node is materialized only
for a conflict MAC no host carries.

### Edge types

Edges are directed.

| Type | Direction | Attributes |
|------|-----------|------------|
| `queried` | `host` → `name:`, or `ip:` → `name:` when no host or more than one holds the querier address | _(none)_ |
| `claims` | `host` (or `mac:`) → `ip:` | `gateway`, `expected` (each `"true"` when set) |

In GraphML the key ids are scoped (`n_` node, `e_` edge, `g_` graph) so they stay
unique across the document, while `attr.name` is the plain attribute name (e.g.
key id `n_os_confidence`, `attr.name="os_confidence"`). Values taken off the
wire are XML-escaped and stripped of XML-1.0-invalid characters (control
characters other than tab/LF/CR), so a crafted hostname cannot corrupt the
export. Node ids are stripped of them in both formats, and there is one edge
per source, target and type.

Hosts that queried WPAD, from the GraphML export:

```python
import networkx as nx
G = nx.read_graphml("inventory.graphml")
wpad = [n for n, d in G.nodes(data=True) if d.get("name", "").lower().removesuffix(".local") == "wpad"]
print(sorted({u for w in wpad for u, _, d in G.in_edges(w, data=True) if d.get("type") == "queried"}))
```

An `ip:` id in the result is an address that no host or several hold: the hosts
are those with it in their `ip` or `ips` attribute.

## Verification

```sh
make check   # gofmt, go vet, the full test suite and a build
make lint    # staticcheck (install it first, see below)
make fuzz    # one fuzz target per parser, then frames-to-report; FUZZTIME raises the budget
```

`make check` runs locally with no network-installed tools. `make lint` needs
`staticcheck` on `PATH` — install it with
`go install honnef.co/go/tools/cmd/staticcheck@latest`. `make fuzz` runs each
per-parser fuzz target for `FUZZTIME` (default `10s`), then
`FuzzCaptureToReport`, which runs frame sequences through the ROE guard, every
parser, the correlator and every report format; any failing input is kept as
a regression seed under `testdata/fuzz/` in the package that found it.

The race detector (`go test -race ./...`) needs cgo and a C toolchain, so it is
**not** part of `make check`; run it on a cgo-capable machine. On Linux, with
cgo enabled, the live capture backend is compiled too, so the libpcap headers
must be installed (`libpcap-dev` on Debian/Ubuntu).

## Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `-roe` | `configs/roe.json` | Rules of Engagement file (must be valid and unexpired) |
| `-pcap` | | Analyze a capture file offline (classic pcap, Ethernet; convert a pcapng with `editcap -F pcap in.pcapng out.pcap`) |
| `-live` | | Capture live on an interface (linux + cgo build, or a Windows `-tags npcap` build with Npcap); not together with `-pcap` |
| `-list-ifaces` | | List the local capture interfaces and exit (no ROE or audit); takes no other flag |
| `-iface` | `eth0` | Interface label for offline frames (must match an ROE interface) |
| `-oui` | | IEEE OUI listing (CSV you download yourself) that extends the MAC-vendor lookup; curated labels win, see below |
| `-db` | | SQLite file to persist the inventory (default: in-memory). A reused file keeps what it holds and gains what this run captures. The report is re-filtered by the current ROE (CIDRs and interfaces); that filter changes the output only and deletes nothing from the file. The file is opened read-write by default, also for a re-export with no capture source (journal mode, schema and index upkeep on open and close), so its bytes and modification time can change: work on a copy if its hash is evidence |
| `-out` | `.` | Directory for the audit log (`silmap-audit.jsonl`). `-db` and `-o` paths are used as given, not placed in it |
| `-format` | `text` | Output format: `text`, `json`, `md` (alias `markdown`), `csv`, `graph` or `graphml` |
| `-json` | `false` | Shortcut for `-format json`; combined with a different `-format` it is a usage error (exit 2) |
| `-o` | | Write the report to a file instead of stdout |
| `-summary` | `false` | Print a grouped targets summary after a text report |
| `-active-arp` | `false` | OPT-IN active ARP sweep of in-scope CIDRs (sends packets; needs `-live` and a linux+cgo build) |
| `-active-dry-run` | `false` | With `-active-arp`: print the targets the sweep would probe and exit, sending nothing. With `-live <iface>` the sensor's own address is left out |
| `-active-delay` | `200ms` | Delay between active ARP probes |
| `-active-max` | `1024` | Max active ARP probes to send, shared equally among the in-scope networks (never more than 1048576). A value of 0 or less is replaced by the default, so `-active-max 0` probes up to 1024 addresses, not none: to send nothing, use `-active-dry-run` or leave out `-active-arp` |
| `-arp-sweep-ips` | `32` | Report a possible ARP sweep when one host asks for at least this many different addresses within `-arp-sweep-window`; `0` turns it off. Passive: it only reads captured traffic |
| `-arp-sweep-window` | `10s` | Time window for `-arp-sweep-ips` |
| `-version` | | Print version and exit |

Boolean flags (`-summary`, `-json`, `-active-arp`, `-active-dry-run` and
`-list-ifaces`) take no separate value: write `-active-arp` or
`-active-arp=true` / `-active-arp=false`, never `-active-arp true` (the stray
`true` is a usage error, exit 2).

`-o`, `-db`, `-roe`, `-oui`, `-pcap` and the audit log in `-out` must be different
files: silmap exits 1 before writing anything if two of them that include an
output resolve to the same file (symlinks, hard links, relative paths and SQLite
`file:` URIs included). A `-db` value with `?` in it is refused unless it is a
`file:` URI, because SQLite would open the path cut at that point. A `-db` that
turns out to be the audit log only once the log exists (a Windows device or
share path) is refused before the database is opened; the log is then left
behind with no session in it.

### Extending the vendor lookup (`-oui`)

silmap ships a small curated OUI table (virtualization vendors and common
device makers). `-oui <file.csv>` adds the IEEE Registration Authority public
listing on top of it. The lists are not shipped with silmap, because the IEEE
states no redistribution terms for them: download the ones you want yourself,
from the registry page <https://standards.ieee.org/products-programs/regauth/>.
The CSV files are `https://standards-oui.ieee.org/oui/oui.csv` (MA-L),
`https://standards-oui.ieee.org/oui28/mam.csv` (MA-M) and
`https://standards-oui.ieee.org/oui36/oui36.csv` (MA-S); if a link has moved,
use the registry page. Pass one file per run. The three lists share a header,
so to use all three, concatenate them into one file (each file must end with a
newline first). A repeated header line is not an error: it is just counted as a
skipped row. The longest matching prefix (36, then 28, then 24 bits) wins.

- **Curated labels win.** An OUI in the built-in table (VMware, VirtualBox,
  Hyper-V, QEMU/KVM, Raspberry Pi, Cisco, ...) keeps its label whatever the
  file says. The HSRP/VRRP/GLBP virtual-gateway labels and `locally
  administered` are unchanged.
- **The file is untrusted input.** The first line must be the IEEE header
  (`Registry,Assignment,Organization Name,Organization Address`), or silmap
  exits 1. The file may be at most 32 MiB and 200000 rows. Each row is read
  as one line of at most 64 KiB; a longer line, or one that does not parse (an
  unterminated quote, say), is skipped and counted. Names are cleaned
  and cut to 128 characters. A bad row (unknown registry, assignment not hex
  or of the wrong length, empty name, duplicate, or a locally administered or
  multicast prefix) is skipped and counted. Rows named like silmap's own
  labels (a virtualization platform, `locally administered`, an `HSRP
  virtual` style label) are skipped too, so a crafted file cannot flag hosts
  as VMs or virtual gateways. A file with no valid row is an error.
- **Split blocks need their own list.** Rows owned by `IEEE Registration
  Authority` are blocks handed out in smaller pieces, listed in MA-M and
  MA-S. They name no device maker, so they are skipped and counted; load
  those two lists to name the hosts inside them.
- **When it applies.** The vendor is set as each host is captured, so `-oui`
  affects the hosts seen in this run (`-pcap` or `-live`). It does not relabel
  hosts already stored in a reused `-db`, and re-exporting a database shows
  the stored vendors unchanged; silmap warns on stderr when there is no
  capture source. With `-active-dry-run` the file is not even opened, and a
  warning says so. A host keeps the first vendor label it gets;
  with `-oui` more hosts get one from their first MAC, so a later virtual-gateway
  or randomized MAC for the same host no longer replaces it.
- **It is audited.** `session_start` in the audit log gets two more fields,
  `oui_file` (the file name without its directory) and `oui_sha256` (the
  SHA-256 of the bytes that were loaded), so the vendors set in that run can
  be traced to one listing. A reused `-db` can also hold vendors from earlier
  runs, and a re-export records the file although it labeled no host. Without
  `-oui` the record has neither field.
- On success silmap prints `silmap: loaded N OUI vendor entries from <file> (M
  rows skipped)` on stderr.

Tested with synthetic files only (made-up organizations, a fuzz target on the
parser, a replayed synthetic capture). The full IEEE lists have not been run
through silmap in this repository.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `silmap: cannot open "eth0" for live capture: ...` followed by a libpcap message about permission | The process may not capture on that interface. Run as root. The text after the colon comes from libpcap and varies by version |
| On Windows, `silmap: cannot open "\Device\NPF_{...}" for live capture: ...; install Npcap (https://npcap.com) and use -list-ifaces to see the \Device\NPF_{...} names` | Npcap is missing or not loadable, or the interface name is wrong. Install Npcap and copy the exact name from `-list-ifaces`; an admin-only Npcap install needs an administrator console |
| `silmap: live capture requires a linux build with CGO_ENABLED=1 and libpcap, or a Windows build with -tags npcap and Npcap installed; use -pcap for offline analysis on this platform` | This binary has no live backend. Use a `_live` / `_npcap` release binary or build as described above |
| `-live refused: interface "eth1" is not in the ROE's authorized interfaces [eth0]` (the same message with `-active-arp` or `-active-dry-run`) | Add the interface to `interfaces` in the ROE, or capture on an authorized one. With `-pcap`, `-iface` is only a label but must still match an ROE interface or every frame is dropped |
| `roe: engagement expired at 2026-...` | `expires_at` in the ROE is in the past. Renew the authorization, then update the file; silmap does not start on an expired ROE |
| `unsupported pcap link type 113: only Ethernet (1) is supported; convert the capture (e.g. editcap -T ether) or capture on one Ethernet interface instead of "any"` (the number varies, and the message may follow `capture source error, no frame read:`) | The pcap is not Ethernet-framed, for example captured with `tcpdump -i any`. Capture on one Ethernet interface or convert it |
| `silmap: live capture on "any" refused: its link type is 113 and only Ethernet (1) is supported; ...` (the number varies) | The interface is not Ethernet-framed (Linux `any`, a tunnel, the Npcap loopback adapter, a monitor-mode Wi-Fi interface). Capture on one Ethernet interface |
| `read roe: open configs/roe.json: ...` plus a hint naming `configs/roe.example.json` | The ROE file is missing; copy the example and pass it with `-roe` |
| `no capture source: give -live <iface>, -pcap <file> or -db <file>` (exit 2) | The source flag is missing. One of `-live`, `-pcap` or an existing `-db` is required; `-db` alone re-exports that database (with a note on stderr) |
| `-db <file> does not exist: give -live or -pcap to capture into it` (exit 2) | `-db` without a capture source only re-exports an existing database |
| `-live and -pcap are mutually exclusive` (exit 2) | Pick one source |
| `pcapng files are not supported: ...` | Convert the capture: `editcap -F pcap in.pcapng out.pcap` |
| `warning: ... the report is partial` after a `-pcap` run | The ROE time-box or expiry ended the analysis before the file was read to its end. Raise `max_capture_minutes` or renew `expires_at` and rerun; the exit status stays 0 |

## Disclaimer

silmap is intended for authorized security assessments only. You are
responsible for complying with the law and with the scope and rules of
engagement of your assessment. The authors accept no liability for misuse.

## Security

Report vulnerabilities privately through GitHub's private vulnerability
reporting, not as public issues; see [SECURITY.md](SECURITY.md).

## License

Released under the [MIT License](LICENSE).
