# Changelog

All notable changes to silmap are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/); while it is pre-1.0, a minor
version may change flags or report formats.

## [Unreleased]

### Fixed

- **A scan forged in the sensor's name is no longer hidden during
  `-active-arp`.** A request with the sensor's MAC and IP inside, sent from
  another MAC, was taken for one of the sweep's own probes, so the addresses it
  asked for were left out of the report.
- **The Markdown report no longer says it observed "without transmitting".**
  It is also written after an `-active-arp` sweep, which does transmit.
- **A reused `-db` under a narrower ROE no longer turns a host that was seen
  into a silent one.** When a host is set aside for an out-of-scope address,
  its other addresses leave the silent hosts and the names only it holds leave
  the queried-but-unseen names (and the poisoning suspicion that goes with
  them); both are counted under `wanted-ip` and `query`.
- **A switch's CDP/LLDP management address is no longer listed as a silent
  host.** It is shown under Infrastructure, like a DHCP server.
- **LLDP "Station Only" no longer sets a role.** A Windows Server that
  advertised it before its Browser or NetBIOS announcement stayed a
  "workstation", because the first role a host gets is kept.
- **RIP v1 no longer shows a route nobody announced.** A subnet such as
  `10.20.1.0` was listed as `10.0.0.0/8`. v1 has no mask, so an address with
  bits past its class boundary is now left out; a plain classful network is
  still listed. A host address such as `10.0.0.1` is left out too: it used to
  be shown as `10.0.0.0/8`.
- **`-json` with another `-format` is a usage error.** `-json -format csv -o
  inv.csv` wrote JSON into the `.csv` without a word.
- **`-active-max 0` is documented:** it means the default (up to 1024 probes),
  not none. The help text and the README say so.
- **A malformed LLDP TLV no longer hides the switch.** A short 802.1 TLV
  (VLAN name, protocol identity) dropped the whole neighbour, and other bad
  ones lost the name, role or port VLAN that came after them.
- **A CDP address list with no address no longer hides what follows it:** the
  switch's role, model and native VLAN.
- **A DHCP message with an impossible hardware address length** (over 16
  bytes) no longer lists a host under a made-up MAC of up to 227 bytes. The
  gateway, DNS and server it names are kept, now also when a server reply
  carries no client address at all.
- **AirPlay receivers no longer get the model `0,1,2`.** In a `_raop._tcp`
  record `md=` lists metadata types, not the model.
- **An mDNS host listing two of its own addresses keeps its services and
  model.** They were left out as if the second address were another host's.
- **The mDNS service comes from the service type only,** not from the instance
  name: `office_printer._http._tcp` is `http`, no longer `printer`.
- **Withdrawn IPv6 data is not reported:** a resolver, search domain or prefix
  announced with lifetime 0. The README no longer calls the prefixes on-link:
  those advertised without that flag are listed too, as before.
- **GLBP groups 256 to 1023** are recognized as virtual gateway MACs.
- **A pcap that is not Ethernet no longer comes with bad advice.** The error
  and the README suggested `editcap -T ether`, which only relabels the file:
  the packets keep their headers, so silmap would have read made-up MACs from
  them. Capture on one Ethernet interface instead.
- **`-oui` loads a list with a byte-order mark and a quoted header,** as some
  programs save it.

## [0.3.0] - YYYY-MM-DD

Finds IPv6 hosts (opt-in, with `"ipv6_link_local": true` in the ROE), reports
possible ARP sweeps and name poisoners, names more MAC vendors from an IEEE
listing you download (`-oui`), and holds up much better against forged traffic.
The capture loop decodes each frame once instead of once per parser.

**Before upgrading from 0.2.0**

Output:

- **CSV, graph and GraphML lists are escaped.** An element holding the
  separator (`|` in CSV, `,` in the graphs) or a `\` now has a `\` before it.
  Split on unescaped separators only; see `docs/output-formats.md`. In CSV,
  each element that starts like a formula also gets a leading `'`.
- **A host seen over IPv4 and IPv6 is listed by its IPv4 address,** so its
  graph node id (`host:<ip>|<mac>`) can change.
- **In the graph, a name asked for from an address that several hosts hold**
  hangs from that `ip:` node, not from each host.
- **New JSON fields,** none removed or renamed: `meta.ipv6_link_local`,
  `ipv6_prefixes`, `suspected_name_poisoning`, `suspected_arp_sweeps`,
  `answered_by` and `answered_by_more` in `queried_unseen`, and `other_ips` in
  `weak_routing_auth`.
- **Some existing JSON fields hold something else.** `silent_hosts` leaves out
  the addresses only a suspected sweep asked for and the DHCP servers,
  `queried_unseen` merges the spellings of one name, leaves out announced
  domains and keeps the names a suspected poisoner answered,
  `ips` lists IPv4 first, and `truncated` has new keys.
- **A host seen only through a router can have no MAC:** its NetBIOS no longer
  counts as the router's.
- **Some hosts change role or OS.** Windows desktops are no longer servers, IP
  phones no longer network devices, Samba servers no longer Windows or Apple,
  and TVs, speakers and NAS boxes no longer Apple for using AirPlay, HomeKit or
  AFP. A server that sends no Browser announcements now has no role. Hosts
  already in a `-db` keep their old role and OS: use a new file.
- **Some data is no longer recorded:** DHCP clients behind a relay (they are on
  other subnets), hosts past 65,536, and `-db` observations past 2,000,000.
- **A capped `-active-arp` sweep probes different addresses:** the cap is shared
  among the in-scope networks.

Runs that used to start and are now refused:

- no capture source at all, `-live` together with `-pcap`, or a `-db` file that
  does not exist given on its own (exit 2);
- a ROE file with a mis-cased or repeated key (exit 1);
- `-live` on an interface that the ROE does not list or that is not Ethernet
  (exit 1; before, an empty report and exit 0);
- `-o` and `-db` paths that would overwrite the audit log, the ROE, the capture
  or each other, and a `-db` with a `?` that is not a `file:` URI (exit 1).

`-active-arp` without `-live` was already refused; it now exits 2, not 1.

Runs that now end with exit 1: if the audit log fails during a capture, silmap
stops and still writes the report (if it fails at the start, nothing runs); if
the database cannot be written, it stops without a report; if either fails to
close, the report is written.

A live capture now also ends on SIGHUP (a dropped SSH session) with its report;
use `nohup` or `tmux` to keep it going.

An existing `-db` still works and gains tables and an index when it is opened.
In a database written by 0.2.0, a host with 64 addresses is still left out of
the report; a new file lifts that.

**Known limits**

- A flood of forged frames can still make a live capture drop some: one VRRP
  message with 255 forged addresses takes about 7 ms with `-db` and full tables.
- An attacker who fills a host's 64 addresses first keeps its real ones out.
  The report counts what was refused, but cannot tell which were forged.
- Give each silmap process its own `-db`: two writing to one file can exceed
  its limits.
- Live capture is not promiscuous, so the network card may drop multicast the
  host has not joined, IPv4 and IPv6 alike.
- ARP-sweep and name-poisoning suspects are leads, not verdicts.
- ARP-spoofing suspects can be avoided: by a MAC in the virtual-router format
  that no other MAC contests, or, for NetBIOS frames alone, by a forged TTL or
  by relaying a victim that is never seen directly.
- Announcing a domain hides that name from the poisoning candidates.
- Under `nohup`, if stderr is a pipe and its reader dies, the next message ends
  silmap without a report. Send stderr to a file.

### Added

- **`-oui <file.csv>` extends the MAC-vendor lookup.** The operator downloads
  the IEEE Registration Authority public OUI listing (MA-L, MA-M and MA-S
  CSVs, one file per run) and silmap names the vendor of hosts whose OUI the
  built-in table does not know, using the longest matching prefix. Nothing
  from the IEEE ships with silmap. Curated labels, the virtual-gateway labels
  and `locally administered` never change. The file is untrusted: 32 MiB and
  200000 rows at most, names cleaned and cut to 128 characters, bad rows
  skipped and counted, and rows named like a VM platform or a virtual-gateway
  label are skipped, as are the split blocks the IEEE lists under its own
  name. The vendor is set at capture time, so a reused `-db` is not relabeled.
- **The audit log records the `-oui` file.** With `-oui`, `session_start` also
  carries `oui_file` (the name without its directory) and `oui_sha256` (of the
  bytes loaded). Without it the record is unchanged.
- **ARP-sweep suspects.** A host that ARP-requests 32 or more different
  addresses within 10 seconds is reported as a possible scanner in every
  format but CSV (`suspected_arp_sweeps` in the JSON), with the range and the
  time it took. Addresses nobody else asked for are listed there and no longer
  fill the silent hosts. `-arp-sweep-ips` and `-arp-sweep-window` change the
  threshold, and `-arp-sweep-ips 0` turns it off. A lead, not a verdict: a
  restarted gateway or a monitoring server can look the same. Databases gain
  one table (`arp_requests`) when opened.
- **Name-poisoning suspects.** A host holding four or more names that other
  hosts queried over LLMNR, NBT-NS or mDNS (at most one IPv4 address, unless
  it is also an ARP-spoofing suspect) is reported as a suspected name
  poisoner: `suspected_name_poisoning` in the JSON, a summary line and a
  warning, a Markdown section, a findings item, a priority-target reason and
  `suspect=name-poisoning` on its graph node. Before, a Responder-style
  poisoner answering with its own address took every name it answered, so
  those names, and the WPAD note, left `queried_unseen` exactly when
  poisoning was happening; when the host is flagged they now stay there
  with `answered_by`, which lists 16 addresses at most and counts the rest
  (`answered_by_more`, "and N more"). A server with several aliases looks the
  same, so it is a suspect, not a verdict.
- **Opt-in IPv6 link-local scope in the ROE.** The new optional field
  `"ipv6_link_local": true` authorizes IPv6 link-local addresses
  (`fe80::/10`) seen through an authorized interface, so what the existing
  parsers see over IPv6 link-local (mDNS, SSDP, LLDP) is kept instead of
  dropped. It is off by default, so existing ROE files keep their exact
  scope; it never covers IPv4 link-local or IPv4-mapped addresses, and it
  does not replace `in_scope_cidrs`, which still scopes global IPv6. The
  `session_start` audit record now always includes `ipv6_link_local` (true
  or false). The README documents every ROE field. With `-live` the field
  also widens the capture filter to ICMPv6 (directly or behind one
  Hop-by-Hop header, as MLD has) and UDP 547 or 521 to or from a link-local
  address or to a multicast group; unicast between two global addresses is
  not passed live, the filter is unchanged with the field off, and the
  startup line prints the filter applied. Multicast groups the sensor host
  has not joined (ff02::1:2, ff02::9, ff02::16, other hosts' solicited-node
  groups) may still be dropped by the network card.
- **IPv6 Neighbor Discovery parser (NDP), opt-in.** With `ipv6_link_local`
  set, silmap decodes Router and Neighbor Solicitations and Advertisements,
  Duplicate Address Detection and Redirects: the IPv6 default gateway, the
  DHCPv6 managed/other flags, RDNSS resolvers, the DNSSL domain, and hosts
  with their link-local, global and privacy addresses, bound to a MAC only
  when the advertisement carries that evidence. Advertised prefixes
  are stored as a new network fact (`ipv6-prefix`, listed in the reports by a
  later entry below) when they lie inside an in-scope network. Messages with a hop
  limit other than 255, Router Advertisements and Redirects not sent from a
  link-local address, fragmented ones, and unspecified, multicast, loopback
  or IPv4-mapped host addresses are dropped; the parser has its own fuzz
  target (also in `make fuzz`). Without the ROE field nothing changes.
- **DHCPv6 parser, opt-in.** With `ipv6_link_local` set, silmap decodes
  DHCPv6: from client messages the host's name (Client FQDN, kept whole as
  a hostname) and its vendor class as an OS hint; from server
  Advertise/Reply messages the DNS servers and search domain handed out
  (never from a client message), and the sender labelled
  `dhcpv6-server-or-relay` (it may be a relay agent, so it is not listed as
  a DHCP server). DUIDs are logged in the event summary only,
  the MAC inside a DUID is never trusted, and assigned addresses are not
  turned into hosts. Relay messages, mismatched types and ports and
  non-unicast or IPv4-mapped sources are dropped; fuzz target `FuzzDHCPv6`,
  also in `make fuzz`.
- **Report metadata records `ipv6_link_local`.** The JSON report and the JSON
  graph gain `meta.ipv6_link_local` (always present, true or false), GraphML
  a boolean `ipv6_link_local` attribute on the `<graph>`, and the Markdown
  header line ends with "IPv6 link-local in scope: yes/no". The output
  format is only extended: no field is renamed or removed, so consumers that
  ignore unknown fields keep working. Text and CSV have no
  metadata, so this adds nothing to them.

- **Security policy and issue templates.** `SECURITY.md` lists the supported
  versions and asks for vulnerabilities to be reported privately through
  GitHub's private vulnerability reporting. Bug and feature templates remind
  reporters to keep engagement data out of public issues; blank issues are
  disabled and the issue chooser links to the private channel.

- **Advertised IPv6 prefixes in the reports.** The prefixes NDP
  Router Advertisements announce (kept only inside an in-scope network) are
  now listed as "Advertised IPv6 prefixes (NDP)" in the summary and Markdown
  report and as `ipv6_prefixes` in the JSON inventory (a new, omitted-when-
  empty field). With a reused `-db`, the report filters them again by the
  current ROE and counts removals under `prefix`.
- **Synthetic IPv6 sample capture.** `go run ./cmd/gendemo -ipv6 <file>`
  writes a capture of fixed, synthetic frames with a Router Advertisement, Duplicate
  Address Detection, a Neighbor Advertisement, an ARP reply and a DHCPv6
  Solicit/Advertise; a test runs it end to end with IPv6 link-local scope on
  and off. The end-to-end fuzz test now runs NDP and DHCPv6 too.

- **Opt-in RIPng parser.** With `"ipv6_link_local": true`, silmap reads
  RIPng responses (UDP 521, from a link-local address with hop limit 255):
  the IPv6 router and the prefixes it advertises, kept only when wholly
  inside an in-scope network and listed with the RIP routes. The default
  route, unreachable and next-hop entries are skipped; requests are ignored.
  RIPng has no authentication of its own and IPsec-protected packets are not
  parsed, so the router is flagged `ripng/auth-none` under weak routing
  authentication (route-injection risk), like RIP without authentication.
  Advertised routes now sort IPv6 prefixes numerically too.

- **Opt-in MLD parser.** With `"ipv6_link_local": true`, silmap reads
  Multicast Listener Discovery v1 and v2 (hop limit 1, Router Alert,
  link-local unicast source): reports reveal IPv6 hosts even when silent,
  with the well-known link-local groups they joined as one hint per report
  (`mld-joined-…`, so a host reporting in several messages can carry
  several); queries reveal the querier (`mld-querier`). MLDv2 source
  addresses are never read, records are capped at 64 and records of an
  unknown type are skipped, as RFC 3810 requires.

### Changed

- **Graph and GraphML list attributes escape their elements** (format
  change). `ips`, `hostnames`, `services` and `sources` were joined with
  a bare ",", so a hostname containing a comma (DHCP option 12 is
  free-form) read as two names. Each element now escapes `\` as `\\` and
  `,` as `\,`, mirroring the CSV list rule; lists without those
  characters are unchanged, and `kind` and `infra` are not escaped.
- **A phone's management IP is labelled as such in the priority targets.**
  Every CDP/LLDP management address was listed as a "management IP"
  target, phones included. When every host matching the address (by
  device name or by an IP it may be named after) is a phone, it is now
  labelled "phone management IP" and listed after the other management
  IPs. It is never hidden, and a name or IP shared with a non-phone keeps
  the plain label. The JSON `mgmt_ips` is unchanged.
- **A run needs a capture source** (behaviour change). With none of `-live`,
  `-pcap` or `-db`, silmap analysed nothing and wrote an empty report, over
  `-o` if given; it now exits 2. `-db` alone still re-exports an existing
  database (with a note on stderr), but a `-db` file that does not exist is
  refused instead of creating an empty database. `-live` together with
  `-pcap` is refused with exit 2; before, `-pcap` was silently ignored.
- **CSV list columns escape their elements** (format change). `hostnames`,
  `os_signals`, `services`, `sources` and `ips` join their values with `|`,
  but a value containing `|` (a DHCP hostname accepts any byte) read as two,
  and the formula guard only looked at the start of the cell, so splitting
  `pc|=HYPERLINK(...)` gave a cell starting with `=`. Each element now has
  `\` written as `\\` and `|` as `\|`, and gets the formula guard itself.
  Split on unescaped `|` only: `docs/output-formats.md` explains how, and why
  splitting on every `|` is unsafe for untrusted data. Single-valued columns
  are unchanged.
- **The ROE loader rejects mis-cased and repeated keys** (behaviour
  change). `encoding/json` matched keys without regard to case, Unicode folds
  included (`ſ` for `s`, the Kelvin sign for `k`), and let the last duplicate
  win, so a reviewer could read `"in_scope_cidrs"` while silmap enforced a
  later `"IN_SCOPE_CIDRS"`. Such files used to load and now fail with
  `parse roe: key "INTERFACES" must be written "interfaces"` or `parse roe:
  duplicate key "interfaces"`; a top level that is not an object fails too.
- **Each frame is decoded once.** The capture loop now decodes every frame
  a single time and shares the result with all the parsers (19, or 23 with
  IPv6 link-local), which used to decode it again each. On the dispatch benchmark that is about 6.5-7 times
  less time, 12 times fewer bytes and 9 times fewer allocations per frame.
  The events produced are unchanged: a differential test checks every seed,
  corpus frame and 3-byte truncation against the previous decoding.
- **"Advertised routes (RIP/RIPng)".** The summary line that lists
  advertised routes was "Advertised routes (RIP)"; it now names RIPng too,
  since IPv6 routes from RIPng share it. The JSON field is unchanged.
- **IPv4 is a host's primary address.** A host seen at IPv4 and IPv6
  addresses is now listed by its first IPv4 address, with its IPv6 addresses
  after the IPv4 ones in `ips`, even when an IPv6 frame (NDP, DHCPv6, mDNS
  over link-local) was seen first; before, the first address seen became the
  primary one. IPv6-only hosts are unchanged. Graph node ids
  (`host:<ip>|<mac>`) follow the primary address, so a dual-stack host's id
  now carries its IPv4 address. Applied when the inventory is read, so it
  also holds for databases written by earlier versions.
- **A host with a full address list stays in the report (behaviour
  change).** Each host keeps at most 64 addresses. A full host used to be
  dropped whole from the report, so a flood of forged ARP replies or IPv6
  Neighbor Advertisements carrying a victim's MAC could erase the victim.
  Now a full host takes no new address, and the event that brought the
  refused address adds nothing else to it (names, services, OS hints,
  timestamps), so the host is kept and still fully checked against the
  scope. If the flood comes first, the victim may be listed with forged
  addresses only, without its real address or name. Refusals are counted
  under `host-ips` in the truncated line, with no address; network-wide
  facts and looked-up names of that event are still recorded. Both stores
  behave the same. A database written, even in part, by an earlier silmap
  carries no proof of this rule, so a full host read from it is still
  dropped and counted under `host`; a new `-db` file lifts that.
- **The audit log fails closed (behaviour change).** A failed write to
  `silmap-audit.jsonl` (disk full, an I/O error) used to be ignored, and the
  capture, or the active ARP sweep, went on without a trail. Now silmap stops
  instead. The session start, with the ROE, is recorded before any frame
  is processed or any probe is sent (it used to be written after the active
  sweep had started); if it cannot be written, silmap exits 1 without capturing. If the
  sweep start cannot be recorded, no probe is sent. A write that fails later
  stops the capture and the sweep: no event is emitted and no new probe
  starts after it. The report is still written with what was captured, a warning
  goes to stderr, and silmap exits 1.
- **A missing Rules of Engagement file explains itself.** Besides the
  "file not found" error, silmap now says to check the `-roe` path or to
  write a file from `configs/roe.example.json` and pass it with
  `-roe <file>` (the default,
  `configs/roe.json`, is not in the repository). The exit status is
  unchanged.

### Fixed

- An out-of-scope address written with non-ASCII decimal digits (keycaps and
  underlined ones included), full stops or colons, or full-width hex letters is
  now redacted like the ASCII one. Raised dots, superscript, subscript and
  circled digits are not read as an address.
- CDP, DTP, VTP and STP frames behind 802.1Q or 802.1ad tags are no longer
  lost.
- LLDP: a device announcing several management addresses is listed by the first
  usable IPv4 one. Only the last was read, so an IPv6 one after it could lose
  the address, or the whole device when it was out of scope. The
  device is still left out when that first IPv4 address is out of scope.
- EIGRP: an ACK is no longer reported as a router without authentication, and a
  packet cut inside the authentication TLV is `auth-unknown`.
- VRRP: CARP (pfSense, OPNsense, OpenBSD) is no longer read as VRRP with
  invented virtual addresses. A VRRPv2 packet must now carry its authentication
  data (RFC 3768).
- NBT-NS: the `INet~Services` group of old IIS servers no longer makes them
  domain controllers.
- OSPF: the instance ID (RFC 6549) is no longer read as part of the
  authentication type, and type 3 (RFC 7474) is reported as `auth-crypto`.
- DHCP: options carried in the `file` and `sname` fields (option 52) are read.
- On Unix, `-o /dev/stdout`, `/dev/stderr` and `/dev/fd/N` write to the open
  descriptor, so a redirected file is appended to or continued, never replaced
  by a rename (which, as root, could replace `/dev/stdout` itself).
- A pcap whose header snaplen is 0 or smaller than a record now loads; records
  over 256 KiB are still rejected.
- Live-capture error messages no longer start with `silmap: silmap:`.
- **Routed NetBIOS is not attributed to the router.** An NBT-NS or Browser
  datagram from another in-scope subnet carries the router's MAC, so one was
  enough to give the router that host's name and OS and report it as an
  ARP-spoofing suspect. When the frame looks routed (unicast, TTL 1 to 16 below
  64, 128 or 255) and its address is bound to no MAC, the remote host is now
  listed by its IP. An address already bound to a MAC is recorded as before, so
  someone forwarding a neighbour's traffic still shows as an IP conflict. With
  `-db`, the MACs left out are kept in a new table, `routed_ips`. Known limits:
  forging the TTL keeps a MAC out of that event, and an attacker relaying a
  victim never seen directly looks like its router.
- **A virtual router MAC is not an ARP-spoofing suspect** (HSRP, VRRP, GLBP)
  while no other MAC claims any of its addresses; when one does, it is still
  flagged. Known limit: a forged virtual MAC nobody contests is not flagged.
- **A domain or workgroup that a host announced is a known name,** no longer a
  poisoning candidate, and so is a long name NetBIOS cut to 15 bytes. Never for
  WPAD or ISATAP, nor on the word of a name-poisoning suspect. Known limits:
  announcing a domain hides that name, and long names that share their first
  15 bytes look the same.
- **The printed OS confidence stops at 99%** (0.99 in CSV). JSON and the graphs
  keep the exact value.
- **A DHCP server is not a silent host.**
- **Weak routing authentication names all the router's IPv4 addresses.** With
  several, the one shown could be another interface; the rest are now in the
  new JSON field `other_ips` and as "(also ...)" in text and Markdown.
- **A ROE file saved with a UTF-8 byte order mark loads.** Windows PowerShell
  5.1 writes one. Only one, at the start, is skipped; every other check stays.
- **A dropped SSH session (with a terminal) ends the capture like Ctrl-C** (SIGHUP), with
  `session_stop` and the report, instead of losing both. Under `nohup` the
  capture goes on.
- **An out-of-scope address in a cloud host name is redacted**
  (`ip-192-168-5-9`). Only that exact form: `vip-1-2-3-4` or `rack-1-2-3-4` stay.
- **A capped active sweep reaches every in-scope network.** Only the first
  2^20 hosts of the scope were sampled, so with `10.0.0.0/8` listed before
  `192.168.1.0/24` the /24 got no probe and nothing said so. The cap is now
  shared equally among the networks, a small one being covered whole. A cap
  below the number of networks is reported on stderr. A capped dry run and
  sweep may list different addresses than before.
- **The active sweep stops with the capture.** `session_stop` could be written
  while the sweep was still running, and when the capture source ended by
  itself probes went on while the report was written. However a capture ends,
  the sweep is now stopped first: `active_sweep_stop` comes before
  `session_stop` and no probe follows it. The sweep also checks the time-box
  against the wall clock before every probe, so a suspended machine cannot
  carry it past the window.
- **A refused active sweep leaves nothing behind.** A sweep refused for its
  interface or its sender had already created the database and an empty
  audit log. It is now refused before either exists.
- **The sensor's own address is not counted as a sweep target.** It was never
  probed, so a complete sweep looked cut short in the audit log. The dry run
  leaves it out when `-live` names the interface.
- **A large `-active-max` no longer panics on 32-bit builds.**
- **Wrong labels.** MAC prefix `00:0F:FE` is no longer labeled Intel. An OS
  hint that names FreeBSD, NetBSD or OpenBSD, or a DragonFly dhcpcd vendor
  class, is now labeled with that system (dhcpcd ones were labeled Linux).
- **Forged addresses and names no longer make huge or slow reports.** Many
  hosts on one address that asked many names drew an edge for each pair: an
  address several hosts hold now has one `queried` edge per name, from its
  `ip:` node. The ARP-spoofing check no longer grows with the square of the
  hosts.
- **Re-exporting a database filled under a wider ROE is no longer slow** when
  many stored names are redacted to the same text or a host has many dropped
  names.
- **Forged traffic slows the store far less.** Several writes cost more as
  the tables filled, and a live capture can lose frames while it waits. Measured
  with full tables: a new LLMNR/NBT-NS name took hundreds of milliseconds, a
  host seen without a MAC on an address shared by 65,536 MACs tens of
  milliseconds, the VLANs of one VTP frame or the virtual IPs of one VRRP
  advertisement over 10 ms, and one ARP-requested address over 0.1 ms. The
  counts and the stored facts are now kept in memory, and the host lookup has
  its own index, which an existing `-db` gains when it is opened. A frame full
  of refused values still costs some work per value: about 1 ms for 121 VLANs
  and 7 ms for 255 virtual IPs.
- **A cut audit record no longer swallows the next session.** When a full
  disk or a power loss left the last line of `silmap-audit.jsonl` unfinished,
  the next `session_start` was written onto that line and could not be read.
  silmap now ends the broken line when it opens the log, and changes nothing
  else in it. If that fails, no session starts.
- **An invisible character no longer hides an out-of-scope address.** A
  zero-width joiner, a variation selector or another undrawn character inside
  an address let it through the scope filter into the database and the
  reports. Such text is now checked as it reads, at capture and at report
  time, so a report from an older database is covered too. An address that is
  not split is redacted and the rest of the text keeps its joiners; an in-scope
  address split by such a character may be redacted too, failing closed. The
  deprecated format controls U+206A-U+206F are now removed from names like the
  other invisible controls.
- **A pcap cut right after a record header is reported as truncated.** It
  passed for a complete file (`source_exhausted`); the capture now ends with
  `source_error`, as for a cut anywhere else in a record.
- **No frame is processed after the capture window closes.** Frames already
  queued could still be processed after the time-box or `expires_at`, and on a
  machine that was suspended the capture could outlast them. Each frame is now
  checked against the wall clock.
- **Event counts include only delivered events.** An event dropped because the
  capture ended was still counted in the summary and in `session_stop`.
- **The report filter no longer alters OS hints.** A hint near the length limit
  could be cut into a different address, and one starting with `:` could be
  redacted by mistake.
- **One queried name is one poisoning candidate.** A host asking for `wpad` over
  LLMNR and `WPAD` over NBT-NS was counted as two candidates, with two
  identical edges in the graph. Spellings that differ only in case, a trailing
  dot or `.local` are now one entry with every querier, under the spelling that
  sorts first. Stored data is unchanged.
- **A crafted name no longer makes the GraphML invalid.** Two names differing
  only in characters XML cannot carry (`files`, and `files` plus U+FFFF) became
  two nodes with the same id. Node ids are now cleaned before they are
  compared, in `graph` and `graphml` alike.
- **A DHCP vendor class cannot forge summary entries.** An unrecognized one is
  kept as the OS and was printed unquoted in the text summary, so it could add
  a second gateway or false OS counts. Such values are now quoted, and in the
  `OS:` counts so is a value with a space in it.
- **A host suspected of ARP spoofing is not listed as the gateway.** In the
  priority targets its role and its other suspicions go under an address that
  no other host and no gateway, DNS, DHCP or management entry holds and that
  is in no conflict, or under its MAC when it has none.
- **Forged suspects no longer stall the report.** Thousands of forged hosts
  claiming the gateway, with a few hundred management addresses, could make the
  priority targets take minutes.
- **An mDNS name with nothing before `._tcp` or `._udp` records no
  service.** A name starting with `._tcp` or `._udp` (possible when a label
  holds a literal dot) was recorded as the service `tcp` or `udp`, or as a
  service named later in the name. It now records no service, like any
  other name without a valid service label.
- **Only an ARP request names a silent host.** Every ARP operation other than
  a reply was read as a who-has, so an InARP or RARP reply, or an unknown
  operation, listed its target address as a silent host. Only a request
  (operation 1) does now; the sender of any operation is still recorded as a
  host.
- **A truncated EIGRP authentication TLV is not "no authentication".** An
  authentication TLV too short to hold its type left the router at
  `eigrp-as-N/auth-none`, a false route-injection finding under weak routing
  auth. It is now reported as `auth-unknown`, like any other unrecognised
  auth type.
- **The active sweep's own probes no longer make silent hosts.** With
  `-live -active-arp` the capture also sees the ARP requests silmap sends, so
  every probed address that did not answer was listed as a silent host.
  Requests sent from the sweeping interface's MAC and address no longer count
  as an address being looked for (the sensor host's own ARP lookups during
  the run included); the sensor is still recorded as a host. A database
  reused from an earlier sweep keeps the addresses it already recorded.
- **An LLMNR uniqueness probe is not a poisoning candidate.** A type-ANY
  query, the way a host verifies its own name before using it (RFC 4795
  section 4.1), was recorded as a name the host looked for, so it could be
  listed as a queried-but-unseen name. It now only sets the event summary;
  A and AAAA lookups are unchanged.
- **`-live` refuses an interface that is not Ethernet-framed.** On Linux
  `any`, a tunnel, the Npcap loopback adapter or a monitor-mode Wi-Fi
  interface no frame matched a parser, so the capture ran its whole time-box
  and reported an empty segment with exit 0. It now fails before the audit
  log or the database is opened, as `-pcap` does with such a file.
- **The README says what a non-promiscuous live capture can miss.** Not only
  IPv6 groups: the network card may drop layer-2 and IPv4 multicast too (STP,
  CDP, LLDP, OSPF, HSRP and others), so a live report with no network devices
  is not proof there are none. It names the `-pcap` and all-multicast
  workarounds, and Troubleshooting gains a row for the new `-live` error.
- **Only real HSRP is read as HSRP.** Any IPv4 UDP datagram with 1985 as
  its source or destination port, a first payload byte of 0 and at least 20
  bytes was parsed as an HSRPv1 hello: one side of a TFTP transfer, or any
  flow using 1985 as an ephemeral port, made its sender a network device and
  payload bytes 16-19 a gateway. HSRP is now read only from datagrams sent to
  UDP port 1985 of the all-routers group 224.0.0.2 (RFC 2281).
- **`-live -active-arp` on a build that cannot transmit fails before
  capture starts.** On a build with live capture but no sweep sender (the
  Windows `-tags npcap` build), it opened the interface, created the audit
  log (and the database with `-db`) and only then failed. It now fails (exit 1)
  before the capture source, the audit log or the database is opened;
  `-active-dry-run` still previews the sweep on every build.
- **The README no longer says a reused `-db` file is never modified.** A
  reused database keeps what it holds and gains what the run captures, and it
  is opened read-write even for a re-export with no capture source, so its
  bytes can change; only the ROE filter leaves it alone. The `-db` flag row
  and the persistence paragraph now say so.
- **A device announcing address 0.0.0.0 is kept.** A CDP or LLDP
  management address of 0.0.0.0 (or `::`), or an MNDP announcement sent
  from 0.0.0.0 with no usable IPv4 TLV (a phone before DHCP, a switch or
  router without an address), made the scope filter drop the whole event
  as out of scope, losing the device's name, platform, role and VLAN. An
  unspecified address now counts as no address: the device is kept by MAC,
  like other IP-less devices, and is no longer counted as an out-of-scope
  removal. An MNDP announcement from `::` is still rejected.
- **A VTP updater of 0.0.0.0 is not counted as out of scope.** A VTP
  summary whose domain has no recorded updater carries 0.0.0.0; it was
  reported as the updater and counted under `vtp-updater` and `summary` in
  the out-of-scope removals on every advert. It is now omitted.
- **`-active-arp` without `-live` is refused before anything is written.**
  With `-pcap`, or with a sourceless `-db`, `-active-arp` (without
  `-active-dry-run`) created the audit log (and the database with
  `-db`) and only then failed with exit 1. It is now a usage error (exit 2)
  checked before the audit log or the database is created. The `-out`
  help and README now say what it is: the directory of the audit log
  only; `-db` and `-o` paths are used as given.
- **A network device without an IP is no longer lost.** A switch seen only
  through STP, DTP, CDP or LLDP has a MAC and no IP: the summary printed an
  empty entry for it (`Network devices: , 10.0.0.2`), and an IP-less
  DTP-desirable port never reached the priority targets. It is now listed by
  its MAC, and the priority targets show it as `` `MAC` (no IP) `` with its
  role and DTP reasons in one entry.
- **A Windows desktop is no longer reported as a "server".** Windows 10
  and 11 announce the Browser Server and Workstation bits together
  (`0x00011003`) and register `NAME<20>`, and both gave role "server", so
  every desktop was listed under "Servers:" and as a priority target. A
  Browser announcement now gives "server" only with `SV_TYPE_SERVER_NT` or
  the Server bit without the Workstation bit, "workstation" otherwise, and
  NBT-NS `<20>` sets no role (its service label and hostname are kept). A
  server that sends no Browser announcements (Computer Browser removed
  with SMB1) now gets no role rather than a guessed one.
- **AirPlay, AFP and HomeKit no longer mean Apple.** Every mDNS
  `_airplay`, `_raop`, `_hap` or `_afpovertcp` announcement added an Apple
  OS guess (0.6), so smart TVs and speakers, HomeKit accessories and NAS
  boxes were reported as Apple. Only `_companion-link` and `_device-info`
  still give that weak hint, and a HomePod model (`AudioAccessory…`) is now
  recognised as Apple by its model. The demo NAS, which only announces
  AFP, no longer gets an OS guess.
- **A Samba server is no longer guessed to be Apple from mDNS.** Samba's
  vfs_fruit announces `model=MacSamba` on `_device-info._tcp`; the model
  matched the "mac" prefix (Apple 0.8) and the device-info service added a
  weak Apple hint (0.6). `MacSamba` now gives no OS guess, and in the same
  announcement no mDNS service adds an Apple hint either. A device-info
  announcement whose model is recognised is judged by the model alone; an
  unrecognised Apple model (e.g. `Xserve1,1`) keeps the weak hint.
- **DNS-SD enumeration is no longer recorded as a service.** A response
  answering service-type enumeration (`_services._dns-sd._udp`) or a
  domain-enumeration query (`b`, `db`, `lb`, `r`, `dr._dns-sd._udp`) gave
  the host service "dns-sd", hiding a real service later in the same
  packet. These names are now skipped.
- **Name matching ignores case and a trailing dot.** The report trimmed
  `.local` before lower-casing, so a query for `PRINTER.LOCAL` was listed
  in `queried_unseen` as a poisoning candidate although host "printer" was
  known, and `WPAD.LOCAL` or `wpad.` was not flagged as high value. Names
  are now compared lower-cased, without one trailing "." and without
  `.local`; the list still keeps each name as it was spelled.
- **An LLMNR answer for another address no longer names the sender.** A
  forward LLMNR response gave the sender the first answered name even when
  its address records carried a different address (a proxy, or Responder
  with `-e`), so the wrong host was named and the name dropped out of
  `queried_unseen`. LLMNR now uses the same address-owner rule as mDNS: a
  record with the sender's own address names it, a record of the sender's
  family with another address names nobody (the event summary keeps
  `name -> address` as evidence), and an answer with no record of the
  sender's family keeps the old behaviour. A poisoner answering with its
  own address is still indistinguishable per packet.
- **An IP phone is no longer reported as a network device.** LLDP and CDP
  roles tested the bridge and switch capabilities before the phone and
  WLAN ones, and an IP phone commonly advertises Bridge+Telephone (its PC
  port), so it was listed with the network devices and as a network-device
  priority target. Phone and access point now come before bridge or switch,
  so it is reported as `phone` (an AP advertising Bridge+WLAN as `wifi-ap`,
  still listed as infrastructure); a device that advertises Router stays a
  network device.
- **A domain controller no longer stays a "server".** A host's role was
  first-wins, and a domain controller could be given "server" or
  "workstation" (by a Browser announcement) as well as "dc" (`<1c>` or
  `<1b>`), so a DC whose other record was captured first kept it and the
  result depended on capture order. "dc" now replaces "server"
  or "workstation", in memory and in SQLite, and is never replaced; other
  roles (a network device, a phone) stay first-wins, so a late forged
  `<1c>` cannot relabel a router.
- **Browser reads the domain-controller flags correctly.** The role taken
  from a Browser announcement's server type used the wrong bits (0x10 and
  0x20 instead of `SV_TYPE_DOMAIN_CTRL` 0x08 and `SV_TYPE_DOMAIN_BAKCTRL`
  0x10), so a primary domain controller was reported as a plain server and
  a host announcing only the time-source bit (0x20) as a domain controller.
- **Node-status queries are no longer unresolved names.** An NBT-NS
  node-status query (`nbtstat -A`: name `*` or question type NBSTAT) was
  recorded as a name lookup, so `*` or the queried host appeared among the
  unresolved, possibly poisonable names with its queriers. It is now
  summarised as "nbt-ns node-status query" and looks nothing up.
- **A Samba host is no longer reported as Windows.** Every NetBIOS Browser
  announcement gave its sender a Windows OS hint, scored at 0.9, so a Linux
  NAS running Samba (TTL 64, announcing version 4.9) was listed as Windows,
  over the TTL's "Unix-like". The hint is now dropped when the IP TTL is
  1-64 or the announcement sets the Unix-server flag (0x800); hostname,
  domain and role are still recorded. Windows 95 / NT 3.51 (TTL 32) and a
  Windows host with DefaultTTL lowered to 64 lose the Browser hint too.
- **Browser and mDNS no longer misname hosts.** A Browser datagram took its
  destination NetBIOS name as the sender's domain, so a domain controller's
  direct reply to `CLIENT7<00>` gave it the domain `CLIENT7`, for good (the
  first domain wins). The destination is now the domain only when it names a
  group or domain: suffix `<1b>`, `<1c>`, `<1d>` or `<1e>`, or `<00>` on a
  group or broadcast datagram. In mDNS a reverse-lookup response recorded the
  `.arpa` name as the hostname; as in LLMNR, a `.arpa` name is now never a
  hostname or a lookup, and a reverse PTR names the sender, with its target,
  only when it maps to the sender's own address.
- **A pcapng file gets a clear error.** Wireshark and dumpcap write pcapng
  by default, which silmap does not read; the error now says so and names
  the conversion (`editcap -F pcap in.pcapng out.pcap`) instead of "Unknown
  magic".
- **A pcap cut short by the ROE deadline is reported as partial.** When the
  time-box or the expiry ends an offline analysis before the end of the
  file, silmap prints a warning that the report is partial; the exit status
  stays 0.
- **Every store write failure stops the capture.** The correlator ignored
  the error of every write but the observation log and the host upsert, so
  with `-db` a briefly locked file or an I/O error on a hostname, network fact,
  service, OS guess, device, domain, vendor, source or wanted name/IP left
  that data out and the run still exited 0, and a failed write (disk full, a
  locked file) left the sensor blocked until the ROE time-box or Ctrl-C ended
  it, recording nothing more. The 0.1.0 entry announced a stop on a store
  failure, but no release shipped it. Any store write error now stops the
  capture and any active sweep as soon as it happens, the audit trail ends
  with `session_stop` reason `store_error`, and silmap exits 1 with the store
  error and no report. A refused, capped or duplicate value (`ErrHostsFull`,
  `ErrHostIPsFull`) is still not an error.
- **A dual-stack gateway is no longer flagged as suspected ARP spoofing.**
  With IPv6 in scope (and more often with the opt-in parsers), a router that
  is the IPv4 gateway and is also seen from its fe80:: or global IPv6
  address (MLD, NS, mDNS) was listed as a suspect, and the gateway line
  stopped naming it. The heuristic now counts
  IPv4 addresses, plus an IPv6 address only when it is itself a known gateway
  and an IPv4 gateway is known too, so a station sending rogue Router
  Advertisements next to its own IPv4 address is still flagged and never
  named as the gateway. `other_ips` lists only the counted addresses.
- **Output paths can no longer overwrite the audit log, the ROE or the
  capture.** `-o` naming the audit log (`<-out>/silmap-audit.jsonl`), the ROE
  or the pcap replaced it with the report at the end of the run, and `-db`
  naming the audit log made SQLite initialise a database in the file the audit
  trail appends to. silmap now exits 1 at startup when two of `-o`, the audit
  log, `-db`, `-roe`, `-oui` and `-pcap` name the same file and at least one of
  them is written. It checks before creating or opening any file, and `-db`
  again once the audit log exists, which catches Windows device and share paths
  to it. A `-db` value with `?` that is not a `file:` URI is refused. Symlinks (dangling ones too),
  hard links, relative versus absolute spellings, SQLite `file:` URIs and, on
  Windows and macOS, letter case are taken into account; an in-memory `-db`
  and a device `-o` are exempt.
- **An IP in a conflict is no longer named after a claimant.** A spoofer
  whose first frame claimed the DNS server's address was printed as that
  server ("DNS servers: 10.0.0.53 (attacker, Linux)"). A contested IP is now
  shown bare in the DNS, DHCP and gateway lists and in the Markdown priority
  targets, and gives no infrastructure role to a claimant's graph node; the
  conflict line still lists the claimants. A MAC expected there (an FHRP
  virtual MAC or a VRRP node) still names it. The JSON and the graph's edges
  are unchanged.
- **Live capture on an interface outside the ROE is refused at startup.**
  `-live <iface>` on an interface that is not in the ROE's authorized
  interfaces now exits with status 1 and the same wording as the `-active-arp`
  check, before the interface is opened or any file (report, audit log,
  database) is written; the `-active-dry-run` preview is refused too.
  Previously the capture ran and dropped every frame, so the report came out
  empty with exit status 0 and only the stderr drop count hinted at why. With
  `-active-arp` as well, the refusal now names `-live` and comes before the
  audit log's `session_start` event. Offline `-pcap` runs are unchanged:
  `-iface` is only a label for the file's frames there.
- **DHCPv4 no longer records clients from other subnets.** A message with a
  relay address (`giaddr` other than 0.0.0.0) sent to UDP port 67, from a relay
  to the server or from the server back to the relay, describes a client on
  another subnet. It carried no source IP to check, so its MAC, hostname and
  vendor reached the inventory without the ROE scope check. Such messages are
  now dropped. The relay's reply to a client on the local segment (port 68,
  `giaddr` kept as RFC 1542 §4.1.2 requires) is still parsed, as are the
  client's own requests (`giaddr` 0.0.0.0).
- **DHCPv4 drops addresses that cannot be a host.** Gateways, DNS servers and
  the DHCP server no longer include 0.0.0.0, 255.255.255.255, multicast or
  loopback addresses, and such a `ciaddr` or `yiaddr` is not used as the
  client's IP. The network domain (option 15) now goes through the same
  control-character cleaning as the other names.
- **Global caps against memory exhaustion by flooded frames.** A flood of
  DHCP or ARP frames with random MACs or IPs could grow the host inventory
  and the conflict tracking without limit. There are now at most 65,536 hosts
  (`store.MaxHosts`), 65,536 distinct IPs tracked for conflicts
  (`store.MaxConflictIPs`) and 16 MACs recorded per IP
  (`store.MaxMACsPerIP`). Past a cap the first entries are kept and new ones
  are refused and counted: a new host returns `store.ErrHostsFull` (known
  hosts keep updating, and the network facts, wanted names and wanted IPs of
  the refused event are still recorded); a new IP or MAC is not recorded for
  conflict detection. The refusals appear in the report's "Truncated" line as
  `hosts`, `conflict-ips` and `ip-macs`; under the caps the output is
  unchanged. While `ip-macs` or `conflict-ips` is non-zero no conflict is
  labelled sequential, since the MAC windows may be incomplete. In SQLite the
  bindings used for conflicts move to a new `ip_macs` table, and a watermark
  in `meta` records how much of the observation log it reflects: on every
  open the observations above it are folded in under the same caps, so a
  database written by an older silmap, or by both versions in turn, keeps its
  conflicts. Excess bindings found that way are counted per distinct (IP,
  MAC) pair, while live refusals are counted per frame. The SQLite
  observation log is capped too (see the next entry).

- **The SQLite observation log is capped at 2,000,000 rows.** With `-db` a
  flood or a very long capture could grow the database until the disk filled.
  The log now keeps its first
  2,000,000 rows (`store.MaxObservations`); later events are not appended and
  are counted under the `observations` truncation key. Hosts, names, facts,
  IP/MAC bindings and VRRP pairs keep updating, so a MAC that first claims an
  IP after the cap still produces a conflict. The sighting windows come from
  the log, so once the cap has been hit no conflict is labelled sequential
  and `seen` is omitted. The in-memory store keeps no log and is unchanged.

- **IPv6 frames can no longer pass as IPv4 hosts.** A frame whose IPv6
  source is `::ffff:a.b.c.d` (forbidden on the wire by RFC 4291 and
  RFC 5156) was rendered as the plain IPv4 address `a.b.c.d` by the mDNS,
  LLMNR, SSDP, WS-Discovery, MNDP, NBT-NS and Browser parsers, so it passed
  the IPv4 scope check even with `ipv6_link_local` off and was attributed to
  that IPv4 host; these parsers now drop such frames, as the IPv6 parsers
  already did. RIP v1/v2, HSRP and DHCPv4 only exist over IPv4 (IPv6 has
  RIPng, HSRP on UDP 2029 and DHCPv6), so they now require an IPv4 header:
  before, an IPv6 frame to their port could be attributed to an IPv4 address
  taken from the payload (HSRP's virtual IP, DHCP's client address). LLDP and
  CDP ignore a management address that is an IPv6 IPv4-mapped one, which
  they used to report as an IPv4 management IP.
- **An idle SQLite batch no longer waits indefinitely for its commit.**
  With `-db`, writes are grouped in batches committed after 1,000 writes, by
  the first write once the batch is a second old, before a read and on exit.
  On a live segment that went quiet, the last batch stayed uncommitted until
  the next write, however long that took, and a crash in that time lost it.
  A timer now commits an idle batch about a second after it opened, so a
  crash of silmap loses at most about the last second of writes (a power cut
  can still also lose the last commits not yet synced to disk).
- **A failed close of the inventory store or the audit log is no longer
  ignored.** If closing the SQLite database (`-db`) or the audit log failed,
  silmap still exited 0. The report is still written, but the run now fails
  (exit 1) with the close error, so the exit status shows that the database
  or the audit trail may not have been saved cleanly.

## [0.2.0] - 2026-12-16

Adds Linux arm64 binaries and signed build provenance for every released
binary.

**Upgrade note:** write a boolean flag as `-active-arp` or
`-active-arp=true`, never `-active-arp true`. In 0.1.0 the separate `true`
silently ended flag parsing, so every flag after it was ignored; 0.2.0
rejects it as a usage error (exit 2). Scripts and service units that use the
spaced form stop starting until they are fixed.

### Added

- **Linux arm64 binaries.** Releases also carry `silmap_<v>_linux_arm64`
  (offline) and `silmap_<v>_linux_arm64_live` (live capture and the ARP
  sweep), built natively on an arm64 runner, for sensors on ARM boards; CI
  runs the short test suite on arm64 too.
- **Signed build provenance.** Each released binary gets a build provenance
  attestation (Sigstore-signed, stored with the repository) that ties it to
  the release workflow and the tagged commit; `gh attestation verify` checks
  it. The release job also checks every build's checksums before merging
  them into one `SHA256SUMS`.
- **Dependabot.** Weekly grouped update pull requests for the SHA-pinned
  GitHub Actions and the Go modules, gated by CI.

### Changed

- **No more silently ignored command-line parts.** `-list-ifaces` combined
  with other flags, and stray positional arguments (`silmap -pcap a.pcap
  extra`, or the `true` in `-active-arp true`, which also stopped flag
  parsing) are now usage errors (exit 2) instead of being ignored.
  `-version` still ignores other flags.

## [0.1.0] - 2026-12-15

First tagged release. Binaries for Linux and Windows (amd64), with their
SHA256SUMS, are attached to the GitHub release:

- `silmap_<v>_linux_amd64` and `silmap_<v>_windows_amd64.exe` are pure Go and
  analyse capture files offline (`-pcap`);
- `silmap_<v>_linux_amd64_live` adds live capture (`-live`) and the opt-in
  active ARP sweep; it is built on Ubuntu 24.04 and needs glibc 2.39 or
  newer and libpcap installed;
- `silmap_<v>_windows_amd64_npcap.exe` adds live capture on Windows and needs
  Npcap installed.

### Security

- **Tunnelled frames are no longer attributed to the outer sender.** A frame
  carrying IP inside IP (IPv4-in-IPv6, IPv4-in-IPv4, IPv6-in-IPv4) took its
  source from the outermost header while OSPF, EIGRP, VRRP and the UDP parsers
  read the inner packet, so content from an inner, possibly out-of-scope host
  passed the ROE check under an in-scope outer address. Every IP parser
  (browser, dhcp, eigrp, hsrp, llmnr, mdns, mndp, nbtns, ospf, rip, ssdp,
  vrrp, wsd) now rejects a frame with more than one IP layer.

- **A reused `-db` database no longer leaks outside the ROE.** The report was
  built from the whole store, so a database filled under a wider ROE showed
  its addresses, names and prefixes under a narrower one. The report now
  passes everything it reads from the store through the current ROE again,
  with the sensor's own rules and text scrub (CIDRs and interfaces): hosts
  seen at an out-of-scope IP, on an unauthorised interface, or with a full IP
  list are dropped whole; gateways, DNS and DHCP servers, routes, management IPs, wanted IPs
  and names (and their queriers), conflicts and every text are filtered. The
  database is never modified, and the removals are counted in
  `out_of_scope_removed` (new keys `host`, `host-ip`, `querier`, `conflict`,
  `role`, `os`, `os-signal`, `host-source`, `stp-root`, `fact`). Limits: the
  store keeps no sender or interface for a fact, a wanted name or IP or a
  conflict, so those are judged by their content only (a gateway announced by
  an out-of-scope DHCP server stays), and a host's interface is the first one
  its MAC was seen on; closing it needs a sender and interface per sighting.

### Added

- **Continuous integration and releases.** A GitHub Actions workflow runs
  gofmt, go vet and staticcheck (also for the Windows and `-tags npcap`
  builds), the tests, the race detector with the live backend on Linux, the
  Windows tests with and without `-tags npcap`, and builds every released
  binary. Pushing a `v*` tag runs the same gates and publishes a release with
  the binaries and SHA256SUMS (`scripts/build-release.sh`), its notes taken
  from this file. Actions are pinned by commit SHA and the workflows hold
  read-only permissions, except the release job that creates the release.

- **Live capture on Windows with Npcap.** `-live <iface>` now also works on a
  Windows build made with `-tags npcap`: Npcap (`wpcap.dll`) is loaded at
  runtime, in pure Go, by gopacket's own Windows backend (no SDK or cgo
  needed). It is opt-in because gopacket loads the DLL at program start: the
  default Windows build stays offline-only and loads no DLL, so an old WinPcap
  missing a function gopacket needs cannot crash offline analysis. A new
  `-list-ifaces` flag prints the local capture interfaces
  (`name<TAB>description<TAB>comma-separated addresses`, one per line) and exits
  without a ROE or an audit trail. On Windows the interface names are Npcap's
  `\Device\NPF_{...}` form, and an `OpenLive` failure points at installing Npcap
  and using `-list-ifaces`. The live read loop now uses a short read timeout so
  `Close` ends a capture promptly on a quiet network instead of waiting for the
  next packet. The active ARP sweep remains linux + cgo only.
- **The ROE filter's removals are counted.** The sensor counts, per field,
  every removal its ROE filter makes — events dropped for an out-of-scope
  sender or management IP, addresses taken out of facts and redactions in
  names and summaries — and the report shows them in the summary, the
  Markdown report and the JSON (`out_of_scope_removed`). Numbers only: no
  removed address is stored; the report filter of a reused database adds its
  own counts (see Security).
  A text counts the labels its scrub inserted, so a label sent on the wire
  counts nothing. The OSPF area ID ("area 0.0.0.0") is no longer redacted
  from the OSPF summary, as it already was not from its service label.
- **ARP spoofing with several IPs.** A MAC that claims a known gateway IP plus
  at least one other address is reported as a suspected impersonation (warning
  in the text and Markdown reports, `suspected_arp_spoofing` in the JSON, a
  `suspect` GraphML/graph node attribute, a priority target on the gateway IP),
  with the addresses (the gateway's included) that another MAC also claims as
  the stronger evidence; a MAC holding gateway IPs only is not flagged. The
  gateway is no longer named after such a host (gateway line, graph role). A
  heuristic with known false positives: proxy ARP, routers with several
  addresses on one segment, and (unchecked) Apple's Bonjour Sleep Proxy.
- **Passive parsers (now nineteen).** Beyond the original ARP, mDNS, LLMNR,
  NBT-NS, DHCP and Windows Browser:
  - **SSDP/UPnP** (UDP 1900) and **WS-Discovery** (UDP 3702) — media servers,
    routers, printers, NAS boxes and IP cameras, classified by device type.
  - **LLDP** (0x88cc) and **CDP** (SNAP 0x2000) — switch/router/phone system
    name, management IP, capabilities, VLAN; CDP also the exact platform/model.
  - **HSRP** (UDP 1985) and **VRRP** (IP proto 112) — the virtual gateway IP
    clients actually route through.
  - **STP** (802.1D BPDUs) — the spanning-tree root bridge.
  - **OSPF** (IP proto 89) — OSPFv2 Hello packets leak a router's router-id,
    area and OSPF authentication mode (`none`/`simple`/`crypto`); only the
    authentication *type* is recorded, never the key or digest, and no/plaintext
    auth flags a route-injection risk.
  - **EIGRP** (IP proto 88) — Cisco EIGRP Hello packets leak a router's
    autonomous-system number, IOS/EIGRP release and EIGRP authentication mode
    (`none`/`md5`/`sha256`); only the authentication *type* is recorded, never
    the key or digest, and `none` flags a route-injection risk.
  - **MNDP** (UDP 5678) — MikroTik Neighbor Discovery Protocol broadcasts leak a
    RouterOS device's identity, exact board model and RouterOS version; the
    version maps straight to known RouterOS/Winbox CVEs.
  - **RIP** (UDP 520) — RIP v1/v2 routing responses leak a router and the
    prefixes it advertises (the subnets reachable beyond the segment), and
    whether RIP authentication is on (`none`/`simple`/`md5`); only the
    authentication *type* is recorded, never the password or digest, and
    `none`/`simple` (cleartext) flags a route-injection risk.
  - **DTP** (SNAP 0x2004) — Cisco Dynamic Trunking Protocol frames give a
    switch port's trunk-negotiation mode.
  - **VTP** (SNAP 0x2003) — Cisco VLAN Trunking Protocol advertisements give
    the VTP domain, its revision and the updater's IP (`VTP domain:`,
    `vtp_domains`) and the domain's Ethernet VLAN IDs (`VTP VLANs:`,
    `vtp_vlans`, kept apart from the native VLAN). Each domain is reported once,
    at its highest revision, and the text/Markdown list is capped at eight
    domains so forged adverts cannot flood it; VTPv3 Summary/Subset adverts only
    mark the sender a VTPv3 switch, and the MD5 digest is never read.
- **Richer host intelligence.** OS family with multi-signal corroboration
  (DHCP vendor class, mDNS service/device model, Browser Windows version,
  NetBIOS-broadcast TTL); NBT-NS suffix → DC/file-server roles; passive VLAN
  discovery (CDP + LLDP); the DHCP server (option 54) as infrastructure.
- **Reporting.** A Markdown report that leads with a ranked *Priority targets*
  shortlist, cross-references infrastructure IPs to host identities, and carries
  engagement/operator/build metadata and the observed-traffic time window;
  *poisoning candidates* over LLMNR/NBT-NS/mDNS with the querying host, WPAD
  flagged as high-value; ARP-spoofing warnings even in the default text view;
  per-run capture statistics; unknown `-format` rejected up front. Contested
  IPs (claimed by more than one MAC — a spoofed gateway being the worst case)
  now rank in the *Priority targets* shortlist, and the JSON report carries the
  same high-value poisoning flag (`high_value`) the text/Markdown views show
  inline, so an automated consumer gets the same prioritization.
- **Silent-host discovery.** IPs the segment ARP-requests (who-has) that never
  announce themselves are reported as silent/down hosts — candidate targets
  found passively, the read-only complement to the active sweep.
- **Opt-in active ARP sweep** (`-active-arp`), a separate ROE-gated module,
  built only on linux + cgo; the passive core never transmits. Probes are
  paced, capped, randomized in order, and bound by the ROE scope, interface and
  time-box. `-active-dry-run` previews the exact targets on any build without
  sending.
- **At-a-glance findings** line in the text summary and Markdown header (a count
  of poisoning candidates, IP conflicts, silent hosts, routers with weak routing
  auth and DTP ports open to trunking).
- **Weak routing authentication as a finding.** OSPF/EIGRP/RIP services whose
  authentication is `none` or cleartext `simple` — a route-injection risk — now
  surface as a first-class finding: counted in the findings line, listed in the
  text summary and a dedicated Markdown section, ranked in the priority-target
  shortlist, and carried in the JSON report (`weak_routing_auth`).
- **DTP trunk negotiation as a finding.** Switch ports whose DTP mode is
  `desirable` or `auto` (switch spoofing / VLAN hopping), or that are already
  trunking on the sensor's link, are reported the same way (counted per port): findings line, summary, Markdown section, priority targets (when the
  port's MAC has an IP) and JSON (`dtp_negotiable`).
- **NIC-vendor and MAC-privacy intelligence.** The MAC OUI resolves a NIC
  vendor (flagging virtualization platforms as VMs); a locally-administered /
  randomized MAC — the U/L bit set, no real OUI — is flagged as
  `locally administered` rather than left blank, so a privacy-randomizing
  client or a forged/spoofed address stands out, with its own summary group.
- **Audit trail as self-contained evidence.** `session_start` now records the
  full authorization context it ran under — the in-scope CIDRs, the time-box
  and the expiry — and `session_stop` records *why* the capture ended
  (`deadline`, `interrupted`, `source_exhausted`, or `source_error` when
  the source failed), so the append-only log
  answers "what scope and window was this authorized for, and did it close
  cleanly?" without reference to an ROE file that may have changed since.
- **FHRP-aware IP-conflict triage.** First-hop redundancy virtual MACs
  (HSRPv1/v2, VRRP v4/v6, GLBP) are now recognized: a host answering for a
  virtual gateway IP with such a MAC is labelled `HSRP virtual, group N` (etc.)
  instead of the plain Cisco OUI, and in an IP conflict the virtual MAC is
  annotated `— expected` while every other claimant is marked `(suspect)`, so
  an operator sees at a glance which MAC is the legitimate FHRP answer and which
  one to scrutinize. The JSON report carries the expected MACs
  (`expected_macs`), and the host-graph claims edges flag them with
  `expected="true"`.
- **Tooling.** `make demo` (synthetic showcase capture), per-parser fuzz targets
  (`make fuzz`), `make lint` (staticcheck), local verification targets
  (`make check`: gofmt/vet/test/build; `make live`; `-race` needs a cgo
  toolchain and is run separately), build-version stamping, `.gitattributes`. Tests cover 81–100% of every internal package.
- **Host-graph export for analysis tools.** Two new `-format` values export the
  correlated host graph as a node-link structure — hosts, queried-but-unseen
  names, infrastructure/silent/contested IPs and orphan MACs as nodes, and the
  queried / IP-claim relationships as edges — as GraphML (`graphml`, loadable by
  Gephi, yEd, Cytoscape and `networkx.read_graphml`) and as node-link JSON
  (`graph`). Output is deterministic (sorted nodes/edges), and all values taken
  off the wire are XML-escaped and stripped of XML-1.0-invalid characters, so a
  crafted hostname cannot corrupt the export.

### Changed

- **Names read off the wire are scrubbed of out-of-ROE addresses too.** An
  IP literal or reverse-lookup name outside the ROE in a hostname, a queried
  name (an LLMNR/NBT-NS/mDNS query for `192.168.9.9`), a domain, a service,
  a device model or an OS hint becomes `[out of scope]`, as in the summary;
  a value that was only such an address is dropped instead of being kept as
  the label (a hostname, queried name or domain). Control and
  invisible characters are removed first (the same cleaning the correlator
  applies), so they cannot split an address to slip it past, and a text the
  scrub lengthens past the 255-character cap is cut at a word boundary, never
  through an address. A version string shaped like an address (an SSDP
  `Linux/2.6.36.4` OS hint) is replaced too. The OSPF area ID (`ospf-area-0.0.0.0`) is a dotted quad but not an address,
  and is kept. `FuzzCaptureToReport` checks hostnames and queried names that
  are IPs are in scope.
- **A host that answers for several IPs shows them all.** Hosts are keyed by
  MAC, and until now only the first address seen was kept. Every in-scope
  address is now recorded, in order of arrival and without duplicates (capped
  per host like the other lists, counted as `host-ips` when it overflows). The
  JSON keeps `ip` (the first) and adds `ips`; CSV gains a trailing `ips`
  column; Markdown lists them in the IP column, the text report as `also=`,
  and the graph as an `ips` attribute (a graph host now owns those addresses:
  no separate `ip:` node). An ARP-requested address that one of
  these hosts owns is no longer reported as a silent host. SQLite databases
  from earlier versions keep working: a host's stored address stays first.
- **CSV export also neutralizes full-width formula triggers.** A cell starting
  with `＝ ＋ － ＠` (U+FF1D, U+FF0B, U+FF0D, U+FF20) now gets the same leading
  apostrophe as one starting with `= + - @`, a tab or a CR, as extra defence
  against spreadsheet formula injection; so do the small forms `﹦ ﹢ ﹣`
  (U+FE66, U+FE62, U+FE63) and the minus sign `−` (U+2212).
- **Addresses outside the ROE no longer reach the report as facts.** The
  sensor already dropped events whose source or management address was out of
  scope; it now also strips out-of-scope (or unparsable) addresses from the
  facts an event carries — ARP who-has targets (silent hosts), DHCP gateways
  and DNS servers, the DHCP server, HSRP/VRRP virtual IPs and the VTP updater —
  keeping the event and any in-scope addresses; out-of-scope IP literals and
  reverse-lookup names in an event's free-text summary (kept by the SQLite
  store) become `[out of scope]`. The filter sits in the sensor,
  the one place holding the ROE, so nothing out of scope reaches the store
  (an engagement database is an output too) or any report. Advertised RIP
  routes are filtered too (see "RIP routes outside the ROE are filtered").
  `FuzzCaptureToReport` checks every address in the inventory is in scope.
- **The SQLite store batches its writes in transactions.** Every statement used
  to be its own transaction and its own WAL commit, which made `-db` runs
  roughly thirty times slower than the in-memory store. Writes now go into one
  open transaction, committed every 1,000 store writes, by the first write once
  the batch is a second old, before every read and on close, so reads and the
  report still see everything written. Durability trade-off: a crash or power
  cut now loses the open batch (up to 1,000 writes, a few hundred events, with
  no time bound: an idle batch on a quiet segment stays open until the next
  write or the report) instead of only the last few statements; a power cut can
  also lose the last commits not yet synced from the WAL, as before. The file
  is never corrupted and a clean exit, including Ctrl-C, commits everything. A
  failed commit is reported by the next writes, which stops the capture, and by
  the run's read-error check. The ROE audit log is a separate file and
  is unaffected.

### Fixed

- **Live capture no longer ends silently on a read error.** An adapter
  unplugged or a host suspended mid-capture used to end the live loop with
  `LiveSource.Close()` returning nil, so the run finished like a normal end.
  The loop now records the first read error (wrapped as `live capture on
  "<iface>" stopped: …`) and `Close()` returns it, so the run warns on stderr
  (or fails when no frame was read), and the audit trail records
  `source_error` instead of `source_exhausted`. The pcap replay likewise
  records `source_error` for a truncated, unreadable or non-Ethernet file.
- **Three gaps in the ROE text scrub.** An NBT-NS summary whose NetBIOS name
  is, whole, an out-of-scope inet_aton address ("nbt-ns release
  134744072<20>") is redacted whatever the opcode, not only when the event
  also filled Hostname or Domain. The DHCP domain name (option 15) gets the
  same whole-value inet_aton rule as the host name, query and domain, counted
  under `net-domain`. A name left with nothing but "[out of scope]" labels,
  dots, spaces and `local`/`arpa` ("8.8.8.8.", "8.8.8.8.local",
  "8.8.8.8 8.8.4.4") is dropped, so it no longer becomes one shared domain or
  mDNS poisoning candidate.
- **The SQLite store counts every dropped VRRP pair.** When recording a drop
  failed, the SQLite store stopped counting the rest of that advertisement's
  new VRRP pairs at the cap, so it reported fewer dropped pairs than the
  in-memory store. It still writes nothing more after the failure, but now
  counts each of them.

- **The audit log keeps the end of an active sweep.** `-active-arp` ran the
  sweep in a goroutine nobody waited for, so the run could close the audit
  log before the sweep wrote its `active_sweep_stop`, leaving the trail with
  a start and no stop. The run now cancels the sweep and waits for it before
  closing the log, and closing the log waits for a record being written.

- **RIP routes outside the ROE are filtered.** An advertised prefix is kept
  only when it lies wholly inside one in-scope CIDR: a foreign prefix
  ("172.16.0.0/12" under a 10.0.0.0/24 ROE), a supernet of the scope
  ("10.0.0.0/8", whose address alone is in scope) and one that does not
  parse are removed by the sensor, and the RIP summary's route count counts
  only the routes kept. A prefix spanning two adjacent in-scope CIDRs is
  refused too (fail closed). The RIP parser reads no next hop, so none can
  leak. The demo capture's router now advertises one in-scope prefix and the
  two kinds that are removed.
- **The ROE scrub reads the inet_aton forms of an address.** The BSD and
  glibc resolvers read `0xC0.0xA8.1.1`, `192.168.257`, `0300.0250.0001.0001`
  and `3232235777` as 192.168.1.1. Two to four dotted parts with a
  hexadecimal one are now redacted anywhere in names and summaries when out
  of scope or undecodable (`a.0x1.2.lan` too), unless strictly inside an
  in-scope form (`0.0.0x5` in `0xa.0.0.0x5`). A bare number or an
  abbreviated decimal is read as an address only where a resolver would
  read it: a whole host name, queried name or domain, which is dropped, and
  its repetitions in the summary and in an NBT-NS service label, in any
  spelling of the same address, are redacted. Elsewhere it stays — a
  revision, a port, a flags field, a Windows build (`10.0.19041`) — because
  there the false positives would be constant. `FuzzScrubText` checks the
  dotted forms by brute force and the dropped names, with its own decoder.
- **The free-text ROE scrub no longer misses addresses hidden in a run of
  address characters.** An IPv6 address glued after a dot or hex letters
  (`host.2001:db8::1`), an out-of-scope address overlapping an in-scope one
  (`10.0.0.58.8.8.8` holds `8.8.8.8`), a zero-padded dotted quad that Go
  refuses but other tools read (`192.168.001.001`, octal
  `0300.0250.0001.0001`), and `0.0.0.00.0.0.0`
  stayed in names and summaries. Inside a run that is not one in-scope
  address, every substring that is an out-of-scope IP or a zero-padded quad
  is now redacted (their union), except one strictly inside an in-scope
  address (`0.0.0.50` in `10.0.0.50`) — but not the dotted IPv4 tail of an
  IPv6 address (`2001:db8::192.168.1.1` with an IPv6 scope), which a reader
  sees as that IPv4. The scrub repeats until stable, and drops a text that
  is still changing after eight rounds.
  Failing closed, a run holding `::` is read as an IPv6 address
  (`std::string` loses `d::`). A new `FuzzScrubText` checks the result against
  every substring, by brute force; a crafted 255-character run costs about
  0.5 ms on the development machine.
- **The active-sweep dry run and banner show the settings really used.** The
  sweep replaces a non-positive `-active-delay` or `-active-max` with its
  default (200ms, 1024), but the dry run previewed the raw value (`delay -1s`,
  `cap -5`, a negative time estimate). The CLI now applies the same defaults
  first, so the preview matches what would be sent.
- **A malformed ARP frame can no longer add an unscoped host.** An ARP
  header with a protocol size other than 4 decoded the sender address into
  `<nil>` or `?…`, which `net.ParseIP` rejects, and the sensor only dropped
  addresses it could parse and found out of scope — so the frame bypassed the
  ROE check and became a host. The ARP parser now accepts only IPv4 ARP with
  6-byte MACs, and the sensor drops any event whose source or management
  address does not parse (fail closed). Found by the new `FuzzCaptureToReport`,
  which runs frame sequences through the whole pipeline into every report
  format (part of `make fuzz`); every per-parser fuzzer now also checks that
  address fields are empty or a real IP.
- **An oversized `max_capture_minutes` is refused instead of wrapping.**
  Values above 153,722,867 minutes (about 292 years) overflowed the time-box
  to a negative or arbitrary duration; the ROE is now rejected with the
  maximum in the error. Any real engagement window is unaffected.
- **The active sweep skips the broadcast address of IPv4-mapped CIDRs.**
  An in-scope block written as `::ffff:10.0.0.0/120` kept its 16-byte mask,
  so the network/broadcast skip missed and `10.0.0.255` was probed. Such
  blocks are now reduced to their IPv4 form first; a mapped prefix shorter
  than /96, which holds no IPv4 address, is skipped.
- **Hostile pcap files can no longer force huge allocations or be misread.**
  The `-pcap` reader trusted the file's own snaplen, so a forged snaplen and
  `incl_len` of 0xFFFFFFFF made it allocate 4 GiB for one record; the snaplen
  is now capped at libpcap's 256 KiB maximum and larger records are rejected
  with an error. Captures whose link type is not Ethernet (raw IP, Linux
  SLL/SLL2…) were decoded as Ethernet, inventing bogus MACs and hosts; they
  are now refused with an error naming the real link type, read from the full
  32-bit header field (pcapgo keeps only 8 bits, so 257 would pass as
  Ethernet; a gzip-compressed capture still falls back on that value). A malformed record that panics the pcap library
  (a negative length on 32-bit platforms) is reported as an error instead of
  crashing the sensor.

- **IP conflicts say when their MACs were seen one after another.** In a
  long capture an address DHCP handed to another device (a phone rotating a
  random MAC) read as bare spoofing. Both backends now keep each (IP, MAC)
  binding's first and last sighting (independent of event order) and mark a
  conflict `sequential` when every window is disjoint with at least 10
  minutes between consecutive ones, the IP is no gateway, DNS or DHCP server,
  CDP/LLDP management IP nor VRRP VIP, no MAC is an FHRP virtual MAC and no
  claimant is expected (and, in the report, none of those caps was hit). The
  conflict is annotated, not downgraded: a passive sensor does not see a
  quiet victim, so a takeover looks the same. It stays a warning, a finding
  and a contested target, with "sightings do not overlap: possibly a DHCP
  lease reassignment, but a takeover of a quiet host looks the same" and each
  MAC's window; JSON carries `sequential` and `seen`.
- **The report says when a store cap dropped data, quotes forged annotations
  and fails on a database read error.** A full cap (facts per kind, hostnames
  and services per host, OS families and signals, queried names and their
  queriers, ARP-requested IPs, VRRP pairs) used to drop new values silently, so
  a flood of forged DHCP gateways could hide the real one. Both backends now
  count each new value a cap refused (a duplicate is not counted; SQLite keeps
  the counts in a `truncated` table, so a database reused for several captures
  still reports a cap an earlier run filled), and the text, `-summary` and
  Markdown reports add a line such as `Truncated (cap reached, oldest kept):
  facts:gateway=+12`; JSON gains `truncated`. In the text report a model,
  vendor, OS, OS signal, domain or service, and in the summary a vendor,
  domain, VTP domain, STP root, management device name, route or queried name,
  holding `[`, `]`, `=`, `@`, `"` or `\` is shown Go-quoted, so it cannot
  imitate other annotations. SQLite reads no longer swallow `Query`/`Scan`/
  iteration errors: the report is still written, but silmap then exits non-zero
  instead of passing a short or empty inventory for a quiet segment.
- **The store no longer grows without limit on hostile traffic, and both
  backends agree on order.** The in-memory store keeps only the (source IP,
  MAC) bindings IP-conflict detection needs instead of every event. Both
  backends now cap, first come first kept: OS guesses at 16 families per host
  and 16 signals per family, queried LLMNR/NBT-NS names at 4096 with 256
  queriers each, and ARP-requested IPs at 65536 (a /16). SQLite stores at most the first
  domain and the first role per host (one row per announced pair before),
  returns hostnames, services and sources in arrival order (`Hostnames[0]` is
  the first name announced, as in memory), indexes `hosts(mac)`, `hosts(ip)`
  and `wanted_names(name)`, and opens in WAL mode with `synchronous=NORMAL`; on close it checkpoints
  the log and returns to rollback-journal mode, so the `.db` file alone is
  complete evidence. SIGTERM now stops a run cleanly, like Ctrl-C.
- **LLMNR reverse lookups and VRRP failovers no longer raise false findings.**
  A Windows reverse lookup over LLMNR (`*.in-addr.arpa` / `*.ip6.arpa`, any
  case, with or without the trailing dot) is no longer a queried name (no
  poisoning candidate) and a `.arpa` name is never a hostname; a PTR answer
  names the responder only when its owner name is the responder's own source
  IP. A keepalived cluster (any VRRP without virtual MAC) takes the VIP over
  with each node's own MAC: when an IP was advertised as a VRRP VIP and every
  MAC claiming it sent a VRRP advertisement for that VIP, those MACs are
  `expected_macs` ("VRRP node — expected") instead of "possible ARP spoofing";
  any other claimant, or an FHRP virtual MAC in the conflict, keeps the whole
  conflict suspect. VRRP is unauthenticated, so an intruder that also forges
  VRRP advertisements for the VIP is labelled a node too. Both stores record the
  (VIP, MAC) pairs of VRRP advertisements (new `vrrp_vips` table, bounded like
  the facts), so an engagement DB from an older version only recognises
  failovers in traffic captured after the upgrade.

- **Hostile names can no longer forge Markdown, annotations or findings.**
  The Markdown report escapes every wire-controlled value (hostnames, OS,
  model, vendor, domain, services, DHCP domain, STP root, VLANs, routes) —
  backslash first, then `` |`[]()<>*_#!~& `` — so `a\|b` no longer splits the
  host table and `[x](https://…)` or `<img …>` no longer renders as a link or
  HTML. Bare URLs no longer become GFM autolinks — `http://`, `www.` (any
  case) and `a@b.tld` render as `http\://`, `www\.` and `a\@b.tld`, MACs and
  IPv6 keep their colons, and the table's `role@domain` becomes
  `role\@domain` (same on screen) — and Obsidian syntax is neutralised:
  `==`, `%%`, `$` and `^` are escaped, a single `=` or `%` is not. Code spans
  (queried names, routing/DTP services, IPs) turn a backtick
  into a quote and line breaks into spaces. The text report quotes a hostname
  that contains whitespace, brackets, parentheses, `=`, `@`, a comma, a quote
  or a backslash, so `pc  [role=dc@CORP]` cannot pass for annotations;
  ordinary names print as before. A generic mDNS service type (the label
  before `._tcp`/`._udp`) is kept only if it is a plausible service name —
  `[a-z0-9_-]`, never a `/` — and weak-routing-auth and DTP findings come only
  from labels in the exact form the OSPF/EIGRP/RIP/DTP parsers build, so
  `_ospf-x/auth-none._tcp.local` or `_dtp-desirable/x._tcp` no longer fakes a
  finding or a priority target.

- **The report file is written safely.** An unwritable `-o` path is refused
  before the capture starts, not after hours of capture held in memory. The
  report is written owner-only (0600, like the audit log) to a temporary file
  in the same directory and renamed into place once complete, so a failed
  write (disk full) fails the run instead of leaving a truncated report with
  exit status 0, and a symlink to a regular file is replaced rather than
  followed (if only the final rename fails, the complete report is kept and
  its path reported). A device or FIFO (`/dev/stdout`) is written to directly;
  a directory is refused. A new `-db` file is created 0600 too.

- **The ROE scope guard drops an address it cannot evaluate.** A crafted ARP
  frame with a zero protocol-address length yielded the source "<nil>", which
  does not parse and so skipped the scope check; ARP now needs a 4-byte IPv4
  and 6-byte MAC address, and the sensor drops any event whose source or
  management IP does not parse. The DHCP domain (option 15) and the
  observation summary are now cleaned of control/bidi characters like every
  other wire string. A storage error (disk full) now stops the capture at once
  instead of leaving the sensor blocked until the ROE deadline, and the audit
  trail records it as `store_error`.

- **Application-layer announcements no longer credit the sender with another
  host's identity.** An mDNS response whose A/AAAA records name only other
  addresses (a Bonjour Sleep Proxy, an mDNS reflector) gives no hostname,
  services or model; with the sender's own record next to another host's, only
  the hostname from the sender's own record is kept. An NBT-NS group name (the
  G bit) is a domain/workgroup, not a hostname, and `__MSBROWSE__` is
  ignored. DHCP `yiaddr` sets a host's IP only from an ACK (or a plain BOOTP
  reply), never from an OFFER the client may decline. An SSDP NOTIFY whose
  LOCATION is another IP literal of the same family is treated as relayed (no
  service or OS hint). A Browser Domain Announcement names the domain from its
  server-name field, never `__MSBROWSE__`.

- **No false "possible ARP spoofing" from first-hop redundancy or switch
  management.** The active HSRP router / VRRP master sends hellos from the
  virtual MAC with its real IP, so that IP got tied to the virtual MAC and the
  router's own burned-in MAC was flagged as the suspect; a hello from a virtual
  MAC is now attributed to the virtual IP (the real address is not kept, as it
  may be outside the ROE scope). CDP/LLDP management addresses (an SVI that
  answers ARP from another MAC, or not on the segment at all) are no longer
  used as the sending port's IP: they go to their own field (a "Management
  IPs (CDP/LLDP)" line, `mgmt_ips` in JSON, an `ip` node of kind `mgmt`, one
  entry per address) and an out-of-scope one still drops the event, as
  before. VRRP over IPv6, which gopacket decodes into bogus IPv4 addresses, is
  ignored. Hosts sharing an IP are listed in MAC order.

- **Passive parser edge cases.** WS-Discovery lost a device's `<Types>` (so a
  printer was not labelled one) when the opening tag carried attributes such
  as `xmlns:wprt="..."`; NBT-NS treated the owner's own name in a refresh with
  the alternate opcode 9 or a multi-homed registration (15) as a query. Both
  are fixed, with 34 edge-case tests covering truncated, oversized and hostile
  frames across DHCP, CDP, Browser, NBT-NS, RIP, WSD and SSDP. `cleanText`
  also drops U+061C (Arabic letter mark), the zero-width space, word joiner
  and BOM.
- **Parsers attribute less to forged or unrelated content.** The WS-Discovery
  action is read only from the SOAP `<Action>` header (a Probe whose scope or
  address contained `/hello` was taken for a Hello and its searched-for type
  became the sender's service); `<Types>`/`<Action>` must be the element's own
  name and a self-closing tag has no content. DHCP gateway, DNS, domain and
  server options are taken only from server replies (BOOTREPLY), not from a
  client message claiming to be an OFFER/ACK. An NBT-NS name release
  (opcode 6) is no longer recorded as a query, nor as the name's owner, and
  an NBT-NS response makes its sender the name's owner only when it is a
  positive answer listing the sender's own IP or a node-status reply: a WINS
  server answering for other hosts was taken for each of them (hostname,
  domain controller, file server). A node-status reply (`nbtstat -A`) now
  names the host from its name table (the first unique `<00>` name) instead of
  recording the queried wildcard `*` as its hostname, and NetBIOS scope IDs
  are skipped. A broadcast-mode owner defending its name with a negative
  registration response is not attributed; it has normally registered the
  name already. A self-closing WSD `<a:Types/>` (with or without a space) has
  no content.

- **Unreadable capture file fails instead of reporting an empty segment.** A
  `-pcap` that yields no frame (missing, unreadable or not a pcap) now exits
  non-zero with no report; a capture cut short after some frames still warns
  and keeps what was read. Also, a refused `-active-arp` no longer leaves the
  correlator goroutine blocked: the sweep is checked before it starts.
- **WS-Discovery parser panic found by per-parser fuzzing.** `<Types>` was
  located in a lower-cased copy of the payload and the original sliced with
  that index; lower-casing changes byte length (an invalid UTF-8 byte becomes
  the 3-byte U+FFFD), so a crafted frame drove it out of range. Matching now
  uses ASCII-only, length-preserving helpers, which also fix the same offset
  slip (no panic, but a mis-cut value) in the SSDP header and mDNS model TXT
  lookups; the crashing input is kept as a regression seed.
- **Query vs announcement.** mDNS, SSDP and WS-Discovery attributed a *searched-
  for* service or name to the host doing the searching; now a browse/query only
  records liveness, and identity is taken only from announcements/responses.
- **Protocol-fixed TTL mistaken for an OS signal.** The initial-TTL heuristic
  was applied to mDNS/LLMNR (TTL 255 by RFC) and SSDP/WS-Discovery (small
  multicast TTL), tagging hosts as "network device"; HSRP/VRRP had the same
  issue (TTL 1/255). TTL is now read only from NBT-NS and Browser, whose
  broadcasts carry the host's real default TTL.
- **ROE compliance on the active path.** The sweep is now bounded by the
  `max_capture_minutes` time-box and refuses an interface the ROE does not
  authorize.
- **Capture bounded by the engagement expiry, not just the time-box.** Both the
  passive loop and the active sweep were capped only by `max_capture_minutes`,
  so a session started shortly before `expires_at` could keep capturing (and,
  with `-active-arp`, transmitting) past the authorized window. The deadline is
  now `min(now + time-box, expires_at)`, and the active dry-run previews against
  that real remaining window.
- **The active sweep fails closed on its own.** `activescan.Sweep` relied on
  its caller's context deadline to honour the ROE expiry, and returned
  `(0, nil)` when the source MAC/IP could not form an ARP request. It now
  refuses an already-expired ROE before auditing or sending anything,
  re-checks the expiry before every probe (stopping and auditing what it sent),
  and returns `ErrBadSource` for an invalid source address. The CLI runs the
  same source check (`activescan.CheckSource`) before announcing the sweep, so
  `-active-arp` on an interface with no Ethernet MAC (a tun device) fails at
  start-up instead of printing "this transmits" and silently sending nothing.
- **Strict ROE parsing.** The ROE is a fail-closed authorization gate, but
  unknown JSON keys were silently ignored, so a misspelled field or an
  unsupported directive (e.g. an `out_of_scope_cidrs` an operator believes
  restricts scope) would be dropped and the capture run broader than intended.
  Unknown keys and trailing data now make the ROE error out.
- **On-disk store bounded like the in-memory one.** The per-host list cap that
  protects the in-memory store was applied only when reading the SQLite
  backend; its inserts were unbounded, so crafted input (many distinct
  hostnames/services for one host) grew the database file without limit. The
  SQLite inserts are now capped per host at write time too.
- **Infrastructure facts bounded per kind.** Network-wide facts (gateways, DNS
  servers, advertised routes, …) were unbounded in both store backends, so a
  crafted DHCP/RIP flood could grow memory or the database without limit. Each
  kind is now capped at `MaxFactsPerKind` distinct values — existing values
  still dedupe, but a new value at the cap is silently dropped.
- **gofmt-clean across Go toolchain versions.** Column-aligned trailing comments
  in the demo generator were formatted differently by the gofmt of the go.mod
  floor version and a newer one, failing the CI gofmt gate; the comments were
  moved to their own lines, which every gofmt version formats identically.
- **Denial-of-service on a crafted packet.** Fuzzing found that gopacket's
  DHCPv4 option parser panics on a malformed length byte, which would crash the
  sensor. The DHCP parser now recovers from it, and every parser runs behind a
  panic-recovering wrapper so no decoder bug can take the sensor down; the
  crashing input is kept as a regression seed. The DNS decoders (mDNS/LLMNR) are
  guarded the same way.
- **Injection via untrusted names in the deliverables.** Hostnames, the DHCP
  vendor class, services and device models come from hosts on the wire. The CSV
  export now neutralizes spreadsheet formula injection (a value starting with
  `= + - @`), and the correlator strips control characters and caps the length
  of those names, so a crafted value cannot corrupt the text/Markdown report or
  execute when the CSV is opened in a spreadsheet.
- **Robustness.** Diagnostics moved to stderr so a piped report is clean; a
  truncated/corrupt capture now warns instead of looking empty; a source
  descriptor leak on early return closed; the JSON report no longer leaks
  internal fields.
