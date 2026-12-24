# Output formats

This page describes the JSON report (`-format json`, or `-json`) and the CSV
export (`-format csv`), as written by `internal/report`. The graph formats
(`graph`, `graphml`) are described in the [README](../README.md#graph-export),
including how their comma-joined list attributes escape `\` and `,`.
The `md` format (alias `markdown`) and `text` are for people and have no
stable layout.

> Stability: until 1.0, the output formats may change between minor versions
> (see the [CHANGELOG](../CHANGELOG.md)). New fields have so far been added
> without renaming or removing existing ones, but that is not a promise.

Conventions used below:

- "omitted when empty" means the key is left out of the JSON object when the
  value is empty (an empty list or map, an empty string, `0` or `false`).
- Timestamps are RFC 3339 strings (Go's `time.Time` encoding).
- `hosts` is always present; when no host was seen it is `null`, not `[]`.

## JSON report

The JSON report is one indented object. Keys are in this order.

| Key | Type | When present |
|---|---|---|
| `meta` | object, see [meta](#meta) | Always, when written by the `silmap` command |
| `hosts` | array of [host](#host) | Always (`null` when no host was seen) |
| `gateways` | array of IP strings | Omitted when empty |
| `dns_servers` | array of IP strings | Omitted when empty |
| `dhcp_servers` | array of IP strings | Omitted when empty |
| `domains` | array of strings | Omitted when empty |
| `vlans` | array of strings (numeric VLAN ids, sorted numerically) | Omitted when empty |
| `vtp_vlans` | array of strings (VLAN ids from VTP) | Omitted when empty |
| `vtp_domains` | array of strings | Omitted when empty |
| `stp_roots` | array of strings (spanning-tree root bridge) | Omitted when empty |
| `mgmt_ips` | array of `{ "ip": string, "device": string }` (`device` omitted when empty): management addresses from CDP/LLDP | Omitted when empty |
| `routes` | array of CIDR strings advertised by RIP/RIPng | Omitted when empty |
| `ipv6_prefixes` | array of CIDR strings advertised by NDP Router Advertisements | Omitted when empty |
| `queried_unseen` | array of `{ "name": string, "queriers": [string], "high_value": string, "answered_by": [string], "answered_by_more": number }` (`queriers`, `high_value`, `answered_by` and `answered_by_more` omitted when empty): names looked up but never announced. A domain or workgroup announced by a host, or a longer dot-less name whose first 15 bytes are the hostname of a host seen over NetBIOS, counts as announced (not for high-value names, nor on the word of a name-poisoning suspect). Names that differ only in case, a trailing dot or `.local` are one entry, spelled as the one that sorts first, with all their queriers. `answered_by` lists the [name-poisoning suspects](#name-poisoner) holding the name as a hostname (their IP, or MAC when they have none): such a host does not make the name known. It lists the first 16 addresses in text order and `answered_by_more` counts the rest; every suspect is in `suspected_name_poisoning` | Omitted when empty |
| `silent_hosts` | array of IP strings (ARP-requested, never seen, and not a DHCP server), without those only an [ARP sweep](#arp-sweep) asked for | Omitted when empty |
| `conflicts` | array of [conflict](#conflict) | Omitted when empty |
| `weak_routing_auth` | array of `{ "ip": string, "service": string, "other_ips": [string] }`, e.g. service `ospf-area-0.0.0.0/auth-none`. `other_ips` lists the router's other IPv4 addresses, sorted (omitted when it has one): the packet may have come from any of them | Omitted when empty |
| `dtp_negotiable` | array of `{ "mac": string, "ip": string, "service": string }` (`ip` omitted when empty) | Omitted when empty |
| `suspected_arp_spoofing` | array of [ARP suspect](#arp-suspect) (a heuristic with known false positives, not a verdict) | Omitted when empty |
| `suspected_name_poisoning` | array of [name poisoner](#name-poisoner) (a heuristic with a known false positive, not a verdict) | Omitted when empty |
| `suspected_arp_sweeps` | array of [ARP sweep](#arp-sweep) (a heuristic with known false positives, not a verdict) | Omitted when empty |
| `truncated` | object: cap name to integer count of dropped elements | Omitted when nothing was dropped |
| `out_of_scope_removed` | object: field name to integer count of ROE removals (numbers only) | Omitted when nothing was removed |

### meta

| Key | Type | Notes |
|---|---|---|
| `tool` | string | `silmap <version>`; omitted when empty |
| `engagement` | string | From the ROE; omitted when empty |
| `operator` | string | From the ROE; omitted when empty |
| `generated_at` | string, RFC 3339 | Always present (Go cannot omit an empty time) |
| `ipv6_link_local` | boolean | Always present: the ROE's `ipv6_link_local` |

### host

| Key | Type | Notes |
|---|---|---|
| `ip` | string | Primary address: the first IPv4 address, or the first IPv6 address for a host seen only over IPv6 |
| `ips` | array of strings | Every address of the host, IPv4 first; omitted when empty |
| `mac` | string | Empty for a host seen without one, e.g. only through routed NetBIOS |
| `hostnames` | array of strings | Omitted when empty |
| `services` | array of strings | Omitted when empty |
| `sources` | array of strings (protocols that saw the host) | Omitted when empty |
| `os` | string | OS family; omitted when empty |
| `os_confidence` | number (0 to 1) | Omitted when `0`. Exact here and in graphs; text, Markdown and CSV print at most 0.99 |
| `os_signals` | array of strings | Signals backing the OS guess; omitted when empty |
| `device` | string | Hardware model; omitted when empty |
| `vendor` | string | NIC vendor from the MAC OUI; omitted when empty |
| `domain` | string | Omitted when empty |
| `role` | string | Omitted when empty |
| `iface` | string | Interface the host's MAC was first seen on; omitted when empty |
| `first_seen` | string, RFC 3339 | Always present |
| `last_seen` | string, RFC 3339 | Always present |

### conflict

One IP seen with more than one MAC.

| Key | Type | Notes |
|---|---|---|
| `ip` | string | |
| `macs` | array of strings | |
| `expected_macs` | array of strings | MACs that legitimately claim the IP (an HSRP/VRRP/GLBP virtual MAC, or VRRP cluster nodes); omitted when empty. When present, every other MAC is suspect |
| `sequential` | boolean | The MACs were seen one after another, not together (possibly a DHCP lease reassigned); omitted when `false` |
| `seen` | array of `{ "mac": string, "first_seen": string, "last_seen": string }` | Each MAC's sighting window, for a sequential conflict; omitted when empty |

### ARP suspect

| Key | Type | Notes |
|---|---|---|
| `mac` | string | |
| `ip` | string | The host's primary address; omitted when empty |
| `gateway_ips` | array of strings | Gateway IPs the MAC claims |
| `other_ips` | array of strings | Its other addresses that count as evidence (IPv4, or an IPv6 gateway address when an IPv4 gateway is known) |
| `claimed_by_others` | array of strings | Addresses a different MAC also claims (the stronger evidence); omitted when empty |

### Name poisoner

A host with at least 4 hostnames that another host queried for (distinct names
compared case-insensitively, by first label, cut to 15 bytes), holding at most
one IPv4 address: what a Responder-style LLMNR/NBT-NS/mDNS poisoner looks like.
A server legitimately holding several aliases looks the same, so this is a
suspect, never a verdict. Its hostnames stay in `hosts`, but do not count as
announced, so the names remain in `queried_unseen`.

The "at most one IPv4 address" rule exists because a MAC can front several
machines (a NAT, a proxy, a virtualization host), whose names would be pooled
into one host. A host that is also an ARP-spoofing suspect
(`suspected_arp_spoofing`, which needs two or more addresses by definition) is
exempt from that rule, so Responder combined with ARP spoofing is still
reported; the graph node then carries `suspect` = `arp-spoofing,name-poisoning`
(a comma-joined list of fixed words: `arp-spoofing`, `name-poisoning`,
`arp-sweep`).

Visibility: a poisoner's LLMNR and NBT-NS answers are unicast to the querier, so
a passive sensor on an ordinary switch port sees them only with a SPAN/mirror
port or when it is itself the querier; mDNS answers are multicast. Seeing no
suspect therefore does not prove there is no poisoning.

| Key | Type | Notes |
|---|---|---|
| `mac` | string | |
| `ip` | string | The host's primary address; omitted when empty |
| `names` | array of strings | The hostnames that counted (one per distinct name), sorted |

### ARP sweep

One requester (MAC and IP) that ARP-requested at least `-arp-sweep-ips`
different addresses (default 32) within `-arp-sweep-window` (default 10s): what
a network scan looks like. A gateway after a restart, or one that somebody
scans through, and a monitoring server can look the same, so this is a suspect,
never a verdict. Each address counts once, at its first request. A scan slower
than the threshold is not reported, and neither is a repeat of a scan whose
addresses the same host had already asked for slowly.

| Key | Type | Notes |
|---|---|---|
| `mac` | string | |
| `ip` | string | The address the requests came from; omitted when empty |
| `targets` | number | Different addresses asked for in the burst. Requests outside it are not counted; several bursts are pooled |
| `bursts` | number | How many separate bursts were pooled |
| `first_seen`, `last_seen` | string, RFC 3339 | First and last request counted. With several bursts they can be hours apart |
| `first_target`, `last_target` | string | Lowest and highest address asked for |
| `only_requested_by_sweep` | array of IP strings | Addresses never seen that nothing but sweeps asked for. They are left out of `silent_hosts`; omitted when empty |

When `truncated` has `arp-requests`, some requests were not recorded: a later
sweep may be missing here, and `silent_hosts` is left complete.

The requester is whatever the ARP frame says, and anyone on the segment can
forge it. See the limits in the README before acting on this finding.

### truncated and out_of_scope_removed

The keys of `truncated` (for example `hosts`, `conflict-ips`, `ip-macs`,
`host-ips`, `host-names`, `facts:gateway`) name the cap that was reached; the
keys of `out_of_scope_removed` (for example `source`, `gateway`, `route`,
`hostname`, `host`) name the field the ROE filter removed from. The README
explains both in the Features section. The key sets are not exhaustive here:
new caps and fields may appear.

`observations` counts events the SQLite store did not append to its
observation log because the log reached 2,000,000 rows (first rows kept). When
it is above 0, no conflict carries `sequential` or `seen`, since their windows
are incomplete. The in-memory store never reports it.

## CSV

`-format csv` writes one row per host, with a header row, using Go's
`encoding/csv` quoting. The columns, in order:

| Column | Content |
|---|---|
| `ip` | Primary address |
| `mac` | |
| `hostnames` | Joined with `\|`, each element escaped (see below) |
| `os` | |
| `os_confidence` | Two decimals (`0.00` when unknown), never above `0.99` |
| `os_signals` | Joined with `\|`, each element escaped (see below) |
| `device` | |
| `vendor` | |
| `domain` | |
| `role` | |
| `services` | Joined with `\|`, each element escaped (see below) |
| `sources` | Joined with `\|`, each element escaped (see below) |
| `first_seen` | RFC 3339 |
| `last_seen` | RFC 3339 |
| `ips` | Every address, joined with `\|`, each element escaped (see below) (empty when the host has no list) |

Differences from the JSON: the CSV has no `iface` column, none of the
network-wide sections (gateways, conflicts, and so on) and no metadata.

Spreadsheet formula injection is neutralized: a field that begins with `=`,
`+`, `-`, `@`, a tab or a carriage return, or with one of the look-alikes the code
also neutralizes (the full-width forms ＝ ＋ － ＠, the small forms ﹦ ﹢ ﹣, and
the Unicode minus sign −), gets a leading
apostrophe (`'`). A value that starts with one of those characters is
therefore not byte-identical to the host's data; strip the apostrophe when
you feed the CSV to another tool.

In the list columns (`hostnames`, `os_signals`, `services`, `sources`, `ips`)
the formula check is applied to every element, not only to the start of the
cell, so for the list `[pc, =1]` the stored cell is `pc|'=1`. Each element is also
escaped before joining, because a hostname may legitimately contain `|`
(DHCP option 12 accepts any bytes): `\` becomes `\\` and `|` becomes `\|`.

To read a list cell, split it on every `|` that is not preceded by an odd
number of backslashes (a `|` after `\\` is a separator, a `|` after `\` is
data), then unescape each element by turning `\\` into `\` and `\|` into `|`
(a single left-to-right pass). Then strip a leading apostrophe if you need the
original value. The scalar columns are not escaped: they are written as before.
A host with one hostname `a|b` is stored as `a\|b`, one element, not two.
The per-element formula protection holds only for this escape-aware split:
splitting on every `|` (for example Excel's Text to columns) is not safe for
untrusted data, because `x|=cmd` is stored as `x\|=cmd` and a naive split
yields a piece that starts with `=`.
An empty list and a list holding one empty string give the same empty cell.
