# silmap

Passive internal-network inventory sensor for **authorized** red-team and
pentest engagements. silmap builds a map of an internal segment from the
traffic hosts broadcast on their own — ARP, mDNS, LLMNR, NBT-NS, DHCP, the
Windows Browser protocol — and correlates it into a host graph, **without
ever putting a packet on the wire**.

> Authorized use only. silmap refuses to start without a valid, unexpired
> Rules of Engagement file that pins it to specific interfaces and in-scope
> networks. Every capture session is recorded in an append-only audit log.

## Why passive

Active discovery (ping sweeps, SYN scans, broad SMB/LDAP enumeration) is what
trips NDR, SIEM volume rules and AD telemetry. silmap optimizes for the other
path: listen to what the segment already leaks and emit nothing identifiable,
so the sensor stays below detection thresholds by construction.

## Architecture

```
sensor (capture + scope guard, passive-only)  ──events──▶  core (correlation)
                                                               │
                                                        store (SQLite / mem)
                                                               │
                                                        report (inventory)
```

- `internal/model`  — normalized `Event` and entity types; everything derives
  from the append-only observation stream (provenance).
- `internal/roe`    — loads and enforces the Rules of Engagement (authorized
  interfaces, in-scope CIDRs, capture time-box, expiry). Fails closed.
- `internal/sensor` — the only network-facing layer. The `PacketSource` seam
  is receive-only by construction: there is no transmit path anywhere.
- `internal/store`  — persistence; SQLite schema is pinned, in-memory impl
  runs today.
- `internal/core`   — correlates events into the host graph.
- `internal/report` — renders the inventory (text / JSON).

## Status

Working passive pipeline. gopacket capture is wired with two backends behind
the `PacketSource` seam:

- **Offline** (`-pcap`): pure-Go `pcapgo` replay of a capture file. Builds and
  runs anywhere, including Windows without Npcap.
- **Live** (`-live`): `gopacket/pcap`, built only on linux with cgo
  (`//go:build linux && cgo`); non-promiscuous and narrowed by a BPF filter.

Parsers implemented: **ARP** (host IP+MAC), **mDNS** and **LLMNR** (hostnames),
**NBT-NS** (NetBIOS names + service suffix), **DHCP** (hostname + vendor/OS hint
+ MAC→IP binding) and **Browser** (announcing host + dc/server/workstation
role). The correlator projects hostnames, services, domain/role, a normalized
OS family with a confidence score, and the NIC vendor from the MAC OUI
(`internal/fingerprint`, which flags virtualization vendors) into the host
graph. Persistence is available via a pure-Go SQLite backend (`-db`); without
it the store is in-memory. Next:

1. Windows live capture (Npcap SDK + cgo).
2. More fingerprint sources (mDNS service types, initial TTL) and
   host-corroboration confidence.

## Build & run

```sh
go build ./...
cp configs/roe.example.json configs/roe.json     # edit for your engagement

# offline analysis of a capture file (works on Windows)
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0

# grouped targets summary (DCs, servers, VMs, OS breakdown)
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0 -summary

# export the inventory (text | json | csv) to a file
./silmap -roe configs/roe.json -pcap capture.pcap -iface eth0 -format csv -o inventory.csv

# live capture (linux + cgo build)
CGO_ENABLED=1 go build -o silmap ./cmd/silmap
sudo ./silmap -roe configs/roe.json -live eth0
```

Requires Go 1.22+. Live capture additionally requires libpcap and a cgo build.
