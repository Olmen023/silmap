# Changelog

All notable changes to silmap are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/); this project is pre-1.0 and
not yet versioned, so changes are grouped under *Unreleased*.

## [Unreleased]

### Added

- **Passive parsers (now thirteen).** Beyond the original ARP, mDNS, LLMNR,
  NBT-NS, DHCP and Windows Browser:
  - **SSDP/UPnP** (UDP 1900) and **WS-Discovery** (UDP 3702) — media servers,
    routers, printers, NAS boxes and IP cameras, classified by device type.
  - **LLDP** (0x88cc) and **CDP** (SNAP 0x2000) — switch/router/phone system
    name, management IP, capabilities, VLAN; CDP also the exact platform/model.
  - **HSRP** (UDP 1985) and **VRRP** (IP proto 112) — the virtual gateway IP
    clients actually route through.
  - **STP** (802.1D BPDUs) — the spanning-tree root bridge.
- **Richer host intelligence.** OS family with multi-signal corroboration
  (DHCP vendor class, mDNS service/device model, Browser Windows version,
  NetBIOS-broadcast TTL); NBT-NS suffix → DC/file-server roles; passive VLAN
  discovery (CDP + LLDP); the DHCP server (option 54) as infrastructure.
- **Reporting.** A Markdown report that leads with a ranked *Priority targets*
  shortlist, cross-references infrastructure IPs to host identities, and carries
  engagement/operator/build metadata and the observed-traffic time window;
  *poisoning candidates* over LLMNR/NBT-NS/mDNS with the querying host, WPAD
  flagged as high-value; ARP-spoofing warnings even in the default text view;
  per-run capture statistics; unknown `-format` rejected up front.
- **Silent-host discovery.** IPs the segment ARP-requests (who-has) that never
  announce themselves are reported as silent/down hosts — candidate targets
  found passively, the read-only complement to the active sweep.
- **Opt-in active ARP sweep** (`-active-arp`), a separate ROE-gated module,
  built only on linux + cgo; the passive core never transmits. Probes are
  paced, capped, randomized in order, and bound by the ROE scope, interface and
  time-box. `-active-dry-run` previews the exact targets on any build without
  sending.
- **At-a-glance findings** line in the text summary and Markdown header (a count
  of poisoning candidates, IP conflicts and silent hosts).
- **Tooling.** `make demo` (synthetic showcase capture), `make fuzz`, GitHub
  Actions CI (gofmt/vet/test/`-race`/live-build), build-version stamping,
  `.gitattributes`. Tests cover 81–100% of every internal package.

### Fixed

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
