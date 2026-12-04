# NetSleuth: notes for Claude

Owner (Matt) works from an iPad; do things end to end. Owner's infrastructure notes live in OMV-Docker-Rebuild
and HomeCommander-Claude (read their CLAUDE.md for server work).

## What this is
NeDi-style network discovery: SNMP via the net-snmp CLI tools (read-only), CDP/LLDP neighbour walk, device
inventory, MAC -> switch port tracking with history, events, opt-in alerts (email/ntfy/webhook), embedded web UI.
Go 1.24, standard library only (no modules: the build sandbox cannot download any). State: one JSON file.

## Layout
- `internal/snmp`: runs snmpbulkwalk/snmpget (`-On -Ox -Oe -Ot -m ""`), secrets in a private snmp.conf via SNMPCONFPATH.
- `internal/collect`: one device: system, ENTITY, IF/ifX, ARP, Cisco VLAN/trunk + per-VLAN FDB (context vlan-N), Q-BRIDGE, CDP, LLDP.
- `internal/discover`: seeds + neighbours inside `discover_ranges`, parallel 4.
- `internal/inventory`: node location (`Locate`), OUI (Debian ieee-data), topology.
- `internal/store`: state, history, events, reports.
- `internal/alerts`: adapted from HostSleuth.
- `internal/fake`: in-memory SNMP agents + `HomeLab()` fixture used by tests and `netsleuth demo`.
- `cmd/netsleuth`: CLI, engine, HTTP API, `web/` (plain JS, CSP self).

## Rules
- Tests: `gofmt -l .` empty, `go vet ./...`, `go test ./...`, `node --check cmd/netsleuth/web/app.js`.
  CI also runs a real snmpd with an SNMPv3 user (`scripts/snmpd-smoke.sh`) and a Docker smoke.
- Release: push branch `release/vX.Y.Z` -> GitHub release + `ghcr.io/xxdasgogxx/netsleuth:X.Y.Z` and `latest`.
- Never add SNMP SET, a write API, or secrets in the config file or state.
