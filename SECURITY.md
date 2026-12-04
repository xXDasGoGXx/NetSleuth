# Security

- **Read-only by design.** NetSleuth only reads SNMP (`snmpget`, `snmpbulkwalk`). It never sends an SNMP SET, and its web UI and API only answer GET/HEAD.
- **Secrets.** The config file holds no secrets; it names environment variables. Each SNMP request gets a private `snmp.conf` (mode 0600) in a fresh temporary directory that is removed afterwards, so community strings and v3 passphrases never appear on a command line. The state file stores only a credential's *name*.
- **Web UI.** No login: bind it to a LAN address and keep it off the internet, or put it behind your reverse proxy's authentication. Strict Content-Security-Policy, no inline script, every server value HTML-escaped; CSV exports neutralise spreadsheet formulas.
- **Container.** Runs as an unprivileged user (uid 10001), needs no capabilities and no host network.
- **Alerts** go only to destinations you configure, and contain only event summaries.

Report problems through a GitHub issue (or privately to the owner for anything sensitive).
