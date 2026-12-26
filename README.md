# NetSleuth

**Where is that device plugged in, what is new on my network, and what changed?**

NetSleuth discovers your network the way [NeDi](https://www.nedi.ch) does. It starts at one switch and follows the switches' own CDP and LLDP neighbour tables to the rest. For each network device it keeps an inventory: model, serial, software and every port. It tracks every end device by MAC address to the exact switch port, VLAN, IP address and name, and keeps a history of what was new, what moved and what went down.

It has no SNMP code of its own. It runs the standard **net-snmp** tools (`snmpbulkwalk`, `snmpget`) **read-only**, reads the IEEE maker list Debian ships, and asks your DNS server (a Pi-hole works well) for names. One container, one JSON file of state, no database.

![Overview](docs/screenshots/overview.png)

## What you get

- **Find:** type a MAC (any format: `3c7c.3f00.0002`, `3C-7C-…`), an IP, a name, a maker or `core Te4/0/47` to see where it is plugged in, since when, and what else is on that port.
- **Devices:** model, serial, software, uptime, every port with its state, speed, VLAN, description, the neighbour on it and the devices behind it.
- **Map:** the topology from CDP and LLDP. Access points and other neighbours that do not answer SNMP are shown too, with their clients hanging off them.
- **History per device:** first seen, last seen, port moves, address changes.
- **Events:** new devices on the network, devices that moved, a switch or router that rebooted or stopped answering, an important port going down, new port errors (on a link inside a device, such as a Cisco firewall's `Internal-Data0/0`, only when they continue for 3 checks in a row), a neighbour lost, a software change.
- **Reports:** free ports (down 30+ days), ports with new errors, shared ports (an unmanaged switch or AP behind them), IP conflicts, devices not seen for a week, and an inventory of parts with serials. Nodes and inventory export as CSV.
- **Alerts (opt-in):** email, [ntfy](https://ntfy.sh) or a webhook. The same message is not repeated within 6 hours, there are at most 6 messages an hour, and you also get "recovered" messages.
- **Private MACs recognised:** phones and laptops use a made-up address per network. NetSleuth marks these instead of reporting an "unknown maker".

| Find | Device | Map |
|---|---|---|
| ![Find](docs/screenshots/find.png) | ![Device](docs/screenshots/device.png) | ![Map](docs/screenshots/map.png) |

Screenshots are from `netsleuth demo`, a made-up network.

## Try it

```sh
docker run --rm -p 8788:8788 ghcr.io/xxdasgogxx/netsleuth demo -listen 0.0.0.0:8788
# open http://localhost:8788
```

## Run it on your network

1. Give NetSleuth a **read-only SNMP user** on your switches and routers. For Cisco, see [docs/CISCO.md](docs/CISCO.md). Any device with SNMP v2c or v3 works; CDP/LLDP neighbour tables and the bridge MIB are what make discovery and port tracking work.
2. Write `netsleuth.json`. A starting point is [examples/netsleuth.json](examples/netsleuth.json), and the fields are listed below. **Secrets are never in the file**: each credential names the environment variables that hold its passwords.
3. Run the container:

```yaml
services:
  netsleuth:
    image: ghcr.io/xxdasgogxx/netsleuth:0.1.0
    container_name: netsleuth
    restart: unless-stopped
    ports: ["8788:8788"]
    environment:
      NETSLEUTH_SNMP_AUTH: ${NETSLEUTH_SNMP_AUTH}
      NETSLEUTH_SNMP_PRIV: ${NETSLEUTH_SNMP_PRIV}
    volumes:
      - ./netsleuth.json:/etc/netsleuth/netsleuth.json:ro
      - ./data:/var/lib/netsleuth
```

The config can also be given inline as the environment variable `NETSLEUTH_CONFIG_JSON` (the JSON itself), which suits a container with a read-only filesystem.

Check a credential before the first run: `docker compose run --rm netsleuth snmp-test 192.168.1.1`.

### Configuration

| Field | Meaning |
|---|---|
| `seeds` | Addresses to start from (your core switch). `IP` or `IP:port`. |
| `discover_ranges` | CIDRs a neighbour's management address must be in to be polled. Neighbours outside are listed under "Seen but not polled". |
| `credentials` | Tried in order; the one that works is remembered per device. `version` `2c` (`community_env`) or `3` (`user`, `auth_proto`, `auth_pass_env`, `priv_proto`, `priv_pass_env`). `"optional": true` skips a credential while its variables are unset (for a device you add later) instead of refusing to start. |
| `interval` | How often to discover (default `5m`, at least `1m`). |
| `dns_server` | Where to look up names (`192.168.1.2:53`). Empty uses the system resolver; `off` disables lookups. |
| `labels` | Your own names for MAC addresses: `{"00:11:22:33:44:55": "Living room TV"}`. |
| `alerts` | `email_to` + `smtp` (+ `smtp_tls_name`, `smtp_user_env`, `smtp_password_env`), `ntfy` (+ `ntfy_token_env`), `webhook`, `new_nodes` (also alert when an unknown device joins), `max_per_hour`. |
| `exclude` | Addresses or names never to poll. |
| `listen`, `state_dir`, `name`, `snmp_timeout`, `max_devices` | The obvious. |

## Command line

```
netsleuth serve        discover every interval and serve the web UI
netsleuth discover     run one discovery now and print what changed
netsleuth find TEXT    where is a MAC, IP, name or vendor plugged in
netsleuth snmp-test IP try every credential against one device
netsleuth alert-test   send one test alert
netsleuth demo         serve a made-up network
```

## How it works

Each run, for every device:

- **Identity:** `sysName`, `sysDescr`, `sysObjectID` and uptime from the system group.
- **Hardware:** chassis, stack members, modules and serials from ENTITY-MIB.
- **Ports:** IF-MIB and ifXTable (name, description, speed, state, counters), plus the Cisco VLAN and trunk tables or Q-BRIDGE PVIDs.
- **ARP table:** the IP-MIB `ipNetToMedia` table, or `ipNetToPhysical` on newer agents.
- **MAC address table:** BRIDGE-MIB, read per VLAN on Cisco through the `vlan-N` SNMPv3 context (or `community@N`), or Q-BRIDGE elsewhere.
- **Neighbours:** CDP cache and LLDP remote tables, including LLDP management addresses.

A MAC’s preferred location is the port where it is learned that is not a link to another polled device. A single edge observation is evidence of a port, not proof of direct physical attachment. Shared/downstream, uplink-only, ARP-only, unknown-port and ambiguous observations are marked separately. Multiple qualifying device/port/VLAN observations are counted and the existing fewest-MAC heuristic chooses a deterministic preferred location; ambiguous observations do not generate definitive move alerts.

Everything is read-only, and the web UI and API accept only GET. SNMP secrets go to net-snmp in a private `snmp.conf` (mode 0600) in a fresh temporary directory, never on a command line where `ps` could show them.

## Licence

MIT. Inspired by NeDi; no code from it.
