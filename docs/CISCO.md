# Cisco: a read-only SNMPv3 user for NetSleuth

Paste these in configuration mode (`conf t`). They give NetSleuth read-only access, from one address only, encrypted. Replace `192.0.2.10` with the address NetSleuth runs on, and the two passwords with your own (at least 8 characters, no spaces).

```
ip access-list standard NETSLEUTH-HOSTS
 permit 192.0.2.10
snmp-server view NETSLEUTH-VIEW iso included
snmp-server group NETSLEUTH v3 priv read NETSLEUTH-VIEW access NETSLEUTH-HOSTS
snmp-server group NETSLEUTH v3 priv context vlan- match prefix read NETSLEUTH-VIEW access NETSLEUTH-HOSTS
snmp-server user netsleuth NETSLEUTH v3 auth sha AUTH-PASSWORD priv aes 128 PRIV-PASSWORD access NETSLEUTH-HOSTS
```

What each line does:

- **The access list:** only NetSleuth's address may ask.
- **The view:** NetSleuth may read every table. There is no write view: SNMP writes are impossible with this group.
- **The first group line:** the normal tables.
- **The second group line:** the MAC address table. On Catalyst switches each VLAN has its own bridge table, reached through the SNMP context `vlan-<id>`. Without this line NetSleuth sees ports, neighbours and ARP, but cannot place devices on ports.
- **The user line:** SHA authentication with AES-128 encryption. The user line does not show up in `show running-config`; `show snmp user` lists it.

The matching NetSleuth credential:

```json
{"name": "cisco-v3", "version": "3", "user": "netsleuth",
 "auth_proto": "SHA", "auth_pass_env": "NETSLEUTH_SNMP_AUTH",
 "priv_proto": "AES", "priv_pass_env": "NETSLEUTH_SNMP_PRIV"}
```

Test it from NetSleuth: `netsleuth snmp-test <switch address>`.

To remove it again:

```
no snmp-server user netsleuth NETSLEUTH v3
no snmp-server group NETSLEUTH v3 priv context vlan- match prefix
no snmp-server group NETSLEUTH v3 priv
no snmp-server view NETSLEUTH-VIEW iso included
no ip access-list standard NETSLEUTH-HOSTS
```

## Firepower (FTD managed by FDM)

FDM sets SNMP up through its own API or GUI (Device → System Settings → SNMP), not through the CLI, and only on a data interface. Firepower appliances send no CDP, so add the firewall as a seed if you want it in the inventory.
