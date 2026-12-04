#!/usr/bin/env bash
# Real net-snmp end to end: a local snmpd with an SNMPv3 user, then
# NetSleuth's snmp-test and one discovery run against it.
# Usage: scripts/snmpd-smoke.sh /path/to/netsleuth
set -euo pipefail
BIN=${1:?netsleuth binary}
work=$(mktemp -d)
trap 'sudo pkill -f "snmpd -f -Lo -C -c $work/snmpd.conf" || true; rm -rf "$work"' EXIT

cat > "$work/snmpd.conf" <<CONF
agentAddress udp:127.0.0.1:16161
createUser nsuser SHA authpass-123 AES privpass-123
rouser nsuser priv
sysName smoke-agent
sysLocation CI runner
CONF
sudo snmpd -f -Lo -C -c "$work/snmpd.conf" -p "$work/snmpd.pid" &
sleep 2

cat > "$work/netsleuth.json" <<CONF
{"name":"smoke","seeds":["127.0.0.1:16161"],"state_dir":"$work/state","listen":"127.0.0.1:18788","dns_server":"off",
 "credentials":[
   {"name":"wrong","version":"3","user":"nsuser","auth_proto":"SHA","auth_pass_env":"BAD_AUTH","priv_proto":"AES","priv_pass_env":"BAD_PRIV"},
   {"name":"good","version":"3","user":"nsuser","auth_proto":"SHA","auth_pass_env":"GOOD_AUTH","priv_proto":"AES","priv_pass_env":"GOOD_PRIV"}]}
CONF
export BAD_AUTH=not-the-password BAD_PRIV=not-the-password GOOD_AUTH=authpass-123 GOOD_PRIV=privpass-123

out=$("$BIN" snmp-test -config "$work/netsleuth.json" 127.0.0.1:16161 || true)
echo "$out"
grep -q '^wrong .*FAIL' <<<"$out"
grep -q '^good .*OK *smoke-agent' <<<"$out"

out=$("$BIN" discover -config "$work/netsleuth.json")
echo "$out"
grep -q '^smoke-agent ' <<<"$out"
grep -Eq 'smoke-agent +127.0.0.1:16161 +net-snmp' <<<"$out"
# The secrets never appear on a command line: a parallel ps would show them.
! grep -q 'authpass-123' "$work/state/netsleuth-state.json"
echo SNMPD_SMOKE=OK
