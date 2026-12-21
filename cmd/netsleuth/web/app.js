'use strict';
// NetSleuth web UI: plain JavaScript, no libraries. Every value from the
// server goes through esc() before it touches the page.

const $main = document.getElementById('main');
const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const enc = encodeURIComponent;

async function api(path) {
  const r = await fetch(path, { cache: 'no-store' });
  if (!r.ok) throw new Error(path + ': HTTP ' + r.status);
  return r.json();
}

function ago(t) {
  if (!t || t.startsWith('0001')) return 'never';
  const s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
  if (s < 90) return 'just now';
  if (s < 5400) return Math.round(s / 60) + ' min ago';
  if (s < 172800) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' days ago';
}
function dur(secs) {
  if (!secs) return '—';
  if (secs >= 172800) return Math.floor(secs / 86400) + ' days';
  if (secs >= 7200) return Math.floor(secs / 3600) + ' h';
  if (secs >= 120) return Math.floor(secs / 60) + ' min';
  return secs + ' s';
}
function when(t) {
  const d = new Date(t);
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ' ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}
function speed(m) {
  if (!m) return '';
  return m >= 1000 ? (m / 1000) + 'G' : m + 'M';
}
const pill = (text, cls) => `<span class="pill ${esc(cls || '')}">${esc(text)}</span>`;
const nodeLink = (n) => `<a class="mono" href="#/node/${enc(n.mac)}">${esc(n.mac)}</a>`;
const devLink = (id) => `<a href="#/device/${enc(id)}">${esc(id)}</a>`;
function vendorOf(n) {
  if (n.randomized) return '<span class="muted">private address</span>';
  const v = esc(n.vendor || '') || '<span class="muted">unknown</span>';
  return n.kind && !n.label ? v + `<div class="small muted">probably ${esc(n.kind)}</div>` : v;
}
function whereOf(n) {
  let s = devLink(n.location.device) + ' ' + esc(n.location.port);
  if (n.location.shared) s += ' ' + pill(n.port_nodes + ' on port');
  if (n.uplink_only) s += ' ' + pill('seen on uplink');
  const evidence = {single_edge: 'single edge observation', downstream: 'downstream / shared', ambiguous: 'ambiguous: ' + n.candidate_locations + ' possible locations', arp_only: 'ARP only; port unverified', unknown_port: 'port unknown'};
  if (evidence[n.location_evidence]) s += ' ' + pill(evidence[n.location_evidence]);
  return s;
}
function eventRow(e) {
  return `<div class="ev"><time>${esc(when(e.time))}</time>${pill(e.severity, e.severity)}<span>${esc(e.summary)}</span></div>`;
}

// ---------- views ----------

async function overview() {
  const s = await api('/api/summary');
  document.title = 'NetSleuth · ' + s.name;
  let html = `<h1>${esc(s.name)}</h1><p class="lead">Last discovery ${esc(ago(s.last_run))}` +
    (s.last_run_seconds ? ` (${s.last_run_seconds.toFixed(1)} s)` : '') + `, every ${esc(s.interval)}.` +
    ((s.alerts || []).length ? ` Alerts by ${esc(s.alerts.join(', '))}.` : ' Alerts off.') + `</p>`;
  if (!s.devices) {
    html += `<div class="banner">The first discovery is running. This page fills in when it is done.</div>`;
  }
  if (s.run_error) html += `<div class="banner warn">${esc(s.run_error)}</div>`;
  html += `<div class="cards">
    <a class="card" href="#/devices"><div class="n">${s.devices_up}/${s.devices}</div><div class="l">network devices answering</div></a>
    <a class="card" href="#/nodes"><div class="n">${s.nodes_now}</div><div class="l">end devices connected now (${s.nodes} known)</div></a>
    <a class="card" href="#/nodes?q=&new=1"><div class="n">${s.nodes_new_24h}</div><div class="l">new in the last 24 h</div></a>
    <a class="card" href="#/reports"><div class="n">${s.ports_up}/${s.ports_total}</div><div class="l">switch ports in use</div></a>
    <a class="card" href="#/events"><div class="n">${s.warnings_24h}</div><div class="l">warnings in the last 24 h</div></a>
  </div>`;
  html += `<h2>Find a device</h2><form class="search" id="qform"><input type="search" id="q" placeholder="MAC, IP, name, maker, port… e.g. 192.168.2.50 or apple" autocomplete="off"></form>`;
  html += `<div class="split"><div><h2>Network devices</h2><div class="panel"><table><tr><th>Device</th><th>Model</th><th>Ports</th><th>Nodes</th><th>State</th></tr>`;
  for (const d of s.device_list) {
    const st = !d.reachable ? pill('not answering', 'bad') : d.problems && d.problems.length ? pill(d.problems.length + ' problem(s)', 'warn') : pill('ok', 'ok');
    html += `<tr class="click" data-href="#/device/${enc(d.id)}"><td>${esc(d.id)}<div class="small muted">${esc(d.address)}</div></td><td>${esc(d.vendor)} ${esc(d.model)}<div class="small muted">${esc(d.software)}</div></td><td>${d.ports_up}/${d.ports}</td><td>${d.nodes}</td><td>${st}</td></tr>`;
  }
  html += `</table></div>`;
  if (s.problems.length) {
    html += `<h2>Problems reading devices</h2><div class="panel">` + s.problems.map((p) => `<div class="ev"><span>${esc(p)}</span></div>`).join('') + `</div>`;
  }
  if (s.skipped && s.skipped.length) {
    html += `<h2>Seen but not polled</h2><div class="panel"><table><tr><th>Neighbour</th><th>Seen on</th><th>Why</th></tr>` +
      s.skipped.map((k) => `<tr><td>${esc(k.name)}<div class="small muted">${esc(k.address)}</div></td><td>${esc(k.seen_on)}</td><td class="muted">${esc(k.why)}</td></tr>`).join('') + `</table></div>`;
  }
  html += `</div><div><h2>Latest events</h2><div class="panel">` + (s.recent.length ? s.recent.map(eventRow).join('') : '<div class="ev muted">Nothing yet.</div>') + `</div></div></div>`;
  $main.innerHTML = html;
  document.getElementById('qform').addEventListener('submit', (ev) => { ev.preventDefault(); location.hash = '#/nodes?q=' + enc(document.getElementById('q').value); });
}

async function nodes(params) {
  const q = params.get('q') || '';
  const all = params.get('all') === '1';
  const onlyNew = params.get('new') === '1';
  const r = await api('/api/nodes?q=' + enc(q) + (all || onlyNew ? '&all=1' : ''));
  let list = r.nodes;
  if (onlyNew) list = list.filter((n) => Date.now() - new Date(n.first_seen).getTime() < 86400000);
  let html = `<h1>Find a device</h1><p class="lead">Every end device by MAC address: where it plugs in, its address and name, and since when.</p>
  <form class="search" id="qform"><input type="search" id="q" value="${esc(q)}" placeholder="MAC, IP, name, maker, port, vlan 8…" autocomplete="off">
  <label><input type="checkbox" id="all" ${all ? 'checked' : ''}> include devices not connected now</label>
  <a href="/api/export/nodes.csv" class="pill">CSV</a></form>`;
  html += `<p class="muted small">${list.length} shown${r.total > list.length ? ' of ' + r.total : ''}${onlyNew ? ' (new in the last 24 h)' : ''}</p>`;
  html += `<div class="panel"><table><tr><th>MAC</th><th>IP</th><th>Name</th><th>Maker</th><th>Where</th><th>VLAN</th><th>First seen</th><th>Last seen</th></tr>`;
  for (const n of list) {
    html += `<tr class="click" data-href="#/node/${enc(n.mac)}"><td class="mono">${esc(n.mac)}</td><td class="mono">${esc(n.ip)}</td><td>${esc(n.name)}</td><td>${vendorOf(n)}</td><td>${whereOf(n)}</td><td>${n.location.vlan || ''}</td><td class="small">${esc(ago(n.first_seen))}</td><td class="small">${esc(ago(n.last_seen))}</td></tr>`;
  }
  html += `</table></div>`;
  $main.innerHTML = html;
  const go = () => { location.hash = '#/nodes?q=' + enc(document.getElementById('q').value) + (document.getElementById('all').checked ? '&all=1' : ''); };
  document.getElementById('qform').addEventListener('submit', (e) => { e.preventDefault(); go(); });
  document.getElementById('all').addEventListener('change', go);
  const inp = document.getElementById('q');
  inp.focus();
  inp.setSelectionRange(inp.value.length, inp.value.length);
}

async function node(mac) {
  const r = await api('/api/node?mac=' + enc(mac));
  const n = r.node;
  let html = `<p><a href="#/nodes">← Find</a></p><h1>${esc(n.name || n.mac)}</h1>`;
  html += `<p class="lead">${r.current ? 'Connected now' : 'Not connected now; last seen ' + esc(ago(n.last_seen))}.</p>`;
  html += `<div class="split"><div class="panel"><dl class="kv">
    <dt>MAC</dt><dd class="mono">${esc(n.mac)}</dd>
    <dt>Maker</dt><dd>${vendorOf(n)}${n.randomized ? ' <span class="small muted">(phones and laptops make up a private address per network, so the maker is hidden)</span>' : ''}</dd>
    <dt>IP address</dt><dd class="mono">${esc(n.ip || '—')}${n.other_ips && n.other_ips.length ? ' <span class="muted">also ' + esc(n.other_ips.join(', ')) + '</span>' : ''}</dd>
    <dt>Name</dt><dd>${esc(n.name || '—')}${n.label ? ' ' + pill('your label') : ''}</dd>
    <dt>Plugged into</dt><dd>${whereOf(n)}${n.location.vlan ? ' · VLAN ' + n.location.vlan : ''}${r.via ? '<div class="small muted">through ' + esc(r.via) + '</div>' : ''}</dd>
    ${n.is_device ? `<dt>Is</dt><dd>the network device ${esc(n.is_device)}</dd>` : ''}
    <dt>First seen</dt><dd>${esc(when(n.first_seen))}</dd>
    <dt>Last seen</dt><dd>${esc(when(n.last_seen))}</dd>
    <dt>Moves</dt><dd>${n.moves} port change(s), ${n.ip_changes} address change(s)</dd>
  </dl></div><div>`;
  if (r.port) {
    const p = r.port;
    html += `<div class="panel"><dl class="kv"><dt>Port</dt><dd>${esc(p.name)} ${pill(p.oper, p.oper === 'up' ? 'up' : 'down')}</dd>
      ${p.alias ? `<dt>Description</dt><dd>${esc(p.alias)}</dd>` : ''}<dt>Speed</dt><dd>${esc(speed(p.speed_mbps))}</dd>
      <dt>Errors</dt><dd>${p.in_errors + p.out_errors} in total</dd></dl></div>`;
  }
  if (r.same_port && r.same_port.length) {
    html += `<h2>Also on this port</h2><div class="panel"><table>` + r.same_port.map((o) => `<tr class="click" data-href="#/node/${enc(o.mac)}"><td class="mono">${esc(o.mac)}</td><td class="mono">${esc(o.ip)}</td><td>${esc(o.name)}</td><td>${vendorOf(o)}</td></tr>`).join('') + `</table></div>`;
  }
  html += `</div></div><h2>History</h2><div class="panel"><ul class="hist">`;
  for (const h of (n.history || []).slice().reverse()) {
    const what = h.what === 'ip' ? 'address changed' : h.what;
    html += `<li><span class="muted small">${esc(when(h.time))}</span> · ${esc(what)}${h.from ? ': ' + esc(h.from) + ' → ' : h.to ? ': ' : ''}${esc(h.to || '')}</li>`;
  }
  html += `</ul></div>`;
  $main.innerHTML = html;
}

async function devices() {
  const list = await api('/api/devices');
  let html = `<h1>Network devices</h1><p class="lead">Switches, routers and firewalls that answer SNMP. <a href="/api/export/inventory.csv">Inventory CSV</a></p><div class="panel"><table>
    <tr><th>Device</th><th>Model</th><th>Software</th><th>Serial</th><th>Uptime</th><th>Ports up</th><th>Nodes</th><th>Neighbours</th><th>State</th></tr>`;
  for (const d of list) {
    const st = !d.reachable ? pill('not answering', 'bad') : d.problems && d.problems.length ? pill(d.problems.length + ' problem(s)', 'warn') : pill('ok', 'ok');
    html += `<tr class="click" data-href="#/device/${enc(d.id)}"><td>${esc(d.id)}<div class="small muted">${esc(d.address)}</div></td><td>${esc(d.vendor)} ${esc(d.model)}</td><td>${esc(d.software)}</td><td class="mono">${esc(d.serial)}</td><td>${esc(dur(d.uptime_secs))}</td><td>${d.ports_up}/${d.ports}</td><td>${d.nodes}</td><td>${d.neighbors}</td><td>${st}</td></tr>`;
  }
  $main.innerHTML = html + `</table></div>`;
}

async function device(id, params) {
  const r = await api('/api/device?id=' + enc(id));
  const d = r.device;
  const filter = params.get('show') || 'physical';
  let html = `<p><a href="#/devices">← Devices</a></p><h1>${esc(d.id)}</h1><p class="lead">${esc(d.vendor)} ${esc(d.model)} · ${esc(d.address)} · ${d.reachable ? 'up ' + esc(dur(d.uptime_secs)) : 'not answering'}</p>`;
  html += `<div class="split"><div class="panel"><dl class="kv">
    <dt>Software</dt><dd>${esc(d.software || '—')}</dd><dt>Serial</dt><dd class="mono">${esc(d.serial || '—')}</dd>
    <dt>Location</dt><dd>${esc(d.location || '—')}</dd><dt>Contact</dt><dd>${esc(d.contact || '—')}</dd>
    <dt>Read</dt><dd>${esc(ago(d.collected))} in ${(d.seconds || 0).toFixed(1)} s with “${esc(d.credential)}”</dd>
    <dt>Tables</dt><dd>${(d.fdb || []).length} MAC entries, ${(d.arp || []).length} ARP entries, ${(d.vlans || []).length} VLANs</dd>
    <dt>Description</dt><dd class="small muted">${esc(d.descr)}</dd></dl></div><div>`;
  if (d.problems && d.problems.length) html += `<div class="banner warn">${d.problems.map(esc).join('<br>')}</div>`;
  if (d.modules && d.modules.length) {
    html += `<div class="panel"><table><tr><th>Part</th><th>Model</th><th>Serial</th></tr>` + d.modules.map((m) => `<tr><td>${esc(m.class)}<div class="small muted">${esc(m.descr)}</div></td><td>${esc(m.model)}</td><td class="mono">${esc(m.serial)}</td></tr>`).join('') + `</table></div>`;
  }
  html += `</div></div>`;
  html += `<h2>Ports</h2><div class="tabs">` + [['physical', 'Physical'], ['used', 'With devices'], ['down', 'Down'], ['all', 'All interfaces']]
    .map(([k, l]) => `<a href="#/device/${enc(d.id)}?show=${k}" class="${k === filter ? 'on' : ''}">${l}</a>`).join('') + `</div>`;
  html += `<div class="panel"><table><tr><th>Port</th><th>Description</th><th>State</th><th>Speed</th><th>VLAN</th><th>Connected</th><th>Errors</th></tr>`;
  for (const p of r.ports) {
    if (filter === 'physical' && !p.physical) continue;
    if (filter === 'used' && !p.node_count && !p.neighbor) continue;
    if (filter === 'down' && (!p.physical || p.oper === 'up')) continue;
    let conn = '';
    if (p.neighbor) conn = '<b>' + esc(p.neighbor) + '</b>';
    if (p.node_count) {
      const q = enc(d.id + ' ' + p.name);
      conn += (conn ? '<br>' : '') + `<a href="#/nodes?q=${q}">${p.node_count} device${p.node_count > 1 ? 's' : ''}</a>: ` + p.nodes.map(esc).join(', ') + (p.node_count > p.nodes.length ? '…' : '');
    }
    const errs = p.in_errors + p.out_errors;
    const st = p.admin === 'down' ? pill('disabled') : pill(p.oper + (p.since_secs && p.oper !== 'up' ? ' ' + dur(p.since_secs) : ''), p.oper === 'up' ? 'up' : 'down');
    html += `<tr><td class="mono">${esc(p.name)}</td><td>${esc(p.alias)}</td><td>${st}${p.trunk ? ' ' + pill('trunk') : ''}</td><td>${esc(speed(p.speed_mbps))}</td><td>${p.vlan || ''}</td><td>${conn}</td><td>${errs ? (p.new_errors ? pill('+' + p.new_errors, 'warn') + ' ' : '') + errs : ''}</td></tr>`;
  }
  html += `</table></div>`;
  if (r.events && r.events.length) html += `<h2>Events</h2><div class="panel">${r.events.map(eventRow).join('')}</div>`;
  $main.innerHTML = html;
}

async function events(params) {
  const kind = params.get('kind') || '';
  const list = await api('/api/events?limit=500' + (kind ? '&kind=' + enc(kind) : ''));
  const tabs = [['', 'All'], ['warning', 'Warnings'], ['new_node', 'New devices'], ['node_moved', 'Moves'], ['node_ip', 'Address changes'], ['device_rebooted', 'Reboots']];
  let html = `<h1>Events</h1><div class="tabs">` + tabs.map(([k, l]) => `<a href="#/events?kind=${enc(k)}" class="${k === kind ? 'on' : ''}">${l}</a>`).join('') + `</div>`;
  html += `<div class="panel">` + (list.length ? list.map(eventRow).join('') : '<div class="ev muted">Nothing here.</div>') + `</div>`;
  $main.innerHTML = html;
}

async function reports(params) {
  const r = await api('/api/reports');
  const tab = params.get('t') || 'free';
  const tabs = [['free', 'Free ports (' + r.free_ports.length + ')'], ['errors', 'Port errors (' + r.error_ports.length + ')'],
    ['shared', 'Shared ports (' + r.shared_ports.length + ')'], ['ip', 'IP conflicts (' + r.ip_conflicts.length + ')'],
    ['stale', 'Not seen for a week (' + r.stale.length + ')'], ['inv', 'Inventory']];
  let html = `<h1>Reports</h1><p class="lead">${r.ports_up} of ${r.ports_total} switch ports in use. ${r.randomized} devices use a private (randomized) address; ${r.unknown_vendor} have a maker the IEEE list does not know.</p>`;
  html += `<div class="tabs">` + tabs.map(([k, l]) => `<a href="#/reports?t=${k}" class="${k === tab ? 'on' : ''}">${esc(l)}</a>`).join('') + `</div><div class="panel"><table>`;
  const portRows = (rows, extra) => `<tr><th>Device</th><th>Port</th><th>Description</th><th>VLAN</th><th>Speed</th><th>${extra}</th></tr>` +
    rows.map((p) => `<tr><td>${devLink(p.device)}</td><td class="mono">${esc(p.port)}</td><td>${esc(p.alias)}</td><td>${p.vlan || ''}</td><td>${esc(speed(p.speed_mbps))}</td><td>${esc(p.detail)}</td></tr>`).join('');
  if (tab === 'free') html += portRows(r.free_ports, 'Down for');
  if (tab === 'errors') html += portRows(r.error_ports, 'Errors');
  if (tab === 'shared') html += portRows(r.shared_ports, 'Behind it');
  if (tab === 'ip') html += `<tr><th>IP</th><th>MAC addresses answering it</th></tr>` + r.ip_conflicts.map((c) => `<tr><td class="mono">${esc(c.ip)}</td><td>${c.macs.map((m) => `<a class="mono" href="#/node/${enc(m)}">${esc(m)}</a>`).join(', ')}</td></tr>`).join('');
  if (tab === 'stale') html += `<tr><th>MAC</th><th>Name</th><th>Maker</th><th>Last place</th><th>Last seen</th></tr>` + r.stale.map((n) => `<tr class="click" data-href="#/node/${enc(n.mac)}"><td class="mono">${esc(n.mac)}</td><td>${esc(n.name)}</td><td>${vendorOf(n)}</td><td>${esc(n.location.device)} ${esc(n.location.port)}</td><td>${esc(ago(n.last_seen))}</td></tr>`).join('');
  if (tab === 'inv') html += `<tr><th>Device</th><th>Part</th><th>Model</th><th>Serial</th><th>Software</th></tr>` + r.inventory.map((i) => `<tr><td>${devLink(i.device)}</td><td>${esc(i.class)}<div class="small muted">${esc(i.descr)}</div></td><td>${esc(i.model)}</td><td class="mono">${esc(i.serial)}</td><td>${esc(i.software)}</td></tr>`).join('');
  html += `</table></div>`;
  $main.innerHTML = html;
}

// ---------- map ----------

async function map() {
  const m = await api('/api/map');
  if (!m.nodes.length) { $main.innerHTML = '<h1>Map</h1><p class="muted">Nothing discovered yet.</p>'; return; }
  const byId = new Map(m.nodes.map((n) => [n.id, n]));
  const adj = new Map();
  for (const l of m.links) {
    if (!adj.has(l.a)) adj.set(l.a, []);
    if (!adj.has(l.b)) adj.set(l.b, []);
    adj.get(l.a).push(l.b);
    adj.get(l.b).push(l.a);
  }
  // Root: the polled device with the most links; then breadth first.
  const devs = m.nodes.filter((n) => n.kind === 'device');
  devs.sort((a, b) => (adj.get(b.id) || []).length - (adj.get(a.id) || []).length);
  const level = new Map();
  const order = [];
  const queue = [];
  for (const start of devs.concat(m.nodes)) {
    if (level.has(start.id)) continue;
    level.set(start.id, 0);
    queue.push(start.id);
    while (queue.length) {
      const id = queue.shift();
      order.push(id);
      for (const nb of adj.get(id) || []) {
        if (!level.has(nb)) { level.set(nb, level.get(id) + 1); queue.push(nb); }
      }
    }
  }
  const rows = [];
  for (const id of order) {
    const lv = level.get(id);
    (rows[lv] = rows[lv] || []).push(id);
  }
  const W = 176, H = 46, GX = 24, GY = 78;
  const width = Math.max(...rows.map((r) => r.length)) * (W + GX) + GX;
  const pos = new Map();
  rows.forEach((r, i) => {
    const off = (width - r.length * (W + GX) + GX) / 2;
    r.forEach((id, j) => pos.set(id, { x: off + j * (W + GX), y: 20 + i * (H + GY) }));
  });
  const height = rows.length * (H + GY) + 10;
  let svg = `<svg class="map" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" xmlns="http://www.w3.org/2000/svg">`;
  // Spread each box's lines along its bottom edge so port labels do not pile up.
  const kids = new Map();
  for (const l of m.links) {
    const a = pos.get(l.a), b = pos.get(l.b);
    if (!a || !b) continue;
    const top = a.y <= b.y ? l.a : l.b;
    if (!kids.has(top)) kids.set(top, []);
    kids.get(top).push(l);
  }
  for (const [top, list] of kids) {
    const t = pos.get(top);
    list.sort((x, y) => pos.get(x.a === top ? x.b : x.a).x - pos.get(y.a === top ? y.b : y.a).x);
    list.forEach((l, i) => {
      const childId = l.a === top ? l.b : l.a;
      const c = pos.get(childId);
      const x1 = t.x + (W * (i + 1)) / (list.length + 1), y1 = t.y + H;
      const x2 = c.x + W / 2, y2 = c.y;
      svg += `<line class="edge ${l.polled ? 'polled' : ''}" x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"/>`;
      const topPort = l.a === top ? l.a_port : l.b_port;
      const childPort = l.a === top ? l.b_port : l.a_port;
      let lab = topPort || '';
      if (childPort) lab += (lab ? ' ↔ ' : '') + childPort;
      if (l.speed_mbps) lab += ' · ' + speed(l.speed_mbps);
      if (lab) svg += `<text class="port" x="${c.x + 4}" y="${c.y - 6}">${esc(lab)}</text>`;
    });
  }
  for (const [id, p] of pos) {
    const n = byId.get(id);
    if (!n) continue;
    const href = n.kind === 'device' ? '#/device/' + enc(n.id) : n.kind === 'group' ? '#/nodes?q=' + enc(n.detail) : '';
    const label = n.label.length > 24 ? n.label.slice(0, 23) + '…' : n.label;
    const detail = (n.detail || '').length > 30 ? n.detail.slice(0, 29) + '…' : (n.detail || '');
    svg += `<g class="box ${esc(n.kind)} ${n.down ? 'down' : ''}" data-href="${esc(href)}"><rect x="${p.x}" y="${p.y}" width="${W}" height="${H}"/>` +
      `<text x="${p.x + 10}" y="${p.y + 19}">${esc(label)}</text><text class="detail" x="${p.x + 10}" y="${p.y + 35}">${esc(detail)}</text></g>`;
  }
  svg += '</svg>';
  $main.innerHTML = `<h1>Map</h1><p class="lead">From the switches' own CDP and LLDP neighbour tables. Solid boxes answer SNMP; dashed ones are neighbours they report (access points, phones); grey boxes are the end devices on a port.</p><div class="mapwrap">${svg}</div>`;
}

// ---------- router ----------

const routes = [
  [/^#\/?$/, overview, 'overview'],
  [/^#\/nodes$/, nodes, 'nodes'],
  [/^#\/node\/(.+)$/, node, 'nodes'],
  [/^#\/devices$/, devices, 'devices'],
  [/^#\/device\/(.+)$/, device, 'devices'],
  [/^#\/map$/, map, 'map'],
  [/^#\/events$/, events, 'events'],
  [/^#\/reports$/, reports, 'reports'],
];

async function route() {
  const [path, qs] = (location.hash || '#/').split('?');
  const params = new URLSearchParams(qs || '');
  for (const [re, fn, tab] of routes) {
    const m = path.match(re);
    if (!m) continue;
    for (const a of document.querySelectorAll('#nav a')) a.classList.toggle('on', a.dataset.v === tab);
    try {
      if (m[1] !== undefined) await fn(decodeURIComponent(m[1]), params);
      else await fn(params);
    } catch (e) {
      $main.innerHTML = `<div class="banner warn">${esc(e.message)}</div>`;
    }
    return;
  }
  location.hash = '#/';
}

document.addEventListener('click', (e) => {
  if (e.target.closest('a')) return;
  const row = e.target.closest('[data-href]');
  if (row && row.dataset.href) location.hash = row.dataset.href;
});
window.addEventListener('hashchange', route);

async function header() {
  try {
    const a = await api('/api/about');
    document.getElementById('ver').textContent = 'NetSleuth ' + a.version + (a.revision ? ' (' + a.revision + ')' : '');
    const s = await api('/api/summary');
    document.getElementById('runstate').textContent = s.running ? 'discovering…' : 'checked ' + ago(s.last_run);
  } catch (e) { /* the page itself shows errors */ }
}
header();
setInterval(header, 30000);
route();
