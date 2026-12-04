package main

import (
	"embed"
	"encoding/csv"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/inventory"
	"github.com/xXDasGoGXx/NetSleuth/internal/model"
	"github.com/xXDasGoGXx/NetSleuth/internal/store"
)

//go:embed web
var webFS embed.FS

// The web UI and API are read-only: every route is GET, nothing on the
// network is changed from here.
func (e *Engine) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /api/about", e.apiAbout)
	mux.HandleFunc("GET /api/summary", e.apiSummary)
	mux.HandleFunc("GET /api/devices", e.apiDevices)
	mux.HandleFunc("GET /api/device", e.apiDevice)
	mux.HandleFunc("GET /api/nodes", e.apiNodes)
	mux.HandleFunc("GET /api/node", e.apiNode)
	mux.HandleFunc("GET /api/events", e.apiEvents)
	mux.HandleFunc("GET /api/map", e.apiMap)
	mux.HandleFunc("GET /api/reports", e.apiReports)
	mux.HandleFunc("GET /api/export/nodes.csv", e.exportNodes)
	mux.HandleFunc("GET /api/export/inventory.csv", e.exportInventory)
	return secure(mux)
}

func secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "read-only", http.StatusMethodNotAllowed)
			return
		}
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Frame-Options", "DENY")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func (e *Engine) apiAbout(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"version": version, "revision": shortRev(), "name": e.cfg.Name, "oui_entries": e.oui.Len()})
}

type summary struct {
	Name        string        `json:"name"`
	Version     string        `json:"version"`
	LastRun     time.Time     `json:"last_run"`
	LastRunSecs float64       `json:"last_run_seconds"`
	Interval    string        `json:"interval"`
	Running     bool          `json:"running"`
	RunError    string        `json:"run_error,omitempty"`
	Devices     int           `json:"devices"`
	DevicesUp   int           `json:"devices_up"`
	Nodes       int           `json:"nodes"`
	NodesNow    int           `json:"nodes_now"`
	NodesNew24h int           `json:"nodes_new_24h"`
	PortsTotal  int           `json:"ports_total"`
	PortsUp     int           `json:"ports_up"`
	Warnings24h int           `json:"warnings_24h"`
	Problems    []string      `json:"problems"`
	Skipped     any           `json:"skipped"`
	Recent      []model.Event `json:"recent"`
	DeviceList  []deviceRow   `json:"device_list"`
	Alerts      []string      `json:"alerts"`
}

type deviceRow struct {
	ID        string    `json:"id"`
	Address   string    `json:"address"`
	Vendor    string    `json:"vendor"`
	Model     string    `json:"model"`
	Software  string    `json:"software"`
	Serial    string    `json:"serial"`
	Location  string    `json:"location"`
	Uptime    int64     `json:"uptime_secs"`
	Reachable bool      `json:"reachable"`
	Ports     int       `json:"ports"`
	PortsUp   int       `json:"ports_up"`
	Nodes     int       `json:"nodes"`
	Neighbors int       `json:"neighbors"`
	Problems  []string  `json:"problems,omitempty"`
	Collected time.Time `json:"collected"`
	Seconds   float64   `json:"seconds"`
}

func rowOf(d *model.Device, nodes int) deviceRow {
	r := deviceRow{ID: d.ID, Address: d.Address, Vendor: d.Vendor, Model: d.Model, Software: d.Software, Serial: d.Serial,
		Location: d.Location, Uptime: d.UptimeSecs, Reachable: d.Reachable, Nodes: nodes, Neighbors: len(d.Neighbors),
		Problems: d.Problems, Collected: d.Collected, Seconds: d.Seconds}
	for _, it := range d.Interfaces {
		if it.Physical {
			r.Ports++
			if it.Oper == "up" {
				r.PortsUp++
			}
		}
	}
	return r
}

func recentNodes(st *store.State) []*model.Node {
	var out []*model.Node
	for _, n := range st.SortedNodes() {
		if !st.LastRun.IsZero() && n.LastSeen.Equal(st.LastRun) {
			out = append(out, n)
		}
	}
	return out
}

func nodesPerDevice(st *store.State) map[string]int {
	m := map[string]int{}
	for _, n := range recentNodes(st) {
		if !n.UplinkOnly {
			m[n.Location.Device]++
		}
	}
	return m
}

func (e *Engine) apiSummary(w http.ResponseWriter, r *http.Request) {
	running, runErr := e.status()
	var s summary
	e.st.Read(func(st *store.State) {
		now := time.Now()
		s = summary{Name: e.cfg.Name, Version: version, LastRun: st.LastRun, LastRunSecs: st.LastRunSeconds,
			Interval: e.cfg.IntervalDur.String(), Running: running, RunError: runErr, Devices: len(st.Devices),
			Nodes: len(st.Nodes), Skipped: st.Skipped, Problems: []string{}, Alerts: e.cfg.AlertCfg.Destinations()}
		per := nodesPerDevice(st)
		for _, d := range st.SortedDevices() {
			if d.Reachable {
				s.DevicesUp++
			}
			for _, p := range d.Problems {
				s.Problems = append(s.Problems, d.ID+": "+p)
			}
			s.DeviceList = append(s.DeviceList, rowOf(d, per[d.ID]))
		}
		for _, n := range st.Nodes {
			if n.LastSeen.Equal(st.LastRun) {
				s.NodesNow++
			}
			if now.Sub(n.FirstSeen) < 24*time.Hour && st.Runs > 1 && !n.FirstSeen.Equal(firstRun(st)) {
				s.NodesNew24h++
			}
		}
		rep := st.Reports(now)
		s.PortsTotal, s.PortsUp = rep.PortsTotal, rep.PortsUp
		for i := len(st.Events) - 1; i >= 0; i-- {
			ev := st.Events[i]
			if now.Sub(ev.Time) > 24*time.Hour {
				break
			}
			if ev.Severity != "info" {
				s.Warnings24h++
			}
		}
		s.Recent = lastEvents(st.Events, 12, "")
	})
	if s.DeviceList == nil {
		s.DeviceList = []deviceRow{}
	}
	if s.Alerts == nil {
		s.Alerts = []string{}
	}
	writeJSON(w, s)
}

func firstRun(st *store.State) time.Time {
	for _, ev := range st.Events {
		if ev.Kind == "inventory" {
			return ev.Time
		}
	}
	return time.Time{}
}

func lastEvents(all []model.Event, n int, kind string) []model.Event {
	out := []model.Event{}
	for i := len(all) - 1; i >= 0 && len(out) < n; i-- {
		if kind == "" || all[i].Kind == kind || all[i].Severity == kind {
			out = append(out, all[i])
		}
	}
	return out
}

func (e *Engine) apiDevices(w http.ResponseWriter, r *http.Request) {
	rows := []deviceRow{}
	e.st.Read(func(st *store.State) {
		per := nodesPerDevice(st)
		for _, d := range st.SortedDevices() {
			rows = append(rows, rowOf(d, per[d.ID]))
		}
	})
	writeJSON(w, rows)
}

type portView struct {
	model.Interface
	Neighbor  string   `json:"neighbor,omitempty"`
	NodeCount int      `json:"node_count"`
	Nodes     []string `json:"nodes,omitempty"` // up to 6 names/MACs
	Since     int64    `json:"since_secs,omitempty"`
	NewErrors uint64   `json:"new_errors,omitempty"`
}

func (e *Engine) apiDevice(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var out map[string]any
	e.st.Read(func(st *store.State) {
		d := st.Devices[id]
		if d == nil {
			return
		}
		byPort := map[string][]*model.Node{}
		for _, n := range recentNodes(st) {
			if n.Location.Device == id && !n.UplinkOnly {
				byPort[n.Location.Port] = append(byPort[n.Location.Port], n)
			}
		}
		neigh := map[int]string{}
		for _, n := range d.Neighbors {
			neigh[n.LocalIfIndex] = n.RemoteName + " " + n.RemotePort
		}
		meta := st.Meta[id]
		ports := []portView{}
		for _, it := range d.Interfaces {
			pv := portView{Interface: it, Neighbor: strings.TrimSpace(neigh[it.Index])}
			list := byPort[it.Name]
			pv.NodeCount = len(list)
			for i, n := range list {
				if i == 6 {
					break
				}
				pv.Nodes = append(pv.Nodes, firstNonEmpty(n.Name, n.Vendor+" "+n.MAC, n.MAC))
			}
			if it.LastChange > 0 && d.UptimeSecs >= it.LastChange {
				pv.Since = d.UptimeSecs - it.LastChange
			}
			if meta != nil {
				pv.NewErrors = meta.ErrDelta[it.Index]
			}
			ports = append(ports, pv)
		}
		var events []model.Event
		for i := len(st.Events) - 1; i >= 0 && len(events) < 50; i-- {
			if st.Events[i].Subject == id {
				events = append(events, st.Events[i])
			}
		}
		out = map[string]any{"device": d, "ports": ports, "events": events, "meta": meta}
	})
	if out == nil {
		http.Error(w, "no such device", http.StatusNotFound)
		return
	}
	writeJSON(w, out)
}

// normMAC accepts aa:bb.., aa-bb.., aabb.ccdd.eeff, aabbccddeeff (any case).
func normMAC(q string) string {
	h := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(q))
	if len(h) < 4 {
		return ""
	}
	for _, c := range h {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return ""
		}
	}
	var parts []string
	for i := 0; i+2 <= len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func matchNode(n *model.Node, q string) bool {
	if q == "" {
		return true
	}
	ql := strings.ToLower(q)
	if m := normMAC(q); m != "" && strings.Contains(n.MAC, m) {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{n.MAC, n.IP, n.Name, n.Vendor, n.Kind, n.Location.Device, n.Location.Port,
		"vlan " + strconv.Itoa(n.Location.VLAN), strings.Join(n.OtherIPs, " ")}, " "))
	for _, word := range strings.Fields(ql) {
		if !strings.Contains(hay, word) {
			return false
		}
	}
	return true
}

func (e *Engine) apiNodes(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	all := r.URL.Query().Get("all") == "1"
	limit := 2000
	out := []*model.Node{}
	total := 0
	e.st.Read(func(st *store.State) {
		for _, n := range st.SortedNodes() {
			if !all && !n.LastSeen.Equal(st.LastRun) {
				continue
			}
			if !matchNode(n, q) {
				continue
			}
			total++
			if len(out) < limit {
				c := *n
				c.History = nil
				out = append(out, &c)
			}
		}
	})
	writeJSON(w, map[string]any{"total": total, "nodes": out})
}

func (e *Engine) apiNode(w http.ResponseWriter, r *http.Request) {
	mac := normMAC(r.URL.Query().Get("mac"))
	var out map[string]any
	e.st.Read(func(st *store.State) {
		n := st.Nodes[mac]
		if n == nil {
			return
		}
		var port *model.Interface
		via := ""
		if d := st.Devices[n.Location.Device]; d != nil {
			for i := range d.Interfaces {
				if d.Interfaces[i].Name == n.Location.Port {
					port = &d.Interfaces[i]
				}
			}
			for _, nb := range d.Neighbors {
				if nb.LocalPort == n.Location.Port && nb.RemoteName != n.IsDevice {
					via = nb.RemoteName
				}
			}
		}
		var same []*model.Node
		for _, o := range recentNodes(st) {
			if o.MAC != n.MAC && o.Location.Device == n.Location.Device && o.Location.Port == n.Location.Port && !o.UplinkOnly {
				c := *o
				c.History = nil
				same = append(same, &c)
			}
		}
		var events []model.Event
		for i := len(st.Events) - 1; i >= 0 && len(events) < 50; i-- {
			if st.Events[i].Subject == n.MAC {
				events = append(events, st.Events[i])
			}
		}
		out = map[string]any{"node": n, "port": port, "via": via, "same_port": same, "events": events, "current": n.LastSeen.Equal(st.LastRun)}
	})
	if out == nil {
		http.Error(w, "no such node", http.StatusNotFound)
		return
	}
	writeJSON(w, out)
}

func (e *Engine) apiEvents(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 5000 {
		n = 500
	}
	kind := r.URL.Query().Get("kind")
	var out []model.Event
	e.st.Read(func(st *store.State) { out = lastEvents(st.Events, n, kind) })
	writeJSON(w, out)
}

// observationsFromState rebuilds the last run's node view (for the map).
func observationsFromState(st *store.State) []inventory.Observation {
	var obs []inventory.Observation
	for _, n := range recentNodes(st) {
		o := inventory.Observation{MAC: n.MAC, IP: n.IP, Location: n.Location, UplinkOnly: n.UplinkOnly, NeighborOf: n.IsDevice}
		if d := st.Devices[n.Location.Device]; d != nil {
			for _, nb := range d.Neighbors {
				if nb.LocalPort == n.Location.Port {
					o.Via = nb.RemoteName
				}
			}
		}
		obs = append(obs, o)
	}
	return obs
}

func (e *Engine) apiMap(w http.ResponseWriter, r *http.Request) {
	var m inventory.Map
	e.st.Read(func(st *store.State) { m = inventory.Topology(st.SortedDevices(), observationsFromState(st)) })
	if m.Nodes == nil {
		m.Nodes = []inventory.MapNode{}
	}
	if m.Links == nil {
		m.Links = []model.Link{}
	}
	writeJSON(w, m)
}

func (e *Engine) apiReports(w http.ResponseWriter, r *http.Request) {
	var rep store.Reports
	e.st.Read(func(st *store.State) { rep = st.Reports(time.Now()) })
	writeJSON(w, rep)
}

func csvSafe(s string) string {
	// Spreadsheet formula injection: a cell starting with = + - @ is text.
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (e *Engine) exportNodes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="netsleuth-nodes.csv"`)
	cw := csv.NewWriter(w)
	cw.Write([]string{"mac", "ip", "name", "vendor", "private_mac", "device", "port", "vlan", "shared_port", "first_seen", "last_seen", "moves", "ip_changes"})
	e.st.Read(func(st *store.State) {
		for _, n := range st.SortedNodes() {
			cw.Write([]string{n.MAC, n.IP, csvSafe(n.Name), csvSafe(n.Vendor), strconv.FormatBool(n.Randomized), csvSafe(n.Location.Device), csvSafe(n.Location.Port),
				strconv.Itoa(n.Location.VLAN), strconv.FormatBool(n.Location.Shared), n.FirstSeen.Format(time.RFC3339), n.LastSeen.Format(time.RFC3339),
				strconv.Itoa(n.Moves), strconv.Itoa(n.IPChanges)})
		}
	})
	cw.Flush()
}

func (e *Engine) exportInventory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="netsleuth-inventory.csv"`)
	cw := csv.NewWriter(w)
	cw.Write([]string{"device", "address", "vendor", "class", "model", "serial", "software", "description"})
	e.st.Read(func(st *store.State) {
		for _, row := range st.Reports(time.Now()).Inventory {
			cw.Write([]string{csvSafe(row.Device), row.Address, csvSafe(row.Vendor), row.Class, csvSafe(row.Model), csvSafe(row.Serial), csvSafe(row.Software), csvSafe(row.Descr)})
		}
	})
	cw.Flush()
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

var _ = sort.Strings
var _ = net.ParseIP
