// Package store keeps NetSleuth's memory: the latest view of every device,
// every node with its history, and the event log. It is one JSON file,
// written atomically after each discovery run.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/discover"
	"github.com/xXDasGoGXx/NetSleuth/internal/inventory"
	"github.com/xXDasGoGXx/NetSleuth/internal/model"
)

const (
	stateVersion   = 1
	maxEvents      = 5000
	maxHistory     = 50
	pruneNodeAfter = 180 * 24 * time.Hour
	errorThreshold = 50 // new errors on one port between two runs worth a warning
	internalRuns   = 3  // runs in a row over errorThreshold before an internal link is worth a warning
)

type DevMeta struct {
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`          // last time it answered
	Errors    map[int]uint64    `json:"errors"`             // in+out errors per ifIndex at the last run
	ErrDelta  map[int]uint64    `json:"err_delta"`          // new errors in the last run
	ErrRuns   map[int]int       `json:"err_runs,omitempty"` // runs in a row over errorThreshold, internal links only
	Oper      map[int]string    `json:"oper"`
	Neighbors map[string]string `json:"neighbors"` // "port|name" -> port
}

type State struct {
	Version        int                      `json:"version"`
	Devices        map[string]*model.Device `json:"devices"`
	Meta           map[string]*DevMeta      `json:"meta"`
	Nodes          map[string]*model.Node   `json:"nodes"`
	Events         []model.Event            `json:"events"`
	Skipped        []discover.Skip          `json:"skipped"`
	LastRun        time.Time                `json:"last_run"`
	LastRunSeconds float64                  `json:"last_run_seconds"`
	Runs           int                      `json:"runs"`
}

type Store struct {
	mu   sync.RWMutex
	path string
	st   *State
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "netsleuth-state.json"), st: empty()}
	b, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	fill(&st)
	s.st = &st
	return s, nil
}

func empty() *State {
	st := &State{Version: stateVersion}
	fill(st)
	return st
}

func fill(st *State) {
	if st.Devices == nil {
		st.Devices = map[string]*model.Device{}
	}
	if st.Meta == nil {
		st.Meta = map[string]*DevMeta{}
	}
	if st.Nodes == nil {
		st.Nodes = map[string]*model.Node{}
	}
}

func (s *Store) Save() error {
	s.mu.RLock()
	b, err := json.Marshal(s.st)
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Read runs f with the state locked for reading.
func (s *Store) Read(f func(*State)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f(s.st)
}

// Known returns, per device address, the credential that worked last.
func (s *Store) Known() map[string]string {
	out := map[string]string{}
	s.Read(func(st *State) {
		for _, d := range st.Devices {
			if d.Credential != "" {
				out[d.Address] = d.Credential
			}
		}
	})
	return out
}

// Run is one discovery run's results, ready to merge.
type Run struct {
	Time    time.Time
	Seconds float64
	Devices []*model.Device
	Skipped []discover.Skip
	Obs     []inventory.Observation
	Names   map[string]string // IP -> DNS name
	Labels  map[string]string // MAC -> owner's label
}

// Apply merges a run into the state and returns the events it caused.
func (s *Store) Apply(r Run) []model.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	now := r.Time.UTC()
	// "First" until a run has found something: a first run that reached no
	// device (no SNMP login yet) must not turn the next one into 40 alerts.
	first := len(st.Nodes) == 0 && !anyReachable(st.Devices)
	st.adopt(r.Devices)
	var ev []model.Event
	emit := func(sev, kind, subj, format string, a ...any) {
		ev = append(ev, model.Event{Time: now, Severity: sev, Kind: kind, Subject: subj, Summary: fmt.Sprintf(format, a...)})
	}

	for _, d := range r.Devices {
		if !d.Reachable && st.Devices[d.ID] == nil {
			// Unreachable devices have no sysName: find them by address.
			for id, o := range st.Devices {
				if o.Address == d.Address {
					d.ID = id
					break
				}
			}
		}
		old := st.Devices[d.ID]
		meta := st.Meta[d.ID]
		if meta == nil {
			meta = &DevMeta{FirstSeen: now}
			st.Meta[d.ID] = meta
			if !first && d.Reachable {
				emit("info", "new_device", d.ID, "New network device found: %s (%s) at %s.", d.ID, describe(d), d.Address)
			}
		}
		if !d.Reachable {
			if old != nil {
				if old.Reachable {
					emit("warning", "device_down", d.ID, "%s (%s) stopped answering: %s.", d.ID, d.Address, strings.Join(d.Problems, "; "))
				}
				keep := *old
				keep.Reachable = false
				keep.Problems = d.Problems
				keep.Collected = d.Collected
				st.Devices[d.ID] = &keep
			} else {
				st.Devices[d.ID] = d
			}
			continue
		}
		meta.LastSeen = now
		if old != nil {
			if !old.Reachable && !first {
				emit("info", "device_up", d.ID, "%s answers again.", d.ID)
			}
			if old.Reachable && old.UptimeSecs > d.UptimeSecs+120 && old.UptimeSecs < 490*86400 {
				emit("warning", "device_rebooted", d.ID, "%s restarted: up %s now, was up %s at the last check.", d.ID, Ago(d.UptimeSecs), Ago(old.UptimeSecs))
			}
			if old.Software != "" && d.Software != "" && old.Software != d.Software {
				emit("info", "device_software", d.ID, "%s software changed: %s → %s.", d.ID, old.Software, d.Software)
			}
		}
		portEvents(d, meta, old != nil && old.Reachable, emit)
		st.Devices[d.ID] = d
	}

	// Nodes.
	seen := map[string]bool{}
	for _, o := range r.Obs {
		seen[o.MAC] = true
		n := st.Nodes[o.MAC]
		loc := o.Location
		if n == nil {
			n = &model.Node{MAC: o.MAC, FirstSeen: now, Location: loc}
			n.History = append(n.History, model.Change{Time: now, What: "first seen", To: where(loc)})
			st.Nodes[o.MAC] = n
			if !first && !o.UplinkOnly {
				maker := o.Vendor
				if maker == "" {
					maker = "unknown maker"
				}
				if o.Randomized {
					maker = "private (randomized) address"
				}
				ip := ""
				if o.IP != "" {
					ip = " " + o.IP
				}
				emit("info", "new_node", o.MAC, "New device on the network: %s%s (%s) on %s.", o.MAC, ip, maker, where(loc))
			}
		} else {
			gone := now.Sub(n.LastSeen) > 24*time.Hour
			moved := !o.UplinkOnly && !n.UplinkOnly && !o.ARPOnly && !n.ARPOnly && !strings.HasPrefix(n.Location.Port, "Vl") &&
				o.LocationEvidence != "ambiguous" && n.LocationEvidence != "ambiguous" &&
				!sameSpot(n.Location, loc)
			switch {
			case moved:
				n.Moves++
				n.History = append(n.History, model.Change{Time: now, What: "moved", From: where(n.Location), To: where(loc)})
				emit("info", "node_moved", o.MAC, "%s moved from %s to %s.", nodeName(n, o), where(n.Location), where(loc))
			case gone:
				n.History = append(n.History, model.Change{Time: now, What: "back", To: where(loc)})
			}
			if !o.ARPOnly || n.Location.Device == "" || n.UplinkOnly {
				n.Location = loc
			}
		}
		if o.IP != "" && n.IP != "" && o.IP != n.IP && !contains(o.OtherIPs, n.IP) {
			n.IPChanges++
			n.History = append(n.History, model.Change{Time: now, What: "ip", From: n.IP, To: o.IP})
			emit("info", "node_ip", o.MAC, "%s changed address: %s → %s.", nodeName(n, o), n.IP, o.IP)
		}
		if o.IP != "" {
			n.IP = o.IP
		}
		n.OtherIPs = o.OtherIPs
		n.Vendor, n.Randomized = o.Vendor, o.Randomized
		n.Kind = inventory.Kind(o.Vendor, o.Randomized)
		n.UplinkOnly = o.UplinkOnly
		n.ARPOnly = o.ARPOnly && (n.ARPOnly || n.Location.Device == loc.Device && n.Location.Port == loc.Port)
		n.PortNodes = o.PortNodes
		n.LocationEvidence = o.LocationEvidence
		n.CandidateLocations = o.CandidateLocations
		n.IsDevice = o.NeighborOf
		n.Label = r.Labels[o.MAC]
		switch {
		case n.Label != "":
			n.Name = n.Label
		case r.Names[n.IP] != "":
			n.Name = r.Names[n.IP]
		case o.NeighborOf != "":
			n.Name = o.NeighborOf
		}
		n.LastSeen = now
		if len(n.History) > maxHistory {
			n.History = n.History[len(n.History)-maxHistory:]
		}
	}
	for mac, n := range st.Nodes {
		if !seen[mac] && now.Sub(n.LastSeen) > pruneNodeAfter {
			delete(st.Nodes, mac)
		}
	}

	if first {
		reach := 0
		for _, d := range r.Devices {
			if d.Reachable {
				reach++
			}
		}
		emit("info", "inventory", "", "First inventory: %d network devices answering, %d end devices found.", reach, len(r.Obs))
	}
	st.Skipped = r.Skipped
	st.LastRun = now
	st.LastRunSeconds = r.Seconds
	st.Runs++
	st.Events = append(st.Events, ev...)
	if len(st.Events) > maxEvents {
		st.Events = st.Events[len(st.Events)-maxEvents:]
	}
	return ev
}

func anyReachable(m map[string]*model.Device) bool {
	for _, d := range m {
		if d.Reachable {
			return true
		}
	}
	return false
}

// adopt keeps one entry per device address. A device can change its key: a
// run before the SNMP login existed stored it under its address, and 0.1.2
// shortened "rtr.example.org" to "rtr". The new key takes over the old
// entry's history (quietly: it is not a new device) and the old keys go.
func (st *State) adopt(run []*model.Device) {
	inRun := map[string]bool{}
	for _, d := range run {
		inRun[d.ID] = true
	}
	for _, d := range run {
		if !d.Reachable {
			continue
		}
		var best string
		for id, o := range st.Devices {
			if id == d.ID || inRun[id] || o.Address != d.Address {
				continue
			}
			if best == "" || (o.Reachable && !st.Devices[best].Reachable) {
				best = id
			}
		}
		if best == "" {
			continue
		}
		if _, ok := st.Devices[d.ID]; !ok {
			st.Devices[d.ID] = st.Devices[best]
			st.Devices[d.ID].ID = d.ID
			if m := st.Meta[best]; m != nil && st.Meta[d.ID] == nil {
				st.Meta[d.ID] = m
			}
		}
		for id, o := range st.Devices {
			if id != d.ID && !inRun[id] && o.Address == d.Address {
				delete(st.Devices, id)
				delete(st.Meta, id)
			}
		}
		for _, n := range st.Nodes {
			if n.Location.Device == best {
				n.Location.Device = d.ID
			}
		}
	}
}

func portEvents(d *model.Device, meta *DevMeta, compare bool, emit func(sev, kind, subj, format string, a ...any)) {
	neigh := map[int]string{}
	for _, n := range d.Neighbors {
		neigh[n.LocalIfIndex] = n.RemoteName
	}
	if meta.Errors == nil || !compare {
		meta.ErrRuns = nil
		meta.Errors, meta.Oper = map[int]uint64{}, map[int]string{}
	}
	delta := map[int]uint64{}
	oper := map[int]string{}
	errs := map[int]uint64{}
	runs := map[int]int{}
	for _, it := range d.Interfaces {
		if !it.Physical {
			continue
		}
		e := it.InErrors + it.OutErrors
		errs[it.Index] = e
		oper[it.Index] = it.Oper
		if !compare {
			continue
		}
		if prev, ok := meta.Errors[it.Index]; ok && e >= prev {
			delta[it.Index] = e - prev
			switch {
			case e-prev < errorThreshold:
			case it.Internal():
				// A traffic burst overruns such a link now and then. It stays in
				// the port error report; only errors that keep coming are news.
				runs[it.Index] = meta.ErrRuns[it.Index] + 1
				if runs[it.Index] == internalRuns {
					emit("warning", "port_errors", d.ID, "%s %s: errors in %d checks in a row, %d in the last one. This link is inside the device, not a cable: usually more traffic than it can buffer.", d.ID, it.Name, internalRuns, e-prev)
				}
			default:
				emit("warning", "port_errors", d.ID, "%s %s%s: %d new errors since the last check (cable, optic or duplex problem?).", d.ID, it.Name, aliasOf(it), e-prev)
			}
		}
		important := it.Alias != "" || it.Trunk || neigh[it.Index] != ""
		prev, ok := meta.Oper[it.Index]
		if !ok || !important || prev == it.Oper {
			continue
		}
		who := ""
		if n := neigh[it.Index]; n != "" {
			who = " (to " + n + ")"
		}
		if it.Oper == "up" {
			emit("info", "port_up", d.ID, "%s %s%s%s is up.", d.ID, it.Name, aliasOf(it), who)
		} else if prev == "up" {
			emit("warning", "port_down", d.ID, "%s %s%s%s went %s.", d.ID, it.Name, aliasOf(it), who, it.Oper)
		}
	}
	nb := map[string]string{}
	for _, n := range d.Neighbors {
		nb[n.LocalPort+"|"+strings.ToLower(n.RemoteName)] = n.RemoteName
	}
	if compare && meta.Neighbors != nil {
		for k, name := range meta.Neighbors {
			if _, ok := nb[k]; !ok {
				port, _, _ := strings.Cut(k, "|")
				emit("warning", "neighbor_lost", d.ID, "%s no longer sees %s on %s.", d.ID, name, port)
			}
		}
		for k, name := range nb {
			if _, ok := meta.Neighbors[k]; !ok {
				port, _, _ := strings.Cut(k, "|")
				emit("info", "neighbor_new", d.ID, "%s now sees %s on %s.", d.ID, name, port)
			}
		}
	}
	meta.Neighbors = nb
	meta.Errors, meta.Oper, meta.ErrDelta, meta.ErrRuns = errs, oper, delta, runs
}

func aliasOf(it model.Interface) string {
	if it.Alias == "" {
		return ""
	}
	return " \"" + it.Alias + "\""
}

func describe(d *model.Device) string {
	s := strings.TrimSpace(d.Vendor + " " + d.Model)
	if s == "" {
		s = "unknown model"
	}
	return s
}

func where(l model.Location) string {
	s := l.Device + " " + l.Port
	if l.VLAN > 0 {
		s += fmt.Sprintf(" (VLAN %d)", l.VLAN)
	}
	return strings.TrimSpace(s)
}

func sameSpot(a, b model.Location) bool { return a.Device == b.Device && a.Port == b.Port }

func nodeName(n *model.Node, o inventory.Observation) string {
	if n.Name != "" {
		return n.Name + " (" + n.MAC + ")"
	}
	if o.Vendor != "" {
		return o.Vendor + " device " + n.MAC
	}
	return n.MAC
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Ago renders seconds as "3 days", "5 hours", "12 minutes".
func Ago(secs int64) string {
	switch {
	case secs >= 2*86400:
		return fmt.Sprintf("%d days", secs/86400)
	case secs >= 7200:
		return fmt.Sprintf("%d hours", secs/3600)
	case secs >= 120:
		return fmt.Sprintf("%d minutes", secs/60)
	default:
		return fmt.Sprintf("%d seconds", secs)
	}
}

// SortedNodes returns the nodes, most recently seen first, then by MAC.
func (st *State) SortedNodes() []*model.Node {
	out := make([]*model.Node, 0, len(st.Nodes))
	for _, n := range st.Nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}

// SortedDevices returns devices by ID.
func (st *State) SortedDevices() []*model.Device {
	out := make([]*model.Device, 0, len(st.Devices))
	for _, d := range st.Devices {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
