package store

import (
	"sort"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/model"
)

type PortRow struct {
	Device string `json:"device"`
	Port   string `json:"port"`
	Alias  string `json:"alias,omitempty"`
	VLAN   int    `json:"vlan,omitempty"`
	Speed  int64  `json:"speed_mbps,omitempty"`
	Oper   string `json:"oper"`
	Detail string `json:"detail"`
	Count  uint64 `json:"count,omitempty"`
}

type IPRow struct {
	IP   string   `json:"ip"`
	MACs []string `json:"macs"`
}

type Reports struct {
	FreePorts     []PortRow     `json:"free_ports"`   // physical, down for 30+ days (or since boot)
	ErrorPorts    []PortRow     `json:"error_ports"`  // new errors in the last run, or many in total
	SharedPorts   []PortRow     `json:"shared_ports"` // several end devices on one port
	IPConflicts   []IPRow       `json:"ip_conflicts"` // one IP, several MACs
	Inventory     []InvRow      `json:"inventory"`
	Stale         []*model.Node `json:"stale"` // not seen for 7+ days
	Randomized    int           `json:"randomized"`
	UnknownVendor int           `json:"unknown_vendor"`
	PortsTotal    int           `json:"ports_total"`
	PortsUp       int           `json:"ports_up"`
}

type InvRow struct {
	Device   string `json:"device"`
	Address  string `json:"address"`
	Vendor   string `json:"vendor"`
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Software string `json:"software"`
	Class    string `json:"class"`
	Descr    string `json:"descr"`
}

const freeAfter = 30 * 86400

// Reports computes the report pages from the current state.
func (st *State) Reports(now time.Time) Reports {
	var r Reports
	r.FreePorts, r.ErrorPorts, r.SharedPorts, r.IPConflicts, r.Inventory, r.Stale =
		[]PortRow{}, []PortRow{}, []PortRow{}, []IPRow{}, []InvRow{}, []*model.Node{}
	portNodes := map[[2]string]int{}
	for _, n := range st.Nodes {
		if now.Sub(n.LastSeen) < 2*time.Hour && !n.UplinkOnly {
			portNodes[[2]string{n.Location.Device, n.Location.Port}]++
		}
		if now.Sub(n.LastSeen) > 7*24*time.Hour {
			r.Stale = append(r.Stale, n)
		}
		if n.Randomized {
			r.Randomized++
		} else if n.Vendor == "" {
			r.UnknownVendor++
		}
	}
	sort.Slice(r.Stale, func(i, j int) bool { return r.Stale[i].LastSeen.After(r.Stale[j].LastSeen) })

	for _, d := range st.SortedDevices() {
		meta := st.Meta[d.ID]
		neigh := map[int]string{}
		for _, n := range d.Neighbors {
			neigh[n.LocalIfIndex] = n.RemoteName
		}
		for _, m := range d.Modules {
			r.Inventory = append(r.Inventory, InvRow{d.ID, d.Address, d.Vendor, m.Model, m.Serial, firstNonEmpty(m.Software, d.Software), m.Class, m.Descr})
		}
		if len(d.Modules) == 0 {
			r.Inventory = append(r.Inventory, InvRow{d.ID, d.Address, d.Vendor, d.Model, d.Serial, d.Software, "chassis", d.Descr})
		}
		for _, it := range d.Interfaces {
			if !it.Physical {
				continue
			}
			r.PortsTotal++
			if it.Oper == "up" {
				r.PortsUp++
			}
			row := PortRow{Device: d.ID, Port: it.Name, Alias: it.Alias, VLAN: it.VLAN, Speed: it.SpeedMbps, Oper: it.Oper}
			if it.Oper != "up" && it.Admin == "up" {
				since := d.UptimeSecs - it.LastChange
				switch {
				case it.LastChange == 0 && d.UptimeSecs >= freeAfter:
					row.Detail = "down since the switch started " + Ago(d.UptimeSecs) + " ago"
					r.FreePorts = append(r.FreePorts, row)
				case it.LastChange > 0 && since >= freeAfter:
					row.Detail = "down for " + Ago(since)
					r.FreePorts = append(r.FreePorts, row)
				}
			}
			var delta uint64
			if meta != nil {
				delta = meta.ErrDelta[it.Index]
			}
			total := it.InErrors + it.OutErrors
			if delta > 0 || total >= 1000 {
				er := row
				er.Count = delta
				er.Detail = "new errors in the last check: " + itoa(delta) + "; total since the counters were cleared: " + itoa(total)
				if it.Internal() {
					er.Detail += "; a link inside the device, not a cable"
				}
				r.ErrorPorts = append(r.ErrorPorts, er)
			}
			if c := portNodes[[2]string{d.ID, it.Name}]; c > 1 {
				sr := row
				sr.Count = uint64(c)
				sr.Detail = itoa(uint64(c)) + " devices on one port: an unmanaged switch or access point is behind it"
				if n := neigh[it.Index]; n != "" {
					sr.Detail = itoa(uint64(c)) + " devices behind " + n
				}
				r.SharedPorts = append(r.SharedPorts, sr)
			}
		}
	}
	sort.Slice(r.ErrorPorts, func(i, j int) bool { return r.ErrorPorts[i].Count > r.ErrorPorts[j].Count })
	sort.Slice(r.SharedPorts, func(i, j int) bool { return r.SharedPorts[i].Count > r.SharedPorts[j].Count })

	byIP := map[string]map[string]bool{}
	for _, d := range st.Devices {
		if !d.Reachable {
			continue
		}
		for _, a := range d.ARP {
			if byIP[a.IP] == nil {
				byIP[a.IP] = map[string]bool{}
			}
			byIP[a.IP][a.MAC] = true
		}
	}
	for ip, macs := range byIP {
		if len(macs) < 2 {
			continue
		}
		row := IPRow{IP: ip}
		for m := range macs {
			row.MACs = append(row.MACs, m)
		}
		sort.Strings(row.MACs)
		r.IPConflicts = append(r.IPConflicts, row)
	}
	sort.Slice(r.IPConflicts, func(i, j int) bool { return r.IPConflicts[i].IP < r.IPConflicts[j].IP })
	return r
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
