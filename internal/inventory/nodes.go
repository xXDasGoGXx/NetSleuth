// Package inventory turns raw device tables into the things a person asks
// about: where each device (node) is plugged in, how the switches connect,
// and which ports deserve a look.
package inventory

import (
	"net"
	"sort"
	"strings"

	"github.com/xXDasGoGXx/NetSleuth/internal/model"
)

// Observation is one discovery run's view of a node, before history.
type Observation struct {
	MAC        string
	IP         string
	OtherIPs   []string
	Location   model.Location
	Via        string // the neighbour (an access point) behind that port, if any
	PortNodes  int
	UplinkOnly bool
	ARPOnly    bool
	Vendor     string
	Randomized bool
	LocationEvidence string // evidence for the preferred location, never a direct-attachment guarantee
	CandidateLocations int // distinct device/port/VLAN observations
	NeighborOf string // the MAC is the chassis of a neighbour (an AP) with this name
}

// Locate finds every node's port from the MAC tables of all reachable devices.
func Locate(devs []*model.Device, oui *OUI) []Observation {
	own := map[string]bool{} // MACs of polled devices' own interfaces
	byName := map[string]*model.Device{}
	byAddr := map[string]*model.Device{}
	for _, d := range devs {
		if !d.Reachable {
			continue
		}
		byName[strings.ToLower(d.ID)] = d
		byAddr[d.Address] = d
		for _, it := range d.Interfaces {
			if it.MAC != "" {
				own[it.MAC] = true
			}
		}
	}
	isPolled := func(n model.Neighbor) bool {
		if byAddr[n.RemoteAddr] != nil && n.RemoteAddr != "" {
			return true
		}
		return byName[strings.ToLower(n.RemoteName)] != nil
	}

	type portKey struct {
		dev string
		ifi int
	}
	uplink := map[portKey]bool{}
	via := map[portKey]string{}
	neighborMAC := map[string]string{}
	for _, d := range devs {
		if !d.Reachable {
			continue
		}
		for _, n := range d.Neighbors {
			k := portKey{d.ID, n.LocalIfIndex}
			if isPolled(n) {
				uplink[k] = true
			} else {
				via[k] = n.RemoteName
			}
			if n.RemoteMAC != "" {
				neighborMAC[n.RemoteMAC] = n.RemoteName
			}
		}
	}

	type seen struct {
		dev  *model.Device
		ifi  int
		vlan int
	}
	where := map[string][]seen{}
	perPort := map[portKey]map[string]bool{}
	for _, d := range devs {
		if !d.Reachable {
			continue
		}
		for _, f := range d.FDB {
			if own[f.MAC] {
				continue
			}
			where[f.MAC] = append(where[f.MAC], seen{d, f.IfIndex, f.VLAN})
			k := portKey{d.ID, f.IfIndex}
			if perPort[k] == nil {
				perPort[k] = map[string]bool{}
			}
			perPort[k][f.MAC] = true
		}
	}

	ips := map[string][]string{}
	arpAt := map[string]seen{}
	for _, d := range devs {
		if !d.Reachable {
			continue
		}
		for _, a := range d.ARP {
			if !contains(ips[a.MAC], a.IP) {
				ips[a.MAC] = append(ips[a.MAC], a.IP)
			}
			if _, ok := arpAt[a.MAC]; !ok {
				arpAt[a.MAC] = seen{d, a.IfIndex, 0}
			}
		}
	}

	portName := func(d *model.Device, ifi int) string {
		for _, it := range d.Interfaces {
			if it.Index == ifi {
				return it.Name
			}
		}
		return ""
	}

	var out []Observation
	add := func(mac string, s seen, uplinkOnly, arpOnly bool, candidates int) {
		k := portKey{s.dev.ID, s.ifi}
		o := Observation{MAC: mac, UplinkOnly: uplinkOnly, ARPOnly: arpOnly,
			Location: model.Location{Device: s.dev.ID, Port: portName(s.dev, s.ifi), VLAN: s.vlan},
			Via:      via[k], PortNodes: len(perPort[k]), NeighborOf: neighborMAC[mac]}
		o.Location.Shared = o.PortNodes > 1 && !uplinkOnly
		o.CandidateLocations = candidates
		switch {
		case arpOnly:
			o.LocationEvidence = "arp_only"
		case uplinkOnly:
			o.LocationEvidence = "uplink_only"
		case candidates > 1:
			o.LocationEvidence = "ambiguous"
		case o.Location.Port == "":
			o.LocationEvidence = "unknown_port"
		case o.Via != "" || o.Location.Shared:
			o.LocationEvidence = "downstream"
		default:
			o.LocationEvidence = "single_edge"
		}
		if l := sortIPs(ips[mac]); len(l) > 0 {
			o.IP, o.OtherIPs = l[0], l[1:]
		}
		o.Vendor, o.Randomized = oui.Lookup(mac)
		out = append(out, o)
	}
	for mac, list := range where {
		var edge []seen
		for _, s := range list {
			if !uplink[portKey{s.dev.ID, s.ifi}] {
				edge = append(edge, s)
			}
		}
		pick := func(c []seen) seen {
			sort.Slice(c, func(i, j int) bool {
				ni, nj := len(perPort[portKey{c[i].dev.ID, c[i].ifi}]), len(perPort[portKey{c[j].dev.ID, c[j].ifi}])
				if ni != nj {
					return ni < nj
				}
				if c[i].dev.ID != c[j].dev.ID {
					return c[i].dev.ID < c[j].dev.ID
				}
				if c[i].ifi != c[j].ifi {
					return c[i].ifi < c[j].ifi
				}
				return c[i].vlan < c[j].vlan
			})
			return c[0]
		}
		count := func(c []seen) int {
			unique := map[seen]bool{}
			for _, s := range c { unique[s] = true }
			return len(unique)
		}
		if len(edge) > 0 {
			add(mac, pick(edge), false, false, count(edge))
		} else {
			add(mac, pick(list), true, false, count(list))
		}
	}
	// Seen by a router or layer-3 switch but in no MAC table (a routed link,
	// or a VLAN no switch here carries).
	for mac, s := range arpAt {
		if _, ok := where[mac]; ok || own[mac] {
			continue
		}
		add(mac, s, false, true, 0)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func sortIPs(l []string) []string {
	c := append([]string(nil), l...)
	sort.Slice(c, func(i, j int) bool {
		a, b := net.ParseIP(c[i]).To4(), net.ParseIP(c[j]).To4()
		if a == nil || b == nil {
			return c[i] < c[j]
		}
		for k := range a {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return false
	})
	return c
}
