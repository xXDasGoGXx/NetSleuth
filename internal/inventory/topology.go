package inventory

import (
	"sort"
	"strings"

	"github.com/xXDasGoGXx/NetSleuth/internal/model"
)

// MapNode is a box on the topology map.
type MapNode struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // device (polled), neighbor (seen by CDP/LLDP only), group (end devices on a port)
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
	Down   bool   `json:"down,omitempty"`
	Count  int    `json:"count,omitempty"`
}

type Map struct {
	Nodes []MapNode    `json:"nodes"`
	Links []model.Link `json:"links"`
}

// Topology joins the CDP/LLDP views of every device into one set of links,
// and adds one group box per edge port with the number of end devices on it.
func Topology(devs []*model.Device, obs []Observation) Map {
	var m Map
	known := map[string]bool{}
	byAddr := map[string]string{}
	byName := map[string]string{}
	for _, d := range devs {
		byAddr[d.Address] = d.ID
		byName[strings.ToLower(d.ID)] = d.ID
		detail := strings.TrimSpace(d.Vendor + " " + d.Model)
		if d.Software != "" {
			detail += " · " + d.Software
		}
		m.Nodes = append(m.Nodes, MapNode{ID: d.ID, Kind: "device", Label: d.ID, Detail: detail, Down: !d.Reachable})
		known[d.ID] = true
	}
	resolve := func(n model.Neighbor) (string, bool) {
		if id, ok := byAddr[n.RemoteAddr]; ok && n.RemoteAddr != "" {
			return id, true
		}
		if id, ok := byName[strings.ToLower(n.RemoteName)]; ok {
			return id, true
		}
		return n.RemoteName, false
	}
	speed := func(d *model.Device, ifi int) int64 {
		for _, it := range d.Interfaces {
			if it.Index == ifi {
				return it.SpeedMbps
			}
		}
		return 0
	}
	type key struct{ a, ap, b, bp string }
	seen := map[key]int{}
	for _, d := range devs {
		for _, n := range d.Neighbors {
			b, polled := resolve(n)
			if b == "" || b == d.ID {
				continue // a device's own management port looped back to itself
			}
			if !polled && !known[b] {
				m.Nodes = append(m.Nodes, MapNode{ID: b, Kind: "neighbor", Label: b, Detail: n.RemoteModel})
				known[b] = true
			}
			lp, rp := model.ShortPort(n.LocalPort), model.ShortPort(n.RemotePort)
			// The same cable as seen from the other end?
			if i, ok := seen[key{b, rp, d.ID, lp}]; ok {
				if !strings.Contains(m.Links[i].Via, n.Protocol) {
					m.Links[i].Via += "+" + n.Protocol
				}
				continue
			}
			if _, ok := seen[key{d.ID, lp, b, rp}]; ok {
				continue
			}
			seen[key{d.ID, lp, b, rp}] = len(m.Links)
			m.Links = append(m.Links, model.Link{A: d.ID, APort: n.LocalPort, B: b, BPort: n.RemotePort,
				Via: n.Protocol, Speed: speed(d, n.LocalIfIndex), Polled: polled})
		}
	}
	// End devices, grouped per port (only ports that are not links to devices).
	type pk struct{ dev, port string }
	groups := map[pk]int{}
	vias := map[pk]string{}
	for _, o := range obs {
		if o.UplinkOnly || o.ARPOnly || o.NeighborOf != "" {
			continue
		}
		k := pk{o.Location.Device, o.Location.Port}
		groups[k]++
		if o.Via != "" {
			vias[k] = o.Via
		}
	}
	keys := make([]pk, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].dev != keys[j].dev {
			return keys[i].dev < keys[j].dev
		}
		return keys[i].port < keys[j].port
	})
	for _, k := range keys {
		owner := k.dev
		if v := vias[k]; v != "" && known[v] {
			owner = v // clients of an access point hang off the AP
		}
		id := "group:" + k.dev + ":" + k.port
		label := pluralDevices(groups[k])
		m.Nodes = append(m.Nodes, MapNode{ID: id, Kind: "group", Label: label, Detail: k.dev + " " + k.port, Count: groups[k]})
		port := k.port
		if owner != k.dev {
			port = ""
		}
		m.Links = append(m.Links, model.Link{A: owner, APort: port, B: id})
	}
	return m
}

func pluralDevices(n int) string {
	if n == 1 {
		return "1 device"
	}
	return itoa(n) + " devices"
}

func itoa(n int) string {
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
