// Package model holds what NetSleuth knows about the network.
package model

import (
	"strings"
	"time"
)

// Device is one SNMP-speaking network device (switch, router, firewall, AP).
type Device struct {
	ID         string    `json:"id"`        // stable key: sysName, else the address
	Address    string    `json:"address"`   // management address NetSleuth polls
	Name       string    `json:"name"`      // sysName
	Descr      string    `json:"descr"`     // sysDescr
	ObjectID   string    `json:"object_id"` // sysObjectID
	Vendor     string    `json:"vendor"`    // from the enterprise number
	Model      string    `json:"model"`     // ENTITY-MIB chassis model
	Serial     string    `json:"serial"`    // ENTITY-MIB chassis serial
	Software   string    `json:"software"`  // version from sysDescr or ENTITY-MIB
	Location   string    `json:"location"`  // sysLocation
	Contact    string    `json:"contact"`   // sysContact
	UptimeSecs int64     `json:"uptime_secs"`
	Credential string    `json:"credential"` // name of the credential that worked
	Reachable  bool      `json:"reachable"`
	Collected  time.Time `json:"collected"`
	Seconds    float64   `json:"seconds"` // how long the collection took
	Problems   []string  `json:"problems,omitempty"`

	Modules    []Module    `json:"modules,omitempty"`
	Interfaces []Interface `json:"interfaces,omitempty"`
	Neighbors  []Neighbor  `json:"neighbors,omitempty"`
	ARP        []ARPEntry  `json:"arp,omitempty"`
	FDB        []FDBEntry  `json:"fdb,omitempty"`
	VLANs      []VLAN      `json:"vlans,omitempty"`
}

// Module is a physical part (chassis, stack member, line card, PSU) with a serial.
type Module struct {
	Index    int    `json:"index"`
	Class    string `json:"class"`
	Descr    string `json:"descr"`
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Software string `json:"software,omitempty"`
}

type Interface struct {
	Index       int    `json:"index"`
	Name        string `json:"name"`  // ifName (short), else ifDescr
	Descr       string `json:"descr"` // ifDescr
	Alias       string `json:"alias"` // the description an admin typed
	Type        int    `json:"type"`
	SpeedMbps   int64  `json:"speed_mbps"`
	MAC         string `json:"mac,omitempty"`
	Admin       string `json:"admin"` // up, down, testing
	Oper        string `json:"oper"`  // up, down, dormant, notPresent, lowerLayerDown ...
	LastChange  int64  `json:"last_change_secs"`
	InOctets    uint64 `json:"in_octets"`
	OutOctets   uint64 `json:"out_octets"`
	InErrors    uint64 `json:"in_errors"`
	OutErrors   uint64 `json:"out_errors"`
	InDiscards  uint64 `json:"in_discards"`
	OutDiscards uint64 `json:"out_discards"`
	VLAN        int    `json:"vlan,omitempty"` // access VLAN / PVID
	Trunk       bool   `json:"trunk,omitempty"`
	Physical    bool   `json:"physical"` // an Ethernet-like port, not a VLAN or loopback
}

// Internal reports a link between a device's own components, such as the
// Internal-Data and Internal-Control interfaces of a Cisco firewall. Nothing
// plugs into it, so its errors never point at a cable, optic or duplex.
func (i Interface) Internal() bool {
	n := strings.ToLower(i.Name)
	return strings.Contains(n, "internal-data") || strings.Contains(n, "internal-control")
}

type Neighbor struct {
	Protocol     string `json:"protocol"` // cdp, lldp
	LocalIfIndex int    `json:"local_ifindex"`
	LocalPort    string `json:"local_port"`
	RemoteName   string `json:"remote_name"`
	RemotePort   string `json:"remote_port"`
	RemoteModel  string `json:"remote_model,omitempty"` // CDP platform / LLDP sysDescr
	RemoteAddr   string `json:"remote_addr,omitempty"`
	RemoteMAC    string `json:"remote_mac,omitempty"` // LLDP chassis MAC
}

type ARPEntry struct {
	IfIndex int    `json:"ifindex"`
	IP      string `json:"ip"`
	MAC     string `json:"mac"`
}

type FDBEntry struct {
	MAC     string `json:"mac"`
	VLAN    int    `json:"vlan"`
	IfIndex int    `json:"ifindex"`
	Status  int    `json:"status"` // 3 learned, 4 self, 5 mgmt (BRIDGE-MIB)
}

type VLAN struct {
	ID   int    `json:"id"`
	Name string `json:"name,omitempty"`
}

// Location is where a node plugs in.
type Location struct {
	Device string `json:"device"`
	Port   string `json:"port"`
	VLAN   int    `json:"vlan,omitempty"`
	Shared bool   `json:"shared,omitempty"` // several nodes on this port: an unmanaged switch or access point is behind it
}

// Node is an end device (PC, phone, TV, server, printer) seen by MAC.
type Node struct {
	MAC        string    `json:"mac"`
	Vendor     string    `json:"vendor,omitempty"`
	Kind       string    `json:"kind,omitempty"`       // a guess from the maker: "thermostat", "Echo, Fire TV or Kindle"
	Randomized bool      `json:"randomized,omitempty"` // locally administered MAC (phones' private addresses)
	IP         string    `json:"ip,omitempty"`
	Name       string    `json:"name,omitempty"`  // reverse DNS or the owner's label
	Label      string    `json:"label,omitempty"` // owner's own name, from the config
	Location   Location  `json:"location"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Moves      int       `json:"moves"`
	IPChanges  int       `json:"ip_changes"`
	History    []Change  `json:"history,omitempty"`   // newest last, bounded
	IsDevice   string    `json:"is_device,omitempty"` // the MAC belongs to a polled device (its own port or SVI)
	PortNodes  int       `json:"port_nodes,omitempty"`
	OtherIPs   []string  `json:"other_ips,omitempty"` // further IPs on the same MAC right now
	UplinkOnly bool      `json:"uplink_only,omitempty"`
	ARPOnly    bool      `json:"arp_only,omitempty"` // placed by a router's ARP entry, no switch port known

	// Latest discovery evidence; empty on older saved state.
	LocationEvidence   string `json:"location_evidence,omitempty"`
	CandidateLocations int    `json:"candidate_locations,omitempty"`
}

// Change is one step in a node's history.
type Change struct {
	Time time.Time `json:"time"`
	What string    `json:"what"` // "first seen", "moved", "ip", "back", "gone"
	From string    `json:"from,omitempty"`
	To   string    `json:"to,omitempty"`
}

// Event is something worth telling the owner about.
type Event struct {
	Time     time.Time `json:"time"`
	Severity string    `json:"severity"` // info, warning, critical
	Kind     string    `json:"kind"`
	Subject  string    `json:"subject"` // device id or MAC
	Summary  string    `json:"summary"`
}

// Link is a connection between two devices (from CDP/LLDP), or between a
// device port and a group of nodes.
type Link struct {
	A      string `json:"a"`
	APort  string `json:"a_port"`
	B      string `json:"b"`
	BPort  string `json:"b_port"`
	Via    string `json:"via"` // cdp, lldp, both
	Speed  int64  `json:"speed_mbps,omitempty"`
	Polled bool   `json:"polled"` // B is a device NetSleuth polls too
}

var portAbbrev = []struct{ long, short string }{
	{"HundredGigabitEthernet", "Hu"}, {"HundredGigE", "Hu"}, {"FortyGigabitEthernet", "Fo"},
	{"TwentyFiveGigabitEthernet", "Twe"}, {"TwentyFiveGigE", "Twe"}, {"TenGigabitEthernet", "Te"},
	{"TwoGigabitEthernet", "Tw"}, {"FiveGigabitEthernet", "Fi"}, {"GigabitEthernet", "Gi"},
	{"FastEthernet", "Fa"}, {"Port-channel", "Po"}, {"Ethernet", "Eth"}, {"Vlan", "Vl"},
}

// ShortPort writes Cisco's long interface names the short way:
// "GigabitEthernet4/0/1" -> "Gi4/0/1", so both ends of a link compare equal.
func ShortPort(s string) string {
	s = trimSpace(s)
	for _, a := range portAbbrev {
		if len(s) > len(a.long) && equalFold(s[:len(a.long)], a.long) {
			r := s[len(a.long):]
			if r[0] >= '0' && r[0] <= '9' {
				return a.short + r
			}
		}
	}
	return s
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 32
		}
		if 'A' <= y && y <= 'Z' {
			y += 32
		}
		if x != y {
			return false
		}
	}
	return true
}
