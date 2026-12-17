package inventory

import (
	"context"
	"strings"
	"testing"

	"github.com/xXDasGoGXx/NetSleuth/internal/collect"
	"github.com/xXDasGoGXx/NetSleuth/internal/fake"
	"github.com/xXDasGoGXx/NetSleuth/internal/model"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
)

func labDevices(t *testing.T) []*model.Device {
	n := fake.HomeLab()
	c := collect.Collector{SNMP: n}
	cr := []snmp.Credential{{Name: "core", Version: "2c", Community: "x"}}
	return []*model.Device{
		c.Collect(context.Background(), "192.168.99.1", cr),
		c.Collect(context.Background(), "10.0.8.2", cr),
	}
}

func testOUI() *OUI {
	o := LoadOUI()
	o.read(strings.NewReader("Registry,Assignment,Organization Name,Organization Address\nMA-L,3C7C3F,\"ASUSTek COMPUTER INC.\",Taipei\nMA-L,A8A159,\"ASRock Incorporation\",x\nMA-L,B827EB,Raspberry Pi Foundation,UK\nMA-L,F09FC2,\"Ubiquiti Inc\",US\n"))
	return o
}

func TestLocate(t *testing.T) {
	devs := labDevices(t)
	obs := Locate(devs, testOUI())
	by := map[string]Observation{}
	for _, o := range obs {
		by[o.MAC] = o
	}
	pc := by["3c:7c:3f:00:00:02"]
	if pc.Location.Device != "core" || pc.Location.Port != "Gi4/0/2" || pc.Location.VLAN != 1 || pc.Location.Shared || pc.UplinkOnly {
		t.Errorf("pc: %+v", pc)
	}
	if pc.LocationEvidence != "single_edge" || pc.CandidateLocations != 1 {
		t.Errorf("PC evidence: %+v", pc)
	}
	if pc.IP != "192.168.2.10" || pc.Vendor != "ASUSTek COMPUTER" {
		t.Errorf("pc ip/vendor (ARP from the router): %+v", pc)
	}
	omv := by["a8:a1:59:00:00:03"]
	if omv.Location.Port != "Te4/0/39" || omv.IP != "192.168.2.181" {
		t.Errorf("omv: %+v", omv)
	}
	phone := by["da:11:22:33:44:01"]
	if !phone.Randomized || !phone.Location.Shared || phone.Via != "ap-living" || phone.PortNodes != 3 || phone.Location.Port != "Te4/0/47" {
		t.Errorf("phone behind AP: %+v", phone)
	}
	if phone.LocationEvidence != "downstream" {
		t.Errorf("phone evidence: %+v", phone)
	}
	if by["f0:9f:c2:00:00:04"].NeighborOf != "ap-living" {
		t.Errorf("AP's own MAC: %+v", by["f0:9f:c2:00:00:04"])
	}
	rtrUp := by["00:aa:bb:00:00:01"]
	if !rtrUp.UplinkOnly || rtrUp.Location.Port != "Gi4/0/1" {
		t.Errorf("seen only on the uplink: %+v", rtrUp)
	}
	// 10.0.8.1 is the router's own peer: ARP only. Its MAC 00:cc:00:00:00:01
	// is the core's Gi4/0/1 interface MAC, so it is a device, not a node.
	if _, ok := by["00:cc:00:00:00:01"]; ok {
		t.Errorf("a polled device's own MAC listed as a node")
	}
	if len(obs) != 6 {
		t.Errorf("observations: %d %+v", len(obs), obs)
	}
}

func TestOUI(t *testing.T) {
	o := testOUI()
	if v, r := o.Lookup("b8:27:eb:12:34:56"); v != "Raspberry Pi Foundation" || r {
		t.Errorf("%q %v", v, r)
	}
	if _, r := o.Lookup("02:00:00:00:00:01"); !r {
		t.Error("locally administered not flagged")
	}
	if v, r := o.Lookup("52:54:00:e6:68:35"); v != "QEMU/KVM virtual machine" || r {
		t.Errorf("KVM guest: %q %v", v, r)
	}
	if Kind("Amazon", false) == "" || Kind("Unknown maker", false) != "" || Kind("", true) == "" {
		t.Error("kind hints")
	}
	o.Add("00:11:22:3", "Long block")
	if v, _ := o.Lookup("00:11:22:33:44:55"); v != "Long block" {
		t.Errorf("MA-M: %q", v)
	}
}

func TestTopology(t *testing.T) {
	devs := labDevices(t)
	m := Topology(devs, Locate(devs, testOUI()))
	var devLinks, groupLinks int
	for _, l := range m.Links {
		if strings.HasPrefix(l.B, "group:") {
			groupLinks++
			continue
		}
		devLinks++
		if l.A == "core" && l.B == "rtr" && (l.APort != "Gi4/0/1" || l.BPort != "Gi0/1/0" || !l.Polled || l.Speed != 1000) {
			t.Errorf("core-rtr link: %+v", l)
		}
	}
	// core-rtr once (seen from both ends), core-ap once.
	if devLinks != 2 {
		t.Errorf("device links %d: %+v", devLinks, m.Links)
	}
	// Gi4/0/2 (PC), Te4/0/39 (OMV), Te4/0/47 phones behind the AP.
	if groupLinks != 3 {
		t.Errorf("group links %d: %+v", groupLinks, m.Links)
	}
	var apGroup bool
	for _, l := range m.Links {
		if l.A == "ap-living" && strings.HasPrefix(l.B, "group:core:Te4/0/47") {
			apGroup = true
		}
	}
	if !apGroup {
		t.Errorf("WiFi clients should hang off the AP: %+v", m.Links)
	}
}

func TestTopologyTwoCablesBetweenTheSameDevices(t *testing.T) {
	core := &model.Device{ID: "core", Address: "192.168.99.1", Reachable: true, Neighbors: []model.Neighbor{
		{Protocol: "cdp", LocalPort: "Gi4/0/1", RemoteName: "rtr", RemotePort: "Gi0/1/0", RemoteAddr: "10.0.8.2"},
		{Protocol: "cdp", LocalPort: "Gi4/0/17", RemoteName: "rtr", RemotePort: "Gi0/1/7", RemoteAddr: "192.168.99.2"},
	}}
	rtr := &model.Device{ID: "rtr", Address: "10.0.8.2", Reachable: true, Neighbors: []model.Neighbor{
		{Protocol: "cdp", LocalPort: "Gi0/1/0", RemoteName: "core", RemotePort: "GigabitEthernet4/0/1", RemoteAddr: "192.168.99.1"},
		{Protocol: "lldp", LocalPort: "Gi0/1/7", RemoteName: "core", RemotePort: "Gi4/0/17", RemoteAddr: "192.168.99.1"},
	}}
	m := Topology([]*model.Device{core, rtr}, nil)
	if len(m.Links) != 2 {
		t.Fatalf("want 2 cables, got %+v", m.Links)
	}
	if m.Links[1].Via != "cdp+lldp" {
		t.Errorf("second cable seen by both protocols: %+v", m.Links[1])
	}
}

func TestLocationEvidenceAmbiguousAndDeduplicated(t *testing.T) {
	mac := "3c:7c:3f:00:00:02"
	d := &model.Device{ID: "core", Reachable: true,
		Interfaces: []model.Interface{{Index: 1, Name: "Gi1"}, {Index: 2, Name: "Gi2"}},
		FDB:        []model.FDBEntry{{MAC: mac, IfIndex: 1, VLAN: 2}, {MAC: mac, IfIndex: 1, VLAN: 2}}}
	rows := Locate([]*model.Device{d}, testOUI())
	if len(rows) != 1 || rows[0].CandidateLocations != 1 || rows[0].LocationEvidence != "single_edge" {
		t.Fatalf("duplicate evidence: %+v", rows)
	}
	d.FDB = append(d.FDB, model.FDBEntry{MAC: mac, IfIndex: 2, VLAN: 2})
	rows = Locate([]*model.Device{d}, testOUI())
	if len(rows) != 1 || rows[0].CandidateLocations != 2 || rows[0].LocationEvidence != "ambiguous" {
		t.Fatalf("ambiguous evidence: %+v", rows)
	}
}
