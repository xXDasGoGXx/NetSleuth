package collect

import (
	"context"
	"strings"
	"testing"

	"github.com/xXDasGoGXx/NetSleuth/internal/fake"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
)

var creds = []snmp.Credential{
	{Name: "wrong", Version: "2c", Community: "x"},
	{Name: "core", Version: "3", User: "ns", AuthPass: "a", PrivPass: "p"},
}

func TestCollectCore(t *testing.T) {
	n := fake.HomeLab()
	d := Collector{SNMP: n}.Collect(context.Background(), "192.168.99.1", creds)
	if !d.Reachable || d.Credential != "core" || d.ID != "core" {
		t.Fatalf("identity: %+v", d)
	}
	if d.Vendor != "Cisco" || d.Software != "16.12.14" || d.Model != "WS-C3850-48XS" || d.Serial != "FOC1234X0AB" {
		t.Errorf("inventory: vendor %q sw %q model %q serial %q", d.Vendor, d.Software, d.Model, d.Serial)
	}
	if d.UptimeSecs != 10000 {
		t.Errorf("uptime %d", d.UptimeSecs)
	}
	if len(d.Interfaces) != 7 {
		t.Fatalf("interfaces: %d", len(d.Interfaces))
	}
	te39 := d.Interfaces[2]
	if te39.Name != "Te4/0/39" || te39.Alias != "OMV" || te39.SpeedMbps != 10000 || te39.Oper != "up" || te39.VLAN != 3 || !te39.Physical {
		t.Errorf("Te4/0/39: %+v", te39)
	}
	if !d.Interfaces[0].Trunk || d.Interfaces[4].Oper != "down" || d.Interfaces[5].Physical {
		t.Errorf("trunk/down/SVI: %+v", d.Interfaces)
	}
	if len(d.VLANs) != 4 || d.VLANs[1].Name != "SERVERS" {
		t.Errorf("vlans: %+v", d.VLANs)
	}
	if len(d.FDB) != 8 {
		t.Errorf("fdb: %d %+v", len(d.FDB), d.FDB)
	}
	if len(d.ARP) != 4 || d.ARP[0].IP != "192.168.2.181" {
		t.Errorf("arp: %+v", d.ARP)
	}
	if len(d.Neighbors) != 2 {
		t.Fatalf("neighbors: %+v", d.Neighbors)
	}
	r := d.Neighbors[0]
	if rd := (Collector{SNMP: n}).Collect(context.Background(), "10.0.8.2", creds); rd.ID != "rtr" || rd.Name != "rtr.home.lan" {
		t.Errorf("router id should be the short name: %q / %q", rd.ID, rd.Name)
	}
	if r.Protocol != "cdp" || r.RemoteName != "rtr" || r.RemoteAddr != "10.0.8.2" || r.LocalPort != "Gi4/0/1" || r.RemotePort != "Gi0/1/0" {
		t.Errorf("cdp: %+v", r)
	}
	ap := d.Neighbors[1]
	if ap.Protocol != "lldp" || ap.RemoteName != "ap-living" || ap.RemoteAddr != "192.168.8.2" || ap.LocalPort != "Te4/0/47" ||
		ap.RemoteMAC != "f0:9f:c2:00:00:04" || strings.Contains(ap.RemoteModel, "\n") {
		t.Errorf("lldp: %+v", ap)
	}
	if len(d.Problems) != 0 {
		t.Errorf("problems: %v", d.Problems)
	}
}

func TestCollectUnreachable(t *testing.T) {
	n := fake.HomeLab()
	n.Agents["10.0.8.2"].Down = true
	d := Collector{SNMP: n}.Collect(context.Background(), "10.0.8.2", creds)
	if d.Reachable || len(d.Problems) != 1 || !strings.Contains(d.Problems[0], "not answering") {
		t.Fatalf("%+v", d)
	}
}

func TestHelpers(t *testing.T) {
	if CleanName("sw1.example.com(FOC123)") != "sw1" || CleanName("10.0.0.1") != "10.0.0.1" {
		t.Error("CleanName")
	}
	if VendorFromObjectID(".1.3.6.1.4.1.14988.1") != "MikroTik" || VendorFromObjectID("1.3.6.1.4.1.99999.1") != "enterprise 99999" {
		t.Error("vendor")
	}
	if SoftwareFromDescr("RouterOS, Version: 7.15.2 (stable)") != "7.15.2" {
		t.Error("software")
	}
}

func TestRouterWithoutVLANContexts(t *testing.T) {
	n := fake.New()
	a := n.Add("10.0.8.2", "")
	a.Switch("isr", "Cisco IOS Software [IOSXE], ISR Software, Version 17.18.4", ".1.3.6.1.4.1.9.1.2556", 100, "C1111", "FGL1", []fake.Port{
		{Index: 1, Name: "Gi0/1/0", Type: 6, Speed: 1000, Up: true}})
	a.Int("", "1.3.6.1.4.1.9.9.46.1.3.1.1.2.1.1", 1) // VLAN 1 listed, but no vlan-1 context answers
	a.Int("", "1.3.6.1.2.1.17.1.4.1.2.5", 1)         // default-context bridge port 5 -> ifIndex 1
	a.Int("", "1.3.6.1.2.1.17.4.3.1.2."+fake.MACIndex("aa:bb:cc:00:00:01"), 5)
	d := Collector{SNMP: n}.Collect(context.Background(), "10.0.8.2", []snmp.Credential{{Name: "x", Version: "2c", Community: "c"}})
	if len(d.FDB) != 1 || d.FDB[0].IfIndex != 1 {
		t.Errorf("default-context MAC table: %+v", d.FDB)
	}
	if len(d.Problems) != 0 {
		t.Errorf("a router without VLAN contexts is not a problem: %v", d.Problems)
	}
}
