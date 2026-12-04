package discover

import (
	"context"
	"net"
	"testing"

	"github.com/xXDasGoGXx/NetSleuth/internal/collect"
	"github.com/xXDasGoGXx/NetSleuth/internal/fake"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
)

func cidr(s string) *net.IPNet { _, n, _ := net.ParseCIDR(s); return n }

func TestRunFollowsNeighbours(t *testing.T) {
	n := fake.HomeLab()
	o := Options{
		Seeds:       []string{"192.168.99.1"},
		Scope:       []*net.IPNet{cidr("10.0.8.0/24"), cidr("192.168.0.0/16")},
		Credentials: []snmp.Credential{{Name: "bad", Version: "2c", Community: "x"}, {Name: "core", Version: "2c", Community: "y"}},
	}
	r := Run(context.Background(), collect.Collector{SNMP: n}, o)
	if len(r.Devices) != 2 || r.Devices[0].ID != "core" || r.Devices[1].ID != "rtr.home.lan" {
		t.Fatalf("devices: %+v", r.Devices)
	}
	// The AP (192.168.8.2) is in range but has no SNMP: listed, not a device.
	if len(r.Skipped) != 1 || r.Skipped[0].Address != "192.168.8.2" || r.Skipped[0].Seen != "core Te4/0/47" {
		t.Fatalf("skipped: %+v", r.Skipped)
	}
	// Known credential first: one Get per device instead of two.
	n.ResetCalls()
	o.Known = map[string]string{"192.168.99.1": "core", "10.0.8.2": "core"}
	o.Scope = []*net.IPNet{cidr("10.0.8.0/24")}
	r = Run(context.Background(), collect.Collector{SNMP: n}, o)
	if len(r.Devices) != 2 || r.Skipped[0].Why != "outside the discovery ranges" {
		t.Fatalf("second run: %+v %+v", r.Devices, r.Skipped)
	}
	if n.Calls() == 0 {
		t.Fatal("no requests counted")
	}
}

func TestSeedDownIsKept(t *testing.T) {
	n := fake.HomeLab()
	n.Agents["192.168.99.1"].Down = true
	r := Run(context.Background(), collect.Collector{SNMP: n}, Options{Seeds: []string{"192.168.99.1"},
		Credentials: []snmp.Credential{{Name: "core", Version: "2c", Community: "y"}}})
	if len(r.Devices) != 1 || r.Devices[0].Reachable {
		t.Fatalf("%+v", r.Devices)
	}
}
