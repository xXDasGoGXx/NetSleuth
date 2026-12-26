package store

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/collect"
	"github.com/xXDasGoGXx/NetSleuth/internal/discover"
	"github.com/xXDasGoGXx/NetSleuth/internal/fake"
	"github.com/xXDasGoGXx/NetSleuth/internal/inventory"
	"github.com/xXDasGoGXx/NetSleuth/internal/model"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
)

func runOnce(t *testing.T, s *Store, n *fake.Net, at time.Time) []model.Event {
	t.Helper()
	_, scope, _ := net.ParseCIDR("10.0.0.0/8")
	res := discover.Run(context.Background(), collect.Collector{SNMP: n}, discover.Options{
		Seeds: []string{"192.168.99.1"}, Scope: []*net.IPNet{scope},
		Credentials: []snmp.Credential{{Name: "core", Version: "2c", Community: "x"}}, Known: s.Known()})
	obs := inventory.Locate(res.Devices, inventory.LoadOUI())
	return s.Apply(Run{Time: at, Devices: res.Devices, Skipped: res.Skipped, Obs: obs,
		Names: map[string]string{"192.168.2.181": "omv.home.lan"}, Labels: map[string]string{"3c:7c:3f:00:00:02": "Matt's PC"}})
}

func kinds(ev []model.Event) string {
	var k []string
	for _, e := range ev {
		k = append(k, e.Kind)
	}
	return strings.Join(k, ",")
}

func TestHistoryAndEvents(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 3, 20, 0, 0, 0, time.UTC)
	n := fake.HomeLab()
	ev := runOnce(t, s, n, t0)
	if kinds(ev) != "inventory" || !strings.Contains(ev[0].Summary, "2 network devices answering, 6 end devices") {
		t.Fatalf("first run should be one summary, got %v", ev)
	}

	// Second run: the PC moved to Te4/0/48 (and that port came up), a new
	// phone joined the WiFi, the router rebooted, and the OMV port took errors.
	n2 := fake.HomeLab()
	core := n2.Agents["192.168.99.1"]
	for i, v := range core.Values["vlan-1"] {
		if strings.HasPrefix(v.OID, ".1.3.6.1.2.1.17.4.3.1.2.60.124.63") {
			core.Values["vlan-1"][i].Text = "105"
		}
	}
	core.Int("vlan-1", "1.3.6.1.2.1.17.1.4.1.2.105", 5)
	core.Int("vlan-8", "1.3.6.1.2.1.17.4.3.1.2."+fake.MACIndex("70:3e:ac:00:00:09"), 104)
	setVal(core, "", "1.3.6.1.2.1.2.2.1.8.5", "1")    // Te4/0/48 up
	setVal(core, "", "1.3.6.1.2.1.2.2.1.14.3", "400") // Te4/0/39 errors
	setVal(n2.Agents["10.0.8.2"], "", "1.3.6.1.2.1.1.3.0", "6000")
	ev = runOnce(t, s, n2, t0.Add(5*time.Minute))
	got := kinds(ev)
	for _, want := range []string{"device_rebooted", "port_errors", "node_moved", "new_node"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	for _, e := range ev {
		if e.Kind == "node_moved" && !strings.Contains(e.Summary, "Matt's PC") {
			t.Errorf("moved summary should use the label: %s", e.Summary)
		}
		if e.Kind == "port_errors" && !strings.Contains(e.Summary, "Te4/0/39 \"OMV\": 400 new errors") {
			t.Errorf("errors: %s", e.Summary)
		}
	}
	var pc *model.Node
	s.Read(func(st *State) { pc = st.Nodes["3c:7c:3f:00:00:02"] })
	if pc.Moves != 1 || pc.Location.Port != "Te4/0/48" || pc.Name != "Matt's PC" || len(pc.History) != 2 {
		t.Errorf("pc: %+v", pc)
	}
	var omv *model.Node
	s.Read(func(st *State) { omv = st.Nodes["a8:a1:59:00:00:03"] })
	if omv.Name != "omv.home.lan" {
		t.Errorf("dns name: %+v", omv)
	}

	// Third run: the router is gone; its uplink port went down.
	n3 := fake.HomeLab()
	n3.Agents["10.0.8.2"].Down = true
	setVal(n3.Agents["192.168.99.1"], "", "1.3.6.1.2.1.2.2.1.8.1", "2")
	ev = runOnce(t, s, n3, t0.Add(10*time.Minute))
	got = kinds(ev)
	for _, want := range []string{"device_down", "port_down"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	var rtr *model.Device
	s.Read(func(st *State) { rtr = st.Devices["rtr"] })
	if rtr == nil || rtr.Reachable || rtr.Model != "C1111-8PLTEEA" {
		t.Errorf("unreachable device keeps its last inventory: %+v", rtr)
	}

	// Saved and loaded back.
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s2.Read(func(st *State) {
		if st.Runs != 3 || len(st.Nodes) < 7 || len(st.Events) < 6 {
			t.Errorf("reload: runs %d nodes %d events %d", st.Runs, len(st.Nodes), len(st.Events))
		}
		r := st.Reports(t0.Add(10 * time.Minute))
		if len(r.SharedPorts) != 1 || r.SharedPorts[0].Port != "Te4/0/47" || !strings.Contains(r.SharedPorts[0].Detail, "behind ap-living") {
			t.Errorf("shared: %+v", r.SharedPorts)
		}
		if len(r.Inventory) != 2 || r.Inventory[0].Serial != "FOC1234X0AB" {
			t.Errorf("inventory: %+v", r.Inventory)
		}
	})
}

func setVal(a *fake.Agent, ctx, oid, text string) {
	for i, v := range a.Values[ctx] {
		if strings.Trim(v.OID, ".") == oid {
			a.Values[ctx][i].Text = text
			a.Values[ctx][i].Hex = false
			return
		}
	}
	a.Int(ctx, oid, 0)
	setVal(a, ctx, oid, text)
}

func TestFreePorts(t *testing.T) {
	st := empty()
	st.Devices["sw"] = &model.Device{ID: "sw", Reachable: true, UptimeSecs: 100 * 86400, Interfaces: []model.Interface{
		{Index: 1, Name: "Gi1", Physical: true, Admin: "up", Oper: "down", LastChange: 0},
		{Index: 2, Name: "Gi2", Physical: true, Admin: "up", Oper: "down", LastChange: 90 * 86400},
		{Index: 3, Name: "Gi3", Physical: true, Admin: "up", Oper: "up"},
	}}
	r := st.Reports(time.Now())
	if len(r.FreePorts) != 1 || r.FreePorts[0].Port != "Gi1" || r.PortsTotal != 3 || r.PortsUp != 1 {
		t.Errorf("%+v", r.FreePorts)
	}
}

func TestFirstWorkingRunAfterFailedOne(t *testing.T) {
	s, _ := Open(t.TempDir())
	t0 := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	n := fake.HomeLab()
	n.Agents["192.168.99.1"].Down = true
	n.Agents["10.0.8.2"].Down = true
	runOnce(t, s, n, t0) // no SNMP login yet: both stored by address
	ev := runOnce(t, s, fake.HomeLab(), t0.Add(5*time.Minute))
	if got := kinds(ev); got != "inventory" {
		t.Errorf("first working run should be one summary, got %s", got)
	}
	s.Read(func(st *State) {
		if len(st.Devices) != 2 || st.Devices["core"] == nil || st.Devices["rtr"] == nil {
			t.Errorf("leftover address entries: %v", keys(st.Devices))
		}
	})
}

func TestRenamedDeviceKeepsItsHistory(t *testing.T) {
	s, _ := Open(t.TempDir())
	t0 := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	runOnce(t, s, fake.HomeLab(), t0)
	// As 0.1.1 stored it: the router under its full name.
	s.mu.Lock()
	s.st.Devices["rtr.home.lan"] = s.st.Devices["rtr"]
	s.st.Meta["rtr.home.lan"] = s.st.Meta["rtr"]
	delete(s.st.Devices, "rtr")
	delete(s.st.Meta, "rtr")
	s.mu.Unlock()
	ev := runOnce(t, s, fake.HomeLab(), t0.Add(5*time.Minute))
	if got := kinds(ev); strings.Contains(got, "new_device") || strings.Contains(got, "device_up") {
		t.Errorf("rename should be quiet: %s", got)
	}
	s.Read(func(st *State) {
		if st.Devices["rtr.home.lan"] != nil || st.Devices["rtr"] == nil || !st.Meta["rtr"].FirstSeen.Equal(t0) {
			t.Errorf("devices %v, meta %+v", keys(st.Devices), st.Meta["rtr"])
		}
	})
}

func keys(m map[string]*model.Device) []string {
	var k []string
	for id := range m {
		k = append(k, id)
	}
	return k
}

func TestARPOnlyThenPortIsNotAMove(t *testing.T) {
	s, _ := Open(t.TempDir())
	t0 := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	mac := "62:7d:1c:01:2a:ee"
	d := []*model.Device{{ID: "sw", Address: "10.0.0.1", Reachable: true}}
	s.Apply(Run{Time: t0, Devices: d, Obs: []inventory.Observation{{MAC: mac, ARPOnly: true, Location: model.Location{Device: "sw", Port: "Vl8"}}}})
	ev := s.Apply(Run{Time: t0.Add(5 * time.Minute), Devices: d, Obs: []inventory.Observation{{MAC: mac, Location: model.Location{Device: "sw", Port: "Te4/0/47", VLAN: 8}}}})
	if strings.Contains(kinds(ev), "node_moved") {
		t.Fatalf("first real port after ARP-only placement is not a move: %v", ev)
	}
	ev = s.Apply(Run{Time: t0.Add(10 * time.Minute), Devices: d, Obs: []inventory.Observation{{MAC: mac, Location: model.Location{Device: "sw", Port: "Te4/0/48", VLAN: 8}}}})
	if !strings.Contains(kinds(ev), "node_moved") {
		t.Fatalf("a real move must still count: %v", ev)
	}
}

func TestInternalLinkErrorsMustPersist(t *testing.T) {
	s, _ := Open(t.TempDir())
	t0 := time.Date(2026, 12, 25, 20, 0, 0, 0, time.UTC)
	n := 0
	run := func(internal, cable uint64) []model.Event {
		n++
		return s.Apply(Run{Time: t0.Add(time.Duration(n) * 5 * time.Minute), Devices: []*model.Device{{ID: "fpr1010", Address: "10.0.9.2", Reachable: true, Interfaces: []model.Interface{
			{Index: 1, Name: "Internal-Data0/0", Physical: true, Oper: "up", InErrors: internal},
			{Index: 2, Name: "Ethernet1/2", Physical: true, Oper: "up", InErrors: cable},
		}}}})
	}
	run(1000, 0)
	if ev := run(1216, 0); len(ev) != 0 {
		t.Fatalf("one burst on an internal link is not an alert: %v", ev)
	}
	s.Read(func(st *State) {
		r := st.Reports(t0)
		if len(r.ErrorPorts) != 1 || r.ErrorPorts[0].Count != 216 || !strings.Contains(r.ErrorPorts[0].Detail, "not a cable") {
			t.Errorf("the report must still show it: %+v", r.ErrorPorts)
		}
	})
	run(1216, 0) // a clean check starts the count again
	run(1416, 0)
	if ev := run(1616, 0); len(ev) != 0 {
		t.Fatalf("two in a row is still quiet: %v", ev)
	}
	ev := run(1816, 0)
	if len(ev) != 1 || ev[0].Kind != "port_errors" || ev[0].Severity != "warning" || !strings.Contains(ev[0].Summary, "3 checks in a row, 200 in the last one") || strings.Contains(ev[0].Summary, "duplex") {
		t.Fatalf("third in a row: %v", ev)
	}
	if ev := run(2016, 0); len(ev) != 0 {
		t.Fatalf("one warning per stretch: %v", ev)
	}
	// A real port still warns at once.
	if ev := run(2016, 60); len(ev) != 1 || !strings.Contains(ev[0].Summary, "Ethernet1/2: 60 new errors") || !strings.Contains(ev[0].Summary, "cable") {
		t.Fatalf("real port: %v", ev)
	}
}
