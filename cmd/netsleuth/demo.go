package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/config"
	"github.com/xXDasGoGXx/NetSleuth/internal/fake"
	"github.com/xXDasGoGXx/NetSleuth/internal/inventory"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
	"github.com/xXDasGoGXx/NetSleuth/internal/store"
)

// runDemo serves a made-up home network (no SNMP, nothing real is touched),
// so the UI can be tried and photographed without a switch.
func runDemo(listen string) {
	dir, err := os.MkdirTemp("", "netsleuth-demo-")
	if err != nil {
		fatal(err)
	}
	defer os.RemoveAll(dir)
	cfg := &config.Config{}
	cfg.Name, cfg.Listen, cfg.StateDir = "demo network", listen, dir
	cfg.Seeds = []string{"192.168.99.1"}
	cfg.IntervalDur = time.Hour
	cfg.ExcludeSet = map[string]bool{}
	cfg.LabelsByMAC = map[string]string{"3c:7c:3f:00:00:02": "Office PC"}
	_, n10, _ := netParseCIDR("10.0.8.0/24")
	cfg.Ranges = append(cfg.Ranges, n10)
	cfg.Creds = demoCreds()
	cfg.DNSServer = "off"
	st, err := store.Open(dir)
	if err != nil {
		fatal(err)
	}
	oui := inventory.LoadOUI(inventory.DefaultOUIFiles...)
	for p, v := range map[string]string{"3C7C3F": "ASUSTek COMPUTER", "A8A159": "ASRock", "B827EB": "Raspberry Pi Foundation", "F09FC2": "Ubiquiti", "703EAC": "Apple"} {
		oui.Add(p, v)
	}
	lab := fake.HomeLab()
	e := newEngine(cfg, st, lab, oui)
	ctx := context.Background()
	if _, err := e.RunOnce(ctx); err != nil {
		fatal(err)
	}
	// A second run with something to tell: a new phone on the WiFi and errors on a port.
	core := lab.Agents["192.168.99.1"]
	core.Int("vlan-8", "1.3.6.1.2.1.17.4.3.1.2."+fake.MACIndex("70:3e:ac:00:00:09"), 104)
	core.ARP(7, "192.168.8.77", "70:3e:ac:00:00:09")
	for i, v := range core.Values[""] {
		if strings.Trim(v.OID, ".") == "1.3.6.1.2.1.2.2.1.14.3" {
			core.Values[""][i].Text = "240"
		}
	}
	if _, err := e.RunOnce(ctx); err != nil {
		fatal(err)
	}
	log.Printf("NetSleuth demo (made-up network) on http://%s", listen)
	srv := &http.Server{Addr: listen, Handler: e.Handler(), ReadHeaderTimeout: 10 * time.Second}
	fatal(srv.ListenAndServe())
}

func netParseCIDR(s string) (any, *net.IPNet, error) {
	ip, n, err := net.ParseCIDR(s)
	return ip, n, err
}

func demoCreds() []snmp.Credential {
	return []snmp.Credential{{Name: "core", Version: "2c", Community: "demo"}}
}
