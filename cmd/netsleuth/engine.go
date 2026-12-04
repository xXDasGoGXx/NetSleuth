package main

import (
	"context"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/alerts"
	"github.com/xXDasGoGXx/NetSleuth/internal/collect"
	"github.com/xXDasGoGXx/NetSleuth/internal/config"
	"github.com/xXDasGoGXx/NetSleuth/internal/discover"
	"github.com/xXDasGoGXx/NetSleuth/internal/inventory"
	"github.com/xXDasGoGXx/NetSleuth/internal/model"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
	"github.com/xXDasGoGXx/NetSleuth/internal/store"
)

// Engine runs discovery runs, one at a time, and keeps the store current.
type Engine struct {
	cfg     *config.Config
	st      *store.Store
	coll    collect.Collector
	oui     *inventory.OUI
	alerter *alerts.Alerter
	names   *nameCache

	runMu   sync.Mutex
	stateMu sync.Mutex
	running bool
	lastErr string
}

func newEngine(cfg *config.Config, st *store.Store, w collect.Walker, oui *inventory.OUI) *Engine {
	e := &Engine{cfg: cfg, st: st, coll: collect.Collector{SNMP: w}, oui: oui, names: newNameCache(cfg.DNSServer)}
	if cfg.AlertCfg.Enabled() {
		e.alerter = alerts.New(cfg.AlertCfg, cfg.Name)
	}
	return e
}

func defaultWalker(cfg *config.Config) snmp.Runner {
	return snmp.Runner{Timeout: cfg.Timeout, Retries: 1, MaxRepetitions: 25, WalkDeadline: 120 * time.Second}
}

// RunOnce discovers the network, merges the result and returns the new events.
func (e *Engine) RunOnce(ctx context.Context) ([]model.Event, error) {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	e.setRunning(true, "")
	start := time.Now()
	res := discover.Run(ctx, e.coll, discover.Options{
		Seeds: e.cfg.Seeds, Scope: e.cfg.Ranges, Exclude: e.cfg.ExcludeSet, Credentials: e.cfg.Creds,
		Known: e.st.Known(), MaxDevices: e.cfg.MaxDevices,
	})
	obs := inventory.Locate(res.Devices, e.oui)
	var ips []string
	for _, o := range obs {
		if o.IP != "" {
			ips = append(ips, o.IP)
		}
	}
	names := e.names.Lookup(ctx, ips)
	ev := e.st.Apply(store.Run{Time: start, Seconds: time.Since(start).Seconds(), Devices: res.Devices,
		Skipped: res.Skipped, Obs: obs, Names: names, Labels: e.cfg.LabelsByMAC})
	err := e.st.Save()
	msg := ""
	if err != nil {
		msg = "saving state: " + err.Error()
	}
	e.setRunning(false, msg)
	if e.alerter != nil && len(ev) > 0 {
		go func(ev []model.Event) {
			actx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			if sent, err := e.alerter.Notify(actx, ev); err != nil {
				log.Printf("alert not delivered: %v", err)
			} else if sent {
				log.Printf("alert sent (%d events)", len(ev))
			}
		}(ev)
	}
	return ev, err
}

func (e *Engine) setRunning(r bool, errMsg string) {
	e.stateMu.Lock()
	e.running = r
	if !r {
		e.lastErr = errMsg
	}
	e.stateMu.Unlock()
}

func (e *Engine) status() (bool, string) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.running, e.lastErr
}

// Loop runs discovery every interval until ctx ends.
func (e *Engine) Loop(ctx context.Context) {
	for {
		ev, err := e.RunOnce(ctx)
		if err != nil {
			log.Printf("discovery run: %v", err)
		}
		e.st.Read(func(st *store.State) {
			reach := 0
			for _, d := range st.Devices {
				if d.Reachable {
					reach++
				}
			}
			log.Printf("discovery run %d: %d/%d devices answering, %d nodes known, %d new events, %.1fs",
				st.Runs, reach, len(st.Devices), len(st.Nodes), len(ev), st.LastRunSeconds)
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(e.cfg.IntervalDur):
		}
	}
}

// nameCache resolves node IPs to names through the configured DNS server
// (a Pi-hole knows the names its clients use), caching them for an hour.
type nameCache struct {
	mu       sync.Mutex
	r        *net.Resolver
	m        map[string]cached
	disabled bool
}

type cached struct {
	name string
	exp  time.Time
}

func newNameCache(server string) *nameCache {
	c := &nameCache{m: map[string]cached{}}
	switch strings.ToLower(server) {
	case "off", "none":
		c.disabled = true
	case "":
		c.r = net.DefaultResolver
	default:
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		d := net.Dialer{Timeout: 2 * time.Second}
		c.r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, server)
		}}
	}
	return c
}

func (c *nameCache) Lookup(ctx context.Context, ips []string) map[string]string {
	out := map[string]string{}
	if c.disabled {
		return out
	}
	now := time.Now()
	var todo []string
	c.mu.Lock()
	for _, ip := range ips {
		if v, ok := c.m[ip]; ok && now.Before(v.exp) {
			if v.name != "" {
				out[ip] = v.name
			}
			continue
		}
		todo = append(todo, ip)
	}
	c.mu.Unlock()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	var mu sync.Mutex
	for _, ip := range todo {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			name := ""
			if l, err := c.r.LookupAddr(lctx, ip); err == nil && len(l) > 0 {
				name = strings.TrimSuffix(l[0], ".")
			}
			mu.Lock()
			if name != "" {
				out[ip] = name
			}
			mu.Unlock()
			c.mu.Lock()
			c.m[ip] = cached{name, now.Add(time.Hour)}
			c.mu.Unlock()
		}(ip)
	}
	wg.Wait()
	return out
}
