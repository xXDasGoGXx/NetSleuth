// Package discover walks the network like NeDi does: start at the seed
// devices, read their CDP/LLDP neighbours, and poll every neighbour whose
// management address is inside the allowed ranges, until nothing new turns up.
package discover

import (
	"context"
	"net"
	"sort"
	"sync"

	"github.com/xXDasGoGXx/NetSleuth/internal/collect"
	"github.com/xXDasGoGXx/NetSleuth/internal/model"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
)

type Options struct {
	Seeds       []string
	Scope       []*net.IPNet // neighbours outside are listed but never polled; empty = seeds only
	Exclude     map[string]bool
	Credentials []snmp.Credential
	// Known gives, per address, the credential that worked last time; it is
	// tried first so a run sends one request per device, not one per credential.
	Known      map[string]string
	MaxDevices int
	Parallel   int
}

type Result struct {
	Devices []*model.Device
	Skipped []Skip // neighbours seen but not polled, and why
}

type Skip struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Seen    string `json:"seen_on"`
	Why     string `json:"why"`
}

func (o Options) inScope(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range o.Scope {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

func (o Options) credsFor(addr string) []snmp.Credential {
	name := o.Known[addr]
	if name == "" {
		return o.Credentials
	}
	out := make([]snmp.Credential, 0, len(o.Credentials))
	for _, c := range o.Credentials {
		if c.Name == name {
			out = append([]snmp.Credential{c}, out...)
		} else {
			out = append(out, c)
		}
	}
	return out
}

// Run discovers the network.
func Run(ctx context.Context, c collect.Collector, o Options) Result {
	if o.Parallel <= 0 {
		o.Parallel = 4
	}
	if o.MaxDevices <= 0 {
		o.MaxDevices = 200
	}
	var (
		mu       sync.Mutex
		res      Result
		queued   = map[string]bool{}
		byName   = map[string]bool{}
		wg       sync.WaitGroup
		sem      = make(chan struct{}, o.Parallel)
		skipped  = map[string]bool{}
		seed     = map[string]bool{}
		seenOn   = map[string]string{}
		seenName = map[string]string{}
	)
	for _, s := range o.Seeds {
		seed[s] = true
	}
	var enqueue func(addr string)
	poll := func(addr string) {
		defer wg.Done()
		sem <- struct{}{}
		d := c.Collect(ctx, addr, o.credsFor(addr))
		<-sem
		mu.Lock()
		if !d.Reachable && !seed[addr] && o.Known[addr] == "" {
			// A neighbour that never spoke SNMP to us (an access point, a
			// phone): list it once, do not track it as a device that is down.
			if !skipped[addr] {
				skipped[addr] = true
				res.Skipped = append(res.Skipped, Skip{seenName[addr], addr, seenOn[addr], "does not answer SNMP with the configured credentials"})
			}
			mu.Unlock()
			return
		}
		if d.Reachable && byName[d.ID] {
			// The same device reached on a second address (a router with
			// several interfaces): keep the first.
			mu.Unlock()
			return
		}
		byName[d.ID] = true
		res.Devices = append(res.Devices, d)
		var next []string
		for _, n := range d.Neighbors {
			if n.RemoteAddr == "" {
				continue
			}
			key := n.RemoteAddr
			switch {
			case queued[key] || byName[n.RemoteName]:
			case o.Exclude[key] || o.Exclude[n.RemoteName]:
				if !skipped[key] {
					skipped[key] = true
					res.Skipped = append(res.Skipped, Skip{n.RemoteName, key, d.ID + " " + n.LocalPort, "excluded in the config"})
				}
			case !o.inScope(key):
				if !skipped[key] {
					skipped[key] = true
					res.Skipped = append(res.Skipped, Skip{n.RemoteName, key, d.ID + " " + n.LocalPort, "outside the discovery ranges"})
				}
			case len(queued) >= o.MaxDevices:
				if !skipped[key] {
					skipped[key] = true
					res.Skipped = append(res.Skipped, Skip{n.RemoteName, key, d.ID + " " + n.LocalPort, "device limit reached"})
				}
			default:
				seenOn[key], seenName[key] = d.ID+" "+n.LocalPort, n.RemoteName
				next = append(next, key)
			}
		}
		for _, a := range next {
			enqueue(a)
		}
		mu.Unlock()
	}
	enqueue = func(addr string) { // called with mu held
		if queued[addr] || ctx.Err() != nil {
			return
		}
		queued[addr] = true
		wg.Add(1)
		go poll(addr)
	}
	mu.Lock()
	for _, s := range o.Seeds {
		if !o.Exclude[s] {
			enqueue(s)
		}
	}
	mu.Unlock()
	wg.Wait()

	// An unreachable neighbour that another device names is still worth one
	// line, but a device found twice by name keeps only its reachable copy.
	sort.Slice(res.Devices, func(i, j int) bool { return res.Devices[i].ID < res.Devices[j].ID })
	sort.Slice(res.Skipped, func(i, j int) bool { return res.Skipped[i].Address < res.Skipped[j].Address })
	return res
}
