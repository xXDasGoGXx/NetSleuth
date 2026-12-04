// Package fake is an in-memory SNMP agent set for tests: it answers Walk and
// Get from prepared varbinds, per agent address and context.
package fake

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
)

type Agent struct {
	Community string                  // the credential name it accepts ("" = any)
	Values    map[string][]snmp.Value // by context ("" = default)
	Down      bool
}

type Net struct {
	Agents map[string]*Agent
	calls  atomic.Int64
}

// Calls is how many requests the agents answered (safe across goroutines).
func (n *Net) Calls() int64 { return n.calls.Load() }

// ResetCalls zeroes the counter.
func (n *Net) ResetCalls() { n.calls.Store(0) }

func New() *Net { return &Net{Agents: map[string]*Agent{}} }

func (n *Net) Add(addr, cred string) *Agent {
	a := &Agent{Community: cred, Values: map[string][]snmp.Value{}}
	n.Agents[addr] = a
	return a
}

func (n *Net) agent(host string, cred snmp.Credential) (*Agent, error) {
	a := n.Agents[host]
	if a == nil || a.Down {
		return nil, snmp.ErrTimeout
	}
	if a.Community != "" && a.Community != cred.Name {
		return nil, snmp.ErrAuth
	}
	return a, nil
}

func (n *Net) Walk(ctx context.Context, host string, cred snmp.Credential, vctx, oid string) ([]snmp.Value, error) {
	n.calls.Add(1)
	a, err := n.agent(host, cred)
	if err != nil {
		return nil, err
	}
	var out []snmp.Value
	pfx := "." + strings.Trim(oid, ".") + "."
	for _, v := range a.Values[vctx] {
		if strings.HasPrefix(v.OID+".", pfx) || strings.HasPrefix(v.OID, pfx) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return snmp.OIDLess(strings.Trim(out[i].OID, "."), strings.Trim(out[j].OID, ".")) })
	return out, nil
}

func (n *Net) Get(ctx context.Context, host string, cred snmp.Credential, oids ...string) ([]snmp.Value, error) {
	n.calls.Add(1)
	a, err := n.agent(host, cred)
	if err != nil {
		return nil, err
	}
	var out []snmp.Value
	for _, o := range oids {
		for _, v := range a.Values[""] {
			if strings.Trim(v.OID, ".") == strings.Trim(o, ".") {
				out = append(out, v)
			}
		}
	}
	return out, nil
}

// Builders.

func (a *Agent) Str(ctx, oid, s string) {
	a.add(ctx, snmp.Value{OID: dot(oid), Hex: true, Raw: []byte(s)})
}
func (a *Agent) Int(ctx, oid string, n int64) {
	a.add(ctx, snmp.Value{OID: dot(oid), Text: strconv.FormatInt(n, 10)})
}
func (a *Agent) Bytes(ctx, oid string, b []byte) {
	a.add(ctx, snmp.Value{OID: dot(oid), Hex: true, Raw: b})
}
func (a *Agent) OID(ctx, oid, val string)     { a.add(ctx, snmp.Value{OID: dot(oid), Text: val}) }
func (a *Agent) add(ctx string, v snmp.Value) { a.Values[ctx] = append(a.Values[ctx], v) }

func dot(o string) string { return "." + strings.Trim(o, ".") }

// MAC parses "aa:bb:..." to bytes; MACIndex renders it as an OID index.
func MAC(s string) []byte {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

func MACIndex(s string) string {
	b := MAC(s)
	p := make([]string, len(b))
	for i, x := range b {
		p[i] = strconv.Itoa(int(x))
	}
	return strings.Join(p, ".")
}

// Port describes one interface for Switch.
type Port struct {
	Index int
	Name  string
	Alias string
	Type  int64 // 6 ethernet, 53 propVirtual (SVI)
	Speed int64 // Mbps
	Up    bool
	VLAN  int
	Trunk bool
}

// Switch fills the standard tables of a device.
func (a *Agent) Switch(sysName, descr, objectID string, uptimeTicks int64, model, serial string, ports []Port) {
	a.Str("", "1.3.6.1.2.1.1.1.0", descr)
	a.OID("", "1.3.6.1.2.1.1.2.0", objectID)
	a.Int("", "1.3.6.1.2.1.1.3.0", uptimeTicks)
	a.Str("", "1.3.6.1.2.1.1.4.0", "owner")
	a.Str("", "1.3.6.1.2.1.1.5.0", sysName)
	a.Str("", "1.3.6.1.2.1.1.6.0", "Rack 1")
	if model != "" {
		a.Str("", "1.3.6.1.2.1.47.1.1.1.1.2.1000", "Chassis "+model)
		a.Int("", "1.3.6.1.2.1.47.1.1.1.1.5.1000", 3)
		a.Str("", "1.3.6.1.2.1.47.1.1.1.1.10.1000", "")
		a.Str("", "1.3.6.1.2.1.47.1.1.1.1.11.1000", serial)
		a.Str("", "1.3.6.1.2.1.47.1.1.1.1.13.1000", model)
	}
	for _, p := range ports {
		i := strconv.Itoa(p.Index)
		a.Str("", "1.3.6.1.2.1.2.2.1.2."+i, p.Name)
		a.Int("", "1.3.6.1.2.1.2.2.1.3."+i, p.Type)
		a.Int("", "1.3.6.1.2.1.2.2.1.5."+i, p.Speed*1_000_000)
		a.Bytes("", "1.3.6.1.2.1.2.2.1.6."+i, []byte{0x00, 0xcc, 0x00, 0x00, 0x00, byte(p.Index)})
		a.Int("", "1.3.6.1.2.1.2.2.1.7."+i, 1)
		st := int64(2)
		if p.Up {
			st = 1
		}
		a.Int("", "1.3.6.1.2.1.2.2.1.8."+i, st)
		a.Int("", "1.3.6.1.2.1.2.2.1.9."+i, 500)
		a.Int("", "1.3.6.1.2.1.2.2.1.14."+i, 0)
		a.Str("", "1.3.6.1.2.1.31.1.1.1.1."+i, p.Name)
		a.Int("", "1.3.6.1.2.1.31.1.1.1.15."+i, p.Speed)
		a.Str("", "1.3.6.1.2.1.31.1.1.1.18."+i, p.Alias)
		if p.VLAN > 0 {
			a.Int("", "1.3.6.1.4.1.9.9.68.1.2.2.1.2."+i, int64(p.VLAN))
		}
		if p.Trunk {
			a.Int("", "1.3.6.1.4.1.9.9.46.1.6.1.1.14."+i, 1)
		}
	}
}

// CiscoVLAN adds a VLAN and its bridge table (port -> MACs) in context vlan-<id>.
func (a *Agent) CiscoVLAN(id int, name string, fdb map[int][]string) {
	v := strconv.Itoa(id)
	a.Int("", "1.3.6.1.4.1.9.9.46.1.3.1.1.2.1."+v, 1)
	a.Str("", "1.3.6.1.4.1.9.9.46.1.3.1.1.4.1."+v, name)
	ctx := "vlan-" + v
	for ifi, macs := range fdb {
		bp := strconv.Itoa(ifi + 100)
		a.Int(ctx, "1.3.6.1.2.1.17.1.4.1.2."+bp, int64(ifi))
		for _, m := range macs {
			a.Int(ctx, "1.3.6.1.2.1.17.4.3.1.2."+MACIndex(m), int64(ifi+100))
			a.Int(ctx, "1.3.6.1.2.1.17.4.3.1.3."+MACIndex(m), 3)
		}
	}
}

// ARP adds an ARP entry on ifIndex.
func (a *Agent) ARP(ifi int, ip, mac string) {
	a.Bytes("", "1.3.6.1.2.1.4.22.1.2."+strconv.Itoa(ifi)+"."+ip, MAC(mac))
}

// CDP adds a CDP neighbour on ifIndex.
func (a *Agent) CDP(ifi, n int, deviceID, port, platform, ip string) {
	idx := strconv.Itoa(ifi) + "." + strconv.Itoa(n)
	a.Str("", "1.3.6.1.4.1.9.9.23.1.2.1.1.6."+idx, deviceID)
	a.Str("", "1.3.6.1.4.1.9.9.23.1.2.1.1.7."+idx, port)
	a.Str("", "1.3.6.1.4.1.9.9.23.1.2.1.1.8."+idx, platform)
	if ip != "" {
		a.Int("", "1.3.6.1.4.1.9.9.23.1.2.1.1.3."+idx, 1)
		a.Bytes("", "1.3.6.1.4.1.9.9.23.1.2.1.1.4."+idx, net.ParseIP(ip).To4())
	}
}

// LLDP adds an LLDP neighbour on local port number lp (= ifIndex here).
func (a *Agent) LLDP(lp, n int, sysName, portID, chassisMAC, ip string) {
	idx := "0." + strconv.Itoa(lp) + "." + strconv.Itoa(n)
	a.Int("", "1.0.8802.1.1.2.1.4.1.1.4."+idx, 4)
	a.Bytes("", "1.0.8802.1.1.2.1.4.1.1.5."+idx, MAC(chassisMAC))
	a.Int("", "1.0.8802.1.1.2.1.4.1.1.6."+idx, 5)
	a.Str("", "1.0.8802.1.1.2.1.4.1.1.7."+idx, portID)
	a.Str("", "1.0.8802.1.1.2.1.4.1.1.9."+idx, sysName)
	a.Str("", "1.0.8802.1.1.2.1.4.1.1.10."+idx, "Access point firmware 7.1\nbuild 22")
	if ip != "" {
		a.Int("", "1.0.8802.1.1.2.1.4.2.1.3."+idx+".1.4."+ip, 2)
	}
}
