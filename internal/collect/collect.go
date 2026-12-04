// Package collect reads one device over SNMP: identity, hardware, interfaces,
// VLANs, ARP, the MAC address table and CDP/LLDP neighbours. Every table is
// optional: a device that lacks one simply has none, and a table that fails is
// noted in Problems without spoiling the rest.
package collect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/model"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
)

const (
	oidSystem      = "1.3.6.1.2.1.1"
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysUpTime   = "1.3.6.1.2.1.1.3.0"
	oidSysContact  = "1.3.6.1.2.1.1.4.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidSysLocation = "1.3.6.1.2.1.1.6.0"

	oidIfTable  = "1.3.6.1.2.1.2.2.1"
	oidIfXTable = "1.3.6.1.2.1.31.1.1.1"

	oidEntPhys = "1.3.6.1.2.1.47.1.1.1.1"

	oidIPNetToMediaPhys = "1.3.6.1.2.1.4.22.1.2"
	oidIPNetToPhysPhys  = "1.3.6.1.2.1.4.35.1.4"

	oidBasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2"
	oidTpFdbPort       = "1.3.6.1.2.1.17.4.3.1.2"
	oidTpFdbStatus     = "1.3.6.1.2.1.17.4.3.1.3"
	oidQTpFdbPort      = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	oidQPvid           = "1.3.6.1.2.1.17.7.1.4.5.1.1"
	oidQVlanName       = "1.3.6.1.2.1.17.7.1.4.3.1.1"

	oidCiscoVtpVlanState = "1.3.6.1.4.1.9.9.46.1.3.1.1.2"
	oidCiscoVtpVlanName  = "1.3.6.1.4.1.9.9.46.1.3.1.1.4"
	oidCiscoTrunkStatus  = "1.3.6.1.4.1.9.9.46.1.6.1.1.14"
	oidCiscoVmVlan       = "1.3.6.1.4.1.9.9.68.1.2.2.1.2"
	oidCDPCache          = "1.3.6.1.4.1.9.9.23.1.2.1.1"

	oidLLDPLocPortID   = "1.0.8802.1.1.2.1.3.7.1.3"
	oidLLDPRem         = "1.0.8802.1.1.2.1.4.1.1"
	oidLLDPRemManIfSub = "1.0.8802.1.1.2.1.4.2.1.3"
)

// Walker is the part of snmp.Runner the collector needs (tests fake it).
type Walker interface {
	Walk(ctx context.Context, host string, cred snmp.Credential, context, oid string) ([]snmp.Value, error)
	Get(ctx context.Context, host string, cred snmp.Credential, oids ...string) ([]snmp.Value, error)
}

type Collector struct {
	SNMP Walker
	// SkipFDB leaves out the MAC table (routers and firewalls without one).
	MaxVLANs int
}

// Probe returns the first credential the agent answers, with its system group.
func (c Collector) Probe(ctx context.Context, addr string, creds []snmp.Credential) (snmp.Credential, []snmp.Value, error) {
	var lastErr error = errors.New("no credentials configured")
	for _, cr := range creds {
		vals, err := c.SNMP.Get(ctx, addr, cr, oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysContact, oidSysName, oidSysLocation)
		if err == nil && len(vals) > 0 {
			return cr, vals, nil
		}
		if err == nil {
			err = errors.New("agent returned nothing")
		}
		lastErr = err
	}
	return snmp.Credential{}, nil, lastErr
}

// Collect reads everything about one device.
func (c Collector) Collect(ctx context.Context, addr string, creds []snmp.Credential) *model.Device {
	start := time.Now()
	d := &model.Device{ID: addr, Address: addr, Collected: start.UTC()}
	cred, sys, err := c.Probe(ctx, addr, creds)
	if err != nil {
		d.Problems = append(d.Problems, "not answering SNMP: "+err.Error())
		d.Seconds = time.Since(start).Seconds()
		return d
	}
	d.Reachable = true
	d.Credential = cred.Name
	for _, v := range sys {
		switch strings.Trim(v.OID, ".") {
		case oidSysDescr:
			d.Descr = v.String()
		case oidSysObjectID:
			d.ObjectID = strings.TrimSpace(v.Text)
		case oidSysUpTime:
			d.UptimeSecs = v.Int() / 100
		case oidSysContact:
			d.Contact = v.String()
		case oidSysName:
			d.Name = v.String()
		case oidSysLocation:
			d.Location = v.String()
		}
	}
	if d.Name != "" {
		d.ID = CleanName(d.Name) // "isrc1111.isrc1111.org" -> "isrc1111", as CDP names it
	}
	d.Vendor = VendorFromObjectID(d.ObjectID)
	d.Software = SoftwareFromDescr(d.Descr)

	walk := func(what, oid, vctx string) []snmp.Value {
		vals, err := c.SNMP.Walk(ctx, addr, cred, vctx, oid)
		if err != nil && vctx != "" && errors.Is(err, snmp.ErrNoContext) {
			return vals
		}
		if err != nil {
			d.Problems = append(d.Problems, fmt.Sprintf("%s: %v", what, err))
		}
		return vals
	}

	c.entity(d, walk)
	c.interfaces(d, walk)
	c.arp(d, walk)
	c.neighbors(d, walk)
	c.vlansAndFDB(ctx, d, walk)

	sort.Slice(d.Interfaces, func(i, j int) bool { return d.Interfaces[i].Index < d.Interfaces[j].Index })
	d.Seconds = time.Since(start).Seconds()
	return d
}

type walkFn func(what, oid, vctx string) []snmp.Value

var entClass = map[int64]string{1: "other", 2: "unknown", 3: "chassis", 4: "backplane", 5: "container", 6: "power supply", 7: "fan", 8: "sensor", 9: "module", 10: "port", 11: "stack", 12: "cpu"}

func (c Collector) entity(d *model.Device, walk walkFn) {
	cols := map[string][]snmp.Value{}
	for _, col := range []string{"2", "5", "10", "11", "13"} {
		cols[col] = walk("hardware (ENTITY-MIB)", oidEntPhys+"."+col, "")
		if col == "2" && len(cols[col]) == 0 {
			return // no ENTITY-MIB: skip the rest
		}
	}
	byIdx := map[string]*model.Module{}
	get := func(idx string) *model.Module {
		m := byIdx[idx]
		if m == nil {
			n, _ := strconv.Atoi(idx)
			m = &model.Module{Index: n}
			byIdx[idx] = m
		}
		return m
	}
	for col, vals := range cols {
		for idx, v := range snmp.Column(vals, oidEntPhys+"."+col) {
			m := get(idx)
			switch col {
			case "2":
				m.Descr = v.String()
			case "5":
				m.Class = entClass[v.Int()]
			case "10":
				m.Software = v.String()
			case "11":
				m.Serial = v.String()
			case "13":
				m.Model = v.String()
			}
		}
	}
	for _, m := range byIdx {
		if m.Serial == "" || m.Class == "port" || m.Class == "sensor" {
			continue
		}
		d.Modules = append(d.Modules, *m)
	}
	sort.Slice(d.Modules, func(i, j int) bool { return d.Modules[i].Index < d.Modules[j].Index })
	for _, m := range d.Modules {
		if m.Class == "chassis" {
			d.Model, d.Serial = m.Model, m.Serial
			if d.Software == "" {
				d.Software = m.Software
			}
			break
		}
	}
	if d.Model == "" && len(d.Modules) > 0 {
		d.Model, d.Serial = d.Modules[0].Model, d.Modules[0].Serial
	}
}

var operNames = map[int64]string{1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}
var adminNames = map[int64]string{1: "up", 2: "down", 3: "testing"}

// physicalTypes are IANA ifTypes of real ports: ethernetCsmacd, gigabit,
// fastEther, fastEtherFX, ieee80211, and a few WAN types.
var physicalTypes = map[int64]bool{6: true, 62: true, 69: true, 117: true, 71: true, 7: true, 94: true, 23: false}

func (c Collector) interfaces(d *model.Device, walk walkFn) {
	ift := snmp.Table(walk("interfaces", oidIfTable, ""), oidIfTable)
	ifx := snmp.Table(walk("interface names", oidIfXTable, ""), oidIfXTable)
	idxs := map[string]bool{}
	for _, col := range ift {
		for idx := range col {
			idxs[idx] = true
		}
	}
	for idx := range idxs {
		n, err := strconv.Atoi(idx)
		if err != nil {
			continue
		}
		it := model.Interface{Index: n}
		it.Descr = ift["2"][idx].String()
		it.Type = int(ift["3"][idx].Int())
		it.SpeedMbps = ift["5"][idx].Int() / 1_000_000
		it.MAC = ift["6"][idx].MAC()
		it.Admin = adminNames[ift["7"][idx].Int()]
		it.Oper = operNames[ift["8"][idx].Int()]
		if lc := ift["9"][idx].Int(); lc > 0 {
			it.LastChange = lc / 100
		}
		it.InOctets = ift["10"][idx].Uint()
		it.InDiscards = ift["13"][idx].Uint()
		it.InErrors = ift["14"][idx].Uint()
		it.OutOctets = ift["16"][idx].Uint()
		it.OutDiscards = ift["19"][idx].Uint()
		it.OutErrors = ift["20"][idx].Uint()
		if v, ok := ifx["1"][idx]; ok && v.String() != "" {
			it.Name = v.String()
		} else {
			it.Name = it.Descr
		}
		if v, ok := ifx["6"][idx]; ok {
			it.InOctets = v.Uint()
		}
		if v, ok := ifx["10"][idx]; ok {
			it.OutOctets = v.Uint()
		}
		if v, ok := ifx["15"][idx]; ok && v.Int() > 0 {
			it.SpeedMbps = v.Int()
		}
		it.Alias = ifx["18"][idx].String()
		it.Physical = physicalTypes[int64(it.Type)] && !strings.HasPrefix(strings.ToLower(it.Name), "vlan")
		d.Interfaces = append(d.Interfaces, it)
	}
}

func (d2 *devIndex) ifName(idx int) string {
	if it, ok := d2.byIdx[idx]; ok {
		return it.Name
	}
	if idx == 0 {
		return ""
	}
	return "ifIndex " + strconv.Itoa(idx)
}

type devIndex struct{ byIdx map[int]model.Interface }

func index(d *model.Device) *devIndex {
	x := &devIndex{byIdx: map[int]model.Interface{}}
	for _, it := range d.Interfaces {
		x.byIdx[it.Index] = it
	}
	return x
}

func (c Collector) arp(d *model.Device, walk walkFn) {
	seen := map[string]bool{}
	for idx, v := range snmp.Column(walk("ARP table", oidIPNetToMediaPhys, ""), oidIPNetToMediaPhys) {
		parts := strings.SplitN(idx, ".", 2)
		if len(parts) != 2 {
			continue
		}
		ip := net.IP(snmp.IndexBytes(parts[1]))
		mac := v.MAC()
		if ip.To4() == nil || mac == "" || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
			continue
		}
		ifi, _ := strconv.Atoi(parts[0])
		key := ip.String() + mac
		if seen[key] {
			continue
		}
		seen[key] = true
		d.ARP = append(d.ARP, model.ARPEntry{IfIndex: ifi, IP: ip.String(), MAC: mac})
	}
	if len(d.ARP) > 0 {
		sort.Slice(d.ARP, func(i, j int) bool { return ipLess(d.ARP[i].IP, d.ARP[j].IP) })
		return
	}
	// Newer agents only fill the address-family-independent table.
	for idx, v := range snmp.Column(walk("ARP table (IP-MIB)", oidIPNetToPhysPhys, ""), oidIPNetToPhysPhys) {
		p := strings.Split(idx, ".")
		// ifIndex . addrType(1=ipv4) . len(4) . a.b.c.d
		if len(p) != 7 || p[1] != "1" || p[2] != "4" {
			continue
		}
		ip := net.IP(snmp.IndexBytes(strings.Join(p[3:], ".")))
		mac := v.MAC()
		if ip == nil || mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		ifi, _ := strconv.Atoi(p[0])
		d.ARP = append(d.ARP, model.ARPEntry{IfIndex: ifi, IP: ip.String(), MAC: mac})
	}
	sort.Slice(d.ARP, func(i, j int) bool { return ipLess(d.ARP[i].IP, d.ARP[j].IP) })
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

func (c Collector) neighbors(d *model.Device, walk walkFn) {
	ix := index(d)
	// CDP: index ifIndex.deviceIndex; columns 3 addressType, 4 address,
	// 6 deviceId, 7 devicePort, 8 platform.
	cdp := snmp.Table(walk("CDP neighbours", oidCDPCache, ""), oidCDPCache)
	for idx, id := range cdp["6"] {
		ifs, _, _ := strings.Cut(idx, ".")
		ifi, _ := strconv.Atoi(ifs)
		n := model.Neighbor{Protocol: "cdp", LocalIfIndex: ifi, LocalPort: ix.ifName(ifi),
			RemoteName: CleanName(id.String()), RemotePort: model.ShortPort(cdp["7"][idx].String()), RemoteModel: cdp["8"][idx].String()}
		if a, ok := cdp["4"][idx]; ok && len(a.Raw) == 4 && cdp["3"][idx].Int() == 1 {
			n.RemoteAddr = net.IP(a.Raw).String()
		}
		d.Neighbors = append(d.Neighbors, n)
	}

	// LLDP: index timeMark.localPortNum.remIndex.
	rem := snmp.Table(walk("LLDP neighbours", oidLLDPRem, ""), oidLLDPRem)
	if len(rem) > 0 {
		locPort := map[string]int{}
		for lp, v := range snmp.Column(walk("LLDP local ports", oidLLDPLocPortID, ""), oidLLDPLocPortID) {
			name := v.String()
			for _, it := range d.Interfaces {
				if name != "" && (strings.EqualFold(it.Name, name) || strings.EqualFold(it.Descr, name)) {
					locPort[lp] = it.Index
				}
			}
		}
		man := map[string]string{}
		for idx := range snmp.Column(walk("LLDP management addresses", oidLLDPRemManIfSub, ""), oidLLDPRemManIfSub) {
			p := strings.Split(idx, ".")
			// t.port.rem.subtype(1=ipv4).len(4).a.b.c.d
			if len(p) == 9 && p[3] == "1" && p[4] == "4" {
				man[strings.Join(p[:3], ".")] = net.IP(snmp.IndexBytes(strings.Join(p[5:], "."))).String()
			}
		}
		for idx, sysName := range rem["9"] {
			p := strings.Split(idx, ".")
			if len(p) != 3 {
				continue
			}
			ifi, ok := locPort[p[1]]
			if !ok {
				ifi, _ = strconv.Atoi(p[1]) // most agents number LLDP ports by ifIndex
			}
			n := model.Neighbor{Protocol: "lldp", LocalIfIndex: ifi, LocalPort: ix.ifName(ifi),
				RemoteName: CleanName(sysName.String()), RemoteModel: firstLine(rem["10"][idx].String()),
				RemoteAddr: man[idx]}
			// portId subtype 3 = MAC, 5 = interfaceName, 7 = local
			if v := rem["7"][idx]; rem["6"][idx].Int() == 3 {
				n.RemotePort = v.MAC()
			} else {
				n.RemotePort = model.ShortPort(v.String())
			}
			if pd := rem["8"][idx].String(); pd != "" && (n.RemotePort == "" || rem["6"][idx].Int() == 3) {
				n.RemotePort = model.ShortPort(pd)
			}
			if rem["4"][idx].Int() == 4 { // chassis id is a MAC
				n.RemoteMAC = rem["5"][idx].MAC()
			}
			if n.RemoteName == "" {
				n.RemoteName = firstNonEmpty(n.RemoteMAC, n.RemoteAddr)
			}
			if dupCDP(d.Neighbors, n) {
				continue
			}
			d.Neighbors = append(d.Neighbors, n)
		}
	}
	sort.Slice(d.Neighbors, func(i, j int) bool {
		if d.Neighbors[i].LocalIfIndex != d.Neighbors[j].LocalIfIndex {
			return d.Neighbors[i].LocalIfIndex < d.Neighbors[j].LocalIfIndex
		}
		return d.Neighbors[i].RemoteName < d.Neighbors[j].RemoteName
	})
}

// dupCDP: the same neighbour on the same port already known from CDP.
func dupCDP(list []model.Neighbor, n model.Neighbor) bool {
	for i, o := range list {
		if o.LocalIfIndex == n.LocalIfIndex && strings.EqualFold(o.RemoteName, n.RemoteName) {
			list[i].Protocol = "cdp+lldp"
			if list[i].RemoteAddr == "" {
				list[i].RemoteAddr = n.RemoteAddr
			}
			if list[i].RemoteMAC == "" {
				list[i].RemoteMAC = n.RemoteMAC
			}
			return true
		}
	}
	return false
}

// isSwitch: a Catalyst or other device that says it is a switch (a router
// without per-VLAN bridge tables is normal and not worth a warning).
func isSwitch(d *model.Device) bool {
	l := strings.ToLower(d.Descr + " " + d.Model)
	return strings.Contains(l, "switch") || strings.Contains(l, "catalyst") || strings.Contains(l, "ws-c")
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (c Collector) vlansAndFDB(ctx context.Context, d *model.Device, walk walkFn) {
	ix := index(d)
	cisco := strings.HasPrefix(strings.Trim(d.ObjectID, "."), "1.3.6.1.4.1.9.")
	setVLAN := func(ifi, vlan int, trunk bool) {
		for i := range d.Interfaces {
			if d.Interfaces[i].Index == ifi {
				if vlan > 0 {
					d.Interfaces[i].VLAN = vlan
				}
				if trunk {
					d.Interfaces[i].Trunk = true
				}
			}
		}
	}
	var vlans []int
	if cisco {
		states := snmp.Column(walk("VLANs", oidCiscoVtpVlanState, ""), oidCiscoVtpVlanState)
		names := snmp.Column(walk("VLAN names", oidCiscoVtpVlanName, ""), oidCiscoVtpVlanName)
		for idx, st := range states {
			_, vs, _ := strings.Cut(idx, ".")
			v, err := strconv.Atoi(vs)
			if err != nil || st.Int() != 1 || (v >= 1002 && v <= 1005) {
				continue
			}
			vlans = append(vlans, v)
			d.VLANs = append(d.VLANs, model.VLAN{ID: v, Name: names[idx].String()})
		}
		for idx, v := range snmp.Column(walk("access VLANs", oidCiscoVmVlan, ""), oidCiscoVmVlan) {
			ifi, _ := strconv.Atoi(idx)
			setVLAN(ifi, int(v.Int()), false)
		}
		for idx, v := range snmp.Column(walk("trunks", oidCiscoTrunkStatus, ""), oidCiscoTrunkStatus) {
			ifi, _ := strconv.Atoi(idx)
			if v.Int() == 1 {
				setVLAN(ifi, 0, true)
			}
		}
	} else {
		for idx, v := range snmp.Column(walk("VLAN names", oidQVlanName, ""), oidQVlanName) {
			id, err := strconv.Atoi(idx)
			if err == nil {
				vlans = append(vlans, id)
				d.VLANs = append(d.VLANs, model.VLAN{ID: id, Name: v.String()})
			}
		}
	}
	sort.Ints(vlans)
	sort.Slice(d.VLANs, func(i, j int) bool { return d.VLANs[i].ID < d.VLANs[j].ID })

	addFDB := func(vlan int, bpToIf map[string]int, port map[string]snmp.Value, status map[string]snmp.Value, qbridge bool) {
		for idx, p := range port {
			macIdx := idx
			v := vlan
			if qbridge { // fdbId.mac
				fid, rest, ok := strings.Cut(idx, ".")
				if !ok {
					continue
				}
				macIdx = rest
				v, _ = strconv.Atoi(fid)
			}
			mac := snmp.IndexBytes(macIdx)
			if len(mac) != 6 {
				continue
			}
			ifi, ok := bpToIf[strconv.FormatInt(p.Int(), 10)]
			if !ok || ifi == 0 {
				continue
			}
			st := 3
			if s, ok := status[idx]; ok {
				st = int(s.Int())
			}
			if st == 4 || st == 5 { // the switch's own MACs
				continue
			}
			d.FDB = append(d.FDB, model.FDBEntry{MAC: snmp.FormatMAC(mac), VLAN: v, IfIndex: ifi, Status: st})
		}
	}
	bridgePorts := func(vctx string) map[string]int {
		m := map[string]int{}
		for bp, v := range snmp.Column(walk("bridge ports", oidBasePortIfIndex, vctx), oidBasePortIfIndex) {
			m[bp] = int(v.Int())
		}
		return m
	}

	defaultContext := func() {
		bp := bridgePorts("")
		if len(bp) == 0 {
			return
		}
		q := snmp.Column(walk("MAC table (Q-BRIDGE)", oidQTpFdbPort, ""), oidQTpFdbPort)
		if len(q) > 0 {
			addFDB(0, bp, q, nil, true)
		} else {
			addFDB(0, bp, snmp.Column(walk("MAC table", oidTpFdbPort, ""), oidTpFdbPort),
				snmp.Column(walk("MAC table status", oidTpFdbStatus, ""), oidTpFdbStatus), false)
		}
		for idx, v := range snmp.Column(walk("port VLANs", oidQPvid, ""), oidQPvid) {
			if ifi, ok := bp[idx]; ok {
				setVLAN(ifi, int(v.Int()), false)
			}
		}
	}
	if cisco && len(vlans) > 0 {
		max := c.MaxVLANs
		if max <= 0 {
			max = 64
		}
		failed := 0
		for i, v := range vlans {
			if i >= max {
				d.Problems = append(d.Problems, fmt.Sprintf("MAC table: only the first %d VLANs read", max))
				break
			}
			if ctx.Err() != nil {
				return
			}
			vctx := "vlan-" + strconv.Itoa(v)
			before := len(d.Problems)
			bp := bridgePorts(vctx)
			if len(bp) == 0 {
				if len(d.Problems) > before {
					failed++
				}
				continue
			}
			addFDB(v, bp, snmp.Column(walk("MAC table", oidTpFdbPort, vctx), oidTpFdbPort),
				snmp.Column(walk("MAC table status", oidTpFdbStatus, vctx), oidTpFdbStatus), false)
		}
		if len(d.FDB) == 0 {
			// Routers with a few switch ports (ISR) keep one table in the default context.
			defaultContext()
		}
		if failed > 0 && len(d.FDB) == 0 && isSwitch(d) {
			d.Problems = append(d.Problems, "MAC table: the switch refused the per-VLAN context; the SNMP group needs `context vlan- match prefix`")
		}
	} else {
		defaultContext()
	}
	_ = ix
	sort.Slice(d.FDB, func(i, j int) bool {
		if d.FDB[i].IfIndex != d.FDB[j].IfIndex {
			return d.FDB[i].IfIndex < d.FDB[j].IfIndex
		}
		return d.FDB[i].MAC < d.FDB[j].MAC
	})
}

var reVersion = regexp.MustCompile(`(?i)\bVersion:?\s+([0-9][^\s,;]*)`)

// SoftwareFromDescr pulls "16.12.14" out of "Cisco IOS ... Version 16.12.14, RELEASE".
func SoftwareFromDescr(s string) string {
	if m := reVersion.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

// CleanName drops the domain and serial decorations CDP adds: "sw1.lan(FOC123)" -> "sw1".
func CleanName(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '('); i > 0 {
		s = s[:i]
	}
	if net.ParseIP(s) == nil {
		if i := strings.IndexByte(s, '.'); i > 0 {
			s = s[:i]
		}
	}
	return s
}

var enterprises = map[string]string{
	"9": "Cisco", "11": "HPE", "2636": "Juniper", "4526": "Netgear", "41112": "Ubiquiti", "14988": "MikroTik",
	"8072": "net-snmp (Linux)", "311": "Microsoft", "674": "Dell", "6876": "VMware", "12356": "Fortinet",
	"25461": "Palo Alto", "2011": "Huawei", "1916": "Extreme", "6486": "Nokia/Alcatel", "3375": "F5",
	"171": "D-Link", "11863": "TP-Link", "3955": "Linksys", "30065": "Arista", "14823": "Aruba",
	"25053": "Ruckus", "8741": "SonicWall", "10002": "Ubiquiti", "12325": "pfSense/FreeBSD", "6574": "Synology",
	"24681": "QNAP", "5951": "Netscaler", "2021": "UCD-SNMP (Linux)", "18334": "Konica Minolta", "1602": "Canon",
	"2435": "Brother", "1248": "Epson", "367": "Ricoh", "641": "Lexmark", "253": "Xerox",
}

// VendorFromObjectID names the maker from the sysObjectID enterprise number.
func VendorFromObjectID(oid string) string {
	oid = strings.Trim(oid, ".")
	const pfx = "1.3.6.1.4.1."
	if !strings.HasPrefix(oid, pfx) {
		return ""
	}
	ent, _, _ := strings.Cut(oid[len(pfx):], ".")
	if v, ok := enterprises[ent]; ok {
		return v
	}
	return "enterprise " + ent
}
