// NetSleuth discovers a network over SNMP the way NeDi does (start at a
// switch, follow its CDP/LLDP neighbours), keeps an inventory of every
// network device, tracks every end device by MAC address to its switch port,
// and keeps the history: what is new, what moved, what went down.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/alerts"
	"github.com/xXDasGoGXx/NetSleuth/internal/collect"
	"github.com/xXDasGoGXx/NetSleuth/internal/config"
	"github.com/xXDasGoGXx/NetSleuth/internal/inventory"
	"github.com/xXDasGoGXx/NetSleuth/internal/model"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
	"github.com/xXDasGoGXx/NetSleuth/internal/store"
)

var (
	version  = "0.1.0-dev"
	revision = ""
)

func shortRev() string {
	if len(revision) > 12 {
		return revision[:12]
	}
	return revision
}

const usage = `NetSleuth: network discovery, inventory and device tracking over SNMP.

Usage:
  netsleuth serve      [-config FILE]        discover every interval and serve the web UI
  netsleuth discover   [-config FILE]        run one discovery now and print what changed
  netsleuth find       [-config FILE] TEXT   where is a MAC, IP, name or vendor plugged in
  netsleuth snmp-test  [-config FILE] ADDR   try every credential against one device
  netsleuth alert-test [-config FILE]        send one test alert to the configured destinations
  netsleuth healthcheck [-config FILE]       exit 0 when the web server answers
  netsleuth demo [-listen ADDR]              serve a made-up network to try the web UI
  netsleuth version

The config comes from $NETSLEUTH_CONFIG_JSON (the JSON itself) when set and no -config is given;
otherwise from the file $NETSLEUTH_CONFIG or /etc/netsleuth/netsleuth.json.
`

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "version" || cmd == "--version" || cmd == "-v" {
		fmt.Printf("%s (%s)\n", "v"+strings.TrimPrefix(version, "v"), shortRev())
		return
	}
	if cmd == "demo" {
		listen := "127.0.0.1:8788"
		if len(args) == 2 && args[0] == "-listen" {
			listen = args[1]
		}
		runDemo(listen)
		return
	}
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		fmt.Print(usage)
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	def := os.Getenv("NETSLEUTH_CONFIG")
	if def == "" {
		def = "/etc/netsleuth/netsleuth.json"
	}
	cfgPath := fs.String("config", def, "config file")
	_ = fs.Parse(flagsFirst(args))
	explicit := false
	fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "config" })
	var cfg *config.Config
	var err error
	if js := os.Getenv(config.EnvJSON); js != "" && !explicit {
		cfg, err = config.Parse([]byte(js), config.EnvJSON, nil)
	} else {
		cfg, err = config.Load(*cfgPath, nil)
	}
	if err != nil {
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "serve":
		serve(ctx, cfg)
	case "discover":
		e := open(cfg)
		ev, err := e.RunOnce(ctx)
		printRun(e, ev)
		if err != nil {
			fatal(err)
		}
	case "find":
		if fs.NArg() == 0 {
			fatal(errors.New("find: give a MAC, IP, name, vendor or port"))
		}
		find(open(cfg), strings.Join(fs.Args(), " "))
	case "snmp-test":
		if fs.NArg() != 1 {
			fatal(errors.New("snmp-test: give one device address"))
		}
		snmpTest(ctx, cfg, fs.Arg(0))
	case "alert-test":
		if !cfg.AlertCfg.Enabled() {
			fatal(errors.New("alert-test: no alert destination in the config"))
		}
		a := alerts.New(cfg.AlertCfg, cfg.Name)
		_, err := a.Notify(ctx, []model.Event{{Time: time.Now(), Severity: "warning", Kind: "test",
			Summary: "Test alert from NetSleuth: if you can read this, alerts reach you."}})
		if err != nil {
			fatal(err)
		}
		fmt.Println("ALERT_TEST=SENT to", strings.Join(cfg.AlertCfg.Destinations(), ", "))
	case "healthcheck":
		cl := http.Client{Timeout: 5 * time.Second}
		host := cfg.Listen
		if strings.HasPrefix(host, "0.0.0.0:") || strings.HasPrefix(host, ":") {
			host = "127.0.0.1:" + host[strings.LastIndex(host, ":")+1:]
		}
		resp, err := cl.Get("http://" + host + "/healthz")
		if err != nil || resp.StatusCode != 200 {
			fatal(fmt.Errorf("unhealthy: %v", err))
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

// flagsFirst lets "-config FILE" come after the other arguments too
// ("netsleuth find 3c7c -config x.json").
func flagsFirst(args []string) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-config" || a == "--config" {
			flags = append(flags, a)
			if i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-config=") || strings.HasPrefix(a, "--config=") {
			flags = append(flags, a)
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "netsleuth:", err)
	os.Exit(1)
}

func open(cfg *config.Config) *Engine {
	st, err := store.Open(cfg.StateDir)
	if err != nil {
		fatal(err)
	}
	oui := inventory.LoadOUI(inventory.DefaultOUIFiles...)
	return newEngine(cfg, st, defaultWalker(cfg), oui)
}

func serve(ctx context.Context, cfg *config.Config) {
	e := open(cfg)
	srv := &http.Server{Addr: cfg.Listen, Handler: e.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second}
	dest := "off"
	if d := cfg.AlertCfg.Destinations(); len(d) > 0 {
		dest = strings.Join(d, ", ")
	}
	for _, sk := range cfg.Skipped {
		log.Print(sk)
	}
	log.Printf("NetSleuth %s (%s) listening on http://%s; every %s from %s; alerts: %s; %d OUI entries",
		version, shortRev(), cfg.Listen, cfg.IntervalDur, strings.Join(cfg.Seeds, ", "), dest, e.oui.Len())
	go e.Loop(ctx)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatal(err)
	}
}

func printRun(e *Engine, ev []model.Event) {
	e.st.Read(func(st *store.State) {
		fmt.Printf("Run %d at %s, %.1fs\n\n", st.Runs, st.LastRun.Local().Format("2006-01-02 15:04:05"), st.LastRunSeconds)
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "DEVICE\tADDRESS\tMODEL\tSOFTWARE\tPORTS UP\tNEIGHBOURS\tMACS\tARP\tSTATE")
		for _, d := range st.SortedDevices() {
			r := rowOf(d, 0)
			state := "ok"
			if !d.Reachable {
				state = "NOT ANSWERING"
			} else if len(d.Problems) > 0 {
				state = fmt.Sprintf("%d problem(s)", len(d.Problems))
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d\t%d\t%d\t%d\t%s\n", d.ID, d.Address, strings.TrimSpace(d.Vendor+" "+d.Model), d.Software,
				r.PortsUp, r.Ports, len(d.Neighbors), len(d.FDB), len(d.ARP), state)
		}
		tw.Flush()
		for _, d := range st.SortedDevices() {
			for _, p := range d.Problems {
				fmt.Printf("  %s: %s\n", d.ID, p)
			}
		}
		for _, s := range st.Skipped {
			fmt.Printf("  not polled: %s %s (seen on %s): %s\n", s.Name, s.Address, s.Seen, s.Why)
		}
		now := 0
		for _, n := range st.Nodes {
			if n.LastSeen.Equal(st.LastRun) {
				now++
			}
		}
		fmt.Printf("\nEnd devices seen now: %d (known in total: %d)\n", now, len(st.Nodes))
	})
	if len(ev) > 0 {
		fmt.Println("\nEvents:")
		for _, x := range ev {
			fmt.Printf("  [%s] %s\n", x.Severity, x.Summary)
		}
	}
}

func find(e *Engine, q string) {
	var hits []*model.Node
	e.st.Read(func(st *store.State) {
		for _, n := range st.SortedNodes() {
			if matchNode(n, q) {
				hits = append(hits, n)
			}
		}
	})
	if len(hits) == 0 {
		fmt.Println("nothing matches", q)
		os.Exit(1)
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].LastSeen.After(hits[j].LastSeen) })
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "MAC\tIP\tNAME\tVENDOR\tWHERE\tVLAN\tLAST SEEN")
	for _, n := range hits {
		vendor := n.Vendor
		if n.Randomized {
			vendor = "(private address)"
		}
		where := n.Location.Device + " " + n.Location.Port
		if n.Location.Shared {
			where += " (shared)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", n.MAC, n.IP, n.Name, vendor, where, n.Location.VLAN, n.LastSeen.Local().Format("2006-01-02 15:04"))
	}
	tw.Flush()
}

func snmpTest(ctx context.Context, cfg *config.Config, addr string) {
	c := collect.Collector{SNMP: defaultWalker(cfg)}
	ok := false
	for _, cr := range cfg.Creds {
		_, vals, err := c.Probe(ctx, addr, []snmp.Credential{cr})
		if err != nil {
			fmt.Printf("%-20s FAIL  %v\n", cr.Name, err)
			continue
		}
		name, descr := "", ""
		for _, v := range vals {
			switch strings.Trim(v.OID, ".") {
			case "1.3.6.1.2.1.1.5.0":
				name = v.String()
			case "1.3.6.1.2.1.1.1.0":
				descr = v.String()
			}
		}
		if len(descr) > 80 {
			descr = descr[:77] + "..."
		}
		fmt.Printf("%-20s OK    %s: %s\n", cr.Name, name, descr)
		ok = true
	}
	if !ok {
		os.Exit(1)
	}
}
