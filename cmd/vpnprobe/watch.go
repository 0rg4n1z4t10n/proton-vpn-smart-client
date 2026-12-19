package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/probe"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

func cmdWatch(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	src := &source{g: g}
	src.addFlags(fs)
	cfgPath := fs.String("config", "", "domain sets file (JSON)")
	once := fs.Bool("once", false, "probe every set once, print the choices and exit")
	asJSON := fs.Bool("json", false, "print events as JSON lines")
	allTiers := fs.Bool("all-tiers", false, "include servers your plan can't use")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: vpnprobe watch -config sets.json [flags]

Probes each domain set on its own interval and reports when a set moves to a
new best server. See docs/domain-sets.md for the file format.

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		fs.Usage()
		return errors.New("watch: -config is required")
	}
	cfg, err := probe.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if !*allTiers {
		if t := src.maxTier(ctx); t != nil {
			for i := range cfg.Sets {
				if cfg.Sets[i].Probe.Filter.MaxTier == nil {
					cfg.Sets[i].Probe.Filter.MaxTier = t
				}
			}
		}
	}
	key, err := src.key(ctx)
	if err != nil {
		return err
	}
	var lastList time.Time
	var cached []proton.LogicalServer
	sched := &probe.Scheduler{
		Engine: &probe.Engine{Connector: &probe.WireGuardConnector{PrivateKey: key, Logf: verboseLog(g)}},
		Config: cfg,
		Servers: func(ctx context.Context) ([]proton.LogicalServer, error) {
			if cached != nil && time.Since(lastList) < 10*time.Minute {
				return cached, nil
			}
			l, err := src.servers(ctx)
			if err == nil {
				cached, lastList = l, time.Now()
			} else if cached != nil {
				g.logf("server list refresh failed, keeping the old one: %v", err)
				return cached, nil
			}
			return l, err
		},
		OnChange: func(c probe.Change) {
			if *asJSON {
				_ = writeJSON(os.Stdout, map[string]any{"event": "switch", "change": c})
				return
			}
			from := "nothing"
			if c.From != nil {
				from = c.From.Name
			}
			to := "nothing"
			if c.To != nil {
				to = c.To.Name
			}
			fmt.Printf("%s  %-16s %s -> %s  (%s)\n", c.At.Local().Format(time.TimeOnly), c.Set, from, to, c.Reason)
		},
		OnResult: func(set string, r *probe.Result, err error) {
			if *asJSON {
				ev := map[string]any{"event": "probe", "set": set, "result": r}
				if err != nil {
					ev["error"] = err.Error()
				}
				_ = writeJSON(os.Stdout, ev)
				return
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s  %-16s probe failed: %v\n", time.Now().Format(time.TimeOnly), set, err)
				return
			}
			best := "none passed"
			if r.Best != nil {
				best = r.Best.Name
			}
			g.logf("%s  %-16s probed %d servers, best %s", time.Now().Format(time.TimeOnly), set, r.Sampled, best)
		},
	}
	if *once {
		for _, set := range cfg.Sets {
			sched.RunOnce(ctx, set)
		}
		return printChoices(sched.Current(), *asJSON)
	}
	fmt.Fprintf(os.Stderr, "Watching %d domain sets. Press Ctrl-C to stop.\n", len(cfg.Sets))
	err = sched.Run(ctx)
	if errors.Is(err, context.Canceled) {
		_ = printChoices(sched.Current(), *asJSON)
		return nil
	}
	return err
}

func printChoices(cs []probe.Choice, asJSON bool) error {
	if asJSON {
		return writeJSON(os.Stdout, map[string]any{"event": "current", "choices": cs})
	}
	fmt.Println("\nCurrent choices:")
	for _, c := range cs {
		name := "none"
		if c.Server != nil {
			name = c.Server.Name
			if c.Server.City != "" {
				name += " (" + c.Server.City + ")"
			}
		}
		pin := ""
		if c.Pinned {
			pin = " [picked by hand]"
		}
		fmt.Printf("  %-16s %s%s\n", c.Set, name, pin)
	}
	return nil
}

func cmdRoute(args []string) error {
	fs := flag.NewFlagSet("route", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "domain sets file (JSON)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" || fs.NArg() == 0 {
		return errors.New("usage: vpnprobe route -config sets.json HOST...")
	}
	cfg, err := probe.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	for _, h := range fs.Args() {
		set := cfg.Route(h)
		if set == nil {
			fmt.Printf("%s\tno set (not routed through the VPN)\n", h)
			continue
		}
		fmt.Printf("%s\t%s\n", h, set.Name)
	}
	return nil
}
