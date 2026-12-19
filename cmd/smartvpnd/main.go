// Command smartvpnd is the macOS helper daemon. It runs as root from a
// LaunchDaemon, owns a utun interface, routes and DNS, and runs the VPN
// engine. The app talks to it over a Unix socket with the same JSON commands
// the tunnel extension takes, so unsigned builds can be tested without the
// Network Extension entitlement.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/engine"
)

var (
	stateDir   = flag.String("state", "/Library/Application Support/SmartVPN", "folder for the session, key and settings")
	socketPath = flag.String("socket", "/var/run/smartvpnd.sock", "control socket")
	socketGID  = flag.Int("gid", 80, "group allowed to use the socket (80 is admin)")
	// For end-to-end tests against local stand-ins for Proton.
	apiURL    = flag.String("api", "", "Proton API base URL (tests only)")
	noProtect = flag.Bool("no-protect", false, "don't pin tunnel sockets to the physical interface (tests only)")
	probeMain = flag.Bool("probe-main-key", false, "probe with the connection's key (tests only)")
	resolvers = flag.String("resolvers", "", "comma-separated DNS servers for names that skip the VPN (default: the network's own)")
)

type daemon struct {
	eng  *engine.Engine
	logs *engine.LogRing
	sys  *system

	mu        sync.Mutex
	connected bool
	wantUp    bool
	lastErr   string
}

// reply is the engine's response plus the daemon's own fields.
type reply struct {
	engine.Response
	Daemon daemonInfo `json:"daemon"`
}

type daemonInfo struct {
	Version   string `json:"version"`
	Interface string `json:"interface,omitempty"`
	Physical  string `json:"physical,omitempty"`
	LastError string `json:"lastError,omitempty"`
}

var version = "dev"

func main() {
	flag.Parse()
	logs := engine.NewLogRing(2000, func(s string) { fmt.Fprintln(os.Stderr, s) })
	sys := newSystem(logs.Logf)
	sys.recover()
	protect := sys.protect
	if *noProtect {
		protect = nil
	}
	api := sys.apiClient()
	if *apiURL != "" {
		api.BaseURL = *apiURL
	}
	eng, err := engine.New(engine.Options{
		StateDir: *stateDir,
		Protect:  protect,
		Logf:     logs.Logf,
		Logs:     logs,
		API:      api,
		Routes:   sys.routes,

		ProbeWithMainKey: *probeMain,
		SystemResolvers:  resolverList(*resolvers),
	})
	if err != nil {
		log.Fatal(err)
	}
	d := &daemon{eng: eng, logs: logs, sys: sys}
	ln, err := listen(*socketPath, *socketGID)
	if err != nil {
		log.Fatal(err)
	}
	logs.Logf("smartvpnd %s listening on %s", version, *socketPath)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go d.watchNetwork(ctx)
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		go d.serve(ctx, c)
	}
	d.disconnect()
	os.Remove(*socketPath)
}

func listen(path string, gid int) (net.Listener, error) {
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chown(path, 0, gid); err != nil && os.Geteuid() == 0 {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		return nil, err
	}
	return ln, nil
}

func (d *daemon) serve(ctx context.Context, c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	enc := json.NewEncoder(c)
	for sc.Scan() {
		var req engine.Request
		var out reply
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			out.Error = "bad request: " + err.Error()
		} else {
			cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			out = d.handle(cctx, req)
			cancel()
		}
		if err := enc.Encode(out); err != nil {
			return
		}
	}
}

func (d *daemon) handle(ctx context.Context, req engine.Request) reply {
	var out reply
	switch req.Cmd {
	case "connect":
		if err := d.connect(ctx); err != nil {
			out.Error = err.Error()
		}
		st := d.eng.Status()
		out.Status = &st
	case "disconnect":
		d.mu.Lock()
		d.wantUp = false
		d.mu.Unlock()
		d.disconnect()
		st := d.eng.Status()
		out.Status = &st
	default:
		out.Response = d.eng.Handle(ctx, req)
		if out.ReconnectNeeded {
			d.mu.Lock()
			up := d.connected
			d.mu.Unlock()
			if up {
				d.disconnect()
				if err := d.connect(ctx); err != nil {
					out.Error = err.Error()
				}
				out.ReconnectNeeded = false
				st := d.eng.Status()
				out.Status = &st
			}
		}
	}
	d.mu.Lock()
	out.Daemon = daemonInfo{Version: version, Interface: d.sys.tunName(), Physical: d.sys.physicalName(), LastError: d.lastErr}
	d.mu.Unlock()
	return out
}

func (d *daemon) connect(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.connected {
		return nil
	}
	d.wantUp = true
	// Talk to Proton before routes and DNS move into the tunnel.
	if err := d.eng.Prepare(ctx); err != nil {
		d.lastErr = err.Error()
		return err
	}
	s := d.eng.Settings()
	dev, err := d.sys.up(s.AllowIPv6, s.Transport, s.Plan())
	if err != nil {
		d.lastErr = err.Error()
		return err
	}
	if err := d.eng.Connect(ctx, dev, tunOffset); err != nil {
		d.sys.down()
		d.lastErr = err.Error()
		return err
	}
	if err := d.sys.routeAndDNS(); err != nil {
		d.eng.Disconnect()
		d.sys.down()
		d.lastErr = err.Error()
		return err
	}
	d.connected = true
	d.lastErr = ""
	return nil
}

func (d *daemon) disconnect() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.connected {
		return
	}
	d.eng.Disconnect()
	d.sys.down()
	d.connected = false
}

// watchNetwork reconnects when the physical interface changes (Wi-Fi to
// Ethernet, a new network), because tunnel sockets are pinned to it.
func (d *daemon) watchNetwork(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		changed, err := d.sys.refreshPhysical()
		if err != nil || !changed {
			continue
		}
		d.mu.Lock()
		want := d.wantUp
		d.mu.Unlock()
		if !want {
			continue
		}
		d.logs.Logf("network changed to %s; reconnecting", d.sys.physicalName())
		d.disconnect()
		cctx, cancel := context.WithTimeout(ctx, time.Minute)
		if err := d.connect(cctx); err != nil && !errors.Is(err, context.Canceled) {
			d.logs.Logf("reconnect: %v", err)
		}
		cancel()
	}
}

// resolverList parses -resolvers; empty leaves the engine's default.
func resolverList(v string) func() []netip.AddrPort {
	if v == "" {
		return nil
	}
	var out []netip.AddrPort
	for _, f := range strings.Split(v, ",") {
		f = strings.TrimSpace(f)
		if ap, err := netip.ParseAddrPort(f); err == nil {
			out = append(out, ap)
		} else if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, netip.AddrPortFrom(a, 53))
		} else {
			log.Fatalf("bad -resolvers entry %q", f)
		}
	}
	return func() []netip.AddrPort { return out }
}
