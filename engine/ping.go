package engine

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// Pinging servers: the server list only carries load and score, so the app
// measures round-trip time itself. A ping is the time a TCP connection to
// the server's entry address on port 443 takes to open (or to be refused,
// which takes one round trip just the same). It sends no key, opens no VPN
// session and asks Proton for nothing, so it never uses a certificate or a
// device slot.

const (
	pingPort     = 443
	pingTimeout  = 1500 * time.Millisecond
	pingTries    = 2
	pingParallel = 16
	pingMax      = 300
)

// Ping measures the round-trip time to each named logical server, in
// milliseconds. Servers that didn't answer are left out.
func (e *Engine) Ping(ctx context.Context, names []string) (map[string]float64, error) {
	logic, err := e.Logicals(ctx, false)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]proton.LogicalServer, len(logic))
	for _, l := range logic {
		byName[l.Name] = l
	}
	if len(names) > pingMax {
		names = names[:pingMax]
	}
	dialer := &net.Dialer{Timeout: pingTimeout, Control: tunnel.ControlFor(e.opts.Protect)}

	out := make(map[string]float64, len(names))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, pingParallel)
	for _, name := range names {
		l, ok := byName[name]
		if !ok {
			continue
		}
		ip := pingAddress(l)
		if ip == "" {
			continue
		}
		wg.Add(1)
		go func(name, ip string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if ms, ok := pingOnce(ctx, dialer, ip); ok {
				mu.Lock()
				out[name] = ms
				mu.Unlock()
			}
		}(name, ip)
	}
	wg.Wait()
	return out, nil
}

// pingAddress is the entry address of the server's first online endpoint.
func pingAddress(l proton.LogicalServer) string {
	for _, s := range l.Servers {
		if s.Status == 1 && s.EntryIP != "" {
			return s.EntryIP
		}
	}
	for _, s := range l.Servers {
		if s.EntryIP != "" {
			return s.EntryIP
		}
	}
	return ""
}

// pingOnce returns the fastest of a few TCP connection setups.
func pingOnce(ctx context.Context, d *net.Dialer, ip string) (float64, bool) {
	return pingAt(ctx, d, ip, pingPort)
}

func pingAt(ctx context.Context, d *net.Dialer, ip string, port int) (float64, bool) {
	best := time.Duration(-1)
	for i := 0; i < pingTries; i++ {
		start := time.Now()
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		took := time.Since(start)
		if err == nil {
			c.Close()
		} else if !errors.Is(err, syscall.ECONNREFUSED) {
			continue
		}
		if best < 0 || took < best {
			best = took
		}
	}
	if best < 0 {
		return 0, false
	}
	return float64(best.Microseconds()) / 1000, true
}
