package engine

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/openvpn"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// ProbeResult is one server's probe outcome.
type ProbeResult struct {
	Endpoint Endpoint      `json:"endpoint"`
	OK       bool          `json:"ok"`
	Status   int           `json:"status,omitempty"`
	Latency  time.Duration `json:"latencyNs,omitempty"`
	Error    string        `json:"error,omitempty"`
}

// Prober runs a probe against candidate servers. The engine's default
// prober opens a short user-space WireGuard tunnel to each sampled server
// and sends the HTTP request through it.
type Prober interface {
	Probe(ctx context.Context, eps []Endpoint, spec ProbeSpec) []ProbeResult
}

// tunnelFor builds the tunnel config for an endpoint.
type tunnelFor func(Endpoint) tunnel.Config

type netProber struct {
	cfg  tunnelFor
	logf tunnel.Logf
	// ovpn, when it returns ok, makes probes use OpenVPN with that config.
	ovpn func(Endpoint) (openvpn.Config, bool, error)
}

// sample picks ceil(len*pct/100) endpoints at random, at least one.
func sample(eps []Endpoint, pct int, rnd *rand.Rand) []Endpoint {
	if len(eps) == 0 {
		return nil
	}
	n := (len(eps)*pct + 99) / 100
	if n < 1 {
		n = 1
	}
	if n > len(eps) {
		n = len(eps)
	}
	cp := append([]Endpoint(nil), eps...)
	shuffle := rand.Shuffle
	if rnd != nil {
		shuffle = rnd.Shuffle
	}
	shuffle(len(cp), func(i, j int) { cp[i], cp[j] = cp[j], cp[i] })
	return cp[:n]
}

func (p *netProber) Probe(ctx context.Context, eps []Endpoint, spec ProbeSpec) []ProbeResult {
	spec = spec.Normalized()
	out := make([]ProbeResult, len(eps))
	sem := make(chan struct{}, spec.Concurrency)
	var wg sync.WaitGroup
	for i, ep := range eps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = p.one(ctx, ep, spec)
		}()
	}
	wg.Wait()
	return out
}

func (p *netProber) one(ctx context.Context, ep Endpoint, spec ProbeSpec) ProbeResult {
	r := ProbeResult{Endpoint: ep}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer cancel()
	dial, closeFn, err := p.open(ctx, ep)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer closeFn()
	r.Status, r.Latency, err = runHTTPProbe(ctx, dial, spec)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.OK = true
	return r
}

// open starts a user-space tunnel to ep with the probe key (OpenVPN when
// the settings use it) and returns its dialer.
func (p *netProber) open(ctx context.Context, ep Endpoint) (dialFunc, func(), error) {
	if p.ovpn != nil {
		ocfg, use, err := p.ovpn(ep)
		if err != nil {
			return nil, nil, err
		}
		if use {
			n, err := dialOVPNNet(ctx, ocfg)
			if err != nil {
				return nil, nil, err
			}
			return n.DialContext, func() { n.Close() }, nil
		}
	}
	t, err := tunnel.NewNetTunnel(ctx, p.cfg(ep), p.logf)
	if err != nil {
		return nil, nil, err
	}
	return t.DialContext, func() { t.Close() }, nil
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// runHTTPProbe sends the probe request with dial and checks the response.
// Latency covers the request from connect to the end of the body, not the
// tunnel handshake.
func runHTTPProbe(ctx context.Context, dial dialFunc, spec ProbeSpec) (int, time.Duration, error) {
	tr := &http.Transport{DialContext: dial, DisableKeepAlives: true, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var body io.Reader
	if spec.Body != "" {
		body = strings.NewReader(spec.Body)
	}
	req, err := http.NewRequestWithContext(ctx, spec.Method, spec.URL, body)
	if err != nil {
		return 0, 0, err
	}
	for k, v := range spec.Headers {
		if strings.EqualFold(k, "host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	lat := time.Since(start)
	if err != nil {
		return resp.StatusCode, lat, err
	}
	if !statusOK(resp.StatusCode, spec.ExpectStatus) {
		return resp.StatusCode, lat, fmt.Errorf("status %d not accepted", resp.StatusCode)
	}
	if spec.BodyContains != "" && !strings.Contains(string(data), spec.BodyContains) {
		return resp.StatusCode, lat, fmt.Errorf("body lacks %q", spec.BodyContains)
	}
	return resp.StatusCode, lat, nil
}

func statusOK(code int, want []int) bool {
	if len(want) == 0 {
		return code >= 200 && code < 400
	}
	for _, w := range want {
		if w == code {
			return true
		}
	}
	return false
}

// bestOf returns the passing results ordered best first.
func bestOf(results []ProbeResult) []ProbeResult {
	var ok []ProbeResult
	for _, r := range results {
		if r.OK {
			ok = append(ok, r)
		}
	}
	sort.SliceStable(ok, func(i, j int) bool { return ok[i].Latency < ok[j].Latency })
	return ok
}

// shouldSwitch applies hysteresis: the new best must beat the current server
// by marginPct, or the current server must have failed.
func shouldSwitch(current string, results []ProbeResult, marginPct int) (ProbeResult, bool) {
	best := bestOf(results)
	if len(best) == 0 {
		return ProbeResult{}, false
	}
	top := best[0]
	if top.Endpoint.ServerID == current {
		return top, false
	}
	for _, r := range results {
		if r.Endpoint.ServerID != current {
			continue
		}
		if !r.OK {
			return top, true
		}
		limit := r.Latency * time.Duration(100-marginPct) / 100
		return top, top.Latency < limit
	}
	// The current server was not in this sample; switch only on a clear win
	// over its last known latency, which the caller tracks. Without one, switch.
	return top, true
}
