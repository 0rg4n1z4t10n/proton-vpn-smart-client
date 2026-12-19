package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// Candidate is a server to probe: the logical server and the machine behind
// it that the tunnel goes to.
type Candidate struct {
	Logical  proton.LogicalServer
	Physical proton.PhysicalServer
}

// Link is an open path through one server.
type Link interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	HandshakeTime() time.Duration
	Close()
}

// Connector opens a Link to a candidate. The command-line tool opens a user
// space WireGuard tunnel; the apps can open theirs inside the tunnel
// extension; tests can dial directly.
type Connector interface {
	Connect(ctx context.Context, c Candidate, spec *Spec) (Link, error)
}

// Attempt is one HTTP request through one server.
type Attempt struct {
	Status   int               `json:"status,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Size     int64             `json:"size"`
	Connect  Duration          `json:"connect"`
	TTFB     Duration          `json:"ttfb"`
	Total    Duration          `json:"total"`
	Value    *float64          `json:"value,omitempty"` // ranking value of this attempt
	Pass     bool              `json:"pass"`
	Failures []string          `json:"failures,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// ServerResult is what one server scored.
type ServerResult struct {
	Rank    int    `json:"rank"`
	Name    string `json:"name"`
	ID      string `json:"id"`
	Country string `json:"country"`
	City    string `json:"city,omitempty"`
	EntryIP string `json:"entry_ip"`
	Domain  string `json:"domain,omitempty"`
	Load    int    `json:"load"`
	// Connect is the machine's entry for Filter.Protocol, when one was set.
	Connect   *Entry    `json:"connect_entry,omitempty"`
	Score     float64   `json:"proton_score"`
	Handshake Duration  `json:"handshake,omitempty"`
	Attempts  []Attempt `json:"attempts,omitempty"`
	Passed    int       `json:"passed"`
	PassRate  float64   `json:"pass_rate"`
	// Value is the aggregated ranking value; nil when it couldn't be measured.
	Value *float64 `json:"value,omitempty"`
	OK    bool     `json:"ok"`
	Error string   `json:"error,omitempty"`

	candidate Candidate
}

// Candidate returns the server this result is for.
func (r *ServerResult) Candidate() Candidate { return r.candidate }

// Result is a whole probe run.
type Result struct {
	Name     string         `json:"name,omitempty"`
	Metric   Metric         `json:"metric"`
	Order    string         `json:"order"`
	Matching int            `json:"matching"` // servers that matched the filter
	Sampled  int            `json:"sampled"`
	Servers  []ServerResult `json:"servers"`
	Best     *ServerResult  `json:"best,omitempty"`
	Started  time.Time      `json:"started"`
	Took     Duration       `json:"took"`
}

// Entry is where a client connects to a machine over a protocol. Ports is
// empty when Proton lists no override; use the protocol's default ports.
type Entry struct {
	Protocol string `json:"protocol"`
	IP       string `json:"ip"`
	Ports    []int  `json:"ports,omitempty"`
}

// Engine runs probes.
type Engine struct {
	Connector Connector
	// Rand is used for sampling; nil uses a time-seeded source.
	Rand *rand.Rand
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Progress is called for each server as soon as its probe finishes.
type Progress func(done, total int, r ServerResult)

// Run probes the servers that match the spec and ranks them. include lists
// server names that must be probed even when the sample leaves them out
// (the current choice, so it is always compared fairly).
func (e *Engine) Run(ctx context.Context, spec Spec, servers []proton.LogicalServer, include []string, progress Progress) (*Result, error) {
	if err := spec.Normalize(); err != nil {
		return nil, err
	}
	if e.Connector == nil {
		return nil, errors.New("probe: no connector")
	}
	m, _ := parseMetric(spec.Rank.By)
	check, _ := compileCheck(spec.Check)

	pool := Match(servers, spec.Filter)
	if len(pool) == 0 {
		return nil, fmt.Errorf("probe %q: no online server matches the filter", spec.Name)
	}
	rng := e.Rand
	if spec.Sample.Seed != 0 {
		rng = rand.New(rand.NewPCG(uint64(spec.Sample.Seed), 0x9e3779b97f4a7c15))
	}
	if rng == nil {
		rng = rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 1))
	}
	picked := SampleServers(pool, spec.Sample, rng)
	for _, name := range include {
		if slices.ContainsFunc(picked, func(s proton.LogicalServer) bool { return s.Name == name }) {
			continue
		}
		if i := slices.IndexFunc(pool, func(s proton.LogicalServer) bool { return s.Name == name }); i >= 0 {
			picked = append(picked, pool[i])
		}
	}

	res := &Result{Name: spec.Name, Metric: spec.Rank.By, Order: spec.Rank.Order, Matching: len(pool), Sampled: len(picked), Started: e.now()}
	results := make([]ServerResult, len(picked))
	sem := make(chan struct{}, spec.Concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for i, ls := range picked {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i] = failed(ls, ctx.Err())
				return
			}
			defer func() { <-sem }()
			r := e.probeServer(ctx, &spec, ls, rng, check, m)
			results[i] = r
			if progress != nil {
				mu.Lock()
				done++
				progress(done, len(picked), r)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sortResults(results, spec.Rank.Order)
	for i := range results {
		results[i].Rank = i + 1
	}
	res.Servers = results
	if len(results) > 0 && results[0].OK {
		res.Best = &res.Servers[0]
	}
	res.Took = Duration(e.now().Sub(res.Started))
	return res, ctx.Err()
}

func failed(ls proton.LogicalServer, err error) ServerResult {
	r := ServerResult{Name: ls.Name, ID: ls.ID, Country: ls.ExitCountry, City: ls.City, Load: ls.Load, Score: ls.Score, Error: err.Error()}
	return r
}

// pickPhysical chooses one online machine behind a logical server.
func pickPhysical(ls proton.LogicalServer, proto string, rng *rand.Rand, mu *sync.Mutex) (proton.PhysicalServer, bool) {
	var online []proton.PhysicalServer
	for _, p := range ls.Servers {
		if probeable(p, proto) {
			online = append(online, p)
		}
	}
	if len(online) == 0 {
		return proton.PhysicalServer{}, false
	}
	mu.Lock()
	defer mu.Unlock()
	return online[rng.IntN(len(online))], true
}

var rngMu sync.Mutex

func (e *Engine) probeServer(ctx context.Context, spec *Spec, ls proton.LogicalServer, rng *rand.Rand, check *compiledCheck, m metric) ServerResult {
	r := failed(ls, errors.New(""))
	r.Error = ""
	proto, _ := ProtocolKey(spec.Filter.Protocol)
	phys, ok := pickPhysical(ls, proto, rng, &rngMu)
	if !ok {
		r.Error = "no online machine with a WireGuard key"
		if proto != "" {
			r.Error += " that also takes " + spec.Filter.Protocol
		}
		return r
	}
	r.EntryIP, r.Domain = phys.EntryIP, phys.Domain
	if proto != "" {
		ip, ports, _ := phys.EntryFor(proto)
		r.Connect = &Entry{Protocol: strings.ToLower(spec.Filter.Protocol), IP: ip, Ports: ports}
	}
	r.candidate = Candidate{Logical: ls, Physical: phys}

	link, err := e.Connector.Connect(ctx, r.candidate, spec)
	if err != nil {
		r.Error = "tunnel: " + err.Error()
		return r
	}
	defer link.Close()
	r.Handshake = Duration(link.HandshakeTime())

	client := newHTTPClient(link, spec)
	for range spec.Attempts {
		if ctx.Err() != nil {
			break
		}
		a := e.attempt(ctx, client, spec, check, m)
		r.Attempts = append(r.Attempts, a)
		if a.Pass {
			r.Passed++
		}
	}
	if len(r.Attempts) > 0 {
		r.PassRate = float64(r.Passed) / float64(len(r.Attempts))
	}
	r.OK = r.Passed > 0
	r.Value = aggregate(&r, ls, m, spec.Rank.Aggregate)
	if !r.OK && r.Error == "" {
		for _, a := range r.Attempts {
			if a.Error != "" {
				r.Error = a.Error
				break
			}
			if len(a.Failures) > 0 {
				r.Error = strings.Join(a.Failures, "; ")
				break
			}
		}
	}
	return r
}

func newHTTPClient(link Link, spec *Spec) *http.Client {
	tr := &http.Transport{
		DialContext:           link.DialContext,
		DisableKeepAlives:     true, // every attempt measures a fresh connection
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   spec.Request.Timeout.D(),
		ResponseHeaderTimeout: spec.Request.Timeout.D(),
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: spec.Request.Insecure}, //nolint:gosec // opt-in
		Proxy:                 nil,
	}
	c := &http.Client{Transport: tr, Timeout: spec.Request.Timeout.D()}
	if !spec.Request.FollowRedirects {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

func (e *Engine) attempt(ctx context.Context, client *http.Client, spec *Spec, check *compiledCheck, m metric) Attempt {
	var a Attempt
	var body io.Reader
	if spec.Request.Body != "" {
		body = strings.NewReader(spec.Request.Body)
	}
	actx, cancel := context.WithTimeout(ctx, spec.Request.Timeout.D())
	defer cancel()

	var start, gotConn, firstByte time.Time
	trace := &httptrace.ClientTrace{
		GotConn:              func(httptrace.GotConnInfo) { gotConn = time.Now() },
		GotFirstResponseByte: func() { firstByte = time.Now() },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(actx, trace), spec.Request.Method, spec.Request.URL, body)
	if err != nil {
		a.Error = err.Error()
		return a
	}
	for k, vs := range spec.Request.Headers {
		for _, v := range vs {
			if strings.EqualFold(k, "Host") {
				req.Host = v
				continue
			}
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "vpnprobe/1")
	}
	start = time.Now()
	resp, err := client.Do(req)
	if err != nil {
		a.Error = trimErr(err)
		if !gotConn.IsZero() {
			a.Connect = Duration(gotConn.Sub(start))
		}
		return a
	}
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, spec.Request.MaxBody))
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	end := time.Now()

	a.Status = resp.StatusCode
	a.Size = int64(len(data)) + n
	if !gotConn.IsZero() {
		a.Connect = Duration(gotConn.Sub(start))
	}
	if firstByte.IsZero() {
		firstByte = end
	}
	a.TTFB = Duration(firstByte.Sub(start))
	a.Total = Duration(end.Sub(start))
	a.Headers = map[string]string{}
	for k := range check.headers {
		a.Headers[k] = resp.Header.Get(k)
	}
	if m.kind == mHeader {
		a.Headers[m.arg] = resp.Header.Get(m.arg)
	}
	if rerr != nil {
		a.Error = "reading body: " + trimErr(rerr)
	}

	a.Failures = check.evaluate(&a, resp.Header, data)
	a.Pass = len(a.Failures) == 0 && a.Error == ""
	if m.perAttempt() {
		if v, ok := attemptValue(&a, resp.Header, data, m); ok {
			a.Value = &v
		}
	}
	return a
}

func trimErr(err error) string {
	s := err.Error()
	// net/http repeats the URL; keep the cause.
	if i := strings.LastIndex(s, "\": "); i >= 0 {
		s = s[i+3:]
	}
	return s
}

func (c *compiledCheck) evaluate(a *Attempt, h http.Header, body []byte) []string {
	var fails []string
	okStatus := false
	for _, r := range c.status {
		if a.Status >= r.lo && a.Status <= r.hi {
			okStatus = true
			break
		}
	}
	if !okStatus {
		fails = append(fails, fmt.Sprintf("status %d", a.Status))
	}
	names := make([]string, 0, len(c.headers))
	for k := range c.headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if v := h.Get(k); !c.headers[k].MatchString(v) {
			fails = append(fails, fmt.Sprintf("header %s=%q", k, v))
		}
	}
	if c.body != nil && !c.body.Match(body) {
		fails = append(fails, "body does not match")
	}
	if c.bodyNot != nil && c.bodyNot.Match(body) {
		fails = append(fails, "body matches body_not")
	}
	if len(c.json) > 0 {
		var doc any
		if err := json.Unmarshal(body, &doc); err != nil {
			fails = append(fails, "body is not JSON")
		} else {
			paths := make([]string, 0, len(c.json))
			for p := range c.json {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				v, ok := jsonPath(doc, p)
				if !ok || !c.json[p].MatchString(jsonString(v)) {
					fails = append(fails, fmt.Sprintf("json %s=%s", p, jsonString(v)))
				}
			}
		}
	}
	if c.maxLat > 0 && a.TTFB.D() > c.maxLat {
		fails = append(fails, fmt.Sprintf("slower than %s", c.maxLat))
	}
	return fails
}

func jsonPath(doc any, path string) (any, bool) {
	cur := doc
	for _, part := range strings.Split(path, ".") {
		if part == "" {
			continue
		}
		switch v := cur.(type) {
		case map[string]any:
			next, ok := v[part]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(v) {
				return nil, false
			}
			cur = v[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

func jsonString(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func attemptValue(a *Attempt, h http.Header, body []byte, m metric) (float64, bool) {
	switch m.kind {
	case mTTFB:
		return ms(a.TTFB), a.Status != 0
	case mTotal:
		return ms(a.Total), a.Status != 0
	case mConnect:
		return ms(a.Connect), a.Connect > 0
	case mStatus:
		return float64(a.Status), a.Status != 0
	case mSize:
		return float64(a.Size), a.Status != 0
	case mHeader:
		return parseNumber(h.Get(m.arg))
	case mJSON:
		var doc any
		if json.Unmarshal(body, &doc) != nil {
			return 0, false
		}
		v, ok := jsonPath(doc, m.arg)
		if !ok {
			return 0, false
		}
		return parseNumber(jsonString(v))
	case mBody:
		sm := m.re.FindSubmatch(body)
		if sm == nil {
			return 0, false
		}
		s := sm[0]
		if len(sm) > 1 {
			s = sm[1]
		}
		return parseNumber(string(bytes.TrimSpace(s)))
	}
	return 0, false
}

func parseNumber(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, "ms")
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

func ms(d Duration) float64 { return float64(d.D()) / float64(time.Millisecond) }

func aggregate(r *ServerResult, ls proton.LogicalServer, m metric, how string) *float64 {
	switch m.kind {
	case mLoad:
		v := float64(ls.Load)
		return &v
	case mScore:
		v := ls.Score
		return &v
	case mHandshake:
		if r.Handshake == 0 {
			return nil
		}
		v := ms(r.Handshake)
		return &v
	}
	// Prefer values from attempts that passed the checks.
	var vals []float64
	for _, a := range r.Attempts {
		if a.Pass && a.Value != nil {
			vals = append(vals, *a.Value)
		}
	}
	if len(vals) == 0 {
		for _, a := range r.Attempts {
			if a.Value != nil {
				vals = append(vals, *a.Value)
			}
		}
	}
	if len(vals) == 0 {
		return nil
	}
	v := Aggregate(vals, how)
	return &v
}

// Aggregate reduces values with median, mean, min, max or p90.
func Aggregate(vals []float64, how string) float64 {
	s := slices.Clone(vals)
	slices.Sort(s)
	switch how {
	case "mean":
		t := 0.0
		for _, v := range s {
			t += v
		}
		return t / float64(len(s))
	case "min":
		return s[0]
	case "max":
		return s[len(s)-1]
	case "p90":
		i := int(float64(len(s))*0.9+0.5) - 1
		return s[max(0, min(i, len(s)-1))]
	default:
		n := len(s)
		if n%2 == 1 {
			return s[n/2]
		}
		return (s[n/2-1] + s[n/2]) / 2
	}
}

// sortResults orders servers: those that passed first, then by pass rate,
// then by the ranking value, then by Proton's load.
func sortResults(rs []ServerResult, order string) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.OK != b.OK {
			return a.OK
		}
		if a.PassRate != b.PassRate {
			return a.PassRate > b.PassRate
		}
		if (a.Value == nil) != (b.Value == nil) {
			return a.Value != nil
		}
		if a.Value != nil && *a.Value != *b.Value {
			if order == "desc" {
				return *a.Value > *b.Value
			}
			return *a.Value < *b.Value
		}
		return a.Load < b.Load
	})
}

// Better reports whether a beats b by at least the given fraction of b's
// value (0.1 = 10%) under the spec's order. A server that fails never beats
// one that passes.
func Better(a, b *ServerResult, order string, margin float64) bool {
	if a == nil || !a.OK {
		return false
	}
	if b == nil || !b.OK {
		return true
	}
	if a.PassRate != b.PassRate {
		return a.PassRate > b.PassRate
	}
	if a.Value == nil || b.Value == nil {
		return false
	}
	av, bv := *a.Value, *b.Value
	gap := margin * abs(bv)
	if order == "desc" {
		return av > bv+gap
	}
	return av < bv-gap
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

// ParseTransport reads a transport name; "stealth" means TLS and empty UDP.
func ParseTransport(s string) (tunnel.Transport, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "udp":
		return tunnel.UDP, nil
	case "tcp":
		return tunnel.TCP, nil
	case "tls", "stealth":
		return tunnel.TLS, nil
	}
	return "", fmt.Errorf("unknown transport %q (use udp, tcp or tls)", s)
}

// DefaultPort is the WireGuard port Proton uses for a transport.
func DefaultPort(t tunnel.Transport) uint16 {
	if t == tunnel.UDP {
		return 51820
	}
	return 443
}

// EndpointFor returns the address a tunnel to the candidate connects to: the
// entry IP for the transport (servers may list a different one per
// protocol), and the spec's port, else the server's own port for that
// protocol, else the default.
func EndpointFor(c Candidate, spec *Spec, t tunnel.Transport) (netip.AddrPort, error) {
	entry, ports, ok := c.Physical.EntryFor(t.ProtocolKey())
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("server %s does not offer WireGuard over %s", c.Logical.Name, t)
	}
	ip, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("server %s: bad entry IP %q", c.Logical.Name, entry)
	}
	port := DefaultPort(t)
	switch {
	case spec.Port > 0:
		port = uint16(spec.Port)
	case len(ports) > 0 && ports[0] > 0:
		port = uint16(ports[0])
	}
	return netip.AddrPortFrom(ip, port), nil
}
