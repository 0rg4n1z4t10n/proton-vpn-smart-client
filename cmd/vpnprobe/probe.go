package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/account"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/probe"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// source gives the server list and the key, from Proton or from files for
// offline testing.
type source struct {
	g           *globals
	serversFile string
	privateKey  string
	refresh     bool

	acct *account.Account
}

func (s *source) addFlags(fs *flag.FlagSet) {
	fs.StringVar(&s.serversFile, "servers-file", "", "read the server list from this JSON file instead of Proton")
	fs.StringVar(&s.privateKey, "private-key", "", "use this WireGuard private key (base64) instead of the account's registered key")
	fs.BoolVar(&s.refresh, "refresh", false, "download the server list even if the cached one is fresh")
}

func (s *source) account() (*account.Account, error) {
	if s.acct == nil {
		a, err := s.g.open()
		if err != nil {
			return nil, err
		}
		s.acct = a
	}
	return s.acct, nil
}

func (s *source) servers(ctx context.Context) ([]proton.LogicalServer, error) {
	if s.serversFile != "" {
		return account.LoadServers(s.serversFile)
	}
	a, err := s.account()
	if err != nil {
		return nil, err
	}
	list, err := a.Servers(ctx, s.refresh)
	s.refresh = false
	return list, err
}

func (s *source) key(ctx context.Context) ([32]byte, error) {
	if s.privateKey != "" {
		var k [32]byte
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.privateKey))
		if err != nil || len(b) != 32 {
			return k, errors.New("-private-key: want a base64 WireGuard key")
		}
		copy(k[:], b)
		return k, nil
	}
	a, err := s.account()
	if err != nil {
		return [32]byte{}, err
	}
	return a.ReadyKey(ctx, account.KeyProbe)
}

// maxTier is the plan's tier, or nil when unknown (offline lists).
func (s *source) maxTier(ctx context.Context) *int {
	if s.serversFile != "" {
		return nil
	}
	a, err := s.account()
	if err != nil {
		return nil
	}
	t, err := a.MaxTier(ctx)
	if err != nil {
		s.g.logf("plan tier unknown: %v", err)
		return nil
	}
	return &t
}

func cmdServers(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("servers", flag.ContinueOnError)
	src := &source{g: g}
	src.addFlags(fs)
	var f probe.Filter
	fs.Var((*listFlag)(&f.Countries), "country", "exit country code, like CH (repeatable)")
	fs.Var((*listFlag)(&f.Cities), "city", "city name (repeatable)")
	fs.Var((*listFlag)(&f.Require), "require", "required features: "+strings.Join(probe.FeatureNames(), ", "))
	fs.Var((*listFlag)(&f.Exclude), "exclude", "excluded features")
	all := fs.Bool("all-tiers", false, "include servers your plan can't use")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	list, err := src.servers(ctx)
	if err != nil {
		return err
	}
	if !*all {
		f.MaxTier = src.maxTier(ctx)
	}
	for i, c := range f.Countries {
		f.Countries[i] = strings.ToUpper(c)
	}
	m := probe.Match(list, f)
	if *asJSON {
		return writeJSON(os.Stdout, m)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVER\tCOUNTRY\tCITY\tLOAD\tTIER\tFEATURES\tMACHINES")
	for _, s := range m {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d%%\t%d\t%s\t%d\n", s.Name, s.ExitCountry, s.City, s.Load, s.Tier, featureList(s.Features), len(s.Servers))
	}
	tw.Flush()
	fmt.Fprintf(os.Stderr, "%d servers\n", len(m))
	return nil
}

func featureList(bits int) string {
	var out []string
	for _, n := range []struct {
		bit  int
		name string
	}{{proton.FeatureSecureCore, "secure-core"}, {proton.FeatureTor, "tor"}, {proton.FeatureP2P, "p2p"}, {proton.FeatureStreaming, "streaming"}, {proton.FeatureIPv6, "ipv6"}} {
		if bits&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

// specFlags fills a probe.Spec from command-line flags.
type specFlags struct {
	specFile                       string
	headers, expectHeader, expJSON rawListFlag
	status                         listFlag
	timeout, maxLatency, hsTimeout time.Duration
	percent                        float64
	spec                           probe.Spec
}

func (sf *specFlags) add(fs *flag.FlagSet) {
	s := &sf.spec
	fs.StringVar(&sf.specFile, "spec", "", "read the probe from this JSON file; flags given too override it")
	fs.Var((*listFlag)(&s.Filter.Countries), "country", "exit country code, like CH (repeatable)")
	fs.Var((*listFlag)(&s.Filter.Cities), "city", "only servers in this city (repeatable)")
	fs.Var((*listFlag)(&s.Filter.Servers), "server", "only these servers, like CH#12 (repeatable)")
	fs.Var((*listFlag)(&s.Filter.Require), "require", "required features: "+strings.Join(probe.FeatureNames(), ", "))
	fs.Var((*listFlag)(&s.Filter.Exclude), "exclude", "excluded features")
	fs.IntVar(&s.Filter.MaxLoad, "max-load", 0, "skip servers above this load (percent)")
	fs.StringVar(&s.Filter.Protocol, "protocol", "", "only servers that take this protocol: wireguard-udp, wireguard-tcp, wireguard-tls, openvpn-udp, openvpn-tcp or ikev2 (the probe still runs over WireGuard to the same machine)")

	fs.StringVar(&s.Request.URL, "url", "", "URL to request through each server")
	fs.StringVar(&s.Request.Method, "X", "", "HTTP method (default GET)")
	fs.Var(&sf.headers, "H", "request header \"Name: value\" (repeatable)")
	fs.StringVar(&s.Request.Body, "d", "", "request body")
	fs.DurationVar(&sf.timeout, "timeout", 0, "time limit per request (default 10s)")
	fs.BoolVar(&s.Request.Insecure, "insecure", false, "accept any TLS certificate from the probed site")
	fs.BoolVar(&s.Request.FollowRedirects, "follow", false, "follow redirects")

	fs.Var(&sf.status, "expect-status", "accepted status codes: 200, 2xx, 200-299 (repeatable; default 2xx,3xx)")
	fs.Var(&sf.expectHeader, "expect-header", "response header must match: \"Name: regex\" (repeatable)")
	fs.StringVar(&s.Check.Body, "expect-body", "", "response body must match this regex")
	fs.StringVar(&s.Check.BodyNot, "reject-body", "", "response body must not match this regex")
	fs.Var(&sf.expJSON, "expect-json", "JSON value must match: \"path=regex\", path like data.items.0.id (repeatable)")
	fs.DurationVar(&sf.maxLatency, "max-latency", 0, "fail attempts slower than this (time to first byte)")

	fs.Func("rank-by", "what to rank by: ttfb (default), total, connect, handshake, load, score, size, status, header:NAME, json:PATH, body:REGEX", func(v string) error {
		s.Rank.By = probe.Metric(v)
		return nil
	})
	fs.StringVar(&s.Rank.Order, "order", "", "asc (lower is better, default) or desc")
	fs.StringVar(&s.Rank.Aggregate, "aggregate", "", "combine attempts with median (default), mean, min, max or p90")

	fs.Float64Var(&sf.percent, "percent", 0, "share of matching servers to probe (default 50)")
	fs.IntVar(&s.Sample.Count, "count", 0, "probe exactly this many servers instead of a percentage")
	fs.StringVar(&s.Sample.Strategy, "sample", "", "how to pick the sample: random (default), score or load")
	fs.Int64Var(&s.Sample.Seed, "seed", 0, "seed for a repeatable random sample")

	fs.StringVar(&s.Transport, "transport", "", "WireGuard transport: udp (default), tcp or tls (Stealth)")
	fs.IntVar(&s.Port, "port", 0, "server port (default 51820 for udp, 443 for tcp/tls)")
	fs.IntVar(&s.Attempts, "attempts", 0, "requests per server (default 3)")
	fs.IntVar(&s.Concurrency, "concurrency", 0, "servers probed at once (default 4)")
	fs.DurationVar(&sf.hsTimeout, "handshake-timeout", 0, "give up on a server that doesn't answer the WireGuard handshake in time (default 8s)")
}

// build merges the spec file (if any) with the flags that were set.
func (sf *specFlags) build(fs *flag.FlagSet) (probe.Spec, error) {
	s := sf.spec
	if sf.timeout > 0 {
		s.Request.Timeout = probe.Duration(sf.timeout)
	}
	if sf.maxLatency > 0 {
		s.Check.MaxLatency = probe.Duration(sf.maxLatency)
	}
	if sf.hsTimeout > 0 {
		s.HandshakeTimeout = probe.Duration(sf.hsTimeout)
	}
	if sf.percent > 0 {
		s.Sample.Percent = sf.percent
	}
	s.Check.Status = sf.status
	for _, h := range sf.headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return s, fmt.Errorf("-H %q: want \"Name: value\"", h)
		}
		if s.Request.Headers == nil {
			s.Request.Headers = map[string][]string{}
		}
		k = strings.TrimSpace(k)
		s.Request.Headers[k] = append(s.Request.Headers[k], strings.TrimSpace(v))
	}
	for _, h := range sf.expectHeader {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return s, fmt.Errorf("-expect-header %q: want \"Name: regex\"", h)
		}
		if s.Check.Headers == nil {
			s.Check.Headers = map[string]string{}
		}
		s.Check.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	for _, j := range sf.expJSON {
		k, v, ok := strings.Cut(j, "=")
		if !ok {
			return s, fmt.Errorf("-expect-json %q: want \"path=regex\"", j)
		}
		if s.Check.JSON == nil {
			s.Check.JSON = map[string]string{}
		}
		s.Check.JSON[strings.TrimSpace(k)] = v
	}
	if sf.specFile == "" {
		return s, nil
	}
	b, err := os.ReadFile(sf.specFile)
	if err != nil {
		return s, err
	}
	var base probe.Spec
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&base); err != nil {
		return s, fmt.Errorf("%s: %w", sf.specFile, err)
	}
	// Overlay only the flags the user typed.
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	over := func(names ...string) bool {
		for _, n := range names {
			if set[n] {
				return true
			}
		}
		return false
	}
	if over("country") {
		base.Filter.Countries = s.Filter.Countries
	}
	if over("city") {
		base.Filter.Cities = s.Filter.Cities
	}
	if over("server") {
		base.Filter.Servers = s.Filter.Servers
	}
	if over("require") {
		base.Filter.Require = s.Filter.Require
	}
	if over("exclude") {
		base.Filter.Exclude = s.Filter.Exclude
	}
	if over("max-load") {
		base.Filter.MaxLoad = s.Filter.MaxLoad
	}
	if over("protocol") {
		base.Filter.Protocol = s.Filter.Protocol
	}
	if over("url") {
		base.Request.URL = s.Request.URL
	}
	if over("X") {
		base.Request.Method = s.Request.Method
	}
	if over("H") {
		base.Request.Headers = s.Request.Headers
	}
	if over("d") {
		base.Request.Body = s.Request.Body
	}
	if over("timeout") {
		base.Request.Timeout = s.Request.Timeout
	}
	if over("insecure") {
		base.Request.Insecure = s.Request.Insecure
	}
	if over("follow") {
		base.Request.FollowRedirects = s.Request.FollowRedirects
	}
	if over("expect-status") {
		base.Check.Status = s.Check.Status
	}
	if over("expect-header") {
		base.Check.Headers = s.Check.Headers
	}
	if over("expect-body") {
		base.Check.Body = s.Check.Body
	}
	if over("reject-body") {
		base.Check.BodyNot = s.Check.BodyNot
	}
	if over("expect-json") {
		base.Check.JSON = s.Check.JSON
	}
	if over("max-latency") {
		base.Check.MaxLatency = s.Check.MaxLatency
	}
	if over("rank-by") {
		base.Rank.By = s.Rank.By
	}
	if over("order") {
		base.Rank.Order = s.Rank.Order
	}
	if over("aggregate") {
		base.Rank.Aggregate = s.Rank.Aggregate
	}
	if over("percent") {
		base.Sample.Percent, base.Sample.Count = s.Sample.Percent, 0
	}
	if over("count") {
		base.Sample.Count = s.Sample.Count
	}
	if over("sample") {
		base.Sample.Strategy = s.Sample.Strategy
	}
	if over("seed") {
		base.Sample.Seed = s.Sample.Seed
	}
	if over("transport") {
		base.Transport = s.Transport
	}
	if over("port") {
		base.Port = s.Port
	}
	if over("attempts") {
		base.Attempts = s.Attempts
	}
	if over("concurrency") {
		base.Concurrency = s.Concurrency
	}
	if over("handshake-timeout") {
		base.HandshakeTimeout = s.HandshakeTimeout
	}
	return base, nil
}

func cmdProbe(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	src := &source{g: g}
	src.addFlags(fs)
	var sf specFlags
	sf.add(fs)
	asJSON := fs.Bool("json", false, "print the full result as JSON")
	quiet := fs.Bool("q", false, "print only the best server's name")
	allTiers := fs.Bool("all-tiers", false, "include servers your plan can't use")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: vpnprobe probe -country CC -url URL [flags] [URL]

Probes a share of a country's servers (50% by default) by sending the request
through each one, then ranks them. Example:

  vpnprobe probe -country CH -url https://example.com -expect-status 200 -rank-by ttfb

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 1 && sf.spec.Request.URL == "" {
		sf.spec.Request.URL = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	spec, err := sf.build(fs)
	if err != nil {
		return err
	}
	if spec.Request.URL == "" {
		fs.Usage()
		return errors.New("probe: give the URL to request with -url")
	}
	list, err := src.servers(ctx)
	if err != nil {
		return err
	}
	if spec.Filter.MaxTier == nil && !*allTiers {
		spec.Filter.MaxTier = src.maxTier(ctx)
	}
	key, err := src.key(ctx)
	if err != nil {
		return err
	}
	eng := &probe.Engine{Connector: &probe.WireGuardConnector{PrivateKey: key, Logf: verboseLog(g)}}
	var progress probe.Progress
	if !*quiet && !*asJSON {
		progress = func(done, total int, r probe.ServerResult) {
			fmt.Fprintf(os.Stderr, "[%d/%d] %-10s %s\n", done, total, r.Name, oneLine(r))
		}
	}
	res, err := eng.Run(ctx, spec, list, nil, progress)
	if err != nil {
		return err
	}
	switch {
	case *asJSON:
		return writeJSON(os.Stdout, res)
	case *quiet:
		if res.Best == nil {
			return errors.New("no server passed the probe")
		}
		fmt.Println(res.Best.Name)
		return nil
	}
	printResult(os.Stdout, res)
	if res.Best == nil {
		return errors.New("no server passed the probe")
	}
	return nil
}

func verboseLog(g *globals) func(string, ...any) {
	if !g.verbose {
		return nil
	}
	return func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }
}

func oneLine(r probe.ServerResult) string {
	if r.Error != "" {
		return "failed: " + r.Error
	}
	v := "-"
	if r.Value != nil {
		v = fmtValue(*r.Value)
	}
	return fmt.Sprintf("%d/%d passed, value %s", r.Passed, len(r.Attempts), v)
}

// fmtValue prints durations (stored in seconds for time metrics) plainly.
func fmtValue(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func printResult(w io.Writer, res *probe.Result) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "RANK\tSERVER\tCITY\tLOAD\tHANDSHAKE\tPASSED\t%s (%s)\tNOTE\n", strings.ToUpper(string(res.Metric)), res.Order)
	for _, r := range res.Servers {
		v := "-"
		if r.Value != nil {
			v = metricString(res.Metric, *r.Value)
		}
		note := r.Error
		if note == "" {
			for _, a := range r.Attempts {
				if len(a.Failures) > 0 {
					note = strings.Join(a.Failures, "; ")
					break
				}
				if a.Error != "" {
					note = a.Error
					break
				}
			}
		}
		hs := "-"
		if r.Handshake > 0 {
			hs = r.Handshake.D().Round(time.Millisecond).String()
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%d%%\t%s\t%d/%d\t%s\t%s\n", r.Rank, r.Name, r.City, r.Load, hs, r.Passed, len(r.Attempts), v, truncate(note, 60))
	}
	tw.Flush()
	fmt.Fprintf(w, "\nProbed %d of %d matching servers in %s.\n", res.Sampled, res.Matching, res.Took.D().Round(time.Millisecond))
	if res.Best != nil {
		fmt.Fprintf(w, "Best: %s", res.Best.Name)
		if res.Best.City != "" {
			fmt.Fprintf(w, " (%s)", res.Best.City)
		}
		if res.Best.Value != nil {
			fmt.Fprintf(w, ", %s %s", res.Metric, metricString(res.Metric, *res.Best.Value))
		}
		if c := res.Best.Connect; c != nil {
			fmt.Fprintf(w, ", %s entry %s", c.Protocol, c.IP)
			if len(c.Ports) > 0 {
				fmt.Fprintf(w, " ports %s", strings.Trim(strings.Join(strings.Fields(fmt.Sprint(c.Ports)), ","), "[]"))
			}
			fmt.Fprintln(w)
		} else {
			fmt.Fprintf(w, ", entry %s\n", res.Best.EntryIP)
		}
	}
}

// metricString prints time metrics (kept in milliseconds) as durations.
func metricString(m probe.Metric, v float64) string {
	switch m {
	case "ttfb", "total", "connect", "handshake":
		return time.Duration(v * float64(time.Millisecond)).Round(time.Millisecond).String()
	}
	return fmtValue(v)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
