// Package probe picks the best VPN server for an HTTP request: it samples a
// share of the servers that match a filter, sends the request through each
// one, checks the answers and ranks the servers by a chosen measure.
package probe

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Duration is a time.Duration that reads and writes as "1.5s" in JSON.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v, err := time.ParseDuration(s)
		*d = Duration(v)
		return err
	}
	var n float64
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("duration: want \"10s\" or seconds, got %s", b)
	}
	*d = Duration(n * float64(time.Second))
	return nil
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Request is the HTTP request sent through every candidate server.
type Request struct {
	URL     string              `json:"url"`
	Method  string              `json:"method,omitempty"`  // default GET
	Headers map[string][]string `json:"headers,omitempty"` // sent as is
	Body    string              `json:"body,omitempty"`
	Timeout Duration            `json:"timeout,omitempty"` // per attempt, default 10s
	// Insecure skips TLS certificate checks (for testing your own endpoints).
	Insecure bool `json:"insecure,omitempty"`
	// FollowRedirects follows up to 10 redirects; by default the first answer counts.
	FollowRedirects bool `json:"follow_redirects,omitempty"`
	// MaxBody caps how much of the body is read for checks, default 1 MiB.
	MaxBody int64 `json:"max_body,omitempty"`
}

// Check lists what an answer must satisfy to count as a pass. Every listed
// condition must hold.
type Check struct {
	// Status accepts codes like "200", ranges like "200-299" and classes like "2xx".
	// Empty means 2xx or 3xx.
	Status []string `json:"status,omitempty"`
	// Headers maps a header name to a regular expression its value must match.
	Headers map[string]string `json:"headers,omitempty"`
	// Body is a regular expression the body must match; BodyNot must not match.
	Body    string `json:"body,omitempty"`
	BodyNot string `json:"body_not,omitempty"`
	// JSON maps a dotted path in a JSON body (a.b.0.c) to a regular expression
	// its value must match.
	JSON map[string]string `json:"json,omitempty"`
	// MaxLatency fails attempts slower than this (time to first byte).
	MaxLatency Duration `json:"max_latency,omitempty"`
}

// Metric is what servers are ranked by.
//
//	ttfb       time to the first byte of the answer (default)
//	total      time to read the whole answer
//	connect    time to open the connection (DNS, TCP and TLS) through the tunnel
//	handshake  WireGuard handshake time
//	load       Proton's reported load (lower is better)
//	score      Proton's own score (lower is better)
//	status     the HTTP status code
//	size       body size in bytes
//	header:NAME  a header's numeric value
//	json:PATH    a numeric value in a JSON body
//	body:REGEX   the first capture group (or match) of a regex in the body, as a number
type Metric string

// Rank says how to order servers that pass the checks.
type Rank struct {
	By        Metric `json:"by,omitempty"`        // default ttfb
	Order     string `json:"order,omitempty"`     // asc (default) or desc
	Aggregate string `json:"aggregate,omitempty"` // median (default), mean, min, max, p90
}

// Sample says which servers to try.
type Sample struct {
	// Percent of the matching servers to try, default 50. 100 tries all.
	Percent float64 `json:"percent,omitempty"`
	// Count, when set, tries exactly this many instead of a percentage.
	Count int `json:"count,omitempty"`
	// Strategy: random (default), score (Proton's best first), load (least loaded first).
	Strategy string `json:"strategy,omitempty"`
	// Seed makes the random sample repeatable when not zero.
	Seed int64 `json:"seed,omitempty"`
}

// Filter narrows the server list.
type Filter struct {
	Countries []string `json:"countries,omitempty"` // ISO codes, exit country
	Cities    []string `json:"cities,omitempty"`
	Servers   []string `json:"servers,omitempty"` // names like CH#12; when set only these
	MaxTier   *int     `json:"max_tier,omitempty"`
	// Require and Exclude list features: secure-core, tor, p2p, streaming, ipv6.
	// Secure Core and Tor servers are excluded unless required.
	Require []string `json:"require,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	MaxLoad int      `json:"max_load,omitempty"`
	// Protocol keeps only servers that take connections over this protocol:
	// wireguard-udp, wireguard-tcp, wireguard-tls, openvpn-udp, openvpn-tcp
	// or ikev2. The probe itself always goes over WireGuard (see
	// Spec.Transport) to the same machine, which has the same exit; results
	// then also give the machine's entry for this protocol.
	Protocol string `json:"protocol,omitempty"`
}

// ProtocolKey maps a protocol name to the key Proton's server list uses in
// EntryPerProtocol ("openvpn-udp" -> "OpenVPNUDP"). "" maps to "".
func ProtocolKey(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "":
		return "", nil
	case "wireguard-udp", "wireguard", "wg", "udp":
		return "WireGuardUDP", nil
	case "wireguard-tcp", "tcp":
		return "WireGuardTCP", nil
	case "wireguard-tls", "stealth", "tls":
		return "WireGuardTLS", nil
	case "openvpn-udp", "openvpn":
		return "OpenVPNUDP", nil
	case "openvpn-tcp":
		return "OpenVPNTCP", nil
	case "ikev2":
		return "IKEv2", nil
	}
	return "", fmt.Errorf("unknown protocol %q (want wireguard-udp, wireguard-tcp, wireguard-tls, openvpn-udp, openvpn-tcp or ikev2)", name)
}

// Spec is one complete probe.
type Spec struct {
	Name      string  `json:"name,omitempty"`
	Filter    Filter  `json:"filter"`
	Request   Request `json:"request"`
	Check     Check   `json:"check,omitempty"`
	Rank      Rank    `json:"rank,omitempty"`
	Sample    Sample  `json:"sample,omitempty"`
	Transport string  `json:"transport,omitempty"` // udp (default), tcp, tls
	Port      int     `json:"port,omitempty"`      // default per transport
	// Attempts per server, default 3; the first warms the connection up and
	// all count.
	Attempts         int      `json:"attempts,omitempty"`
	Concurrency      int      `json:"concurrency,omitempty"`       // servers probed at once, default 4
	HandshakeTimeout Duration `json:"handshake_timeout,omitempty"` // default 8s
}

// Normalize fills defaults and validates the spec.
func (s *Spec) Normalize() error {
	if s.Request.URL == "" {
		return fmt.Errorf("probe %q: no request URL", s.Name)
	}
	if !strings.Contains(s.Request.URL, "://") {
		s.Request.URL = "https://" + s.Request.URL
	}
	if s.Request.Method == "" {
		s.Request.Method = "GET"
	}
	s.Request.Method = strings.ToUpper(s.Request.Method)
	if s.Request.Timeout == 0 {
		s.Request.Timeout = Duration(10 * time.Second)
	}
	if s.Request.MaxBody == 0 {
		s.Request.MaxBody = 1 << 20
	}
	if s.Sample.Percent == 0 && s.Sample.Count == 0 {
		s.Sample.Percent = 50
	}
	if s.Sample.Percent < 0 || s.Sample.Percent > 100 {
		return fmt.Errorf("probe %q: percent must be between 0 and 100", s.Name)
	}
	if _, err := ProtocolKey(s.Filter.Protocol); err != nil {
		return fmt.Errorf("probe %q: %w", s.Name, err)
	}
	switch s.Sample.Strategy {
	case "":
		s.Sample.Strategy = "random"
	case "random", "score", "load":
	default:
		return fmt.Errorf("probe %q: unknown sample strategy %q", s.Name, s.Sample.Strategy)
	}
	if s.Rank.By == "" {
		s.Rank.By = "ttfb"
	}
	if _, err := parseMetric(s.Rank.By); err != nil {
		return fmt.Errorf("probe %q: %w", s.Name, err)
	}
	switch s.Rank.Order {
	case "":
		s.Rank.Order = "asc"
	case "asc", "desc":
	default:
		return fmt.Errorf("probe %q: order must be asc or desc", s.Name)
	}
	switch s.Rank.Aggregate {
	case "":
		s.Rank.Aggregate = "median"
	case "median", "mean", "min", "max", "p90":
	default:
		return fmt.Errorf("probe %q: unknown aggregate %q", s.Name, s.Rank.Aggregate)
	}
	if s.Attempts <= 0 {
		s.Attempts = 3
	}
	if s.Concurrency <= 0 {
		s.Concurrency = 4
	}
	if s.HandshakeTimeout == 0 {
		s.HandshakeTimeout = Duration(8 * time.Second)
	}
	if _, err := compileCheck(s.Check); err != nil {
		return fmt.Errorf("probe %q: %w", s.Name, err)
	}
	for i, c := range s.Filter.Countries {
		s.Filter.Countries[i] = strings.ToUpper(c)
	}
	return nil
}

type statusRange struct{ lo, hi int }

func parseStatus(s string) (statusRange, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 3 && strings.HasSuffix(s, "xx") && s[0] >= '1' && s[0] <= '5' {
		base := int(s[0]-'0') * 100
		return statusRange{base, base + 99}, nil
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a > b {
			return statusRange{}, fmt.Errorf("bad status range %q", s)
		}
		return statusRange{a, b}, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return statusRange{}, fmt.Errorf("bad status %q", s)
	}
	return statusRange{n, n}, nil
}

type compiledCheck struct {
	status  []statusRange
	headers map[string]*regexp.Regexp
	body    *regexp.Regexp
	bodyNot *regexp.Regexp
	json    map[string]*regexp.Regexp
	maxLat  time.Duration
}

func compileCheck(c Check) (*compiledCheck, error) {
	cc := &compiledCheck{headers: map[string]*regexp.Regexp{}, json: map[string]*regexp.Regexp{}, maxLat: c.MaxLatency.D()}
	statuses := c.Status
	if len(statuses) == 0 {
		statuses = []string{"2xx", "3xx"}
	}
	for _, s := range statuses {
		for _, part := range strings.Split(s, ",") {
			r, err := parseStatus(part)
			if err != nil {
				return nil, err
			}
			cc.status = append(cc.status, r)
		}
	}
	var err error
	for k, v := range c.Headers {
		if cc.headers[k], err = regexp.Compile(v); err != nil {
			return nil, fmt.Errorf("header %s: %w", k, err)
		}
	}
	if c.Body != "" {
		if cc.body, err = regexp.Compile(c.Body); err != nil {
			return nil, fmt.Errorf("body: %w", err)
		}
	}
	if c.BodyNot != "" {
		if cc.bodyNot, err = regexp.Compile(c.BodyNot); err != nil {
			return nil, fmt.Errorf("body_not: %w", err)
		}
	}
	for k, v := range c.JSON {
		if cc.json[k], err = regexp.Compile(v); err != nil {
			return nil, fmt.Errorf("json %s: %w", k, err)
		}
	}
	return cc, nil
}

type metricKind int

const (
	mTTFB metricKind = iota
	mTotal
	mConnect
	mHandshake
	mLoad
	mScore
	mStatus
	mSize
	mHeader
	mJSON
	mBody
)

type metric struct {
	kind metricKind
	arg  string
	re   *regexp.Regexp
}

func parseMetric(m Metric) (metric, error) {
	s := string(m)
	switch strings.ToLower(s) {
	case "ttfb", "latency":
		return metric{kind: mTTFB}, nil
	case "total":
		return metric{kind: mTotal}, nil
	case "connect":
		return metric{kind: mConnect}, nil
	case "handshake":
		return metric{kind: mHandshake}, nil
	case "load":
		return metric{kind: mLoad}, nil
	case "score":
		return metric{kind: mScore}, nil
	case "status":
		return metric{kind: mStatus}, nil
	case "size":
		return metric{kind: mSize}, nil
	}
	if k, v, ok := strings.Cut(s, ":"); ok && v != "" {
		switch strings.ToLower(k) {
		case "header":
			return metric{kind: mHeader, arg: v}, nil
		case "json":
			return metric{kind: mJSON, arg: v}, nil
		case "body":
			re, err := regexp.Compile(v)
			if err != nil {
				return metric{}, fmt.Errorf("rank body regex: %w", err)
			}
			return metric{kind: mBody, arg: v, re: re}, nil
		}
	}
	return metric{}, fmt.Errorf("unknown rank metric %q", s)
}

// perAttempt reports whether the metric is measured on each attempt (as
// opposed to once per server).
func (m metric) perAttempt() bool {
	return m.kind != mLoad && m.kind != mScore && m.kind != mHandshake
}
