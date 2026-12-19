package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// DomainSet routes a group of domains through one server. The server is
// either pinned by hand or chosen by the set's probe, which runs again every
// Interval and moves the set to a new server when one wins clearly.
type DomainSet struct {
	Name string `json:"name"`
	// Domains match a host and all its subdomains ("example.com" covers
	// "www.example.com"). "*" matches every host (the default route).
	Domains []string `json:"domains"`
	// Server pins the set to a server by name (CH#12); the probe still runs
	// for information but never moves the set.
	Server string `json:"server,omitempty"`
	// Probe chooses the server when Server is empty.
	Probe Spec `json:"probe"`
	// Interval between probe runs; zero probes once.
	Interval Duration `json:"interval,omitempty"`
	// Switch controls when a new winner replaces the current server.
	Switch Hysteresis `json:"switch,omitempty"`
}

// Hysteresis keeps a set from bouncing between servers that are about as good.
type Hysteresis struct {
	// Margin: a challenger must beat the current server by this fraction of
	// the current value (0.2 = 20% faster). Default 0.15.
	Margin *float64 `json:"margin,omitempty"`
	// Rounds: the same challenger must win this many runs in a row. Default 2.
	Rounds int `json:"rounds,omitempty"`
	// FailRounds: move right away after the current server fails this many
	// runs in a row. Default 1.
	FailRounds int `json:"fail_rounds,omitempty"`
}

func (h Hysteresis) margin() float64 {
	if h.Margin == nil {
		return 0.15
	}
	return *h.Margin
}

func (h Hysteresis) rounds() int {
	if h.Rounds <= 0 {
		return 2
	}
	return h.Rounds
}

func (h Hysteresis) failRounds() int {
	if h.FailRounds <= 0 {
		return 1
	}
	return h.FailRounds
}

// Config is a list of domain sets with shared probe defaults.
type Config struct {
	// Defaults are merged into every set's probe where the set leaves a field empty.
	Defaults Spec        `json:"defaults,omitempty"`
	Sets     []DomainSet `json:"sets"`
}

// LoadConfig reads a JSON configuration file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(b)
}

// ParseConfig parses and validates a configuration.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(c.Sets) == 0 {
		return nil, errors.New("config: no sets")
	}
	seen := map[string]bool{}
	for i := range c.Sets {
		s := &c.Sets[i]
		if s.Name == "" {
			s.Name = fmt.Sprintf("set%d", i+1)
		}
		if seen[s.Name] {
			return nil, fmt.Errorf("config: two sets are named %q", s.Name)
		}
		seen[s.Name] = true
		if len(s.Domains) == 0 {
			return nil, fmt.Errorf("config: set %q has no domains", s.Name)
		}
		mergeSpec(&s.Probe, c.Defaults)
		if s.Probe.Name == "" {
			s.Probe.Name = s.Name
		}
		if s.Server == "" || s.Probe.Request.URL != "" {
			if err := s.Probe.Normalize(); err != nil {
				return nil, fmt.Errorf("config: set %q: %w", s.Name, err)
			}
		}
	}
	return &c, nil
}

// mergeSpec fills empty fields of s from d.
func mergeSpec(s *Spec, d Spec) {
	if s.Request.URL == "" {
		s.Request = d.Request
	}
	if len(s.Filter.Countries) == 0 && len(s.Filter.Cities) == 0 && len(s.Filter.Servers) == 0 {
		s.Filter.Countries, s.Filter.Cities, s.Filter.Servers = d.Filter.Countries, d.Filter.Cities, d.Filter.Servers
	}
	if s.Filter.MaxTier == nil {
		s.Filter.MaxTier = d.Filter.MaxTier
	}
	if s.Filter.Require == nil {
		s.Filter.Require = d.Filter.Require
	}
	if s.Filter.Exclude == nil {
		s.Filter.Exclude = d.Filter.Exclude
	}
	if s.Filter.MaxLoad == 0 {
		s.Filter.MaxLoad = d.Filter.MaxLoad
	}
	if len(s.Check.Status) == 0 && s.Check.Body == "" && s.Check.BodyNot == "" && len(s.Check.Headers) == 0 && len(s.Check.JSON) == 0 && s.Check.MaxLatency == 0 {
		s.Check = d.Check
	}
	if s.Rank.By == "" {
		s.Rank.By = d.Rank.By
	}
	if s.Rank.Order == "" {
		s.Rank.Order = d.Rank.Order
	}
	if s.Rank.Aggregate == "" {
		s.Rank.Aggregate = d.Rank.Aggregate
	}
	if s.Sample.Percent == 0 && s.Sample.Count == 0 {
		s.Sample.Percent, s.Sample.Count = d.Sample.Percent, d.Sample.Count
	}
	if s.Sample.Strategy == "" {
		s.Sample.Strategy = d.Sample.Strategy
	}
	if s.Transport == "" {
		s.Transport = d.Transport
	}
	if s.Port == 0 {
		s.Port = d.Port
	}
	if s.Attempts == 0 {
		s.Attempts = d.Attempts
	}
	if s.Concurrency == 0 {
		s.Concurrency = d.Concurrency
	}
	if s.HandshakeTimeout == 0 {
		s.HandshakeTimeout = d.HandshakeTimeout
	}
}

// Route returns the set a host belongs to: the most specific domain wins,
// and a "*" set catches everything else. It returns nil when nothing matches.
func (c *Config) Route(host string) *DomainSet {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	var best *DomainSet
	bestLen := -1
	for i := range c.Sets {
		for _, d := range c.Sets[i].Domains {
			d = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(d), "."), "*.")
			l := -1
			switch {
			case d == "*":
				l = 0
			case host == d || strings.HasSuffix(host, "."+d):
				l = len(d)
			}
			if l > bestLen {
				best, bestLen = &c.Sets[i], l
			}
		}
	}
	return best
}

// Choice is the server a set currently uses.
type Choice struct {
	Set    string        `json:"set"`
	Server *ServerResult `json:"server,omitempty"`
	Pinned bool          `json:"pinned,omitempty"`
	Since  time.Time     `json:"since"`
}

// Change is sent when a set moves to another server.
type Change struct {
	Set    string        `json:"set"`
	From   *ServerResult `json:"from,omitempty"`
	To     *ServerResult `json:"to"`
	Reason string        `json:"reason"`
	At     time.Time     `json:"at"`
}

// Scheduler runs every set's probe on its interval and keeps each set's
// current server.
type Scheduler struct {
	Engine *Engine
	Config *Config
	// Servers returns the current server list (it is called before each run,
	// so it can refresh the list now and then).
	Servers func(ctx context.Context) ([]proton.LogicalServer, error)
	// OnResult is called after every run of a set.
	OnResult func(set string, r *Result, err error)
	// OnChange is called when a set moves to a new server (including the
	// first choice).
	OnChange func(Change)
	// Progress is passed to each run.
	Progress func(set string, done, total int, r ServerResult)

	mu      sync.Mutex
	state   map[string]*setState
	trigger map[string]chan struct{}
}

type setState struct {
	current    *ServerResult
	since      time.Time
	challenger string
	wins       int
	fails      int
}

// Current returns each set's choice.
func (s *Scheduler) Current() []Choice {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Choice
	for _, set := range s.Config.Sets {
		st := s.state[set.Name]
		c := Choice{Set: set.Name, Pinned: set.Server != ""}
		if st != nil && st.current != nil {
			cur := *st.current
			c.Server, c.Since = &cur, st.since
		}
		out = append(out, c)
	}
	return out
}

// ProbeNow asks a set's loop to run its probe right away.
func (s *Scheduler) ProbeNow(set string) {
	s.mu.Lock()
	ch := s.trigger[set]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Run probes every set until ctx ends. Sets with no interval run once.
func (s *Scheduler) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.state == nil {
		s.state = map[string]*setState{}
	}
	s.trigger = map[string]chan struct{}{}
	for _, set := range s.Config.Sets {
		s.trigger[set.Name] = make(chan struct{}, 1)
	}
	s.mu.Unlock()

	var wg sync.WaitGroup
	for _, set := range s.Config.Sets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.loop(ctx, set)
		}()
	}
	wg.Wait()
	return ctx.Err()
}

func (s *Scheduler) loop(ctx context.Context, set DomainSet) {
	for {
		s.RunOnce(ctx, set)
		if set.Interval <= 0 {
			return
		}
		t := time.NewTimer(set.Interval.D())
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-s.trigger[set.Name]:
			t.Stop()
		}
	}
}

// RunOnce probes one set and applies the switching rules.
func (s *Scheduler) RunOnce(ctx context.Context, set DomainSet) {
	servers, err := s.Servers(ctx)
	if err != nil {
		if s.OnResult != nil {
			s.OnResult(set.Name, nil, err)
		}
		return
	}

	s.mu.Lock()
	if s.state == nil {
		s.state = map[string]*setState{}
	}
	st := s.state[set.Name]
	if st == nil {
		st = &setState{}
		s.state[set.Name] = st
	}
	var include []string
	if st.current != nil {
		include = []string{st.current.Name}
	}
	s.mu.Unlock()

	spec := set.Probe
	if set.Server != "" && spec.Request.URL == "" {
		// Pinned with no probe: report the pinned server as is.
		i := slices.IndexFunc(servers, func(l proton.LogicalServer) bool { return strings.EqualFold(l.Name, set.Server) })
		if i < 0 {
			if s.OnResult != nil {
				s.OnResult(set.Name, nil, fmt.Errorf("set %q: server %s is not in the server list", set.Name, set.Server))
			}
			return
		}
		l := servers[i]
		r := &ServerResult{Rank: 1, Name: l.Name, ID: l.ID, Country: l.ExitCountry, City: l.City, Load: l.Load, Score: l.Score, OK: true}
		s.apply(set, st, r, &Result{Name: set.Name, Best: r, Servers: []ServerResult{*r}})
		return
	}
	if set.Server != "" {
		include = append(include, set.Server)
	}

	var progress Progress
	if s.Progress != nil {
		progress = func(done, total int, r ServerResult) { s.Progress(set.Name, done, total, r) }
	}
	res, err := s.Engine.Run(ctx, spec, servers, include, progress)
	if s.OnResult != nil {
		s.OnResult(set.Name, res, err)
	}
	if res == nil || ctx.Err() != nil {
		return
	}
	if set.Server != "" {
		for i := range res.Servers {
			if strings.EqualFold(res.Servers[i].Name, set.Server) {
				r := res.Servers[i]
				r.OK = true // pinned: the user's choice stands
				s.apply(set, st, &r, res)
				return
			}
		}
		return
	}
	s.decide(set, st, res)
}

func (s *Scheduler) apply(set DomainSet, st *setState, r *ServerResult, _ *Result) {
	s.mu.Lock()
	prev := st.current
	changed := prev == nil || prev.Name != r.Name
	st.current = r
	if changed {
		st.since = s.Engine.now()
	}
	s.mu.Unlock()
	if changed && s.OnChange != nil {
		reason := "pinned by hand"
		if prev != nil {
			reason = "pinned server changed"
		}
		s.OnChange(Change{Set: set.Name, From: prev, To: r, Reason: reason, At: s.Engine.now()})
	}
}

func (s *Scheduler) decide(set DomainSet, st *setState, res *Result) {
	s.mu.Lock()
	var change *Change
	now := s.Engine.now()
	best := res.Best
	var cur *ServerResult
	if st.current != nil {
		for i := range res.Servers {
			if res.Servers[i].Name == st.current.Name {
				cur = &res.Servers[i]
				break
			}
		}
	}
	switch {
	case best == nil:
		// Nothing passed; keep what we have.
		if cur != nil && !cur.OK {
			st.fails++
		}
	case st.current == nil:
		b := *best
		change = &Change{Set: set.Name, To: &b, Reason: "first choice", At: now}
	case cur == nil || !cur.OK:
		st.fails++
		if st.fails >= set.Switch.failRounds() && best.Name != st.current.Name {
			b := *best
			reason := "current server failed the probe"
			if cur == nil {
				reason = "current server is no longer available"
			}
			change = &Change{Set: set.Name, From: st.current, To: &b, Reason: reason, At: now}
		}
	default:
		st.fails = 0
		updated := *cur
		st.current = &updated
		if best.Name == cur.Name {
			st.challenger, st.wins = "", 0
			break
		}
		if !Better(best, cur, set.Probe.Rank.Order, set.Switch.margin()) {
			st.challenger, st.wins = "", 0
			break
		}
		if st.challenger == best.Name {
			st.wins++
		} else {
			st.challenger, st.wins = best.Name, 1
		}
		if st.wins >= set.Switch.rounds() {
			b := *best
			change = &Change{Set: set.Name, From: st.current, To: &b,
				Reason: fmt.Sprintf("won %d runs in a row by more than %.0f%%", st.wins, set.Switch.margin()*100), At: now}
		}
	}
	if change != nil {
		st.current = change.To
		st.since = now
		st.challenger, st.wins, st.fails = "", 0, 0
	}
	s.mu.Unlock()
	if change != nil && s.OnChange != nil {
		s.OnChange(*change)
	}
}
