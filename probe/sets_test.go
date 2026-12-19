package probe

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

const sampleConfig = `{
  "defaults": {"request": {"url": "http://probe.test/"}, "attempts": 1, "sample": {"percent": 100}},
  "sets": [
    {"name": "video", "domains": ["video.example", "cdn.video.example"], "probe": {"filter": {"countries": ["CH"]}}, "interval": "1s"},
    {"name": "work", "domains": ["work.example"], "server": "DE#1"},
    {"name": "rest", "domains": ["*"], "probe": {"filter": {"countries": ["DE"]}, "rank": {"by": "total"}}}
  ]
}`

func TestConfigAndRouting(t *testing.T) {
	c, err := ParseConfig([]byte(sampleConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.Sets[0].Probe.Request.URL != "http://probe.test/" || c.Sets[0].Probe.Attempts != 1 {
		t.Fatalf("defaults not merged: %+v", c.Sets[0].Probe)
	}
	if c.Sets[2].Probe.Rank.By != "total" {
		t.Fatalf("set override lost")
	}
	for host, want := range map[string]string{
		"video.example":       "video",
		"a.cdn.video.example": "video",
		"WWW.Work.Example.":   "work",
		"other.org":           "rest",
		"notvideo.example":    "rest",
	} {
		if got := c.Route(host); got == nil || got.Name != want {
			t.Errorf("%s -> %v, want %s", host, got, want)
		}
	}
	if _, err := ParseConfig([]byte(`{"sets":[{"name":"a","domains":["x"],"probe":{}}]}`)); err == nil {
		t.Error("a set with no probe URL and no pinned server should be rejected")
	}
}

func TestSchedulerHysteresis(t *testing.T) {
	f := newFakeNet(t, map[string]behavior{
		"CH#1": {delay: 10 * time.Millisecond},
		"CH#2": {delay: 60 * time.Millisecond},
	})
	margin := 0.2
	set := DomainSet{
		Name: "s", Domains: []string{"x"},
		Probe:  Spec{Filter: Filter{Countries: []string{"CH"}}, Request: Request{URL: "http://x/"}, Sample: Sample{Percent: 100}, Attempts: 1},
		Switch: Hysteresis{Margin: &margin, Rounds: 2},
	}
	if err := set.Probe.Normalize(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var changes []Change
	s := &Scheduler{
		Engine:   &Engine{Connector: f},
		Config:   &Config{Sets: []DomainSet{set}},
		Servers:  func(context.Context) ([]proton.LogicalServer, error) { return servers("CH#1", "CH#2"), nil },
		OnChange: func(c Change) { mu.Lock(); changes = append(changes, c); mu.Unlock() },
	}
	ctx := context.Background()
	s.RunOnce(ctx, set)
	if len(changes) != 1 || changes[0].To.Name != "CH#1" {
		t.Fatalf("first choice: %+v", changes)
	}

	// CH#2 becomes a little faster: within the margin, no switch. The
	// delays are long enough that a busy runner's jitter (tens of ms) can't
	// make CH#2 look 20% faster: with 50 vs 45 ms it did once, that run
	// counted as a win, and the next phase switched after one run.
	f.set("CH#1", behavior{delay: 300 * time.Millisecond})
	f.set("CH#2", behavior{delay: 280 * time.Millisecond})
	s.RunOnce(ctx, set)
	s.RunOnce(ctx, set)
	if len(changes) != 1 {
		t.Fatalf("switched inside the margin: %+v", changes[len(changes)-1])
	}

	// CH#2 is now much faster: switch only after two winning runs.
	f.set("CH#1", behavior{delay: 300 * time.Millisecond})
	f.set("CH#2", behavior{delay: 5 * time.Millisecond})
	s.RunOnce(ctx, set)
	if len(changes) != 1 {
		t.Fatal("switched after one run")
	}
	s.RunOnce(ctx, set)
	if len(changes) != 2 || changes[1].To.Name != "CH#2" || changes[1].From.Name != "CH#1" {
		t.Fatalf("expected a switch to CH#2: %+v", changes)
	}

	// CH#2 starts failing: switch away at once.
	f.set("CH#2", behavior{status: 500})
	s.RunOnce(ctx, set)
	if len(changes) != 3 || changes[2].To.Name != "CH#1" {
		t.Fatalf("expected failover to CH#1: %+v", changes)
	}
	cur := s.Current()
	if len(cur) != 1 || cur[0].Server.Name != "CH#1" {
		t.Fatalf("current %+v", cur)
	}
}

func TestSchedulerPinned(t *testing.T) {
	f := newFakeNet(t, map[string]behavior{"DE#1": {}, "DE#2": {}})
	c, err := ParseConfig([]byte(`{"sets":[{"name":"p","domains":["x"],"server":"DE#2"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []Change
	s := &Scheduler{
		Engine: &Engine{Connector: f}, Config: c,
		Servers:  func(context.Context) ([]proton.LogicalServer, error) { return servers("DE#1", "DE#2"), nil },
		OnChange: func(ch Change) { got = append(got, ch) },
	}
	if err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].To.Name != "DE#2" || f.connects.Load() != 0 {
		t.Fatalf("%+v connects=%d", got, f.connects.Load())
	}
}
