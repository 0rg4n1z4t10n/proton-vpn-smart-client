package probe

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// fakeNet routes each server name to its own local HTTP server.
type fakeNet struct {
	mu       sync.Mutex
	behavior map[string]behavior
	srv      map[string]*httptest.Server
	connects atomic.Int32
	fail     map[string]bool
}

type behavior struct {
	delay  time.Duration
	status int
	header string
	body   string
}

func newFakeNet(t *testing.T, b map[string]behavior) *fakeNet {
	f := &fakeNet{behavior: b, srv: map[string]*httptest.Server{}, fail: map[string]bool{}}
	for name := range b {
		f.srv[name] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			bh := f.behavior[name]
			f.mu.Unlock()
			time.Sleep(bh.delay)
			if bh.header != "" {
				w.Header().Set("X-Value", bh.header)
			}
			w.Header().Set("X-Server", name)
			st := bh.status
			if st == 0 {
				st = 200
			}
			w.WriteHeader(st)
			fmt.Fprint(w, bh.body)
		}))
		t.Cleanup(f.srv[name].Close)
	}
	return f
}

func (f *fakeNet) set(name string, b behavior) {
	f.mu.Lock()
	f.behavior[name] = b
	f.mu.Unlock()
}

type fakeLink struct{ addr string }

func (l fakeLink) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, l.addr)
}
func (fakeLink) HandshakeTime() time.Duration { return time.Millisecond }
func (fakeLink) Close()                       {}

func (f *fakeNet) Connect(_ context.Context, c Candidate, _ *Spec) (Link, error) {
	f.connects.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[c.Logical.Name] {
		return nil, fmt.Errorf("handshake failed")
	}
	return fakeLink{addr: f.srv[c.Logical.Name].Listener.Addr().String()}, nil
}

func servers(names ...string) []proton.LogicalServer {
	var out []proton.LogicalServer
	for i, n := range names {
		country, _, _ := strings.Cut(n, "#")
		out = append(out, proton.LogicalServer{
			ID: fmt.Sprint(i), Name: n, ExitCountry: country, Status: 1, Load: 10 + i, Score: float64(i),
			Servers: []proton.PhysicalServer{{EntryIP: "192.0.2.1", Status: 1, X25519PublicKey: "x"}},
		})
	}
	return out
}

func TestRankByLatencyAndChecks(t *testing.T) {
	f := newFakeNet(t, map[string]behavior{
		"CH#1": {delay: 120 * time.Millisecond},
		"CH#2": {delay: 5 * time.Millisecond},
		"CH#3": {delay: 1 * time.Millisecond, status: 503},
		"CH#4": {delay: 40 * time.Millisecond},
	})
	e := &Engine{Connector: f}
	spec := Spec{
		Filter:   Filter{Countries: []string{"ch"}},
		Request:  Request{URL: "http://probe.test/"},
		Sample:   Sample{Percent: 100},
		Attempts: 2,
	}
	res, err := e.Run(context.Background(), spec, servers("CH#1", "CH#2", "CH#3", "CH#4", "DE#1"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Matching != 4 || res.Sampled != 4 {
		t.Fatalf("matching %d sampled %d", res.Matching, res.Sampled)
	}
	if res.Best == nil || res.Best.Name != "CH#2" {
		t.Fatalf("best = %+v", res.Best)
	}
	order := []string{}
	for _, s := range res.Servers {
		order = append(order, s.Name)
	}
	if got := strings.Join(order, ","); got != "CH#2,CH#4,CH#1,CH#3" {
		t.Fatalf("order %s", got)
	}
	if res.Servers[3].OK || !strings.Contains(res.Servers[3].Error, "status 503") {
		t.Fatalf("CH#3 should fail on status: %+v", res.Servers[3])
	}
}

func TestSamplePercentage(t *testing.T) {
	names := []string{}
	b := map[string]behavior{}
	for i := 1; i <= 9; i++ {
		n := fmt.Sprintf("US#%d", i)
		names = append(names, n)
		b[n] = behavior{}
	}
	f := newFakeNet(t, b)
	e := &Engine{Connector: f, Rand: rand.New(rand.NewPCG(1, 2))}
	spec := Spec{Filter: Filter{Countries: []string{"US"}}, Request: Request{URL: "http://x/"}, Attempts: 1}
	res, err := e.Run(context.Background(), spec, servers(names...), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sampled != 5 || int(f.connects.Load()) != 5 { // ceil(9*50%)
		t.Fatalf("sampled %d, connects %d", res.Sampled, f.connects.Load())
	}
	spec.Sample = Sample{Percent: 20}
	res, _ = e.Run(context.Background(), spec, servers(names...), []string{"US#9"}, nil)
	found := false
	for _, s := range res.Servers {
		found = found || s.Name == "US#9"
	}
	if !found || res.Sampled < 2 {
		t.Fatalf("included server missing: %+v", res.Servers)
	}
}

func TestRankByHeaderAndBody(t *testing.T) {
	f := newFakeNet(t, map[string]behavior{
		"SE#1": {header: "12", body: `{"speed": {"mbps": 80}, "ok": true}`},
		"SE#2": {header: "40", body: `{"speed": {"mbps": 300}, "ok": true}`},
		"SE#3": {header: "99", body: `{"speed": {"mbps": 900}, "ok": false}`},
	})
	e := &Engine{Connector: f}
	spec := Spec{
		Filter:   Filter{Countries: []string{"SE"}},
		Request:  Request{URL: "http://x/"},
		Sample:   Sample{Percent: 100},
		Check:    Check{JSON: map[string]string{"ok": "^true$"}},
		Rank:     Rank{By: "json:speed.mbps", Order: "desc"},
		Attempts: 1,
	}
	res, err := e.Run(context.Background(), spec, servers("SE#1", "SE#2", "SE#3"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Best.Name != "SE#2" || *res.Best.Value != 300 {
		t.Fatalf("best %+v", res.Best)
	}
	spec.Check = Check{}
	spec.Rank = Rank{By: "header:X-Value", Order: "asc"}
	res, _ = e.Run(context.Background(), spec, servers("SE#1", "SE#2", "SE#3"), nil, nil)
	if res.Best.Name != "SE#1" {
		t.Fatalf("header rank best %s", res.Best.Name)
	}
	spec.Rank = Rank{By: `body:"mbps": (\d+)`, Order: "desc"}
	res, _ = e.Run(context.Background(), spec, servers("SE#1", "SE#2", "SE#3"), nil, nil)
	if res.Best.Name != "SE#3" {
		t.Fatalf("body rank best %s", res.Best.Name)
	}
}

func TestTunnelFailureRanksLast(t *testing.T) {
	f := newFakeNet(t, map[string]behavior{"NL#1": {}, "NL#2": {}})
	f.fail["NL#1"] = true
	e := &Engine{Connector: f}
	spec := Spec{Filter: Filter{Countries: []string{"NL"}}, Request: Request{URL: "http://x/"}, Sample: Sample{Percent: 100}, Attempts: 1}
	res, err := e.Run(context.Background(), spec, servers("NL#1", "NL#2"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Best.Name != "NL#2" || res.Servers[1].OK || !strings.Contains(res.Servers[1].Error, "handshake") {
		t.Fatalf("%+v", res.Servers)
	}
}

func TestFilterExcludesSecureCoreAndOffline(t *testing.T) {
	ss := servers("CH#1", "CH#2", "CH#3", "CH#4")
	ss[1].Features = proton.FeatureSecureCore
	ss[2].Status = 0
	ss[3].Tier = 2
	free := 0
	got := Match(ss, Filter{Countries: []string{"CH"}, MaxTier: &free})
	if len(got) != 1 || got[0].Name != "CH#1" {
		t.Fatalf("%+v", got)
	}
	got = Match(ss, Filter{Countries: []string{"CH"}, Require: []string{"secure-core"}})
	if len(got) != 1 || got[0].Name != "CH#2" {
		t.Fatalf("%+v", got)
	}
}

func TestStatusSpecs(t *testing.T) {
	cc, err := compileCheck(Check{Status: []string{"204", "300-302,4xx"}})
	if err != nil {
		t.Fatal(err)
	}
	for code, want := range map[int]bool{204: true, 200: false, 301: true, 303: false, 404: true, 500: false} {
		a := Attempt{Status: code}
		if got := len(cc.evaluate(&a, http.Header{}, nil)) == 0; got != want {
			t.Errorf("status %d: pass=%v want %v", code, got, want)
		}
	}
}

func TestAggregate(t *testing.T) {
	v := []float64{5, 1, 3, 100}
	for how, want := range map[string]float64{"median": 4, "mean": 27.25, "min": 1, "max": 100, "p90": 100} {
		if got := Aggregate(v, how); got != want {
			t.Errorf("%s = %v want %v", how, got, want)
		}
	}
}

func TestProtocolFilter(t *testing.T) {
	ls := servers("CH#1", "CH#2", "CH#3")
	// CH#1 lists OpenVPN with its own entry and ports, CH#2 says it has no
	// OpenVPN, CH#3 lists no per-protocol entries (every protocol on EntryIP).
	ls[0].Servers[0].EntryPerProtocol = map[string]*proton.ProtocolEntry{"OpenVPNUDP": {IPv4: "192.0.2.9", Ports: []int{1194, 80}}}
	ls[1].Servers[0].EntryPerProtocol = map[string]*proton.ProtocolEntry{"OpenVPNUDP": nil}
	if _, err := ProtocolKey("pptp"); err == nil {
		t.Fatal("pptp accepted")
	}
	m := Match(ls, Filter{Protocol: "openvpn-udp"})
	if len(m) != 2 || m[0].Name != "CH#1" || m[1].Name != "CH#3" {
		t.Fatalf("matched %v", m)
	}
	f := newFakeNet(t, map[string]behavior{"CH#1": {}, "CH#3": {}})
	res, err := (&Engine{Connector: f}).Run(context.Background(), Spec{
		Filter: Filter{Protocol: "OpenVPN-UDP"}, Request: Request{URL: "http://probe.test/"}, Sample: Sample{Percent: 100},
	}, ls, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]*Entry{}
	for _, s := range res.Servers {
		entries[s.Name] = s.Connect
	}
	if e := entries["CH#1"]; e == nil || e.IP != "192.0.2.9" || len(e.Ports) != 2 || e.Protocol != "openvpn-udp" {
		t.Fatalf("CH#1 entry %+v", e)
	}
	if e := entries["CH#3"]; e == nil || e.IP != "192.0.2.1" || len(e.Ports) != 0 {
		t.Fatalf("CH#3 entry %+v", e)
	}
}
