package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/proton"
	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/tunnel"
)

// startFake runs a test WireGuard server whose inside answers HTTP on
// 10.2.0.1:80 with its own name and the given status, and DNS on
// 10.2.0.1:53 with 10.2.0.1 for every A query.
func startFake(t *testing.T, name string, status int, clientPub []byte) *tunnel.TestServer {
	t.Helper()
	s, err := tunnel.NewTestServer(tunnel.TCP, clientPub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	ln, err := s.Net.ListenTCPAddrPort(netip.AddrPortFrom(tunnel.DNSv4, 80))
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, name)
	})}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	pc, err := s.Net.ListenUDPAddrPort(netip.AddrPortFrom(tunnel.DNSv4, 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go dnsLoop(pc)
	return s
}

func dnsLoop(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
		b.StartQuestions()
		b.Question(q)
		b.StartAnswers()
		if q.Type == dnsmessage.TypeA {
			b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: tunnel.DNSv4.As4()})
		}
		out, _ := b.Finish()
		pc.WriteTo(out, addr)
	}
}

type fakeLogical struct {
	name, country string
	srv           *tunnel.TestServer
}

// fakeAPI serves the Proton endpoints the engine uses.
func fakeAPI(t *testing.T, servers []fakeLogical) *proton.Client {
	t.Helper()
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v map[string]any) {
		v["Code"] = 1000
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/vpn/v1/certificate", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"Certificate": "x", "ExpirationTime": time.Now().Add(7 * 24 * time.Hour).Unix(), "RefreshTime": time.Now().Add(24 * time.Hour).Unix()})
	})
	mux.HandleFunc("/vpn/v2", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"VPN": map[string]any{"PlanName": "vpnplus", "PlanTitle": "VPN Plus", "MaxTier": 2}})
	})
	mux.HandleFunc("/vpn/v2/clientconfig", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"DefaultPorts": map[string]any{"WireGuard": map[string]any{"UDP": []int{51820}, "TCP": []int{443}, "TLS": []int{443}}}})
	})
	mux.HandleFunc("/vpn/v1/logicals", func(w http.ResponseWriter, r *http.Request) {
		var list []map[string]any
		for i, s := range servers {
			ep := s.srv.Endpoint
			list = append(list, map[string]any{
				"ID": s.name, "Name": s.name, "EntryCountry": s.country, "ExitCountry": s.country,
				"Tier": 2, "Status": 1, "Score": float64(i), "Load": 10,
				"Servers": []map[string]any{{
					"ID": s.name + "-1", "EntryIP": ep.Addr().String(), "Status": 1, "X25519PublicKey": s.srv.PublicKey,
					"EntryPerProtocol": map[string]any{"WireGuardTCP": map[string]any{"IPv4": ep.Addr().String(), "Ports": []int{int(ep.Port())}}},
				}},
			})
		}
		reply(w, map[string]any{"LogicalServers": list})
	})
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	c := proton.NewClient()
	c.BaseURL = hs.URL
	c.SetSession(&proton.Session{UID: "uid", AccessToken: "token", Username: "tester"})
	return c
}

func TestEngineRoutesDomainSets(t *testing.T) {
	api := proton.NewClient()
	e, err := New(Options{API: api, Logf: tunnel.TestLogf(t)})
	if err != nil {
		t.Fatal(err)
	}
	pub64, err := e.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := mustB64(t, pub64)
	servers := []fakeLogical{
		{"CH#1", "CH", startFake(t, "CH#1", 200, pub)},
		{"US#1", "US", startFake(t, "US#1", 200, pub)},
		{"DE#1", "DE", startFake(t, "DE#1", 503, pub)}, // fails the probe
		{"DE#2", "DE", startFake(t, "DE#2", 200, pub)},
	}
	*api = *fakeAPI(t, servers)
	e.api = api

	s := DefaultSettings()
	s.Transport = tunnel.TCP
	s.Default = Selection{Mode: ModeFastest, Country: "CH"}
	s.DomainSets = []DomainSet{
		{ID: "video", Domains: []string{"video.test"}, Enabled: true, Selection: Selection{Mode: ModeManual, Server: "US#1"}},
		{ID: "news", Domains: []string{"news.test"}, Enabled: true, Selection: Selection{Mode: ModeProbe, Country: "DE",
			Probe: &ProbeSpec{URL: "http://10.2.0.1/", SamplePercent: 100, TimeoutSeconds: 10}}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := e.SetSettings(ctx, s); err != nil {
		t.Fatal(err)
	}

	// The "system tunnel" is a user-space stack with the client address.
	sys, snet, err := netstack.CreateNetTUN([]netip.Addr{tunnel.ClientIPv4}, []netip.Addr{tunnel.DNSv4}, 1380)
	if err != nil {
		t.Fatal(err)
	}
	defer sys.Close()
	if err := e.Connect(ctx, sys, 0); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect()

	get := func() string {
		t.Helper()
		hc := &http.Client{Transport: &http.Transport{DialContext: snet.DialContext, DisableKeepAlives: true}, Timeout: 10 * time.Second}
		resp, err := hc.Get("http://10.2.0.1/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	resolve := func(name string) {
		t.Helper()
		if _, err := snet.LookupContextHost(ctx, name); err != nil {
			t.Fatalf("resolve %s: %v", name, err)
		}
	}

	if got := get(); got != "CH#1" {
		t.Fatalf("default path reached %q, want CH#1", got)
	}
	resolve("www.video.test")
	if got := get(); got != "US#1" {
		t.Fatalf("after resolving a video name, reached %q, want US#1", got)
	}
	resolve("www.news.test")
	if got := get(); got != "DE#2" {
		t.Fatalf("after resolving a news name, reached %q, want DE#2 (DE#1 fails the probe)", got)
	}
	resolve("example.test")
	if got := get(); got != "CH#1" {
		t.Fatalf("after resolving a default name, reached %q, want CH#1", got)
	}

	st := e.Status()
	if !st.Connected || len(st.Paths) != 3 {
		t.Fatalf("status %+v", st)
	}
	for _, p := range st.Paths {
		if p.ID == "news" && (len(p.Probe) != 2 || p.Probe[0].Server != "DE#2" || !p.Probe[0].OK) {
			t.Fatalf("news probe results %+v", p.Probe)
		}
	}

	// Moving a set to another server reroutes it without reconnecting.
	s.DomainSets[0].Selection.Server = "DE#2"
	if err := e.SetSettings(ctx, s); err != nil {
		t.Fatal(err)
	}
	resolve("www.video.test")
	if got := get(); got != "DE#2" {
		t.Fatalf("after moving the video set, reached %q, want DE#2", got)
	}
	if !strings.Contains(e.Status().Paths[0].Server+e.Status().Paths[1].Server+e.Status().Paths[2].Server, "DE#2") {
		t.Fatal("status should show DE#2")
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
