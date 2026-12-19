package engine

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/fakeproton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

func startFake(t *testing.T, name, country string, status int, clientPub []byte) *fakeproton.Server {
	t.Helper()
	s, err := fakeproton.StartServer(name, country, status, clientPub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func fakeAPI(t *testing.T, servers []*fakeproton.Server) *proton.Client {
	t.Helper()
	hs := fakeproton.NewAPI(servers)
	t.Cleanup(hs.Close)
	c := proton.NewClient()
	c.BaseURL = hs.URL
	c.SetSession(&proton.Session{UID: "uid", AccessToken: "token", Username: "tester"})
	return c
}

func TestEngineRoutesDomainSets(t *testing.T) {
	api := proton.NewClient()
	e, err := New(Options{API: api, Logf: tunnel.TestLogf(t), ProbeWithMainKey: true})
	if err != nil {
		t.Fatal(err)
	}
	pub64, err := e.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := mustB64(t, pub64)
	servers := []*fakeproton.Server{
		startFake(t, "CH#1", "CH", 200, pub),
		startFake(t, "US#1", "US", 200, pub),
		startFake(t, "DE#1", "DE", 503, pub), // fails the probe
		startFake(t, "DE#2", "DE", 200, pub),
	}
	*api = *fakeAPI(t, servers)
	e.api = api

	s := DefaultSettings()
	s.Transport = tunnel.TCP
	s.Default = Selection{Mode: ModeFastest, Country: "CH"}
	s.DomainSets = []DomainSet{
		{ID: "video", Domains: []string{"video.test"}, Enabled: true, Selection: Selection{Mode: ModeManual, Server: "US#1"}},
		{ID: "news", Domains: []string{"news.test"}, Enabled: true, Selection: Selection{Mode: ModeProbe, Country: "DE",
			Probe: &ProbeSpec{URL: "http://10.2.0.1/", SamplePercent: 100, TimeoutSeconds: 30}}},
	}
	// The probe timeout leaves room for WireGuard's 5 s handshake retry:
	// under the race detector on a busy macOS runner, a probe of DE#2 ran
	// out of its 10 s and the set fell back to DE#1. The engine now logs
	// why each probe failed, so a repeat shows its cause.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := e.SetSettings(ctx, s); err != nil {
		t.Fatal(err)
	}

	// The "system tunnel" is a user-space stack with the client address.
	sys, snet, err := netstack.CreateNetTUN([]netip.Addr{tunnel.ClientIPv4}, []netip.Addr{tunnel.DNSv4}, 1380)
	if err != nil {
		t.Fatal(err)
	}
	defer drainClose(sys)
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

// Probes must not use the connection's key: a server treats one key as one
// peer, so a probe would take over the live tunnel.
func TestProbeUsesItsOwnKey(t *testing.T) {
	dir := t.TempDir()
	e, err := New(Options{StateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	ep := Endpoint{Logical: "CH#1", Entry: netip.MustParseAddr("192.0.2.1")}
	live, probe := e.tunnelConfig(ep), e.probeConfig(ep)
	if live.PrivateKey == probe.PrivateKey {
		t.Fatal("probe uses the connection's key")
	}
	// Both keys survive a restart.
	e.save()
	e2, err := New(Options{StateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if e2.tunnelConfig(ep).PrivateKey != live.PrivateKey || e2.probeConfig(ep).PrivateKey != probe.PrivateKey {
		t.Fatal("keys changed after reload")
	}
}
