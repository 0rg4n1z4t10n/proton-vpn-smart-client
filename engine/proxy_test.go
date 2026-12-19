package engine

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"golang.org/x/net/proxy"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/fakeproton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestProxiesFollowRules(t *testing.T) {
	sys, snet, err := netstack.CreateNetTUN([]netip.Addr{tunnel.ClientIPv4}, []netip.Addr{tunnel.DNSv4}, 1380)
	if err != nil {
		t.Fatal(err)
	}
	defer drainClose(sys)
	api := proton.NewClient()
	e, err := New(Options{API: api, Logf: tunnel.TestLogf(t), ProbeWithMainKey: true, ProxyDial: snet.DialContext})
	if err != nil {
		t.Fatal(err)
	}
	pub64, err := e.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := mustB64(t, pub64)
	*api = *fakeAPI(t, []*fakeproton.Server{startFake(t, "CH#1", "CH", 200, pub), startFake(t, "US#1", "US", 200, pub)})
	e.api = api

	socks, httpAddr := freePort(t), freePort(t)
	s := DefaultSettings()
	s.Transport = tunnel.TCP
	s.DomainSets = []DomainSet{{ID: "video", Name: "Video", Domains: []string{"video.test"}, Enabled: true, Selection: Selection{Mode: ModeManual, Server: "US#1"}}}
	s.Proxies = []Proxy{
		{ID: "s", Type: "socks5", Listen: socks, Enabled: true},
		{ID: "h", Type: "http", Listen: httpAddr, Username: "u", Password: "p", Via: "default", Enabled: true},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := e.SetSettings(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := e.Connect(ctx, sys, 0); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect()
	waitSet := time.Now().Add(20 * time.Second)
	for time.Now().Before(waitSet) {
		ready := 0
		for _, p := range e.Status().Paths {
			if p.Server != "" {
				ready++
			}
		}
		if ready == 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	body := func(hc *http.Client, u string) string {
		t.Helper()
		resp, err := hc.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %s %s", u, resp.Status, b)
		}
		return string(b)
	}
	d, err := proxy.SOCKS5("tcp", socks, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	viaSocks := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		return d.(proxy.ContextDialer).DialContext(ctx, n, a)
	}}}
	if got := body(viaSocks, "http://www.video.test/"); got != "US#1" {
		t.Fatalf("SOCKS5 to a video name reached %q, want US#1", got)
	}
	if got := body(viaSocks, "http://plain.test/"); got != "CH#1" {
		t.Fatalf("SOCKS5 to another name reached %q, want CH#1", got)
	}
	pu, _ := url.Parse("http://u:p@" + httpAddr)
	viaHTTP := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(pu)}}
	if got := body(viaHTTP, "http://www.video.test/"); got != "CH#1" {
		t.Fatalf("HTTP proxy with Via default reached %q, want CH#1", got)
	}
	noAuth := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: httpAddr})}}
	if resp, err := noAuth.Get("http://www.video.test/"); err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("without credentials got %s", resp.Status)
		}
	}
	if st := e.Status(); len(st.Proxies) != 2 || st.Proxies[0].Error != "" {
		t.Fatalf("proxy status %+v", st.Proxies)
	}
}

func TestProxyValidation(t *testing.T) {
	if err := (Proxy{ID: "x", Type: "socks5", Listen: "0.0.0.0:1080"}).Validate(nil); err == nil {
		t.Fatal("listening beyond this device without a password should fail")
	}
	if err := (Proxy{ID: "x", Type: "ftp"}).Validate(nil); err == nil {
		t.Fatal("unknown type should fail")
	}
	if err := (Proxy{ID: "x", Type: "http", Via: "nope"}).Validate(nil); err == nil {
		t.Fatal("unknown set should fail")
	}
}
