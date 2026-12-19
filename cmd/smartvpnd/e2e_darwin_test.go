//go:build darwin && e2e

// End-to-end test of the helper daemon on a real Mac: it creates the utun
// interface, routes and DNS override, sends traffic for domain sets to their
// own servers, and puts DNS back on disconnect and after a crash. Proton is
// replaced by local stand-ins. Needs root:
//
//	sudo go test -tags e2e -run TestDaemon -v ./cmd/smartvpnd
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/engine"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/fakeproton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDaemonEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "smartvpnd")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	state := filepath.Join(dir, "state")

	// A signed-in account with a key, as if the user had logged in.
	acct := proton.NewClient()
	eng, err := engine.New(engine.Options{StateDir: state, API: acct})
	if err != nil {
		t.Fatal(err)
	}
	pub64, err := eng.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(pub64)
	// Setting the session saves the state, key included.
	acct.SetSession(&proton.Session{UID: "uid", AccessToken: "token", RefreshToken: "refresh", Username: "tester", Created: time.Now()})

	var servers []*fakeproton.Server
	for _, s := range []struct {
		name, country string
		status        int
	}{{"CH#1", "CH", 200}, {"US#1", "US", 200}, {"DE#1", "DE", 503}, {"DE#2", "DE", 200}} {
		fs, err := fakeproton.StartServer(s.name, s.country, s.status, pub)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(fs.Close)
		servers = append(servers, fs)
	}
	api := fakeproton.NewAPI(servers)
	t.Cleanup(api.Close)

	// The network's resolver for names that skip the VPN: every name is
	// 192.0.2.80. On loopback, so it is reachable without socket pinning.
	directIP := "192.0.2.80"
	resolverAddr := startDNS(t, net.ParseIP(directIP))

	sock := filepath.Join(dir, "smartvpnd.sock")
	start := func() *exec.Cmd {
		cmd := exec.Command(bin, "-state", state, "-socket", sock, "-gid", "0", "-api", api.URL, "-no-protect", "-probe-main-key", "-resolvers", resolverAddr)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50; i++ {
			if _, err := os.Stat(sock); err == nil {
				return cmd
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("daemon socket never appeared")
		return nil
	}
	d := start()
	t.Cleanup(func() {
		d.Process.Signal(syscall.SIGTERM)
		d.Wait()
	})

	call := func(req map[string]any) map[string]any {
		t.Helper()
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Minute))
		json.NewEncoder(c).Encode(req)
		line, err := bufio.NewReader(c).ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		json.Unmarshal(line, &out)
		if e, _ := out["error"].(string); e != "" {
			t.Fatalf("%v: %s", req["cmd"], e)
		}
		return out
	}

	settings := engine.DefaultSettings()
	settings.Transport = tunnel.TCP
	settings.Default = engine.Selection{Mode: engine.ModeFastest, Country: "CH"}
	settings.DomainSets = []engine.DomainSet{
		{ID: "video", Name: "Video", Domains: []string{"video.test"}, Enabled: true, Selection: engine.Selection{Mode: engine.ModeManual, Server: "US#1"}},
		{ID: "news", Name: "News", Domains: []string{"news.test"}, Enabled: true, Selection: engine.Selection{Mode: engine.ModeProbe, Country: "DE",
			Probe: &engine.ProbeSpec{URL: "http://10.2.0.1/", SamplePercent: 100, TimeoutSeconds: 10}}},
		{ID: "bank", Name: "Bank", Domains: []string{"bank.test"}, Enabled: true, Selection: engine.Selection{Mode: engine.ModeDirect}},
	}
	call(map[string]any{"cmd": "setSettings", "settings": settings})
	call(map[string]any{"cmd": "connect"})

	st := call(map[string]any{"cmd": "status"})
	ifname, _ := st["daemon"].(map[string]any)["interface"].(string)
	if !strings.HasPrefix(ifname, "utun") {
		t.Fatalf("no utun interface in status: %v", st)
	}
	t.Logf("tunnel interface %s", ifname)
	if out := sh(t, "ifconfig", ifname); !strings.Contains(out, "10.2.0.2") {
		t.Fatalf("utun lacks the tunnel address:\n%s", out)
	}
	if out := sh(t, "route", "-n", "get", "-inet", "1.1.1.1"); !strings.Contains(out, ifname) {
		t.Fatalf("internet traffic doesn't go into the tunnel:\n%s", out)
	}
	if !strings.Contains(sh(t, "scutil", "--dns"), "10.2.0.1") {
		t.Fatalf("system DNS isn't the tunnel's")
	}

	get := func() string {
		t.Helper()
		hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil}, Timeout: 15 * time.Second}
		resp, err := hc.Get("http://10.2.0.1/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	// The system resolver, as apps use it.
	resolve := func(name string) []string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		r := &net.Resolver{PreferGo: false}
		addrs, err := r.LookupHost(ctx, name)
		if err != nil {
			diag := func(name string, args ...string) {
				out, _ := exec.Command(name, args...).CombinedOutput()
				t.Logf("$ %s %s\n%s", name, strings.Join(args, " "), out)
			}
			diag("scutil", "--dns")
			diag("dig", "+time=3", "+tries=1", "@10.2.0.1", name)
			diag("dig", "+time=3", "+tries=1", name)
			diag("netstat", "-rn", "-f", "inet")
			logs := call(map[string]any{"cmd": "logs"})
			b, _ := json.MarshalIndent(logs["logs"], "", " ")
			t.Logf("daemon logs:\n%s", b)
			t.Fatalf("resolve %s: %v", name, err)
		}
		t.Logf("%s resolved to %v", name, addrs)
		return addrs
	}

	if got := get(); got != "CH#1" {
		t.Fatalf("default path reached %q, want CH#1", got)
	}
	// The fake servers answer every A query with 10.2.0.1, and the runner's
	// own background lookups go through the tunnel's DNS too, so one of
	// them can move 10.2.0.1 back to the default set between our lookup
	// and our request. Resolve again before calling it a failure.
	reachAfter := func(name, want, what string) {
		t.Helper()
		var got string
		for i := 0; i < 3; i++ {
			resolve(name)
			if got = get(); got == want {
				return
			}
			t.Logf("after resolving %s, reached %q; resolving again", name, got)
		}
		t.Fatalf("after resolving a %s name, reached %q, want %s", what, got, want)
	}
	reachAfter("www.video.test", "US#1", "video")
	reachAfter("www.news.test", "DE#2", "news")
	reachAfter("a.example.test", "CH#1", "default")

	// A set that skips the VPN is resolved by the network's resolver, and
	// its addresses get a host route around the tunnel before the answer
	// arrives.
	if addrs := resolve("www.bank.test"); len(addrs) != 1 || addrs[0] != directIP {
		t.Fatalf("bank name resolved to %v, want %s from the network's resolver", addrs, directIP)
	}
	if out := sh(t, "route", "-n", "get", "-inet", directIP); strings.Contains(out, ifname) {
		t.Fatalf("a direct set's address still goes into the tunnel:\n%s", out)
	}
	if out := sh(t, "route", "-n", "get", "-inet", "192.0.2.81"); !strings.Contains(out, ifname) {
		t.Fatalf("a neighbouring address should still go into the tunnel:\n%s", out)
	}

	call(map[string]any{"cmd": "disconnect"})
	if strings.Contains(sh(t, "scutil", "--dns"), "10.2.0.1") {
		t.Fatal("DNS still points into the tunnel after disconnect")
	}
	if out, _ := exec.Command("route", "-n", "get", "-inet", directIP).CombinedOutput(); strings.Contains(string(out), "destination: "+directIP) {
		t.Fatalf("the direct set's host route was left behind:\n%s", out)
	}
	if out := sh(t, "route", "-n", "get", "-inet", "1.1.1.1"); strings.Contains(out, "utun") && strings.Contains(out, ifname) {
		t.Fatalf("route still goes into the tunnel after disconnect:\n%s", out)
	}

	// Only domain sets use the VPN: no default routes into the tunnel, and
	// the tunnel resolves just the sets' names.
	only := settings
	only.Default = engine.Selection{Mode: engine.ModeDirect}
	only.DomainSets = settings.DomainSets[:1] // video, through US#1
	call(map[string]any{"cmd": "setSettings", "settings": only})
	call(map[string]any{"cmd": "connect"})
	st = call(map[string]any{"cmd": "status"})
	ifname, _ = st["daemon"].(map[string]any)["interface"].(string)
	if out := sh(t, "route", "-n", "get", "-inet", "1.1.1.1"); strings.Contains(out, ifname) {
		t.Fatalf("internet traffic goes into the tunnel in only-sets mode:\n%s", out)
	}
	dnsOut := sh(t, "scutil", "--dns")
	if !strings.Contains(dnsOut, "video.test") || !strings.Contains(dnsOut, "10.2.0.1") {
		t.Fatalf("no supplemental resolver for the set:\n%s", dnsOut)
	}
	resolve("www.video.test")
	if got := get(); got != "US#1" {
		t.Fatalf("only-sets mode: reached %q, want US#1", got)
	}
	call(map[string]any{"cmd": "disconnect"})
	if strings.Contains(sh(t, "scutil", "--dns"), "video.test") {
		t.Fatal("supplemental resolver left after disconnect")
	}
	call(map[string]any{"cmd": "setSettings", "settings": settings})

	// A crash leaves DNS pointing into the tunnel; the next start puts it back.
	call(map[string]any{"cmd": "connect"})
	if !strings.Contains(sh(t, "scutil", "--dns"), "10.2.0.1") {
		t.Fatal("system DNS isn't the tunnel's after reconnecting")
	}
	d.Process.Kill()
	d.Wait()
	d = start()
	time.Sleep(time.Second)
	if strings.Contains(sh(t, "scutil", "--dns"), "10.2.0.1") {
		t.Fatal("DNS wasn't restored after a crash")
	}
}

// startDNS answers every A query with ip, on loopback.
func startDNS(t *testing.T, ip net.IP) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(b[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			out := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
			out.StartQuestions()
			out.Question(q)
			out.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				out.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte(ip.To4())})
			}
			msg, _ := out.Finish()
			pc.WriteTo(msg, from)
		}
	}()
	return pc.LocalAddr().String()
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}
