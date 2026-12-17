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

	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/engine"
	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/internal/fakeproton"
	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/proton"
	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/tunnel"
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

	sock := filepath.Join(dir, "smartvpnd.sock")
	start := func() *exec.Cmd {
		cmd := exec.Command(bin, "-state", state, "-socket", sock, "-gid", "0", "-api", api.URL, "-no-protect", "-probe-main-key")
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
	resolve := func(name string) {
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
		t.Fatalf("after resolving a news name, reached %q, want DE#2", got)
	}
	resolve("a.example.test")
	if got := get(); got != "CH#1" {
		t.Fatalf("after resolving a default name, reached %q, want CH#1", got)
	}

	call(map[string]any{"cmd": "disconnect"})
	if strings.Contains(sh(t, "scutil", "--dns"), "10.2.0.1") {
		t.Fatal("DNS still points into the tunnel after disconnect")
	}
	if out := sh(t, "route", "-n", "get", "-inet", "1.1.1.1"); strings.Contains(out, "utun") && strings.Contains(out, ifname) {
		t.Fatalf("route still goes into the tunnel after disconnect:\n%s", out)
	}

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

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}
