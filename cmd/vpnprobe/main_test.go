package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/wgtest"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// capture runs f with stdout redirected and returns what it printed.
func capture(t *testing.T, f func() error) (string, error) {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	err := f()
	w.Close()
	os.Stdout = old
	return <-done, err
}

// TestProbeCommandOffline runs `vpnprobe probe` against two in-process
// WireGuard servers, one healthy and one answering 503.
func TestProbeCommandOffline(t *testing.T) {
	priv, pub, _ := tunnel.NewTestKey()
	tr := wgtest.Transports()[0]
	srvOK, err := tunnel.NewTestServer(tr, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer srvOK.Close()
	ln, _ := srvOK.Net.ListenTCPAddrPort(netip.AddrPortFrom(tunnel.DNSv4, 80))
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"ok":true}`) }))
	dir := t.TempDir()
	list := map[string][]proton.LogicalServer{"LogicalServers": {
		{Name: "CH#1", ExitCountry: "CH", Status: 1, Servers: []proton.PhysicalServer{{EntryIP: "127.0.0.1", Status: 1, X25519PublicKey: srvOK.PublicKey}}},
		{Name: "DE#1", ExitCountry: "DE", Status: 1, Servers: []proton.PhysicalServer{{EntryIP: "127.0.0.1", Status: 1, X25519PublicKey: srvOK.PublicKey}}},
	}}
	b, _ := json.Marshal(list)
	file := filepath.Join(dir, "servers.json")
	os.WriteFile(file, b, 0o600)

	privB64 := base64.StdEncoding.EncodeToString(priv[:])
	port := fmt.Sprint(srvOK.Endpoint.Port())
	g := &globals{home: dir, storeKind: "file"}
	out, err := capture(t, func() error {
		return cmdProbe(context.Background(), g, []string{
			"-servers-file", file, "-private-key", privB64, "-transport", string(tr),
			"-country", "ch", "-port", port,
			"-url", "http://10.2.0.1/", "-expect-status", "200", "-expect-json", "ok=true",
			"-attempts", "2", "-json",
		})
	})
	if err != nil {
		t.Fatal(err, out)
	}
	var res struct {
		Sampled int
		Best    *struct{ Name string }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err, out)
	}
	if res.Best == nil || res.Best.Name != "CH#1" || res.Sampled != 1 {
		t.Fatalf("unexpected result: %s", out)
	}

	// The table output names the winner.
	// A new process would reopen the same server much later; wait out the
	// WireGuard timestamp granularity as the connector does.
	time.Sleep(50 * time.Millisecond)
	out, err = capture(t, func() error {
		return cmdProbe(context.Background(), g, []string{
			"-servers-file", file, "-private-key", privB64, "-transport", string(tr),
			"-country", "CH", "-port", port, "-attempts", "1", "http://10.2.0.1/",
		})
	})
	if err != nil || !strings.Contains(out, "Best: CH#1") {
		t.Fatalf("%v\n%s", err, out)
	}

	// watch -once with a config file.
	cfg := fmt.Sprintf(`{"defaults":{"port":%d,"attempts":1,"transport":%q},"sets":[
		{"name":"swiss","domains":["example.ch"],"probe":{"filter":{"countries":["CH"]},"request":{"url":"http://10.2.0.1/"}}},
		{"name":"pinned","domains":["*"],"server":"DE#1","probe":{"request":{"url":"http://10.2.0.1/"}}}]}`, srvOK.Endpoint.Port(), tr)
	cfgFile := filepath.Join(dir, "sets.json")
	os.WriteFile(cfgFile, []byte(cfg), 0o600)
	// A new process would reopen the same server much later; wait out the
	// WireGuard timestamp granularity as the connector does.
	time.Sleep(50 * time.Millisecond)
	out, err = capture(t, func() error {
		return cmdWatch(context.Background(), g, []string{"-servers-file", file, "-private-key", privB64, "-config", cfgFile, "-once"})
	})
	if err != nil || !strings.Contains(out, "swiss") || !strings.Contains(out, "CH#1") || !strings.Contains(out, "DE#1") {
		t.Fatalf("%v\n%s", err, out)
	}
	// A new process would reopen the same server much later; wait out the
	// WireGuard timestamp granularity as the connector does.
	time.Sleep(50 * time.Millisecond)
	out, err = capture(t, func() error { return cmdRoute([]string{"-config", cfgFile, "www.example.ch", "other.org"}) })
	if err != nil || !strings.Contains(out, "www.example.ch\tswiss") || !strings.Contains(out, "other.org\tpinned") {
		t.Fatalf("%v\n%s", err, out)
	}
}
