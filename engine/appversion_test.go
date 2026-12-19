package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

func offlineAPI() *proton.Client {
	c := proton.NewClient()
	c.BaseURL = "http://127.0.0.1:1"
	return c
}

func TestAppVersionDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, stateFile), []byte(`{"settings":{},"appVersion":"linux-vpn@6.3.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{StateDir: dir, API: offlineAPI(), AppVersion: "macos-vpn@1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Status(); got.AppVersion != "macos-vpn@1.2.3" || got.DefaultAppVersion != "macos-vpn@1.2.3" {
		t.Fatalf("after the Linux override: %q (default %q), want the platform identity", got.AppVersion, got.DefaultAppVersion)
	}
	v := "macos-vpn@9.0.0"
	e.Handle(context.Background(), Request{Cmd: "login", AppVersion: &v})
	if got := e.Status().AppVersion; got != v {
		t.Fatalf("override not applied: %q", got)
	}
	e2, err := New(Options{StateDir: dir, API: offlineAPI(), AppVersion: "macos-vpn@1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	if got := e2.Status().AppVersion; got != v {
		t.Fatalf("override not kept across restarts: %q", got)
	}
	empty := ""
	e2.Handle(context.Background(), Request{Cmd: "login", AppVersion: &empty})
	if got := e2.Status().AppVersion; got != "macos-vpn@1.2.3" {
		t.Fatalf("clearing the override left %q", got)
	}
}
