package proton

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestAppRefusedAndAppVersion(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("x-pm-appversion"))
		mu.Unlock()
		w.WriteHeader(422)
		w.Write([]byte(`{"Code":8004,"Error":"Operation not allowed"}`))
	}))
	defer ts.Close()
	c := NewClient()
	c.BaseURL = ts.URL
	err := c.do(context.Background(), http.MethodPost, "/auth/info", map[string]any{}, nil, requestOpts{noRefresh: true})
	var api *APIError
	if !errors.As(err, &api) || !api.AppRefused() {
		t.Fatalf("err = %v, want an app refusal", err)
	}
	if !strings.Contains(err.Error(), "POST /auth/info") {
		t.Fatalf("error %q doesn't name the request", err)
	}
	c.SetAppVersion("macos-vpn@9.9.9")
	c.do(context.Background(), http.MethodGet, "/vpn/logicals", nil, nil, requestOpts{noRefresh: true})
	err = c.do(context.Background(), http.MethodGet, "/vpn/logicals", nil, nil, requestOpts{noRefresh: true})
	if errors.As(err, &api) && api.AppRefused() {
		t.Fatalf("8004 outside sign-in counted as an app refusal")
	}
	c.SetAppVersion("")
	c.do(context.Background(), http.MethodGet, "/x", nil, nil, requestOpts{noRefresh: true})
	mu.Lock()
	defer mu.Unlock()
	want := []string{DefaultAppVersion, "macos-vpn@9.9.9", "macos-vpn@9.9.9", DefaultAppVersion}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("app versions sent %v, want %v", seen, want)
	}
}
