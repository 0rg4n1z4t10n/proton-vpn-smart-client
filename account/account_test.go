package account

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/store"
)

func TestReadyKeyAndCache(t *testing.T) {
	var certs, lists atomic.Int32
	now := time.Unix(1_800_000_000, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vpn/v1/certificate":
			certs.Add(1)
			w.Write([]byte(`{"Code":1000,"Certificate":"c","ExpirationTime":1800600000,"RefreshTime":1800300000}`))
		case "/vpn/v1/logicals":
			lists.Add(1)
			w.Write([]byte(`{"Code":1000,"LogicalServers":[{"Name":"CH#1","ExitCountry":"CH","Status":1}]}`))
		case "/vpn/v2":
			w.Write([]byte(`{"Code":1000,"VPN":{"MaxTier":2}}`))
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	st, _ := store.Open(dir, "file")
	_ = st.Save(&store.State{Session: &proton.Session{UID: "u", AccessToken: "a", RefreshToken: "r"}})

	api := proton.NewClient()
	api.BaseURL = srv.URL
	a, err := Open(api, st)
	if err != nil {
		t.Fatal(err)
	}
	a.Now = func() time.Time { return now }
	a.CacheDir = dir

	k1, err := a.ReadyKey(context.Background(), KeyProbe)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := a.ReadyKey(context.Background(), KeyProbe)
	if k1 != k2 || certs.Load() != 1 {
		t.Fatalf("key changed or certificate requested %d times", certs.Load())
	}
	now = now.Add(400_000 * time.Second) // past RefreshTime
	if _, err := a.ReadyKey(context.Background(), KeyProbe); err != nil || certs.Load() != 2 {
		t.Fatalf("certificate not refreshed: %v %d", err, certs.Load())
	}

	// Reopening keeps the key.
	b, _ := Open(api, st)
	b.Now = a.Now
	k3, _ := b.ReadyKey(context.Background(), KeyProbe)
	if k3 != k1 {
		t.Fatal("key not persisted")
	}

	a.Now = time.Now
	for range 2 {
		if l, err := a.Servers(context.Background(), false); err != nil || len(l) != 1 {
			t.Fatal(l, err)
		}
	}
	if lists.Load() != 1 {
		t.Fatalf("server list downloaded %d times", lists.Load())
	}
	conn, _ := a.ReadyKey(context.Background(), KeyConnection)
	if conn == k1 {
		t.Fatal("probe and connection share a key")
	}
	if tier, err := a.MaxTier(context.Background()); err != nil || tier != 2 {
		t.Fatal(tier, err)
	}
	if err := a.Logout(context.Background()); err != nil {
		t.Log(err) // logout endpoint not faked
	}
	if a.SignedIn() {
		t.Fatal("still signed in")
	}
}

func TestReadyKeyWhenRateLimited(t *testing.T) {
	var certs, limit atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vpn/v1/certificate" {
			return
		}
		certs.Add(1)
		if limit.Load() > 0 {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"Code":2028,"Error":"Too many requests"}`))
			return
		}
		w.Write([]byte(`{"Code":1000,"Certificate":"c","ExpirationTime":1800600000,"RefreshTime":1800300000}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	st, _ := store.Open(dir, "file")
	_ = st.Save(&store.State{Session: &proton.Session{UID: "u", AccessToken: "a", RefreshToken: "r"}})
	open := func() *Account {
		api := proton.NewClient()
		api.BaseURL = srv.URL
		a, err := Open(api, st)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	now := time.Unix(1_800_000_000, 0)
	a := open()
	a.Now = func() time.Time { return now }
	if _, err := a.ReadyKey(context.Background(), KeyProbe); err != nil {
		t.Fatal(err)
	}

	// Past RefreshTime but before expiry, Proton says to wait an hour: the
	// current certificate keeps working.
	limit.Store(1)
	now = now.Add(400_000 * time.Second)
	if _, err := a.ReadyKey(context.Background(), KeyProbe); err != nil {
		t.Fatalf("want the current certificate to be used, got %v", err)
	}
	if certs.Load() != 2 {
		t.Fatalf("%d requests", certs.Load())
	}

	// A new run sees the saved wait and doesn't ask Proton at all, and a key
	// with no certificate yet fails with the time to come back.
	b := open()
	b.Now = a.Now
	_, err := b.ReadyKey(context.Background(), KeyConnection)
	var rl *proton.RateLimitError
	if !errors.As(err, &rl) || time.Until(rl.Until) < 50*time.Minute {
		t.Fatalf("got %v", err)
	}
	if certs.Load() != 2 {
		t.Fatalf("a request went out during the wait: %d", certs.Load())
	}
}
