package proton

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCertificatePacing(t *testing.T) {
	var calls, limited atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if limited.Load() > 0 {
			limited.Add(-1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"Code":2028,"Error":"Too many recent requests"}`))
			return
		}
		w.Write([]byte(`{"Code":1000,"SerialNumber":"1","ExpirationTime":2000000000,"RefreshTime":1900000000}`))
	}))
	defer srv.Close()
	c := NewClient()
	c.BaseURL = srv.URL
	c.SetSession(&Session{UID: "u", AccessToken: "a", RefreshToken: "r"})
	k, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer func(g, m time.Duration) { CertificateGap, CertificateMaxWait = g, m }(CertificateGap, CertificateMaxWait)
	CertificateGap = 300 * time.Millisecond
	ctx := context.Background()

	// Two requests in a row are spaced by the gap.
	start := time.Now()
	for i := 0; i < 2; i++ {
		if _, err := c.RequestCertificate(ctx, k, "t", 1440, nil); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 300*time.Millisecond {
		t.Fatalf("two requests took %s, want the gap between them", d)
	}

	// A 429 with Retry-After: 1 makes the next request wait about a second.
	limited.Store(1)
	time.Sleep(300 * time.Millisecond)
	_, err = c.RequestCertificate(ctx, k, "t", 1440, nil)
	var rl *RateLimitError
	if !errors.As(err, &rl) {
		t.Fatalf("got %v, want a RateLimitError", err)
	}
	if wait, ok := RateLimited(err); !ok || wait != time.Second {
		t.Fatalf("RateLimited = %s %v", wait, ok)
	}
	if until := time.Until(c.CertificateNotBefore()); until < 500*time.Millisecond {
		t.Fatalf("not before is %s away, want about 1s", until)
	}

	// Longer than CertificateMaxWait: fail at once without calling Proton.
	CertificateMaxWait = 100 * time.Millisecond
	before := calls.Load()
	if _, err := c.RequestCertificate(ctx, k, "t", 1440, nil); !errors.As(err, &rl) {
		t.Fatalf("got %v", err)
	}
	if calls.Load() != before {
		t.Fatal("a request went out while Proton asked to wait")
	}

	// Within CertificateMaxWait: wait, then succeed.
	CertificateMaxWait = 2 * time.Second
	if _, err := c.RequestCertificate(ctx, k, "t", 1440, nil); err != nil {
		t.Fatal(err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                              0,
		"120":                           2 * time.Minute,
		"Thu, 17 Dec 2026 12:00:30 GMT": 30 * time.Second,
		"soon":                          0,
	} {
		if got := parseRetryAfter(v, now); got != want {
			t.Errorf("%q: got %s want %s", v, got, want)
		}
	}
}
