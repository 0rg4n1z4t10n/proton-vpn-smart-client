package engine

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/fakeproton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

func TestCertGateLimits(t *testing.T) {
	var g certGate
	now := time.Unix(1_000_000, 0)
	if d := g.wait(now); d != 0 {
		t.Fatalf("first wait %v", d)
	}
	for i := 0; i < certPerHour; i++ {
		g.record(now, nil)
		if d := g.wait(now); d != certMinGap && i < certPerHour-1 {
			t.Fatalf("gap after %d: %v", i, d)
		}
		now = now.Add(certMinGap)
	}
	if d := g.wait(now); d < 50*time.Minute {
		t.Fatalf("hourly cap not applied: %v", d)
	}
	now = now.Add(time.Hour)
	if d := g.wait(now); d != 0 {
		t.Fatalf("cap did not clear: %v", d)
	}
	g.record(now, errors.New("x"))
	g.record(now, errors.New("x"))
	if d := g.wait(now); d != 2*certBackoffBase {
		t.Fatalf("backoff %v", d)
	}
	g.record(now, &proton.APIError{HTTPStatus: 429, RetryAfter: 3 * time.Hour})
	if d := g.wait(now); d != 3*time.Hour {
		t.Fatalf("retry-after %v", d)
	}
}

func TestCertificateRequestsAreSpacedOut(t *testing.T) {
	o := &fakeproton.APIOptions{}
	status := http.StatusTooManyRequests
	o.CertStatus = func() int { return status }
	hs := fakeproton.NewAPIWith(nil, o)
	defer hs.Close()
	api := proton.NewClient()
	api.BaseURL = hs.URL
	api.SetSession(&proton.Session{UID: "uid", AccessToken: "token", Username: "tester"})
	dir := t.TempDir()
	e, err := New(Options{API: api, StateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.Prepare(ctx); err == nil {
		t.Fatal("expected an error")
	}
	// Retrying right away, or after a restart, must not ask Proton again.
	for i := 0; i < 5; i++ {
		err := e.Prepare(ctx)
		var rl *ErrCertRateLimited
		if !errors.As(err, &rl) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	e2, err := New(Options{API: api, StateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.Prepare(ctx); err == nil {
		t.Fatal("expected an error after restart")
	}
	if n := o.CertCalls.Load(); n != 1 {
		t.Fatalf("certificate requests: %d, want 1", n)
	}

	// Once the wait is over, a good answer clears the backoff, and a
	// valid certificate is kept rather than requested again.
	status = http.StatusOK
	e2.mu.Lock()
	e2.st.CertGate.NotBefore = 0
	e2.mu.Unlock()
	if err := e2.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := e2.Prepare(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := o.CertCalls.Load(); n != 2 {
		t.Fatalf("certificate requests: %d, want 2", n)
	}
	// A NetShield change needs a new certificate; while the gate is
	// closed the old one keeps working.
	s := e2.Settings()
	s.NetShieldLevel = 2
	e2.mu.Lock()
	e2.st.Settings = s
	e2.st.CertGate.NotBefore = time.Now().Add(time.Hour).Unix()
	e2.mu.Unlock()
	if err := e2.Prepare(ctx); err != nil {
		t.Fatalf("kept certificate should be used: %v", err)
	}
	if n := o.CertCalls.Load(); n != 2 {
		t.Fatalf("certificate requests: %d, want 2", n)
	}
}
