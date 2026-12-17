package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/proton"
)

// Proton limits how often an account may register keys. The engine makes a
// key once and keeps it, and the gate below spaces out the certificate
// requests that register it, so restarts, settings changes and errors can't
// turn into a burst of requests.
const (
	certMinGap      = 5 * time.Second // between any two requests
	certPerHour     = 6               // at most this many in a rolling hour
	certBackoffBase = time.Minute     // first wait after a failure, doubling
	certBackoffMax  = time.Hour
)

// certGate is kept in the state file, so its limits hold across restarts
// and between the app and its tunnel extension.
type certGate struct {
	Recent    []int64 `json:"recent,omitempty"` // unix times of requests in the last hour
	Failures  int     `json:"failures,omitempty"`
	NotBefore int64   `json:"notBefore,omitempty"` // unix time; no request before it
}

// ErrCertRateLimited means a certificate request was held back to avoid
// Proton's rate limit.
type ErrCertRateLimited struct{ Until time.Time }

func (e *ErrCertRateLimited) Error() string {
	return fmt.Sprintf("waiting until %s before asking Proton for another certificate", e.Until.Format(time.Kitchen))
}

// wait returns how long until a request is allowed.
func (g *certGate) wait(now time.Time) time.Duration {
	cut := now.Add(-time.Hour).Unix()
	kept := g.Recent[:0]
	for _, t := range g.Recent {
		if t > cut {
			kept = append(kept, t)
		}
	}
	g.Recent = kept
	at := time.Unix(g.NotBefore, 0)
	if n := len(g.Recent); n > 0 {
		if t := time.Unix(g.Recent[n-1], 0).Add(certMinGap); t.After(at) {
			at = t
		}
		if n >= certPerHour {
			if t := time.Unix(g.Recent[n-certPerHour], 0).Add(time.Hour); t.After(at) {
				at = t
			}
		}
	}
	if d := at.Sub(now); d > 0 {
		return d
	}
	return 0
}

// record notes a request made at now and how it went.
func (g *certGate) record(now time.Time, err error) {
	g.Recent = append(g.Recent, now.Unix())
	if err == nil {
		g.Failures, g.NotBefore = 0, 0
		return
	}
	g.Failures++
	d := certBackoffBase << min(g.Failures-1, 6)
	if d > certBackoffMax {
		d = certBackoffMax
	}
	var ae *proton.APIError
	if errors.As(err, &ae) && ae.RetryAfter > d {
		d = min(ae.RetryAfter, 6*time.Hour)
	}
	g.NotBefore = now.Add(d).Unix()
}

// requestCert asks Proton for a certificate when the gate allows it. A
// short wait is slept through; a longer one returns ErrCertRateLimited.
func (e *Engine) requestCert(ctx context.Context, k *proton.KeyPair, name string, netShield int) (*proton.Certificate, error) {
	e.mu.Lock()
	d := e.st.CertGate.wait(time.Now())
	e.mu.Unlock()
	if d > certMinGap {
		return nil, &ErrCertRateLimited{Until: time.Now().Add(d)}
	}
	if d > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(d):
		}
	}
	lvl := netShield
	c, err := e.api.RequestCertificate(ctx, k, name, 7*24*60, &proton.CertificateFeatures{NetShieldLevel: &lvl})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.mu.Lock()
	var rl *proton.RateLimitError
	if errors.As(err, &rl) && rl.Err == nil {
		// The client held the request back itself; nothing was sent.
		if u := rl.Until.Unix(); u > e.st.CertGate.NotBefore {
			e.st.CertGate.NotBefore = u
		}
	} else {
		e.st.CertGate.record(time.Now(), err)
	}
	e.mu.Unlock()
	e.save()
	return c, err
}

// usable reports whether a certificate can still be used, even if it is due
// for renewal or has another NetShield level.
func usable(c *proton.Certificate) bool {
	return c != nil && time.Now().Unix() < c.ExpirationTime-60
}
