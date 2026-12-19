// Package proton is a small client for the Proton VPN API: login (SRP, 2FA),
// session refresh, the server list, client config and WireGuard certificates.
package proton

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultBaseURL is the Proton VPN API endpoint.
const DefaultBaseURL = "https://vpn-api.proton.me"

// DefaultAppVersion is sent as x-pm-appversion. "Other" is the value Proton's
// own open-source client library uses for third-party apps; this client does
// not present itself as one of Proton's apps.
const DefaultAppVersion = "Other"

// APIError is an error returned by the Proton API.
type APIError struct {
	HTTPStatus int             `json:"-"`
	Code       int             `json:"Code"`
	Message    string          `json:"Error"`
	Details    json.RawMessage `json:"Details,omitempty"`
	// RetryAfter is the wait the server asked for in its Retry-After header,
	// or zero.
	RetryAfter time.Duration `json:"-"`
	// Method and Path name the request that failed.
	Method string `json:"-"`
	Path   string `json:"-"`
}

// RateLimited reports whether err is Proton asking the client to slow down
// (HTTP 429, or 503 with Retry-After), and how long it asked to wait (zero
// when it didn't say).
func RateLimited(err error) (time.Duration, bool) {
	var e *APIError
	if !errors.As(err, &e) {
		return 0, false
	}
	if e.HTTPStatus == http.StatusTooManyRequests || (e.HTTPStatus == http.StatusServiceUnavailable && e.RetryAfter > 0) {
		return e.RetryAfter, true
	}
	return 0, false
}

// parseRetryAfter reads a Retry-After header: seconds or an HTTP date.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

func (e *APIError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("proton api: %s (code %d, http %d, %s %s)", e.Message, e.Code, e.HTTPStatus, e.Method, e.Path)
	}
	return fmt.Sprintf("proton api: %s (code %d, http %d)", e.Message, e.Code, e.HTTPStatus)
}

// AppRefused reports whether Proton may have refused the request because of
// the app identity in x-pm-appversion: an unsupported or invalid version, or
// "Operation not allowed" on a sign-in step.
func (e *APIError) AppRefused() bool {
	switch e.Code {
	case CodeAppVersionUnsupported, CodeAppVersionInvalid, CodeAppVersionBad:
		return true
	case CodeOperationNotAllowed:
		return strings.HasPrefix(e.Path, "/auth")
	}
	return false
}

// Well known API error codes.
const (
	CodeOK                    = 1000
	CodeMultiOK               = 1001
	CodeHumanVerification     = 9001
	CodeAppVersionUnsupported = 5003
	CodeAppVersionInvalid     = 5001
	CodeAppVersionBad         = 5002
	CodeOperationNotAllowed   = 8004
	CodeInvalidRefreshToken   = 10013
	CodeWrongPassword         = 8002
)

// Session holds the tokens of an authenticated (or anonymous) session.
type Session struct {
	UID          string    `json:"UID"`
	AccessToken  string    `json:"AccessToken"`
	RefreshToken string    `json:"RefreshToken"`
	Scopes       []string  `json:"Scopes,omitempty"`
	Username     string    `json:"Username,omitempty"`
	Anonymous    bool      `json:"Anonymous,omitempty"`
	Needs2FA     bool      `json:"Needs2FA,omitempty"`
	Created      time.Time `json:"Created"`
}

// Client talks to the Proton API. It is safe for concurrent use.
type Client struct {
	BaseURL    string
	AppVersion string
	UserAgent  string
	HTTP       *http.Client

	appVer atomic.Pointer[string]

	mu      sync.Mutex
	session *Session
	// OnSessionChange is called after tokens are refreshed or replaced so the
	// caller can persist them.
	OnSessionChange func(*Session)

	// Certificate requests are paced; see RequestCertificate.
	certMu        sync.Mutex
	certNotBefore time.Time
	certFails     int
}

// NewClient returns a client with sane defaults.
func NewClient() *Client {
	return &Client{
		BaseURL:    DefaultBaseURL,
		AppVersion: DefaultAppVersion,
		UserAgent:  "SmartVPN (third-party WireGuard client)",
		HTTP:       &http.Client{Timeout: 30 * time.Second},
	}
}

// Session returns a copy of the current session, if any.
func (c *Client) Session() *Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return nil
	}
	s := *c.session
	return &s
}

// SetSession replaces the current session.
func (c *Client) SetSession(s *Session) {
	c.mu.Lock()
	c.session = s
	cb := c.OnSessionChange
	c.mu.Unlock()
	if cb != nil {
		cb(s)
	}
}

type requestOpts struct {
	noAuth    bool
	headers   map[string]string
	noRefresh bool
}

// SetAppVersion changes the x-pm-appversion header while the client is in
// use; "" goes back to AppVersion.
func (c *Client) SetAppVersion(v string) {
	if v == "" {
		c.appVer.Store(nil)
		return
	}
	c.appVer.Store(&v)
}

// CurrentAppVersion is the x-pm-appversion value requests carry now.
func (c *Client) CurrentAppVersion() string { return c.appVersion() }

func (c *Client) appVersion() string {
	if v := c.appVer.Load(); v != nil {
		return *v
	}
	return c.AppVersion
}

func (c *Client) do(ctx context.Context, method, path string, body, out any, opts requestOpts) error {
	err := c.doOnce(ctx, method, path, body, out, opts)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.HTTPStatus == http.StatusUnauthorized && !opts.noAuth && !opts.noRefresh {
		if rerr := c.Refresh(ctx); rerr != nil {
			return fmt.Errorf("%w (refresh failed: %v)", err, rerr)
		}
		return c.doOnce(ctx, method, path, body, out, opts)
	}
	return err
}

func (c *Client) doOnce(ctx context.Context, method, path string, body, out any, opts requestOpts) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.protonmail.v1+json")
	req.Header.Set("x-pm-appversion", c.appVersion())
	req.Header.Set("User-Agent", c.UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if !opts.noAuth {
		if s := c.Session(); s != nil {
			req.Header.Set("x-pm-uid", s.UID)
			req.Header.Set("Authorization", "Bearer "+s.AccessToken)
		}
	}
	for k, v := range opts.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	var env APIError
	_ = json.Unmarshal(data, &env)
	if resp.StatusCode >= 400 || (env.Code != 0 && env.Code != CodeOK && env.Code != CodeMultiOK) {
		env.HTTPStatus = resp.StatusCode
		env.Method, env.Path = method, path
		env.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		if env.Message == "" {
			env.Message = http.StatusText(resp.StatusCode)
		}
		return &env
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode %s: %w", path, err)
		}
	}
	return nil
}

// Get performs an authenticated GET and decodes the JSON body into out.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out, requestOpts{})
}

// Post performs an authenticated POST.
func (c *Client) Post(ctx context.Context, path string, body, out any) error {
	return c.do(ctx, http.MethodPost, path, body, out, requestOpts{})
}
