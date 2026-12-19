// Package account ties the API client, the saved sign-in state and the
// WireGuard key together, so callers can ask for "a server list" or "a key
// Proton accepts" without minding sessions, refreshes and certificates.
package account

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/store"
)

// CertificateMinutes is how long a requested certificate stays valid.
var CertificateMinutes = 7 * 24 * 60

// DeviceName labels the certificates this tool requests in the account.
var DeviceName = "vpnprobe"

// TwoFactorPrompt asks for a one-time code when the account has TOTP.
type TwoFactorPrompt func(ctx context.Context) (string, error)

// Account is a signed-in (or not yet signed-in) user.
type Account struct {
	API   *proton.Client
	Store store.Store
	// CacheDir, when set, keeps the server list for ServerListMaxAge.
	CacheDir string
	Now      func() time.Time

	mu    sync.Mutex
	state *store.State
}

// Key purposes. Probes and the live VPN connection use different keys: a
// WireGuard server knows a key as one peer with one address, so a probe that
// reached the connected server with the connection's key would take the
// live tunnel's place on that server.
const (
	KeyProbe      = "probe"
	KeyConnection = "connection"
)

// ServerListMaxAge is how long a cached server list is reused.
var ServerListMaxAge = 10 * time.Minute

// ErrNotSignedIn is returned when an operation needs a session.
var ErrNotSignedIn = errors.New("not signed in; run `vpnprobe login` first")

// Open loads the saved state, if any, and wires session refreshes to the store.
func Open(api *proton.Client, st store.Store) (*Account, error) {
	api.OnSessionChange = nil
	a := &Account{API: api, Store: st, Now: time.Now}
	s, err := st.Load()
	switch {
	case errors.Is(err, store.ErrNotFound):
		s = &store.State{}
	case err != nil:
		return nil, err
	}
	a.state = s
	if s.AppVersion != "" && api.AppVersion == proton.DefaultAppVersion {
		api.AppVersion = s.AppVersion
	}
	if s.Session != nil {
		api.SetSession(s.Session)
	}
	api.SetCertificateNotBefore(s.CertificateNotBefore)
	api.OnSessionChange = func(sess *proton.Session) {
		// Only persist refreshed tokens of a full session; login saves its
		// own result and logout clears the store.
		if sess == nil || sess.Anonymous || sess.Needs2FA {
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.state.Session == nil || a.state.Session.UID != sess.UID {
			return
		}
		a.state.Session = sess
		_ = a.Store.Save(a.state)
	}
	return a, nil
}

// SignedIn reports whether a session is saved.
func (a *Account) SignedIn() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state.Session != nil
}

// Username returns the saved user name.
func (a *Account) Username() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.Session == nil {
		return ""
	}
	return a.state.Session.Username
}

// Login signs in and saves the session. The password is not kept. opts
// carries a solved human verification token when Proton asked for one.
func (a *Account) Login(ctx context.Context, username string, password []byte, twoFactor TwoFactorPrompt, opts proton.LoginOptions) error {
	a.API.SetSession(nil)
	sess, err := a.API.Login(ctx, username, password, opts)
	if err != nil {
		return err
	}
	if sess.Needs2FA {
		if twoFactor == nil {
			return errors.New("the account needs a two-factor code")
		}
		code, err := twoFactor(ctx)
		if err != nil {
			return err
		}
		if err := a.API.Submit2FA(ctx, code); err != nil {
			return fmt.Errorf("two-factor code: %w", err)
		}
		sess = a.API.Session()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state.Session = sess
	for _, k := range a.state.Keys {
		k.Certificate, k.CertificateKey = nil, ""
	}
	a.state.MaxTier = nil
	a.state.AppVersion = a.API.AppVersion
	return a.Store.Save(a.state)
}

// Logout ends the session at Proton (best effort) and forgets everything.
func (a *Account) Logout(ctx context.Context) error {
	var apiErr error
	if a.SignedIn() {
		apiErr = a.API.Logout(ctx)
	}
	a.mu.Lock()
	a.state = &store.State{}
	a.mu.Unlock()
	a.API.SetSession(nil)
	if err := a.Store.Delete(); err != nil {
		return err
	}
	return apiErr
}

// Key returns the key for a purpose, creating and saving one on first use.
func (a *Account) Key(purpose string) (*proton.KeyPair, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, _, err := a.keyLocked(purpose)
	return k, err
}

func (a *Account) keyLocked(purpose string) (*proton.KeyPair, *store.Key, error) {
	if a.state.Keys == nil {
		a.state.Keys = map[string]*store.Key{}
	}
	if sk := a.state.Keys[purpose]; sk != nil && len(sk.Seed) > 0 {
		k, err := proton.KeyPairFromSeed(base64.StdEncoding.EncodeToString(sk.Seed))
		return k, sk, err
	}
	k, err := proton.NewKeyPair()
	if err != nil {
		return nil, nil, err
	}
	sk := &store.Key{Seed: k.Ed25519.Seed()}
	a.state.Keys[purpose] = sk
	return k, sk, a.Store.Save(a.state)
}

// ReadyKey returns the WireGuard private key for a purpose after making sure
// Proton has a current certificate for it.
func (a *Account) ReadyKey(ctx context.Context, purpose string) ([32]byte, error) {
	if !a.SignedIn() {
		return [32]byte{}, ErrNotSignedIn
	}
	a.mu.Lock()
	k, sk, err := a.keyLocked(purpose)
	if err != nil {
		a.mu.Unlock()
		return [32]byte{}, err
	}
	pem := k.PublicKeyPEM()
	cert, certKey := sk.Certificate, sk.CertificateKey
	a.mu.Unlock()

	now := a.Now()
	if cert == nil || certKey != pem || needsRefresh(cert, now) {
		c, err := a.API.RequestCertificate(ctx, k, DeviceName+"-"+purpose, CertificateMinutes, nil)
		a.mu.Lock()
		a.state.CertificateNotBefore = a.API.CertificateNotBefore()
		if err == nil {
			sk.Certificate, sk.CertificateKey = c, pem
		}
		serr := a.Store.Save(a.state)
		a.mu.Unlock()
		var rl *proton.RateLimitError
		switch {
		case errors.As(err, &rl) && cert != nil && certKey == pem && now.Before(CertificateExpires(cert).Add(-time.Minute)):
			// Proton asked to wait; the current certificate is still good,
			// so keep using it and renew on a later run.
		case err != nil:
			return [32]byte{}, fmt.Errorf("registering the WireGuard key: %w", err)
		case serr != nil:
			return [32]byte{}, serr
		}
	}
	return k.X25519PrivateKey(), nil
}

func needsRefresh(c *proton.Certificate, now time.Time) bool {
	return c.RefreshTime == 0 || now.Unix() >= c.RefreshTime
}

// CertificateExpires is when the certificate stops being accepted.
func CertificateExpires(c *proton.Certificate) time.Time { return time.Unix(c.ExpirationTime, 0) }

// Certificate returns the saved certificate for a purpose, if any.
func (a *Account) Certificate(purpose string) *proton.Certificate {
	a.mu.Lock()
	defer a.mu.Unlock()
	if sk := a.state.Keys[purpose]; sk != nil {
		return sk.Certificate
	}
	return nil
}

// MaxTier returns the highest server tier the plan allows (0 free, 2 paid).
func (a *Account) MaxTier(ctx context.Context) (int, error) {
	a.mu.Lock()
	if t := a.state.MaxTier; t != nil {
		a.mu.Unlock()
		return *t, nil
	}
	a.mu.Unlock()
	info, err := a.API.VPNInfo(ctx)
	if err != nil {
		return 0, err
	}
	t := info.VPN.MaxTier
	a.mu.Lock()
	a.state.MaxTier = &t
	err = a.Store.Save(a.state)
	a.mu.Unlock()
	return t, err
}

// Servers returns the server list, from the cache when it is fresh enough.
// refresh forces a download.
func (a *Account) Servers(ctx context.Context, refresh bool) ([]proton.LogicalServer, error) {
	if !a.SignedIn() {
		return nil, ErrNotSignedIn
	}
	cache := ""
	if a.CacheDir != "" {
		cache = filepath.Join(a.CacheDir, "servers.json")
	}
	if cache != "" && !refresh {
		if fi, err := os.Stat(cache); err == nil && a.Now().Sub(fi.ModTime()) < ServerListMaxAge {
			if list, err := LoadServers(cache); err == nil {
				return list, nil
			}
		}
	}
	list, err := a.API.Logicals(ctx)
	if err != nil {
		return nil, err
	}
	if cache != "" {
		if b, err := json.Marshal(map[string]any{"LogicalServers": list}); err == nil {
			_ = os.MkdirAll(a.CacheDir, 0o700)
			_ = os.WriteFile(cache, b, 0o600)
		}
	}
	return list, nil
}

// LoadServers reads a server list saved as the API returns it, or as a bare
// JSON array of servers.
func LoadServers(path string) ([]proton.LogicalServer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list struct{ LogicalServers []proton.LogicalServer }
	if err := json.Unmarshal(b, &list); err == nil && list.LogicalServers != nil {
		return list.LogicalServers, nil
	}
	var bare []proton.LogicalServer
	if err := json.Unmarshal(b, &bare); err != nil {
		return nil, fmt.Errorf("%s: not a server list: %w", path, err)
	}
	return bare, nil
}
