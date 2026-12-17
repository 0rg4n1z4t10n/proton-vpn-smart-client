package proton

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	srp "github.com/ProtonMail/go-srp"
)

// HumanVerification describes a captcha (or similar) challenge the API asks
// the user to solve before login can continue.
type HumanVerification struct {
	Token   string   `json:"HumanVerificationToken"`
	Methods []string `json:"HumanVerificationMethods"`
	WebURL  string   `json:"WebUrl,omitempty"`
}

// HumanVerificationError is returned when login needs a solved challenge.
type HumanVerificationError struct {
	*APIError
	Challenge HumanVerification
}

// VerificationPageURL is the Proton page that lets the user solve the
// challenge. When solved, the page hands back a token that must be passed to
// Login again through LoginOptions.
func (h HumanVerification) VerificationPageURL() string {
	if h.WebURL != "" {
		return h.WebURL
	}
	m := "captcha"
	if len(h.Methods) > 0 {
		m = h.Methods[0]
	}
	return "https://verify.proton.me/?methods=" + m + "&token=" + h.Token
}

func asHumanVerification(err error) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Code == CodeHumanVerification {
		hv := &HumanVerificationError{APIError: apiErr}
		_ = json.Unmarshal(apiErr.Details, &hv.Challenge)
		return hv
	}
	return err
}

// LoginOptions carries optional values for Login.
type LoginOptions struct {
	// HumanVerificationToken and Type are filled after the user solved a
	// challenge returned by a previous Login call.
	HumanVerificationToken string
	HumanVerificationType  string
}

type sessionResponse struct {
	UID          string   `json:"UID"`
	AccessToken  string   `json:"AccessToken"`
	RefreshToken string   `json:"RefreshToken"`
	Scopes       []string `json:"Scopes"`
	ServerProof  string   `json:"ServerProof"`
	TwoFA        struct {
		Enabled int `json:"Enabled"`
		TOTP    int `json:"TOTP"`
	} `json:"2FA"`
}

// StartAnonymousSession creates an unauthenticated session, which the API
// requires before /auth/info.
func (c *Client) StartAnonymousSession(ctx context.Context) error {
	var r sessionResponse
	if err := c.do(ctx, http.MethodPost, "/auth/v4/sessions", nil, &r, requestOpts{noAuth: true}); err != nil {
		return asHumanVerification(err)
	}
	c.SetSession(&Session{UID: r.UID, AccessToken: r.AccessToken, RefreshToken: r.RefreshToken, Scopes: r.Scopes, Anonymous: true, Created: time.Now()})
	return nil
}

// Login authenticates with SRP. The password is used only for this call and
// never stored. If the account has 2FA, the returned session has Needs2FA set
// and Submit2FA must be called next.
func (c *Client) Login(ctx context.Context, username string, password []byte, opts LoginOptions) (*Session, error) {
	if s := c.Session(); s == nil || !s.Anonymous {
		if err := c.StartAnonymousSession(ctx); err != nil {
			return nil, err
		}
	}
	hdr := map[string]string{}
	if opts.HumanVerificationToken != "" {
		t := opts.HumanVerificationType
		if t == "" {
			t = "captcha"
		}
		hdr["x-pm-human-verification-token"] = opts.HumanVerificationToken
		hdr["x-pm-human-verification-token-type"] = t
	}
	var info struct {
		Version         int    `json:"Version"`
		Modulus         string `json:"Modulus"`
		ServerEphemeral string `json:"ServerEphemeral"`
		Salt            string `json:"Salt"`
		SRPSession      string `json:"SRPSession"`
	}
	if err := c.do(ctx, http.MethodPost, "/auth/info", map[string]any{"Username": username}, &info, requestOpts{headers: hdr, noRefresh: true}); err != nil {
		return nil, asHumanVerification(err)
	}
	auth, err := srp.NewAuth(info.Version, username, password, info.Salt, info.Modulus, info.ServerEphemeral)
	if err != nil {
		return nil, fmt.Errorf("srp: %w", err)
	}
	proofs, err := auth.GenerateProofs(2048)
	if err != nil {
		return nil, fmt.Errorf("srp proofs: %w", err)
	}
	req := map[string]any{
		"Username":        username,
		"ClientEphemeral": base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		"ClientProof":     base64.StdEncoding.EncodeToString(proofs.ClientProof),
		"SRPSession":      info.SRPSession,
	}
	var r sessionResponse
	if err := c.do(ctx, http.MethodPost, "/auth", req, &r, requestOpts{headers: hdr, noRefresh: true}); err != nil {
		return nil, asHumanVerification(err)
	}
	sp, err := base64.StdEncoding.DecodeString(r.ServerProof)
	if err != nil || base64.StdEncoding.EncodeToString(sp) != base64.StdEncoding.EncodeToString(proofs.ExpectedServerProof) {
		return nil, errors.New("server proof mismatch: refusing session")
	}
	s := &Session{UID: r.UID, AccessToken: r.AccessToken, RefreshToken: r.RefreshToken, Scopes: r.Scopes, Username: username, Created: time.Now()}
	s.Needs2FA = r.TwoFA.Enabled&1 != 0
	c.SetSession(s)
	return c.Session(), nil
}

// Submit2FA sends a TOTP code for a session that needs it.
func (c *Client) Submit2FA(ctx context.Context, code string) error {
	var r struct {
		Scopes []string `json:"Scopes"`
	}
	if err := c.do(ctx, http.MethodPost, "/auth/2fa", map[string]any{"TwoFactorCode": code}, &r, requestOpts{noRefresh: true}); err != nil {
		return err
	}
	s := c.Session()
	if s == nil {
		return errors.New("no session")
	}
	s.Needs2FA = false
	if len(r.Scopes) > 0 {
		s.Scopes = r.Scopes
	}
	c.SetSession(s)
	return nil
}

// Refresh renews the access token with the refresh token.
func (c *Client) Refresh(ctx context.Context) error {
	s := c.Session()
	if s == nil || s.RefreshToken == "" {
		return errors.New("not logged in")
	}
	req := map[string]any{
		"UID":          s.UID,
		"RefreshToken": s.RefreshToken,
		"ResponseType": "token",
		"GrantType":    "refresh_token",
		"RedirectURI":  "https://protonmail.ch",
	}
	var r sessionResponse
	if err := c.do(ctx, http.MethodPost, "/auth/refresh", req, &r, requestOpts{noRefresh: true, headers: map[string]string{"x-pm-uid": s.UID}}); err != nil {
		return err
	}
	s.AccessToken, s.RefreshToken = r.AccessToken, r.RefreshToken
	if r.UID != "" {
		s.UID = r.UID
	}
	if len(r.Scopes) > 0 {
		s.Scopes = r.Scopes
	}
	c.SetSession(s)
	return nil
}

// Logout revokes the session on the server and forgets it locally.
func (c *Client) Logout(ctx context.Context) error {
	err := c.do(ctx, http.MethodDelete, "/auth", nil, nil, requestOpts{noRefresh: true})
	c.SetSession(nil)
	return err
}
