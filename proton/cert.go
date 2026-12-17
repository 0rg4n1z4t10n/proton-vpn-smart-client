package proton

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

// KeyPair is the Ed25519 key the API certifies; WireGuard uses its X25519 form.
type KeyPair struct {
	Ed25519 ed25519.PrivateKey
}

// NewKeyPair generates a fresh Ed25519 key pair.
func NewKeyPair() (*KeyPair, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyPair{Ed25519: priv}, nil
}

// KeyPairFromSeed rebuilds a key pair from its 32-byte seed (base64).
func KeyPairFromSeed(b64 string) (*KeyPair, error) {
	seed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("bad key seed")
	}
	return &KeyPair{Ed25519: ed25519.NewKeyFromSeed(seed)}, nil
}

// SeedBase64 returns the seed for persistence.
func (k *KeyPair) SeedBase64() string { return base64.StdEncoding.EncodeToString(k.Ed25519.Seed()) }

// PublicKeyPEM returns the Ed25519 public key as a PKIX PEM block, the format
// /vpn/v1/certificate expects.
func (k *KeyPair) PublicKeyPEM() string {
	der, _ := x509.MarshalPKIXPublicKey(k.Ed25519.Public())
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// X25519PrivateKey converts the Ed25519 key to the X25519 private key
// WireGuard uses (the clamped first half of SHA-512 of the seed).
func (k *KeyPair) X25519PrivateKey() [32]byte {
	h := sha512.Sum512(k.Ed25519.Seed())
	var out [32]byte
	copy(out[:], h[:32])
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

// X25519PublicKey converts the Ed25519 public key to Montgomery form.
func (k *KeyPair) X25519PublicKey() ([32]byte, error) {
	var out [32]byte
	p, err := new(edwards25519.Point).SetBytes(k.Ed25519.Public().(ed25519.PublicKey))
	if err != nil {
		return out, err
	}
	copy(out[:], p.BytesMontgomery())
	return out, nil
}

// Certificate is the response of /vpn/v1/certificate.
type Certificate struct {
	SerialNumber         string `json:"SerialNumber"`
	ClientKeyFingerprint string `json:"ClientKeyFingerprint"`
	ClientKey            string `json:"ClientKey"`
	Certificate          string `json:"Certificate"`
	ExpirationTime       int64  `json:"ExpirationTime"`
	RefreshTime          int64  `json:"RefreshTime"`
	Mode                 string `json:"Mode"`
	DeviceName           string `json:"DeviceName"`
	ServerPublicKeyMode  string `json:"ServerPublicKeyMode"`
	ServerPublicKey      string `json:"ServerPublicKey"`
}

// CertificateFeatures are the optional features baked into a certificate.
type CertificateFeatures struct {
	NetShieldLevel *int  `json:"NetShieldLevel,omitempty"`
	SplitTCP       *bool `json:"SplitTCP,omitempty"`  // VPN Accelerator
	RandomNAT      *bool `json:"RandomNAT,omitempty"` // Moderate NAT when false
	PortForwarding *bool `json:"PortForwarding,omitempty"`
}

// RequestCertificate registers the key with Proton so VPN servers accept its
// WireGuard handshakes. durationMinutes must be at least a day (1440).
func (c *Client) RequestCertificate(ctx context.Context, k *KeyPair, deviceName string, durationMinutes int, f *CertificateFeatures) (*Certificate, error) {
	c.certMu.Lock()
	defer c.certMu.Unlock()
	if wait := time.Until(c.certNotBefore); wait > 0 {
		if wait > CertificateMaxWait {
			return nil, &RateLimitError{Until: c.certNotBefore}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	cert, err := c.requestCertificate(ctx, k, deviceName, durationMinutes, f)
	now := time.Now()
	if wait, limited := RateLimited(err); limited {
		if wait <= 0 {
			wait = CertificateBackoff << min(c.certFails, 7)
		}
		wait = min(wait, CertificateMaxBackoff)
		c.certFails++
		c.certNotBefore = now.Add(wait)
		return nil, &RateLimitError{Until: c.certNotBefore, Err: err}
	}
	c.certFails = 0
	c.certNotBefore = now.Add(CertificateGap)
	return cert, err
}

// Certificate pacing. Every request for a WireGuard certificate (one per key
// and session) waits CertificateGap after the previous one, and when Proton
// answers "too many requests" the client waits as long as Proton's
// Retry-After says, or backs off from CertificateBackoff, doubling up to
// CertificateMaxBackoff. A request that would wait longer than
// CertificateMaxWait fails at once with a *RateLimitError instead.
var (
	CertificateGap        = defaultCertificateGap()
	CertificateBackoff    = 30 * time.Second
	CertificateMaxBackoff = 1 * time.Hour
	CertificateMaxWait    = 30 * time.Second
)

// defaultCertificateGap is 10s, or nothing in test binaries so tests that
// register several keys against a stand-in server stay fast. Tests of the
// pacing itself set CertificateGap.
func defaultCertificateGap() time.Duration {
	if testing.Testing() {
		return 0
	}
	return 10 * time.Second
}

// RateLimitError means Proton asked to wait before the next certificate
// request; no request was sent, or the one sent was refused.
type RateLimitError struct {
	Until time.Time
	Err   error // Proton's answer, when a request was refused
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("Proton is limiting key registrations; try again after %s", e.Until.Local().Format("15:04:05"))
}

func (e *RateLimitError) Unwrap() error { return e.Err }

// CertificateNotBefore is the earliest time the next certificate request
// goes out. Short-lived processes save it and restore it with
// SetCertificateNotBefore so the pacing holds across runs.
func (c *Client) CertificateNotBefore() time.Time {
	c.certMu.Lock()
	defer c.certMu.Unlock()
	return c.certNotBefore
}

// SetCertificateNotBefore restores a saved pacing time. It only moves the
// time later.
func (c *Client) SetCertificateNotBefore(t time.Time) {
	c.certMu.Lock()
	defer c.certMu.Unlock()
	if t.After(c.certNotBefore) {
		c.certNotBefore = t
	}
}

func (c *Client) requestCertificate(ctx context.Context, k *KeyPair, deviceName string, durationMinutes int, f *CertificateFeatures) (*Certificate, error) {
	if durationMinutes < 1440 {
		durationMinutes = 1440
	}
	req := map[string]any{
		"ClientPublicKey":     k.PublicKeyPEM(),
		"ClientPublicKeyMode": "EC",
		"Mode":                "persistent",
		"DeviceName":          deviceName,
		"Duration":            fmt.Sprintf("%d min", durationMinutes),
	}
	if f != nil {
		req["Features"] = f
	}
	var r Certificate
	if err := c.Post(ctx, "/vpn/v1/certificate", req, &r); err != nil {
		return nil, err
	}
	return &r, nil
}
