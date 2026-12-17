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
	SplitTCP       *bool `json:"SplitTCP,omitempty"`       // VPN Accelerator
	RandomNAT      *bool `json:"RandomNAT,omitempty"`      // Moderate NAT when false
	PortForwarding *bool `json:"PortForwarding,omitempty"`
}

// RequestCertificate registers the key with Proton so VPN servers accept its
// WireGuard handshakes. durationMinutes must be at least a day (1440).
func (c *Client) RequestCertificate(ctx context.Context, k *KeyPair, deviceName string, durationMinutes int, f *CertificateFeatures) (*Certificate, error) {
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
