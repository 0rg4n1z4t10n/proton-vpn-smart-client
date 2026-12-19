// Package store keeps the command-line tool's sign-in state between runs:
// the API session tokens, the seed of the WireGuard key and the certificate
// that registers that key. The password is never stored.
//
// On macOS the state lives in the login Keychain; elsewhere (or when the
// Keychain is not usable) it is a file readable only by the current user.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// State is everything kept between runs.
type State struct {
	Session *proton.Session `json:"session,omitempty"`
	// Keys holds one registered key per purpose ("probe", "connection").
	Keys       map[string]*Key `json:"keys,omitempty"`
	MaxTier    *int            `json:"max_tier,omitempty"`
	AppVersion string          `json:"app_version,omitempty"`
	// CertificateNotBefore is the earliest time the next certificate request
	// may go to Proton, so pacing holds across runs.
	CertificateNotBefore time.Time `json:"certificate_not_before,omitzero"`
}

// Key is a WireGuard key and the certificate Proton issued for it.
type Key struct {
	Seed        []byte              `json:"seed"`
	Certificate *proton.Certificate `json:"certificate,omitempty"`
	// CertificateKey is the PEM public key the certificate was issued for.
	CertificateKey string `json:"certificate_key,omitempty"`
}

// ErrNotFound means nothing was saved yet.
var ErrNotFound = errors.New("not signed in")

// Store saves and loads State.
type Store interface {
	Load() (*State, error)
	Save(*State) error
	Delete() error
	// Where describes the location for messages.
	Where() string
}

// DefaultDir is the directory for state and caches.
func DefaultDir() string {
	if d := os.Getenv("VPNPROBE_HOME"); d != "" {
		return d
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "vpnprobe")
	}
	return ".vpnprobe"
}

// Open returns the best store for this machine. kind is "auto", "keychain"
// or "file".
func Open(dir, kind string) (Store, error) {
	file := &File{Path: filepath.Join(dir, "state.json")}
	switch kind {
	case "file":
		return file, nil
	case "keychain":
		k, err := newKeychain()
		if err != nil {
			return nil, err
		}
		return k, nil
	case "", "auto":
		if k, err := newKeychain(); err == nil {
			return k, nil
		}
		return file, nil
	}
	return nil, errors.New("unknown store " + kind + " (use auto, keychain or file)")
}

// File stores the state as JSON with mode 0600.
type File struct{ Path string }

func (f *File) Where() string { return f.Path }

func (f *File) Load() (*State, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (f *File) Save(s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}

func (f *File) Delete() error {
	err := os.Remove(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
