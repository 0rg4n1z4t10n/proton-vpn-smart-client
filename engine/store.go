package engine

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// state is what the engine keeps between runs. On iOS and macOS the app and
// its tunnel extension share it through an app group folder. The password is
// never part of it.
type state struct {
	Session *proton.Session     `json:"session,omitempty"`
	KeySeed string              `json:"keySeed,omitempty"` // base64 Ed25519 seed
	Cert    *proton.Certificate `json:"cert,omitempty"`
	CertNS  int                 `json:"certNetShield,omitempty"`
	// CertFeatures is Settings.featureKey of the features Cert carries.
	CertFeatures string `json:"certFeatures,omitempty"`
	// A second key for probes. A server treats one key as one peer, so a
	// probe with the connection's key would take over the live tunnel.
	ProbeKeySeed string               `json:"probeKeySeed,omitempty"`
	ProbeCert    *proton.Certificate  `json:"probeCert,omitempty"`
	CertGate     certGate             `json:"certGate,omitempty"`
	Settings     Settings             `json:"settings"`
	Plan         string               `json:"plan,omitempty"`
	MaxTier      int                  `json:"maxTier"`
	Ports        proton.ProtocolPorts `json:"ports"`
	OpenVPNPorts proton.ProtocolPorts `json:"openVPNPorts"`
	// AppVersion replaces the x-pm-appversion header when set.
	AppVersion string `json:"appVersion,omitempty"`
}

const stateFile = "state.json"

func loadState(dir string) (state, error) {
	st := state{Settings: DefaultSettings()}
	if dir == "" {
		return st, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return state{Settings: DefaultSettings()}, err
	}
	if st.Settings.Protocol == "" {
		st.Settings = DefaultSettings()
	}
	return st, nil
}

func saveState(dir string, st state) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, stateFile))
}
