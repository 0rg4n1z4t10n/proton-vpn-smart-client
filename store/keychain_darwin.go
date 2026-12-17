//go:build darwin && !ios

package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const (
	keychainService = "vpnprobe"
	keychainAccount = "state"
)

// Keychain keeps the state as a generic password item in the login Keychain.
// It drives /usr/bin/security through its interactive mode so the secret is
// passed on stdin, never on the command line where other processes see it.
type Keychain struct{ tool string }

func newKeychain() (*Keychain, error) {
	p, err := exec.LookPath("/usr/bin/security")
	if err != nil {
		return nil, err
	}
	k := &Keychain{tool: p}
	// A headless session (CI, ssh) may have no usable login keychain.
	if err := exec.Command(p, "default-keychain").Run(); err != nil {
		return nil, fmt.Errorf("keychain unavailable: %w", err)
	}
	return k, nil
}

func (k *Keychain) Where() string { return "the login Keychain (item \"" + keychainService + "\")" }

func (k *Keychain) Load() (*State, error) {
	var out, errb bytes.Buffer
	cmd := exec.Command(k.tool, "find-generic-password", "-s", keychainService, "-a", keychainAccount, "-w")
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if strings.Contains(errb.String(), "could not be found") {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("keychain: %s", strings.TrimSpace(errb.String()))
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.String()))
	if err != nil {
		return nil, fmt.Errorf("keychain: %w", err)
	}
	var s State
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (k *Keychain) Save(s *State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	// Base64 keeps the value free of quotes and spaces for the command parser.
	line := fmt.Sprintf("add-generic-password -U -s %s -a %s -l %s -w %s\n",
		keychainService, keychainAccount, keychainService, base64.StdEncoding.EncodeToString(b))
	return k.interactive(line)
}

func (k *Keychain) Delete() error {
	cmd := exec.Command(k.tool, "delete-generic-password", "-s", keychainService, "-a", keychainAccount)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil && !strings.Contains(errb.String(), "could not be found") {
		return fmt.Errorf("keychain: %s", strings.TrimSpace(errb.String()))
	}
	return nil
}

func (k *Keychain) interactive(line string) error {
	cmd := exec.Command(k.tool, "-i")
	cmd.Stdin = strings.NewReader(line)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain: %v: %s", err, strings.TrimSpace(out.String()))
	}
	if s := strings.TrimSpace(out.String()); strings.Contains(s, "error") {
		return errors.New("keychain: " + s)
	}
	return nil
}
