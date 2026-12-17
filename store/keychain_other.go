//go:build !darwin || ios

package store

import "errors"

type noKeychain struct{ Store }

func newKeychain() (*noKeychain, error) {
	return nil, errors.New("the Keychain is only used on macOS")
}
