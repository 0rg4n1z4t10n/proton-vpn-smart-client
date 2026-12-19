package engine

import (
	"runtime"
	"strings"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// Proton's API checks x-pm-appversion and refuses sign-ins from apps it
// doesn't know ("Other" got code 8004). By default SmartVPN sends the
// identity of Proton's own app for the platform it runs on: the app ids are
// the ones in Proton's macOS and iOS clients, and the versions are their
// latest stable releases (macOS 6.5.2 of 2026-10-13, iOS 8.0.0 of
// 2026-11-09, from Proton's release notes). Proton stops accepting old
// versions over time; a newer value can be set under Advanced at sign-in.
const (
	MacAppVersion = "macos-vpn@6.5.2"
	IOSAppVersion = "ios-vpn@8.0.0"
)

// PlatformAppVersion is the default x-pm-appversion for this build.
func PlatformAppVersion() string {
	switch runtime.GOOS {
	case "darwin":
		return MacAppVersion
	case "ios":
		return IOSAppVersion
	}
	return proton.DefaultAppVersion
}

// staleOverride reports whether a saved identity came from the advice given
// with 0.0.5 (Proton's Linux app) and should give way to the platform's own
// identity, which Pedro asked for instead.
func staleOverride(v string) bool { return strings.HasPrefix(v, "linux-vpn@") }
