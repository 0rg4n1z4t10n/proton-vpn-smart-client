# App identity sent to Proton

Proton's API reads the `x-pm-appversion` header on every request and
refuses sign-ins from apps it doesn't know. SmartVPN 0.0.4 sent `Other` and
Proton answered "Operation not allowed" (code 8004). Since 0.0.6 SmartVPN
sends the identity of Proton's own app for the device:

| SmartVPN on | Default identity |
| --- | --- |
| macOS | `macos-vpn@6.5.2` |
| iPhone and iPad | `ios-vpn@8.0.0` |
| Apple TV | `ios-vpn@8.0.0` (the Go engine is built for iOS there) |

The sign-in screen's Advanced section has a menu with every identity below,
plus Custom to type any value. The choice is saved and used for every later
request, not only the sign-in. Proton stops accepting old versions over
time; when that happens, pick Custom and raise the version number.

## Where each value comes from

Every value is the format Proton's own open-source client builds for the
header, filled in with that client's latest public release tag, read on
2026-12-19.

| Menu entry | Value | Format, from Proton's source | Version, from Proton's release tags |
| --- | --- | --- | --- |
| macOS | `macos-vpn@6.5.2` | `ProtonVPN/ios-mac-app`, `apps/macos/ProtonVPN/Resources/Properties/Client.plist` (client id `macos-vpn`), sent as `<id>@<version>` | tag `mac/6.5.2` |
| iPhone and iPad | `ios-vpn@8.0.0` | same repo, `apps/ios/ProtonVPN/Resources/Properties/Client.plist` (`ios-vpn`) | tag `ios/8.0.0` |
| Apple TV | `appletv-vpn@1.6.1` | same repo, `apps/tvos/ProtonVPN/SupportingFiles/Client.plist` (`appletv-vpn`); the repo's tvOS test logs show `appletv-vpn@1.5.99-dev` on the wire | tag `tv/1.6.1` |
| Windows (x64, Arm) | `windows-vpn@5.1.10+X64`, `windows-vpn@5.1.10+Arm64` | `ProtonVPN/win-app`, `src/Api/ProtonVPN.Api/ApiAppVersion.cs`: `windows-vpn@<3-part version>+<OS architecture>`; the architecture is .NET's `Architecture` name (`X64`, `Arm64`) | `GlobalAssemblyInfo.cs` `5.1.10.0`, tag `v5.1.10` |
| Android, Android TV | `android-vpn@5.22.38.0+play`, `android_tv-vpn@5.22.38.0+play` | `ProtonVPN/android-app`, `api/VpnApiClient.kt` and `utils/Constants.kt`: `<android-vpn or android_tv-vpn>@<versionName><store suffix>`; the Google Play build's suffix is `+play` (others: `+apk`, `+os`, `+aws`) | tag `5.22.38.0` |
| Linux desktop app, command line | `linux-vpn-gui@7.0.0`, `linux-vpn-cli@7.0.0` | `ProtonVPN/python-proton-vpn-api-core`, `proton/vpn/core/session_holder.py`: `linux-vpn-<gui or cli>@<api-core version>` | `versions.yml` on the `stable` branch, tag `v7.0.0` |

Notes:

- The Linux version is the shared library's version (python-proton-vpn-api-core),
  not the desktop app's own version. Third-party Linux clients report that
  Proton refuses the app's own version numbers.
- In 0.0.5 SmartVPN suggested `linux-vpn@6.3.0`, which signed in for Pedro
  but isn't the exact format Proton's Linux client sends. SmartVPN drops a
  saved `linux-vpn@…` value on start and goes back to the device's default.
- Proton documents `Other` for third-party apps, but its VPN API refused it,
  so it is not in the menu (type it under Custom to try).
- vpnprobe takes the same values with `-app-version`.

## Updating the list

The list is `AppIdentities.known` in `apps/Shared/AppIdentity.swift`, and
the defaults are in `engine/appversion.go`. To refresh the versions:

```sh
git ls-remote --tags https://github.com/ProtonVPN/ios-mac-app | grep -E 'mac/|ios/|tv/'
git ls-remote --tags https://github.com/ProtonVPN/win-app
git ls-remote --tags https://github.com/ProtonVPN/android-app
git ls-remote --tags https://github.com/ProtonVPN/python-proton-vpn-api-core
```
