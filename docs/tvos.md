# SmartVPN on Apple TV

The tvOS app has the same features as the macOS and iOS app (protocol,
transport, port and server pickers, probe-based server choice, domain sets
with address rules, "No VPN" for everything else, VPN Accelerator, port
forwarding, configuration as text) on top of the same Go engine and packet
tunnel. Local proxies are macOS only. Only the views differ, in
`apps/TV/App`, laid out for the Siri Remote: numbers are picked from lists
and domains are added one at a time.

It needs **tvOS 17** or later, the first release with VPN apps.

## Build

CI builds it with `scripts/build-tvos.sh` on every push and puts
`SmartVPN-VERSION-tvos-unsigned.ipa` in each release. To build it yourself
on a Mac with Xcode, Go and XcodeGen:

```
scripts/build-tvos.sh 0.0.0 dist
```

That builds the engine for tvOS into `build/tvos/SmartVPNCore.xcframework`
and generates `apps/TV/SmartVPN-tvOS.xcodeproj`, which you can open in Xcode.

## Sign and install (ad hoc)

The identifiers are the iOS app's, so the App IDs, app group and Network
Extension capability you set up for iOS (see `signing.md`) cover tvOS too:

| What | ID |
|---|---|
| App | `dev.smartvpn.app` |
| Tunnel extension | `dev.smartvpn.app.tunnel` |
| App group | `group.dev.smartvpn` |

1. Register the Apple TV's UDID (Xcode's Devices window shows it once the
   Apple TV is paired) and make tvOS Ad Hoc profiles for the app and the
   extension.
2. Re-sign the CI's IPA: sign `Payload/SmartVPN.app/PlugIns/SmartVPNTunnel.appex`
   with its profile and `apps/TV/Config/Tunnel.entitlements` first, then
   `Payload/SmartVPN.app` with `apps/TV/Config/App.entitlements`. Or open the
   generated project, set your team on `SmartVPN_tvOS` and
   `SmartVPNTunnel_tvOS`, and archive.
3. Install with Xcode's Devices window.

## Differences from iOS

- **Storage.** tvOS may delete an app's files when space runs low. The app
  copies the engine's state (Proton session, WireGuard keys, certificates,
  settings) to the Keychain and puts it back when the file is gone, so the
  Apple TV keeps its keys instead of registering new ones with Proton.
- **Human verification.** Apple TV has no web view, so when Proton asks for
  its captcha during sign-in the app can't show it. Signing in to Proton on
  another device on the same network and trying again later usually helps.
- **App identity.** Like on macOS and iOS, the sign-in screen's Advanced
  section has a menu of Proton app identities plus Custom (see
  [app-identity.md](app-identity.md)). By default the Apple TV sends the
  iOS app's identity, because the engine is built for iOS.
- **Servers.** Selecting a country opens it in place: fastest, best by
  probe, then each server with load, ping, the last probe and live speed.
- **Configuration as text.** Shown read-only; a new configuration can be
  pasted into one field (from an iPhone's keyboard). There's no file import
  or export, since tvOS has no files.
- **Typing.** The Siri Remote keyboard is slow; an iPhone nearby offers to
  type for it.
