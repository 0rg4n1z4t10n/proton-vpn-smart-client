# Signing SmartVPN

CI builds everything unsigned (macOS builds get an ad hoc signature so they
launch). To sign with your own Apple developer account:

## Identifiers to register

| What | Placeholder | Where to change it |
|---|---|---|
| App bundle ID | `dev.smartvpn.app` | `APP_BUNDLE_ID` in `apps/project.yml` |
| Tunnel extension | `dev.smartvpn.app.tunnel` | follows the app's ID; must stay app ID + `.tunnel` |
| App group (iOS) | `group.dev.smartvpn` | `SMARTVPN_APP_GROUP` in `apps/project.yml` |
| App group (macOS) | `TEAMID.dev.smartvpn` | `SMARTVPN_APP_GROUP[sdk=macosx*]` |

Both the app and the extension need the **Network Extensions** capability
(Packet Tunnel) and the **App Groups** capability with the group above.

## Build signed

```
scripts/build-core.sh
cd apps && xcodegen generate
open SmartVPN.xcodeproj
```

Set your team on the four targets (`SmartVPN_macOS`, `SmartVPNTunnel_macOS`,
`SmartVPN_iOS`, `SmartVPNTunnel_iOS`), or pass `DEVELOPMENT_TEAM=XXXXXXXXXX`
to `xcodebuild`, then archive.

## macOS

- With the helper daemon (the PKG), nothing needs signing: the app talks to
  the root helper over `/var/run/smartvpnd.sock` and the helper creates the
  tunnel itself. The app prefers the helper whenever it's installed.
- To use the Network Extension instead, sign the app and the `.appex` with a
  Development certificate and run it from `/Applications`. Uninstall the
  helper first (`sudo sh uninstall.sh` from the DMG), because the app uses it
  when it's present.
- Distribution outside the App Store with Developer ID requires a Network
  Extension packaged as a **system extension** (`NEMachServiceName`,
  `OSSystemExtensionRequest`) and notarization. That's a later step; the
  app extension in this project works with Development signing only.

## iOS (ad hoc)

1. Register your devices' UDIDs and create an Ad Hoc provisioning profile for
   the app and one for the extension.
2. Either archive in Xcode and export with "Ad Hoc", or re-sign the CI's
   `SmartVPN-VERSION-ios-unsigned.ipa`: sign `Payload/SmartVPN.app/PlugIns/SmartVPNTunnel.appex`
   with its profile and entitlements first, then `Payload/SmartVPN.app`.
3. Install with Apple Configurator or Xcode's Devices window.

The tunnel extension's memory limit on iOS is 50 MB; the engine caps itself
at 30 MB.
