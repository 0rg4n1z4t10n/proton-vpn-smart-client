#!/bin/bash
# Builds the macOS and iOS apps and their installers. Runs on macOS with Xcode,
# Go and XcodeGen. Output in DIST:
#   SmartVPN-VERSION-macos.pkg          app + helper daemon (use this one)
#   SmartVPN-VERSION-macos.dmg          the app alone, for signed builds
#   SmartVPN-VERSION-ios-unsigned.ipa   iOS app to sign for ad hoc install
#
#   scripts/build-app.sh VERSION DIST
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-$(tr -d '[:space:]' < VERSION)}"
DIST="$(mkdir -p "${2:-dist}" && cd "${2:-dist}" && pwd)"
ROOT="$(pwd)"
WORK="$ROOT/build/app"
rm -rf "$WORK"
mkdir -p "$WORK"

scripts/build-core.sh

echo "building the helper daemon"
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" -o "$WORK/smartvpnd-$arch" ./cmd/smartvpnd
done
lipo -create "$WORK/smartvpnd-arm64" "$WORK/smartvpnd-amd64" -output "$WORK/smartvpnd"
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" -o "$WORK/smartvpn-mcp-$arch" ./cmd/smartvpn-mcp
done
lipo -create "$WORK/smartvpn-mcp-arm64" "$WORK/smartvpn-mcp-amd64" -output "$WORK/smartvpn-mcp"
codesign --force --sign - --identifier dev.smartvpn.mcp "$WORK/smartvpn-mcp"
codesign --force --sign - --identifier dev.smartvpn.daemon "$WORK/smartvpnd"

echo "generating the Xcode project"
(cd apps && xcodegen generate --quiet)

common=(-project apps/SmartVPN.xcodeproj -configuration Release -derivedDataPath "$WORK/dd"
  CODE_SIGNING_ALLOWED=NO MARKETING_VERSION="$VERSION" CURRENT_PROJECT_VERSION="${GITHUB_RUN_NUMBER:-1}")

echo "building the macOS app"
xcodebuild build "${common[@]}" -scheme SmartVPN_macOS -destination "generic/platform=macOS" \
  ARCHS="arm64 x86_64" ONLY_ACTIVE_ARCH=NO -quiet
MACAPP="$WORK/dd/Build/Products/Release/SmartVPN.app"
# Ad hoc signature so the app launches. The tunnel extension needs a real
# signature with the Network Extension entitlement, so unsigned builds use the
# helper daemon instead.
codesign --force --sign - "$MACAPP/Contents/PlugIns/SmartVPNTunnel.appex"
codesign --force --sign - "$MACAPP"

echo "packaging the macOS PKG"
PKGROOT="$WORK/pkgroot"
mkdir -p "$PKGROOT/Applications" "$PKGROOT/Library/PrivilegedHelperTools" "$PKGROOT/Library/LaunchDaemons" "$PKGROOT/usr/local/bin"
ditto "$MACAPP" "$PKGROOT/Applications/SmartVPN.app"
cp "$WORK/smartvpnd" "$PKGROOT/Library/PrivilegedHelperTools/smartvpnd"
cp "$WORK/smartvpn-mcp" "$PKGROOT/usr/local/bin/smartvpn-mcp"
cp packaging/macos/dev.smartvpn.daemon.plist "$PKGROOT/Library/LaunchDaemons/"
pkgbuild --analyze --root "$PKGROOT" "$WORK/components.plist"
# Install to /Applications even if another copy of the app exists elsewhere.
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "$WORK/components.plist"
pkgbuild --root "$PKGROOT" --component-plist "$WORK/components.plist" \
  --scripts packaging/macos/scripts --identifier dev.smartvpn.pkg --version "$VERSION" \
  --install-location / "$DIST/SmartVPN-$VERSION-macos.pkg"

echo "packaging the macOS DMG"
DMGROOT="$WORK/dmgroot"
mkdir -p "$DMGROOT"
ditto "$MACAPP" "$DMGROOT/SmartVPN.app"
ln -s /Applications "$DMGROOT/Applications"
cp packaging/macos/uninstall.sh "$DMGROOT/uninstall.sh"
hdiutil create -quiet -volname "SmartVPN $VERSION" -srcfolder "$DMGROOT" -fs HFS+ -format UDZO \
  "$DIST/SmartVPN-$VERSION-macos.dmg"

echo "building the iOS app"
xcodebuild build "${common[@]}" -scheme SmartVPN_iOS -destination "generic/platform=iOS" -quiet
IOSAPP="$WORK/dd/Build/Products/Release-iphoneos/SmartVPN.app"
mkdir -p "$WORK/ipa/Payload"
ditto "$IOSAPP" "$WORK/ipa/Payload/SmartVPN.app"
(cd "$WORK/ipa" && zip -qry "$DIST/SmartVPN-$VERSION-ios-unsigned.ipa" Payload)

echo "building the iOS app for the Simulator"
xcodebuild build "${common[@]}" -scheme SmartVPN_iOS -destination "generic/platform=iOS Simulator" -quiet

ls -la "$DIST"
