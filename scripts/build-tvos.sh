#!/bin/bash
# Builds the Apple TV app: the Go engine for tvOS (device and Simulator) as
# build/tvos/SmartVPNCore.xcframework, then the app and its packet tunnel
# extension from apps/TV/project.yml. Runs on macOS with Xcode, Go and
# XcodeGen. Output in DIST:
#   SmartVPN-VERSION-tvos-unsigned.ipa   tvOS app to sign for ad hoc install
#
# With SMOKE_TEST=1 it also runs the Simulator build on an Apple TV
# simulator and saves screenshots to build/tvos/screenshots.
#
#   scripts/build-tvos.sh VERSION DIST
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-$(tr -d '[:space:]' < VERSION)}"
DIST="$(mkdir -p "${2:-dist}" && cd "${2:-dist}" && pwd)"
ROOT="$(pwd)"
WORK="$ROOT/build/tvos"
MIN_TVOS=17.0 # first tvOS with packet tunnel providers
rm -rf "$WORK"
mkdir -p "$WORK"

# Go has no tvOS target, so the engine is built as GOOS=ios with a C
# toolchain aimed at tvOS. The objects must say they are for tvOS or Xcode's
# linker refuses them; retarget() fixes any that don't.
retarget() { # archive platform-number platform-name
  local archive=$1 num=$2 name=$3 dir o changed=0
  dir="$(mktemp -d)"
  (cd "$dir" && ar -x "$archive")
  for o in "$dir"/*.o; do
    if xcrun vtool -show-build "$o" 2>/dev/null | grep -Eq "platform +$name\$"; then
      continue
    fi
    echo "  retargeting $(basename "$o") to $name"
    xcrun vtool -set-build-version "$num" "$MIN_TVOS" "$MIN_TVOS" -replace -output "$o.new" "$o"
    mv "$o.new" "$o"
    changed=1
  done
  if [ "$changed" = 1 ]; then
    rm -f "$archive"
    libtool -static -o "$archive" "$dir"/*.o
  fi
  rm -rf "$dir"
}

build() { # name goarch sdk target platform-number platform-name
  local name=$1 goarch=$2 sdk=$3 target=$4 cc
  cc="$(xcrun --sdk "$sdk" -f clang) -isysroot $(xcrun --sdk "$sdk" --show-sdk-path) -target $target"
  echo "building the engine for $name"
  CGO_ENABLED=1 GOOS=ios GOARCH="$goarch" CC="$cc" CGO_CFLAGS="-target $target" CGO_LDFLAGS="-target $target" \
    go build -trimpath -buildmode=c-archive -ldflags "-s -w" -o "$WORK/core/$name/libsmartvpn.a" ./cmd/libsmartvpn
  retarget "$WORK/core/$name/libsmartvpn.a" "$5" "$6"
}

build tvos-arm64 arm64 appletvos "arm64-apple-tvos$MIN_TVOS" 3 TVOS
build sim-arm64 arm64 appletvsimulator "arm64-apple-tvos$MIN_TVOS-simulator" 8 TVOSSIMULATOR
build sim-amd64 amd64 appletvsimulator "x86_64-apple-tvos$MIN_TVOS-simulator" 8 TVOSSIMULATOR

mkdir -p "$WORK/core/sim" "$WORK/core/include"
lipo -create "$WORK/core/sim-arm64/libsmartvpn.a" "$WORK/core/sim-amd64/libsmartvpn.a" -output "$WORK/core/sim/libsmartvpn.a"
cp "$WORK/core/tvos-arm64/libsmartvpn.h" "$WORK/core/include/libsmartvpn.h"
cat > "$WORK/core/include/module.modulemap" <<'MAP'
module SmartVPNCore {
    header "libsmartvpn.h"
    link "resolv"
    export *
}
MAP
xcodebuild -create-xcframework \
  -library "$WORK/core/tvos-arm64/libsmartvpn.a" -headers "$WORK/core/include" \
  -library "$WORK/core/sim/libsmartvpn.a" -headers "$WORK/core/include" \
  -output "$WORK/SmartVPNCore.xcframework"

echo "generating the Xcode project"
(cd apps/TV && xcodegen generate --quiet)

common=(-project apps/TV/SmartVPN-tvOS.xcodeproj -scheme SmartVPN_tvOS -configuration Release
  -derivedDataPath "$WORK/dd" CODE_SIGNING_ALLOWED=NO
  MARKETING_VERSION="$VERSION" CURRENT_PROJECT_VERSION="${GITHUB_RUN_NUMBER:-1}")

echo "building the tvOS app"
xcodebuild build "${common[@]}" -destination "generic/platform=tvOS" -quiet
TVAPP="$WORK/dd/Build/Products/Release-appletvos/SmartVPN.app"
test -d "$TVAPP/PlugIns/SmartVPNTunnel.appex"
mkdir -p "$WORK/ipa/Payload"
ditto "$TVAPP" "$WORK/ipa/Payload/SmartVPN.app"
(cd "$WORK/ipa" && zip -qry "$DIST/SmartVPN-$VERSION-tvos-unsigned.ipa" Payload)

echo "building the tvOS app for the Simulator"
xcodebuild build "${common[@]}" -destination "generic/platform=tvOS Simulator" -quiet

if [ "${SMOKE_TEST:-}" = 1 ]; then
  SIMAPP="$WORK/dd/Build/Products/Release-appletvsimulator/SmartVPN.app"
  SHOTS="$WORK/screenshots"
  mkdir -p "$SHOTS"
  udid=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
d = json.load(sys.stdin)["devices"]
print(next(x["udid"] for k, v in sorted(d.items(), reverse=True) if "tvOS" in k for x in v))')
  echo "smoke test on Apple TV simulator $udid"
  xcrun simctl boot "$udid" || true
  xcrun simctl bootstatus "$udid" -b
  xcrun simctl install "$udid" "$SIMAPP"
  # The app's output is read from the simulator's log afterwards, not
  # relayed through simctl.
  xcrun simctl launch "$udid" dev.smartvpn.app
  sleep 20
  xcrun simctl io "$udid" screenshot "$SHOTS/launch.png"
  xcrun simctl spawn "$udid" log show --last 2m --style compact --predicate 'process == "SmartVPN"' > "$SHOTS/app.log" 2>&1 || true
  echo "app log:"; tail -n 40 "$SHOTS/app.log" || true
  # Read the whole list before searching it: with pipefail, grep -q exits at
  # the first match, launchctl gets SIGPIPE writing the rest, and the
  # pipeline fails even though the app is running. That was the
  # intermittent "Child process terminated with signal 13" failure.
  running=$(xcrun simctl spawn "$udid" launchctl list || true)
  if ! grep -q dev.smartvpn.app <<<"$running"; then
    echo "the app is not running after launch"
    report=$(ls -t "$HOME"/Library/Logs/DiagnosticReports/SmartVPN* 2>/dev/null | head -1 || true)
    if [ -n "$report" ]; then echo "crash report $report:"; head -n 120 "$report"; fi
    exit 1
  fi
  echo "the app is still running after 20 s"
  xcrun simctl terminate "$udid" dev.smartvpn.app || true
  xcrun simctl shutdown "$udid" || true
fi

ls -la "$DIST"
