#!/bin/bash
# Builds the Go engine as SmartVPNCore.xcframework (macOS universal, iOS
# device, iOS simulator) for the Xcode project. Run on macOS with Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=build/core
rm -rf "$OUT"
mkdir -p "$OUT"

build() { # name goos goarch sdk target
  local name=$1 goos=$2 goarch=$3 sdk=$4 target=$5
  local cc
  cc="$(xcrun --sdk "$sdk" -f clang) -isysroot $(xcrun --sdk "$sdk" --show-sdk-path) -target $target"
  echo "building $name"
  CGO_ENABLED=1 GOOS=$goos GOARCH=$goarch CC="$cc" CGO_CFLAGS="-target $target" CGO_LDFLAGS="-target $target" \
    go build -trimpath -buildmode=c-archive -ldflags "-s -w" -o "$OUT/$name/libsmartvpn.a" ./cmd/libsmartvpn
}

build macos-arm64 darwin arm64 macosx arm64-apple-macos13.0
build macos-amd64 darwin amd64 macosx x86_64-apple-macos13.0
build ios-arm64 ios arm64 iphoneos arm64-apple-ios16.0
build sim-arm64 ios arm64 iphonesimulator arm64-apple-ios16.0-simulator
build sim-amd64 ios amd64 iphonesimulator x86_64-apple-ios16.0-simulator

mkdir -p "$OUT/macos" "$OUT/sim"
lipo -create "$OUT/macos-arm64/libsmartvpn.a" "$OUT/macos-amd64/libsmartvpn.a" -output "$OUT/macos/libsmartvpn.a"
lipo -create "$OUT/sim-arm64/libsmartvpn.a" "$OUT/sim-amd64/libsmartvpn.a" -output "$OUT/sim/libsmartvpn.a"

HDR="$OUT/include"
mkdir -p "$HDR"
cp "$OUT/macos-arm64/libsmartvpn.h" "$HDR/libsmartvpn.h"
cat > "$HDR/module.modulemap" <<'MAP'
module SmartVPNCore {
    header "libsmartvpn.h"
    link "resolv"
    export *
}
MAP

xcodebuild -create-xcframework \
  -library "$OUT/macos/libsmartvpn.a" -headers "$HDR" \
  -library "$OUT/ios-arm64/libsmartvpn.a" -headers "$HDR" \
  -library "$OUT/sim/libsmartvpn.a" -headers "$HDR" \
  -output build/SmartVPNCore.xcframework
echo "built build/SmartVPNCore.xcframework"
