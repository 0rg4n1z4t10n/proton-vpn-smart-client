#!/bin/bash
# Builds the Go probe core as ProbeCore.xcframework (static library + header)
# for macOS (arm64, x86_64), iOS (arm64) and the iOS Simulator (arm64,
# x86_64). Runs on macOS with Xcode and Go installed.
#
#   scripts/build-xcframework.sh [version]
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-$(cat VERSION 2>/dev/null || echo dev)}"
OUT="Packages/ProbeKit/Frameworks/ProbeCore.xcframework"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
MIN_IOS=15.0
MIN_MACOS=12.0

build() { # name goos goarch sdk target
  local name=$1 goos=$2 goarch=$3 sdk=$4 target=$5
  local sysroot cc
  sysroot="$(xcrun --sdk "$sdk" --show-sdk-path)"
  cc="$(xcrun --sdk "$sdk" --find clang)"
  mkdir -p "$WORK/$name"
  echo "building $name ($goos/$goarch, $target)"
  CGO_ENABLED=1 GOOS="$goos" GOARCH="$goarch" \
    CC="$cc" CGO_CFLAGS="-isysroot $sysroot -target $target" CGO_LDFLAGS="-isysroot $sysroot -target $target" \
    go build -trimpath -buildmode=c-archive -ldflags "-s -w -X main.Version=$VERSION" \
    -o "$WORK/$name/libprobecore.a" ./bridge/probecore
}

build macos-arm64 darwin arm64 macosx "arm64-apple-macos$MIN_MACOS"
build macos-amd64 darwin amd64 macosx "x86_64-apple-macos$MIN_MACOS"
build ios-arm64 ios arm64 iphoneos "arm64-apple-ios$MIN_IOS"
build sim-arm64 ios arm64 iphonesimulator "arm64-apple-ios$MIN_IOS-simulator"
build sim-amd64 ios amd64 iphonesimulator "x86_64-apple-ios$MIN_IOS-simulator"

mkdir -p "$WORK/macos" "$WORK/sim" "$WORK/headers"
lipo -create "$WORK/macos-arm64/libprobecore.a" "$WORK/macos-amd64/libprobecore.a" -output "$WORK/macos/libprobecore.a"
lipo -create "$WORK/sim-arm64/libprobecore.a" "$WORK/sim-amd64/libprobecore.a" -output "$WORK/sim/libprobecore.a"
cp "$WORK/macos-arm64/libprobecore.h" "$WORK/headers/probecore.h"
cat > "$WORK/headers/module.modulemap" <<'MAP'
module ProbeCore {
    header "probecore.h"
    link "resolv"
    export *
}
MAP

rm -rf "$OUT"
xcodebuild -create-xcframework \
  -library "$WORK/macos/libprobecore.a" -headers "$WORK/headers" \
  -library "$WORK/ios-arm64/libprobecore.a" -headers "$WORK/headers" \
  -library "$WORK/sim/libprobecore.a" -headers "$WORK/headers" \
  -output "$OUT"
echo "wrote $OUT"
