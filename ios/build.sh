#!/bin/bash
# Buduje WinLite.app (wymaga macOS z Xcode). Użycie: ios/build.sh device|sim plik.exe
set -euo pipefail
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=15.0
case "$1" in
  device) rust=aarch64-apple-ios;     sdk=iphoneos;        triple=arm64-apple-ios15.0;           platform=iPhoneOS ;;
  sim)    rust=aarch64-apple-ios-sim; sdk=iphonesimulator; triple=arm64-apple-ios15.0-simulator; platform=iPhoneSimulator ;;
  *) echo "użycie: $0 device|sim plik.exe" >&2; exit 2 ;;
esac
rustup target add "$rust"
cargo build --release --lib --target "$rust"
app="build/$1/Payload/WinLite.app"
rm -rf "build/$1" && mkdir -p "$app"
xcrun -sdk "$sdk" swiftc -O -target "$triple" -parse-as-library \
  -import-objc-header ios/winlite.h ios/App.swift \
  "target/$rust/release/libwinlite.a" -o "$app/WinLite"
cp ios/Info.plist "$app/"
plutil -insert CFBundleSupportedPlatforms -json "[\"$platform\"]" "$app/Info.plist"
cp "$2" "$app/"
codesign -s - --force "$app"
