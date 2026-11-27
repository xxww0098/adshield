#!/usr/bin/env bash
set -euo pipefail

# All-platform build & packaging helper for AdShield (NSH + Rust).
# Supports iOS, Android, macOS, Windows, Linux, Web (WASM), GPUI, and TUI.
#
# Usage:
#   ./scripts/build-all.sh macos           # Build native macOS AppKit .app bundle (host arch)
#   ./scripts/build-all.sh macos-universal # Build universal macOS AppKit .app bundle (arm64 + x86_64)
#   ./scripts/build-all.sh windows         # Build native Windows Win32 executable / zip
#   ./scripts/build-all.sh linux           # Build native Linux GTK directory + .tar.gz
#   ./scripts/build-all.sh linux-appimage  # Build Linux GTK + AppImage
#   ./scripts/build-all.sh linux-flatpak   # Build Linux GTK + Flatpak manifest/bundle
#   ./scripts/build-all.sh web             # Build Web (WASM) static site (`wasm32-unknown-unknown`)
#   ./scripts/build-all.sh ios-sim         # Build iOS Simulator app + Rust FFI staticlib
#   ./scripts/build-all.sh ios             # Build iOS XCFramework + signed .ipa
#   ./scripts/build-all.sh android         # Build Android JNI .so libs + Android APK
#   ./scripts/build-all.sh gpui            # Run/check NSH GPUI desktop host
#   ./scripts/build-all.sh tui             # Run/check NSH terminal TUI host

TARGET="${1:-help}"

case "$TARGET" in
  macos)
    echo "==> Packaging AdShield for macOS (AppKit)"
    nsh package --target macos
    ;;

  macos-universal)
    echo "==> Packaging AdShield for macOS Universal (arm64 + x86_64)"
    rustup target add aarch64-apple-darwin x86_64-apple-darwin
    nsh package --target macos --arch universal
    ;;

  windows)
    echo "==> Packaging AdShield for Windows (Win32)"
    nsh package --target windows
    ;;

  linux)
    echo "==> Packaging AdShield for Linux (GTK)"
    nsh package --target linux
    ;;

  linux-appimage)
    echo "==> Packaging AdShield for Linux (AppImage)"
    nsh package --target linux --format appimage
    ;;

  linux-flatpak)
    echo "==> Packaging AdShield for Linux (Flatpak)"
    nsh package --target linux --format flatpak
    ;;

  web)
    echo "==> Checking AdShield WebAssembly crate (wasm32-unknown-unknown)"
    rustup target add wasm32-unknown-unknown
    cargo check --target wasm32-unknown-unknown -p adshield --lib
    echo "==> Packaging AdShield for Web (WASM)"
    nsh component add web || true
    nsh package --target web
    ;;

  ios-sim)
    echo "==> Building adshield-ffi for iOS Simulator (aarch64-apple-ios-sim)"
    rustup target add aarch64-apple-ios-sim
    cargo build -p adshield-ffi --release --target aarch64-apple-ios-sim
    echo "==> Packaging NSH app for iOS Simulator"
    nsh component add ios || true
    nsh package --target ios-simulator
    ;;

  ios)
    echo "==> Building adshield-ffi XCFramework (device + simulator)"
    rustup target add aarch64-apple-ios aarch64-apple-ios-sim
    cargo build -p adshield-ffi --release --target aarch64-apple-ios
    cargo build -p adshield-ffi --release --target aarch64-apple-ios-sim
    rm -rf target/AdShieldFFI.xcframework
    xcodebuild -create-xcframework \
      -library target/aarch64-apple-ios/release/libadshield_ffi.a \
      -headers crates/adshield-ffi/include \
      -library target/aarch64-apple-ios-sim/release/libadshield_ffi.a \
      -headers crates/adshield-ffi/include \
      -output target/AdShieldFFI.xcframework
    echo "==> Packaging NSH app for iOS"
    nsh component add ios || true
    nsh package --target ios
    ;;

  android)
    echo "==> Building adshield-ffi JNI libraries for Android (arm64-v8a, armeabi-v7a, x86_64)"
    rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
    cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
      -o platform/android/jniLibs \
      build -p adshield-ffi --release
    echo "==> Packaging NSH app for Android APK"
    nsh component add android || true
    nsh package --target android
    ;;

  gpui)
    echo "==> Running AdShield on NSH GPUI host"
    nsh component add gpui || true
    nsh run --target gpui
    ;;

  tui)
    echo "==> Running AdShield on NSH TUI host"
    nsh component add tui || true
    nsh run --target tui
    ;;

  *)
    echo "Usage: $0 {macos|macos-universal|windows|linux|linux-appimage|linux-flatpak|web|ios-sim|ios|android|gpui|tui}"
    exit 1
    ;;
esac
