#!/usr/bin/env bash
set -euo pipefail

# Inside-out macOS Tier 1 full release bundler for AdShield (`nsh + rust`).
#
# Assembles:
#   1. Main `AdShield.app` via `nsh package --target macos`
#   2. `libadshield_netext_ffi.a` + Swift `com.adshield.app.network-extension.systemextension`
#      into `Contents/Library/SystemExtensions/`
#   3. Pure-Rust `adshield-helper` (`SMAppService.daemon`, ZERO setuid!) into
#      `Contents/MacOS/adshield-helper` + `Contents/Library/LaunchDaemons/com.adshield.app.helper.plist`
#   4. Strict INSIDE-OUT `codesign --options runtime --timestamp` (NEVER `--deep`!)
#   5. Optional `xcrun notarytool submit` + `xcrun stapler staple` when credentials are set.
#
# Usage:
#   ADSHIELD_TEAM_ID=XXXXXXXXXX \
#   ADSHIELD_SIGN_IDENTITY="Developer ID Application: ..." \
#   ADSHIELD_SYSEXT_PROFILE=/path/to/sysext.provisionprofile \
#   ADSHIELD_APP_PROFILE=/path/to/app.provisionprofile \
#   ./scripts/package-macos-full.sh [--arch arm64|x86_64|universal] [--notarize]

ARCH="arm64"
NOTARIZE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:?missing arch}"
      shift 2
      ;;
    --notarize)
      NOTARIZE=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

TEAM_ID="${ADSHIELD_TEAM_ID:-}"
SIGN_ID="${ADSHIELD_SIGN_IDENTITY:-}"

echo "==> [1/5] Packaging base AdShield.app via NSH (arch=${ARCH})"
nsh package --target macos --arch "$ARCH"

APP_BUNDLE="$(find "$ROOT_DIR/dist" "$ROOT_DIR/target" -maxdepth 4 -name 'AdShield.app' -type d 2>/dev/null | head -n 1 || true)"
if [[ -z "$APP_BUNDLE" || ! -d "$APP_BUNDLE" ]]; then
  echo "ERROR: Could not locate packaged AdShield.app bundle after nsh package." >&2
  exit 1
fi
echo "    Found app bundle: $APP_BUNDLE"

echo "==> [2/5] Building Rust SysExt staticlib (adshield-netext-ffi), SMAppService helper (adshield-macos-helper), & Native Messaging host (adshield-nm)"
cargo build --release -p adshield-netext-ffi --features ech-aws-lc
cargo build --release -p adshield-macos-helper
cargo build --release -p adshield-nm

HELPER_BIN="$ROOT_DIR/target/release/adshield-macos-helper"
NM_BIN="$ROOT_DIR/target/release/adshield-nm"
NETEXT_LIB="$ROOT_DIR/target/release/libadshield_netext_ffi.a"

echo "==> [3/5] Assembling LaunchDaemon (BundleProgram), Native Messaging host & SystemExtension bundle layout"
mkdir -p "$APP_BUNDLE/Contents/MacOS"
mkdir -p "$APP_BUNDLE/Contents/Library/LaunchDaemons"
mkdir -p "$APP_BUNDLE/Contents/Library/SystemExtensions/com.adshield.app.network-extension.systemextension/Contents/MacOS"

cp "$HELPER_BIN" "$APP_BUNDLE/Contents/MacOS/adshield-helper"
chmod 0755 "$APP_BUNDLE/Contents/MacOS/adshield-helper"

cp "$NM_BIN" "$APP_BUNDLE/Contents/MacOS/adshield-nm"
chmod 0755 "$APP_BUNDLE/Contents/MacOS/adshield-nm"

HELPER_PLIST="$APP_BUNDLE/Contents/Library/LaunchDaemons/com.adshield.app.helper.plist"
cp "$ROOT_DIR/platform/macos/LaunchDaemons/com.adshield.app.helper.plist" "$HELPER_PLIST"
if [[ -n "$TEAM_ID" ]]; then
  sed -i '' "s/\$(TeamIdentifierPrefix)/${TEAM_ID}./g" "$HELPER_PLIST"
fi

SYSEXT_BUNDLE="$APP_BUNDLE/Contents/Library/SystemExtensions/com.adshield.app.network-extension.systemextension"
cp "$ROOT_DIR/platform/macos/NetworkExtension/Info.plist" "$SYSEXT_BUNDLE/Contents/Info.plist"
if [[ -n "$TEAM_ID" ]]; then
  sed -i '' "s/\$(TeamIdentifierPrefix)/${TEAM_ID}./g" "$SYSEXT_BUNDLE/Contents/Info.plist"
fi

if [[ -n "${ADSHIELD_SYSEXT_PROFILE:-}" && -f "$ADSHIELD_SYSEXT_PROFILE" ]]; then
  cp "$ADSHIELD_SYSEXT_PROFILE" "$SYSEXT_BUNDLE/Contents/embedded.provisionprofile"
fi
if [[ -n "${ADSHIELD_APP_PROFILE:-}" && -f "$ADSHIELD_APP_PROFILE" ]]; then
  cp "$ADSHIELD_APP_PROFILE" "$APP_BUNDLE/Contents/embedded.provisionprofile"
fi

echo "==> Compiling Swift NETransparentProxyProvider thin shell linked against libadshield_netext_ffi.a"
if command -v swiftc >/dev/null 2>&1 && [[ -f "$NETEXT_LIB" ]]; then
  swiftc \
    -O \
    -parse-as-library \
    -import-objc-header "$ROOT_DIR/crates/adshield-netext-ffi/include/adshield_netext.h" \
    "$ROOT_DIR/platform/macos/NetworkExtension/AdShieldTransparentProxyProvider.swift" \
    "$NETEXT_LIB" \
    -framework NetworkExtension \
    -framework Network \
    -framework Security \
    -framework SystemConfiguration \
    -o "$SYSEXT_BUNDLE/Contents/MacOS/com.adshield.app.network-extension"
else
  echo "    Skipping swiftc compile (swiftc or staticlib missing in this environment)."
fi

echo "==> [4/5] Inside-out Hardened Runtime code signing (strictly avoiding --deep)"
if [[ -n "$SIGN_ID" ]]; then
  # 1. Helper daemon & Native Messaging host binaries (zero setuid, hardened runtime)
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" \
    "$APP_BUNDLE/Contents/MacOS/adshield-helper"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" \
    "$APP_BUNDLE/Contents/MacOS/adshield-nm"

  # 2. SystemExtension binary & bundle with exact NetworkExtension entitlements
  SYSEXT_ENT_TMP="$(mktemp)"
  cp "$ROOT_DIR/platform/macos/NetworkExtension/NetworkExtension.entitlements" "$SYSEXT_ENT_TMP"
  if [[ -n "$TEAM_ID" ]]; then
    sed -i '' "s/\$(TeamIdentifierPrefix)/${TEAM_ID}./g" "$SYSEXT_ENT_TMP"
  fi
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" \
    --entitlements "$SYSEXT_ENT_TMP" \
    "$SYSEXT_BUNDLE"
  rm -f "$SYSEXT_ENT_TMP"

  # 3. Main AdShield.app outer bundle
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP_BUNDLE"
  codesign --verify --strict --verbose=2 "$APP_BUNDLE"
else
  echo "    ADSHIELD_SIGN_IDENTITY unset — assembled unsigned staging bundle only."
fi

if [[ "$NOTARIZE" -eq 1 && -n "${ADSHIELD_NOTARY_PROFILE:-}" ]]; then
  echo "==> [5/5] Submitting to Apple Notary Service & stapling ticket"
  ZIP_PATH="${APP_BUNDLE%.app}.zip"
  ditto -c -k --keepParent "$APP_BUNDLE" "$ZIP_PATH"
  xcrun notarytool submit "$ZIP_PATH" --keychain-profile "$ADSHIELD_NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP_BUNDLE"
  rm -f "$ZIP_PATH"
else
  echo "==> [5/5] Notarization skipped (pass --notarize with ADSHIELD_NOTARY_PROFILE to submit)."
fi

echo "Done: $APP_BUNDLE"
