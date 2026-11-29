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
#   4. Strict INSIDE-OUT `codesign --options runtime --timestamp` with main-app & SysExt
#      entitlements (NEVER `--deep`!)
#   5. Optional `xcrun notarytool submit` + `xcrun stapler staple` when credentials are set.
#
# Usage:
#   ADSHIELD_TEAM_ID=XXXXXXXXXX \
#   ADSHIELD_SIGN_IDENTITY="Developer ID Application: ..." \
#   ADSHIELD_SYSEXT_PROFILE=/path/to/sysext.provisionprofile \
#   ADSHIELD_APP_PROFILE=/path/to/app.provisionprofile \
#   ./scripts/package-macos-full.sh [--arch arm64|x86_64|universal] \
#       [--app-version <ver>] [--out <dir>] [--notarize]

ARCH="arm64"
APP_VERSION=""
OUT_DIR=""
NOTARIZE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:?missing arch}"
      shift 2
      ;;
    --app-version)
      APP_VERSION="${2:?missing app-version}"
      shift 2
      ;;
    --out)
      OUT_DIR="${2:?missing out dir}"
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

case "$ARCH" in
  arm64|x86_64|universal) ;;
  *)
    echo "ERROR: Unsupported --arch '$ARCH' (expected arm64, x86_64, or universal)." >&2
    exit 1
    ;;
esac

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

TARGET_ROOT="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

TEAM_ID="${ADSHIELD_TEAM_ID:-}"
TEAM_PREFIX="${TEAM_ID:+${TEAM_ID}.}"
SIGN_ID="${ADSHIELD_SIGN_IDENTITY:-}"
SYSEXT_MODULE_NAME="AdShieldNetworkExtension"

TMP_WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_WORK_DIR"
}
trap cleanup EXIT

substitute_plist_vars() {
  local file_path="$1"
  sed -i '' \
    -e "s/\$(TeamIdentifierPrefix)/${TEAM_PREFIX}/g" \
    -e "s/\$(PRODUCT_MODULE_NAME)/${SYSEXT_MODULE_NAME}/g" \
    "$file_path"
}

build_rust_arch() {
  local rust_target="$1"
  echo "    cargo build --release --target ${rust_target} (adshield-netext-ffi, adshield-macos-helper, adshield-nm)"
  cargo build --release --target "$rust_target" -p adshield-netext-ffi --features ech-aws-lc
  cargo build --release --target "$rust_target" -p adshield-macos-helper
  cargo build --release --target "$rust_target" -p adshield-nm
}

compile_sysext_swift_arch() {
  local swift_arch="$1"
  local netext_lib="$2"
  local out_bin="$3"
  if ! command -v swiftc >/dev/null 2>&1; then
    echo "ERROR: swiftc not found in PATH; cannot compile macOS SystemExtension." >&2
    exit 1
  fi
  if [[ ! -f "$netext_lib" ]]; then
    echo "ERROR: Missing staticlib $netext_lib" >&2
    exit 1
  fi
  swiftc \
    -O \
    -target "${swift_arch}-apple-macosx${MACOSX_DEPLOYMENT_TARGET}" \
    -module-name "$SYSEXT_MODULE_NAME" \
    -import-objc-header "$ROOT_DIR/crates/adshield-netext-ffi/include/adshield_netext.h" \
    "$ROOT_DIR/platform/macos/NetworkExtension/main.swift" \
    "$ROOT_DIR/platform/macos/NetworkExtension/AdShieldTransparentProxyProvider.swift" \
    "$netext_lib" \
    -lbsm \
    -framework NetworkExtension \
    -framework Network \
    -framework Security \
    -framework SystemConfiguration \
    -o "$out_bin"
}

echo "==> [1/5] Packaging base AdShield.app via NSH (arch=${ARCH})"
NSH_ARGS=(package --target macos --arch "$ARCH")
if [[ -n "$APP_VERSION" ]]; then
  NSH_ARGS+=(--app-version "$APP_VERSION")
fi
if [[ -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
  NSH_ARGS+=(--out "$OUT_DIR")
fi
nsh "${NSH_ARGS[@]}"

SEARCH_DIRS=()
if [[ -n "$OUT_DIR" ]]; then
  SEARCH_DIRS+=("$OUT_DIR")
fi
SEARCH_DIRS+=("$ROOT_DIR/dist" "$TARGET_ROOT")

APP_BUNDLE=""
for dir in "${SEARCH_DIRS[@]}"; do
  if [[ -d "$dir" ]]; then
    found="$(find "$dir" -maxdepth 4 -name 'AdShield.app' -type d 2>/dev/null | head -n 1 || true)"
    if [[ -n "$found" ]]; then
      APP_BUNDLE="$found"
      break
    fi
  fi
done

if [[ -z "$APP_BUNDLE" || ! -d "$APP_BUNDLE" ]]; then
  echo "ERROR: Could not locate packaged AdShield.app bundle after nsh package." >&2
  exit 1
fi
echo "    Found app bundle: $APP_BUNDLE"

echo "==> [2/5] Building Rust SysExt staticlib (adshield-netext-ffi), SMAppService helper (adshield-macos-helper), & Native Messaging host (adshield-nm)"
HELPER_BIN="$TMP_WORK_DIR/adshield-helper"
NM_BIN="$TMP_WORK_DIR/adshield-nm"
SYSEXT_BIN="$TMP_WORK_DIR/com.adshield.app.network-extension"

case "$ARCH" in
  arm64)
    build_rust_arch "aarch64-apple-darwin"
    cp "$TARGET_ROOT/aarch64-apple-darwin/release/adshield-macos-helper" "$HELPER_BIN"
    cp "$TARGET_ROOT/aarch64-apple-darwin/release/adshield-nm" "$NM_BIN"
    compile_sysext_swift_arch \
      "arm64" \
      "$TARGET_ROOT/aarch64-apple-darwin/release/libadshield_netext_ffi.a" \
      "$SYSEXT_BIN"
    ;;
  x86_64)
    build_rust_arch "x86_64-apple-darwin"
    cp "$TARGET_ROOT/x86_64-apple-darwin/release/adshield-macos-helper" "$HELPER_BIN"
    cp "$TARGET_ROOT/x86_64-apple-darwin/release/adshield-nm" "$NM_BIN"
    compile_sysext_swift_arch \
      "x86_64" \
      "$TARGET_ROOT/x86_64-apple-darwin/release/libadshield_netext_ffi.a" \
      "$SYSEXT_BIN"
    ;;
  universal)
    build_rust_arch "aarch64-apple-darwin"
    build_rust_arch "x86_64-apple-darwin"
    lipo -create \
      "$TARGET_ROOT/aarch64-apple-darwin/release/adshield-macos-helper" \
      "$TARGET_ROOT/x86_64-apple-darwin/release/adshield-macos-helper" \
      -output "$HELPER_BIN"
    lipo -create \
      "$TARGET_ROOT/aarch64-apple-darwin/release/adshield-nm" \
      "$TARGET_ROOT/x86_64-apple-darwin/release/adshield-nm" \
      -output "$NM_BIN"
    compile_sysext_swift_arch \
      "arm64" \
      "$TARGET_ROOT/aarch64-apple-darwin/release/libadshield_netext_ffi.a" \
      "$TMP_WORK_DIR/sysext-arm64"
    compile_sysext_swift_arch \
      "x86_64" \
      "$TARGET_ROOT/x86_64-apple-darwin/release/libadshield_netext_ffi.a" \
      "$TMP_WORK_DIR/sysext-x86_64"
    lipo -create \
      "$TMP_WORK_DIR/sysext-arm64" \
      "$TMP_WORK_DIR/sysext-x86_64" \
      -output "$SYSEXT_BIN"
    ;;
esac

echo "==> [3/5] Assembling LaunchDaemon (BundleProgram), Native Messaging host & SystemExtension bundle layout"
mkdir -p "$APP_BUNDLE/Contents/MacOS"
mkdir -p "$APP_BUNDLE/Contents/Library/LaunchDaemons"
SYSEXT_BUNDLE="$APP_BUNDLE/Contents/Library/SystemExtensions/com.adshield.app.network-extension.systemextension"
mkdir -p "$SYSEXT_BUNDLE/Contents/MacOS"

cp "$HELPER_BIN" "$APP_BUNDLE/Contents/MacOS/adshield-helper"
chmod 0755 "$APP_BUNDLE/Contents/MacOS/adshield-helper"

cp "$NM_BIN" "$APP_BUNDLE/Contents/MacOS/adshield-nm"
chmod 0755 "$APP_BUNDLE/Contents/MacOS/adshield-nm"

cp "$SYSEXT_BIN" "$SYSEXT_BUNDLE/Contents/MacOS/com.adshield.app.network-extension"
chmod 0755 "$SYSEXT_BUNDLE/Contents/MacOS/com.adshield.app.network-extension"

HELPER_PLIST="$APP_BUNDLE/Contents/Library/LaunchDaemons/com.adshield.app.helper.plist"
cp "$ROOT_DIR/platform/macos/LaunchDaemons/com.adshield.app.helper.plist" "$HELPER_PLIST"
substitute_plist_vars "$HELPER_PLIST"

SYSEXT_PLIST="$SYSEXT_BUNDLE/Contents/Info.plist"
cp "$ROOT_DIR/platform/macos/NetworkExtension/Info.plist" "$SYSEXT_PLIST"
substitute_plist_vars "$SYSEXT_PLIST"

if [[ -n "${ADSHIELD_SYSEXT_PROFILE:-}" && -f "$ADSHIELD_SYSEXT_PROFILE" ]]; then
  cp "$ADSHIELD_SYSEXT_PROFILE" "$SYSEXT_BUNDLE/Contents/embedded.provisionprofile"
fi
if [[ -n "${ADSHIELD_APP_PROFILE:-}" && -f "$ADSHIELD_APP_PROFILE" ]]; then
  cp "$ADSHIELD_APP_PROFILE" "$APP_BUNDLE/Contents/embedded.provisionprofile"
fi

echo "==> [4/5] Inside-out Hardened Runtime code signing (strictly avoiding --deep)"
if [[ -n "$SIGN_ID" ]]; then
  # 1. Helper daemon & Native Messaging host binaries (zero setuid, hardened runtime)
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" \
    "$APP_BUNDLE/Contents/MacOS/adshield-helper"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" \
    "$APP_BUNDLE/Contents/MacOS/adshield-nm"

  # 2. SystemExtension binary & bundle with exact NetworkExtension entitlements
  SYSEXT_ENT_TMP="$TMP_WORK_DIR/NetworkExtension.entitlements"
  cp "$ROOT_DIR/platform/macos/NetworkExtension/NetworkExtension.entitlements" "$SYSEXT_ENT_TMP"
  substitute_plist_vars "$SYSEXT_ENT_TMP"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" \
    --entitlements "$SYSEXT_ENT_TMP" \
    "$SYSEXT_BUNDLE"

  # 3. Main AdShield.app outer bundle with system-extension.install + networkextension entitlements
  APP_ENT_TMP="$TMP_WORK_DIR/AdShield.entitlements"
  cp "$ROOT_DIR/platform/macos/AdShield.entitlements" "$APP_ENT_TMP"
  substitute_plist_vars "$APP_ENT_TMP"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" \
    --entitlements "$APP_ENT_TMP" \
    "$APP_BUNDLE"
  codesign --verify --strict --verbose=2 "$APP_BUNDLE"
else
  echo "    ADSHIELD_SIGN_IDENTITY unset — applying inside-out ad-hoc code signature (valid seal without restricted entitlements)."
  codesign --force --sign - "$APP_BUNDLE/Contents/MacOS/adshield-helper"
  codesign --force --sign - "$APP_BUNDLE/Contents/MacOS/adshield-nm"
  codesign --force --sign - "$SYSEXT_BUNDLE"
  codesign --force --sign - "$APP_BUNDLE"
  codesign --verify --strict --verbose=2 "$APP_BUNDLE"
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
