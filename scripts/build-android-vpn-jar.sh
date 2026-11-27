#!/usr/bin/env bash
set -euo pipefail

# Compiles `AdShieldVpnService.java` into `platform/android/libs/adshield-vpn.jar`
# so `nsh package --target android` merges it directly into the APK's `classes.dex`
# via `nsh.json`'s `android.libraries`.
#
# Uses the real Android SDK `android.jar` whenever ANDROID_HOME / ANDROID_SDK_ROOT
# is installed (CI and Android dev machines), and falls back to compile-time API
# stubs (which are NEVER packaged into the output jar) on machines without the SDK.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_FILE="$ROOT/platform/android/java/com/adshield/app/vpn/AdShieldVpnService.java"
STUBS_DIR="$ROOT/platform/android/stubs"
OUT_JAR="$ROOT/platform/android/libs/adshield-vpn.jar"

mkdir -p "$(dirname "$OUT_JAR")"

ANDROID_JAR=""
for sdk_root in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk" "/usr/local/lib/android/sdk"; do
  if [ -n "$sdk_root" ] && [ -d "$sdk_root/platforms" ]; then
    CANDIDATE="$(ls -d "$sdk_root"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1 || true)"
    if [ -n "$CANDIDATE" ] && [ -f "$CANDIDATE" ]; then
      ANDROID_JAR="$CANDIDATE"
      break
    fi
  fi
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CLASSES_DIR="$TMP_DIR/classes"
mkdir -p "$CLASSES_DIR"

if [ -n "$ANDROID_JAR" ]; then
  echo "==> Compiling AdShieldVpnService.java against Android SDK: $ANDROID_JAR"
  javac --release 11 -encoding UTF-8 -cp "$ANDROID_JAR" -d "$CLASSES_DIR" "$SRC_FILE"
else
  echo "==> Android SDK not found locally; compiling AdShieldVpnService.java against compile-time API stubs"
  STUB_CLASSES="$TMP_DIR/stubs"
  mkdir -p "$STUB_CLASSES"
  mapfile_stubs=()
  while IFS= read -r f; do
    mapfile_stubs+=("$f")
  done < <(find "$STUBS_DIR" -name '*.java' | sort)
  javac --release 11 -encoding UTF-8 -d "$STUB_CLASSES" "${mapfile_stubs[@]}"
  javac --release 11 -encoding UTF-8 -cp "$STUB_CLASSES" -d "$CLASSES_DIR" "$SRC_FILE"
fi

# Package ONLY com/adshield/app/vpn/*.class into the output jar (never any stubs).
jar cf "$OUT_JAR" -C "$CLASSES_DIR" com/adshield/app/vpn
echo "==> Built $OUT_JAR ($(wc -c < "$OUT_JAR" | tr -d ' ') bytes)"
