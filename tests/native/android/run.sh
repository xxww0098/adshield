#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
case "$(uname -s)" in
  Darwin) jdk="${JAVA_HOME:-$(/usr/libexec/java_home)}"; os=darwin; lib=libnsh.dylib ;;
  Linux) jdk="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"; os=linux; lib=libnsh.so ;;
esac
cc -shared -fPIC -I"$jdk/include" -I"$jdk/include/$os" tests/native/android/vpn_state.c -o "$out/$lib"
find platform/android/stubs -name '*.java' > "$out/stubs"
"$jdk/bin/javac" --release 11 -d "$out" @"$out/stubs" \
  platform/android/java/com/adshield/app/vpn/AdShieldVpnService.java tests/native/android/VpnRaceTest.java
"$jdk/bin/java" -Djava.library.path="$out" -cp "$out" VpnRaceTest
