#!/usr/bin/env bash
set -euo pipefail

# Backwards-compatible mobile wrapper around `./scripts/build-all.sh`.
# Supports `ios-sim`, `ios`, `android`, and any desktop/web target from `build-all.sh`.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/build-all.sh" "${1:-help}"
