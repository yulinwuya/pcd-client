#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${PCD_BUILD_ENV:-}" && -f "$PCD_BUILD_ENV" ]]; then
  # shellcheck source=/dev/null
  source "$PCD_BUILD_ENV"
fi
export RUSTUP_AUTO_INSTALL=0

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/rust_core/target}"

for tool in flutter go python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: $tool not found in PATH" >&2
    exit 1
  fi
done

echo "=== 1. Rebuild & test Rust core + Go harness + adversarial matrix + Android arm64-v8a ==="
bash "$ROOT_DIR/rust_core/verify_and_build.sh"
bash "$ROOT_DIR/scripts/build_android_pqc_so.sh"

echo "=== 2. Flutter pub get + analyze + full test suite ==="
cd "$ROOT_DIR"
flutter pub get --offline
flutter analyze --no-pub
export PCD_PQC_CORE_LIB="$TARGET_DIR/release/libpcd_pqc_core.so"
export PCD_HARNESS_BIN="$TARGET_DIR/pcd_client_harness"
flutter test --no-pub --reporter expanded
