#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${PCD_BUILD_ENV:-}" && -f "$PCD_BUILD_ENV" ]]; then
  # shellcheck source=/dev/null
  source "$PCD_BUILD_ENV"
fi
export RUSTUP_AUTO_INSTALL=0

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/rust_core/target}"
NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "$NDK_HOME" || ! -d "$NDK_HOME" ]]; then
  echo "error: set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) to a valid Android NDK path" >&2
  exit 1
fi
TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64"

REMAP_FLAGS="--remap-path-prefix=${HOME}/.cargo=/cargo --remap-path-prefix=${HOME}=/workspace"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }${REMAP_FLAGS}"
export CC_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/aarch64-linux-android24-clang"
export CMAKE_TOOLCHAIN_FILE="$NDK_HOME/build/cmake/android.toolchain.cmake"
export ANDROID_NDK_ROOT="$NDK_HOME"
export AWS_LC_SYS_NO_PREBUILT_NASM=1

(cd "$ROOT_DIR/rust_core" && cargo build --target aarch64-linux-android --release --offline)

OUT_DIR="$ROOT_DIR/android/app/src/main/jniLibs/arm64-v8a"
mkdir -p "$OUT_DIR"
cp "$TARGET_DIR/aarch64-linux-android/release/libpcd_pqc_core.so" "$OUT_DIR/libpcd_pqc_core.so"
ls -l "$OUT_DIR/libpcd_pqc_core.so"
sha256sum "$OUT_DIR/libpcd_pqc_core.so"
