#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${PCD_BUILD_ENV:-}" && -f "$PCD_BUILD_ENV" ]]; then
  # shellcheck source=/dev/null
  source "$PCD_BUILD_ENV"
fi
export RUSTUP_AUTO_INSTALL=0

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}"

if ! command -v go >/dev/null 2>&1; then
  echo "error: go not found in PATH" >&2
  exit 1
fi

REMAP_FLAGS="--remap-path-prefix=${HOME}/.cargo=/cargo --remap-path-prefix=${HOME}=/workspace"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }${REMAP_FLAGS}"

echo "=== 1. Linux unit tests & release cdylib ==="
(cd "$SCRIPT_DIR" && cargo test --release --offline && cargo build --release --offline)

echo "=== 2. Build Go contract harness ==="
HARNESS_BIN="$TARGET_DIR/pcd_client_harness"
(cd "$SCRIPT_DIR/test_harness" && go build -trimpath -o "$HARNESS_BIN" .)

echo "=== 3. Run adversarial black-box matrix ==="
export PCD_PQC_CORE_LIB="$TARGET_DIR/release/libpcd_pqc_core.so"
export PCD_HARNESS_BIN="$HARNESS_BIN"
export PCD_PCAP_OUT="$TARGET_DIR/loopback.pcap"
python3 "$SCRIPT_DIR/run_adversarial_matrix.py"

echo "=== 4. Cross-compile Android arm64-v8a libpcd_pqc_core.so ==="
NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "$NDK_HOME" || ! -d "$NDK_HOME" ]]; then
  echo "error: set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) to a valid Android NDK path" >&2
  exit 1
fi
TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64"
export CC_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/aarch64-linux-android24-clang"
export CMAKE_TOOLCHAIN_FILE="$NDK_HOME/build/cmake/android.toolchain.cmake"
export ANDROID_NDK_ROOT="$NDK_HOME"
export AWS_LC_SYS_NO_PREBUILT_NASM=1
(cd "$SCRIPT_DIR" && cargo build --target aarch64-linux-android --release --offline)

SO_PATH="$TARGET_DIR/aarch64-linux-android/release/libpcd_pqc_core.so"
ls -l "$SO_PATH"
sha256sum "$SO_PATH"
export SO_PATH
python3 -c '
import zipfile, os
so = os.environ["SO_PATH"]
zp = so + ".zip"
with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    zf.write(so, "lib/arm64-v8a/libpcd_pqc_core.so")
raw_sz = os.path.getsize(so)
zip_sz = os.path.getsize(zp)
print(f"arm64-v8a stripped .so: {raw_sz} bytes ({raw_sz/1048576:.2f} MiB)")
print(f"arm64-v8a zip-9 entry:  {zip_sz} bytes ({zip_sz/1048576:.2f} MiB)")
'
