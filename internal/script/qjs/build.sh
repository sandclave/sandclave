#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_WASM="${SCRIPT_DIR}/../quickjs.wasm"
QJS_VER="v0.18.0"
CACHE_DIR="/tmp/sandclave-qjs-${QJS_VER}"
SRC_DIR="${CACHE_DIR}/quickjs-0.18.0"

if ! command -v zig >/dev/null 2>&1; then
  echo "error: zig is required to build quickjs.wasm" >&2
  exit 1
fi

if [ ! -d "${SRC_DIR}" ]; then
  mkdir -p "${CACHE_DIR}"
  TARBALL="${CACHE_DIR}/quickjs-${QJS_VER}.tar.gz"
  if [ ! -f "${TARBALL}" ]; then
    echo "Downloading QuickJS-NG ${QJS_VER}..."
    curl -fsSL "https://github.com/quickjs-ng/quickjs/archive/refs/tags/${QJS_VER}.tar.gz" -o "${TARBALL}"
  fi
  tar -xzf "${TARBALL}" -C "${CACHE_DIR}"
fi

echo "Compiling quickjs-ng ${QJS_VER} + shim.c -> ${OUT_WASM}..."
zig cc -target wasm32-wasi -O2 -mexec-model=reactor \
  -std=gnu11 -funsigned-char \
  -D_GNU_SOURCE \
  -D_WASI_EMULATED_PROCESS_CLOCKS \
  -D_WASI_EMULATED_SIGNAL \
  -I"${SRC_DIR}" \
  -Wl,-z,stack-size=1048576 \
  -Wl,--strip-debug \
  "${SRC_DIR}/dtoa.c" \
  "${SRC_DIR}/libregexp.c" \
  "${SRC_DIR}/libunicode.c" \
  "${SRC_DIR}/quickjs.c" \
  "${SCRIPT_DIR}/shim.c" \
  -lwasi-emulated-process-clocks \
  -lwasi-emulated-signal \
  -o "${OUT_WASM}"

ls -lh "${OUT_WASM}"
