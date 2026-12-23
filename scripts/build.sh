#!/usr/bin/env bash
# Portable build driver for softgrep (c11, optional cuda sm_75/sm_86, wasm32, lean 4.37.1).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

DO_CPU=0
DO_CLANG=0
DO_ASAN=0
DO_CUDA=0
DO_WASM=0
DO_LEAN=0
DO_VERIFY=0
DO_CLEAN=0
EXPLICIT=0

usage() {
  cat <<'EOF'
usage: scripts/build.sh [options]

options:
  --cpu       build core c11 binaries (bin/softgrep, bin/softgrep_daemon) [default]
  --all       build cpu + clang parity + optional cuda/wasm/lean when toolchains exist
  --clang     build clang parity binary (bin/softgrep_clang)
  --asan      build clang asan/ubsan binary (bin/softgrep_asan)
  --cuda      build portable sm_86 executable and sm_75 cubin (requires nvcc)
  --wasm      build 0-import wasm32 core and run node parity test
  --lean      verify all 29 pure-kernel lean 4.37.1 theorems
  --verify    run the full 14-gate clean-room verification suite after building
  --clean     remove build artifacts under bin/ before building
  -h, --help  show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cpu)    DO_CPU=1; EXPLICIT=1; shift ;;
    --clang)  DO_CLANG=1; EXPLICIT=1; shift ;;
    --asan)   DO_ASAN=1; EXPLICIT=1; shift ;;
    --cuda)   DO_CUDA=1; EXPLICIT=1; shift ;;
    --wasm)   DO_WASM=1; EXPLICIT=1; shift ;;
    --lean)   DO_LEAN=1; EXPLICIT=1; shift ;;
    --verify) DO_VERIFY=1; shift ;;
    --clean)  DO_CLEAN=1; shift ;;
    --all)
      DO_CPU=1; DO_CLANG=1; DO_ASAN=1; EXPLICIT=1
      command -v nvcc >/dev/null 2>&1 && DO_CUDA=1 || true
      command -v node >/dev/null 2>&1 && command -v clang >/dev/null 2>&1 && DO_WASM=1 || true
      command -v lean >/dev/null 2>&1 && DO_LEAN=1 || true
      shift
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option '$1'" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$EXPLICIT" == "0" ]]; then
  DO_CPU=1
fi

ARCH="$(uname -m)"
CC_BIN="${CC:-}"
if [[ -z "$CC_BIN" ]]; then
  if command -v gcc >/dev/null 2>&1; then
    CC_BIN="gcc"
  elif command -v cc >/dev/null 2>&1; then
    CC_BIN="cc"
  elif command -v clang >/dev/null 2>&1; then
    CC_BIN="clang"
  else
    echo "error: no c11 compiler found (install gcc or clang)" >&2
    exit 1
  fi
fi

CLANG_BIN="${CLANG:-}"
if [[ -z "$CLANG_BIN" ]]; then
  if command -v clang-19 >/dev/null 2>&1; then
    CLANG_BIN="clang-19"
  elif command -v clang >/dev/null 2>&1; then
    CLANG_BIN="clang"
  fi
fi

if [[ "$DO_CLEAN" == "1" ]]; then
  make clean
fi

echo "[softgrep] arch=${ARCH} cc=${CC_BIN} clang=${CLANG_BIN:-none}"

if [[ "$DO_CPU" == "1" ]]; then
  echo "[softgrep] building core c11 binaries (bin/softgrep, bin/softgrep_daemon)..."
  make CC="$CC_BIN" bin/softgrep bin/softgrep_daemon
fi

if [[ "$DO_CLANG" == "1" ]]; then
  if [[ -z "$CLANG_BIN" ]]; then
    echo "error: --clang requested but clang is not installed" >&2
    exit 1
  fi
  echo "[softgrep] building clang parity binary (bin/softgrep_clang)..."
  make CLANG="$CLANG_BIN" bin/softgrep_clang
fi

if [[ "$DO_ASAN" == "1" ]]; then
  if [[ -z "$CLANG_BIN" ]]; then
    echo "error: --asan requested but clang is not installed" >&2
    exit 1
  fi
  echo "[softgrep] building asan/ubsan binary (bin/softgrep_asan)..."
  make CLANG="$CLANG_BIN" bin/softgrep_asan
fi

if [[ "$DO_CUDA" == "1" ]]; then
  if ! command -v nvcc >/dev/null 2>&1; then
    echo "error: --cuda requested but nvcc is not installed" >&2
    exit 1
  fi
  echo "[softgrep] building portable sm_86 binary and sm_75 cubin..."
  make cuda
fi

if [[ "$DO_WASM" == "1" ]]; then
  echo "[softgrep] building 0-import wasm32 core and running parity test..."
  make wasm
fi

if [[ "$DO_LEAN" == "1" ]]; then
  echo "[softgrep] verifying 29 pure-kernel lean 4.37.1 theorems..."
  make lean
fi

if [[ "$DO_CPU" == "1" ]]; then
  echo "[softgrep] running built-in self-test..."
  ./bin/softgrep --selftest
fi

if [[ "$DO_VERIFY" == "1" ]]; then
  echo "[softgrep] running full clean-room verification suite..."
  python3 -B -O verification/verify_softgrep.py
fi

echo "[softgrep] build complete."
