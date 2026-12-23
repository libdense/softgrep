#!/usr/bin/env bash
# Install softgrep binaries and optional gpu/mcp helpers cleanly into PREFIX/bin.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
WITH_GPU=0
WITH_MCP=1
BUILD_FIRST=1
DRY_RUN=0

usage() {
  cat <<'EOF'
usage: scripts/install.sh [options]

options:
  --prefix DIR   installation prefix (default: ~/.local; binaries go to DIR/bin)
  --with-gpu     also build/install bin/softgrep_gpu_sm86 when nvcc or binary is available
  --no-mcp       skip installing the softgrep-mcp zero-token stdio launcher
  --no-build     install existing bin/* artifacts without rebuilding first
  --dry-run      print planned install actions without modifying files
  -h, --help     show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)   PREFIX="$2"; shift 2 ;;
    --with-gpu) WITH_GPU=1; shift ;;
    --no-mcp)   WITH_MCP=0; shift ;;
    --no-build) BUILD_FIRST=0; shift ;;
    --dry-run)  DRY_RUN=1; shift ;;
    -h|--help)  usage; exit 0 ;;
    *) echo "error: unknown option '$1'" >&2; usage >&2; exit 2 ;;
  esac
done

BIN_DIR="${PREFIX%/}/bin"
SHARE_DIR="${PREFIX%/}/share/softgrep"
MANIFEST_FILE="${SHARE_DIR}/install-manifest.txt"

run_step() {
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

if [[ "$BUILD_FIRST" == "1" ]]; then
  BUILD_ARGS=(--cpu)
  if [[ "$WITH_GPU" == "1" ]] && command -v nvcc >/dev/null 2>&1; then
    BUILD_ARGS+=(--cuda)
  fi
  run_step "$ROOT_DIR/scripts/build.sh" "${BUILD_ARGS[@]}"
fi

if [[ "$DRY_RUN" == "0" ]]; then
  if [[ ! -x "$ROOT_DIR/bin/softgrep" || ! -x "$ROOT_DIR/bin/softgrep_daemon" ]]; then
    echo "error: bin/softgrep or bin/softgrep_daemon missing (run scripts/build.sh first)" >&2
    exit 1
  fi
fi

run_step mkdir -p "$BIN_DIR" "$SHARE_DIR"

INSTALLED=()
run_step install -m 0755 "$ROOT_DIR/bin/softgrep" "$BIN_DIR/softgrep"
INSTALLED+=("$BIN_DIR/softgrep")

run_step install -m 0755 "$ROOT_DIR/bin/softgrep_daemon" "$BIN_DIR/softgrep_daemon"
INSTALLED+=("$BIN_DIR/softgrep_daemon")

if [[ "$WITH_GPU" == "1" && -x "$ROOT_DIR/bin/softgrep_gpu_sm86" ]]; then
  run_step install -m 0755 "$ROOT_DIR/bin/softgrep_gpu_sm86" "$BIN_DIR/softgrep_gpu_sm86"
  INSTALLED+=("$BIN_DIR/softgrep_gpu_sm86")
fi

if [[ "$WITH_MCP" == "1" ]]; then
  run_step install -m 0755 "$ROOT_DIR/mcp/softgrep_mcp.py" "$SHARE_DIR/softgrep_mcp.py"
  INSTALLED+=("$SHARE_DIR/softgrep_mcp.py")
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] write launcher $BIN_DIR/softgrep-mcp"
  else
    cat > "$BIN_DIR/softgrep-mcp" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export SOFTGREP_BIN="$BIN_DIR/softgrep"
exec python3 -B -O "$SHARE_DIR/softgrep_mcp.py" "\$@"
EOF
    chmod 0755 "$BIN_DIR/softgrep-mcp"
  fi
  INSTALLED+=("$BIN_DIR/softgrep-mcp")
fi

if [[ "$DRY_RUN" == "0" ]]; then
  printf '%s\n' "${INSTALLED[@]}" > "$MANIFEST_FILE"
  echo "[softgrep] installed to $BIN_DIR:"
  printf '  - %s\n' "${INSTALLED[@]}"
  case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
      echo ""
      echo "note: $BIN_DIR is not currently in your PATH. Add this to your shell profile:"
      echo "  export PATH=\"$BIN_DIR:\$PATH\""
      ;;
  esac
fi
