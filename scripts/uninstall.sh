#!/usr/bin/env bash
# Cleanly uninstall softgrep binaries, optional mcp launcher, and active watch daemons.
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"
DRY_RUN=0
KEEP_DAEMONS=0

usage() {
  cat <<'EOF'
usage: scripts/uninstall.sh [options]

options:
  --prefix DIR     installation prefix used during install (default: ~/.local)
  --keep-daemons   do not terminate running softgrep_daemon processes
  --dry-run        print planned removal actions without deleting files
  -h, --help       show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)       PREFIX="$2"; shift 2 ;;
    --keep-daemons) KEEP_DAEMONS=1; shift ;;
    --dry-run)      DRY_RUN=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *) echo "error: unknown option '$1'" >&2; usage >&2; exit 2 ;;
  esac
done

BIN_DIR="${PREFIX%/}/bin"
SHARE_DIR="${PREFIX%/}/share/softgrep"
MANIFEST_FILE="${SHARE_DIR}/install-manifest.txt"

rm_path() {
  local p="$1"
  if [[ -e "$p" || -L "$p" ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
      echo "[dry-run] rm -f $p"
    else
      rm -f "$p"
      echo "[softgrep] removed $p"
    fi
  fi
}

if [[ "$KEEP_DAEMONS" == "0" ]]; then
  if pgrep -f "softgrep_daemon --serve" >/dev/null 2>&1; then
    if [[ "$DRY_RUN" == "1" ]]; then
      echo "[dry-run] pkill -TERM -f 'softgrep_daemon --serve'"
    else
      pkill -TERM -f "softgrep_daemon --serve" || true
      echo "[softgrep] stopped active softgrep_daemon watch processes"
    fi
  fi
  for sock in /tmp/softgrepd_*.sock; do
    [[ -e "$sock" || -S "$sock" ]] && rm_path "$sock" || true
  done
fi

if [[ -f "$MANIFEST_FILE" ]]; then
  while IFS= read -r f || [[ -n "$f" ]]; do
    [[ -n "$f" ]] && rm_path "$f"
  done < "$MANIFEST_FILE"
  rm_path "$MANIFEST_FILE"
else
  rm_path "$BIN_DIR/softgrep"
  rm_path "$BIN_DIR/softgrep_daemon"
  rm_path "$BIN_DIR/softgrep_gpu_sm86"
  rm_path "$BIN_DIR/softgrep-mcp"
  rm_path "$SHARE_DIR/softgrep_mcp.py"
fi

if [[ -d "$SHARE_DIR" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] rmdir $SHARE_DIR (if empty)"
  else
    rmdir "$SHARE_DIR" 2>/dev/null || true
  fi
fi

echo "[softgrep] uninstall complete (user repositories and vault files were not touched)."
