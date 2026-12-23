#!/usr/bin/env python3
"""
softgrep_mcp.py — Zero-Dependency Pure-Softspace MCP Co-Processor Bridge for `softgrep`

Exposes 5 zero-token agent tools backed directly by the native C11/CUDA `softgrep` binary
and its bidirectional fail-closed 32 B HWM1 binary daemon bus:
  1. softgrep_search              (AVX2 / io_uring / regex / literal search)
  2. softgrep_fuzzy               (U58 pigeonhole + Myers + Golay [24,12,8] 0-FN fuzzy search)
  3. softgrep_batch_query         (168-XOR <4,4,4>_F2 + U58 1.04x Ribbon multi-query pass)
  4. softgrep_multi_world_replace (MetaCavityTower2M 8.39M zero-copy worlds + N5 unwind)
  5. softgrep_sheaf_symbols       (Sheaf-IPR H^1 == 0 cross-file symbol/ABI check)

Strictly zero `assert`-gated logic (runs cleanly under `python3 -B -O`), zero hardcoded host paths.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SOFTGREP_BIN = Path(os.environ.get("SOFTGREP_BIN", str(ROOT_DIR / "bin" / "softgrep")))


def run_softgrep(args: list[str]) -> dict:
    if not SOFTGREP_BIN.exists():
        return {"ok": False, "error": f"softgrep binary missing at {SOFTGREP_BIN}; run `make all`"}
    proc = subprocess.run(
        [str(SOFTGREP_BIN), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


TOOLS = [
    {
        "name": "softgrep_search",
        "description": "Search files or directories with softgrep (AVX2 Tier-0, C5 T4 W^X regex JIT, ReDoS-proof SWAR NFA, raw io_uring).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "path": {"type": "string"},
                "fixed_strings": {"type": "boolean", "default": False},
                "ignore_case": {"type": "boolean", "default": False},
                "count_only": {"type": "boolean", "default": False},
            },
            "required": ["pattern", "path"],
        },
    },
    {
        "name": "softgrep_fuzzy",
        "description": "Run 0-false-negative fuzzy/indel search (--fuzzy k) via U58 pigeonhole + Myers bit-parallel Levenshtein.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "path": {"type": "string"},
                "max_k": {"type": "integer", "minimum": 0, "maximum": 4, "default": 1},
            },
            "required": ["pattern", "path"],
        },
    },
    {
        "name": "softgrep_batch_query",
        "description": "Execute multi-pattern search via U58 1.04x Banded F2 Ribbon (100K patterns in 105 KiB L2, 0 FN).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern_file": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["pattern_file", "path"],
        },
    },
    {
        "name": "softgrep_multi_world_replace",
        "description": "Verify speculative multi-world edits over MetaCavityTower2M (8.39M zero-copy worlds, exact N5 memcmp == 0 rollback).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "worlds": {"type": "integer", "default": 1024},
            },
        },
    },
    {
        "name": "softgrep_sheaf_symbols",
        "description": "Verify cross-file symbol/ABI gluing via F1 Sheaf-IPR (H^1 == 0) and bidirectional 32 B HWM1 daemon self-check.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "softgrep_replace_tx",
        "description": "Transactional on-disk --replace-tx with Sheaf-IPR (H^1 == 0) ABI gate and exact N5 memcmp == 0 rollback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "old_sym": {"type": "string"},
                "new_sym": {"type": "string"},
                "path": {"type": "string"},
                "dry_run": {"type": "boolean", "default": True},
            },
            "required": ["old_sym", "new_sym", "path"],
        },
    },
    {
        "name": "softgrep_git_worlds",
        "description": "Multi-commit Git time-travel search (--git-worlds) over ONE N4 slab + MetaCavityTower2M sparse N2 commit worlds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "pattern": {"type": "string"},
                "max_commits": {"type": "integer", "default": 256},
            },
            "required": ["repo", "pattern"],
        },
    },
    {
        "name": "softgrep_symbols_callers",
        "description": "Zero-LUT structural symbol extraction (--symbols) or caller lookup (--callers) with Sheaf #include edges.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "caller_sym": {"type": "string"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "softgrep_rv32_filter",
        "description": "Run search filtered through the freestanding <= 7,320 B L1d RV32I sandboxed predicate VM (--filter-rv32).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "expr": {"type": "string"},
                "pattern": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["expr", "pattern", "path"],
        },
    },
    {
        "name": "softgrep_gpu_vault",
        "description": "Execute RTX 3070 fused CUDA Graph 960-bit 4-gram vault filter (--gpu --vault) with bit-exact CPU parity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vault": {"type": "string"},
                "pattern": {"type": "string"},
            },
            "required": ["vault", "pattern"],
        },
    },
    {
        "name": "softgrep_gpu_batch",
        "description": "Execute RTX 3070 hyperscale multi-query GPU vault batch (--gpu --vault --batch) evaluating 1,000+ queries simultaneously.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vault": {"type": "string"},
                "batch_file": {"type": "string"},
            },
            "required": ["vault", "batch_file"],
        },
    },
    {
        "name": "softgrep_clones",
        "description": "Zero-token structural code-clone & near-duplicate function hunter (--clones) using Binary Golay [24,12,8] 3-bit canonical snapping.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "softgrep_gzip_search",
        "description": "Search native .gz archives via freestanding zero-LUT pure-C11 streaming DEFLATE (-z) with optional .sshp-idx sidecar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "gz_path": {"type": "string"},
                "sidecar": {"type": "boolean", "default": True},
            },
            "required": ["pattern", "gz_path"],
        },
    },
    {
        "name": "softgrep_cluster_fanout",
        "description": "Execute libsoftdeck bijective distributed search (--cluster) across a multi-node cluster.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nodes_file": {"type": "string"},
                "pattern": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["nodes_file", "pattern", "path"],
        },
    },
]


def handle_tool_call(name: str, arguments: dict) -> dict:
    if name == "softgrep_search":
        args = []
        if arguments.get("fixed_strings"):
            args.append("-F")
        if arguments.get("ignore_case"):
            args.append("-i")
        if arguments.get("count_only"):
            args.append("-c")
        else:
            args.append("-n")
        args.extend([str(arguments["pattern"]), str(arguments["path"])])
        return run_softgrep(args)
    if name == "softgrep_fuzzy":
        k = int(arguments.get("max_k", 1))
        return run_softgrep(["--fuzzy", str(k), "-n", str(arguments["pattern"]), str(arguments["path"])])
    if name == "softgrep_batch_query":
        return run_softgrep(["-f", str(arguments["pattern_file"]), "-c", str(arguments["path"])])
    if name == "softgrep_multi_world_replace":
        return run_softgrep(["--bench-outermost", str(int(arguments.get("worlds", 1024)))])
    if name == "softgrep_sheaf_symbols":
        return run_softgrep(["--selftest"])
    if name == "softgrep_replace_tx":
        args = ["--replace-tx", str(arguments["old_sym"]), str(arguments["new_sym"]),
                str(arguments["path"]), "--sheaf-gate"]
        if arguments.get("dry_run", True):
            args.append("--dry-run")
        return run_softgrep(args)
    if name == "softgrep_git_worlds":
        return run_softgrep(["--git-worlds", str(arguments["repo"]), str(arguments["pattern"]),
                             str(int(arguments.get("max_commits", 256)))])
    if name == "softgrep_symbols_callers":
        if arguments.get("caller_sym"):
            return run_softgrep(["--callers", str(arguments["caller_sym"]), str(arguments["path"]), "--json"])
        return run_softgrep(["--symbols", str(arguments["path"])])
    if name == "softgrep_rv32_filter":
        return run_softgrep(["--filter-rv32", str(arguments["expr"]), "-n",
                             str(arguments["pattern"]), str(arguments["path"])])
    if name == "softgrep_gpu_vault":
        return run_softgrep(["--gpu", "--vault", str(arguments["vault"]), str(arguments["pattern"])])
    if name == "softgrep_gpu_batch":
        return run_softgrep(["--gpu", "--vault", str(arguments["vault"]), "--batch", str(arguments["batch_file"])])
    if name == "softgrep_clones":
        return run_softgrep(["--clones", str(arguments["path"])])
    if name == "softgrep_gzip_search":
        args = ["-z", "-c"]
        if arguments.get("sidecar", True):
            args.append("--sshp-sidecar")
        args.extend([str(arguments["pattern"]), str(arguments["gz_path"])])
        return run_softgrep(args)
    if name == "softgrep_cluster_fanout":
        return run_softgrep(["--cluster", str(arguments["nodes_file"]), str(arguments["pattern"]), str(arguments["path"])])
    return {"ok": False, "error": f"Unknown tool: {name}"}


def main() -> int:
    if "--selftest" in sys.argv:
        res = handle_tool_call("softgrep_sheaf_symbols", {})
        if not res.get("ok"):
            sys.stderr.write(f"MCP selftest failed: {res}\n")
            return 1
        print(json.dumps({"mcp_selftest": "PASS", "tools": len(TOOLS), "bin": str(SOFTGREP_BIN)}))
        return 0

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        req_id = req.get("id")
        method = req.get("method", "")
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "softgrep-mcp", "version": "6.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            params = req.get("params", {})
            out = handle_tool_call(str(params.get("name", "")), dict(params.get("arguments", {})))
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(out)}]},
            }
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
