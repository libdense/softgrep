# mcp co-processor & multi-node cluster guide

`softgrep` includes a zero-dependency stdio json-rpc 2.0 `mcp` server (`mcp/softgrep_mcp.py`, 14 tools) for coding agents and a deterministic `libsoftdeck` multi-node `--cluster` coordinator for heterogeneous cpu fleets.

---

## 1. zero-token 14-tool mcp server

When installed via `./scripts/install.sh`, the `softgrep-mcp` launcher is placed in your `bin/` directory (or invoke `python3 -B -O mcp/softgrep_mcp.py` directly from the repo).

### client configuration example

Add `softgrep` to your mcp client configuration:

```json
{
  "mcpServers": {
    "softgrep": {
      "command": "softgrep-mcp",
      "args": []
    }
  }
}
```

Or without installing globally:

```json
{
  "mcpServers": {
    "softgrep": {
      "command": "python3",
      "args": ["-B", "-O", "/path/to/softgrep/mcp/softgrep_mcp.py"]
    }
  }
}
```

### self-test

```sh
python3 -B -O mcp/softgrep_mcp.py --selftest
```

### available tools (14)

| tool | backing capability |
| :--- | :--- |
| `softgrep_search` | standard literal, regex (`w^x` jit / swar nfa), or teddy alternation search |
| `softgrep_vault_index` | build a 2-level `.softgrep.hwm1` vault over a directory |
| `softgrep_vault_query` | query a pre-built vault (literal or `--fuzzy k`) |
| `softgrep_batch_query` | execute 1,000+ queries in one cpu or `--gpu` pass |
| `softgrep_fuzzy` | zero-false-negative edit/indel search (`k` in `0..4`, cpu or gpu) |
| `softgrep_replace_tx` | transactional `sheaf-ipr` (`h^1 == 0`) refactor with exact `n5` rollback |
| `softgrep_git_worlds` | persistent incremental `.git/softgrep.gitw.hwm1` history search + `--blame-first` |
| `softgrep_symbols` | zero-lut structural symbol & `#include` graph extraction |
| `softgrep_callers` | exact call-site lookup for a symbol |
| `softgrep_filter_rv32` | `5,264 b` l1d `rv32i` sandboxed predicate match filtering |
| `softgrep_watch` | start or stop the transparent `inotify` + `l1` resident daemon |
| `softgrep_clones` | zero-token binary golay `[24,12,8]` structural code-clone hunter |
| `softgrep_gzip_search` | freestanding pure-c11 `-z` gzip/deflate search (+ `.sshp-idx` sidecar) |
| `softgrep_cluster` | deterministic `libsoftdeck` multi-node cluster fan-out |

---

## 2. heterogeneous multi-node `--cluster` fan-out

`softgrep --cluster nodes.txt PATTERN TARGET_DIR` partitions files bijectively via `libsoftdeck` (`--shard i/N`) across local and ssh-reachable worker nodes (including mixed `x86_64` and `aarch64` machines), executing remote workers with `nice -n 10` and verifying every returned json receipt.

### `nodes.txt` format

One node per line (`#` comments and blank lines are ignored):

```text
# run shard 0 locally
local

# run shard 1 on an ssh host: host:/remote/bin/softgrep:/remote/target_dir
worker-arm64:/usr/local/bin/softgrep:/srv/mirror/repo/src
```

### running a cluster search

```sh
softgrep --cluster nodes.txt "sg_imp3_mac32_words" src/
```

Example json receipt:

```json
{
  "nodes_total": 2,
  "nodes_succeeded": 2,
  "total_assigned_files": 9,
  "total_matches": 8,
  "all_receipts_verified": 1,
  "wall_ms": 478.73
}
```

### resumable single-node sharding (`--shard` + `--resume`)

For massive corpora or spot workers, each shard can persist an authenticated `108 b` `hwm1` checkpoint (`128/128` 1-bit tamper catch) so restarts skip already-completed work with `0` rework:

```sh
softgrep --shard 0/4 --resume shard0.ckpt.hwm1 --json "HWM1_DAAT" /data/corpus
```
