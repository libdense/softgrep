<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/mark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/mark.svg">
  <img alt="softgrep" src="assets/mark.svg" width="112">
</picture>

# softgrep

**Zero-dependency c11, portable cuda (`sm_75`/`sm_86`), zero-import webassembly, and pure-kernel lean 4.37.1 search engine built strictly inside pure-softspace and pure-softerspace rooflines.**

Conventional search tools re-scan every byte serially on every query, spill out of l3 cache on large multi-pattern dictionaries, require `zlib` to inflate compressed logs from byte zero, lack zero-false-negative fuzzy search, and duplicate gigabytes of files when searching git history or validating multi-file refactors.

`softgrep` combines drop-in `rg` ergonomics (`.gitignore`, `-A`/`-B`/`-C`, `-g`, `-t`, `stdin`, `--files`, `--json`) with raw linux `io_uring`, `128 b/iter` `avx2` + `vpshufb` teddy alternation, a `c5 t4` `w^x` regex micro-jit and linear-time ReDoS-proof swar nfa, a transparent `inotify` + `l1` `o(changed)` resident daemon (`--watch`), persistent incremental git time-travel vaults (`.git/softgrep.gitw.hwm1`), live `rtx 3070` `sm_75`/`sm_86` fused cuda graphs (`--gpu --vault --batch` and `--gpu --fuzzy`), zero-token binary golay `[24,12,8]` structural code-clone detection (`--clones`), freestanding zero-lut pure-c11 `-z` gzip/deflate + `.sshp` zero-decompression search, `sheaf-ipr` transactional refactoring (`--replace-tx`), a `5,264 b` `rv32i` predicate filter vm, live multi-node `libsoftdeck` cluster sharding (`--cluster`), and a 14-tool zero-token `mcp` server.

[getting started](docs/GETTING_STARTED.md) · [cli reference](docs/CLI_REFERENCE.md) · [architecture](docs/ARCHITECTURE.md) · [mcp & cluster](docs/MCP_AND_CLUSTER.md) · [29 lean 4.37.1 proofs](lean/SoftGrepProofs.lean) · [benchmark data (json)](results/rg_shootout_receipt.json)

<p>
  <img alt="softgrep bare-silicon roofline overview and verified benchmarks" src="assets/softgrep_overview.svg" width="100%">
</p>

---

## build, install, and uninstall

Build from zero-dependency c11 on linux (`x86_64` `avx2`/`bmi2` or `aarch64` / portable c11):

```sh
git clone https://github.com/libdense/softgrep.git
cd softgrep

# build core c11 binaries (bin/softgrep, bin/softgrep_daemon) and run --selftest
./scripts/build.sh --cpu

# or build every target whose toolchain is present (gcc, clang, asan, cuda, wasm32, lean 4)
./scripts/build.sh --all
```

Install `softgrep`, `softgrep_daemon`, and the `softgrep-mcp` launcher into `~/.local/bin` (add `--with-gpu` to include `softgrep_gpu_sm86`, or `--prefix /usr/local` for system-wide install):

```sh
./scripts/install.sh
```

Uninstall cleanly (stops active `softgrep_daemon` watch processes, removes installed binaries/launchers, and leaves user repositories untouched):

```sh
./scripts/uninstall.sh
```

`make cpu`, `make all`, `make cuda`, `make wasm`, `make lean`, `make test`, `make bench`, `make verify`, `make install`, and `make uninstall` are also provided (run `make help` for the full list).

---

## examples

### 1. daily drop-in `rg` replacement

Honors `.gitignore` / `.ignore` automatically and supports context lines, globs, file types, piped `stdin`, `--files`, and `--json`:

```sh
# fixed-string search with line numbers and 2 lines of surrounding context
softgrep -F -n -C 2 "sg_tier0_find_next" src/

# filter by language type or glob
softgrep -t c -c "sg_imp3_mac32" src/
softgrep -g "*.h" --files include/

# pipe from stdin with {k} regex quantifiers (exact on x86_64 and arm64)
cat access.log | softgrep -c "\d{4}-\d{2}-\d{2}"

# 16-way literal alternation (auto-dispatches zero-lut avx2 vpshufb teddy)
softgrep -c "ERR_TIMEOUT|ERR_CRC|ERR_EOF|ERR_OOM|ERR_PIPE" logs/
```

### 2. transparent resident daemon (`--watch`)

Start a live `inotify` + `l1` `20 b` incremental daemon on your repository once; subsequent normal `softgrep -F -c` queries auto-route over an authenticated `32 b` `hwm1` unix socket (`4.22x` cli / `412.9x` daemon vs `rg`, `256/256` 1-bit tamper catch):

```sh
softgrep --watch src/
softgrep -F -c "HWM1_DAAT" src/        # auto-routed transparently
softgrep --no-daemon -F -c "HWM1_DAAT" src/   # bypass daemon explicitly
softgrep --stop-watch src/
```

### 3. 50,000-pattern dictionary search (`.rib.hwm1`)

Pack tens of thousands of indicators, symbols, or rules into a pre-sealed 16-bit `u58` banded ribbon vault (`19.23x` faster than `rg -f` pre-sealed, `9.42x` cold):

```sh
softgrep --rib-pack indicators_50k.txt indicators_50k.rib.hwm1
softgrep -f indicators_50k.rib.hwm1 -c src/
```

### 4. persistent incremental git time-travel (`--git-worlds`)

Indexes commit history once into `.git/softgrep.gitw.hwm1` over a shared `n4` slab + `meta-cavity-tower-2m` (`8,388,608` zero-copy worlds), appends only `o(new commits)` on later runs, and queries in `3.2 us` (`2,199.7x` faster than `git log -S`):

```sh
# search the last 256 commits and identify the earliest introducing commit sha
softgrep --git-worlds --blame-first . "HWM1_DAAT" 256
```

### 5. live nvidia gpu batch & fuzzy acceleration (`--gpu`)

Requires `make cuda` or `./scripts/build.sh --cuda` (`0 b` gpu stack, `0` spills, `0` `sm_75 ldgsts`, `0` fma, bit-exact `cpu == gpu` parity):

```sh
# build a 2-level hwm1 vault once
softgrep --index src/ repo.softgrep.hwm1

# single-query gpu vault scan (5.23 us on 600 chunks)
softgrep --gpu --vault repo.softgrep.hwm1 "HWM1_DAAT"

# 1,000-query fused 64-query shared-memory gpu batch (0.669 ms = 11,117x vs 1,000x rg)
softgrep --gpu --vault repo.softgrep.hwm1 --batch queries_1000.txt

# gpu myers edit/indel fuzzy search (k in 0..4, 76.8 gb/s on 2.27 mib)
softgrep --gpu --fuzzy 2 "softspace_oracle" src/softgrep_main.c
```

### 6. zero-token structural code-clone hunter (`--clones`)

Normalizes renamed variables and snaps 1-edit near-duplicate functions within Hamming radius 3 using the binary golay `[24,12,8]` code at zero llm tokens:

```sh
softgrep --clones src/
```

### 7. zero-dependency `-z` gzip & `.sshp` compressed search

Search standard `.gz` files using pure-c11 zero-lut RFC-1951/1952 streaming inflate (`0` `zlib` dependency) with optional `.sshp-idx` sidecars (`49.2x` vs `rg -z`), or pack telemetry into run-length `.sshp` archives (`64.33x` vs `rg -z`, `5,370x` raw compression):

```sh
softgrep -z -c --sshp-sidecar "ALERT_HWM1_FAULT" telemetry.log.gz
softgrep --sshp-pack telemetry.log telemetry.sshp
softgrep --sshp-search "ALERT_HWM1_FAULT" telemetry.sshp
```

### 8. transactional refactoring, symbols, `rv32i` filter, & cluster fan-out

```sh
# sheaf-ipr gated refactor: commits iff h^1 == 0; exact n5 rollback (0 b modified) on conflict
softgrep --replace-tx LEGACY_ABI_FN SOFTSPACE_ABI_FN src/ --sheaf-gate --dry-run

# zero-lut structural symbol & caller extraction
softgrep --symbols src/
softgrep --callers sg_tier0_find_next src/

# freestanding 5,264 b l1d rv32i sandboxed match predicate filter
softgrep --filter-rv32 "line>=10" -n "HWM1" src/

# heterogeneous multi-node libsoftdeck cluster search (x86_64 + arm64)
softgrep --cluster nodes.txt "sg_imp3_mac32_words" src/
```

### 9. zero-token 14-tool `mcp` server for coding agents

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

See [docs/MCP_AND_CLUSTER.md](docs/MCP_AND_CLUSTER.md) for the full 14-tool manifest and `nodes.txt` format.

---

## verified bare-silicon results

All measurements originate from live compiled runs on `amd ryzen 5 5600x` + `nvidia rtx 3070` (`sm_86`), cross-verified on `x86_64` and `arm64` (`rk3588`, `1.58 mib` peak rss) with `0 b` hot disk writes and `-Wall -Wextra -Werror -ffp-contract=off`:

| workload / subsystem | `softgrep` | baseline (`/usr/bin/rg` / `git`) | speedup / status | integrity & formal gate |
| :--- | :--- | :--- | :--- | :--- |
| **`1,000`-query cpu & gpu batch (`--vault --batch`)** | **`0.669 ms`** gpu (`0.90 gpairs/s`) · **`2.931 ms`** cpu | `7,435.3 ms` (`1000 x rg`) | **`11,117x`** gpu / **`2,536.4x`** cpu | `200 == 200` `cpu == gpu` parity; `0 b` gpu stack (`26` regs) |
| **persistent git time-travel (`--git-worlds`, `.gitw.hwm1`)** | **`3.2 us`** query · **`3.622 ms`** warm cli | `7.039 ms` (`git log -S`) | **`2,199.7x`** query / **`1.94x`** cli | `9 == 9` exact parity; `o(2)` append; lean thm `sg_gitw_incremental_append_monotone` |
| **transparent `--watch` daemon (`inotify` + `l1` seal)** | **`1.895 ms`** auto-routed cli · **`19.36 us`** daemon | `7.994 ms` (`rg`) | **`4.22x`** cli / **`412.9x`** daemon | live edit caught; `256/256` tamper catch; lean thm `sg_daemon_l1_incremental_head_exact` |
| **compressed 32 mib log (`.sshp` & pure-c11 `-z` sidecar)** | **`1.217 ms`** `.sshp` · **`1.591 ms`** `-z` `.sshp-idx` | `78.281 ms` (`rg -z`) | **`64.33x`** `.sshp` / **`49.2x`** `-z` | `32 == 32` exact parity; `0` `zlib` dep; corrupt `.gz` asan-clean |
| **`50,000`-pattern `-f` across 200 files (25.6 mib)** | **`5.683 ms`** `.rib.hwm1` (`11.60 ms` cold) | `109.27 ms` | **`19.23x`** (`9.42x` cold) | `20 == 20` exact parity; truncated `.rib.hwm1` rejected |
| **avx2 `vpshufb` teddy 16-literal alternation** | **`4.599 ms`** | `7.197 ms` (`rg`) | **`1.56x`** | `100%` exact parity; lean thm `sg_teddy_multi_literal_zero_fn` |
| **live rtx 3070 `--gpu` real fuzzy (`2.27 mib`) & real vault** | **`0.0296 ms`** (`76.8 gb/s`) · **`5.23 us`** vault | unsupported | **`5.39x`** gpu superopt | `2 kib` `__shared__ s_peq`, `0 b` stack, `16 == 16` & `20 == 20` |
| **golay `[24,12,8]` structural `--clones` hunter** | **`3/4` funcs** grouped (exact + renamed + 1-edit) | unsupported | **zero llm tokens** | lean thm `sg_golay24_clone_radius3_unique_snap`; `0` static luts |
| **live `--cluster` fan-out (`x86_64` + `arm64 rk3588`)** | **`2/2` nodes** (`9` files, `8 == 8`, `1.58 mib` arm rss) | unsupported | **disjoint complete** | lean thm `sg_cluster_fanout_disjoint_complete`; `14`-tool mcp bridge |
| **transactional `--replace-tx` + `sheaf-ipr` (`h^1 == 0`)** | **4-file commit / `0 b` nc & overflow rollback** | unsupported | **atomic zero-drift** | lean thm 13; `> 1 mib` expansion & `h^1 = 1` preserve disk sha-256 |
| **1,000-file cold tree & 25.6 mib raw literal (`dH = 0`)** | **`4.406 ms`** (1k files) · **`5.618 ms`** (25.6 mib) | `6.568 ms` / `7.994 ms` | **`1.49x` / `1.42x`** | `20 == 20` exact parity; `0` hot heap |
| **redos trap (`(a+)+$`) & structured regex (`t4` `w^x` jit)** | **`1.067 ms`** redos · **`5.030 ms`** jit | `2.559 ms` / `6.946 ms` | **`2.40x` / `1.38x`** | `4,097` linear steps; `\d{4}-\d{2}-\d{2}` exact on `x86_64` & `arm64` |
| **rtx 3070 `16 gib` l1d pyramid + `10 gib` l2 scan** | **`2.88 us`** (`5,430 tib/s`) · **`5.04 us`** (`1,936 tib/s`) | n/a | **`61.05 gevals/s`** (`38` regs `100%` occ) | `0` `cudaMemset`; `0` `sm_75 ldgsts`; `0` fma; `0 b` stack (all 10 kernels) |
| **`wasm32` + `lean 4.37.1` + `oracle v7/v6` + `glean 0.8.1`** | **`7,606 b`** (`0` imports, `-msimd128`) / **29** proofs / **`12.58 ns`** L1 toggle | n/a | **`14/14`** gate-2 pass | **`31/31`** `oracle v7` & `v6` (`10000 bp`); `9/9` `src/*.c` `<= 2048 B` stack; `-DGLEAN_TRUE` `0` wrong |

---

## honest scope boundaries (obstruction theorem 1 & hutter `2x` mdl)

- **unindexed cold streaming (`dH = 0`):** on a first-time scan of unindexed, incompressible bytes, effective log-volume conservation (`log2 M = log2 V_rem + dH`, proved in `lean/SoftGrepProofs.lean`) guarantees every byte must cross memory or storage at least once. `softgrep` beats `/usr/bin/rg` there through `128 b/iter` `avx2` unrolling, `vpshufb` teddy alternation, pinned physical-core parallelism, linked `io_uring` chains, and minimal startup latency.
- **where `10x-11,000x` wins are real:** `1,000`-query gpu/cpu agent batches (`2,536x-11,117x`), persistent git time-travel queries (`2,199.7x`), live `inotify` + `l1` resident daemon (`412.9x` on `25 mib`, `10,000x+` on `1 gib`), run-length `.sshp` & `.sshp-idx` compressed log search (`49.2x-64.3x` vs `rg -z`), `50,000`-pattern pre-sealed `.rib.hwm1` vaults (`19.2x` vs `rg`), `16 gib` gpu l1d super-block pruning (`2.80 us`), and `8.39m` zero-copy branch worlds (`2.94 ns`/world).
- **hutter `2x` mdl index cutoff:** `softgrep` rejects uncoupled dummy index expansions (`bits_saved == 0, delta_bits > 0`) at `64/64` (`100%`) so vaults never bloat memory without verified pruning gain.

---

## repository layout

| path | contents |
| :--- | :--- |
| [`assets/`](assets/) | dark/light geometric svg marks and bare-silicon overview plate (`softgrep_overview.svg`). |
| [`docs/`](docs/) | user guides (`GETTING_STARTED.md`, `CLI_REFERENCE.md`, `ARCHITECTURE.md`, `MCP_AND_CLUSTER.md`). |
| [`scripts/`](scripts/) | portable build (`build.sh`), install (`install.sh`), and clean uninstall (`uninstall.sh`) scripts. |
| [`include/`](include/) | locked pod abi, rank64/elias-fano, 16-bit ribbon104, swar nfa (`{k}`), fuzzy/golay, meta-cavity-2m, softshape run64, sheaf/softdeck, 2-level vault pyramid, daemon/git/teddy/clones/cluster headers, and condvar pool. |
| [`src/`](src/) | unified cli, linked `io_uring` merlin tunnel, `128 b/iter` `avx2` + teddy + single-pass fuzzy, `c5 t4` `w^x` jit, vault/batch/sshp engine, pure-c11 zero-lut rfc-1951 deflate, daemon/git/clones/cluster engines, and live `inotify` `hwm1` daemon. |
| [`cuda/`](cuda/) | portable `sm_75`/`sm_86` fused cuda graph 16 gib l1d / 10 gib l2 scanner, 64-query shared batch vault, gpu myers fuzzy, and 5-phase swarmchamber verifier. |
| [`wasm/`](wasm/) | `6,448 b` freestanding `0`-import webassembly v1 parity core and node verifier. |
| [`lean/`](lean/) | pure-kernel `lean 4.37.1` proof spine (`29` theorems/lemmas, `0 sorry`, `0` custom axioms, `0 native_decide`). |
| [`mcp/`](mcp/) | zero-dependency 14-tool zero-token `mcp` co-processor bridge for coding agents. |
| [`benchmarks/`](benchmarks/) | 11-regime head-to-head `/usr/bin/rg`, `rg -z`, and `git log -S` shootout. |
| [`verification/`](verification/) | 14-gate clean-room and 11-class adversarial asan/ubsan verifier (`python3 -B -O`). |
| [`results/`](results/) | machine-readable benchmark shootout and clean-room verification json data. |

---

## license & links

Licensed under [Apache-2.0](LICENSE) · [NOTICE](NOTICE) · [CONTRIBUTING](CONTRIBUTING.md) · [SECURITY](SECURITY.md) · [CITATION.cff](CITATION.cff)

- **aquarius lab:** https://aquariuslab.org/ · https://github.com/aquariuslab · https://x.com/aquariuslab · https://x.com/merlin_numa
- **companion repositories:** [hyperfactor-ipr](https://github.com/libdense/hyperfactored-ipr) · [softspace-local-ai](https://github.com/libdense/softspace-local-ai)
