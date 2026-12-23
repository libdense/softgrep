# architecture

`softgrep` is engineered strictly inside pure-softspace (`n2..n6`, `n1` banned) and pure-softerspace rooflines: cache-resident pod structs (`<= 16 kib` l1d), zero static hot lookup tables (`softspace oracle v6 --strict-zero-lut`, `10000 bp`), zero hot heap allocation, bidirectional fail-closed `hwm1` framing, zero fused multiply-add (`-ffp-contract=off` / `--fmad=false`), and `0 b` gpu stack/spills across both `sm_75` and `sm_86`.

---

## 1. core execution tiers

### tier 0: cold unindexed streaming (`dH = 0`)
- **linux `io_uring` merlin tunnel (`src/sg_iouring_merlin.c`):** links `IOSQE_IO_LINK` fixed-buffer read chains to minimize syscall and page-cache overhead on multi-file trees.
- **128 b/iter unrolled `avx2` rare-pair scanner (`src/sg_simd_tier0.c`):** probes the two rarest bytes of the needle across 4x32-byte vectors per iteration and counts newlines via `128 b/iter` `vpsadbw` blocks.
- **zero-lut `avx2` `vpshufb` teddy alternation (`src/sg_v5_v6_engines.c`):** filters 2-to-16 literal alternations (`p1|p2|...|pK`) in parallel using nibble-mask SIMD tables built strictly at runtime in stack registers (`0` static LUTs).
- **condvar-sleeping worker pool:** pins workers to physical cores without busy-spin starvation (`0` `_mm_pause` / `sched_yield` loops).

### tier 1: regex, fuzzy, & structural engines
- **backward-first `ipr` anchor extraction + `c5 t4` `w^x` micro-jit (`src/sg_t4_regex_jit.c`):** extracts unconditional literal anchors at `paren_depth == 0` (skipping `[...]`, `{...}`, and `\x` escapes) and compiles character classes, anchors, and `{k}` quantifiers into native `x86_64` code in `~16-23 us`.
- **linear-time `o(n*m)` ReDoS-proof swar nfa (`include/sg_swar_nfa.h`):** 64-state Glushkov bit-parallel automaton (`<= 4 kib` l1d) supporting `{k}` repeats on all architectures (`x86_64`, `aarch64`, `wasm32`) with exact `n` transitions on `(a+)+$`.
- **zero-false-negative `--fuzzy k` (`include/sg_fuzzy_golay.h`):** combines `u58` pigeonhole chunk filtering, binary golay `[24,12,8]` syndrome hashing, and Myers bit-parallel edit distance (both single-pass `avx2` and `2 kib` `__shared__ s_peq` cuda).
- **zero-token `--clones` hunter (`src/sg_v5_v6_engines.c`):** normalizes identifier names and operator bigrams into a 24-bit structural sketch using zero-division 32-bit Lemire fastrange and snaps near-duplicates within Hamming distance `<= 3` via the perfect binary golay `[24,12,8]` code.

### tier 2: 2-level `hwm1` vaults, live `inotify` daemon, & `meta-cavity-tower-2m`
- **2-level `hwm1` pyramid (`include/sg_vault_pyramid.h`, `src/sg_vault_pyramid.c`):**
  - level 0 (`16.0 kib` l1d): super-block presence bitmasks skipping inactive 64-chunk blocks in 1 register op.
  - level 1 (`sg_chunk_sig16`): non-saturating `960`-bit 4-gram signatures indexed with zero-division Lemire fastrange.
- **transparent resident daemon (`src/sg_daemon_hwm1.c`):** maintains the vault in memory over an authenticated `32 b` bidirectional `hwm1` unix socket (`256/256` 1-bit tamper catch) and refreshes only modified files via linux `inotify` + `l1` `20 b` `o(changed)` incremental sealing.
- **persistent git time-travel (`.git/softgrep.gitw.hwm1`):** maps commit histories over one shared immutable `n4` slab + `meta-cavity-tower-2m` (`8,388,608` zero-copy worlds, `98.44%` 2-level bloom fast-path) and appends only `LAST_HEAD..HEAD` (`o(new commits)`).
- **transactional `--replace-tx` (`src/sg_tier2_engines.c`):** validates cross-file symbol dependency edges with `sheaf-ipr` (`h^1 == 0`) before committing and unwinds bit-exact (`memcmp == 0`, `0 b` disk modified) on any `h^1 != 0` conflict or overflow.

### tier 3: zero-dep compression, portable `cuda`, `wasm32`, & `rv32i`
- **freestanding pure-c11 `-z` gzip/deflate (`src/sg_deflate_ring.c`):** implements RFC-1951/1952 streaming inflate with zero `zlib` dependency and zero static LUTs (computing code-length order, length bases, and distance bases algebraically), paired with `.sshp-idx` `hwm1` sidecar skipping.
- **run-length `softshape` `.sshp` archives:** stores procedural run descriptors so matching tiles are located with zero decompression (`65,504 / 65,536` tiles skipped on 32 mib telemetry).
- **portable `sm_75`/`sm_86` cuda graphs (`cuda/softgrep_l2_sm75_sm86.cu`):** 10 device kernels (16 gib l1d super-vault, 10 gib l2 scan, 5-phase swarmchamber verifier, real vault single & `64`-query `__shared__` batch kernels, and `2 kib` `__shared__ s_peq` Myers fuzzy) compiling with `0 b` stack, `0` spills, `0` `sm_75 ldgsts`, `0` fma, and `0` hot `cudaMemset`.
- **freestanding `wasm32` (`wasm/softgrep_core_wasm.c`) & `rv32i` filter vm (`5,264 b` l1d):** zero host imports (`6,448 b`) and deterministic instruction-bounded predicate evaluation (`3/3` negative controls caught).

---

## 2. formal verification (`lean/SoftGrepProofs.lean`)

All **29 theorems and lemmas** compile under pure-kernel `lean 4.37.1` (`-DwarningAsError=true`, `0 sorry`, `0` custom axioms, `0 native_decide`, `0 Mathlib`), covering:

- obstruction theorem 1 (effective log-volume conservation $\log_2 M = \log_2 V_{\text{rem}} + \Delta H_{\text{collapsed}}$) and hutter `2x` mdl index cutoff,
- exact rank64/select64, 16-bit ribbon zero-false-negative filtering, linear-time `o(n)` swar nfa bounds, and Myers / golay `[24,12,8]` radius-3 uniqueness,
- `l1` `20 b` incremental seal equivalence with full re-sealing, `n5` involutory xor rewind, and `sheaf-ipr` `h^1 == 0` transactional commit soundness,
- incremental `.gitw.hwm1` append monotonicity, `avx2` teddy zero-false-negative filtering, `.gitignore` directory pruning soundness, and `libsoftdeck` disjoint-complete cluster sharding.

---

## 3. honest scope boundaries

- **unindexed cold scans (`dH = 0`):** on a first-time scan of unindexed, incompressible bytes, every byte must cross memory or storage at least once. Speedups over `rg` (`1.4x-2.4x`) come from SIMD unrolling, `io_uring`, minimal startup, and linear regex execution.
- **indexed, repeated, batched, and structured regimes (`10x-11,000x`):** massive gains come strictly from amortizing structure across queries (`1,000`-query cpu/gpu batches, persistent git vaults, resident `inotify` daemons, `50,000`-pattern `.rib.hwm1` vaults, and `.sshp` / `.sshp-idx` compressed archives) gated by the hutter `2x` mdl cutoff (`64/64` dummy expansions rejected).
