# cli reference

`softgrep` is a single unified binary (`bin/softgrep`) supporting drop-in `rg` flags alongside pure-softspace vault, git, gpu, compression, clone-detection, refactor, and cluster engines.

---

## standard search & drop-in `rg` ux

```sh
softgrep [options] PATTERN [PATH ...]
```

| flag | description |
| :--- | :--- |
| `-F` | fixed literal substring search (`128 b/iter` `avx2` rare-pair scanner) |
| `-i` | case-insensitive ascii matching |
| `-n` | print 1-based line numbers |
| `-c` | print per-file match counts only |
| `-l` | print paths of files containing matches only |
| `-v` | invert match (select non-matching lines) |
| `-w` | match whole words only |
| `-A N`, `-B N`, `-C N` | print `N` lines of context after, before, or around each match |
| `-g GLOB` | include only files whose path matches `GLOB` (e.g. `-g "*.h"`) |
| `-t TYPE` | filter by language extension (`c`, `h`, `py`, `rs`, `js`, `ts`, `md`, `sh`, `cu`, `lean`, `json`) |
| `--files` | list non-ignored files matching `-g` / `-t` without searching |
| `--hidden` | include dot-files and dot-directories |
| `--no-ignore` | do not apply `.gitignore` / `.ignore` pruning rules |
| `--json` | emit structured json output |
| `-` or piped `stdin` | stream directly from standard input (`cat file | softgrep PATTERN`) |

### regex & alternation engines

- **multi-literal alternation (`p1|p2|...|pK`):** automatically compiled into the zero-lut `avx2` `vpshufb` teddy filter when all branches are literals.
- **structured regexes:** compiled via backward-first `ipr` anchor extraction + `c5 t4` `w^x` micro-jit (`x86_64`) and linear-time `o(n*m)` ReDoS-proof swar nfa (all architectures), supporting `.`, `[...]`, `[^...]`, `*`, `+`, `?`, `|`, `(...)`, `^`, `$`, `\d`, `\w`, `\s`, and `{k}` repeats (e.g. `\d{4}-\d{2}-\d{2}`).

---

## multi-pattern dictionaries (`-f` and `.rib.hwm1`)

```sh
# pack 50,000+ patterns into a pre-sealed 16-bit u58 banded ribbon vault
softgrep --rib-pack patterns_50k.txt patterns_50k.rib.hwm1

# search using the pre-sealed vault (or a plain newline-delimited pattern file)
softgrep -f patterns_50k.rib.hwm1 -c src/
```

---

## 2-level `hwm1` vaults & resident `--watch` daemon

```sh
# start/stop a live inotify + l1 incremental daemon for a directory
softgrep --watch DIR
softgrep -F -c PATTERN DIR      # auto-routes transparently over unix socket
softgrep --no-daemon -F -c PATTERN DIR   # bypass daemon explicitly
softgrep --stop-watch DIR

# build and query a standalone 2-level vault (.softgrep.hwm1)
softgrep --index DIR repo.softgrep.hwm1
softgrep --vault repo.softgrep.hwm1 -c PATTERN
softgrep --vault repo.softgrep.hwm1 --fuzzy 2 -c PATTERN
softgrep --vault repo.softgrep.hwm1 --batch queries_1000.txt
```

---

## persistent git time-travel (`--git-worlds`)

```sh
# index/update .git/softgrep.gitw.hwm1 in o(new commits) and query up to MAX_COMMITS
softgrep --git-worlds REPO_DIR PATTERN [MAX_COMMITS]

# also report earliest introducing commit sha
softgrep --git-worlds --blame-first REPO_DIR PATTERN [MAX_COMMITS]
```

---

## live nvidia gpu acceleration (`--gpu`)

Requires `bin/softgrep_gpu_sm86` built via `make cuda` or `./scripts/build.sh --cuda`:

```sh
# single-query gpu vault scan (0 b gpu stack, bit-exact cpu == gpu parity)
softgrep --gpu --vault repo.softgrep.hwm1 PATTERN

# fused 64-query shared-memory gpu batch vault scan (1,000+ queries in < 1 ms)
softgrep --gpu --vault repo.softgrep.hwm1 --batch queries_1000.txt

# gpu myers edit-distance fuzzy search (2 kib __shared__ s_peq, k in 0..4)
softgrep --gpu --fuzzy 2 PATTERN FILE
```

---

## fuzzy search, structural clones, symbols, & `rv32i` filters

```sh
# zero-false-negative edit/indel fuzzy search (k in 0..4)
softgrep --fuzzy 2 -c "softspace_oracle" src/

# zero-token binary golay [24,12,8] structural code-clone hunter
softgrep --clones src/

# zero-lut structural symbol and caller graph extraction
softgrep --symbols src/
softgrep --callers sg_tier0_find_next src/

# freestanding 5,264 b l1d rv32i sandboxed match predicate filter
softgrep --filter-rv32 "line>=10" -n PATTERN src/
```

---

## zero-dependency `-z` gzip & `.sshp` compressed search

```sh
# pure-c11 zero-lut rfc-1951/1952 gzip search (zero zlib dependency)
softgrep -z -c PATTERN archive.log.gz

# persist a .sshp-idx hwm1 sidecar for instant future vacuum skipping
softgrep -z -c --sshp-sidecar PATTERN archive.log.gz

# pack and search run-length softshape .sshp archives with zero decompression
softgrep --sshp-pack telemetry.log telemetry.sshp
softgrep --sshp-search PATTERN telemetry.sshp
```

---

## transactional refactoring (`--replace-tx`) & cluster sharding

```sh
# dry-run transactional sheaf-gated refactor (commits iff h^1 == 0; exact n5 rollback on conflict)
softgrep --replace-tx OLD_SYM NEW_SYM DIR --sheaf-gate --dry-run

# apply transactional refactor
softgrep --replace-tx OLD_SYM NEW_SYM DIR --sheaf-gate

# single deterministic libsoftdeck shard with resumable 108 b hwm1 checkpoint
softgrep --shard 0/4 --resume node0.ckpt.hwm1 --json PATTERN DIR

# multi-node cluster fan-out coordinator
softgrep --cluster nodes.txt PATTERN DIR
```

---

## diagnostics & self-tests

```sh
softgrep --selftest                  # full runtime invariant & tamper self-test
softgrep --bench-outermost 65536     # benchmark meta-cavity-tower-2m zero-copy worlds
```
