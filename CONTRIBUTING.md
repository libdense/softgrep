# contributing to softgrep

**aquarius lab, merlin numa**

Thank you for your interest in contributing to `softgrep`. This codebase enforces deterministic, cache-resident, zero-dependency, and formally verified engineering standards across c11, cuda, webassembly, python, and lean 4.37.1.

## engineering standards

1. **strict compiler & sanitizer cleanliness:** all c11 code must compile cleanly under both `gcc` and `clang` with `-std=c11 -O3 -ffp-contract=off -Wall -Wextra -Werror` and pass `-fsanitize=address,undefined` across all 11 adversarial bug-review classes.
2. **cache-resident, zero-lut, allocation-free hot loops:**
   - no `malloc`/`calloc`/`free`/`fopen`/`cudaMalloc` inside hot search loops (`0 b` hot disk writes via `/proc/self/io`).
   - keep l1d-resident state structures strictly `<= 16,384 b` (`_Static_assert` locked).
   - zero static hot lookup tables (`>= 16` elements) under `softspace oracle v6 --strict-zero-lut` (`10000 bp`, `0` violations, `0` bottlenecks).
   - guard openmp pragmas with `#ifdef _OPENMP` and avoid busy-spin waits.
3. **zero cuda stack frames & turing portability:** every cuda kernel must compile with `--fmad=false`, report `0 bytes stack frame, 0 bytes spill stores, 0 bytes spill loads` via `nvcc -Xptxas -v`, and emit `0` `LDGSTS` instructions on `sm_75`.
4. **formal verification (`lean/SoftGrepProofs.lean`):**
   - changes affecting bijective sharding, incremental sealing, `n5` xor rewind, fuzzy/golay snapping, teddy filtering, or `.gitignore` pruning must keep all lean 4.37.1 proofs passing with `lean -DwarningAsError=true`.
   - `0 sorry`, `0` custom axioms, and `0 native_decide` are strictly required.
5. **reproducible benchmarks:** all speedups must originate from live compiled runs with exact match parity against `/usr/bin/rg`, `rg -z`, or `git log -S`.

## running verification locally

```sh
./scripts/build.sh --all --verify
```
