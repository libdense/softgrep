# getting started with softgrep

`softgrep` builds from zero-dependency c11 on linux (`x86_64` with `avx2`/`bmi2`, or `aarch64` / portable c11) with optional `cuda` (`sm_75`/`sm_86`), `wasm32`, and `lean 4.37.1` targets.

---

## prerequisites

- **required (core cpu engine):** `gcc` or `clang`, `make`, and `pthread` (standard linux toolchain).
- **optional (gpu acceleration):** `nvcc` targeting `sm_75` (turing) or `sm_86` (ampere).
- **optional (webassembly parity):** `clang --target=wasm32` and `node`.
- **optional (formal proofs):** `lean 4.37.1`.
- **optional (mcp bridge & verification):** `python3` (standard library only, zero pip packages required).

---

## build from source

Use the portable build script to detect your architecture and compile the core binaries:

```sh
git clone https://github.com/libdense/softgrep.git
cd softgrep
./scripts/build.sh --cpu
```

To build every target whose toolchain is installed on your machine (gcc, clang, asan/ubsan, cuda, wasm32, and lean 4.37.1):

```sh
./scripts/build.sh --all
```

Or invoke `make` directly:

```sh
make cpu        # bin/softgrep + bin/softgrep_daemon
make cuda       # bin/softgrep_gpu_sm86 + bin/softgrep_gpu_sm75.cubin
make wasm       # bin/softgrep_core.wasm + node parity test
make lean       # 29 pure-kernel lean 4.37.1 theorems
make verify     # full 14-gate clean-room verification suite
```

---

## install and uninstall

Install `softgrep`, `softgrep_daemon`, and the `softgrep-mcp` launcher into `~/.local/bin` (or pass `--prefix /usr/local`):

```sh
./scripts/install.sh
```

Include the optional nvidia gpu helper when `nvcc` is available:

```sh
./scripts/install.sh --with-gpu
```

Preview actions without changing any files:

```sh
./scripts/install.sh --dry-run
```

If `~/.local/bin` is not yet in your `PATH`, add it to `~/.bashrc` or `~/.zshrc`:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

Uninstall cleanly (stops running `softgrep_daemon` watch processes, removes installed binaries and launchers, and leaves your repositories and vault files untouched):

```sh
./scripts/uninstall.sh
```

Both `make install PREFIX=/custom/path` and `make uninstall PREFIX=/custom/path` wrap these scripts.

---

## first 60 seconds

1. **run a drop-in search (honoring `.gitignore` automatically):**

```sh
softgrep -n "sg_tier0" src/
```

2. **start a resident watch daemon for instant repeated queries:**

```sh
softgrep --watch .
softgrep -F -c "sg_tier0" .   # auto-routes over authenticated hwm1 unix socket
softgrep --stop-watch .
```

3. **search git commit history with an incremental `.git/softgrep.gitw.hwm1` vault:**

```sh
softgrep --git-worlds --blame-first . "HWM1_DAAT" 256
```

4. **find structural code clones (including renamed variables and 1-edit near-clones) at zero tokens:**

```sh
softgrep --clones src/
```

5. **verify your local build end-to-end:**

```sh
softgrep --selftest
```
