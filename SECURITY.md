# security & integrity policy

**aquarius lab, merlin numa**

## cryptographic & integrity scope

`softgrep` is a **high-throughput search, indexing, structural analysis, and transactional refactoring engine**, **not** a general-purpose cryptographic library.

- The `hwm1` vault, daemon unix-socket (`32 b` bus), git-world (`.gitw.hwm1`), sidecar (`.sshp-idx`), and shard checkpoint (`108 b`) frames use keyed ARX `MAC32` integrity tags designed for fast **fail-closed corruption and tamper detection** (`256/256` and `128/128` 1-bit tamper catch) plus strict file-size and offset bounds checking.
- For untrusted network links, rely on SSH transport (used by `--cluster`) or wrap daemon sockets inside standard TLS / AEAD tunnels.
- The `c5 t4` `w^x` regex micro-jit strictly transitions pages from `PROT_READ | PROT_WRITE` to `PROT_READ | PROT_EXEC` (never simultaneous write+execute) and immediately falls back to the linear-time swar nfa on unsupported syntax or non-`x86_64` platforms.
- The `--filter-rv32` predicate vm runs in a freestanding `5,264 b` instruction-bounded sandbox with zero host syscalls.

## reporting issues

If you discover:
- an out-of-bounds memory access, integer overflow, or crash on malformed inputs (including crafted `.gz`, `.sshp`, `.softgrep.hwm1`, `.rib.hwm1`, or `.gitw.hwm1` files),
- a bypass of fail-closed `hwm1` header/MAC validation or `sheaf-ipr` rollback guarantees, or
- an unsound assumption in any lean 4.37.1 proof,

please contact the **aquarius lab, merlin numa** maintainers with a minimal reproducing input or command.
