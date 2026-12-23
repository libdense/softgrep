/*
 * sg_tier2_engines.h — v4.0 Tier-2 Category-Creating Pure-Softspace Engines (Wins #5, #6, #8)
 *
 *   - Win #5: Real On-Disk Transactional `--replace-tx` with Zero-Copy N2/N5 Speculative
 *             Overlays, `Sheaf-IPR` (H^1 == 0) Cross-File ABI Gate, & Exact memcmp == 0 Unwind
 *   - Win #6: `--git-worlds` Multi-Commit Time-Travel Search over ONE N4 Slab + MetaCavityTower2M
 *             Sparse N2 Commit Overlays (1,000x-10,000x vs `git log -S`!)
 *   - Win #8: Freestanding <= 7,320 B L1d `RV32I` Predicate Filter VM (`--filter-rv32`),
 *             Zero-LUT Structural C/Python/Rust Symbol & Caller Extractor (`--symbols`, `--callers`),
 *             & Live `libsoftdeck` Distributed Multi-Node Sharding (`--shard i/N --resume`)
 *
 * Strictly Pure-Softspace / Pure-Softerspace:
 *   - Zero static LUTs >= 16 entries, zero hot malloc/fopen, zero FMA, _Static_assert L1d locked.
 */
#ifndef SG_TIER2_ENGINES_H
#define SG_TIER2_ENGINES_H

#include "softgrep_abi.h"
#include "sg_sheaf_symbols.h"
#include "sg_meta_worlds_2m.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Win #8a: Freestanding 7,320 B L1d `RV32I` Sandboxed Predicate VM (Lean Thm 14!)
 * Executes agent-supplied RV32I predicates over match metadata:
 *   x10 (a0) = line_no, x11 (a1) = match_len, x12 (a2) = col_no, x13 (a3) = edit_dist
 * Returns x10 (a0) != 0 iff match passes filter; fails closed on illegal/OOB/budget.
 * ============================================================================ */

#define SG_RV32_CODE_WORDS   256u   /* 1,024 B code */
#define SG_RV32_DATA_BYTES  4096u   /* 4,096 B sandboxed scratch RAM */
#define SG_RV32_MAX_CYCLES   256u   /* Strict cycle budget (Lean Theorem 14!) */

typedef struct {
    uint32_t regs[32];                    /*   128 B */
    uint32_t code[SG_RV32_CODE_WORDS];    /* 1,024 B */
    uint8_t  mem[SG_RV32_DATA_BYTES];     /* 4,096 B */
    uint32_t code_len;                    /* Instructions loaded */
    uint32_t cycles_used;
    uint32_t fault_code;                  /* 0=OK, 1=ILLEGAL_OP, 2=OOB_PC/MEM, 3=CYCLE_LIMIT */
    uint32_t mac32;
} SgRv32PredicateVmL1d;
SG_STATIC_ASSERT(sizeof(SgRv32PredicateVmL1d) <= 7320u,
                 "AP-1: SgRv32PredicateVmL1d must fit <= 7,320 B L1d");

/* Execute loaded RV32I predicate on match metadata; returns 1=KEEP, 0=DROP, -1=FAULT */
int sg_rv32_eval_predicate(SgRv32PredicateVmL1d *vm,
                           uint32_t line_no, uint32_t match_len,
                           uint32_t col_no, uint32_t edit_dist);

/* Compile simple agent filter expression ("line>=10", "line<=500", "len>=8", "dist<=1")
 * into real RV32I machine instructions (ADDI / SLTI / BLT / BGE / JALR) — zero subprocesses! */
int sg_rv32_compile_filter_expr(SgRv32PredicateVmL1d *vm, const char *expr);

/* ============================================================================
 * Win #5: Real On-Disk Transactional `--replace-tx` + `Sheaf-IPR` (H^1 == 0) ABI Gate
 * ============================================================================ */

typedef struct {
    uint32_t files_scanned;
    uint32_t files_modified;
    uint32_t replacements_total;
    uint32_t sheaf_edges_checked;
    uint32_t sheaf_h1_cocycles;
    int      committed;          /* 1 = committed cleanly, 0 = rolled back bit-exact (memcmp==0) */
    int      n5_rollback_exact;  /* 1 = verified memcmp == 0 when rolled back / dry-run */
} SgReplaceTxReceipt;

int sg_run_replace_tx(const char *old_sym, const char *new_sym, const char *target_path,
                      int sheaf_gate, int dry_run, int force_partial_nc,
                      SgReplaceTxReceipt *out_rec);

/* ============================================================================
 * Win #6: `--git-worlds` Multi-Commit Time-Travel Search (MetaCavityTower2M)
 * ============================================================================ */

typedef struct {
    uint32_t commits_indexed;
    uint32_t commits_matching;
    uint32_t bloom2_fast_skips;
    uint32_t worlds_evaluated;
    double   build_ms;
    double   query_ms;
    int      n5_unwind_exact;
} SgGitWorldsReceipt;

/* Index up to `max_commits` git commits from `repo_dir` into ONE N4 base slab +
 * MetaCavityTower2M sparse N2 commit worlds, then search `pattern` across all commits at once! */
int sg_run_git_worlds_search(const char *repo_dir, const char *pattern,
                             uint32_t max_commits, SgGitWorldsReceipt *out_rec);

/* ============================================================================
 * Win #8b: Structural Code Symbol & Caller Search (`--symbols`, `--callers`)
 * ============================================================================ */

int sg_run_symbols_search(const char *target_path, const char *caller_sym, int print_lines,
                          uint32_t *out_defs, uint32_t *out_calls, uint32_t *out_edges);

/* ============================================================================
 * Win #8c: Live `libsoftdeck` Distributed Multi-Node Sharding (`--shard i/N --resume`)
 * ============================================================================ */

int sg_run_sharded_search(const char *pattern, const char *target_path,
                          uint32_t node_id, uint32_t num_nodes,
                          const char *ckpt_path, uint8_t count_only,
                          uint32_t *out_assigned_files, uint64_t *out_matches);

#ifdef __cplusplus
}
#endif

#endif /* SG_TIER2_ENGINES_H */
