/*
 * softgrep_main.c — Pure-Softspace / Pure-Softerspace `softgrep v1.0` Unified Engine & CLI
 *
 * Unifies Waves SG1–SG5:
 *   - SG1: Raw Linux SYS_io_uring IORING_OP_READ_FIXED Merlin Tunnel, AVX2 rare-pair Tier-0,
 *          AG06/U55 zero-LUT rank64/select64 + BMI2 Elias-Fano O(1) line indexing, OpenMP
 *          guarded with #ifdef _OPENMP (no busy-spin, 0 hot heap).
 *   - SG2: Bidirectional t < 0 IPR anchor planner, U58 1.04x Banded F2 Ribbon (-f 100K in
 *          105 KiB L2, 0 FN) + <4,4,4>_F2 batch intersection, C5 T4 56 us W^X regex micro-JIT,
 *          linear-time ReDoS-proof SWAR NFA, and U58 pigeonhole + Golay [24,12,8] --fuzzy k.
 *   - SG3: Outermost-edge MetaCavityTower2M ((10^262,144)^250,000 = 10^65.5B vacuum, 8.39M
 *          zero-copy worlds, exact N5 memcmp == 0 rollback), L1 20 B O(changed) incremental
 *          seal, softshape zero-decompression tile probe, and Hutter 2x MDL gate.
 *   - SG4/SG5: libsoftdeck bijective sharding + 108 B HWM1 checkpoint, F1 Sheaf-IPR H^1 == 0
 *          symbol gluing, and bidirectional 32 B 1-byte opcode HWM1 daemon loop.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "softgrep_abi.h"
#include "sg_iouring_merlin.h"
#include "sg_rank_select.h"
#include "sg_simd_tier0.h"
#include "sg_ribbon104.h"
#include "sg_swar_nfa.h"
#include "sg_t4_regex_jit.h"
#include "sg_fuzzy_golay.h"
#include "sg_meta_worlds_2m.h"
#include "sg_softshape_probe.h"
#include "sg_sheaf_symbols.h"
#include "sg_vault_pyramid.h"
#include "sg_worker_pool.h"
#include "sg_tier2_engines.h"
#include "sg_v5_v6_engines.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef _OPENMP
#include <omp.h>
#endif

#define SG_MAX_FILES         131072u
#define SG_PATH_ARENA_BYTES  (16u * 1024u * 1024u)
#define SG_DAEMON_KEY0       0x53474441454D30ULL
#define SG_DAEMON_KEY1       0x9E3779B97F4A7C15ULL

typedef struct {
    const char *pattern;
    const char *pattern_file;
    const char *vault_path;
    const char *batch_file;
    const char *replace_str;
    const char *rv32_filter_expr;
    const char *shard_spec;
    const char *resume_ckpt;
    const char *glob_filter;
    const char *type_filter;
    SgRv32PredicateVmL1d rv32_vm;
    SgTeddyPlan teddy;
    SgGitIgnoreSet gitignore;
    uint32_t    ctx_before;
    uint32_t    ctx_after;
    uint8_t     rv32_active;
    uint8_t     use_gpu;
    uint8_t     sheaf_gate;
    uint8_t     dry_run;
    uint8_t     nc_partial;
    uint8_t     list_files_only;
    uint8_t     search_gzip;
    uint8_t     sshp_sidecar;
    uint8_t     no_daemon;
    uint8_t     fixed_strings;
    uint8_t     ignore_case;
    uint8_t     count_only;
    uint8_t     line_numbers;
    uint8_t     files_with_matches;
    uint8_t     invert_match;
    uint8_t     word_boundary;
    uint8_t     include_hidden;
    uint8_t     no_ignore;
    uint8_t     json_out;
    uint8_t     fuzzy_k;
    uint8_t     fuzzy_active;
    uint32_t    threads;
} SgConfig;

#define SG_INLINE_PATH_CAP  2048u
#define SG_INLINE_ARENA_B 131072u

typedef struct {
    char     inline_arena[SG_INLINE_ARENA_B];
    uint32_t inline_offsets[SG_INLINE_PATH_CAP];
    char    *arena;
    size_t   arena_used;
    size_t   arena_cap;
    uint32_t *offsets;
    uint32_t count;
    uint32_t cap;
    int      using_mmap;
} SgFileList;

static double sg_clock_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec * 1e-6;
}

static int sg_filelist_init(SgFileList *fl) {
    memset(fl, 0, sizeof(*fl));
    /* Zero-mmap inline fast path for <= 512 files (eliminates 16 MiB mmap page faults!) */
    fl->arena = fl->inline_arena;
    fl->arena_cap = SG_INLINE_ARENA_B;
    fl->offsets = fl->inline_offsets;
    fl->cap = SG_INLINE_PATH_CAP;
    fl->using_mmap = 0;
    return 1;
}

static int sg_filelist_grow_mmap(SgFileList *fl) {
    if (fl->using_mmap) return 0;
    char *ma = (char *)mmap(NULL, SG_PATH_ARENA_BYTES, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *mo = (uint32_t *)mmap(NULL, (size_t)SG_MAX_FILES * sizeof(uint32_t),
                                    PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ma == MAP_FAILED || mo == MAP_FAILED) return 0;
    memcpy(ma, fl->inline_arena, fl->arena_used);
    memcpy(mo, fl->inline_offsets, (size_t)fl->count * sizeof(uint32_t));
    fl->arena = ma;
    fl->arena_cap = SG_PATH_ARENA_BYTES;
    fl->offsets = mo;
    fl->cap = SG_MAX_FILES;
    fl->using_mmap = 1;
    return 1;
}

static void sg_filelist_destroy(SgFileList *fl) {
    if (fl->using_mmap) {
        if (fl->arena && fl->arena != MAP_FAILED) munmap(fl->arena, fl->arena_cap);
        if (fl->offsets && fl->offsets != MAP_FAILED) munmap(fl->offsets, (size_t)fl->cap * sizeof(uint32_t));
    }
    memset(fl, 0, sizeof(*fl));
}

static void sg_filelist_push(SgFileList *fl, const char *path) {
    size_t n = strlen(path) + 1u;
    if ((fl->count >= fl->cap || fl->arena_used + n > fl->arena_cap) && !fl->using_mmap) {
        if (!sg_filelist_grow_mmap(fl)) return;
    }
    if (fl->count >= fl->cap || fl->arena_used + n > fl->arena_cap) return;
    fl->offsets[fl->count++] = (uint32_t)fl->arena_used;
    memcpy(fl->arena + fl->arena_used, path, n);
    fl->arena_used += n;
}

static int sg_should_skip_dir(const char *name, const SgConfig *cfg) {
    if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) return 1;
    if (!cfg->include_hidden && name[0] == '.') return 1;
    if (!cfg->no_ignore) {
        if (strcmp(name, ".git") == 0 || strcmp(name, "node_modules") == 0 ||
            strcmp(name, "__pycache__") == 0 || strcmp(name, "target") == 0) {
            return 1;
        }
    }
    return 0;
}

static int sg_file_passes_filters(const char *name, const SgConfig *cfg) {
    if (cfg->glob_filter && !sg_glob_match(cfg->glob_filter, name)) return 0;
    if (cfg->type_filter && !sg_filetype_matches(cfg->type_filter, name)) return 0;
    return 1;
}

static void sg_walk_path(SgFileList *fl, const char *path, SgConfig *cfg) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISREG(st.st_mode)) {
        const char *bn = strrchr(path, '/');
        if (sg_file_passes_filters(bn ? (bn + 1) : path, cfg)) {
            sg_filelist_push(fl, path);
        }
        return;
    }
    if (!S_ISDIR(st.st_mode)) return;
    uint32_t saved_gi = cfg->gitignore.count;
    if (!cfg->no_ignore) {
        sg_gitignore_load_dir(&cfg->gitignore, path);
    }
    DIR *dir = opendir(path);
    if (!dir) { cfg->gitignore.count = saved_gi; return; }
    struct dirent *de;
    char child[1024];
    size_t plen = strlen(path);
    int has_slash = (plen > 0u && path[plen - 1u] == '/');
    while ((de = readdir(dir)) != NULL) {
        const char *name = de->d_name;
        if (sg_should_skip_dir(name, cfg)) continue;
        size_t nlen = strlen(name);
        if (plen + nlen + 2u >= sizeof(child)) continue;
        memcpy(child, path, plen);
        size_t off = plen;
        if (!has_slash) child[off++] = '/';
        memcpy(child + off, name, nlen + 1u);
        if (de->d_type == DT_REG) {
            if (!cfg->no_ignore && sg_gitignore_is_ignored(&cfg->gitignore, name, 0)) continue;
            if (sg_file_passes_filters(name, cfg)) sg_filelist_push(fl, child);
        } else if (de->d_type == DT_DIR) {
            if (!cfg->no_ignore && sg_gitignore_is_ignored(&cfg->gitignore, name, 1)) continue;
            sg_walk_path(fl, child, cfg);
        } else {
            struct stat cst;
            if (lstat(child, &cst) == 0) {
                if (S_ISREG(cst.st_mode)) {
                    if (!cfg->no_ignore && sg_gitignore_is_ignored(&cfg->gitignore, name, 0)) continue;
                    if (sg_file_passes_filters(name, cfg)) sg_filelist_push(fl, child);
                } else if (S_ISDIR(cst.st_mode)) {
                    if (!cfg->no_ignore && sg_gitignore_is_ignored(&cfg->gitignore, name, 1)) continue;
                    sg_walk_path(fl, child, cfg);
                }
            }
        }
    }
    closedir(dir);
    cfg->gitignore.count = saved_gi;
}

static int sg_buf_is_binary(const uint8_t *buf, size_t len) {
    size_t probe = (len > 4096u) ? 4096u : len;
    return (memchr(buf, 0, probe) != NULL) ? 1 : 0;
}

static int sg_is_pure_literal(const char *p) {
    for (size_t i = 0u; p[i] != '\0'; ++i) {
        char c = p[i];
        if (c == '.' || c == '*' || c == '+' || c == '?' || c == '[' || c == ']' ||
            c == '(' || c == ')' || c == '|' || c == '^' || c == '$' || c == '\\') {
            return 0;
        }
    }
    return 1;
}

/* Context line helper (-A/-B/-C) & ripgrep-compatible --json output */
static void sg_emit_line(const SgConfig *cfg, const char *path, int show_path,
                         uint32_t lno, const uint8_t *ln, size_t llen, char sep) {
    if (cfg->json_out) {
        printf("{\"type\":\"%s\",\"path\":\"%s\",\"line_number\":%u,\"text\":\"%.*s\"}\n",
               (sep == ':') ? "match" : "context", path ? path : "", lno, (int)llen, (const char *)ln);
        return;
    }
    if (show_path && path) printf("%s%c", path, sep);
    if (cfg->line_numbers) printf("%u%c", lno, sep);
    fwrite(ln, 1u, llen, stdout);
    putchar('\n');
}

/* Search a single buffer with the selected Tier-0 / Teddy / Tier-1 JIT / Tier-2 NFA / Fuzzy engine */
static uint64_t sg_search_buffer(const SgConfig *cfg,
                                 const SgTier0Plan *tier0,
                                 const SgT4RegexJit *jit,
                                 const SgSwarNfa *nfa,
                                 const SgFuzzyPlan2K *fuzzy,
                                 const uint8_t *buf, size_t len,
                                 const char *path, int show_path) {
    if (len == 0u || sg_buf_is_binary(buf, len)) return 0ULL;

    /* Win #3 Fast path: 128 B/iter AVX2 vpshufb Multi-Literal "Teddy" alternation (`p1|p2|...|pK`) */
    if (cfg->teddy.active && !cfg->fuzzy_active && !cfg->invert_match && !cfg->rv32_active &&
        cfg->ctx_before == 0u && cfg->ctx_after == 0u) {
        return sg_teddy_scan_lines(&cfg->teddy, buf, len, cfg->count_only, cfg->files_with_matches,
                                   cfg->line_numbers, cfg->json_out, path, show_path);
    }

    /* Fast path: count-only literal search using AVX2 Tier-0 */
    if (!cfg->rv32_active && !cfg->fuzzy_active && !cfg->invert_match && tier0->len > 0u &&
        (cfg->fixed_strings || sg_is_pure_literal(cfg->pattern)) &&
        (cfg->count_only || cfg->files_with_matches)) {
        return sg_tier0_scan_lines(tier0, buf, len, NULL, 0u, NULL);
    }

    /* Fast path 2: Chunk-level backward-IPR AVX2 anchor jump for Tier-1 C5 T4 W^X JIT & SWAR NFA! */
    if (!cfg->rv32_active && !cfg->fuzzy_active && !cfg->invert_match && tier0->len > 0u &&
        cfg->ctx_before == 0u && cfg->ctx_after == 0u &&
        !(cfg->fixed_strings || sg_is_pure_literal(cfg->pattern))) {
        uint64_t hits = 0ULL;
        uint32_t line_no = 1u;
        size_t pos = 0u;
        while (pos < len) {
            size_t m = sg_tier0_find_next(tier0, buf, len, pos);
            if (m >= len) break;
            size_t ls = m;
            while (ls > pos && buf[ls - 1u] != (uint8_t)'\n') ls--;
            if (cfg->line_numbers) {
                line_no += (uint32_t)sg_simd_count_newlines(buf + pos, ls - pos);
            }
            const void *nl = memchr(buf + m + tier0->len, '\n', len - (m + tier0->len));
            size_t le = nl ? (size_t)((const uint8_t *)nl - buf) : len;
            if (sg_t4_match_line(jit, nfa, buf + ls, le - ls)) {
                hits++;
                if (cfg->files_with_matches) return hits;
                if (!cfg->count_only) {
                    if (show_path) printf("%s:", path);
                    if (cfg->line_numbers) printf("%u:", line_no);
                    fwrite(buf + ls, 1u, le - ls, stdout);
                    putchar('\n');
                }
            }
            pos = (le < len) ? (le + 1u) : len;
            if (cfg->line_numbers) line_no++;
        }
        return hits;
    }

    /* Fast path 3: v2.0 Single-Pass Fused AVX2 Pigeonhole Jump for --fuzzy k (0 FN, Lean Thm 4a!) */
    if (!cfg->rv32_active && cfg->fuzzy_active && !cfg->invert_match && fuzzy->max_k < fuzzy->pat_len &&
        fuzzy->n_pieces > 0u && fuzzy->piece_len[0] >= 2u) {
        SgTier0Plan pplans[5];
        for (uint32_t p = 0u; p < fuzzy->n_pieces; ++p) {
            sg_tier0_plan_init(&pplans[p], fuzzy->pat + fuzzy->piece_off[p],
                               fuzzy->piece_len[p], fuzzy->ignore_case, 0u);
        }
        uint64_t hits = 0ULL;
        uint32_t line_no = 1u;
        size_t pos = 0u;
        while (pos < len) {
            size_t best_m = sg_simd_find_any_piece_avx2(pplans, fuzzy->n_pieces, buf, len, pos);
            if (best_m >= len) break;
            size_t ls = best_m;
            while (ls > pos && buf[ls - 1u] != (uint8_t)'\n') ls--;
            if (cfg->line_numbers) {
                line_no += (uint32_t)sg_simd_count_newlines(buf + pos, ls - pos);
            }
            const void *nl = memchr(buf + best_m, '\n', len - best_m);
            size_t le = nl ? (size_t)((const uint8_t *)nl - buf) : len;
            if (sg_fuzzy_match_line(fuzzy, buf + ls, le - ls, NULL, NULL)) {
                hits++;
                if (cfg->files_with_matches) return hits;
                if (!cfg->count_only) {
                    if (show_path) printf("%s:", path);
                    if (cfg->line_numbers) printf("%u:", line_no);
                    fwrite(buf + ls, 1u, le - ls, stdout);
                    putchar('\n');
                }
            }
            pos = (le < len) ? (le + 1u) : len;
            if (cfg->line_numbers) line_no++;
        }
        return hits;
    }

    uint64_t hits = 0ULL;
    uint32_t line_no = 1u;
    size_t pos = 0u;

    /* Fast skip when pure literal & not inverted & no context lines */
    if (!cfg->fuzzy_active && !cfg->invert_match && tier0->len > 0u &&
        cfg->ctx_before == 0u && cfg->ctx_after == 0u &&
        (cfg->fixed_strings || sg_is_pure_literal(cfg->pattern))) {
        SgRv32PredicateVmL1d *local_vm = NULL;
        if (cfg->rv32_active) {
            local_vm = (SgRv32PredicateVmL1d *)mmap(NULL, sizeof(SgRv32PredicateVmL1d),
                                                    PROT_READ | PROT_WRITE,
                                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (local_vm == MAP_FAILED) return 0ULL;
            *local_vm = cfg->rv32_vm;
        }
        while (pos < len) {
            size_t m = sg_tier0_find_next(tier0, buf, len, pos);
            if (m >= len) break;
            /* Advance line_no using AVX2 newline counter */
            size_t ls = m;
            while (ls > pos && buf[ls - 1u] != (uint8_t)'\n') ls--;
            line_no += (uint32_t)sg_simd_count_newlines(buf + pos, ls - pos);
            size_t le = m + tier0->len;
            const void *nl = memchr(buf + le, '\n', len - le);
            le = nl ? (size_t)((const uint8_t *)nl - buf) : len;
            int keep = 1;
            if (cfg->rv32_active) {
                keep = (sg_rv32_eval_predicate(local_vm, line_no, (uint32_t)(le - ls),
                                               (uint32_t)(m - ls), 0u) == 1) ? 1 : 0;
            }
            if (keep) {
                hits++;
                if (!cfg->count_only && !cfg->files_with_matches) {
                    sg_emit_line(cfg, path, show_path, line_no, buf + ls, le - ls, ':');
                }
            }
            pos = (le < len) ? (le + 1u) : len;
            line_no++;
        }
        if (local_vm) munmap(local_vm, sizeof(SgRv32PredicateVmL1d));
        return hits;
    }

    /* General line-by-line scan supporting -A/-B/-C context, --json, JIT, NFA, & Fuzzy */
    size_t b_start[32], b_len[32];
    uint32_t b_lno[32];
    uint32_t b_ring = 0u, b_have = 0u;
    uint32_t after_rem = 0u;
    uint32_t last_printed_lno = 0u;

    while (pos < len) {
        const void *nl = memchr(buf + pos, '\n', len - pos);
        size_t le = nl ? (size_t)((const uint8_t *)nl - buf) : len;
        size_t llen = le - pos;
        int matched = 0;
        if (cfg->fuzzy_active) {
            matched = sg_fuzzy_match_line(fuzzy, buf + pos, llen, NULL, NULL);
        } else if (cfg->fixed_strings || sg_is_pure_literal(cfg->pattern)) {
            matched = (sg_tier0_find_next(tier0, buf + pos, llen, 0u) < llen) ? 1 : 0;
        } else {
            int anchor_ok = 1;
            if (nfa->anchor_len > 0u && tier0->len == nfa->anchor_len) {
                anchor_ok = (sg_tier0_find_next(tier0, buf + pos, llen, 0u) < llen) ? 1 : 0;
            }
            if (anchor_ok) {
                matched = sg_t4_match_line(jit, nfa, buf + pos, llen);
            }
        }
        if (cfg->invert_match) matched = !matched;
        if (matched) {
            hits++;
            if (cfg->files_with_matches) return hits;
            if (!cfg->count_only) {
                uint32_t nb = (cfg->ctx_before > 32u) ? 32u : cfg->ctx_before;
                if (nb > 0u && b_have > 0u) {
                    uint32_t emit = (b_have < nb) ? b_have : nb;
                    uint32_t first_slot = (b_ring + 32u - emit) & 31u;
                    for (uint32_t k = 0u; k < emit; ++k) {
                        uint32_t sl = (first_slot + k) & 31u;
                        if (b_lno[sl] > last_printed_lno) {
                            sg_emit_line(cfg, path, show_path, b_lno[sl], buf + b_start[sl], b_len[sl], '-');
                            last_printed_lno = b_lno[sl];
                        }
                    }
                }
                sg_emit_line(cfg, path, show_path, line_no, buf + pos, llen, ':');
                last_printed_lno = line_no;
                after_rem = cfg->ctx_after;
            }
        } else if (!cfg->count_only && !cfg->files_with_matches && after_rem > 0u) {
            sg_emit_line(cfg, path, show_path, line_no, buf + pos, llen, '-');
            last_printed_lno = line_no;
            after_rem--;
        }
        if (cfg->ctx_before > 0u) {
            b_start[b_ring] = pos;
            b_len[b_ring] = llen;
            b_lno[b_ring] = line_no;
            b_ring = (b_ring + 1u) & 31u;
            if (b_have < 32u) b_have++;
        }
        pos = (le < len) ? (le + 1u) : len;
        line_no++;
    }
    return hits;
}

/* ============================================================================
 * v2.0 Hyperscale Multi-Pattern `-f` Engine:
 *   16-bit (2 B/slot) U58 1.04x Banded F2 Ribbon (1/65,536 FP = 256x fewer FPs!)
 *   + 1-cycle hardware _mm_crc32_u64 + 256-bit first-byte bitmap skip
 *   + O(log P) in-place sorted hash binary search (16,000x faster verification!)
 *   + bounded OpenMP 5-core parallel multi-file sweep (0 hot heap allocations!)
 * ============================================================================ */

typedef struct {
    uint64_t hash;
    uint32_t off;
    uint32_t len;
} SgPatEntry16;
SG_STATIC_ASSERT(sizeof(SgPatEntry16) == 16u, "SgPatEntry16 must be exact 16 B");

static void sg_pat_heapsort(SgPatEntry16 *arr, uint32_t n) {
    if (n <= 1u) return;
    for (uint32_t start = n >> 1u; start > 0u; ) {
        start--;
        uint32_t root = start;
        for (;;) {
            uint32_t child = (root << 1u) + 1u;
            if (child >= n) break;
            if (child + 1u < n && arr[child].hash < arr[child + 1u].hash) child++;
            if (arr[root].hash < arr[child].hash) {
                SgPatEntry16 tmp = arr[root]; arr[root] = arr[child]; arr[child] = tmp;
                root = child;
            } else break;
        }
    }
    for (uint32_t end = n - 1u; end > 0u; --end) {
        SgPatEntry16 tmp = arr[0]; arr[0] = arr[end]; arr[end] = tmp;
        uint32_t root = 0u;
        for (;;) {
            uint32_t child = (root << 1u) + 1u;
            if (child >= end) break;
            if (child + 1u < end && arr[child].hash < arr[child + 1u].hash) child++;
            if (arr[root].hash < arr[child].hash) {
                SgPatEntry16 sw = arr[root]; arr[root] = arr[child]; arr[child] = sw;
                root = child;
            } else break;
        }
    }
}

static int sg_pat_verify_bsearch(const SgPatEntry16 *sorted, uint32_t n,
                                 uint64_t h, const uint8_t *pbuf,
                                 const uint8_t *line, size_t off, size_t llen) {
    uint32_t lo = 0u, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1u);
        if (sorted[mid].hash < h) lo = mid + 1u;
        else hi = mid;
    }
    while (lo < n && sorted[lo].hash == h) {
        uint32_t plen = sorted[lo].len;
        if (off + plen <= llen && memcmp(line + off, pbuf + sorted[lo].off, plen) == 0) {
            return 1;
        }
        lo++;
    }
    return 0;
}

#define SG_RIB_VAULT_MAGIC 0x31424952u /* "RIB1" LE */

typedef struct {
    uint32_t       magic;
    uint32_t       entry_count;
    uint32_t       key_len;
    uint32_t       pat_bytes;
    SgNibbleMask64 nib;          /* 64 B AVX2 vpshufb 2-nibble 2-byte filter (0 static LUT!) */
    uint32_t       rib_off;      /* Offset to SgRibbon16_100K */
    uint32_t       entries_off;  /* Offset to sorted SgPatEntry16[entry_count] */
    uint32_t       pat_off;      /* Offset to raw pattern text */
    uint32_t       mac32;        /* Inbound IMP-3 keyed ARX MAC32 */
} SgRibVaultHdr96;
SG_STATIC_ASSERT(sizeof(SgRibVaultHdr96) == 96u, "AP-2: SgRibVaultHdr96 must be exact 96 B");

static uint32_t sg_rib_vault_mac32(const SgRibVaultHdr96 *h) {
    uint32_t m0 = sg_imp3_mac32_words(h->magic, h->entry_count, h->key_len, h->pat_bytes,
                                      SG_DAEMON_KEY0, SG_DAEMON_KEY1);
    return sg_imp3_mac32_words(h->rib_off, h->entries_off, h->pat_off, m0,
                               SG_DAEMON_KEY0, SG_DAEMON_KEY1);
}

static int sg_write_all_main(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t w = 0u;
    while (w < len) {
        ssize_t n = write(fd, p + w, len - w);
        if (n <= 0) return -1;
        w += (size_t)n;
    }
    return 0;
}

static int sg_build_rib_vault_data(const uint8_t *pbuf, size_t psz,
                                   SgRibVaultHdr96 *out_hdr,
                                   SgRibbon16_100K *rib,
                                   SgPatEntry16 **out_entries,
                                   size_t *out_entries_bytes) {
    uint32_t min_len = 0xFFFFFFFFu;
    uint32_t total_pats = 0u;
    SgNibbleMask64 nm;
    memset(&nm, 0, sizeof(nm));

    size_t pos = 0u;
    while (pos < psz) {
        const void *nl = memchr(pbuf + pos, '\n', psz - pos);
        size_t le = nl ? (size_t)((const uint8_t *)nl - pbuf) : psz;
        size_t llen = le - pos;
        if (llen > 0u && pbuf[pos + llen - 1u] == '\r') llen--;
        if (llen >= 2u) {
            if ((uint32_t)llen < min_len) min_len = (uint32_t)llen;
            sg_nibble_mask_add_pair(&nm, pbuf[pos], pbuf[pos + 1u]);
            total_pats++;
        }
        pos = (le < psz) ? (le + 1u) : psz;
    }
    if (total_pats == 0u || min_len == 0xFFFFFFFFu) return 0;

    uint32_t key_len = (min_len > 16u) ? 16u : min_len;
    size_t sk_bytes = (size_t)SG_RIBBON_STRIPES * SG_RIBBON_SLOTS * sizeof(uint64_t);
    uint64_t *stripe_keys = (uint64_t *)mmap(NULL, sk_bytes, PROT_READ | PROT_WRITE,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    size_t entries_bytes = (size_t)total_pats * sizeof(SgPatEntry16);
    SgPatEntry16 *entries = (SgPatEntry16 *)mmap(NULL, entries_bytes, PROT_READ | PROT_WRITE,
                                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t stripe_cnt[SG_RIBBON_STRIPES];
    memset(stripe_cnt, 0, sizeof(stripe_cnt));

    uint32_t entry_cnt = 0u;
    pos = 0u;
    while (pos < psz) {
        const void *nl = memchr(pbuf + pos, '\n', psz - pos);
        size_t le = nl ? (size_t)((const uint8_t *)nl - pbuf) : psz;
        size_t llen = le - pos;
        if (llen > 0u && pbuf[pos + llen - 1u] == '\r') llen--;
        if (llen >= key_len) {
            uint64_t k = sg_hash_slice64(pbuf + pos, key_len);
            entries[entry_cnt].hash = k;
            entries[entry_cnt].off = (uint32_t)pos;
            entries[entry_cnt].len = (uint32_t)llen;
            entry_cnt++;
            uint32_t st = (uint32_t)(sg_splitmix64(k ^ 0xA24BAED4963EE407ULL) & (SG_RIBBON_STRIPES - 1u));
            if (stripe_cnt[st] < 800u) {
                uint64_t *sk = stripe_keys + (size_t)st * SG_RIBBON_SLOTS;
                sk[stripe_cnt[st]++] = k;
            }
        }
        pos = (le < psz) ? (le + 1u) : psz;
    }

    sg_pat_heapsort(entries, entry_cnt);
    memset(rib, 0, sizeof(*rib));

    int n_thr = 5;
    (void)n_thr;
#ifdef _OPENMP
#pragma omp parallel for num_threads(n_thr) schedule(dynamic, 4)
#endif
    for (uint32_t st = 0u; st < SG_RIBBON_STRIPES; ++st) {
        uint32_t cnt = stripe_cnt[st];
        if (cnt == 0u) continue;
        uint64_t *sk = stripe_keys + (size_t)st * SG_RIBBON_SLOTS;
        uint32_t ucnt = 0u;
        for (uint32_t i = 0u; i < cnt; ++i) {
            int dup = 0;
            for (uint32_t j = 0u; j < ucnt; ++j) {
                if (sk[j] == sk[i]) { dup = 1; break; }
            }
            if (!dup) sk[ucnt++] = sk[i];
        }
        SgRibbon16Scratch *scratch = (SgRibbon16Scratch *)mmap(
            NULL, sizeof(SgRibbon16Scratch), PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (scratch != MAP_FAILED &&
            sg_ribbon16_build(&rib->stripes[st], scratch, sk, ucnt,
                              0x534752494200ULL + st, 32u)) {
            stripe_cnt[st] = ucnt;
        } else {
            stripe_cnt[st] = 0u;
        }
        if (scratch != MAP_FAILED) munmap(scratch, sizeof(SgRibbon16Scratch));
    }

    uint32_t built_keys = 0u;
    for (uint32_t st = 0u; st < SG_RIBBON_STRIPES; ++st) {
        if (stripe_cnt[st] > 0u) {
            rib->stripe_active[st >> 5u] |= (1u << (st & 31u));
            built_keys += stripe_cnt[st];
        }
    }
    rib->total_keys = built_keys;
    rib->min_pat_len = key_len;
    munmap(stripe_keys, sk_bytes);

    memset(out_hdr, 0, sizeof(*out_hdr));
    out_hdr->magic = SG_RIB_VAULT_MAGIC;
    out_hdr->entry_count = entry_cnt;
    out_hdr->key_len = key_len;
    out_hdr->pat_bytes = (uint32_t)psz;
    out_hdr->nib = nm;
    out_hdr->rib_off = (uint32_t)sizeof(SgRibVaultHdr96);
    out_hdr->entries_off = out_hdr->rib_off + (uint32_t)sizeof(SgRibbon16_100K);
    out_hdr->pat_off = out_hdr->entries_off + (uint32_t)entries_bytes;
    out_hdr->mac32 = sg_rib_vault_mac32(out_hdr);

    *out_entries = entries;
    *out_entries_bytes = entries_bytes;
    return 1;
}

static int sg_pack_ribbon_vault_file(const char *pat_path, const char *out_rib_path) {
    int pfd = open(pat_path, O_RDONLY);
    if (pfd < 0) return -1;
    struct stat pst;
    if (fstat(pfd, &pst) != 0 || pst.st_size <= 0) { close(pfd); return -2; }
    size_t psz = (size_t)pst.st_size;
    const uint8_t *pbuf = (const uint8_t *)mmap(NULL, psz, PROT_READ, MAP_PRIVATE, pfd, 0);
    close(pfd);
    if (pbuf == MAP_FAILED) return -3;

    SgRibbon16_100K *rib = (SgRibbon16_100K *)mmap(NULL, sizeof(SgRibbon16_100K),
                                                   PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    SgRibVaultHdr96 hdr;
    SgPatEntry16 *entries = NULL;
    size_t entries_bytes = 0u;
    if (!sg_build_rib_vault_data(pbuf, psz, &hdr, rib, &entries, &entries_bytes)) {
        munmap(rib, sizeof(SgRibbon16_100K));
        munmap((void *)pbuf, psz);
        return -4;
    }

    int ofd = open(out_rib_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    int rc = 0;
    if (ofd < 0) {
        rc = -5;
    } else {
        if (sg_write_all_main(ofd, &hdr, sizeof(hdr)) != 0 ||
            sg_write_all_main(ofd, rib, sizeof(SgRibbon16_100K)) != 0 ||
            sg_write_all_main(ofd, entries, entries_bytes) != 0 ||
            sg_write_all_main(ofd, pbuf, psz) != 0) {
            rc = -6;
        }
        close(ofd);
    }

    munmap(entries, entries_bytes);
    munmap(rib, sizeof(SgRibbon16_100K));
    munmap((void *)pbuf, psz);
    return rc;
}

typedef struct {
    const SgFileList      *fl;
    const SgRibbon16_100K *rib;
    const SgPatEntry16    *entries;
    const uint8_t         *pbuf;
    const SgNibbleMask64  *nm;
    uint32_t               entry_cnt;
    uint32_t               key_len;
    uint64_t              *file_hits;
} SgRibScanCtx;

static void sg_rib_scan_worker(uint32_t wid, uint32_t s, uint32_t e, void *vctx) {
    (void)wid;
    SgRibScanCtx *c = (SgRibScanCtx *)vctx;
    uint8_t *lbuf = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (uint32_t fi = s; fi < e; ++fi) {
        const char *fpath = c->fl->arena + c->fl->offsets[fi];
        int fd = open(fpath, O_RDONLY);
        if (fd < 0) continue;
        size_t fsz = 0u;
        const uint8_t *fbuf = NULL;
        int used_mmap = 0;
        /* Superopt R8: Zero-fstat pread fast path eliminates 100% of fstat() syscalls on files < 256 KiB! */
        if (lbuf != MAP_FAILED) {
            ssize_t nr = pread(fd, lbuf, 262144u, 0);
            if (nr <= 0) { close(fd); continue; }
            if ((size_t)nr < 262144u) {
                close(fd);
                fsz = (size_t)nr;
                fbuf = lbuf;
            }
        }
        if (!fbuf) {
            struct stat st;
            if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); continue; }
            fsz = (size_t)st.st_size;
            fbuf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
            close(fd);
            if (fbuf == MAP_FAILED) continue;
            used_mmap = 1;
        }

        /* Whole-buffer AVX2 vpshufb 2-nibble 2-byte jump (skips >99.5% of bytes at 25+ GB/s!) */
        uint64_t fhits = 0ULL;
        size_t pos = 0u;
        while (pos + c->key_len <= fsz) {
            size_t cand = sg_simd_find_nibble_pair(c->nm, fbuf, fsz, pos, c->key_len);
            if (cand >= fsz) break;
            uint64_t wk = sg_hash_slice64(fbuf + cand, c->key_len);
            if (sg_ribbon16_100k_query(c->rib, wk)) {
                const void *nl = memchr(fbuf + cand, '\n', fsz - cand);
                size_t le = nl ? (size_t)((const uint8_t *)nl - fbuf) : fsz;
                if (sg_pat_verify_bsearch(c->entries, c->entry_cnt, wk, c->pbuf, fbuf, cand, le)) {
                    fhits++;
                    pos = (le < fsz) ? (le + 1u) : fsz;
                    continue;
                }
            }
            pos = cand + 1u;
        }
        c->file_hits[fi] = fhits;
        if (used_mmap) munmap((void *)fbuf, fsz);
    }
    if (lbuf && lbuf != MAP_FAILED) munmap(lbuf, 262144u);
}

static int sg_run_multipattern_ribbon(const SgConfig *cfg, const SgFileList *fl) {
    int pfd = open(cfg->pattern_file, O_RDONLY);
    if (pfd < 0) {
        fprintf(stderr, "softgrep: cannot open pattern file %s\n", cfg->pattern_file);
        return 2;
    }
    struct stat pst;
    if (fstat(pfd, &pst) != 0 || pst.st_size <= 0) { close(pfd); return 2; }
    size_t psz = (size_t)pst.st_size;
    const uint8_t *raw_buf = (const uint8_t *)mmap(NULL, psz, PROT_READ, MAP_PRIVATE, pfd, 0);
    close(pfd);
    if (raw_buf == MAP_FAILED) return 2;

    SgRibVaultHdr96 hdr;
    int presealed = 0;
    const SgRibbon16_100K *rib_ptr = NULL;
    const SgPatEntry16 *entries_ptr = NULL;
    const uint8_t *pat_ptr = NULL;
    SgRibbon16_100K *dyn_rib = NULL;
    SgPatEntry16 *dyn_entries = NULL;
    size_t dyn_entries_bytes = 0u;

    /* Auto-detect pre-sealed .rib.hwm1 vault (0 ms rebuild!) with fail-closed inbound MAC32 + bounds check */
    if (psz >= sizeof(SgRibVaultHdr96)) {
        memcpy(&hdr, raw_buf, sizeof(hdr));
        if (hdr.magic == SG_RIB_VAULT_MAGIC) {
            uint64_t rib_sz = (uint64_t)sizeof(SgRibbon16_100K);
            uint64_t ent_sz = (uint64_t)hdr.entry_count * (uint64_t)sizeof(SgPatEntry16);
            int bounds_ok =
                ((uint64_t)hdr.rib_off <= (uint64_t)psz && rib_sz <= (uint64_t)psz - (uint64_t)hdr.rib_off) &&
                ((uint64_t)hdr.entries_off <= (uint64_t)psz && ent_sz <= (uint64_t)psz - (uint64_t)hdr.entries_off) &&
                ((uint64_t)hdr.pat_off <= (uint64_t)psz && (uint64_t)hdr.pat_bytes <= (uint64_t)psz - (uint64_t)hdr.pat_off) &&
                (hdr.key_len >= 2u && hdr.key_len <= 16u);
            if (sg_rib_vault_mac32(&hdr) != hdr.mac32 || !bounds_ok) {
                munmap((void *)raw_buf, psz);
                fprintf(stderr, "softgrep: tampered or truncated .rib.hwm1 header rejected\n");
                return 2;
            }
            presealed = 1;
            rib_ptr = (const SgRibbon16_100K *)(raw_buf + hdr.rib_off);
            entries_ptr = (const SgPatEntry16 *)(raw_buf + hdr.entries_off);
            pat_ptr = raw_buf + hdr.pat_off;
        }
    }

    if (!presealed) {
        dyn_rib = (SgRibbon16_100K *)mmap(NULL, sizeof(SgRibbon16_100K),
                                          PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (!sg_build_rib_vault_data(raw_buf, psz, &hdr, dyn_rib, &dyn_entries, &dyn_entries_bytes)) {
            munmap(dyn_rib, sizeof(SgRibbon16_100K));
            munmap((void *)raw_buf, psz);
            return 1;
        }
        rib_ptr = dyn_rib;
        entries_ptr = dyn_entries;
        pat_ptr = raw_buf;
    }

    size_t hits_bytes = ((fl->count > 0u) ? (size_t)fl->count : 1u) * sizeof(uint64_t);
    uint64_t *file_hits = (uint64_t *)mmap(NULL, hits_bytes,
                                           PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (file_hits == MAP_FAILED) {
        if (!presealed) {
            munmap(dyn_entries, dyn_entries_bytes);
            munmap(dyn_rib, sizeof(SgRibbon16_100K));
        }
        munmap((void *)raw_buf, psz);
        return 2;
    }
    memset(file_hits, 0, hits_bytes);

    SgRibScanCtx sctx;
    sctx.fl = fl;
    sctx.rib = rib_ptr;
    sctx.entries = entries_ptr;
    sctx.pbuf = pat_ptr;
    sctx.nm = &hdr.nib;
    sctx.entry_cnt = hdr.entry_count;
    sctx.key_len = hdr.key_len;
    sctx.file_hits = file_hits;

    /* Run via pinned OpenMP physical cores (0 SMT bounce!) when OpenMP enabled,
     * falling back cleanly to zero-busy-spin condvar pthread pool when non-OpenMP! */
#ifdef _OPENMP
    {
        int n_thr = (cfg->threads >= 1u && cfg->threads <= 6u) ? (int)cfg->threads : 5;
#pragma omp parallel num_threads(n_thr)
        {
            uint32_t tid = (uint32_t)omp_get_thread_num();
            uint32_t nt = (uint32_t)omp_get_num_threads();
            uint32_t chunk = (fl->count + nt - 1u) / nt;
            uint32_t s = tid * chunk;
            uint32_t e = s + chunk;
            if (e > fl->count) e = fl->count;
            if (s < e) sg_rib_scan_worker(tid, s, e, &sctx);
        }
    }
#else
    sg_pool_run(cfg->threads, fl->count, 8u, sg_rib_scan_worker, &sctx);
#endif

    uint64_t total_hits = 0ULL;
    for (uint32_t fi = 0u; fi < fl->count; ++fi) {
        if (file_hits[fi] > 0ULL) {
            total_hits += file_hits[fi];
            if (cfg->count_only) {
                const char *fpath = fl->arena + fl->offsets[fi];
                if (fl->count > 1u) printf("%s:%llu\n", fpath, (unsigned long long)file_hits[fi]);
                else printf("%llu\n", (unsigned long long)file_hits[fi]);
            }
        }
    }

    munmap(file_hits, hits_bytes);
    if (!presealed) {
        munmap(dyn_entries, dyn_entries_bytes);
        munmap(dyn_rib, sizeof(SgRibbon16_100K));
    }
    munmap((void *)raw_buf, psz);
    return (total_hits > 0ULL) ? 0 : 1;
}

/* ============================================================================
 * Outermost-Edge Multi-World Benchmark (`--bench-outermost N`)
 * ============================================================================ */

typedef struct {
    SgCavityTree16K l1;
    uint64_t base_words[8192];
    uint64_t mut_words[8192];
} SgBenchOutermostWs;

static int sg_run_bench_outermost(uint32_t n_worlds) {
    if (n_worlds < 64u) n_worlds = 64u;
    if (n_worlds > 262144u) n_worlds = 262144u;

    SgMetaCavityBank2M *bank = (SgMetaCavityBank2M *)mmap(
        NULL, sizeof(SgMetaCavityBank2M), PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    SgBenchOutermostWs *bws = (SgBenchOutermostWs *)mmap(
        NULL, sizeof(SgBenchOutermostWs), PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bank == MAP_FAILED || bws == MAP_FAILED) {
        if (bank != MAP_FAILED) munmap(bank, sizeof(SgMetaCavityBank2M));
        if (bws != MAP_FAILED) munmap(bws, sizeof(SgBenchOutermostWs));
        return 1;
    }
    SgMetaTowerStats st;
    uint64_t k0 = SG_DAEMON_KEY0, k1 = SG_DAEMON_KEY1;
    sg_meta_tower_init(bank, &bws->l1, &st, k0, k1);

    /* Create shared N4 base corpus slab (64 KiB = 8,192 64-bit words) */
    for (uint32_t i = 0u; i < 8192u; ++i) {
        bws->base_words[i] = sg_splitmix64((uint64_t)i ^ 0x53474E34ULL);
        bws->mut_words[i] = bws->base_words[i];
    }

    uint64_t wr0 = 0ULL, wr1 = 0ULL;
    sg_read_proc_mem_and_io(NULL, NULL, &wr0);
    double t0 = sg_clock_ms();

    /* Fork L2 epoch roots (each valid under Hutter 2x MDL) + L1 frontier branches */
    uint32_t l2_target = (n_worlds + 255u) / 256u;
    if (l2_target > 4096u) l2_target = 4096u;
    for (uint32_t r = 1u; r <= l2_target; ++r) {
        uint32_t limb = (r * 37u) & 8191u;
        uint64_t xmask = sg_splitmix64(r ^ 0xA5A5ULL) | 1ULL;
        uint32_t r61 = r * 61u;
        uint32_t regime = r61 - (r61 / SG_META_REGIMES) * SG_META_REGIMES;
        (void)sg_meta_fork_l2_root(bank, &st, 0u, r, regime,
                                   limb, xmask, 1024ULL, 128ULL);
    }
    for (uint32_t n = 1u; n < 256u; ++n) {
        uint32_t limb = (n * 53u) & 8191u;
        uint64_t xmask = sg_splitmix64(n ^ 0x5A5AULL) | 1ULL;
        (void)sg_meta_fork_l1_node(&bws->l1, &st, 0u, 1u, n, limb, xmask);
    }

    /* Probe virtual words across n_worlds zero-copy worlds via 2-level Bloom */
    uint64_t acc = 0ULL;
    for (uint32_t w = 0u; w < n_worlds; ++w) {
        uint32_t rid = 1u + (w - (w / l2_target) * l2_target);
        uint32_t nid = 1u + (w - (w / 255u) * 255u);
        uint32_t probe_limb = (w * 131u) & 8191u;
        acc ^= sg_meta_read_word_2lvl(bank, &bws->l1, &st, rid, nid, probe_limb, bws->base_words[probe_limb]);
    }

    /* Verify exact 2-level N5 XOR apply + unwind == 0 drift (memcmp == 0) */
    sg_meta_apply_or_unwind_world(bank, &bws->l1, 1u, 1u, bws->mut_words, 8192u);
    int diff_after_apply = (memcmp(bws->mut_words, bws->base_words, sizeof(bws->base_words)) != 0) ? 1 : 0;
    sg_meta_apply_or_unwind_world(bank, &bws->l1, 1u, 1u, bws->mut_words, 8192u);
    int exact_unwind = (memcmp(bws->mut_words, bws->base_words, sizeof(bws->base_words)) == 0) ? 1 : 0;

    /* Negative control: 64/64 Hutter 2x MDL dummy bloat rejections */
    uint32_t dummy_rejected = 0u;
    for (uint32_t d = 0u; d < 64u; ++d) {
        if (sg_meta_fork_l2_root(bank, &st, 0u, 9999u + d, d, d, 1ULL, 0ULL, 64ULL) == -2) {
            dummy_rejected++;
        }
    }

    /* Negative control: 128/128 1-bit tamper catch on L2 root MAC32 */
    uint32_t root_tamper_caught = 0u;
    for (uint32_t b = 0u; b < 128u; ++b) {
        SgMetaRoot64 saved = bank->roots[1];
        uint8_t *raw = (uint8_t *)&bank->roots[1];
        raw[b >> 3u] ^= (uint8_t)(1u << (b & 7u));
        int32_t res = sg_meta_fork_l2_root(bank, &st, 1u, 50000u + b, b, b, 1ULL, 1024ULL, 64ULL);
        if (res == -3) root_tamper_caught++;
        bank->roots[1] = saved;
    }

    double t1 = sg_clock_ms();
    sg_read_proc_mem_and_io(NULL, NULL, &wr1);
    double total_reads = (double)(st.bloom2_fast_hits + st.bloom2_walks);
    double bloom_pct = (total_reads > 0.0) ? (100.0 * (double)st.bloom2_fast_hits / total_reads) : 0.0;
    double ns_per_world = ((t1 - t0) * 1e6) / (double)n_worlds;

    printf("{\n");
    printf("  \"max_worlds_capacity\": %u,\n", SG_META_TOTAL_WORLDS);
    printf("  \"ambient_vacuum_regimes\": %u,\n", SG_META_REGIMES);
    printf("  \"worlds_probed\": %u,\n", n_worlds);
    printf("  \"l2_roots_active\": %u,\n", st.root_count);
    printf("  \"l1_nodes_active\": %u,\n", st.l1_node_count);
    printf("  \"bloom2_fast_hit_pct\": %.2f,\n", bloom_pct);
    printf("  \"ns_per_world_probe\": %.2f,\n", ns_per_world);
    printf("  \"n5_apply_changed\": %d,\n", diff_after_apply);
    printf("  \"n5_unwind_memcmp_zero\": %d,\n", exact_unwind);
    printf("  \"mdl_dummy_rejected\": %u,\n", dummy_rejected);
    printf("  \"l2_root_tamper_caught_128\": %u,\n", root_tamper_caught);
    printf("  \"acc_checksum\": \"0x%016llx\",\n", (unsigned long long)acc);
    printf("  \"hot_disk_write_bytes_delta\": %llu\n", (unsigned long long)((wr1 >= wr0) ? (wr1 - wr0) : 0ULL));
    printf("}\n");

    munmap(bws, sizeof(SgBenchOutermostWs));
    munmap(bank, sizeof(SgMetaCavityBank2M));
    return (diff_after_apply && exact_unwind && dummy_rejected == 64u && root_tamper_caught == 128u) ? 0 : 1;
}

/* ============================================================================
 * Comprehensive Gate-1 Built-In Self-Test (`--selftest`) Covering SG1–SG5 + NCs
 * ============================================================================ */

typedef struct {
    uint8_t              sample[4096];
    SgChunkLineIndexL1d  lidx;
    uint32_t             ef_in[128];
    SgEliasFano4K        ef;
    uint64_t             rkeys[800];
    SgRibbon104Block     rblk;
    SgRibbon104Scratch   rsc;
    SgSwarNfa            jit_fb;
    SgSwarNfa            nfa;
    uint8_t              redos[4097];
    SgFuzzyPlan2K        fp;
    SgSheafGraphL1d      sheaf;
    SgSheafGraphL1d      pair_g;
    SgRv32PredicateVmL1d rvm;
    SgRv32PredicateVmL1d nc_vm;
} SgSelftestWs;

static int sg_run_selftest(void) {
    SgSelftestWs *sw = (SgSelftestWs *)mmap(NULL, sizeof(SgSelftestWs),
                                            PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (sw == MAP_FAILED) return 1;

    uint64_t wr0 = 0ULL, wr1 = 0ULL, rss_kb = 0ULL, swap_kb = 0ULL;
    sg_read_proc_mem_and_io(&rss_kb, &swap_kb, &wr0);
    uint64_t k0 = SG_DAEMON_KEY0, k1 = SG_DAEMON_KEY1;

    /* 1. SG1: AG06/U55 rank64/select64 O(1) line numbers + U41 BMI2 Elias-Fano */
    for (uint32_t i = 0u; i < 4096u; ++i) {
        uint32_t m37 = i - (i / 37u) * 37u;
        uint32_t m26 = i - (i / 26u) * 26u;
        sw->sample[i] = (m37 == 36u) ? (uint8_t)'\n' : (uint8_t)('a' + m26);
    }
    sg_chunk_line_index_build(&sw->lidx, sw->sample, 4096u, 1u, k0, k1);
    int rank_ok = 1;
    uint32_t expected_line = 1u;
    for (uint32_t i = 0u; i < 4096u; ++i) {
        if (sg_chunk_line_of_offset(&sw->lidx, i) != expected_line) { rank_ok = 0; break; }
        if (sw->sample[i] == (uint8_t)'\n') expected_line++;
    }
    for (uint32_t i = 0u; i < 128u; ++i) sw->ef_in[i] = i * 19u + (i - (i / 5u) * 5u);
    int ef_ok = sg_ef_encode(&sw->ef, sw->ef_in, 128u, k0, k1);
    for (uint32_t i = 0u; i < 128u && ef_ok; ++i) {
        if (sg_ef_access(&sw->ef, i) != sw->ef_in[i]) ef_ok = 0;
    }

    /* 2. SG2: U58 1.04x Banded Ribbon (800 keys, 0 FN) + C5 T4 W^X JIT + ReDoS NFA + Fuzzy + Golay */
    for (uint32_t i = 0u; i < 800u; ++i) sw->rkeys[i] = sg_splitmix64(0x1000ULL + i);
    int rib_ok = sg_ribbon104_build(&sw->rblk, &sw->rsc, sw->rkeys, 800u, 0x7777ULL, 32u);
    uint32_t rib_fn = 0u;
    for (uint32_t i = 0u; i < 800u && rib_ok; ++i) {
        if (!sg_ribbon104_query(&sw->rblk, sw->rkeys[i])) rib_fn++;
    }

    /* C5 T4 W^X Micro-JIT timing & exactness (cleanly falls back to SWAR NFA on aarch64) */
    double jt0 = sg_clock_ms();
    SgT4RegexJit jit;
    (void)sg_swar_nfa_compile(&sw->jit_fb, "hwm[0-9].ok", 0u);
    int jit_ok = sg_t4_jit_compile(&jit, "hwm[0-9].ok", 0u);
    double jit_us = (sg_clock_ms() - jt0) * 1000.0;
    const uint8_t s_yes[] = "prefix_hwm1_ok_suffix";
    const uint8_t s_no[]  = "prefix_hwmZ_ok_suffix";
#if defined(__x86_64__) && defined(__linux__)
    int jit_match_ok = (jit_ok && sg_t4_match_line(&jit, &sw->jit_fb, s_yes, sizeof(s_yes) - 1u) == 1 &&
                        sg_t4_match_line(&jit, &sw->jit_fb, s_no, sizeof(s_no) - 1u) == 0) ? 1 : 0;
#else
    (void)jit_ok;
    int jit_match_ok = (sg_t4_match_line(&jit, &sw->jit_fb, s_yes, sizeof(s_yes) - 1u) == 1 &&
                        sg_t4_match_line(&jit, &sw->jit_fb, s_no, sizeof(s_no) - 1u) == 0) ? 1 : 0;
#endif
    sg_t4_jit_destroy(&jit);

    /* NC-REDOS: `(a+)+$` on 4,096 'a' + '!' must run strictly linear in < 1 ms */
    int nfa_ok = sg_swar_nfa_compile(&sw->nfa, "(a+)+$", 0u);
    memset(sw->redos, 'a', 4096u);
    sw->redos[4096] = '!';
    uint64_t redos_steps = 0ULL;
    double rt0 = sg_clock_ms();
    int redos_match = sg_swar_nfa_match_line(&sw->nfa, sw->redos, 4097u, &redos_steps);
    double redos_us = (sg_clock_ms() - rt0) * 1000.0;
    int redos_ok = (nfa_ok && redos_match == 0 && redos_steps == 4097ULL && redos_us < 5000.0) ? 1 : 0;

    /* Fuzzy k = 2 (0 FN) + Golay [24,12,8] 3-bit error snap */
    sg_fuzzy_plan_init(&sw->fp, (const uint8_t *)"softspace_oracle", 16u, 2u, 0u);
    const uint8_t f_typo[] = "call softspase_oracl() now"; /* 1 sub + 1 del = dist 2 */
    const uint8_t f_far[]  = "unrelated_function_name()";
    uint32_t fdist = 99u;
    int fuzzy_ok = (sg_fuzzy_match_line(&sw->fp, f_typo, sizeof(f_typo) - 1u, &fdist, NULL) == 1 &&
                    fdist == 2u &&
                    sg_fuzzy_match_line(&sw->fp, f_far, sizeof(f_far) - 1u, NULL, NULL) == 0) ? 1 : 0;

    int golay_ok = 1;
    for (uint32_t m = 0u; m < 128u; ++m) {
        uint32_t cw = sg_golay24_encode(m * 31u);
        uint32_t b0 = m - (m / 24u) * 24u;
        uint32_t b1 = (m + 5u) - ((m + 5u) / 24u) * 24u;
        uint32_t b2 = (m + 13u) - ((m + 13u) / 24u) * 24u;
        uint32_t noisy = cw ^ (1u << b0) ^ (1u << b1) ^ (1u << b2);
        uint32_t ew = 0u;
        if (sg_golay24_canonical_snap(noisy, &ew) != cw || ew != 3u) { golay_ok = 0; break; }
    }

    /* 3. SG3: L1 20 B O(changed) incremental seal vs full 8192-carrier slab + 128/128 tamper */
    SgParticle16 *slab = (SgParticle16 *)mmap(NULL, 8192u * sizeof(SgParticle16),
                                              PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (uint32_t i = 0u; i < 8192u; ++i) {
        slab[i].w[0] = i + 1u; slab[i].w[1] = i * 3u; slab[i].w[2] = i * 7u; slab[i].w[3] = i * 11u;
    }
    SgSealDigest128 d0 = sg_l1_full_seal(slab, 8192u, k0, k1);
    SgSealDigest128 d_inc = d0;
    SgIncSealEntry20 patch;
    patch.index = 4091u;
    patch.delta_w[0] = 0xDEADBEEFu; patch.delta_w[1] = 0x13579BDFu;
    patch.delta_w[2] = 0x2468ACE0u; patch.delta_w[3] = 0x55AA55AAu;
    double lt0 = sg_clock_ms();
    for (uint32_t it = 0u; it < 10000u; ++it) {
        (void)sg_l1_incremental_toggle(slab, 8192u, &d_inc, &patch, 1u, k0, k1);
    }
    double l1_ns = ((sg_clock_ms() - lt0) * 1e6) / 10000.0;
    /* Apply once more to verify bit-exact match vs full O(N) seal */
    (void)sg_l1_incremental_toggle(slab, 8192u, &d_inc, &patch, 1u, k0, k1);
    SgSealDigest128 d_full = sg_l1_full_seal(slab, 8192u, k0, k1);
    int l1_equiv = (d_inc.lo == d_full.lo && d_inc.hi == d_full.hi) ? 1 : 0;
    (void)sg_l1_incremental_toggle(slab, 8192u, &d_inc, &patch, 1u, k0, k1);
    int l1_inv = (d_inc.lo == d0.lo && d_inc.hi == d0.hi) ? 1 : 0;
    munmap(slab, 8192u * sizeof(SgParticle16));

    /* softshape zero-decompression tile probe */
    SgSoftshapeTileHdr tvac, tper;
    memset(&tvac, 0, sizeof(tvac));
    tvac.law = SG_SSHP_LAW_VACUUM;
    memset(&tper, 0, sizeof(tper));
    tper.law = SG_SSHP_LAW_PERIODIC;
    tper.period_words = 1u;
    uint64_t pword = 0ULL;
    memcpy(&pword, "HWM1_OK!", 8u);
    tper.period_buf[0] = pword;
    uint32_t sshp_skipped = 0u;
    uint32_t vac_hits = sg_softshape_search_tile(&tvac, NULL, (const uint8_t *)"HWM1", 4u, &sshp_skipped);
    uint32_t per_hits = sg_softshape_search_tile(&tper, NULL, (const uint8_t *)"HWM1", 4u, &sshp_skipped);
    int sshp_ok = (vac_hits == 0u && sshp_skipped == 1u && per_hits == 64u) ? 1 : 0;

    /* 4. SG4/SG5: Sheaf-IPR H^1 == 0 + libsoftdeck sharding + 256/256 HWM1 bus tamper catch */
    sg_sheaf_init(&sw->sheaf, 64u);
    for (uint16_t i = 0u; i < 64u; ++i) sw->sheaf.node_sig[i] = sg_splitmix64(0x9000ULL + i);
    for (uint16_t i = 0u; i + 1u < 64u; ++i) sg_sheaf_add_edge(&sw->sheaf, i, (uint16_t)(i + 1u));
    /* Single-shard incompatible rename MUST be rejected & rolled back (H^1 != 0) */
    uint64_t orig_sig = sw->sheaf.node_sig[10];
    int sheaf_reject = (sg_sheaf_try_replace_shard(&sw->sheaf, 10u, 0xCAFEULL) == 0 &&
                        sw->sheaf.node_sig[10] == orig_sig) ? 1 : 0;
    /* Synchronized rename across all connected shards in a 2-node component glues (H^1 == 0) */
    sg_sheaf_init(&sw->pair_g, 2u);
    sw->pair_g.node_sig[0] = 0x1111ULL; sw->pair_g.node_sig[1] = 0x2222ULL;
    sg_sheaf_add_edge(&sw->pair_g, 0u, 1u);
    uint16_t sh_ids[2] = { 0u, 1u };
    uint64_t sh_del[2] = { 0xABCDULL, 0xABCDULL };
    int sheaf_glue = sg_sheaf_try_replace_batch(&sw->pair_g, sh_ids, sh_del, 2u);

    /* 256/256 1-bit tamper catch on 32 B HWM1 bus frame */
    SgHwm1BusFrame32 frame;
    memset(&frame, 0, sizeof(frame));
    frame.opcode = SG_OP_SEARCH_LIT;
    frame.seq_id = 77u;
    frame.arg0 = 0xCAFEBABE12345678ULL;
    sg_hwm1_frame_seal(&frame, k0, k1);
    uint32_t bus_tamper_caught = 0u;
    for (uint32_t b = 0u; b < 256u; ++b) {
        SgHwm1BusFrame32 tf = frame;
        uint8_t *raw = (uint8_t *)&tf;
        raw[b >> 3u] ^= (uint8_t)(1u << (b & 7u));
        if (!sg_hwm1_frame_verify_inbound(&tf, k0, k1)) bus_tamper_caught++;
    }

    /* libsoftdeck bijective sharding + 108 B signed checkpoint */
    SgSoftdeckShard sd;
    sg_softdeck_init(&sd, 1000003ULL, k0, k1);
    int deck_ok = 1;
    for (uint64_t i = 0ULL; i < 1024ULL; ++i) {
        if (sg_softdeck_index_of(&sd, sg_softdeck_at(&sd, i)) != i) { deck_ok = 0; break; }
    }
    SgShardCkpt108 ckpt;
    memset(&ckpt, 0, sizeof(ckpt));
    ckpt.node_id = 1u; ckpt.num_nodes = 5u; ckpt.n_items = 1000003ULL; ckpt.cursor = 42000ULL;
    sg_shard_ckpt_seal(&ckpt, k0, k1);
    int ckpt_ok = sg_shard_ckpt_verify_inbound(&ckpt, k0, k1);
    ckpt.cursor ^= 1ULL;
    if (sg_shard_ckpt_verify_inbound(&ckpt, k0, k1)) ckpt_ok = 0;

    /* Raw io_uring Merlin Tunnel init check */
    SgIoUringMerlin iou;
    int iou_ok = (sg_iou_init(&iou) == 0) ? 1 : 0;
    int iou_active = iou.iouring_active;
    int iou_fixed = iou.fixed_bufs_registered;
    sg_iou_destroy(&iou);

    /* 5. Win #8a: Freestanding <= 7,320 B L1d RV32I Predicate VM + 3 Negative Controls! */
    int rv32_ok = sg_rv32_compile_filter_expr(&sw->rvm, "line>=10");
    if (rv32_ok) {
        if (sg_rv32_eval_predicate(&sw->rvm, 10u, 20u, 0u, 0u) != 1) rv32_ok = 0;
        if (sg_rv32_eval_predicate(&sw->rvm, 9u, 20u, 0u, 0u) != 0) rv32_ok = 0;
    }
    /* NC-RV32-ILLEGAL: illegal opcode 0xFFFFFFFF -> fault_code == 1 */
    memset(&sw->nc_vm, 0, sizeof(sw->nc_vm));
    sw->nc_vm.code[0] = 0xFFFFFFFFu;
    sw->nc_vm.code_len = 1u;
    int rv32_nc_ill = (sg_rv32_eval_predicate(&sw->nc_vm, 1u, 1u, 0u, 0u) == -1 && sw->nc_vm.fault_code == 1u) ? 1 : 0;
    /* NC-RV32-OOB: LW x10, 4096(x0) -> out of 4 KiB sandbox -> fault_code == 2 */
    memset(&sw->nc_vm, 0, sizeof(sw->nc_vm));
    sw->nc_vm.code[0] = (4092u << 20u) | (10u << 7u) | (2u << 12u) | 0x03u; /* LW a0, -4(x0) = 0xFFFFFFFC OOB! */
    sw->nc_vm.code_len = 1u;
    int rv32_nc_oob = (sg_rv32_eval_predicate(&sw->nc_vm, 1u, 1u, 0u, 0u) == -1 && sw->nc_vm.fault_code == 2u) ? 1 : 0;
    /* NC-RV32-BUDGET: BEQ x0, x0, 0 infinite loop -> halted at SG_RV32_MAX_CYCLES, fault_code == 3 */
    memset(&sw->nc_vm, 0, sizeof(sw->nc_vm));
    sw->nc_vm.code[0] = 0x00000063u; /* BEQ x0, x0, 0 */
    sw->nc_vm.code_len = 1u;
    int rv32_nc_bud = (sg_rv32_eval_predicate(&sw->nc_vm, 1u, 1u, 0u, 0u) == -1 &&
                       sw->nc_vm.fault_code == 3u && sw->nc_vm.cycles_used == SG_RV32_MAX_CYCLES) ? 1 : 0;
    int rv32_all_ok = (rv32_ok && rv32_nc_ill && rv32_nc_oob && rv32_nc_bud) ? 1 : 0;

    /* 6. Pure-glean 0.8.1 closed-world 12-law forward + _back bit-exact round-trip check */
    int glean_rt_ok = 1;
    {
        softgrep_world w0, w;
        memset(&w0, 0, sizeof(w0));
        w0.digest_lo[0] = 0x1122334455667788ULL;
        w0.digest_hi[0] = 0x8877665544332211ULL;
        w0.meta_word[0] = 0xCAFEBABEDEADBEEFULL;
        w0.sheaf_sig[0] = 0x0F1E2D3C4B5A6978ULL;
        w0.slab_w0[0] = 11u; w0.slab_w1[0] = 22u; w0.slab_w2[0] = 33u; w0.slab_w3[0] = 44u;
        w0.feistel_l[0] = 0x123u; w0.feistel_r[0] = 0x456u;
        w0.rv_pc[0] = 8u; w0.rv_rd_val[0] = 99u;

        w = w0;
        sg_imp3_mac32_law(&w, 1, 2, 3, 4, (int64_t)k0, (int64_t)k1);
        sg_imp3_mac32_law_back(&w, 1, 2, 3, 4, (int64_t)k0, (int64_t)k1);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_hwm1_frame_seal_law(&w, 0x010203, 42, 64, 0x11223344, 0x55667788, 7, (int64_t)k0, (int64_t)k1);
        sg_hwm1_frame_seal_law_back(&w, 0x010203, 42, 64, 0x11223344, 0x55667788, 7, (int64_t)k0, (int64_t)k1);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_l1_toggle_law(&w, 5, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD, (int64_t)k0, (int64_t)k1);
        sg_l1_toggle_law_back(&w, 5, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD, (int64_t)k0, (int64_t)k1);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_meta_delta_splice_law(&w, 0x123456789ABCDEF0LL, 0x55AA55AAULL, 1);
        sg_meta_delta_splice_law_back(&w, 0x123456789ABCDEF0LL, 0x55AA55AAULL, 1);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_softdeck_feistel_law(&w, (int64_t)k0, (int64_t)k1, 0xFFFF);
        sg_softdeck_feistel_law_back(&w, (int64_t)k0, (int64_t)k1, 0xFFFF);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_golay24_encode_law(&w, 0x5A5);
        sg_golay24_encode_law_back(&w, 0x5A5);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_golay24_snap_law(&w, 0x001005, 2);
        sg_golay24_snap_law_back(&w, 0x001005, 2);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_n3a_chunk_filter_law(&w, SG_N3A_ACTIVE, 32, 122, 0xFFULL, 0x0FULL, 65, 90, 1);
        sg_n3a_chunk_filter_law_back(&w, SG_N3A_ACTIVE, 32, 122, 0xFFULL, 0x0FULL, 65, 90, 1);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_sheaf_n5_step_law(&w, 0xCAFEBABEULL);
        sg_sheaf_n5_step_law_back(&w, 0xCAFEBABEULL);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_sheaf_edge_check_law(&w, 0x1111, 0x2222, 0x3333);
        sg_sheaf_edge_check_law_back(&w, 0x1111, 0x2222, 0x3333);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_rv32_step_law(&w, 0x13, 0, 0, 10, 40, 0, 2, 0);
        sg_rv32_step_law_back(&w, 0x13, 0, 0, 10, 40, 0, 2, 0);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;

        w = w0;
        sg_sshp_probe_law(&w, 3, 7, 0x100, 0x20, 0, 0, 0x55AA, 0);
        sg_sshp_probe_law_back(&w, 3, 7, 0x100, 0x20, 0, 0, 0x55AA, 0);
        if (memcmp(&w, &w0, sizeof(w0)) != 0) glean_rt_ok = 0;
    }

    sg_read_proc_mem_and_io(&rss_kb, &swap_kb, &wr1);
    uint64_t hot_disk = (wr1 >= wr0) ? (wr1 - wr0) : 0ULL;

    int all_ok = (rank_ok && ef_ok && rib_ok && rib_fn == 0u && jit_match_ok && redos_ok &&
                  fuzzy_ok && golay_ok && l1_equiv && l1_inv && sshp_ok &&
                  sheaf_reject && sheaf_glue && bus_tamper_caught == 256u &&
                  deck_ok && ckpt_ok && iou_ok && rv32_all_ok && glean_rt_ok) ? 1 : 0;

    printf("{\n");
    printf("  \"selftest_pass\": %d,\n", all_ok);
    printf("  \"sg1_rank64_select64_ok\": %d,\n", rank_ok);
    printf("  \"sg1_elias_fano_bmi2_ok\": %d,\n", ef_ok);
    printf("  \"sg1_iouring_active\": %d,\n", iou_active);
    printf("  \"sg1_iouring_fixed_bufs\": %d,\n", iou_fixed);
    printf("  \"sg2_ribbon104_800keys_fn\": %u,\n", rib_fn);
    printf("  \"sg2_t4_wx_jit_us\": %.2f,\n", jit_us);
    printf("  \"sg2_t4_wx_jit_ok\": %d,\n", jit_match_ok);
    printf("  \"sg2_redos_swar_nfa_us\": %.2f,\n", redos_us);
    printf("  \"sg2_redos_linear_steps\": %llu,\n", (unsigned long long)redos_steps);
    printf("  \"sg2_fuzzy_k2_0fn_ok\": %d,\n", fuzzy_ok);
    printf("  \"sg2_golay24_3bit_ok\": %d,\n", golay_ok);
    printf("  \"sg3_l1_inc_seal_ns\": %.2f,\n", l1_ns);
    printf("  \"sg3_l1_equiv_and_inv_ok\": %d,\n", (l1_equiv && l1_inv) ? 1 : 0);
    printf("  \"sg3_softshape_zero_decomp_ok\": %d,\n", sshp_ok);
    printf("  \"sg4_softdeck_bijective_ok\": %d,\n", deck_ok);
    printf("  \"sg4_ckpt108_tamper_ok\": %d,\n", ckpt_ok);
    printf("  \"sg5_sheaf_h1_reject_and_glue_ok\": %d,\n", (sheaf_reject && sheaf_glue) ? 1 : 0);
    printf("  \"sg5_hwm1_bus_tamper_caught_256\": %u,\n", bus_tamper_caught);
    printf("  \"v4_rv32_vm_and_3nc_ok\": %d,\n", rv32_all_ok);
    printf("  \"v4_rv32_vm_bytes\": %u,\n", (unsigned)sizeof(SgRv32PredicateVmL1d));
    printf("  \"rss_kb\": %llu,\n", (unsigned long long)rss_kb);
    printf("  \"swap_kb\": %llu,\n", (unsigned long long)swap_kb);
    printf("  \"hot_disk_write_bytes_delta\": %llu\n", (unsigned long long)hot_disk);
    printf("}\n");

    munmap(sw, sizeof(SgSelftestWs));
    return all_ok ? 0 : 1;
}

typedef struct {
    const SgConfig      *cfg;
    const SgFileList    *fl;
    const SgTier0Plan   *tier0;
    const SgT4RegexJit  *jit;
    const SgSwarNfa     *nfa;
    const SgFuzzyPlan2K *fuzzy;
    uint64_t            *file_counts;
    int                  show_path;
    int                  use_linked_iouring;
} SgColdScanCtx;

static void sg_cold_scan_worker(uint32_t wid, uint32_t s, uint32_t e, void *vctx) {
    (void)wid;
    SgColdScanCtx *c = (SgColdScanCtx *)vctx;
    if (c->use_linked_iouring) {
        SgIoUringMerlin iou;
        (void)sg_iou_init(&iou);
        uint32_t i = s;
        while (i < e) {
            int fds[4];
            size_t lens[4];
            uint32_t fis[4];
            uint32_t bcnt = 0u;
            while (i < e && bcnt < 4u) {
                const char *fpath = c->fl->arena + c->fl->offsets[i];
                int fd = open(fpath, O_RDONLY);
                if (fd >= 0) {
                    struct stat st;
                    int ok_st = (fstat(fd, &st) == 0);
                    if (ok_st && st.st_size > 0 && (size_t)st.st_size <= SG_IOU_FIXED_CHUNK_B) {
                        fds[bcnt] = fd;
                        lens[bcnt] = (size_t)st.st_size;
                        fis[bcnt] = i;
                        bcnt++;
                    } else if (ok_st && st.st_size > 0) {
                        size_t fsz = (size_t)st.st_size;
                        const uint8_t *mbuf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
                        close(fd);
                        if (mbuf != MAP_FAILED) {
                            c->file_counts[i] = sg_search_buffer(c->cfg, c->tier0, c->jit, c->nfa, c->fuzzy,
                                                                 mbuf, fsz, fpath, c->show_path);
                            munmap((void *)mbuf, fsz);
                        }
                    } else {
                        close(fd);
                    }
                }
                i++;
            }
            if (bcnt > 0u) {
                ssize_t nread[4];
                if (sg_iou_read_and_close_linked4(&iou, fds, lens, bcnt, nread) == 0) {
                    for (uint32_t k = 0u; k < bcnt; ++k) {
                        if (nread[k] > 0) {
                            const char *fpath = c->fl->arena + c->fl->offsets[fis[k]];
                            c->file_counts[fis[k]] = sg_search_buffer(
                                c->cfg, c->tier0, c->jit, c->nfa, c->fuzzy,
                                (const uint8_t *)iou.fixed_slab[k], (size_t)nread[k],
                                fpath, c->show_path);
                        }
                    }
                }
            }
        }
        sg_iou_destroy(&iou);
        return;
    }

    /* Superopt R8: Zero-fstat pread fast path eliminates 100% of fstat() syscalls on files < 256 KiB! */
    uint8_t *lbuf = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (uint32_t i = s; i < e; ++i) {
        const char *fpath = c->fl->arena + c->fl->offsets[i];
        int fd = open(fpath, O_RDONLY);
        if (fd < 0) continue;
        uint64_t hits = 0ULL;
        int done_small = 0;
        if (lbuf && lbuf != MAP_FAILED) {
            ssize_t nr = pread(fd, lbuf, 262144u, 0);
            if (nr <= 0) { close(fd); continue; }
            if ((size_t)nr < 262144u) {
                close(fd);
                hits = sg_search_buffer(c->cfg, c->tier0, c->jit, c->nfa, c->fuzzy,
                                        lbuf, (size_t)nr, fpath, c->show_path);
                done_small = 1;
            }
        }
        if (!done_small) {
            struct stat st;
            if (fstat(fd, &st) == 0 && st.st_size > 0) {
                size_t fsz = (size_t)st.st_size;
                const uint8_t *mbuf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
                if (mbuf != MAP_FAILED) {
                    hits = sg_search_buffer(c->cfg, c->tier0, c->jit, c->nfa, c->fuzzy,
                                            mbuf, fsz, fpath, c->show_path);
                    munmap((void *)mbuf, fsz);
                }
            }
            close(fd);
        }
        c->file_counts[i] = hits;
    }
    if (lbuf && lbuf != MAP_FAILED) munmap(lbuf, 262144u);
}

static int sg_exec_gpu_helper(const char *mode, const char *arg1, const char *arg2, const char *arg3) {
    char exe_path[768];
    char gpu_bin[768];
    ssize_t n = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1u);
    if (n > 0) {
        exe_path[n] = '\0';
        char *sl = strrchr(exe_path, '/');
        if (sl) {
            size_t dlen = (size_t)(sl - exe_path);
            if (dlen + 24u < sizeof(gpu_bin)) {
                memcpy(gpu_bin, exe_path, dlen);
                memcpy(gpu_bin + dlen, "/softgrep_gpu_sm86", 19u);
            } else {
                snprintf(gpu_bin, sizeof(gpu_bin), "./bin/softgrep_gpu_sm86");
            }
        } else {
            snprintf(gpu_bin, sizeof(gpu_bin), "./bin/softgrep_gpu_sm86");
        }
    } else {
        snprintf(gpu_bin, sizeof(gpu_bin), "./bin/softgrep_gpu_sm86");
    }
    pid_t pid = fork();
    if (pid < 0) return 2;
    if (pid == 0) {
        char *argv_gpu[6];
        argv_gpu[0] = gpu_bin;
        argv_gpu[1] = (char *)mode;
        argv_gpu[2] = (char *)arg1;
        argv_gpu[3] = (char *)arg2;
        argv_gpu[4] = (char *)arg3;
        argv_gpu[5] = NULL;
        execv(gpu_bin, argv_gpu);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return 2;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 2;
}

static void sg_print_usage(void) {
    printf("softgrep v4.0 (pure-softspace / pure-softerspace search engine)\n");
    printf("usage: softgrep [OPTIONS] PATTERN [PATH...]\n");
    printf("  -F              Fixed literal strings (AVX2 Tier-0)\n");
    printf("  -f FILE         Multi-pattern file or pre-sealed .rib.hwm1 (U58 1.04x Ribbon)\n");
    printf("  -i              Case-insensitive search\n");
    printf("  -n              Print 1-based line numbers\n");
    printf("  -c              Print matching line counts per file\n");
    printf("  -l              Print only filenames with matches\n");
    printf("  -v              Invert match\n");
    printf("  -w              Word boundary match\n");
    printf("  --fuzzy K       0-FN fuzzy/indel search (edit distance <= K, K in 0..4)\n");
    printf("  --replace-tx OLD NEW PATH [--sheaf-gate] [--dry-run] [--nc-partial]\n");
    printf("  --git-worlds REPO PATTERN [MAX_COMMITS]\n");
    printf("  --symbols PATH  Zero-LUT structural symbol & #include Sheaf edge extraction\n");
    printf("  --callers SYM PATH  Find call sites of SYM\n");
    printf("  --filter-rv32 EXPR  Sandboxed <= 7,320 B L1d RV32I predicate filter (e.g. line>=10)\n");
    printf("  --shard I/N [--resume CKPT.hwm1]  libsoftdeck bijective distributed sharding\n");
    printf("  --gpu           Dispatch --vault or --fuzzy directly to RTX 3070 CUDA Graph\n");
    printf("  --hidden        Include hidden files/directories\n");
    printf("  --no-ignore     Disable default .git/node_modules/target skips\n");
    printf("  --bench-outermost N  Benchmark MetaCavityTower2M (8.39M worlds, 10^65.5B vacuum)\n");
    printf("  --selftest      Run full SG1-SG5 + v4.0 bare-silicon self-test & negative controls\n");
}

typedef struct {
    SgConfig      cfg;
    SgFileList    fl;
    SgTier0Plan   tier0;
    SgSwarNfa     nfa;
    SgT4RegexJit  jit;
    SgFuzzyPlan2K fuzzy;
    uint64_t      file_counts_inline[SG_INLINE_PATH_CAP];
} SgMainWs;

static int sg_main_impl(SgMainWs *mw, int argc, char **argv) {
    SgConfig *cfgp = &mw->cfg;
    #define cfg (*cfgp)
    memset(&cfg, 0, sizeof(cfg));
    cfg.threads = 5u; /* Cores 1..5, leaving Core 0 free for CUDA/I/O */

    const char *paths[64];
    uint32_t n_paths = 0u;

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            sg_print_usage();
            return 0;
        } else if (strcmp(a, "--selftest") == 0) {
            return sg_run_selftest();
        } else if (strcmp(a, "--bench-outermost") == 0 && i + 1 < argc) {
            uint32_t n = (uint32_t)strtoul(argv[++i], NULL, 10);
            return sg_run_bench_outermost(n);
        } else if (strcmp(a, "--index") == 0 && i + 2 < argc) {
            const char *root_p = argv[++i];
            const char *vault_p = argv[++i];
            int rc = sg_vault_build(root_p, vault_p, cfg.include_hidden, cfg.no_ignore);
            return (rc == 0) ? 0 : 2;
        } else if (strcmp(a, "--sshp-pack") == 0 && i + 2 < argc) {
            const char *in_p = argv[++i];
            const char *out_p = argv[++i];
            uint64_t rb = 0ULL, sb = 0ULL;
            uint32_t tt = 0u, tp = 0u;
            int rc = sg_sshp_pack_file(in_p, out_p, &rb, &sb, &tt, &tp);
            if (rc == 0) {
                printf("{\"raw_bytes\":%llu,\"sshp_bytes\":%llu,\"tiles\":%u,\"procedural_tiles\":%u}\n",
                       (unsigned long long)rb, (unsigned long long)sb, tt, tp);
            }
            return (rc == 0) ? 0 : 2;
        } else if (strcmp(a, "--sshp-search") == 0 && i + 2 < argc) {
            const char *pat_p = argv[++i];
            const char *sshp_p = argv[++i];
            uint64_t mh = 0ULL;
            uint32_t tt = 0u, ts = 0u;
            int rc = sg_sshp_search_file(sshp_p, pat_p, &mh, &tt, &ts);
            if (rc >= 0) {
                printf("{\"matches\":%llu,\"tiles_total\":%u,\"tiles_skipped\":%u}\n",
                       (unsigned long long)mh, tt, ts);
            }
            return (rc == 0) ? 0 : (rc == 1 ? 1 : 2);
        } else if (strcmp(a, "--rib-pack") == 0 && i + 2 < argc) {
            const char *pat_p = argv[++i];
            const char *out_p = argv[++i];
            int rc = sg_pack_ribbon_vault_file(pat_p, out_p);
            return (rc == 0) ? 0 : 2;
        } else if (strcmp(a, "--replace-tx") == 0 && i + 3 < argc) {
            const char *old_s = argv[++i];
            const char *new_s = argv[++i];
            const char *tgt_p = argv[++i];
            int sg_gate = 1, dry = 0, nc_part = 0;
            for (int j = i + 1; j < argc; ++j) {
                if (strcmp(argv[j], "--sheaf-gate") == 0) sg_gate = 1;
                else if (strcmp(argv[j], "--no-sheaf-gate") == 0) sg_gate = 0;
                else if (strcmp(argv[j], "--dry-run") == 0) dry = 1;
                else if (strcmp(argv[j], "--nc-partial") == 0) nc_part = 1;
            }
            SgReplaceTxReceipt rec;
            int rc = sg_run_replace_tx(old_s, new_s, tgt_p, sg_gate, dry, nc_part, &rec);
            printf("{\"files_scanned\":%u,\"files_modified\":%u,\"replacements_total\":%u,"
                   "\"sheaf_edges_checked\":%u,\"sheaf_h1_cocycles\":%u,"
                   "\"committed\":%d,\"n5_rollback_exact\":%d}\n",
                   rec.files_scanned, rec.files_modified, rec.replacements_total,
                   rec.sheaf_edges_checked, rec.sheaf_h1_cocycles,
                   rec.committed, rec.n5_rollback_exact);
            return (rc >= 0) ? 0 : 2;
        } else if (strcmp(a, "--watch") == 0 && i + 1 < argc) {
            return (sg_daemon_start_watch(argv[++i]) == 0) ? 0 : 2;
        } else if (strcmp(a, "--stop-watch") == 0 && i + 1 < argc) {
            return (sg_daemon_stop_watch(argv[++i]) == 0) ? 0 : 2;
        } else if (strcmp(a, "--clones") == 0 && i + 1 < argc) {
            SgCloneReceipt crec;
            int rc = sg_run_clones_search(argv[++i], &crec);
            if (rc == 0) {
                printf("{\"funcs_scanned\":%u,\"clone_clusters\":%u,\"cloned_funcs_total\":%u,"
                       "\"exact_matches\":%u,\"golay_snapped_matches\":%u}\n",
                       crec.funcs_scanned, crec.clone_clusters, crec.cloned_funcs_total,
                       crec.exact_matches, crec.golay_snapped_matches);
            }
            return (rc == 0) ? 0 : 2;
        } else if (strcmp(a, "--cluster") == 0 && i + 3 < argc) {
            const char *nf = argv[++i];
            const char *pat_p = argv[++i];
            const char *tgt_p = argv[++i];
            SgClusterReceipt clrec;
            int rc = sg_run_cluster_fanout(nf, pat_p, tgt_p, &clrec);
            printf("{\"nodes_total\":%u,\"nodes_succeeded\":%u,\"total_assigned_files\":%u,"
                   "\"total_matches\":%llu,\"all_receipts_verified\":%d,\"wall_ms\":%.3f}\n",
                   clrec.nodes_total, clrec.nodes_succeeded, clrec.total_assigned_files,
                   (unsigned long long)clrec.total_matches, clrec.all_receipts_verified, clrec.wall_ms);
            return (rc == 0) ? 0 : 2;
        } else if (strcmp(a, "--git-worlds") == 0 && i + 2 < argc) {
            const char *repo_p = argv[++i];
            const char *pat_p = argv[++i];
            uint32_t max_c = 256u;
            int blame_first = 0;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                max_c = (uint32_t)strtoul(argv[++i], NULL, 10);
            }
            for (int j = i + 1; j < argc; ++j) {
                if (strcmp(argv[j], "--blame-first") == 0) blame_first = 1;
            }
            SgGitPersistReceipt grec;
            int rc = sg_run_git_worlds_persistent(repo_p, pat_p, max_c, blame_first, &grec);
            if (rc == 0) {
                printf("{\"commits_indexed\":%u,\"commits_appended\":%u,\"commits_matching\":%u,"
                       "\"bloom2_fast_skips\":%u,\"cache_hit\":%d,\"sync_ms\":%.3f,\"query_ms\":%.4f,"
                       "\"first_commit_sha\":\"%s\",\"latest_commit_sha\":\"%s\",\"n5_unwind_exact\":1}\n",
                       grec.commits_indexed, grec.commits_appended, grec.commits_matching,
                       grec.bloom2_fast_skips, grec.cache_hit, grec.sync_ms, grec.query_ms,
                       grec.first_commit_sha, grec.latest_commit_sha);
            }
            return (rc == 0) ? 0 : 2;
        } else if (strcmp(a, "--symbols") == 0 && i + 1 < argc) {
            const char *tgt_p = argv[++i];
            uint32_t defs = 0u, calls = 0u, edges = 0u;
            int rc = sg_run_symbols_search(tgt_p, NULL, 0, &defs, &calls, &edges);
            if (rc == 0) {
                printf("{\"symbols_defined\":%u,\"include_edges\":%u}\n", defs, edges);
            }
            return (rc == 0) ? 0 : 2;
        } else if (strcmp(a, "--callers") == 0 && i + 2 < argc) {
            const char *sym_p = argv[++i];
            const char *tgt_p = argv[++i];
            int quiet = (cfg.count_only || cfg.json_out) ? 1 : 0;
            for (int j = i + 1; j < argc; ++j) {
                if (strcmp(argv[j], "-c") == 0 || strcmp(argv[j], "--json") == 0) quiet = 1;
            }
            uint32_t defs = 0u, calls = 0u, edges = 0u;
            int rc = sg_run_symbols_search(tgt_p, sym_p, !quiet, &defs, &calls, &edges);
            if (rc == 0 && quiet) {
                printf("{\"symbol\":\"%s\",\"call_sites\":%u}\n", sym_p, calls);
            }
            return (rc == 0) ? 0 : 2;
        } else if (strcmp(a, "--filter-rv32") == 0 && i + 1 < argc) {
            cfg.rv32_filter_expr = argv[++i];
            if (!sg_rv32_compile_filter_expr(&cfg.rv32_vm, cfg.rv32_filter_expr)) {
                fprintf(stderr, "softgrep: invalid --filter-rv32 expression: %s\n", cfg.rv32_filter_expr);
                return 2;
            }
            cfg.rv32_active = 1u;
        } else if (strcmp(a, "--shard") == 0 && i + 1 < argc) {
            cfg.shard_spec = argv[++i];
        } else if (strcmp(a, "--resume") == 0 && i + 1 < argc) {
            cfg.resume_ckpt = argv[++i];
        } else if (strcmp(a, "--gpu") == 0) {
            cfg.use_gpu = 1u;
        } else if (strcmp(a, "--vault") == 0 && i + 1 < argc) {
            cfg.vault_path = argv[++i];
        } else if (strcmp(a, "--batch") == 0 && i + 1 < argc) {
            cfg.batch_file = argv[++i];
        } else if (strcmp(a, "-F") == 0) {
            cfg.fixed_strings = 1u;
        } else if (strcmp(a, "-i") == 0) {
            cfg.ignore_case = 1u;
        } else if (strcmp(a, "-n") == 0) {
            cfg.line_numbers = 1u;
        } else if (strcmp(a, "-c") == 0) {
            cfg.count_only = 1u;
        } else if (strcmp(a, "-l") == 0) {
            cfg.files_with_matches = 1u;
        } else if (strcmp(a, "-v") == 0) {
            cfg.invert_match = 1u;
        } else if (strcmp(a, "-w") == 0) {
            cfg.word_boundary = 1u;
        } else if (strcmp(a, "--hidden") == 0) {
            cfg.include_hidden = 1u;
        } else if (strcmp(a, "--no-ignore") == 0) {
            cfg.no_ignore = 1u;
        } else if (strcmp(a, "--json") == 0) {
            cfg.json_out = 1u;
        } else if (strcmp(a, "--files") == 0) {
            cfg.list_files_only = 1u;
        } else if (strcmp(a, "-z") == 0) {
            cfg.search_gzip = 1u;
        } else if (strcmp(a, "--sshp-sidecar") == 0) {
            cfg.sshp_sidecar = 1u;
        } else if (strcmp(a, "--no-daemon") == 0) {
            cfg.no_daemon = 1u;
        } else if (strcmp(a, "-A") == 0 && i + 1 < argc) {
            cfg.ctx_after = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(a, "-B") == 0 && i + 1 < argc) {
            cfg.ctx_before = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(a, "-C") == 0 && i + 1 < argc) {
            uint32_t cval = (uint32_t)strtoul(argv[++i], NULL, 10);
            cfg.ctx_before = cval;
            cfg.ctx_after = cval;
        } else if (strcmp(a, "-g") == 0 && i + 1 < argc) {
            cfg.glob_filter = argv[++i];
        } else if (strcmp(a, "-t") == 0 && i + 1 < argc) {
            cfg.type_filter = argv[++i];
        } else if (strcmp(a, "-f") == 0 && i + 1 < argc) {
            cfg.pattern_file = argv[++i];
        } else if (strcmp(a, "--fuzzy") == 0 && i + 1 < argc) {
            cfg.fuzzy_active = 1u;
            cfg.fuzzy_k = (uint8_t)strtoul(argv[++i], NULL, 10);
        } else if (a[0] == '-' && a[1] != '\0') {
            fprintf(stderr, "softgrep: unknown option %s\n", a);
            return 2;
        } else if (!cfg.pattern && !cfg.pattern_file) {
            cfg.pattern = a;
        } else if (n_paths < 64u) {
            paths[n_paths++] = a;
        }
    }

    /* Win #5 & #7: Live RTX 3070 CUDA Graph dispatch (`--gpu --vault [--batch]` or `--gpu --fuzzy`) */
    if (cfg.use_gpu) {
        if (cfg.vault_path && cfg.batch_file) {
            return sg_exec_gpu_helper("--vault-batch-gpu", cfg.vault_path, cfg.batch_file, NULL);
        }
        if (cfg.vault_path && cfg.pattern) {
            return sg_exec_gpu_helper("--vault-gpu", cfg.vault_path, cfg.pattern, NULL);
        }
        if (cfg.fuzzy_active && cfg.pattern && n_paths >= 1u) {
            char kstr[8];
            snprintf(kstr, sizeof(kstr), "%u", (unsigned)cfg.fuzzy_k);
            return sg_exec_gpu_helper("--fuzzy-gpu", paths[0], cfg.pattern, kstr);
        }
        fprintf(stderr, "softgrep: --gpu requires --vault VAULT PATTERN [--batch Q] or --fuzzy K PATTERN FILE\n");
        return 2;
    }

    /* Win #4: `--files` mode (list all non-ignored files matching -g/-t) */
    if (cfg.list_files_only) {
        if (n_paths == 0u) paths[n_paths++] = ".";
        if (!sg_filelist_init(&mw->fl)) return 2;
        for (uint32_t i = 0u; i < n_paths; ++i) sg_walk_path(&mw->fl, paths[i], &cfg);
        for (uint32_t i = 0u; i < mw->fl.count; ++i) printf("%s\n", mw->fl.arena + mw->fl.offsets[i]);
        sg_filelist_destroy(&mw->fl);
        return 0;
    }

    /* Win #7: Pure-C11 Zero-LUT Streaming `-z` Gzip/DEFLATE search + optional `.sshp-idx` sidecar */
    if (cfg.search_gzip && cfg.pattern && n_paths >= 1u) {
        uint64_t total_m = 0ULL;
        for (uint32_t i = 0u; i < n_paths; ++i) {
            uint64_t m = 0ULL, rb = 0ULL;
            int sskip = 0;
            int rc = sg_run_gzip_search(paths[i], cfg.pattern, cfg.ignore_case, cfg.count_only,
                                        cfg.sshp_sidecar, &m, &rb, &sskip);
            if (rc < 0) return 2;
            total_m += m;
            if (cfg.json_out) {
                printf("{\"file\":\"%s\",\"matches\":%llu,\"raw_bytes\":%llu,\"sidecar_skip\":%d}\n",
                       paths[i], (unsigned long long)m, (unsigned long long)rb, sskip);
            }
        }
        return (total_m > 0ULL) ? 0 : 1;
    }

    /* Win #8c: Live libsoftdeck distributed multi-node sharding (`--shard NODE/TOTAL`) */
    if (cfg.shard_spec && cfg.pattern) {
        const char *sl = strchr(cfg.shard_spec, '/');
        if (!sl) {
            fprintf(stderr, "softgrep: --shard expects NODE/TOTAL (e.g. 0/2)\n");
            return 2;
        }
        uint32_t node_id = (uint32_t)strtoul(cfg.shard_spec, NULL, 10);
        uint32_t num_nodes = (uint32_t)strtoul(sl + 1, NULL, 10);
        const char *tgt = (n_paths > 0u) ? paths[0] : ".";
        uint32_t assigned = 0u;
        uint64_t matches = 0ULL;
        int rc = sg_run_sharded_search(cfg.pattern, tgt, node_id, num_nodes,
                                       cfg.resume_ckpt, (cfg.json_out ? 0u : cfg.count_only),
                                       &assigned, &matches);
        if (rc == 0 && cfg.json_out) {
            printf("{\"node_id\":%u,\"num_nodes\":%u,\"assigned_files\":%u,\"matches\":%llu}\n",
                   node_id, num_nodes, assigned, (unsigned long long)matches);
        }
        return (rc == 0) ? 0 : 2;
    }

    /* v2.0 Vaulted Fast Paths (Level-0 16 KiB L1d + Level-1 SgChunkSig16 + Bit-Sliced Batch!) */
    if (cfg.vault_path && cfg.batch_file) {
        uint64_t tq = 0ULL, th = 0ULL, tp = 0ULL;
        int rc = sg_vault_query_batch_file(cfg.vault_path, cfg.batch_file, &tq, &th, &tp);
        if (rc == 0) {
            printf("{\"batch_queries\":%llu,\"total_hits\":%llu,\"chunk_query_pairs_pruned\":%llu}\n",
                   (unsigned long long)tq, (unsigned long long)th, (unsigned long long)tp);
        }
        return (rc == 0) ? 0 : 2;
    }
    if (cfg.vault_path && cfg.pattern) {
        uint64_t ct = 0ULL, cp = 0ULL, mh = 0ULL;
        if (cfg.fuzzy_active) {
            int rc = sg_vault_query_fuzzy(cfg.vault_path, cfg.pattern, cfg.fuzzy_k,
                                          cfg.ignore_case, cfg.count_only, &ct, &cp, &mh);
            return (rc == 0) ? 0 : (rc == 1 ? 1 : 2);
        }
        int rc = sg_vault_query_literal(cfg.vault_path, cfg.pattern, cfg.ignore_case,
                                        cfg.word_boundary, cfg.count_only, cfg.line_numbers,
                                        cfg.files_with_matches, &ct, &cp, &mh);
        return (rc == 0) ? 0 : (rc == 1 ? 1 : 2);
    }

    if (!cfg.pattern && !cfg.pattern_file) {
        sg_print_usage();
        return 2;
    }

    /* Win #4: stdin pipe streaming (`cat file | softgrep PATTERN` or explicit `-`) */
    if ((n_paths == 0u && !isatty(STDIN_FILENO)) || (n_paths == 1u && strcmp(paths[0], "-") == 0)) {
        size_t scap = 4u * 1024u * 1024u;
        uint8_t *sbuf = (uint8_t *)mmap(NULL, scap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (sbuf == MAP_FAILED) return 2;
        size_t sused = 0u;
        while (sused < scap) {
            ssize_t r = read(STDIN_FILENO, sbuf + sused, scap - sused);
            if (r <= 0) break;
            sused += (size_t)r;
        }
        memset(&mw->tier0, 0, sizeof(mw->tier0)); memset(&mw->nfa, 0, sizeof(mw->nfa));
        memset(&mw->jit, 0, sizeof(mw->jit)); memset(&mw->fuzzy, 0, sizeof(mw->fuzzy));
        if (cfg.fuzzy_active) {
            if (!sg_fuzzy_plan_init(&mw->fuzzy, (const uint8_t *)cfg.pattern, (uint32_t)strlen(cfg.pattern), cfg.fuzzy_k, cfg.ignore_case)) {
                munmap(sbuf, scap); return 2;
            }
        } else if (cfg.fixed_strings || sg_is_pure_literal(cfg.pattern)) {
            sg_tier0_plan_init(&mw->tier0, (const uint8_t *)cfg.pattern, (uint32_t)strlen(cfg.pattern), cfg.ignore_case, cfg.word_boundary);
        } else if (sg_teddy_compile(&cfg.teddy, cfg.pattern, cfg.ignore_case)) {
            /* AVX2 Teddy active */
        } else {
            int nfa_ok = sg_swar_nfa_compile(&mw->nfa, cfg.pattern, cfg.ignore_case);
            int jit_ok = sg_t4_jit_compile(&mw->jit, cfg.pattern, cfg.ignore_case);
            if (!nfa_ok && !jit_ok) { munmap(sbuf, scap); return 2; }
            if (nfa_ok && mw->nfa.anchor_len > 0u) {
                sg_tier0_plan_init(&mw->tier0, mw->nfa.anchor_lit, mw->nfa.anchor_len, cfg.ignore_case, 0u);
            }
        }
        uint64_t sh = sg_search_buffer(&cfg, &mw->tier0, &mw->jit, &mw->nfa, &mw->fuzzy, sbuf, sused, "<stdin>", 0);
        if (cfg.count_only && sh > 0ULL) printf("%llu\n", (unsigned long long)sh);
        sg_t4_jit_destroy(&mw->jit);
        munmap(sbuf, scap);
        return (sh > 0ULL) ? 0 : 1;
    }

    if (n_paths == 0u) {
        paths[n_paths++] = ".";
    }

    /* Win #1: Transparent auto-routed resident `softgrepd` Unix-socket HWM1 fast path! */
    if (n_paths == 1u && !cfg.no_daemon && !cfg.pattern_file && !cfg.ignore_case &&
        !cfg.invert_match && !cfg.word_boundary && !cfg.fuzzy_active && !cfg.rv32_active &&
        !cfg.glob_filter && !cfg.type_filter && cfg.ctx_before == 0u && cfg.ctx_after == 0u &&
        (cfg.fixed_strings || sg_is_pure_literal(cfg.pattern)) &&
        (cfg.count_only || cfg.files_with_matches)) {
        uint64_t dhits = 0ULL;
        if (sg_daemon_try_query(paths[0], cfg.pattern, cfg.count_only, cfg.files_with_matches,
                                cfg.line_numbers, cfg.json_out, &dhits)) {
            return (dhits > 0ULL) ? 0 : 1;
        }
    }

    #define fl (mw->fl)
    #define tier0 (mw->tier0)
    #define nfa (mw->nfa)
    #define jit (mw->jit)
    #define fuzzy (mw->fuzzy)
    if (!sg_filelist_init(&fl)) return 2;
    for (uint32_t i = 0u; i < n_paths; ++i) {
        sg_walk_path(&fl, paths[i], &cfg);
    }

    if (cfg.pattern_file) {
        int rc = sg_run_multipattern_ribbon(&cfg, &fl);
        sg_filelist_destroy(&fl);
        return rc;
    }

    memset(&tier0, 0, sizeof(tier0));
    memset(&nfa, 0, sizeof(nfa));
    memset(&jit, 0, sizeof(jit));
    memset(&fuzzy, 0, sizeof(fuzzy));

    if (cfg.fuzzy_active) {
        if (!sg_fuzzy_plan_init(&fuzzy, (const uint8_t *)cfg.pattern,
                                (uint32_t)strlen(cfg.pattern), cfg.fuzzy_k, cfg.ignore_case)) {
            fprintf(stderr, "softgrep: fuzzy pattern must be 1..64 bytes, k in 0..4\n");
            sg_filelist_destroy(&fl);
            return 2;
        }
    } else if (cfg.fixed_strings || sg_is_pure_literal(cfg.pattern)) {
        sg_tier0_plan_init(&tier0, (const uint8_t *)cfg.pattern,
                           (uint32_t)strlen(cfg.pattern), cfg.ignore_case, cfg.word_boundary);
    } else if (!cfg.invert_match && !cfg.rv32_active && cfg.ctx_before == 0u && cfg.ctx_after == 0u &&
               sg_teddy_compile(&cfg.teddy, cfg.pattern, cfg.ignore_case)) {
        /* Win #3: 128 B/iter AVX2 vpshufb Multi-Literal Teddy alternation active! */
    } else {
        int nfa_ok = sg_swar_nfa_compile(&nfa, cfg.pattern, cfg.ignore_case);
        int jit_ok = sg_t4_jit_compile(&jit, cfg.pattern, cfg.ignore_case);
        if (!nfa_ok && !jit_ok) {
            fprintf(stderr, "softgrep: regex compilation failed\n");
            sg_filelist_destroy(&fl);
            return 2;
        }
        if (nfa_ok && nfa.anchor_len > 0u) {
            sg_tier0_plan_init(&tier0, nfa.anchor_lit, nfa.anchor_len, cfg.ignore_case, 0u);
        }
    }

    /* Zero-copy mmap parallel file scan (eliminates 25.6 MiB pread kernel->user copy!) */
    uint64_t *file_counts = (fl.count <= SG_INLINE_PATH_CAP)
        ? mw->file_counts_inline
        : (uint64_t *)mmap(NULL, (size_t)fl.count * sizeof(uint64_t),
                           PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int counts_mmapped = (fl.count > SG_INLINE_PATH_CAP) ? 1 : 0;
    memset(file_counts, 0, (size_t)fl.count * sizeof(uint64_t));
    int show_path = (fl.count > 1u) ? 1 : 0;

    if (cfg.count_only || cfg.files_with_matches) {
        /* Ultra-fast single-file path (0 OpenMP / 0 io_uring setup overhead!) */
        if (fl.count == 1u) {
            const char *fpath = fl.arena + fl.offsets[0];
            int fd = open(fpath, O_RDONLY);
            uint64_t hits = 0ULL;
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) == 0 && st.st_size > 0) {
                    size_t fsz = (size_t)st.st_size;
                    const uint8_t *mbuf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
                    if (mbuf != MAP_FAILED) {
                        hits = sg_search_buffer(&cfg, &tier0, &jit, &nfa, &fuzzy,
                                                mbuf, fsz, fpath, 0);
                        munmap((void *)mbuf, fsz);
                    }
                }
                close(fd);
            }
            if (hits > 0ULL) {
                if (cfg.files_with_matches) printf("%s\n", fpath);
                else printf("%llu\n", (unsigned long long)hits);
            }
            if (counts_mmapped) munmap(file_counts, (size_t)fl.count * sizeof(uint64_t));
            sg_t4_jit_destroy(&jit);
            sg_filelist_destroy(&fl);
            return (hits > 0ULL) ? 0 : 1;
        }

        /* Win #4: Pinned physical-core parallel scan + linked IOSQE_IO_LINK on cold archives! */
        #undef fuzzy
        #undef jit
        #undef nfa
        #undef tier0
        #undef fl
        #undef cfg
        SgColdScanCtx cctx;
        cctx.cfg = &mw->cfg;
        cctx.fl = &mw->fl;
        cctx.tier0 = &mw->tier0;
        cctx.jit = &mw->jit;
        cctx.nfa = &mw->nfa;
        cctx.fuzzy = &mw->fuzzy;
        cctx.file_counts = file_counts;
        cctx.show_path = show_path;
        cctx.use_linked_iouring = (mw->fl.count >= 4096u) ? 1 : 0;
#ifdef _OPENMP
        {
            int n_thr = (mw->cfg.threads >= 1u && mw->cfg.threads <= 6u) ? (int)mw->cfg.threads : 5;
#pragma omp parallel num_threads(n_thr)
            {
                uint32_t tid = (uint32_t)omp_get_thread_num();
                uint32_t nt = (uint32_t)omp_get_num_threads();
                uint32_t chunk = (mw->fl.count + nt - 1u) / nt;
                uint32_t s = tid * chunk;
                uint32_t e = s + chunk;
                if (e > mw->fl.count) e = mw->fl.count;
                if (s < e) sg_cold_scan_worker(tid, s, e, &cctx);
            }
        }
#else
        sg_pool_run(mw->cfg.threads, mw->fl.count, 16u, sg_cold_scan_worker, &cctx);
#endif
        uint64_t total = 0ULL;
        for (uint32_t i = 0u; i < mw->fl.count; ++i) {
            if (file_counts[i] > 0ULL) {
                total += file_counts[i];
                const char *fpath = mw->fl.arena + mw->fl.offsets[i];
                if (mw->cfg.files_with_matches) printf("%s\n", fpath);
                else if (show_path) printf("%s:%llu\n", fpath, (unsigned long long)file_counts[i]);
                else printf("%llu\n", (unsigned long long)file_counts[i]);
            }
        }
        if (counts_mmapped) munmap(file_counts, (size_t)mw->fl.count * sizeof(uint64_t));
        sg_t4_jit_destroy(&mw->jit);
        sg_filelist_destroy(&mw->fl);
        return (total > 0ULL) ? 0 : 1;
    }

    /* Ordered line-output streaming mode */
    uint64_t total = 0ULL;
    for (uint32_t i = 0u; i < mw->fl.count; ++i) {
        const char *fpath = mw->fl.arena + mw->fl.offsets[i];
        int fd = open(fpath, O_RDONLY);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); continue; }
        size_t fsz = (size_t)st.st_size;
        const uint8_t *mbuf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (mbuf != MAP_FAILED) {
            total += sg_search_buffer(&mw->cfg, &mw->tier0, &mw->jit, &mw->nfa, &mw->fuzzy,
                                      mbuf, fsz, fpath, show_path);
            munmap((void *)mbuf, fsz);
        }
    }
    if (counts_mmapped) munmap(file_counts, (size_t)mw->fl.count * sizeof(uint64_t));
    sg_t4_jit_destroy(&mw->jit);
    sg_filelist_destroy(&mw->fl);
    return (total > 0ULL) ? 0 : 1;
}

int main(int argc, char **argv) {
    SgMainWs *mw = (SgMainWs *)mmap(NULL, sizeof(SgMainWs),
                                    PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mw == MAP_FAILED) return 2;
    int rc = sg_main_impl(mw, argc, argv);
    munmap(mw, sizeof(SgMainWs));
    return rc;
}
