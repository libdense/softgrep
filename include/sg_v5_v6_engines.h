/*
 * sg_v5_v6_engines.h — Tier 1 (v5.0 Wins #1-#4) + Tier 2 (v6.0 Wins #5-#8) POD ABIs & APIs
 *
 *   - Win #1: Transparent Auto-Routed `softgrepd` Unix-Socket HWM1 Protocol
 *   - Win #2: Persistent Incremental `.gitw.hwm1` Git Time-Travel Vault + `--blame-first`
 *   - Win #3: AVX2 `vpshufb` Multi-Literal "Teddy" Alternation Engine
 *   - Win #4: Zero-LUT `.gitignore` / Glob / File-Type Filter & Context Line Helpers
 *   - Win #6: Zero-Token Structural Code-Clone Hunter (`--clones`, Binary Golay [24,12,8])
 *   - Win #7: Freestanding Pure-C11 Zero-LUT Streaming `-z` Gzip/DEFLATE + `.sshp-idx` Sidecar
 *   - Win #8: Live Multi-Node `--cluster nodes.txt` `libsoftdeck` Fan-Out Coordinator
 *
 * Strictly Pure-Softspace / Pure-Softerspace:
 *   - Zero static LUTs >= 16 entries, zero hot malloc/fopen, zero FMA, _Static_assert locked.
 */
#ifndef SG_V5_V6_ENGINES_H
#define SG_V5_V6_ENGINES_H

#include "softgrep_abi.h"
#include "sg_vault_pyramid.h"
#include "sg_simd_tier0.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Win #1: Transparent Auto-Routed `softgrepd` Unix-Socket HWM1 Protocol
 * ============================================================================ */

#define SG_DAEMON_SOCK_K0   0x534744534F434BULL
#define SG_DAEMON_SOCK_K1   0x9E3779B97F4A7C15ULL

/* Deterministic socket path for a watched directory: /tmp/softgrepd_<hex16>.sock */
void sg_daemon_socket_path(const char *dir_path, char *out_path, size_t out_cap);

/* Try routing a literal query transparently to a running `softgrepd` for `dir_path`.
 * Returns 1 if served by live daemon (hits written to *out_hits), 0 if no daemon running. */
int sg_daemon_try_query(const char *dir_path, const char *pattern,
                        uint8_t count_only, uint8_t files_with_matches,
                        uint8_t line_numbers, uint8_t json_out,
                        uint64_t *out_hits);

/* Start or stop a resident `softgrepd` background daemon for `dir_path` */
int sg_daemon_start_watch(const char *dir_path);
int sg_daemon_stop_watch(const char *dir_path);

/* ============================================================================
 * Win #2: Persistent Incremental `.gitw.hwm1` Git Time-Travel Vault + `--blame-first`
 * ============================================================================ */

#define SG_GITW_MAGIC 0x31575447u /* "GTW1" LE */

typedef struct {
    uint32_t magic;            /* SG_GITW_MAGIC */
    uint32_t version;          /* 1 */
    uint32_t num_commits;
    uint32_t slab_bytes;
    uint32_t blooms_off;       /* SgChunkBloom128[num_commits] */
    uint32_t metas_off;        /* uint32_t off[num_commits] + len[num_commits] */
    uint32_t shas_off;         /* char sha[num_commits][16] */
    uint32_t slab_off;         /* uint8_t diff_slab[slab_bytes] */
    uint64_t l1_seal_lo;       /* L1 additive 128-bit seal */
    uint64_t l1_seal_hi;
    char     head_sha[12];     /* First 12 hex chars of indexed HEAD */
    uint32_t mac32;            /* Inbound IMP-3 MAC32 */
} SgGitWorldHdr64;
SG_STATIC_ASSERT(sizeof(SgGitWorldHdr64) == 64u, "AP-2: SgGitWorldHdr64 must be exact 64 B");

SG_HD uint32_t sg_gitw_hdr_mac32(const SgGitWorldHdr64 *h) {
    uint32_t m0 = sg_imp3_mac32_words(h->magic, h->version, h->num_commits, h->slab_bytes,
                                      SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
    uint32_t m1 = sg_imp3_mac32_words(h->blooms_off, h->metas_off, h->shas_off, h->slab_off ^ m0,
                                      SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
    return sg_imp3_mac32_words((uint32_t)h->l1_seal_lo, (uint32_t)h->l1_seal_hi,
                               (uint32_t)(uint8_t)h->head_sha[0] | ((uint32_t)(uint8_t)h->head_sha[1] << 8u),
                               m1, SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
}

SG_HD int sg_gitw_bounds_ok(const SgGitWorldHdr64 *h, size_t fsz) {
    if (!h || h->magic != SG_GITW_MAGIC || h->version != 1u || fsz < sizeof(SgGitWorldHdr64)) return 0;
    if (sg_gitw_hdr_mac32(h) != h->mac32) return 0;
    uint64_t b_sz = (uint64_t)h->num_commits * (uint64_t)sizeof(SgChunkBloom128);
    uint64_t m_sz = (uint64_t)h->num_commits * 2ULL * sizeof(uint32_t);
    uint64_t s_sz = (uint64_t)h->num_commits * 16ULL;
    uint64_t d_sz = (uint64_t)h->slab_bytes;
    if ((uint64_t)h->blooms_off > (uint64_t)fsz || b_sz > (uint64_t)fsz - (uint64_t)h->blooms_off) return 0;
    if ((uint64_t)h->metas_off > (uint64_t)fsz || m_sz > (uint64_t)fsz - (uint64_t)h->metas_off) return 0;
    if ((uint64_t)h->shas_off > (uint64_t)fsz || s_sz > (uint64_t)fsz - (uint64_t)h->shas_off) return 0;
    if ((uint64_t)h->slab_off > (uint64_t)fsz || d_sz > (uint64_t)fsz - (uint64_t)h->slab_off) return 0;
    return 1;
}

typedef struct {
    uint32_t commits_indexed;
    uint32_t commits_appended;
    uint32_t commits_matching;
    uint32_t bloom2_fast_skips;
    int      cache_hit;
    double   sync_ms;
    double   query_ms;
    char     first_commit_sha[16];
    char     latest_commit_sha[16];
} SgGitPersistReceipt;

int sg_run_git_worlds_persistent(const char *repo_dir, const char *pattern,
                                 uint32_t max_commits, int blame_first,
                                 SgGitPersistReceipt *out_rec);

/* ============================================================================
 * Win #3: AVX2 `vpshufb` Multi-Literal "Teddy" Alternation Plan (`p1|p2|...|pK`)
 * ============================================================================ */

#define SG_TEDDY_MAX_ALTS 64u

typedef struct {
    SgNibbleMask64 nib;                   /* 64 B AVX2 vpshufb 2-nibble union mask (Lean Thm 18!) */
    const uint8_t *alts[SG_TEDDY_MAX_ALTS];
    uint32_t       lens[SG_TEDDY_MAX_ALTS];
    uint32_t       n_alts;
    uint32_t       min_len;
    uint8_t        ignore_case;
    uint8_t        active;
} SgTeddyPlan;

/* Detect pure top-level literal alternation `p1|p2|...|pK` (2 <= K <= 64, min_len >= 2).
 * Returns 1 if Teddy plan compiled, 0 otherwise. */
int sg_teddy_compile(SgTeddyPlan *tp, const char *pattern, uint8_t ignore_case);

/* Scan buffer with 128 B/iter AVX2 vpshufb Teddy pre-filter + exact verification */
uint64_t sg_teddy_scan_lines(const SgTeddyPlan *tp, const uint8_t *buf, size_t len,
                             uint8_t count_only, uint8_t files_with_matches,
                             uint8_t line_numbers, uint8_t json_out,
                             const char *path, int show_path);

/* ============================================================================
 * Win #4: Zero-LUT `.gitignore` / Glob / File-Type Filter
 * ============================================================================ */

#define SG_GITIGNORE_MAX_RULES 128u

typedef struct {
    char     patterns[SG_GITIGNORE_MAX_RULES][64];
    uint8_t  dir_only[SG_GITIGNORE_MAX_RULES];
    uint8_t  negated[SG_GITIGNORE_MAX_RULES];
    uint32_t count;
} SgGitIgnoreSet;
SG_STATIC_ASSERT(sizeof(SgGitIgnoreSet) <= 12288u, "AP-1: SgGitIgnoreSet fits <= 12 KiB L1d");

int  sg_glob_match(const char *pat, const char *str);
void sg_gitignore_load_dir(SgGitIgnoreSet *gi, const char *dir_path);
int  sg_gitignore_is_ignored(const SgGitIgnoreSet *gi, const char *name, int is_dir);
int  sg_filetype_matches(const char *type_name, const char *filename);

/* ============================================================================
 * Win #6: Zero-Token Structural Code-Clone Hunter (`--clones`, Binary Golay [24,12,8])
 * ============================================================================ */

typedef struct {
    uint32_t funcs_scanned;
    uint32_t clone_clusters;
    uint32_t cloned_funcs_total;
    uint32_t exact_matches;
    uint32_t golay_snapped_matches;
} SgCloneReceipt;

int sg_run_clones_search(const char *target_path, SgCloneReceipt *out_rec);

/* ============================================================================
 * Win #7: Pure-C11 Zero-LUT Streaming `-z` Gzip/DEFLATE + `.sshp-idx` Sidecar
 * ============================================================================ */

#define SG_ZIDX_MAGIC 0x3158445Au /* "ZDX1" LE */

typedef struct {
    uint32_t magic;            /* SG_ZIDX_MAGIC */
    uint32_t num_chunks;
    uint64_t gz_size;
    uint64_t gz_mtime_ns;
    uint64_t raw_bytes;
    uint32_t blooms_off;       /* SgChunkBloom128[num_chunks] */
    uint32_t mac32;
} SgGzipSidecarHdr40;
SG_STATIC_ASSERT(sizeof(SgGzipSidecarHdr40) == 40u, "AP-2: SgGzipSidecarHdr40 must be exact 40 B");

/* Search a real .gz archive with zero-dep pure-C11 streaming DEFLATE (64 KiB ring buffer,
 * 0 static LUTs, 0 hot malloc) + optional .sshp-idx sidecar caching! */
int sg_run_gzip_search(const char *gz_path, const char *pattern, uint8_t ignore_case,
                       uint8_t count_only, int use_sidecar,
                       uint64_t *out_matches, uint64_t *out_raw_bytes, int *out_sidecar_skip);

/* ============================================================================
 * Win #8: Live Multi-Node `--cluster nodes.txt` `libsoftdeck` Fan-Out Coordinator
 * ============================================================================ */

typedef struct {
    uint32_t nodes_total;
    uint32_t nodes_succeeded;
    uint32_t total_assigned_files;
    uint64_t total_matches;
    int      all_receipts_verified;
    double   wall_ms;
} SgClusterReceipt;

int sg_run_cluster_fanout(const char *nodes_file, const char *pattern,
                          const char *target_path, SgClusterReceipt *out_rec);

#ifdef __cplusplus
}
#endif

#endif /* SG_V5_V6_ENGINES_H */
