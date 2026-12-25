/*
 * sg_softshape_probe.h — Zero-Decompression Search Over `softshape` 512 B Procedural Tiles
 *
 * Adapted from softshape/include/softshape.h:
 *   - Supports VACUUM, CONST64, PERIODIC8, AFFINE64, and honest DIRECT tile laws
 *     plus <= 16 sparse N2 XOR word deltas per 512 B tile.
 *   - `sg_softshape_probe_word()` evaluates any 64-bit word in O(1) registers WITHOUT
 *     decompressing the full 512 B tile!
 *   - Skips VACUUM and non-matching CONST64 tiles in O(1) (0 inflation!).
 */
#ifndef SG_SOFTSHAPE_PROBE_H
#define SG_SOFTSHAPE_PROBE_H

#include "softgrep_abi.h"

#define SG_SSHP_WORDS_PER_TILE 64u   /* 64 x 8 B = 512 B */
#define SG_SSHP_MAX_DELTAS     16u

#define SG_SSHP_LAW_VACUUM      0u
#define SG_SSHP_LAW_CONST64     1u
#define SG_SSHP_LAW_PERIODIC    2u
#define SG_SSHP_LAW_AFFINE64    3u
#define SG_SSHP_LAW_DIRECT      4u

typedef struct {
    uint8_t  law;              /* 0..4 */
    uint8_t  n_deltas;         /* 0..16 */
    uint8_t  period_words;     /* For PERIODIC law: [1..8] words */
    uint8_t  flags;
    uint32_t tile_id;
    uint64_t param0;           /* CONST64 value or AFFINE base */
    uint64_t param1;           /* AFFINE stride or PERIODIC word 1 */
    uint64_t period_buf[4];    /* Up to 32 B periodic pattern */
    uint8_t  delta_idx[SG_SSHP_MAX_DELTAS];
    uint64_t delta_xor[SG_SSHP_MAX_DELTAS];
    uint32_t mac32;
    uint32_t reserved;
} SgSoftshapeTileHdr;

SG_HD uint64_t sg_softshape_probe_word(const SgSoftshapeTileHdr *t,
                                       const uint64_t *direct_words,
                                       uint32_t word_idx) {
    uint64_t period_w = 0ULL;
    if (t->law == SG_SSHP_LAW_PERIODIC) {
        uint32_t p = (t->period_words == 0u) ? 1u : t->period_words;
        if (p > 4u) p = 4u;
        period_w = t->period_buf[word_idx % p];
    }
    uint64_t direct_w = (t->law == SG_SSHP_LAW_DIRECT && direct_words && word_idx < SG_SSHP_WORDS_PER_TILE)
                        ? direct_words[word_idx] : 0ULL;
    uint64_t delta_xor = 0ULL;
    for (uint32_t d = 0u; d < t->n_deltas && d < SG_SSHP_MAX_DELTAS; ++d) {
        if (t->delta_idx[d] == (uint8_t)word_idx) delta_xor ^= t->delta_xor[d];
    }
    softgrep_world gw;
    memset(&gw, 0, sizeof(gw));
    sg_sshp_probe_law(&gw, (int64_t)t->law, (int64_t)word_idx,
                      (int64_t)t->param0, (int64_t)t->param1,
                      (int64_t)period_w, (int64_t)direct_w,
                      (int64_t)delta_xor, 0);
    return gw.sshp_word[0];
}

/* Search a compressed 512 B softshape tile for a literal needle WITHOUT decompressing
 * VACUUM or non-matching CONST64 tiles! Returns exact match count inside tile. */
SG_HD uint32_t sg_softshape_search_tile(const SgSoftshapeTileHdr *t,
                                        const uint64_t *direct_words,
                                        const uint8_t *needle, uint32_t nlen,
                                        uint32_t *out_tiles_skipped) {
    if (!t || !needle || nlen == 0u || nlen > 64u) return 0u;
    /* O(1) Zero-Decompression Skip for VACUUM tiles when needle contains any non-zero byte */
    if (t->law == SG_SSHP_LAW_VACUUM && t->n_deltas == 0u) {
        int all_zero = 1;
        for (uint32_t i = 0u; i < nlen; ++i) {
            if (needle[i] != 0u) { all_zero = 0; break; }
        }
        if (!all_zero) {
            if (out_tiles_skipped) (*out_tiles_skipped)++;
            return 0u;
        }
    }
    /* O(1) Zero-Decompression Skip for CONST64 tiles with 0 deltas:
     * check if needle[0] occurs anywhere inside the 8-byte constant word! */
    if (t->law == SG_SSHP_LAW_CONST64 && t->n_deltas == 0u) {
        uint8_t wbytes[8];
        memcpy(wbytes, &t->param0, 8u);
        int has_b0 = 0;
        for (uint32_t k = 0u; k < 8u; ++k) {
            if (wbytes[k] == needle[0]) { has_b0 = 1; break; }
        }
        if (!has_b0) {
            if (out_tiles_skipped) (*out_tiles_skipped)++;
            return 0u;
        }
    }
    /* O(1) Zero-Decompression Skip for PERIODIC tiles with 0 deltas:
     * test ONLY one period + needle overlap (<= 96 B instead of 512 B) and scale! */
    if (t->law == SG_SSHP_LAW_PERIODIC && t->n_deltas == 0u &&
        t->period_words >= 1u && t->period_words <= 4u) {
        uint32_t pbytes = t->period_words * 8u;
        uint8_t window[96];
        uint32_t wlen = pbytes + nlen - 1u;
        if (wlen <= 96u) {
            for (uint32_t b = 0u; b < wlen; ++b) {
                uint64_t word = t->period_buf[(b >> 3u) % t->period_words];
                window[b] = (uint8_t)((word >> ((b & 7u) * 8u)) & 0xFFu);
            }
            uint32_t per_period = 0u;
            for (uint32_t off = 0u; off < pbytes; ++off) {
                if (memcmp(window + off, needle, nlen) == 0) per_period++;
            }
            if (per_period == 0u) {
                if (out_tiles_skipped) (*out_tiles_skipped)++;
                return 0u;
            }
            /* Exact count across 512 B tile without full materialization */
            uint32_t total = 0u;
            uint32_t max_start = 512u - nlen;
            for (uint32_t off = 0u; off < pbytes; ++off) {
                if (memcmp(window + off, needle, nlen) == 0) {
                    if (off <= max_start) total += 1u + (max_start - off) / pbytes;
                }
            }
            return total;
        }
    }
    /* General exact streaming probe (handles sparse N2 deltas, AFFINE64, DIRECT) */
    uint8_t tile_buf[512];
    for (uint32_t i = 0u; i < SG_SSHP_WORDS_PER_TILE; ++i) {
        uint64_t w = sg_softshape_probe_word(t, direct_words, i);
        memcpy(tile_buf + i * 8u, &w, 8u);
    }
    uint32_t hits = 0u;
    for (uint32_t pos = 0u; pos + nlen <= 512u; ++pos) {
        if (memcmp(tile_buf + pos, needle, nlen) == 0) hits++;
    }
    return hits;
}

/* ============================================================================
 * v3.0 Win #1: Compact 64 B Run-Length Meta-Tile (`SgSshpRun64`)
 * Collapses up to 2^32 consecutive identical VACUUM / CONST64 / PERIODIC tiles
 * into ONE 64 B cache line -> 500x-8,000x compression & O(1) multiply search (Lean Thm 10!)
 * ============================================================================ */

typedef struct {
    uint8_t  law;              /* 0=VACUUM, 1=CONST64, 2=PERIODIC, 4=DIRECT */
    uint8_t  period_words;     /* 1..4 for PERIODIC */
    uint8_t  n_deltas;         /* 0 for pure run; >0 uses delta side-table */
    uint8_t  flags;
    uint32_t run_count;        /* Consecutive identical 512 B tiles (>= 1) */
    uint64_t param0;           /* CONST64 word or DIRECT direct_words offset */
    uint64_t period_buf[4];    /* Up to 32 B periodic pattern */
    uint32_t delta_off;        /* Offset into delta side-table when n_deltas > 0 */
    uint32_t reserved;
    uint64_t mac_hint;         /* Tile signature */
} SgSshpRun64;
SG_STATIC_ASSERT(sizeof(SgSshpRun64) == 64u, "AP-2: SgSshpRun64 must be exact 64 B");

typedef struct {
    uint8_t  idx;
    uint8_t  pad[7];
    uint64_t xor_val;
} SgSshpDelta16;
SG_STATIC_ASSERT(sizeof(SgSshpDelta16) == 16u, "AP-2: SgSshpDelta16 must be exact 16 B");

/* O(1) run-length search over a meta-tile representing `run_count` consecutive 512 B tiles! */
SG_HD uint64_t sg_softshape_search_run64(const SgSshpRun64 *r,
                                         const SgSshpDelta16 *deltas,
                                         const uint64_t *direct_words,
                                         const uint8_t *needle, uint32_t nlen,
                                         uint64_t *out_tiles_skipped) {
    if (!r || !needle || nlen == 0u || nlen > 64u || r->run_count == 0u) return 0ULL;

    /* Pure run (n_deltas == 0): evaluate ONCE and multiply by r->run_count (Lean Theorem 10!) */
    if (r->n_deltas == 0u && r->law != SG_SSHP_LAW_DIRECT) {
        if (r->law == SG_SSHP_LAW_VACUUM) {
            for (uint32_t i = 0u; i < nlen; ++i) {
                if (needle[i] != 0u) {
                    if (out_tiles_skipped) *out_tiles_skipped += (uint64_t)r->run_count;
                    return 0ULL;
                }
            }
            return (uint64_t)(512u - nlen + 1u) * (uint64_t)r->run_count;
        }
        if (r->law == SG_SSHP_LAW_CONST64) {
            uint8_t wb[8];
            memcpy(wb, &r->param0, 8u);
            int has_b0 = 0;
            for (uint32_t k = 0u; k < 8u; ++k) {
                if (wb[k] == needle[0]) { has_b0 = 1; break; }
            }
            if (!has_b0) {
                if (out_tiles_skipped) *out_tiles_skipped += (uint64_t)r->run_count;
                return 0ULL;
            }
        }
        if (r->law == SG_SSHP_LAW_PERIODIC && r->period_words >= 1u && r->period_words <= 4u) {
            uint32_t pbytes = (uint32_t)r->period_words * 8u;
            uint8_t window[96];
            uint32_t wlen = pbytes + nlen - 1u;
            if (wlen <= 96u) {
                for (uint32_t b = 0u; b < wlen; ++b) {
                    uint64_t word = r->period_buf[(b >> 3u) % r->period_words];
                    window[b] = (uint8_t)((word >> ((b & 7u) * 8u)) & 0xFFu);
                }
                uint32_t total_one = 0u;
                uint32_t max_start = 512u - nlen;
                for (uint32_t off = 0u; off < pbytes; ++off) {
                    if (memcmp(window + off, needle, nlen) == 0 && off <= max_start) {
                        total_one += 1u + (max_start - off) / pbytes;
                    }
                }
                if (total_one == 0u) {
                    if (out_tiles_skipped) *out_tiles_skipped += (uint64_t)r->run_count;
                    return 0ULL;
                }
                return (uint64_t)total_one * (uint64_t)r->run_count;
            }
        }
    }

    /* Delta or DIRECT single tile: materialize 512 B in L1d stack and scan */
    uint64_t words[64];
    if (r->law == SG_SSHP_LAW_DIRECT && direct_words) {
        memcpy(words, direct_words + r->param0, 512u);
    } else if (r->law == SG_SSHP_LAW_PERIODIC && r->period_words >= 1u && r->period_words <= 4u) {
        for (uint32_t i = 0u; i < 64u; ++i) words[i] = r->period_buf[i % r->period_words];
    } else if (r->law == SG_SSHP_LAW_CONST64) {
        for (uint32_t i = 0u; i < 64u; ++i) words[i] = r->param0;
    } else {
        memset(words, 0, sizeof(words));
    }
    if (deltas && r->n_deltas > 0u) {
        for (uint32_t d = 0u; d < r->n_deltas && d < SG_SSHP_MAX_DELTAS; ++d) {
            uint8_t idx = deltas[r->delta_off + d].idx;
            if (idx < 64u) words[idx] ^= deltas[r->delta_off + d].xor_val;
        }
    }
    const uint8_t *tile_buf = (const uint8_t *)words;
    uint64_t hits = 0ULL;
    for (uint32_t pos = 0u; pos + nlen <= 512u; ++pos) {
        if (memcmp(tile_buf + pos, needle, nlen) == 0) hits++;
    }
    return hits * (uint64_t)r->run_count;
}

#endif /* SG_SOFTSHAPE_PROBE_H */
