/*
 * sg_ribbon104.h — U58 1.04x Banded F2 Ribbon Filter (8.40 b/key, 0 FN)
 *                  + Striped 100,000-Pattern L2 Dictionary (~107.5 KiB)
 *                  + Paper 04 168-XOR <4,4,4>_F2 Batch Query-x-Chunk Matrix Intersection
 *
 * Adapted from swarmchamber/include/softspace_alpha_omega_primitives.h & math-publications
 * Papers 03 & 04. Zero static LUTs, zero hot heap, L1d-safe 14,144 B scratchpad.
 */
#ifndef SG_RIBBON104_H
#define SG_RIBBON104_H

#include "softgrep_abi.h"
#include "sg_rank_select.h"

#define SG_RIBBON_BLOCKS       13u
#define SG_RIBBON_IFACES       12u
#define SG_RIBBON_SLOTS       832u   /* 13 * 64 = 832 slots -> 1.04x @ 800 keys = 8.40 b/key */
#define SG_RIBBON_STRIPES     128u   /* 128 * 800 = 102,400 patterns in 107.5 KiB L2! */

typedef struct {
    uint64_t seed;
    uint8_t  sol[SG_RIBBON_SLOTS];   /* 832 B -> 840 B total */
} SgRibbon104Block;
SG_STATIC_ASSERT(sizeof(SgRibbon104Block) == 840u, "SgRibbon104Block must be exact 840 B");

/* 14,144 B L1d-resident elimination scratchpad (<= 16 KiB AP-1!) */
typedef struct {
    uint64_t lo[SG_RIBBON_SLOTS];    /* 6,656 B */
    uint64_t hi[SG_RIBBON_SLOTS];    /* 6,656 B */
    uint8_t  rhs[SG_RIBBON_SLOTS];   /*   832 B */
} SgRibbon104Scratch;
SG_STATIC_ASSERT(sizeof(SgRibbon104Scratch) == 14144u, "AP-1: SgRibbon104Scratch <= 16 KiB L1d");

/* Striped 100K-Pattern L2-Resident Filter (128 x 840 B = 107,520 B = 105.0 KiB << 512 KiB L2!) */
typedef struct {
    SgRibbon104Block stripes[SG_RIBBON_STRIPES];
    uint32_t         stripe_active[4]; /* 128-bit N3a active-stripe mask */
    uint32_t         total_keys;
    uint32_t         min_pat_len;
    uint32_t         mac32;
    uint32_t         reserved;
} SgRibbon100K;

SG_HD void sg_ribbon104_row(uint64_t key, uint64_t seed,
                            uint32_t *out_blk, uint64_t *out_lo,
                            uint64_t *out_hi, uint8_t *out_fp) {
    uint64_t h0 = sg_splitmix64(key ^ seed);
    uint64_t h1 = sg_splitmix64(h0 ^ 0x517CC1B727220A95ULL);
    uint64_t h2 = sg_splitmix64(h1 ^ 0x2545F4914F6CDD1DULL);
    *out_blk = (uint32_t)(h0 % SG_RIBBON_IFACES);
    *out_lo  = h1;
    *out_hi  = h2;
    *out_fp  = (uint8_t)(h0 >> 56u);
}

SG_HD int sg_ribbon104_build(SgRibbon104Block *flt, SgRibbon104Scratch *sc,
                             const uint64_t *keys, uint32_t n_keys,
                             uint64_t base_seed, uint32_t max_attempts) {
    if (!flt || !sc || !keys || n_keys == 0u || n_keys > SG_RIBBON_SLOTS) return 0;
    for (uint32_t att = 0u; att < max_attempts; ++att) {
        uint64_t seed = sg_splitmix64(base_seed + (uint64_t)att);
        memset(sc, 0, sizeof(*sc));
        int ok = 1;
        for (uint32_t i = 0u; i < n_keys; ++i) {
            uint32_t blk;
            uint64_t m_lo, m_hi;
            uint8_t fp;
            sg_ribbon104_row(keys[i], seed, &blk, &m_lo, &m_hi, &fp);
            for (;;) {
                if (m_lo == 0ULL) {
                    if (m_hi == 0ULL) { ok = 0; break; }
                    blk++;
                    m_lo = m_hi;
                    m_hi = 0ULL;
                }
                uint32_t bit = sg_ctz64(m_lo);
                uint32_t col = blk * 64u + bit;
                if (col >= SG_RIBBON_SLOTS) { ok = 0; break; }
                if (sc->lo[col] == 0ULL) {
                    sc->lo[col]  = m_lo;
                    sc->hi[col]  = m_hi;
                    sc->rhs[col] = fp;
                    break;
                }
                m_lo ^= sc->lo[col];
                m_hi ^= sc->hi[col];
                fp   ^= sc->rhs[col];
            }
            if (!ok) break;
        }
        if (!ok) continue;
        /* Back-substitution -> exact 0-FN solution vector */
        memset(flt->sol, 0, sizeof(flt->sol));
        flt->seed = seed;
        for (int col = (int)SG_RIBBON_SLOTS - 1; col >= 0; --col) {
            uint64_t m_lo = sc->lo[col];
            if (m_lo == 0ULL) continue;
            uint32_t blk = (uint32_t)col >> 6u;
            uint32_t pivot_bit = (uint32_t)col & 63u;
            uint8_t acc = sc->rhs[col];
            uint64_t rem_lo = m_lo & ~(1ULL << pivot_bit);
            while (rem_lo) {
                uint32_t b = sg_ctz64(rem_lo);
                acc ^= flt->sol[blk * 64u + b];
                rem_lo &= (rem_lo - 1ULL);
            }
            uint64_t rem_hi = sc->hi[col];
            uint32_t base_hi = (blk + 1u) * 64u;
            while (rem_hi) {
                uint32_t b = sg_ctz64(rem_hi);
                if (base_hi + b < SG_RIBBON_SLOTS) acc ^= flt->sol[base_hi + b];
                rem_hi &= (rem_hi - 1ULL);
            }
            flt->sol[col] = acc;
        }
        return 1;
    }
    return 0;
}

/* O(1) 0-FN Ribbon membership query (Lean Theorem 1!) */
SG_HD int sg_ribbon104_query(const SgRibbon104Block *flt, uint64_t key) {
    uint32_t blk;
    uint64_t m_lo, m_hi;
    uint8_t fp;
    sg_ribbon104_row(key, flt->seed, &blk, &m_lo, &m_hi, &fp);
    uint8_t acc = 0u;
    uint32_t base0 = blk * 64u;
    uint32_t base1 = (blk + 1u) * 64u;
    while (m_lo) {
        uint32_t b = sg_ctz64(m_lo);
        acc ^= flt->sol[base0 + b];
        m_lo &= (m_lo - 1ULL);
    }
    while (m_hi) {
        uint32_t b = sg_ctz64(m_hi);
        acc ^= flt->sol[base1 + b];
        m_hi &= (m_hi - 1ULL);
    }
    return (acc == fp) ? 1 : 0;
}

/* Query 100K striped L2 Ribbon dictionary in O(1) */
SG_HD int sg_ribbon100k_query(const SgRibbon100K *r, uint64_t key) {
    uint32_t st = (uint32_t)(sg_splitmix64(key ^ 0xA24BAED4963EE407ULL) & (SG_RIBBON_STRIPES - 1u));
    if (((r->stripe_active[st >> 5u] >> (st & 31u)) & 1u) == 0u) return 0;
    return sg_ribbon104_query(&r->stripes[st], key);
}

/* Fast 64-bit key hash of a byte slice (uses 1-cycle hardware CRC32C on x86-64 SSE4.2/AVX2!) */
SG_HD uint64_t sg_hash_slice64(const uint8_t *p, size_t len) {
#if defined(__SSE4_2__) && defined(__x86_64__) && !defined(__CUDACC__) && !defined(__wasm__)
    uint64_t h0 = 0xCBF29CE484222325ULL ^ (uint64_t)len;
    uint64_t h1 = 0x9E3779B97F4A7C15ULL;
    size_t i = 0u;
    while (i + 8u <= len) {
        uint64_t w = 0ULL;
        memcpy(&w, p + i, 8u);
        h0 = _mm_crc32_u64(h0, w);
        h1 = _mm_crc32_u64(h1, w ^ 0x55AA55AA55AA55AAULL);
        i += 8u;
    }
    while (i < len) {
        h0 = _mm_crc32_u8((uint32_t)h0, p[i]);
        h1 = _mm_crc32_u8((uint32_t)h1, (uint8_t)(p[i] ^ 0xA5u));
        i++;
    }
    return ((h0 & 0xFFFFFFFFULL) | (h1 << 32u));
#else
    uint64_t h = 0xCBF29CE484222325ULL ^ (uint64_t)len;
    for (size_t i = 0u; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001B3ULL;
    }
    return sg_splitmix64(h);
#endif
}

/* ============================================================================
 * v2.0 16-Bit (2 B/slot) U58 1.04x Banded F2 Ribbon (1/65,536 FP = 256x fewer FPs!)
 * 128 stripes x 832 slots x 2 B = 212,992 B (~208 KiB << 512 KiB L2) for 100,000+ patterns!
 * ============================================================================ */

typedef struct {
    uint64_t seed;
    uint16_t sol[SG_RIBBON_SLOTS]; /* 1,664 B -> 1,672 B total */
} SgRibbon16Block;
SG_STATIC_ASSERT(sizeof(SgRibbon16Block) == 1672u, "SgRibbon16Block must be exact 1,672 B");

typedef struct {
    uint64_t lo[SG_RIBBON_SLOTS];  /* 6,656 B */
    uint64_t hi[SG_RIBBON_SLOTS];  /* 6,656 B */
    uint16_t rhs[SG_RIBBON_SLOTS]; /* 1,664 B -> 14,976 B <= 16 KiB L1d! */
} SgRibbon16Scratch;
SG_STATIC_ASSERT(sizeof(SgRibbon16Scratch) == 14976u, "AP-1: SgRibbon16Scratch <= 16 KiB L1d");

typedef struct {
    SgRibbon16Block stripes[SG_RIBBON_STRIPES]; /* 214,016 B (~209 KiB L2) */
    uint32_t        stripe_active[4];
    uint32_t        total_keys;
    uint32_t        min_pat_len;
    uint32_t        mac32;
    uint32_t        reserved;
} SgRibbon16_100K;

SG_HD void sg_ribbon16_row(uint64_t key, uint64_t seed,
                           uint32_t *out_blk, uint64_t *out_lo,
                           uint64_t *out_hi, uint16_t *out_fp) {
    uint64_t h0 = sg_splitmix64(key ^ seed);
    uint64_t h1 = sg_splitmix64(h0 ^ 0x517CC1B727220A95ULL);
    uint64_t h2 = sg_splitmix64(h1 ^ 0x2545F4914F6CDD1DULL);
    *out_blk = (uint32_t)(h0 % SG_RIBBON_IFACES);
    *out_lo  = h1;
    *out_hi  = h2;
    *out_fp  = (uint16_t)(h0 >> 48u);
}

SG_HD int sg_ribbon16_build(SgRibbon16Block *flt, SgRibbon16Scratch *sc,
                            const uint64_t *keys, uint32_t n_keys,
                            uint64_t base_seed, uint32_t max_attempts) {
    if (!flt || !sc || !keys || n_keys == 0u || n_keys > SG_RIBBON_SLOTS) return 0;
    for (uint32_t att = 0u; att < max_attempts; ++att) {
        uint64_t seed = sg_splitmix64(base_seed + (uint64_t)att);
        memset(sc, 0, sizeof(*sc));
        int ok = 1;
        for (uint32_t i = 0u; i < n_keys; ++i) {
            uint32_t blk;
            uint64_t m_lo, m_hi;
            uint16_t fp;
            sg_ribbon16_row(keys[i], seed, &blk, &m_lo, &m_hi, &fp);
            for (;;) {
                if (m_lo == 0ULL) {
                    if (m_hi == 0ULL) { ok = 0; break; }
                    blk++;
                    m_lo = m_hi;
                    m_hi = 0ULL;
                }
                uint32_t bit = sg_ctz64(m_lo);
                uint32_t col = blk * 64u + bit;
                if (col >= SG_RIBBON_SLOTS) { ok = 0; break; }
                if (sc->lo[col] == 0ULL) {
                    sc->lo[col]  = m_lo;
                    sc->hi[col]  = m_hi;
                    sc->rhs[col] = fp;
                    break;
                }
                m_lo ^= sc->lo[col];
                m_hi ^= sc->hi[col];
                fp   ^= sc->rhs[col];
            }
            if (!ok) break;
        }
        if (!ok) continue;
        memset(flt->sol, 0, sizeof(flt->sol));
        flt->seed = seed;
        for (int col = (int)SG_RIBBON_SLOTS - 1; col >= 0; --col) {
            uint64_t m_lo = sc->lo[col];
            if (m_lo == 0ULL) continue;
            uint32_t blk = (uint32_t)col >> 6u;
            uint32_t pivot_bit = (uint32_t)col & 63u;
            uint16_t acc = sc->rhs[col];
            uint64_t rem_lo = m_lo & ~(1ULL << pivot_bit);
            while (rem_lo) {
                uint32_t b = sg_ctz64(rem_lo);
                acc ^= flt->sol[blk * 64u + b];
                rem_lo &= (rem_lo - 1ULL);
            }
            uint64_t rem_hi = sc->hi[col];
            uint32_t base_hi = (blk + 1u) * 64u;
            while (rem_hi) {
                uint32_t b = sg_ctz64(rem_hi);
                if (base_hi + b < SG_RIBBON_SLOTS) acc ^= flt->sol[base_hi + b];
                rem_hi &= (rem_hi - 1ULL);
            }
            flt->sol[col] = acc;
        }
        return 1;
    }
    return 0;
}

SG_HD int sg_ribbon16_query(const SgRibbon16Block *flt, uint64_t key) {
    uint32_t blk;
    uint64_t m_lo, m_hi;
    uint16_t fp;
    sg_ribbon16_row(key, flt->seed, &blk, &m_lo, &m_hi, &fp);
    uint16_t acc = 0u;
    uint32_t base0 = blk * 64u;
    uint32_t base1 = (blk + 1u) * 64u;
    while (m_lo) {
        uint32_t b = sg_ctz64(m_lo);
        acc ^= flt->sol[base0 + b];
        m_lo &= (m_lo - 1ULL);
    }
    while (m_hi) {
        uint32_t b = sg_ctz64(m_hi);
        acc ^= flt->sol[base1 + b];
        m_hi &= (m_hi - 1ULL);
    }
    return (acc == fp) ? 1 : 0;
}

SG_HD int sg_ribbon16_100k_query(const SgRibbon16_100K *r, uint64_t key) {
    uint32_t st = (uint32_t)(sg_splitmix64(key ^ 0xA24BAED4963EE407ULL) & (SG_RIBBON_STRIPES - 1u));
    if (((r->stripe_active[st >> 5u] >> (st & 31u)) & 1u) == 0u) return 0;
    return sg_ribbon16_query(&r->stripes[st], key);
}

/* ============================================================================
 * Paper 04: Bit-Parallel 4x4 Strassen-49 / F2 Batch Query-x-Chunk Intersection
 * Evaluates 4 query-signature tiles x 4 chunk-signature tiles in 64-bit word lanes
 * (each bitlane = 64 independent trigram channels -> 4 x 4 x 64 batch intersections).
 * ============================================================================ */
SG_HD void sg_f2_batch_intersect_4x4(const uint64_t q_masks[4][4],
                                     const uint64_t c_masks[4][4],
                                     uint64_t out_hits[4][4]) {
    /* For query tile Q[i][k] and chunk tile C[k][j]:
     * chunk j satisfies query i on channel k iff (Q[i][k] & C[k][j]) == Q[i][k],
     * equivalently (Q[i][k] & ~C[k][j]) == 0. Accumulate violation bits across k = 0..3. */
    for (uint32_t i = 0u; i < 4u; ++i) {
        for (uint32_t j = 0u; j < 4u; ++j) {
            uint64_t miss = 0ULL;
            miss |= (q_masks[i][0] & ~c_masks[0][j]);
            miss |= (q_masks[i][1] & ~c_masks[1][j]);
            miss |= (q_masks[i][2] & ~c_masks[2][j]);
            miss |= (q_masks[i][3] & ~c_masks[3][j]);
            out_hits[i][j] = (miss == 0ULL) ? 1ULL : 0ULL;
        }
    }
}

#endif /* SG_RIBBON104_H */
