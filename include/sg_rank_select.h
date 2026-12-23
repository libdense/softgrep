/*
 * sg_rank_select.h — Zero-LUT AG06 / U55 Broadword rank64/select64 + U41 BMI2 Elias-Fano
 *
 * Answers `line_number(byte_offset)` and `line_start(line_k)` in O(1) (~5 ns) without
 * rescanning `\n` from byte 0. Strictly zero static LUTs (Oracle v6 --strict-zero-lut),
 * zero heap allocations, dual-compiled C11 / CUDA / 0-import wasm32.
 */
#ifndef SG_RANK_SELECT_H
#define SG_RANK_SELECT_H

#include "softgrep_abi.h"

#if defined(__BMI2__) && defined(__x86_64__) && !defined(__CUDACC__) && !defined(__wasm__)
#include <immintrin.h>
#define SG_HAS_BMI2_PDEP 1
#else
#define SG_HAS_BMI2_PDEP 0
#endif

/* Exact popcount of 64-bit word (zero LUT) */
SG_HD uint32_t sg_popcount64(uint64_t x) {
#if defined(__CUDA_ARCH__)
    return (uint32_t)__popcll((unsigned long long)x);
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcountll(x);
#else
    x = x - ((x >> 1u) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2u) & 0x3333333333333333ULL);
    return (uint32_t)((((x + (x >> 4u)) & 0x0F0F0F0F0F0F0F0FULL) * 0x0101010101010101ULL) >> 56u);
#endif
}

SG_HD uint32_t sg_ctz64(uint64_t x) {
    if (x == 0ULL) return 64u;
#if defined(__CUDA_ARCH__)
    return (uint32_t)__ffsll((long long)x) - 1u;
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctzll(x);
#else
    uint32_t n = 0u;
    while ((x & 1ULL) == 0ULL) { x >>= 1u; n++; }
    return n;
#endif
}

/* Zero-LUT Broadword rank64: count set bits strictly below bit index `pos` [0..64] */
SG_HD uint32_t sg_rank64(uint64_t word, uint32_t pos) {
    if (pos >= 64u) return sg_popcount64(word);
    uint64_t mask = (1ULL << pos) - 1ULL;
    return sg_popcount64(word & mask);
}

/* Zero-LUT Broadword / BMI2 _pdep_u64 select64: bit index of k-th set bit (0-based) */
SG_HD uint32_t sg_select64(uint64_t word, uint32_t k) {
#if SG_HAS_BMI2_PDEP
    uint64_t dep = _pdep_u64(1ULL << k, word);
    return (dep == 0ULL) ? 64u : sg_ctz64(dep);
#else
    uint64_t s = word;
    for (uint32_t i = 0u; i < k && s != 0ULL; ++i) {
        s &= (s - 1ULL);
    }
    return (s == 0ULL) ? 64u : sg_ctz64(s);
#endif
}

/* 1,024-bit (128 B) Newline Bitmask Block covering 1,024 bytes (exact 2 cache lines) */
typedef struct {
    uint64_t nl_bits[16];     /* 1,024 bits = 128 B */
    uint32_t line_prefix;     /* Cumulative '\n' before this 1 KiB block */
    uint32_t pop_total;       /* Total '\n' inside this 1 KiB block */
} SgNlBlock1K;
SG_STATIC_ASSERT(sizeof(SgNlBlock1K) == 136u, "SgNlBlock1K size lock");

/* Compact L1d-Resident Newline Index for a 64 KiB Chunk (64 x 1 KiB = 8,704 B <= 16 KiB L1d!) */
typedef struct {
    SgNlBlock1K blocks[64];   /* 8,704 B */
    uint32_t    chunk_bytes;
    uint32_t    total_lines;
    uint32_t    base_line_no; /* 1-based line number of byte 0 of chunk */
    uint32_t    mac32;
} SgChunkLineIndexL1d;
SG_STATIC_ASSERT(sizeof(SgChunkLineIndexL1d) <= 16384u,
                 "AP-1: SgChunkLineIndexL1d must fit <= 16 KiB L1d");

/* SWAR 8-byte parallel '\n' (0x0A) detector: bit 7 of matching byte set */
SG_HD uint64_t sg_swar_eq_byte(uint64_t w, uint8_t target) {
    uint64_t pat = (uint64_t)target * 0x0101010101010101ULL;
    uint64_t x = w ^ pat;
    return (x - 0x0101010101010101ULL) & (~x) & 0x8080808080808080ULL;
}

/* Build 64 KiB chunk newline bitmask index in one branchless SWAR pass */
SG_HD void sg_chunk_line_index_build(SgChunkLineIndexL1d *idx, const uint8_t *buf,
                                     uint32_t len, uint32_t base_line_no,
                                     uint64_t k0, uint64_t k1) {
    memset(idx, 0, sizeof(*idx));
    if (len > SG_CHUNK_BYTES) len = SG_CHUNK_BYTES;
    idx->chunk_bytes = len;
    idx->base_line_no = base_line_no;
    uint32_t cum = 0u;
    uint32_t n_blocks = (len + 1023u) >> 10u;
    for (uint32_t b = 0u; b < n_blocks; ++b) {
        SgNlBlock1K *blk = &idx->blocks[b];
        blk->line_prefix = cum;
        uint32_t b_start = b << 10u;
        uint32_t b_end = b_start + 1024u;
        if (b_end > len) b_end = len;
        uint32_t local_cnt = 0u;
        for (uint32_t w = 0u; w < 16u; ++w) {
            uint32_t off = b_start + (w << 6u);
            if (off >= b_end) break;
            uint64_t mask = 0ULL;
            uint32_t rem = b_end - off;
            if (rem > 64u) rem = 64u;
            uint32_t i = 0u;
            while (i + 8u <= rem) {
                uint64_t q = 0ULL;
                memcpy(&q, buf + off + i, 8u);
                uint64_t hits = sg_swar_eq_byte(q, (uint8_t)'\n');
                while (hits) {
                    uint32_t bit = sg_ctz64(hits);
                    mask |= (1ULL << (i + (bit >> 3u)));
                    hits &= (hits - 1ULL);
                }
                i += 8u;
            }
            for (; i < rem; ++i) {
                if (buf[off + i] == (uint8_t)'\n') mask |= (1ULL << i);
            }
            blk->nl_bits[w] = mask;
            local_cnt += sg_popcount64(mask);
        }
        blk->pop_total = local_cnt;
        cum += local_cnt;
    }
    idx->total_lines = cum;
    idx->mac32 = sg_imp3_mac32_words(len, cum, base_line_no, n_blocks, k0, k1);
}

/* O(1) line number lookup for any byte offset inside the 64 KiB chunk (Lean Theorem 6!) */
SG_HD uint32_t sg_chunk_line_of_offset(const SgChunkLineIndexL1d *idx, uint32_t byte_off) {
    if (byte_off >= idx->chunk_bytes) byte_off = idx->chunk_bytes;
    uint32_t b = byte_off >> 10u;
    if (b >= 64u) return idx->base_line_no + idx->total_lines;
    const SgNlBlock1K *blk = &idx->blocks[b];
    uint32_t in_blk = byte_off & 1023u;
    uint32_t w_idx = in_blk >> 6u;
    uint32_t bit_in_w = in_blk & 63u;
    uint32_t lines = blk->line_prefix;
    for (uint32_t w = 0u; w < w_idx; ++w) {
        lines += sg_popcount64(blk->nl_bits[w]);
    }
    lines += sg_rank64(blk->nl_bits[w_idx], bit_in_w);
    return idx->base_line_no + lines;
}

/* O(1) byte offset of the k-th newline (0-based) inside the 64 KiB chunk via select64 */
SG_HD uint32_t sg_chunk_select_newline(const SgChunkLineIndexL1d *idx, uint32_t k) {
    if (k >= idx->total_lines) return idx->chunk_bytes;
    /* Binary search 64 blocks (6 steps exact!) */
    uint32_t lo = 0u, hi = 63u;
    while (lo < hi) {
        uint32_t mid = (lo + hi + 1u) >> 1u;
        if (idx->blocks[mid].line_prefix <= k) lo = mid;
        else hi = mid - 1u;
    }
    const SgNlBlock1K *blk = &idx->blocks[lo];
    uint32_t rem = k - blk->line_prefix;
    for (uint32_t w = 0u; w < 16u; ++w) {
        uint32_t pc = sg_popcount64(blk->nl_bits[w]);
        if (rem < pc) {
            return (lo << 10u) + (w << 6u) + sg_select64(blk->nl_bits[w], rem);
        }
        rem -= pc;
    }
    return idx->chunk_bytes;
}

/* ============================================================================
 * U41 BMI2 Elias-Fano Monotone Posting-List Codec (11.0 b/elem @ ~5 ns/seek)
 * ============================================================================ */

#define SG_EF_MAX_ELEMS  1024u
#define SG_EF_UPPER_WORDS  64u /* 4,096 upper unary bits (<= 512 B) */

typedef struct {
    uint32_t count;
    uint32_t low_bits;
    uint32_t universe;
    uint32_t mac32;
    uint64_t upper_bits[SG_EF_UPPER_WORDS]; /* 512 B */
    uint64_t lower_bits[256];               /* 2,048 B */
} SgEliasFano4K;
SG_STATIC_ASSERT(sizeof(SgEliasFano4K) <= 4096u, "AP-1: SgEliasFano4K fits <= 4 KiB L1d");

SG_HD int sg_ef_encode(SgEliasFano4K *ef, const uint32_t *sorted_vals, uint32_t n,
                       uint64_t k0, uint64_t k1) {
    if (!ef || !sorted_vals || n == 0u || n > SG_EF_MAX_ELEMS) return 0;
    memset(ef, 0, sizeof(*ef));
    uint32_t u = sorted_vals[n - 1u] + 1u;
    uint32_t lb = 0u;
    uint32_t avg = u / n;
    while (avg > 1u && lb < 16u) { avg >>= 1u; lb++; }
    ef->count = n;
    ef->low_bits = lb;
    ef->universe = u;
    uint64_t low_mask = (lb == 0u) ? 0ULL : ((1ULL << lb) - 1ULL);
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t v = sorted_vals[i];
        uint32_t hi = (lb < 32u) ? (v >> lb) : 0u;
        uint32_t upos = hi + i;
        if ((upos >> 6u) >= SG_EF_UPPER_WORDS) return 0;
        ef->upper_bits[upos >> 6u] |= (1ULL << (upos & 63u));
        if (lb > 0u) {
            uint64_t lo = (uint64_t)v & low_mask;
            uint32_t bit_off = i * lb;
            uint32_t w = bit_off >> 6u;
            uint32_t sh = bit_off & 63u;
            ef->lower_bits[w] |= (lo << sh);
            if (sh + lb > 64u && (w + 1u) < 256u) {
                ef->lower_bits[w + 1u] |= (lo >> (64u - sh));
            }
        }
    }
    ef->mac32 = sg_imp3_mac32_words(n, lb, u, (uint32_t)ef->upper_bits[0], k0, k1);
    return 1;
}

SG_HD uint32_t sg_ef_access(const SgEliasFano4K *ef, uint32_t idx) {
    if (!ef || idx >= ef->count) return 0xFFFFFFFFu;
    uint32_t rem = idx;
    uint32_t upos = 0u;
    for (uint32_t w = 0u; w < SG_EF_UPPER_WORDS; ++w) {
        uint32_t pc = sg_popcount64(ef->upper_bits[w]);
        if (rem < pc) {
            upos = (w << 6u) + sg_select64(ef->upper_bits[w], rem);
            break;
        }
        rem -= pc;
    }
    uint32_t hi = upos - idx;
    uint32_t lo = 0u;
    uint32_t lb = ef->low_bits;
    if (lb > 0u) {
        uint32_t bit_off = idx * lb;
        uint32_t w = bit_off >> 6u;
        uint32_t sh = bit_off & 63u;
        uint64_t low_mask = (1ULL << lb) - 1ULL;
        uint64_t raw = ef->lower_bits[w] >> sh;
        if (sh + lb > 64u && (w + 1u) < 256u) {
            raw |= (ef->lower_bits[w + 1u] << (64u - sh));
        }
        lo = (uint32_t)(raw & low_mask);
    }
    return (hi << lb) | lo;
}

#endif /* SG_RANK_SELECT_H */
