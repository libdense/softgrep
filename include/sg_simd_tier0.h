/*
 * sg_simd_tier0.h — Branchless AVX2 / NEON / SWAR Tier-0 Rare-Pair Literal & Line Scanner
 *
 * Strictly zero static LUTs (Oracle v6 --strict-zero-lut), zero FMA, zero hot heap,
 * bit-exact match counts across AVX2, scalar C11, aarch64, and wasm32.
 */
#ifndef SG_SIMD_TIER0_H
#define SG_SIMD_TIER0_H

#include "softgrep_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t *pat;
    uint32_t       len;
    uint32_t       anchor0;      /* First rare anchor offset (backward-IPR chosen) */
    uint32_t       anchor1;      /* Second rare anchor offset */
    uint8_t        b0;           /* pat[anchor0] */
    uint8_t        b1;           /* pat[anchor1] */
    uint8_t        ignore_case;
    uint8_t        word_boundary;
} SgTier0Plan;

void     sg_tier0_plan_init(SgTier0Plan *plan, const uint8_t *pat, uint32_t len,
                            uint8_t ignore_case, uint8_t word_boundary);

/* Count total lines matching literal plan inside [buf, buf+len), optionally emitting
 * up to max_out byte offsets of line starts. Zero heap allocations. */
uint64_t sg_tier0_scan_lines(const SgTier0Plan *plan, const uint8_t *buf, size_t len,
                             uint64_t *out_line_offsets, uint32_t max_out,
                             uint32_t *out_emitted);

/* Fast branchless newline counter (AVX2 vpmovmskb / SWAR) */
uint64_t sg_simd_count_newlines(const uint8_t *buf, size_t len);

/* Fast branchless first-occurrence literal search (returns offset or len if not found) */
size_t   sg_tier0_find_next(const SgTier0Plan *plan, const uint8_t *buf, size_t len, size_t start);

/* v2.0 Single-Pass Fused AVX2 Multi-Piece Pigeonhole Scanner (<= 5 pieces in ONE pass!) */
size_t   sg_simd_find_any_piece_avx2(const SgTier0Plan *plans, uint32_t n_plans,
                                     const uint8_t *buf, size_t len, size_t start);

/* v3.0 Win #2: Zero-LUT AVX2 vpshufb 2-Nibble 2-Byte Pre-Filter (32 B / 4 SIMD ops, 0 FN!) */
typedef struct {
    uint8_t lo0[16];
    uint8_t hi0[16];
    uint8_t lo1[16];
    uint8_t hi1[16];
} SgNibbleMask64;
SG_STATIC_ASSERT(sizeof(SgNibbleMask64) == 64u, "AP-2: SgNibbleMask64 must be exact 64 B");

void     sg_nibble_mask_add_pair(SgNibbleMask64 *nm, uint8_t b0, uint8_t b1);
size_t   sg_simd_find_nibble_pair(const SgNibbleMask64 *nm, const uint8_t *buf,
                                  size_t len, size_t start, uint32_t min_pat_len);

#ifdef __cplusplus
}
#endif

#endif /* SG_SIMD_TIER0_H */
