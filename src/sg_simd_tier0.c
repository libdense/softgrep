/*
 * sg_simd_tier0.c — Branchless AVX2 Rare-Pair Literal Scanner + Backward-IPR Rare Anchor Picker
 * Zero static LUTs, zero FMA, zero hot malloc. Ready for Athanor v4 LLVM-19 superoptimization.
 */
#define _POSIX_C_SOURCE 200809L

#include "sg_simd_tier0.h"

#if defined(__AVX2__) && !defined(__wasm__)
#include <immintrin.h>
#define SG_HAS_AVX2 1
#else
#define SG_HAS_AVX2 0
#endif

/* Zero-LUT algebraic rarity score (higher = rarer in English/C/JSON/logs -> better IPR anchor!) */
static inline uint32_t sg_byte_rarity_score(uint8_t c) {
    /* Space, newline, common lowercase vowels/e/t/a/o/i/n/s/r are frequent -> low score */
    if (c == (uint8_t)' ' || c == (uint8_t)'\n' || c == (uint8_t)'\t') return 1u;
    if (c == (uint8_t)'e' || c == (uint8_t)'t' || c == (uint8_t)'a' ||
        c == (uint8_t)'o' || c == (uint8_t)'i' || c == (uint8_t)'n' ||
        c == (uint8_t)'s' || c == (uint8_t)'r') return 4u;
    if (c >= (uint8_t)'a' && c <= (uint8_t)'z') return 12u;
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') return 20u;
    if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') return 28u;
    return 40u; /* Punctuation, symbols, high bytes are rarest anchors */
}

void sg_tier0_plan_init(SgTier0Plan *plan, const uint8_t *pat, uint32_t len,
                        uint8_t ignore_case, uint8_t word_boundary) {
    memset(plan, 0, sizeof(*plan));
    plan->pat = pat;
    plan->len = len;
    plan->ignore_case = ignore_case;
    plan->word_boundary = word_boundary;
    if (!pat || len == 0u) return;

    /* Backward-first IPR anchor selection: prefer rarest byte nearest the end (maximizes skip) */
    uint32_t best0 = len - 1u;
    uint32_t score0 = 0u;
    for (uint32_t i = len; i > 0u; --i) {
        uint32_t idx = i - 1u;
        uint8_t c = ignore_case ? sg_ascii_tolower(pat[idx]) : pat[idx];
        uint32_t sc = sg_byte_rarity_score(c);
        if (sc > score0) {
            score0 = sc;
            best0 = idx;
        }
    }
    uint32_t best1 = (best0 == 0u && len > 1u) ? (len - 1u) : 0u;
    uint32_t score1 = 0u;
    for (uint32_t i = 0u; i < len; ++i) {
        if (i == best0) continue;
        uint8_t c = ignore_case ? sg_ascii_tolower(pat[i]) : pat[i];
        uint32_t sc = sg_byte_rarity_score(c);
        if (sc > score1 || (sc == score1 && i == 0u)) {
            score1 = sc;
            best1 = i;
        }
    }
    plan->anchor0 = best0;
    plan->anchor1 = best1;
    plan->b0 = ignore_case ? sg_ascii_tolower(pat[best0]) : pat[best0];
    plan->b1 = ignore_case ? sg_ascii_tolower(pat[best1]) : pat[best1];
}

static inline int sg_memeq_plan(const SgTier0Plan *plan, const uint8_t *buf,
                                size_t len, size_t pos) {
    uint32_t plen = plan->len;
    if (pos + plen > len) return 0;
    if (!plan->ignore_case) {
        if (memcmp(buf + pos, plan->pat, plen) != 0) return 0;
    } else {
        for (uint32_t i = 0u; i < plen; ++i) {
            if (sg_ascii_tolower(buf[pos + i]) != sg_ascii_tolower(plan->pat[i])) return 0;
        }
    }
    if (plan->word_boundary) {
        if (pos > 0u && sg_is_word_byte(buf[pos - 1u])) return 0;
        if (pos + plen < len && sg_is_word_byte(buf[pos + plen])) return 0;
    }
    return 1;
}

size_t sg_tier0_find_next(const SgTier0Plan *plan, const uint8_t *buf, size_t len, size_t start) {
    if (!plan || !buf || plan->len == 0u) return len;
    uint32_t plen = plan->len;
    if (start + plen > len) return len;

    size_t max_pos = len - plen;
    uint32_t a0 = plan->anchor0;
    uint32_t a1 = plan->anchor1;
    uint8_t b0 = plan->b0;
    uint8_t b1 = plan->b1;

#if SG_HAS_AVX2
    if (!plan->ignore_case) {
        const __m256i v0 = _mm256_set1_epi8((char)b0);
        const __m256i v1 = _mm256_set1_epi8((char)b1);
        size_t pos = start;
        /* 4x32 = 128 B/iter unrolled rare-pair AVX2 sweep with single combined movemask */
        while (pos + 127u <= max_pos) {
            __m256i e0 = _mm256_and_si256(
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + pos + a0)), v0),
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + pos + a1)), v1));
            __m256i e1 = _mm256_and_si256(
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + pos + 32u + a0)), v0),
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + pos + 32u + a1)), v1));
            __m256i e2 = _mm256_and_si256(
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + pos + 64u + a0)), v0),
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + pos + 64u + a1)), v1));
            __m256i e3 = _mm256_and_si256(
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + pos + 96u + a0)), v0),
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + pos + 96u + a1)), v1));
            __m256i any = _mm256_or_si256(_mm256_or_si256(e0, e1), _mm256_or_si256(e2, e3));
            if (_mm256_movemask_epi8(any) != 0) {
                __m256i vecs[4] = { e0, e1, e2, e3 };
                for (uint32_t k = 0u; k < 4u; ++k) {
                    uint32_t mask = (uint32_t)_mm256_movemask_epi8(vecs[k]);
                    while (mask) {
                        uint32_t bit = (uint32_t)__builtin_ctz(mask);
                        size_t cand = pos + (size_t)(k << 5u) + bit;
                        if (sg_memeq_plan(plan, buf, len, cand)) return cand;
                        mask &= (mask - 1u);
                    }
                }
            }
            pos += 128u;
        }
        while (pos + 31u <= max_pos) {
            __m256i c0 = _mm256_loadu_si256((const __m256i *)(buf + pos + a0));
            __m256i c1 = _mm256_loadu_si256((const __m256i *)(buf + pos + a1));
            __m256i eq = _mm256_and_si256(_mm256_cmpeq_epi8(c0, v0),
                                          _mm256_cmpeq_epi8(c1, v1));
            uint32_t mask = (uint32_t)_mm256_movemask_epi8(eq);
            while (mask) {
                uint32_t bit = (uint32_t)__builtin_ctz(mask);
                size_t cand = pos + bit;
                if (sg_memeq_plan(plan, buf, len, cand)) return cand;
                mask &= (mask - 1u);
            }
            pos += 32u;
        }
        for (; pos <= max_pos; ++pos) {
            if (buf[pos + a0] == b0 && buf[pos + a1] == b1 &&
                sg_memeq_plan(plan, buf, len, pos)) {
                return pos;
            }
        }
        return len;
    } else {
        /* Branchless AVX2 ASCII case-insensitive rare-pair match */
        const __m256i v_A = _mm256_set1_epi8('A' - 1);
        const __m256i v_Z = _mm256_set1_epi8('Z' + 1);
        const __m256i v_32 = _mm256_set1_epi8(32);
        const __m256i v0 = _mm256_set1_epi8((char)b0);
        const __m256i v1 = _mm256_set1_epi8((char)b1);
        size_t pos = start;
        while (pos + 31u <= max_pos) {
            __m256i r0 = _mm256_loadu_si256((const __m256i *)(buf + pos + a0));
            __m256i r1 = _mm256_loadu_si256((const __m256i *)(buf + pos + a1));
            __m256i m0 = _mm256_and_si256(_mm256_cmpgt_epi8(r0, v_A), _mm256_cmpgt_epi8(v_Z, r0));
            __m256i m1 = _mm256_and_si256(_mm256_cmpgt_epi8(r1, v_A), _mm256_cmpgt_epi8(v_Z, r1));
            __m256i l0 = _mm256_or_si256(r0, _mm256_and_si256(m0, v_32));
            __m256i l1 = _mm256_or_si256(r1, _mm256_and_si256(m1, v_32));
            __m256i eq = _mm256_and_si256(_mm256_cmpeq_epi8(l0, v0),
                                          _mm256_cmpeq_epi8(l1, v1));
            uint32_t mask = (uint32_t)_mm256_movemask_epi8(eq);
            while (mask) {
                uint32_t bit = (uint32_t)__builtin_ctz(mask);
                size_t cand = pos + bit;
                if (sg_memeq_plan(plan, buf, len, cand)) return cand;
                mask &= (mask - 1u);
            }
            pos += 32u;
        }
        for (; pos <= max_pos; ++pos) {
            if (sg_ascii_tolower(buf[pos + a0]) == b0 &&
                sg_ascii_tolower(buf[pos + a1]) == b1 &&
                sg_memeq_plan(plan, buf, len, pos)) {
                return pos;
            }
        }
        return len;
    }
#else
    for (size_t pos = start; pos <= max_pos; ++pos) {
        uint8_t c0 = plan->ignore_case ? sg_ascii_tolower(buf[pos + a0]) : buf[pos + a0];
        uint8_t c1 = plan->ignore_case ? sg_ascii_tolower(buf[pos + a1]) : buf[pos + a1];
        if (c0 == b0 && c1 == b1 && sg_memeq_plan(plan, buf, len, pos)) {
            return pos;
        }
    }
    return len;
#endif
}

static inline size_t sg_find_line_end(const uint8_t *buf, size_t len, size_t pos) {
    const void *nl = memchr(buf + pos, '\n', len - pos);
    return nl ? (size_t)((const uint8_t *)nl - buf) : len;
}

static inline size_t sg_find_line_start(const uint8_t *buf, size_t pos) {
    while (pos > 0u && buf[pos - 1u] != (uint8_t)'\n') pos--;
    return pos;
}

uint64_t sg_tier0_scan_lines(const SgTier0Plan *plan, const uint8_t *buf, size_t len,
                             uint64_t *out_line_offsets, uint32_t max_out,
                             uint32_t *out_emitted) {
    uint64_t matched_lines = 0ULL;
    uint32_t emitted = 0u;
    size_t pos = 0u;
    while (pos < len) {
        size_t hit = sg_tier0_find_next(plan, buf, len, pos);
        if (hit >= len) break;
        matched_lines++;
        if (out_line_offsets && emitted < max_out) {
            out_line_offsets[emitted++] = (uint64_t)sg_find_line_start(buf, hit);
        }
        size_t lend = sg_find_line_end(buf, len, hit + plan->len);
        pos = (lend < len) ? (lend + 1u) : len;
    }
    if (out_emitted) *out_emitted = emitted;
    return matched_lines;
}

uint64_t sg_simd_count_newlines(const uint8_t *buf, size_t len) {
    uint64_t count = 0ULL;
    size_t i = 0u;
#if SG_HAS_AVX2
    /* Superopt R8: 4x32 = 128 B/iter AVX2 SAD byte-accumulator (0 movemask/popcnt in inner loop!) */
    const __m256i v_nl = _mm256_set1_epi8('\n');
    const __m256i v_zero = _mm256_setzero_si256();
    while (i + 128u <= len) {
        __m256i acc = v_zero;
        size_t blk_end = i + 128u * 60u;
        if (blk_end > len) blk_end = len - ((len - i) & 127u);
        while (i + 128u <= blk_end) {
            __m256i c0 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + i)), v_nl);
            __m256i c1 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + i + 32u)), v_nl);
            __m256i c2 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + i + 64u)), v_nl);
            __m256i c3 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(buf + i + 96u)), v_nl);
            /* cmpeq produces 0xFF (-1); subtracting from acc adds +1 per match! */
            acc = _mm256_sub_epi8(acc, _mm256_add_epi8(_mm256_add_epi8(c0, c1),
                                                       _mm256_add_epi8(c2, c3)));
            i += 128u;
        }
        __m256i sad = _mm256_sad_epu8(acc, v_zero);
        uint64_t lanes[4];
        _mm256_storeu_si256((__m256i *)lanes, sad);
        count += lanes[0] + lanes[1] + lanes[2] + lanes[3];
    }
    while (i + 32u <= len) {
        __m256i chunk = _mm256_loadu_si256((const __m256i *)(buf + i));
        uint32_t m = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_nl));
        count += (uint64_t)__builtin_popcount(m);
        i += 32u;
    }
#endif
    for (; i < len; ++i) {
        count += (uint64_t)(buf[i] == (uint8_t)'\n');
    }
    return count;
}

/* v2.0 Single-Pass Fused AVX2 Multi-Piece Pigeonhole Scanner (1 memory pass for all k+1 pieces!) */
size_t sg_simd_find_any_piece_avx2(const SgTier0Plan *plans, uint32_t n_plans,
                                   const uint8_t *buf, size_t len, size_t start) {
    if (!plans || n_plans == 0u || n_plans > 5u || !buf || start >= len) return len;
    uint32_t max_plen = 0u;
    uint32_t min_plen = 0xFFFFFFFFu;
    for (uint32_t p = 0u; p < n_plans; ++p) {
        if (plans[p].len == 0u) return start;
        if (plans[p].len > max_plen) max_plen = plans[p].len;
        if (plans[p].len < min_plen) min_plen = plans[p].len;
    }
    if (start + min_plen > len) return len;

#if SG_HAS_AVX2
    if (!plans[0].ignore_case && len >= max_plen + 32u) {
        __m256i vb0[5], vb1[5];
        for (uint32_t p = 0u; p < n_plans; ++p) {
            vb0[p] = _mm256_set1_epi8((char)plans[p].b0);
            vb1[p] = _mm256_set1_epi8((char)plans[p].b1);
        }
        size_t safe_end = len - max_plen;
        size_t pos = start;
        while (pos + 31u <= safe_end) {
            __m256i any = _mm256_setzero_si256();
            __m256i peq[5];
            for (uint32_t p = 0u; p < n_plans; ++p) {
                __m256i c0 = _mm256_loadu_si256((const __m256i *)(buf + pos + plans[p].anchor0));
                __m256i c1 = _mm256_loadu_si256((const __m256i *)(buf + pos + plans[p].anchor1));
                peq[p] = _mm256_and_si256(_mm256_cmpeq_epi8(c0, vb0[p]),
                                          _mm256_cmpeq_epi8(c1, vb1[p]));
                any = _mm256_or_si256(any, peq[p]);
            }
            if (_mm256_movemask_epi8(any) != 0) {
                size_t best = len;
                for (uint32_t p = 0u; p < n_plans; ++p) {
                    uint32_t m = (uint32_t)_mm256_movemask_epi8(peq[p]);
                    while (m) {
                        uint32_t bit = (uint32_t)__builtin_ctz(m);
                        size_t cand = pos + bit;
                        if (cand < best && sg_memeq_plan(&plans[p], buf, len, cand)) {
                            best = cand;
                            break;
                        }
                        m &= (m - 1u);
                    }
                }
                if (best < len) return best;
            }
            pos += 32u;
        }
        /* Tail scan */
        size_t best_tail = len;
        for (uint32_t p = 0u; p < n_plans; ++p) {
            size_t m = sg_tier0_find_next(&plans[p], buf, len, pos);
            if (m < best_tail) best_tail = m;
        }
        return best_tail;
    }
#endif
    size_t best = len;
    for (uint32_t p = 0u; p < n_plans; ++p) {
        size_t m = sg_tier0_find_next(&plans[p], buf, len, start);
        if (m < best) best = m;
    }
    return best;
}

/* ============================================================================
 * v3.0 Win #2: Zero-LUT AVX2 vpshufb 2-Nibble 2-Byte Start-Pair Filter (Lean Thm 11: 0 FN!)
 * Assigns each byte's high nibble (0..15) into 8 lane-bits (hi & 7) and checks BOTH
 * byte 0 and byte 1 across 32 positions simultaneously in ~8 AVX2 instructions!
 * ============================================================================ */

void sg_nibble_mask_add_pair(SgNibbleMask64 *nm, uint8_t b0, uint8_t b1) {
    uint8_t g0 = (uint8_t)(1u << ((b0 >> 4u) & 7u));
    nm->lo0[b0 & 0x0Fu] |= g0;
    nm->hi0[b0 >> 4u]   |= g0;
    uint8_t g1 = (uint8_t)(1u << ((b1 >> 4u) & 7u));
    nm->lo1[b1 & 0x0Fu] |= g1;
    nm->hi1[b1 >> 4u]   |= g1;
}

size_t sg_simd_find_nibble_pair(const SgNibbleMask64 *nm, const uint8_t *buf,
                                size_t len, size_t start, uint32_t min_pat_len) {
    if (!nm || !buf || min_pat_len < 2u || start + min_pat_len > len) return len;
    size_t max_pos = len - min_pat_len;

#if SG_HAS_AVX2
    const __m256i v_lo0 = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)nm->lo0));
    const __m256i v_hi0 = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)nm->hi0));
    const __m256i v_lo1 = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)nm->lo1));
    const __m256i v_hi1 = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)nm->hi1));
    const __m256i v_0f  = _mm256_set1_epi8(0x0F);
    const __m256i v_z   = _mm256_setzero_si256();

    size_t pos = start;
    /* Superopt R8: 4x32 = 128 B/iter unrolled AVX2 vpshufb 2-nibble filter (1 combined branch per 128 B!) */
    while (pos + 127u <= max_pos) {
        __m256i a0 = _mm256_loadu_si256((const __m256i *)(buf + pos));
        __m256i b0 = _mm256_loadu_si256((const __m256i *)(buf + pos + 1u));
        __m256i m0a = _mm256_and_si256(_mm256_shuffle_epi8(v_lo0, _mm256_and_si256(a0, v_0f)),
                                       _mm256_shuffle_epi8(v_hi0, _mm256_and_si256(_mm256_srli_epi16(a0, 4), v_0f)));
        __m256i m0b = _mm256_and_si256(_mm256_shuffle_epi8(v_lo1, _mm256_and_si256(b0, v_0f)),
                                       _mm256_shuffle_epi8(v_hi1, _mm256_and_si256(_mm256_srli_epi16(b0, 4), v_0f)));
        __m256i z0 = _mm256_or_si256(_mm256_cmpeq_epi8(m0a, v_z), _mm256_cmpeq_epi8(m0b, v_z));

        __m256i a1 = _mm256_loadu_si256((const __m256i *)(buf + pos + 32u));
        __m256i b1 = _mm256_loadu_si256((const __m256i *)(buf + pos + 33u));
        __m256i m1a = _mm256_and_si256(_mm256_shuffle_epi8(v_lo0, _mm256_and_si256(a1, v_0f)),
                                       _mm256_shuffle_epi8(v_hi0, _mm256_and_si256(_mm256_srli_epi16(a1, 4), v_0f)));
        __m256i m1b = _mm256_and_si256(_mm256_shuffle_epi8(v_lo1, _mm256_and_si256(b1, v_0f)),
                                       _mm256_shuffle_epi8(v_hi1, _mm256_and_si256(_mm256_srli_epi16(b1, 4), v_0f)));
        __m256i z1 = _mm256_or_si256(_mm256_cmpeq_epi8(m1a, v_z), _mm256_cmpeq_epi8(m1b, v_z));

        __m256i a2 = _mm256_loadu_si256((const __m256i *)(buf + pos + 64u));
        __m256i b2 = _mm256_loadu_si256((const __m256i *)(buf + pos + 65u));
        __m256i m2a = _mm256_and_si256(_mm256_shuffle_epi8(v_lo0, _mm256_and_si256(a2, v_0f)),
                                       _mm256_shuffle_epi8(v_hi0, _mm256_and_si256(_mm256_srli_epi16(a2, 4), v_0f)));
        __m256i m2b = _mm256_and_si256(_mm256_shuffle_epi8(v_lo1, _mm256_and_si256(b2, v_0f)),
                                       _mm256_shuffle_epi8(v_hi1, _mm256_and_si256(_mm256_srli_epi16(b2, 4), v_0f)));
        __m256i z2 = _mm256_or_si256(_mm256_cmpeq_epi8(m2a, v_z), _mm256_cmpeq_epi8(m2b, v_z));

        __m256i a3 = _mm256_loadu_si256((const __m256i *)(buf + pos + 96u));
        __m256i b3 = _mm256_loadu_si256((const __m256i *)(buf + pos + 97u));
        __m256i m3a = _mm256_and_si256(_mm256_shuffle_epi8(v_lo0, _mm256_and_si256(a3, v_0f)),
                                       _mm256_shuffle_epi8(v_hi0, _mm256_and_si256(_mm256_srli_epi16(a3, 4), v_0f)));
        __m256i m3b = _mm256_and_si256(_mm256_shuffle_epi8(v_lo1, _mm256_and_si256(b3, v_0f)),
                                       _mm256_shuffle_epi8(v_hi1, _mm256_and_si256(_mm256_srli_epi16(b3, 4), v_0f)));
        __m256i z3 = _mm256_or_si256(_mm256_cmpeq_epi8(m3a, v_z), _mm256_cmpeq_epi8(m3b, v_z));

        /* Every byte of z_k is 0xFF when NO match -> AND across all 4 lanes is all-0xFF iff 0 hits in 128 B! */
        __m256i all_miss = _mm256_and_si256(_mm256_and_si256(z0, z1), _mm256_and_si256(z2, z3));
        if (_mm256_movemask_epi8(all_miss) != -1) {
            uint32_t hm0 = ~((uint32_t)_mm256_movemask_epi8(z0));
            if (hm0) return pos + (size_t)__builtin_ctz(hm0);
            uint32_t hm1 = ~((uint32_t)_mm256_movemask_epi8(z1));
            if (hm1) return pos + 32u + (size_t)__builtin_ctz(hm1);
            uint32_t hm2 = ~((uint32_t)_mm256_movemask_epi8(z2));
            if (hm2) return pos + 64u + (size_t)__builtin_ctz(hm2);
            uint32_t hm3 = ~((uint32_t)_mm256_movemask_epi8(z3));
            if (hm3) return pos + 96u + (size_t)__builtin_ctz(hm3);
        }
        pos += 128u;
    }
    while (pos + 31u <= max_pos) {
        __m256i c0 = _mm256_loadu_si256((const __m256i *)(buf + pos));
        __m256i c1 = _mm256_loadu_si256((const __m256i *)(buf + pos + 1u));

        __m256i lo_n0 = _mm256_and_si256(c0, v_0f);
        __m256i hi_n0 = _mm256_and_si256(_mm256_srli_epi16(c0, 4), v_0f);
        __m256i m0    = _mm256_and_si256(_mm256_shuffle_epi8(v_lo0, lo_n0),
                                         _mm256_shuffle_epi8(v_hi0, hi_n0));

        __m256i lo_n1 = _mm256_and_si256(c1, v_0f);
        __m256i hi_n1 = _mm256_and_si256(_mm256_srli_epi16(c1, 4), v_0f);
        __m256i m1    = _mm256_and_si256(_mm256_shuffle_epi8(v_lo1, lo_n1),
                                         _mm256_shuffle_epi8(v_hi1, hi_n1));

        /* Position hits iff BOTH m0 != 0 AND m1 != 0 -> ~(eq(m0,0) | eq(m1,0)) */
        __m256i z01 = _mm256_or_si256(_mm256_cmpeq_epi8(m0, v_z),
                                      _mm256_cmpeq_epi8(m1, v_z));
        uint32_t hit_mask = ~((uint32_t)_mm256_movemask_epi8(z01));
        if (hit_mask != 0u) {
            return pos + (size_t)__builtin_ctz(hit_mask);
        }
        pos += 32u;
    }
    for (; pos <= max_pos; ++pos) {
        uint8_t b0 = buf[pos];
        uint8_t b1 = buf[pos + 1u];
        if ((nm->lo0[b0 & 0x0Fu] & nm->hi0[b0 >> 4u]) &&
            (nm->lo1[b1 & 0x0Fu] & nm->hi1[b1 >> 4u])) {
            return pos;
        }
    }
    return len;
#else
    for (size_t pos = start; pos <= max_pos; ++pos) {
        uint8_t b0 = buf[pos];
        uint8_t b1 = buf[pos + 1u];
        if ((nm->lo0[b0 & 0x0Fu] & nm->hi0[b0 >> 4u]) &&
            (nm->lo1[b1 & 0x0Fu] & nm->hi1[b1 >> 4u])) {
            return pos;
        }
    }
    return len;
#endif
}
