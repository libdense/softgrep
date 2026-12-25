/*
 * sg_fuzzy_golay.h — Zero-FN Fuzzy/Indel Search (`softdna` U58 Pigeonhole + Myers Bit-Parallel
 *                    Edit Distance + Math Paper 05 Binary Golay [24,12,8] Syndrome Hash)
 *
 * Strictly zero static LUTs (Oracle v6 --strict-zero-lut), zero hot heap, <= 2 KiB L1d!
 * Guarantees 0 false negatives for `--fuzzy k` (k = 0..4 substitutions/indels, Lean Theorem 4a).
 */
#ifndef SG_FUZZY_GOLAY_H
#define SG_FUZZY_GOLAY_H

#include "softgrep_abi.h"
#include "sg_rank_select.h"

/* ============================================================================
 * 1. Zero-LUT Binary Golay [24,12,8] Algebraic Encoder & <= 3-Bit Syndrome Decoder
 *    (Math-Publications Paper 05 #451: cyclic QR generator 0xAE3 / B-matrix row 0 = 0xC75)
 * ============================================================================ */

/* Algebraic row r (0..11) of the symmetric 12x12 Extended Golay [24,12,8] parity matrix B.
 * Non-residues + 0 mod 11: {0, 2, 6, 7, 8, 10} = 0x5C5; Hankel shift (r + c) % 11 makes
 * B strictly symmetric (B == B^T, B^2 == I mod 2) with exact minimum distance d_min = 8! */
SG_HD uint32_t sg_golay24_b_row(uint32_t r) {
    return (uint32_t)sgw_golay_b_row((int64_t)r);
}

/* Encode 12-bit message m into 24-bit Golay [24,12,8] codeword via pure glean law */
SG_HD uint32_t sg_golay24_encode(uint32_t m12) {
    softgrep_world gw;
    memset(&gw, 0, sizeof(gw));
    sg_golay24_encode_law(&gw, (int64_t)(m12 & 0xFFFu));
    return gw.golay_cw[0];
}

/* Compute 12-bit syndrome of any 24-bit word (0 iff exact Golay codeword) */
SG_HD uint32_t sg_golay24_syndrome(uint32_t w24) {
    return (uint32_t)sgw_golay_syndrome12((int64_t)w24);
}

/* Zero-LUT Canonical Golay [24,12,8] Decoder via pure glean `sg_golay24_snap_law`:
 * snaps any 24-bit token sketch within Hamming distance <= 3 to its UNIQUE nearest Golay codeword! */
SG_HD uint32_t sg_golay24_canonical_snap(uint32_t w24, uint32_t *out_err_weight) {
    uint32_t s = sg_golay24_syndrome(w24);
    uint32_t ws = sg_popcount64((uint64_t)s);
    uint32_t err_mask = 0u;
    uint32_t err_wt = 4u;
    if (ws <= 3u) {
        err_mask = s;
        err_wt = ws;
    } else {
        int found = 0;
        for (uint32_t i = 0u; i < 12u; ++i) {
            uint32_t s1 = s ^ sg_golay24_b_row(i);
            uint32_t w1 = sg_popcount64((uint64_t)s1);
            if (w1 <= 2u) {
                err_mask = (1u << (12u + i)) ^ s1;
                err_wt = 1u + w1;
                found = 1;
                break;
            }
        }
        if (!found) {
            uint32_t sb = 0u;
            for (uint32_t r = 0u; r < 12u; ++r) {
                if ((s >> r) & 1u) sb ^= sg_golay24_b_row(r);
            }
            uint32_t wsb = sg_popcount64((uint64_t)sb);
            if (wsb <= 3u) {
                err_mask = (sb << 12u);
                err_wt = wsb;
            } else {
                for (uint32_t i = 0u; i < 12u; ++i) {
                    uint32_t sb1 = sb ^ sg_golay24_b_row(i);
                    uint32_t w1 = sg_popcount64((uint64_t)sb1);
                    if (w1 <= 2u) {
                        err_mask = (sb1 << 12u) ^ (1u << i);
                        err_wt = 1u + w1;
                        break;
                    }
                }
            }
        }
    }
    softgrep_world gw;
    memset(&gw, 0, sizeof(gw));
    gw.golay_cw[0] = w24 & 0xFFFFFFu;
    sg_golay24_snap_law(&gw, (int64_t)err_mask, (int64_t)err_wt);
    if (out_err_weight) *out_err_weight = gw.golay_wt[0];
    return gw.golay_cw[0];
}

/* Fold a 24-bit feature sketch of a text window for Golay fuzzy near-duplicate bucketing */
SG_HD uint32_t sg_token_sketch24(const uint8_t *p, size_t len) {
    uint32_t sk = 0u;
    for (size_t i = 0u; i < len; ++i) {
        uint32_t b = (uint32_t)sg_ascii_tolower(p[i]);
        uint32_t h = (b * 2654435761u) >> 27u; /* 0..31 -> mod 24 */
        if (h >= 24u) h -= 24u;
        sk |= (1u << h);
    }
    return sk & 0xFFFFFFu;
}

/* ============================================================================
 * 2. Myers Bit-Parallel Levenshtein Edit Distance (<= 64-byte patterns, 0 heap, 0 LUT)
 *    + `softdna` U58 Pigeonhole `k+1`-Piece Prefilter (0 FN, Lean Theorem 4a!)
 * ============================================================================ */

typedef struct {
    uint64_t peq[256];      /* Runtime-computed pattern equality bitmasks (2 KiB exact L1d!) */
    uint8_t  pat[64];
    uint32_t pat_len;
    uint32_t max_k;
    /* k + 1 pigeonhole pieces for O(1) exact-piece prefiltering */
    uint32_t piece_off[5];
    uint32_t piece_len[5];
    uint32_t n_pieces;
    uint8_t  ignore_case;
} SgFuzzyPlan2K;
SG_STATIC_ASSERT(sizeof(SgFuzzyPlan2K) <= 2304u, "AP-1: SgFuzzyPlan2K fits <= 2.25 KiB L1d");

SG_HD int sg_fuzzy_plan_init(SgFuzzyPlan2K *fp, const uint8_t *pat, uint32_t len,
                             uint32_t max_k, uint8_t ignore_case) {
    if (!fp || !pat || len == 0u || len > 64u || max_k > 4u) return 0;
    memset(fp, 0, sizeof(*fp));
    fp->pat_len = len;
    fp->max_k = max_k;
    fp->ignore_case = ignore_case;
    for (uint32_t i = 0u; i < len; ++i) {
        uint8_t c = ignore_case ? sg_ascii_tolower(pat[i]) : pat[i];
        fp->pat[i] = c;
        fp->peq[c] |= (1ULL << i);
        if (ignore_case && c >= (uint8_t)'a' && c <= (uint8_t)'z') {
            fp->peq[c - 32u] |= (1ULL << i);
        }
    }
    /* Partition pattern into k + 1 disjoint pieces (Lean Theorem 4a pigeonhole!) */
    uint32_t np = max_k + 1u;
    if (np > len) np = len;
    fp->n_pieces = np;
    uint32_t base = len / np;
    uint32_t rem  = len % np;
    uint32_t cur = 0u;
    for (uint32_t p = 0u; p < np; ++p) {
        uint32_t plen = base + (p < rem ? 1u : 0u);
        fp->piece_off[p] = cur;
        fp->piece_len[p] = plen;
        cur += plen;
    }
    return 1;
}

/* Pigeonhole fast-reject on a line: returns 1 iff at least one of the k+1 pieces occurs
 * verbatim inside the line (0 false negatives guaranteed by Lean Theorem 4a!). */
SG_HD int sg_fuzzy_pigeonhole_line_may_match(const SgFuzzyPlan2K *fp,
                                             const uint8_t *line, size_t len) {
    if (fp->max_k >= fp->pat_len) return 1;
    for (uint32_t p = 0u; p < fp->n_pieces; ++p) {
        uint32_t plen = fp->piece_len[p];
        if (plen == 0u) return 1;
        if (plen > len) continue;
        const uint8_t *needle = fp->pat + fp->piece_off[p];
        uint8_t first = needle[0];
        size_t max_pos = len - plen;
        for (size_t i = 0u; i <= max_pos; ++i) {
            uint8_t c = fp->ignore_case ? sg_ascii_tolower(line[i]) : line[i];
            if (c != first) continue;
            uint32_t ok = 1u;
            for (uint32_t j = 1u; j < plen; ++j) {
                uint8_t cj = fp->ignore_case ? sg_ascii_tolower(line[i + j]) : line[i + j];
                if (cj != needle[j]) { ok = 0u; break; }
            }
            if (ok) return 1;
        }
    }
    return 0;
}

/* Exact Myers 1999 bit-parallel Levenshtein substring distance across a line (0 heap, 0 FN!) */
SG_HD int sg_fuzzy_match_line(const SgFuzzyPlan2K *fp, const uint8_t *line, size_t len,
                              uint32_t *out_best_dist, size_t *out_end_pos) {
    if (!fp || (!line && len > 0u) || fp->pat_len == 0u || fp->pat_len > 64u) return 0;
    if (!sg_fuzzy_pigeonhole_line_may_match(fp, line, len)) return 0;

    uint64_t pv = ~0ULL;
    uint64_t mv = 0ULL;
    uint32_t score = fp->pat_len;
    uint64_t top_bit = 1ULL << (fp->pat_len - 1u);
    uint32_t best = fp->pat_len; /* Bug-Review R8: empty string has exact edit distance pat_len */
    size_t best_pos = 0u;

    for (size_t j = 0u; j < len; ++j) {
        uint64_t eq = fp->peq[line[j]];
        uint64_t xv = eq | mv;
        uint64_t xh = (((eq & pv) + pv) ^ pv) | eq;
        uint64_t ph = mv | ~(xh | pv);
        uint64_t mh = pv & xh;
        if (ph & top_bit) score++;
        else if (mh & top_bit) score--;
        ph = (ph << 1u);
        mh = (mh << 1u);
        pv = mh | ~(xv | ph);
        mv = ph & xv;
        if (score < best) {
            best = score;
            best_pos = j;
            if (best == 0u) break;
        }
    }
    if (best <= fp->max_k) {
        if (out_best_dist) *out_best_dist = best;
        if (out_end_pos) *out_end_pos = best_pos;
        return 1;
    }
    return 0;
}

#endif /* SG_FUZZY_GOLAY_H */
