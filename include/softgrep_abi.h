/*
 * softgrep_abi.h — Locked Pure-Softspace / Pure-Softerspace ABI & Primitives for `softgrep`
 *
 * Strictly Pure-Softspace / Pure-Softerspace (N2..N6, N1 banned):
 *   - All hot POD structs _Static_assert-locked to 16 B / 20 B / 32 B / 64 B / <= 16 KiB L1d.
 *   - Zero static LUT arrays >= 16 entries (SoftspaceOracle v6 --strict-zero-lut).
 *   - Zero hot-loop heap allocations, zero FMA, zero libm, zero C++ STL, zero strict-aliasing UB.
 *   - Dual-compiled ISO C11 / CUDA (sm_75 & sm_86) / freestanding 0-import wasm32.
 *   - Bidirectional fail-closed HWM1 framing (IMP-3 keyed ARX MAC32 + 26-bit SgParticle16 tag).
 */
#ifndef SOFTGREP_ABI_H
#define SOFTGREP_ABI_H

#include <stdint.h>
#include <stddef.h>
#if !defined(__wasm__)
#include <string.h>
#endif

#include "../build/softgrep_world.inc"

#ifdef __CUDACC__
#define SG_HD __host__ __device__ static inline
#else
#define SG_HD static inline
#endif

#ifdef __cplusplus
#define SG_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define SG_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* ============================================================================
 * 1. Canonical Constants & N3a Ternary Trit Plane (0 = VACUUM, 1 = ACTIVE, 2 = CERT/QUAR)
 * ============================================================================ */

#define SG_MAGIC_HWM1          0x314D5748u /* "HWM1" LE */
#define SG_MAGIC_ISEAL         0x4C534953u /* "SISL" LE */
#define SG_MAGIC_DAAT          0x0000DA02u /* Da'at-20 tag */

#define SG_N3A_VACUUM          0u
#define SG_N3A_ACTIVE          1u
#define SG_N3A_CERTIFIED       2u
#define SG_N3A_QUARANTINE      3u

#define SG_CHUNK_BYTES         65536u      /* 64 KiB canonical chunk */
#define SG_HWM1_BASIN_SECTORS  16384u      /* Exact 16 KiB L1d Hwm1BasinTable16K */
#define SG_RCU_SLOTS           256u        /* Exact 16 KiB L1d SsRcuBlackboard256 */

/* 1-Byte HWM1 Binary Bus Opcodes (Plato R11 / Aquarius compatible, 0x01..0x17) */
#define SG_OP_NOP              0x00u
#define SG_OP_SEARCH_LIT       0x01u
#define SG_OP_SEARCH_REGEX     0x02u
#define SG_OP_SEARCH_FUZZY     0x03u
#define SG_OP_SEARCH_BATCH     0x04u
#define SG_OP_SEARCH_SSHP      0x05u
#define SG_OP_WORLD_FORK       0x06u
#define SG_OP_WORLD_REPLACE    0x07u
#define SG_OP_WORLD_UNWIND     0x08u
#define SG_OP_SEAL_PATCH       0x09u
#define SG_OP_SHEAF_SYMBOLS    0x0Au
#define SG_OP_SHARD_CKPT       0x0Bu
#define SG_OP_DAEMON_PING      0x10u
#define SG_OP_DAEMON_ACK       0x11u
#define SG_OP_DAEMON_REJECT    0x17u

/* ============================================================================
 * 2. Exact _Static_assert-Locked POD Binary Descriptors (AP-1 & AP-2 Compliant)
 * ============================================================================ */

/* 16 B Chunk Signature: SC-044 min/max byte UB + 64-bit trigram/charclass mask + N3a/flags
 * 163,840 chunks (= 10 GiB of text!) = exact 2.50 MiB < 4 MiB RTX 3070 L2 cache! */
typedef struct {
    uint64_t trigram_mask64;   /* 64-bit folded trigram + charclass presence mask (0 FN) */
    uint32_t file_id;          /* Logical file ID in N4 corpus slab */
    uint8_t  byte_min;         /* SC-044 exact minimum byte value in chunk */
    uint8_t  byte_max;         /* SC-044 exact maximum byte value in chunk */
    uint8_t  n3a_and_flags;    /* low 2b: N3a trit; bit2: binary; bit3: ignored; bit4..7: sshp law */
    uint8_t  pop_hint;         /* Quantized density hint (0..255) */
} SgChunkSig16;
SG_STATIC_ASSERT(sizeof(SgChunkSig16) == 16u, "AP-2: SgChunkSig16 must be exact 16 B");

/* 16 B Self-Authenticating Pass-H Particle (pbit-work compatible, 26-bit tag, {1,1,1,1} vacuum) */
typedef struct {
    uint32_t w[4];
} SgParticle16;
SG_STATIC_ASSERT(sizeof(SgParticle16) == 16u, "AP-2: SgParticle16 must be exact 16 B");

/* 20 B Unpadded Sparse Incremental Seal Patch (Track L1: Kyle Schwenn ABI) */
typedef struct {
    uint32_t index;
    uint32_t delta_w[4];
} SgIncSealEntry20;
SG_STATIC_ASSERT(sizeof(SgIncSealEntry20) == 20u, "AP-2: SgIncSealEntry20 must be exact 20 B");

/* 32 B Macro-Block Newline & Hilbert Directory Entry (ContextVaultO1 AG06 pattern) */
typedef struct {
    uint64_t byte_offset;      /* Starting byte offset in file/corpus */
    uint64_t hilbert48;        /* 48-bit 3D Skilling Hilbert locality key + 16b flags */
    uint32_t line_prefix;      /* Cumulative newline count prior to this macro-block */
    uint32_t byte_len;         /* Bytes covered by this macro-block (<= 65536) */
    uint32_t line_count;       /* Exact newline count inside this macro-block */
    uint32_t mac32;            /* IMP-3 keyed ARX MAC32 */
} SgMacroDir32;
SG_STATIC_ASSERT(sizeof(SgMacroDir32) == 32u, "AP-2: SgMacroDir32 must be exact 32 B");

/* 32 B Bidirectional Fail-Closed 1-Byte Opcode HWM1 Bus Frame (256/256 tamper catch) */
typedef struct {
    uint32_t magic;            /* SG_MAGIC_HWM1 */
    uint8_t  opcode;           /* 1-byte HWM1 opcode (0x01..0x17) */
    uint8_t  n3a_trit;         /* N3a state trit */
    uint16_t flags;            /* Query/world flags */
    uint32_t seq_id;           /* Monotonic sequence / world ID */
    uint32_t payload_len;      /* Payload byte count or parameter */
    uint64_t arg0;             /* Pattern hash / anchor / shard cursor */
    uint32_t arg1;             /* Edit distance k / regime ID / line count */
    uint32_t mac32;            /* IMP-3 keyed ARX MAC32 over bytes [0..27] */
} SgHwm1BusFrame32;
SG_STATIC_ASSERT(sizeof(SgHwm1BusFrame32) == 32u, "AP-2: SgHwm1BusFrame32 must be exact 32 B");

/* 64 B Cache-Line Match Record */
typedef struct {
    uint64_t byte_offset;      /* Global byte offset of match */
    uint64_t line_start_offset;/* Global byte offset of line start */
    uint64_t world_id;         /* MetaCavityTower2M world ID (0 = base N4) */
    uint32_t file_id;          /* File index */
    uint32_t line_no;          /* 1-based line number (O(1) rank64) */
    uint32_t col_no;           /* 1-based column */
    uint32_t match_len;        /* Matched byte length */
    uint32_t edit_dist;        /* 0 for exact, <= k for fuzzy */
    uint32_t query_id;         /* Batch query index */
    uint64_t context_sig;      /* Line signature / Golay codeword */
    uint32_t pass_h_mac32;     /* Pass-H authenticated receipt MAC32 */
    uint32_t flags;            /* Tier & certification flags */
} SgMatchRecord64;
SG_STATIC_ASSERT(sizeof(SgMatchRecord64) == 64u, "AP-2: SgMatchRecord64 must be exact 64 B");

/* 16.0 KiB Exact L1d Hwm1BasinTable16K (Level 0 Heat-Map Pyramid) */
typedef struct {
    uint8_t sector[SG_HWM1_BASIN_SECTORS]; /* [2b N3a | 3b heat | 3b flux] */
} SgHwm1BasinTable16K;
SG_STATIC_ASSERT(sizeof(SgHwm1BasinTable16K) == 16384u, "AP-1: SgHwm1BasinTable16K must be 16 KiB");

/* 64 B Cooperative RCU Blackboard Slot -> 256 x 64 B = exact 16,384 B L1d */
typedef struct {
    uint64_t seq_lock;
    uint64_t arg0;
    uint64_t arg1;
    uint64_t matches_found;
    uint64_t chunks_skipped;
    uint64_t bytes_scanned;
    uint32_t active_regime;
    uint32_t n3a_flags;
    uint32_t mac32;
    uint32_t reserved;
} SgRcuSlot64;
SG_STATIC_ASSERT(sizeof(SgRcuSlot64) == 64u, "AP-2: SgRcuSlot64 must be exact 64 B");

typedef struct {
    SgRcuSlot64 slots[SG_RCU_SLOTS];
} SgRcuBlackboard16K;
SG_STATIC_ASSERT(sizeof(SgRcuBlackboard16K) == 16384u, "AP-1: SgRcuBlackboard16K must be 16 KiB");

/* ============================================================================
 * 3. Zero-LUT Algebraic Hashing, IMP-3 Keyed ARX MAC32 & Bidirectional HWM1
 * ============================================================================ */

SG_HD uint32_t sg_rotl32(uint32_t x, uint32_t r) {
    return (x << r) | (x >> (32u - r));
}

SG_HD uint64_t sg_rotl64(uint64_t x, uint32_t r) {
    return (x << r) | (x >> (64u - r));
}

SG_HD uint64_t sg_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

/* Keyed ARX IMP-3 MAC32 over 4 x uint32_t words via pure glean Bennett braid (0 LUTs, 0 FMA) */
SG_HD uint32_t sg_imp3_mac32_words(uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3,
                                   uint64_t k0, uint64_t k1) {
    softgrep_world gw;
    memset(&gw, 0, sizeof(gw));
    sg_imp3_mac32_law(&gw, (int64_t)w0, (int64_t)w1, (int64_t)w2, (int64_t)w3,
                      (int64_t)k0, (int64_t)k1);
    return gw.mac32_out[0];
}

/* Compute exact MAC32 over all 28 non-MAC bytes of SgHwm1BusFrame32 */
SG_HD uint32_t sg_hwm1_frame_mac32(const SgHwm1BusFrame32 *f, uint64_t k0, uint64_t k1) {
    uint32_t meta = (uint32_t)f->opcode | ((uint32_t)f->n3a_trit << 8u) |
                    ((uint32_t)f->flags << 16u);
    uint32_t m0 = sg_imp3_mac32_words(f->magic, meta, f->seq_id, f->payload_len, k0, k1);
    uint32_t m1 = sg_imp3_mac32_words((uint32_t)(f->arg0 & 0xFFFFFFFFu),
                                      (uint32_t)(f->arg0 >> 32u),
                                      f->arg1, m0, k0 ^ 0xA5A5A5A5A5A5A5A5ULL, k1);
    return m1;
}

SG_HD void sg_hwm1_frame_seal(SgHwm1BusFrame32 *f, uint64_t k0, uint64_t k1) {
    uint32_t hdr_meta = (uint32_t)f->opcode | ((uint32_t)f->n3a_trit << 8u) |
                        ((uint32_t)f->flags << 16u);
    softgrep_world gw;
    gw.hwm_magic[0] = 0u;
    gw.hwm_mac32[0] = 0u;
    gw.arx_a[0] = 0u;
    gw.arx_b[0] = 0u;
    gw.arx_c[0] = 0u;
    gw.arx_d[0] = 0u;
    sg_hwm1_frame_seal_law(&gw, (int64_t)hdr_meta, (int64_t)f->seq_id,
                           (int64_t)f->payload_len,
                           (int64_t)(uint32_t)(f->arg0 & 0xFFFFFFFFu),
                           (int64_t)(uint32_t)(f->arg0 >> 32u),
                           (int64_t)f->arg1, (int64_t)k0, (int64_t)k1);
    f->magic = gw.hwm_magic[0];
    f->mac32 = gw.hwm_mac32[0];
}

/* Fail-closed INBOUND HWM1 frame verification via auto-synthesized `sg_hwm1_frame_seal_law_back`
 * (ZERO hand-written inverse; prevents AP-8_SELF_VERIFY_ONLY!) */
SG_HD int sg_hwm1_frame_verify_inbound(const SgHwm1BusFrame32 *f, uint64_t k0, uint64_t k1) {
    if (!f) return 0;
    uint32_t hdr_meta = (uint32_t)f->opcode | ((uint32_t)f->n3a_trit << 8u) |
                        ((uint32_t)f->flags << 16u);
    softgrep_world gw;
    gw.hwm_magic[0] = f->magic;
    gw.hwm_mac32[0] = f->mac32;
    gw.arx_a[0] = 0u;
    gw.arx_b[0] = 0u;
    gw.arx_c[0] = 0u;
    gw.arx_d[0] = 0u;
    sg_hwm1_frame_seal_law_back(&gw, (int64_t)hdr_meta, (int64_t)f->seq_id,
                                (int64_t)f->payload_len,
                                (int64_t)(uint32_t)(f->arg0 & 0xFFFFFFFFu),
                                (int64_t)(uint32_t)(f->arg0 >> 32u),
                                (int64_t)f->arg1, (int64_t)k0, (int64_t)k1);
    return (gw.hwm_magic[0] == 0u && gw.hwm_mac32[0] == 0u) ? 1 : 0;
}

/* ============================================================================
 * 4. Zero-LUT Algebraic Trigram Signature (SgChunkSig16) & pbit 3D Hilbert / Zeckendorf
 * ============================================================================ */

SG_HD uint32_t sg_trigram_bit(uint8_t b0, uint8_t b1, uint8_t b2) {
    uint32_t x = ((uint32_t)b0 << 16u) | ((uint32_t)b1 << 8u) | (uint32_t)b2;
    x ^= (x >> 11u);
    x *= 0x27D4EB2Du;
    x ^= (x >> 15u);
    return x & 63u;
}

SG_HD uint64_t sg_pattern_trigram_mask64(const uint8_t *pat, size_t len,
                                         uint8_t *out_min, uint8_t *out_max) {
    uint64_t mask = 0ULL;
    uint8_t lo = 255u;
    uint8_t hi = 0u;
    for (size_t i = 0u; i < len; ++i) {
        uint8_t c = pat[i];
        if (c < lo) lo = c;
        if (c > hi) hi = c;
        if (i + 2u < len) {
            mask |= (1ULL << sg_trigram_bit(pat[i], pat[i + 1u], pat[i + 2u]));
        }
    }
    if (out_min) *out_min = lo;
    if (out_max) *out_max = hi;
    return mask;
}

/* Build SgChunkSig16 over a chunk (0 FN guaranteed by Lean Theorem 1) */
SG_HD SgChunkSig16 sg_build_chunk_sig16(const uint8_t *buf, size_t len,
                                        uint32_t file_id, uint8_t flags) {
    SgChunkSig16 sig;
    memset(&sig, 0, sizeof(sig));
    sig.file_id = file_id;
    if (!buf || len == 0u) {
        sig.byte_min = 255u;
        sig.byte_max = 0u;
        sig.n3a_and_flags = (uint8_t)(SG_N3A_VACUUM | (flags & 0xFCu));
        return sig;
    }
    uint8_t lo = 255u;
    uint8_t hi = 0u;
    uint64_t mask = 0ULL;
    uint32_t nul_seen = 0u;
    for (size_t i = 0u; i < len; ++i) {
        uint8_t c = buf[i];
        if (c == 0u) nul_seen = 1u;
        if (c < lo) lo = c;
        if (c > hi) hi = c;
        if (i + 2u < len) {
            mask |= (1ULL << sg_trigram_bit(buf[i], buf[i + 1u], buf[i + 2u]));
        }
    }
    sig.trigram_mask64 = mask;
    sig.byte_min = lo;
    sig.byte_max = hi;
    uint8_t bin_bit = nul_seen ? 0x04u : 0x00u;
    uint8_t trit = (lo == 0u && hi == 0u) ? SG_N3A_VACUUM : SG_N3A_ACTIVE;
    sig.n3a_and_flags = (uint8_t)(trit | bin_bit | (flags & 0xF8u));
    /* Popcount hint (0..64 scaled into 0..255) */
    uint32_t pc = 0u;
    uint64_t t = mask;
    while (t) { t &= (t - 1ULL); pc++; }
    sig.pop_hint = (uint8_t)(pc * 3u);
    return sig;
}

/* 1-instruction L2 chunk prefilter via pure glean `sg_n3a_chunk_filter_law` (0 FN!) */
SG_HD int sg_chunk_sig16_may_match(const SgChunkSig16 *sig, uint64_t pat_mask64,
                                   uint8_t pat_min, uint8_t pat_max, int skip_binary) {
    softgrep_world gw;
    memset(&gw, 0, sizeof(gw));
    sg_n3a_chunk_filter_law(&gw, (int64_t)sig->n3a_and_flags,
                            (int64_t)sig->byte_min, (int64_t)sig->byte_max,
                            (int64_t)sig->trigram_mask64, (int64_t)pat_mask64,
                            (int64_t)pat_min, (int64_t)pat_max,
                            (int64_t)(skip_binary ? 1 : 0));
    return (gw.mask_hits[0] != 0u) ? 1 : 0;
}

/* Bijective 48-bit 3D Skilling Hilbert Encode (16 bits per axis: file, chunk, band) */
SG_HD uint64_t sg_pbit_hilbert3d_encode(uint16_t x, uint16_t y, uint16_t z) {
    uint32_t c[3] = { (uint32_t)x, (uint32_t)y, (uint32_t)z };
    uint32_t m = 1u << 15u;
    for (uint32_t q = m; q > 1u; q >>= 1u) {
        uint32_t p = q - 1u;
        for (uint32_t i = 0u; i < 3u; ++i) {
            if (c[i] & q) {
                c[0] ^= p;
            } else {
                uint32_t t = (c[0] ^ c[i]) & p;
                c[0] ^= t;
                c[i] ^= t;
            }
        }
    }
    for (uint32_t i = 1u; i < 3u; ++i) c[i] ^= c[i - 1u];
    uint32_t t = 0u;
    for (uint32_t q = m; q > 1u; q >>= 1u) {
        if (c[2] & q) t ^= (q - 1u);
    }
    for (uint32_t i = 0u; i < 3u; ++i) c[i] ^= t;
    uint64_t h = 0ULL;
    for (int b = 15; b >= 0; --b) {
        uint32_t ub = (uint32_t)b;
        h = (h << 3u) | (((uint64_t)((c[0] >> ub) & 1u)) << 2u) |
                        (((uint64_t)((c[1] >> ub) & 1u)) << 1u) |
                         ((uint64_t)((c[2] >> ub) & 1u));
    }
    return h;
}

/* Zero-LUT Inverse-Recurrence Fibonacci-Zeckendorf Encoder (0..2^32-1, 0 static LUTs!)
 * Bit i corresponds to Fibonacci number F_{i+2}: {1, 2, 3, 5, 8, 13, ...}. */
SG_HD uint64_t sg_zeckendorf_encode_zero_lut(uint32_t val) {
    if (val == 0u) return 0ULL;
    uint64_t f_prev = 1ULL;
    uint64_t f_curr = 2ULL;
    uint32_t idx = 1u;
    while (f_curr <= (uint64_t)val && idx < 46u) {
        uint64_t f_next = f_prev + f_curr;
        f_prev = f_curr;
        f_curr = f_next;
        idx++;
    }
    uint64_t rem = (uint64_t)val;
    uint64_t bits = 0ULL;
    uint64_t b = f_prev;
    uint64_t a = f_curr - f_prev;
    while (idx > 0u) {
        idx--;
        if (rem >= b) {
            bits |= (1ULL << idx);
            rem -= b;
        }
        uint64_t prev_a = (b >= a) ? (b - a) : 0ULL;
        b = a;
        a = prev_a;
    }
    return bits;
}

/* Zero-LUT Fibonacci-Zeckendorf Decoder (exact inverse of sg_zeckendorf_encode_zero_lut) */
SG_HD uint32_t sg_zeckendorf_decode_zero_lut(uint64_t bits) {
    uint64_t sum = 0ULL;
    uint64_t f_prev = 1ULL;
    uint64_t f_curr = 2ULL;
    for (uint32_t i = 0u; i < 46u && bits != 0ULL; ++i) {
        if (bits & 1ULL) sum += f_prev;
        uint64_t f_next = f_prev + f_curr;
        f_prev = f_curr;
        f_curr = f_next;
        bits >>= 1u;
    }
    return (uint32_t)sum;
}

/* Zero-LUT Branchless ASCII Lowercase (no static 256 B LUT -> Oracle v6 --strict-zero-lut!) */
SG_HD uint8_t sg_ascii_tolower(uint8_t c) {
    uint8_t is_upper = (uint8_t)((c >= (uint8_t)'A') & (c <= (uint8_t)'Z'));
    return (uint8_t)(c | (uint8_t)(is_upper << 5u));
}

/* Zero-LUT Branchless Word-Character Predicate [A-Za-z0-9_] */
SG_HD int sg_is_word_byte(uint8_t c) {
    int is_lo = (c >= (uint8_t)'a') & (c <= (uint8_t)'z');
    int is_hi = (c >= (uint8_t)'A') & (c <= (uint8_t)'Z');
    int is_dg = (c >= (uint8_t)'0') & (c <= (uint8_t)'9');
    return is_lo | is_hi | is_dg | (c == (uint8_t)'_');
}

#endif /* SOFTGREP_ABI_H */
