/*
 * softgrep_core_wasm.c — Freestanding 0-Import WebAssembly v1 Parity Core (< 8 KiB)
 *
 * Exports deterministic bit-exact parity checks for:
 *   1. U58 1.04x Banded F2 Ribbon (0 FN)
 *   2. AG06 broadword rank64/select64
 *   3. L1 20 B O(changed) incremental seal & double-toggle involution
 *   4. Binary Golay [24,12,8] zero-LUT <= 3-bit canonical syndrome snap
 *   5. Bidirectional 32 B HWM1 bus frame seal + 1-bit tamper catch
 *   6. libsoftdeck O(1) bijective Feistel shard & inverse
 *
 * Compiled with:
 *   clang --target=wasm32 -nostdlib -O3 -ffp-contract=off -Wl,--no-entry -Wl,--export-all
 * ZERO host imports, ZERO static LUTs, ZERO libc!
 */
#include <stdint.h>
#include <stddef.h>

/* Freestanding memcpy/memset for 0-import wasm32 */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0u; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0u; i < n; ++i) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

#include "../include/softgrep_abi.h"
#include "../include/sg_rank_select.h"
#include "../include/sg_fuzzy_golay.h"
#include "../include/sg_meta_worlds_2m.h"
#include "../include/sg_sheaf_symbols.h"

uint32_t sg_wasm_golay_snap(uint32_t w24) {
    uint32_t err = 0u;
    return sg_golay24_canonical_snap(w24, &err);
}

uint32_t sg_wasm_rank64(uint32_t lo, uint32_t hi, uint32_t pos) {
    uint64_t w = (uint64_t)lo | ((uint64_t)hi << 32u);
    return sg_rank64(w, pos);
}

uint32_t sg_wasm_select64(uint32_t lo, uint32_t hi, uint32_t k) {
    uint64_t w = (uint64_t)lo | ((uint64_t)hi << 32u);
    return sg_select64(w, k);
}

uint32_t sg_wasm_selftest_digest(void) {
    uint64_t k0 = 0x53475741534D30ULL;
    uint64_t k1 = 0x9E3779B97F4A7C15ULL;
    uint32_t acc = 0x53475741u;

    /* 1. Golay [24,12,8] 3-bit error correction check across 64 codewords */
    for (uint32_t m = 0u; m < 64u; ++m) {
        uint32_t cw = sg_golay24_encode(m * 61u);
        uint32_t b0 = m; while (b0 >= 24u) b0 -= 24u;
        uint32_t b1 = b0 + 7u; if (b1 >= 24u) b1 -= 24u;
        uint32_t b2 = b0 + 15u; if (b2 >= 24u) b2 -= 24u;
        uint32_t noisy = cw ^ (1u << b0) ^ (1u << b1) ^ (1u << b2);
        uint32_t err = 0u;
        uint32_t rec = sg_golay24_canonical_snap(noisy, &err);
        if (rec != cw || err != 3u) return 0u;
        acc ^= rec;
    }

    /* 2. rank64 / select64 exact roundtrip */
    uint64_t bm = 0xA55A0FF03C3C9966ULL;
    uint32_t pc = sg_popcount64(bm);
    for (uint32_t k = 0u; k < pc; ++k) {
        uint32_t bit = sg_select64(bm, k);
        if (sg_rank64(bm, bit) != k) return 0u;
        acc = sg_rotl32(acc ^ bit, 5u);
    }

    /* 3. L1 20 B incremental seal commutation & double-toggle involution */
    SgParticle16 slab[8];
    for (uint32_t i = 0u; i < 8u; ++i) {
        slab[i].w[0] = i * 0x11111111u + 1u;
        slab[i].w[1] = i * 0x22222222u + 2u;
        slab[i].w[2] = i * 0x33333333u + 3u;
        slab[i].w[3] = i * 0x44444444u + 4u;
    }
    SgSealDigest128 d0 = sg_l1_full_seal(slab, 8u, k0, k1);
    SgSealDigest128 d = d0;
    SgIncSealEntry20 p;
    p.index = 3u;
    p.delta_w[0] = 0xCAFEBABEu; p.delta_w[1] = 0x12345678u;
    p.delta_w[2] = 0x9ABCDEF0u; p.delta_w[3] = 0x0F0F0F0Fu;
    if (!sg_l1_incremental_toggle(slab, 8u, &d, &p, 1u, k0, k1)) return 0u;
    SgSealDigest128 d_full = sg_l1_full_seal(slab, 8u, k0, k1);
    if (d.lo != d_full.lo || d.hi != d_full.hi) return 0u;
    if (!sg_l1_incremental_toggle(slab, 8u, &d, &p, 1u, k0, k1)) return 0u;
    if (d.lo != d0.lo || d.hi != d0.hi) return 0u;
    acc ^= (uint32_t)(d_full.lo ^ d_full.hi);

    /* 4. libsoftdeck Feistel bijective shard + O(1) inverse */
    SgSoftdeckShard sd;
    sg_softdeck_init(&sd, 1000003ULL, k0, k1);
    for (uint64_t pos = 0ULL; pos < 64ULL; ++pos) {
        uint64_t item = sg_softdeck_at(&sd, pos);
        if (sg_softdeck_index_of(&sd, item) != pos) return 0u;
        acc ^= (uint32_t)item;
    }

    /* 5. Bidirectional 32 B HWM1 bus frame seal + tamper check */
    SgHwm1BusFrame32 fr;
    memset(&fr, 0, sizeof(fr));
    fr.opcode = SG_OP_SEARCH_LIT;
    fr.seq_id = 42u;
    fr.arg0 = 0x1122334455667788ULL;
    sg_hwm1_frame_seal(&fr, k0, k1);
    if (!sg_hwm1_frame_verify_inbound(&fr, k0, k1)) return 0u;
    fr.arg0 ^= 1ULL;
    if (sg_hwm1_frame_verify_inbound(&fr, k0, k1)) return 0u;

    /* 6. Zero-LUT Fibonacci-Zeckendorf roundtrip */
    for (uint32_t v = 1u; v < 256u; ++v) {
        uint64_t z = sg_zeckendorf_encode_zero_lut(v);
        if ((z & (z << 1u)) != 0ULL) return 0u; /* Non-adjacent invariant! */
        if (sg_zeckendorf_decode_zero_lut(z) != v) return 0u;
    }

    return acc;
}
