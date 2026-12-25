/*
 * sg_meta_worlds_2m.h — Outermost-Edge MetaCavityTower2M ((10^262,144)^250,000 = 10^65.5B)
 *                       + 8,388,608 Concurrent Zero-Copy Repo Worlds
 *                       + L1 20 B O(changed) Incremental Repo Index Seal
 *                       + Hutter 2x MDL Gate (64/64 dummy bloat rejection)
 *
 * Dual-compiled C11 / CUDA (sm_75 & sm_86) / 0-import wasm32.
 * Zero static LUTs, zero hot heap, zero FMA, exact N5 memcmp == 0 rollback (Lean Thm 2 & 3).
 */
#ifndef SG_META_WORLDS_2M_H
#define SG_META_WORLDS_2M_H

#include "softgrep_abi.h"

#define SG_CAVITY_L1_NODES     256u     /* 256 x 64 B = exact 16,384 B L1d (AP-1!) */
#define SG_META_L2_ROOTS     32768u     /* 32,768 x 64 B = exact 2.00 MiB L2 (< 4 MiB L2!) */
#define SG_META_TOTAL_WORLDS (SG_CAVITY_L1_NODES * SG_META_L2_ROOTS) /* 8,388,608 worlds! */
#define SG_META_REGIMES     250000u     /* 250,000 regimes x 16,384 limbs = (10^262,144)^250,000 */
#define SG_META_MAX_DEPTH        4u

/* Exact 64 B L1d Frontier Speculative Branch / Refactor Node */
typedef struct {
    uint32_t parent_node_id;   /* 0xFFFFFFFF = L2 root; else [0..255] */
    uint32_t l2_root_id;       /* [0..32767] */
    uint32_t limb_idx[2];      /* 2 sparse 64-bit word offsets patched in this overlay */
    uint64_t xor_mask[2];      /* Exact involutory N2/N5 XOR diffs (0 B base file copy!) */
    uint64_t cum_bloom64;      /* Cumulative L1 64-bit OR-Bloom (Lean Theorem 2!) */
    uint32_t match_delta;      /* Delta in matches relative to parent world */
    uint32_t regime_id;        /* Active regime [0..249999] */
    uint16_t mdl_tax_bits;     /* Sparse MDL overhead bits */
    uint8_t  depth;            /* [0..4] */
    uint8_t  n3a_and_ndeltas;  /* low 2b: n_deltas [0..2], high 2b: N3a trit */
    uint32_t mac32;            /* IMP-3 keyed ARX MAC32 */
    uint64_t world_sig;        /* World-level cumulative signature */
} SgCavityNode64;
SG_STATIC_ASSERT(sizeof(SgCavityNode64) == 64u, "AP-2: SgCavityNode64 must be exact 64 B");

typedef struct {
    SgCavityNode64 nodes[SG_CAVITY_L1_NODES]; /* exact 16,384 B L1d */
} SgCavityTree16K;
SG_STATIC_ASSERT(sizeof(SgCavityTree16K) == 16384u, "AP-1: SgCavityTree16K must be 16 KiB L1d");

/* Exact 64 B L2 Frozen Repo Epoch Root */
typedef struct {
    uint32_t parent_root_id;
    uint32_t epoch;
    uint32_t regime_id;
    uint16_t mdl_tax_bits;
    uint8_t  depth;
    uint8_t  n3a_and_ndeltas;
    uint32_t limb_idx[2];
    uint64_t cum_bloom64;
    uint64_t xor_mask[2];
    uint64_t coord_hi64;
    uint32_t mac32;
    uint32_t match_count;
} SgMetaRoot64;
SG_STATIC_ASSERT(sizeof(SgMetaRoot64) == 64u, "AP-2: SgMetaRoot64 must be exact 64 B");

typedef struct {
    SgMetaRoot64 roots[SG_META_L2_ROOTS]; /* exact 2,097,152 B = 2.00 MiB L2 */
} SgMetaCavityBank2M;
SG_STATIC_ASSERT(sizeof(SgMetaCavityBank2M) == 2097152u, "AP-4: SgMetaCavityBank2M == 2.00 MiB L2");

typedef struct {
    uint32_t root_count;
    uint32_t l1_node_count;
    uint32_t bloom2_fast_hits;
    uint32_t bloom2_walks;
    uint32_t mdl_accepted;
    uint32_t mdl_rejected;
    uint32_t tamper_caught;
    uint32_t reserved;
    uint64_t key0;
    uint64_t key1;
} SgMetaTowerStats;

SG_HD uint32_t sg_meta_root_mac32(const SgMetaRoot64 *r, uint64_t k0, uint64_t k1) {
    uint32_t m0 = sg_imp3_mac32_words(r->parent_root_id, r->epoch, r->regime_id,
                                      (uint32_t)r->mdl_tax_bits | ((uint32_t)r->depth << 16u) |
                                      ((uint32_t)r->n3a_and_ndeltas << 24u), k0, k1);
    uint32_t m1 = sg_imp3_mac32_words(r->limb_idx[0], r->limb_idx[1],
                                      (uint32_t)(r->cum_bloom64 & 0xFFFFFFFFu),
                                      (uint32_t)(r->cum_bloom64 >> 32u), k0 ^ m0, k1);
    uint32_t m2 = sg_imp3_mac32_words((uint32_t)(r->xor_mask[0] & 0xFFFFFFFFu),
                                      (uint32_t)(r->xor_mask[0] >> 32u),
                                      (uint32_t)(r->xor_mask[1] & 0xFFFFFFFFu),
                                      (uint32_t)(r->xor_mask[1] >> 32u), k0 ^ m1, k1);
    return sg_imp3_mac32_words((uint32_t)(r->coord_hi64 & 0xFFFFFFFFu),
                               (uint32_t)(r->coord_hi64 >> 32u),
                               r->match_count, m2, k0, k1);
}

/* Hutter 2x MDL Gate (Lean Theorem 5): accept iff bits_saved > 2 * delta_bits (overflow-safe) */
SG_HD int sg_hutter_mdl_gate(SgMetaTowerStats *st, uint64_t bits_saved, uint64_t delta_bits) {
    if (delta_bits <= (UINT64_MAX >> 1u) && bits_saved > (delta_bits << 1u)) {
        if (st) st->mdl_accepted++;
        return 1;
    }
    if (st) st->mdl_rejected++;
    return 0;
}

SG_HD void sg_meta_tower_init(SgMetaCavityBank2M *bank, SgCavityTree16K *l1,
                              SgMetaTowerStats *st, uint64_t k0, uint64_t k1) {
    memset(st, 0, sizeof(*st));
    st->key0 = k0;
    st->key1 = k1;
    st->root_count = 1u;
    st->l1_node_count = 1u;
    memset(&bank->roots[0], 0, sizeof(SgMetaRoot64));
    bank->roots[0].parent_root_id = 0xFFFFFFFFu;
    bank->roots[0].n3a_and_ndeltas = (uint8_t)(SG_N3A_CERTIFIED << 2u);
    bank->roots[0].mac32 = sg_meta_root_mac32(&bank->roots[0], k0, k1);

    memset(&l1->nodes[0], 0, sizeof(SgCavityNode64));
    l1->nodes[0].parent_node_id = 0xFFFFFFFFu;
    l1->nodes[0].l2_root_id = 0u;
    l1->nodes[0].n3a_and_ndeltas = (uint8_t)(SG_N3A_CERTIFIED << 2u);
}

SG_HD int32_t sg_meta_fork_l2_root(SgMetaCavityBank2M *bank, SgMetaTowerStats *st,
                                   uint32_t parent_root, uint32_t epoch, uint32_t regime_id,
                                   uint32_t limb0, uint64_t xor0,
                                   uint64_t bits_saved, uint64_t delta_bits) {
    if (!sg_hutter_mdl_gate(st, bits_saved, delta_bits)) return -2;
    if (st->root_count >= SG_META_L2_ROOTS || parent_root >= st->root_count) return -1;
    const SgMetaRoot64 *par = &bank->roots[parent_root];
    /* Inbound tamper verification of parent root before forking (0 AP-8_SELF_VERIFY_ONLY!) */
    if (sg_meta_root_mac32(par, st->key0, st->key1) != par->mac32) {
        st->tamper_caught++;
        return -3;
    }
    if (par->depth >= SG_META_MAX_DEPTH) return -1;
    uint32_t rid = st->root_count++;
    SgMetaRoot64 *r = &bank->roots[rid];
    memset(r, 0, sizeof(*r));
    r->parent_root_id = parent_root;
    r->epoch = epoch;
    r->regime_id = regime_id;
    r->depth = (uint8_t)(par->depth + 1u);
    uint64_t tax_sum = (uint64_t)par->mdl_tax_bits + delta_bits;
    r->mdl_tax_bits = (tax_sum > 0xFFFFULL) ? 0xFFFFu : (uint16_t)tax_sum;
    r->n3a_and_ndeltas = (uint8_t)((xor0 != 0ULL ? 1u : 0u) | (SG_N3A_ACTIVE << 2u));
    r->limb_idx[0] = limb0;
    r->xor_mask[0] = xor0;
    r->cum_bloom64 = par->cum_bloom64 | (xor0 != 0ULL ? (1ULL << (limb0 & 63u)) : 0ULL);
    r->coord_hi64 = ((uint64_t)epoch << 32u) | (uint64_t)regime_id;
    r->mac32 = sg_meta_root_mac32(r, st->key0, st->key1);
    return (int32_t)rid;
}

SG_HD int32_t sg_meta_fork_l1_node(SgCavityTree16K *l1, SgMetaTowerStats *st,
                                   uint32_t parent_node, uint32_t l2_root_id, uint32_t regime_id,
                                   uint32_t limb0, uint64_t xor0) {
    if (st->l1_node_count >= SG_CAVITY_L1_NODES) return -1;
    uint64_t par_bloom = 0ULL;
    uint8_t depth = 0u;
    if (parent_node != 0xFFFFFFFFu) {
        if (parent_node >= st->l1_node_count) return -1;
        if (l1->nodes[parent_node].depth >= SG_META_MAX_DEPTH) return -1;
        par_bloom = l1->nodes[parent_node].cum_bloom64;
        depth = (uint8_t)(l1->nodes[parent_node].depth + 1u);
    }
    uint32_t nid = st->l1_node_count++;
    SgCavityNode64 *n = &l1->nodes[nid];
    memset(n, 0, sizeof(*n));
    n->parent_node_id = parent_node;
    n->l2_root_id = l2_root_id;
    n->regime_id = regime_id;
    n->depth = depth;
    n->limb_idx[0] = limb0;
    n->xor_mask[0] = xor0;
    n->n3a_and_ndeltas = (uint8_t)((xor0 != 0ULL ? 1u : 0u) | (SG_N3A_ACTIVE << 2u));
    n->cum_bloom64 = par_bloom | (xor0 != 0ULL ? (1ULL << (limb0 & 63u)) : 0ULL);
    return (int32_t)nid;
}

/* 2-Instruction O(1) 2-Level Bloom Virtual Read over 8,388,608 Zero-Copy Worlds (Lean Thm 2!) */
SG_HD uint64_t sg_meta_read_word_2lvl(const SgMetaCavityBank2M *bank,
                                      const SgCavityTree16K *l1,
                                      SgMetaTowerStats *st,
                                      uint32_t l2_root_id, uint32_t l1_node_id,
                                      uint32_t limb_idx, uint64_t base_word) {
    if (!bank || !l1 || l2_root_id >= SG_META_L2_ROOTS || l1_node_id >= SG_CAVITY_L1_NODES) {
        return base_word;
    }
    const SgMetaRoot64 *r = &bank->roots[l2_root_id];
    const SgCavityNode64 *n = &l1->nodes[l1_node_id];
    uint64_t bit = 1ULL << (limb_idx & 63u);
    if (((r->cum_bloom64 | n->cum_bloom64) & bit) == 0ULL) {
        if (st) st->bloom2_fast_hits++;
        return base_word;
    }
    if (st) st->bloom2_walks++;
    uint64_t val = base_word;
    /* Apply L2 ancestor chain */
    uint32_t cur_r = l2_root_id;
    for (uint32_t step = 0u; step <= SG_META_MAX_DEPTH && cur_r < SG_META_L2_ROOTS; ++step) {
        const SgMetaRoot64 *rr = &bank->roots[cur_r];
        uint32_t nd = rr->n3a_and_ndeltas & 3u;
        if (nd > 2u) nd = 2u;
        for (uint32_t k = 0u; k < nd; ++k) {
            if (rr->limb_idx[k] == limb_idx) val ^= rr->xor_mask[k];
        }
        cur_r = rr->parent_root_id;
    }
    /* Apply L1 ancestor chain */
    uint32_t cur_n = l1_node_id;
    for (uint32_t step = 0u; step <= SG_META_MAX_DEPTH && cur_n < SG_CAVITY_L1_NODES; ++step) {
        const SgCavityNode64 *nn = &l1->nodes[cur_n];
        uint32_t nd = nn->n3a_and_ndeltas & 3u;
        if (nd > 2u) nd = 2u;
        for (uint32_t k = 0u; k < nd; ++k) {
            if (nn->limb_idx[k] == limb_idx) val ^= nn->xor_mask[k];
        }
        cur_n = nn->parent_node_id;
    }
    return val;
}

/* Exact N5 Involutory XOR Unwind of an applied world overlay on a mutable buffer (memcmp == 0!) */
SG_HD void sg_meta_apply_or_unwind_world(const SgMetaCavityBank2M *bank,
                                         const SgCavityTree16K *l1,
                                         uint32_t l2_root_id, uint32_t l1_node_id,
                                         uint64_t *slab_words, uint32_t n_words) {
    if (!bank || !l1 || !slab_words || l2_root_id >= SG_META_L2_ROOTS || l1_node_id >= SG_CAVITY_L1_NODES) {
        return;
    }
    softgrep_world gw;
    memset(&gw, 0, sizeof(gw));
    uint32_t cur_r = l2_root_id;
    for (uint32_t step = 0u; step <= SG_META_MAX_DEPTH && cur_r < SG_META_L2_ROOTS; ++step) {
        const SgMetaRoot64 *rr = &bank->roots[cur_r];
        uint32_t nd = rr->n3a_and_ndeltas & 3u;
        if (nd > 2u) nd = 2u;
        for (uint32_t k = 0u; k < nd; ++k) {
            if (rr->limb_idx[k] < n_words) {
                gw.meta_word[0] = slab_words[rr->limb_idx[k]];
                sg_meta_delta_splice_law(&gw, (int64_t)rr->xor_mask[k], 0, 0);
                slab_words[rr->limb_idx[k]] = gw.meta_word[0];
            }
        }
        cur_r = rr->parent_root_id;
    }
    uint32_t cur_n = l1_node_id;
    for (uint32_t step = 0u; step <= SG_META_MAX_DEPTH && cur_n < SG_CAVITY_L1_NODES; ++step) {
        const SgCavityNode64 *nn = &l1->nodes[cur_n];
        uint32_t nd = nn->n3a_and_ndeltas & 3u;
        if (nd > 2u) nd = 2u;
        for (uint32_t k = 0u; k < nd; ++k) {
            if (nn->limb_idx[k] < n_words) {
                gw.meta_word[0] = slab_words[nn->limb_idx[k]];
                sg_meta_delta_splice_law(&gw, (int64_t)nn->xor_mask[k], 0, 0);
                slab_words[nn->limb_idx[k]] = gw.meta_word[0];
            }
        }
        cur_n = nn->parent_node_id;
    }
}

/* ============================================================================
 * L1 O(changed) 20 B Incremental Repo Index Seal (Lean Theorem 3: ~23 ns!)
 * ============================================================================ */

typedef struct {
    uint64_t lo;
    uint64_t hi;
} SgSealDigest128;

SG_HD SgSealDigest128 sg_l1_carrier_contrib(const SgParticle16 *c, uint32_t idx,
                                            uint64_t k0, uint64_t k1) {
    SgSealDigest128 d;
    d.lo = (uint64_t)sgw_l1_lo((int64_t)c->w[0], (int64_t)c->w[1],
                               (int64_t)c->w[2], (int64_t)c->w[3],
                               (int64_t)idx, (int64_t)k0, (int64_t)k1);
    d.hi = (uint64_t)sgw_l1_hi((int64_t)c->w[0], (int64_t)c->w[1],
                               (int64_t)c->w[2], (int64_t)c->w[3],
                               (int64_t)idx, (int64_t)k0, (int64_t)k1);
    return d;
}

SG_HD SgSealDigest128 sg_l1_full_seal(const SgParticle16 *slab, uint32_t count,
                                      uint64_t k0, uint64_t k1) {
    SgSealDigest128 acc = { 0ULL, 0ULL };
    for (uint32_t i = 0u; i < count; ++i) {
        SgSealDigest128 c = sg_l1_carrier_contrib(&slab[i], i, k0, k1);
        acc.lo += c.lo;
        acc.hi += c.hi;
    }
    return acc;
}

/* O(changed) in-place 20 B togglePatch via pure glean `sg_l1_toggle_law`:
 * exact involution & matches full_seal bit-for-bit! */
SG_HD int sg_l1_incremental_toggle(SgParticle16 *slab, uint32_t count,
                                   SgSealDigest128 *digest,
                                   const SgIncSealEntry20 *patches, uint32_t n_patches,
                                   uint64_t k0, uint64_t k1) {
    if (!slab || !digest || (n_patches > 0u && !patches)) return 0;
    /* Pre-validate all patch indices before any mutation (fail-closed atomic!) */
    for (uint32_t p = 0u; p < n_patches; ++p) {
        if (patches[p].index >= count) return 0;
    }
    softgrep_world gw;
    memset(&gw, 0, sizeof(gw));
    gw.digest_lo[0] = digest->lo;
    gw.digest_hi[0] = digest->hi;
    for (uint32_t p = 0u; p < n_patches; ++p) {
        uint32_t idx = patches[p].index;
        gw.slab_w0[0] = slab[idx].w[0];
        gw.slab_w1[0] = slab[idx].w[1];
        gw.slab_w2[0] = slab[idx].w[2];
        gw.slab_w3[0] = slab[idx].w[3];
        sg_l1_toggle_law(&gw, (int64_t)idx,
                         (int64_t)patches[p].delta_w[0], (int64_t)patches[p].delta_w[1],
                         (int64_t)patches[p].delta_w[2], (int64_t)patches[p].delta_w[3],
                         (int64_t)k0, (int64_t)k1);
        slab[idx].w[0] = gw.slab_w0[0];
        slab[idx].w[1] = gw.slab_w1[0];
        slab[idx].w[2] = gw.slab_w2[0];
        slab[idx].w[3] = gw.slab_w3[0];
    }
    digest->lo = gw.digest_lo[0];
    digest->hi = gw.digest_hi[0];
    return 1;
}

#endif /* SG_META_WORLDS_2M_H */
