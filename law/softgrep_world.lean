import glean.speak
open glean

/-!
  softgrep / law/softgrep_world.lean
  Closed-world, proof-carrying pure glean 0.8.1 world for `softgrep`:
    1. L1 O(changed) vault pyramid & Pass-H / HWM1 seal/unseal + git time-travel delta splice
       - `sg_imp3_mac32_law` / `_back`       : Reversible Bennett compute-copy-uncompute 4-round IMP-3 ARX MAC32
       - `sg_hwm1_frame_seal_law` / `_back`  : Bidirectional 32 B HWM1 bus frame seal & fail-closed unseal
       - `sg_l1_toggle_law` / `_back`        : L1 20 B O(changed) incremental seal toggle & exact involution
       - `sg_meta_delta_splice_law` / `_back`: MetaCavityTower2M / git-worlds N2/N5 sparse XOR splice & rewind
       - `sg_softdeck_feistel_law` / `_back` : 4-round balanced Feistel bijective shard & O(1) auto-inverse
    2. Golay [24,12,8] structural clone syndrome/mask & N3a vacuum-skip filter
       - `sg_golay24_encode_law` / `_back`   : Zero-LUT algebraic Extended Golay [24,12,8] encoder & syndrome
       - `sg_golay24_snap_law` / `_back`     : Reversible <= 3-bit canonical Golay codeword snap & undo
       - `sg_n3a_chunk_filter_law` / `_back` : N3a vacuum-skip + SC-044 min/max + 64-bit trigram mask filter
    3. Sheaf-IPR `--replace-tx` transactional refactor & N5 `memcmp == 0` rollback
       - `sg_sheaf_n5_step_law` / `_back`    : Transactional N5 speculative XOR rename & exact rollback
       - `sg_sheaf_edge_check_law` / `_back` : Cross-file H^1 == 0 cocycle verification step
    4. Freestanding RV32I predicate VM state transitions & zero-LUT `.sshp` carrier steps
       - `sg_rv32_step_law` / `_back`        : Reversible RV32I OP-IMM / OP / BRANCH / ECALL transition
       - `sg_sshp_probe_law` / `_back`       : Zero-LUT 512 B `.sshp` procedural tile probe + N2 XOR delta

  ZERO hand-written inverses, ZERO foreign calls (`closed = true`, `foreign = []`),
  ZERO hot LUTs, ZERO FMA, ZERO libm.
-/

world softgrep_world closed where
  registers
    -- World 1: L1 incremental seal, MetaCavityTower2M splice, HWM1 ARX MAC32, Softdeck Feistel
    digest_lo[z < 1]      : u64       -- L1 128-bit additive seal low 64 bits
    digest_hi[z < 1]      : u64       -- L1 128-bit additive seal high 64 bits
    meta_word[z < 1]      : u64       -- MetaCavityTower2M / git-worlds N2/N5 word
    meta_seal[z < 1]      : u64       -- MetaCavityTower2M L1 XOR seal
    sheaf_sig[z < 1]      : u64       -- Sheaf-IPR shard ABI signature
    sshp_word[z < 1]      : u64       -- Zero-LUT .sshp 64-bit procedural probe word
    log_vol_q16[z < 1]    : u64       -- Effective log-volume collapsed accumulator (Q16)
    slab_w0[z < 1]        : u32       -- SgParticle16 word 0
    slab_w1[z < 1]        : u32       -- SgParticle16 word 1
    slab_w2[z < 1]        : u32       -- SgParticle16 word 2
    slab_w3[z < 1]        : u32       -- SgParticle16 word 3
    arx_a[z < 1]          : u32       -- IMP-3 ARX lane A (0 before/after Bennett braid)
    arx_b[z < 1]          : u32       -- IMP-3 ARX lane B
    arx_c[z < 1]          : u32       -- IMP-3 ARX lane C
    arx_d[z < 1]          : u32       -- IMP-3 ARX lane D
    mac32_out[z < 1]      : u32       -- IMP-3 MAC32 output register
    hwm_magic[z < 1]      : u32       -- HWM1 frame magic register
    hwm_mac32[z < 1]      : u32       -- HWM1 frame MAC32 register
    feistel_l[z < 1]      : u32       -- libsoftdeck Feistel left half
    feistel_r[z < 1]      : u32       -- libsoftdeck Feistel right half
    bloom_fast[z < 1]     : u32       -- MetaCavityTower2M O(1) 2-level Bloom fast hits
    bloom_walks[z < 1]    : u32       -- MetaCavityTower2M ancestor walks
    n5_depth[z < 1]       : u32       -- N5 splice depth
    -- World 2: Golay [24,12,8] & N3a chunk filter
    golay_cw[z < 1]       : u32       -- 24-bit Golay codeword / noisy sketch
    golay_syn[z < 1]      : u32       -- 12-bit Golay syndrome
    golay_err[z < 1]      : u32       -- 24-bit canonical error mask
    golay_wt[z < 1]       : u32       -- Error weight (0..4)
    vac_skips[z < 1]      : u32       -- N3a vacuum-skip counter
    bin_skips[z < 1]      : u32       -- Binary chunk skip counter
    range_skips[z < 1]    : u32       -- SC-044 min/max range skip counter
    mask_hits[z < 1]      : u32       -- Trigram mask pass counter
    -- World 3: Sheaf-IPR --replace-tx
    sheaf_broken[z < 1]   : u32       -- Broken edges in current transaction
    sheaf_cocycles[z < 1] : u32       -- Cumulative H^1 != 0 cocycle count
    sheaf_depth[z < 1]    : u32       -- Transactional N5 depth
    -- World 4: Freestanding RV32I Predicate VM & .sshp carrier
    rv_pc[z < 1]          : u32       -- RV32I byte PC
    rv_prev_pc[z < 1]     : u32       -- Reversible previous PC
    rv_rd_val[z < 1]      : u32       -- RV32I destination register value
    rv_prev_rd[z < 1]     : u32       -- Reversible previous rd value
    rv_cycles[z < 1]      : u32       -- Cycle counter
    rv_fault[z < 1]       : u32       -- 0=OK, 1=ILLEGAL, 2=OOB, 3=CYCLE_LIMIT
    rv_halted[z < 1]      : u32       -- 1 on clean ECALL halt
    sshp_skips[z < 1]     : u32       -- .sshp zero-decompression skip counter
    sshp_hits[z < 1]      : u32       -- .sshp match counter
    -- Lent wires (checked == 0 under -DGLEAN_TRUE)
    tmp32[k]              : u32 lent
    m0_wire[k]            : u32 lent
  fns
    sgw_u32(x) = x & 4294967295
    sgw_u24(x) = x & 16777215
    sgw_u12(x) = x & 4095
    sgw_rotl32(x, r) = sgw_u32(shll(sgw_u32(x), r) | shrl(sgw_u32(x), 32 - r))
    sgw_rotr32(x, r) = sgw_u32(shrl(sgw_u32(x), r) | shll(sgw_u32(x), 32 - r))
    sgw_rotl64(x, r) = shll(x, r) | shrl(x, 64 - r)

    -- Exact 64-bit SplitMix64 (bit-exact with softgrep_abi.h sg_splitmix64)
    sgw_sm0(x) = addl(x, -7046029254386353131)
    sgw_sm1(x) = mull(sgw_sm0(x) ^ shrl(sgw_sm0(x), 30), -4658895280553007687)
    sgw_sm2(x) = mull(sgw_sm1(x) ^ shrl(sgw_sm1(x), 27), -7723592293110705685)
    sgw_sm64(x) = sgw_sm2(x) ^ shrl(sgw_sm2(x), 31)

    -- L1 128-bit additive carrier contribution (bit-exact with sg_l1_carrier_contrib)
    sgw_l1_a(w0, w1, idx, k0) = (sgw_u32(w0) | shll(sgw_u32(w1), 32)) ^ k0 ^ mull(sgw_u32(idx), -7046029254386353131)
    sgw_l1_b(w2, w3, idx, k1) = (sgw_u32(w2) | shll(sgw_u32(w3), 32)) ^ k1 ^ mull(sgw_u32(idx), -4658895280553007687)
    sgw_l1_lo_k(w0, w1, w2, w3, ki0, ki1) = sgw_sm64(((sgw_u32(w0) | shll(sgw_u32(w1), 32)) ^ ki0) ^ sgw_rotl64((sgw_u32(w2) | shll(sgw_u32(w3), 32)) ^ ki1, 17))
    sgw_l1_hi_k(w0, w1, w2, w3, ki0, ki1) = sgw_sm64(((sgw_u32(w2) | shll(sgw_u32(w3), 32)) ^ ki1) ^ sgw_rotl64((sgw_u32(w0) | shll(sgw_u32(w1), 32)) ^ ki0, 29))
    sgw_l1_lo(w0, w1, w2, w3, idx, k0, k1) = sgw_sm64(sgw_l1_a(w0, w1, idx, k0) ^ sgw_rotl64(sgw_l1_b(w2, w3, idx, k1), 17))
    sgw_l1_hi(w0, w1, w2, w3, idx, k0, k1) = sgw_sm64(sgw_l1_b(w2, w3, idx, k1) ^ sgw_rotl64(sgw_l1_a(w0, w1, idx, k0), 29))

    -- libsoftdeck 4-round balanced Feistel round function (bit-exact with sg_feistel_round)
    sgw_feistel_f(r, rd, k0, k1, mask) = sgw_sm64(sgw_u32(r) ^ k0 ^ mull(sgw_u32(rd), -7046029254386353131) ^ k1) & sgw_u32(mask)

    -- Zero-LUT Binary Golay [24,12,8] symmetric B-matrix row r (0..11)
    -- Non-residues + 0 mod 11: {0, 2, 6, 7, 8, 10} = 0x5C5 = 1477
    sgw_mod11(x) = x < 11 ? x : (x - 11)
    sgw_nqr_bit(r, c) = (shrl(1477, sgw_mod11(r + c)) & 1)
    sgw_b_row_0_10(r) = 2048 | shll(sgw_nqr_bit(r, 0), 0) | shll(sgw_nqr_bit(r, 1), 1) | shll(sgw_nqr_bit(r, 2), 2) | shll(sgw_nqr_bit(r, 3), 3) | shll(sgw_nqr_bit(r, 4), 4) | shll(sgw_nqr_bit(r, 5), 5) | shll(sgw_nqr_bit(r, 6), 6) | shll(sgw_nqr_bit(r, 7), 7) | shll(sgw_nqr_bit(r, 8), 8) | shll(sgw_nqr_bit(r, 9), 9) | shll(sgw_nqr_bit(r, 10), 10)
    sgw_golay_b_row(r) = (r ^ 11) ? sgw_b_row_0_10(r) : 2047
    sgw_golay_row_term(m, r) = (shrl(m, r) & 1) ? sgw_golay_b_row(r) : 0
    sgw_golay_parity(m) = sgw_golay_row_term(m, 0) ^ sgw_golay_row_term(m, 1) ^ sgw_golay_row_term(m, 2) ^ sgw_golay_row_term(m, 3) ^ sgw_golay_row_term(m, 4) ^ sgw_golay_row_term(m, 5) ^ sgw_golay_row_term(m, 6) ^ sgw_golay_row_term(m, 7) ^ sgw_golay_row_term(m, 8) ^ sgw_golay_row_term(m, 9) ^ sgw_golay_row_term(m, 10) ^ sgw_golay_row_term(m, 11)
    sgw_golay_encode24(m12) = shll(sgw_u12(m12), 12) | sgw_u12(sgw_golay_parity(sgw_u12(m12)))
    sgw_golay_syndrome12(w24) = sgw_u12(sgw_golay_parity(shrl(w24, 12) & 4095)) ^ (w24 & 4095)

    -- N3a vacuum-skip + SC-044 min/max + 64-bit trigram mask filter pure predicates
    sgw_n3a_is_vac(fl) = (fl & 3) ? 0 : 1
    sgw_n3a_is_bin_skip(fl, skip_bin) = sgw_n3a_is_vac(fl) ? 0 : (skip_bin ? ((fl & 4) ? 1 : 0) : 0)
    sgw_n3a_range_miss(fl, skip_bin, bmin, bmax, pmin, pmax) = (sgw_n3a_is_vac(fl) | sgw_n3a_is_bin_skip(fl, skip_bin)) ? 0 : ((pmin < bmin) ? 1 : ((bmax < pmax) ? 1 : 0))
    sgw_n3a_may_match(fl, skip_bin, bmin, bmax, tmask, pmask, pmin, pmax) = (sgw_n3a_is_vac(fl) | sgw_n3a_is_bin_skip(fl, skip_bin) | sgw_n3a_range_miss(fl, skip_bin, bmin, bmax, pmin, pmax)) ? 0 : (((tmask & pmask) ^ pmask) ? 0 : 1)

    -- Sheaf-IPR H^1 != 0 edge relation check
    sgw_sheaf_edge_broken(s_sig, d_sig, exp_xor) = ((s_sig ^ d_sig) ^ exp_xor) ? 1 : 0

    -- Freestanding RV32I predicate VM pure ALU & branch evaluators
    sgw_sext32(x) = (x & 2147483648) ? ((x & 4294967295) - 4294967296) : (x & 4294967295)
    sgw_rv32_imm_res(f3, a, imm) = f3 < 1 ? sgw_u32(a + imm) : (f3 < 2 ? 0 : (f3 < 3 ? (sgw_sext32(a) < sgw_sext32(imm) ? 1 : 0) : (f3 < 4 ? (sgw_u32(a) < sgw_u32(imm) ? 1 : 0) : (f3 < 5 ? sgw_u32(a ^ imm) : (f3 < 6 ? 0 : (f3 < 7 ? sgw_u32(a | imm) : sgw_u32(a & imm)))))))
    sgw_rv32_imm_ok(f3) = (f3 ^ 1) ? ((f3 ^ 5) ? 1 : 0) : 0
    sgw_rv32_reg_res(f3, f7, a, b) = f3 < 1 ? (f7 < 1 ? sgw_u32(a + b) : sgw_u32(a - b)) : (f3 < 3 ? (sgw_sext32(a) < sgw_sext32(b) ? 1 : 0) : (f3 < 4 ? (sgw_u32(a) < sgw_u32(b) ? 1 : 0) : (f3 < 5 ? sgw_u32(a ^ b) : (f3 < 7 ? sgw_u32(a | b) : sgw_u32(a & b)))))
    sgw_rv32_reg_ok(f3, f7) = f3 < 1 ? ((f7 ^ 0) ? ((f7 ^ 32) ? 0 : 1) : 1) : ((f7 ^ 0) ? 0 : ((f3 ^ 1) ? ((f3 ^ 5) ? 1 : 0) : 0))
    sgw_rv32_br_take(f3, a, b) = f3 < 1 ? ((sgw_u32(a) ^ sgw_u32(b)) ? 0 : 1) : (f3 < 2 ? ((sgw_u32(a) ^ sgw_u32(b)) ? 1 : 0) : (f3 < 5 ? (sgw_sext32(a) < sgw_sext32(b) ? 1 : 0) : (f3 < 6 ? (sgw_sext32(a) < sgw_sext32(b) ? 0 : 1) : (f3 < 7 ? (sgw_u32(a) < sgw_u32(b) ? 1 : 0) : (sgw_u32(a) < sgw_u32(b) ? 0 : 1)))))
    sgw_rv32_br_ok(f3) = (f3 ^ 2) ? ((f3 ^ 3) ? 1 : 0) : 0

    -- Zero-LUT .sshp procedural carrier word synthesis (0=VACUUM, 1=CONST64, 2=PERIODIC, 3=AFFINE64, 4=DIRECT)
    sgw_sshp_base_word(law_id, word_idx, param0, param1, period_w, direct_w) = law_id < 1 ? 0 : (law_id < 2 ? param0 : (law_id < 3 ? period_w : (law_id < 4 ? addl(param0, mull(sgw_u32(word_idx), param1)) : direct_w)))

/-- Reversible 4-round IMP-3 ARX mixing part (each rotation verified via lent wire under -DGLEAN_TRUE). -/
part sg_imp3_arx_rounds of softgrep_world {
  each r < 4 {
    arx_a[0] += arx_b[0]
    arx_d[0] ^= arx_a[0]
    borrow tmp32[1] {
      tmp32[0] ^= sgw_rotl32(arx_d[0], 16)
      arx_d[0] <-> tmp32[0]
      tmp32[0] ^= sgw_rotr32(arx_d[0], 16)
    }
    arx_c[0] += arx_d[0]
    arx_b[0] ^= arx_c[0]
    borrow tmp32[1] {
      tmp32[0] ^= sgw_rotl32(arx_b[0], 12)
      arx_b[0] <-> tmp32[0]
      tmp32[0] ^= sgw_rotr32(arx_b[0], 12)
    }
    arx_a[0] += arx_b[0]
    arx_d[0] ^= arx_a[0]
    borrow tmp32[1] {
      tmp32[0] ^= sgw_rotl32(arx_d[0], 8)
      arx_d[0] <-> tmp32[0]
      tmp32[0] ^= sgw_rotr32(arx_d[0], 8)
    }
    arx_c[0] += arx_d[0]
    arx_b[0] ^= arx_c[0]
    borrow tmp32[1] {
      tmp32[0] ^= sgw_rotl32(arx_b[0], 7)
      arx_b[0] <-> tmp32[0]
      tmp32[0] ^= sgw_rotr32(arx_b[0], 7)
    }
  }
}

/-- 1a. Bennett compute-copy-uncompute IMP-3 keyed ARX MAC32 (`_back` = exact uncompute). -/
law sg_imp3_mac32_law(w0, w1, w2, w3, k0, k1) of softgrep_world {
  arx_a[0] ^= sgw_u32(w0 ^ k0)
  arx_b[0] ^= sgw_u32(w1 ^ shrl(k0, 32))
  arx_c[0] ^= sgw_u32(w2 ^ k1 ^ 2654435769)
  arx_d[0] ^= sgw_u32(w3 ^ shrl(k1, 32) ^ 2246822507)
  do sg_imp3_arx_rounds
  mac32_out[0] ^= arx_a[0] ^ arx_b[0] ^ arx_c[0] ^ arx_d[0]
  undo sg_imp3_arx_rounds
  arx_d[0] ^= sgw_u32(w3 ^ shrl(k1, 32) ^ 2246822507)
  arx_c[0] ^= sgw_u32(w2 ^ k1 ^ 2654435769)
  arx_b[0] ^= sgw_u32(w1 ^ shrl(k0, 32))
  arx_a[0] ^= sgw_u32(w0 ^ k0)
}

/-- 1b. Bidirectional 32 B HWM1 bus frame seal (`_back` = fail-closed inbound unseal/verify). -/
law sg_hwm1_frame_seal_law(hdr_meta, seq_id, payload_len, arg0_lo, arg0_hi, arg1, k0, k1) of softgrep_world {
  hwm_magic[0] ^= 827152200
  borrow m0_wire[1] {
    -- Compute m0 = IMP3(magic, hdr_meta, seq_id, payload_len, k0, k1)
    arx_a[0] ^= sgw_u32(hwm_magic[0] ^ k0)
    arx_b[0] ^= sgw_u32(hdr_meta ^ shrl(k0, 32))
    arx_c[0] ^= sgw_u32(seq_id ^ k1 ^ 2654435769)
    arx_d[0] ^= sgw_u32(payload_len ^ shrl(k1, 32) ^ 2246822507)
    do sg_imp3_arx_rounds
    m0_wire[0] ^= arx_a[0] ^ arx_b[0] ^ arx_c[0] ^ arx_d[0]
    undo sg_imp3_arx_rounds
    arx_d[0] ^= sgw_u32(payload_len ^ shrl(k1, 32) ^ 2246822507)
    arx_c[0] ^= sgw_u32(seq_id ^ k1 ^ 2654435769)
    arx_b[0] ^= sgw_u32(hdr_meta ^ shrl(k0, 32))
    arx_a[0] ^= sgw_u32(hwm_magic[0] ^ k0)

    -- Compute m1 = IMP3(arg0_lo, arg0_hi, arg1, m0, k0 ^ 0xA5A5..., k1)
    let k0x = k0 ^ -6510615555426900571
    arx_a[0] ^= sgw_u32(arg0_lo ^ k0x)
    arx_b[0] ^= sgw_u32(arg0_hi ^ shrl(k0x, 32))
    arx_c[0] ^= sgw_u32(arg1 ^ k1 ^ 2654435769)
    arx_d[0] ^= sgw_u32(m0_wire[0] ^ shrl(k1, 32) ^ 2246822507)
    do sg_imp3_arx_rounds
    hwm_mac32[0] ^= arx_a[0] ^ arx_b[0] ^ arx_c[0] ^ arx_d[0]
    undo sg_imp3_arx_rounds
    arx_d[0] ^= sgw_u32(m0_wire[0] ^ shrl(k1, 32) ^ 2246822507)
    arx_c[0] ^= sgw_u32(arg1 ^ k1 ^ 2654435769)
    arx_b[0] ^= sgw_u32(arg0_hi ^ shrl(k0x, 32))
    arx_a[0] ^= sgw_u32(arg0_lo ^ k0x)

    -- Uncompute m0_wire back to 0
    arx_a[0] ^= sgw_u32(hwm_magic[0] ^ k0)
    arx_b[0] ^= sgw_u32(hdr_meta ^ shrl(k0, 32))
    arx_c[0] ^= sgw_u32(seq_id ^ k1 ^ 2654435769)
    arx_d[0] ^= sgw_u32(payload_len ^ shrl(k1, 32) ^ 2246822507)
    do sg_imp3_arx_rounds
    m0_wire[0] ^= arx_a[0] ^ arx_b[0] ^ arx_c[0] ^ arx_d[0]
    undo sg_imp3_arx_rounds
    arx_d[0] ^= sgw_u32(payload_len ^ shrl(k1, 32) ^ 2246822507)
    arx_c[0] ^= sgw_u32(seq_id ^ k1 ^ 2654435769)
    arx_b[0] ^= sgw_u32(hdr_meta ^ shrl(k0, 32))
    arx_a[0] ^= sgw_u32(hwm_magic[0] ^ k0)
  }
}

/-- 1c. L1 20 B O(changed) incremental seal toggle (`_back` = exact inverse toggle). -/
law sg_l1_toggle_law(idx, dw0, dw1, dw2, dw3, k0, k1) of softgrep_world {
  let ki0 = k0 ^ mull(sgw_u32(idx), -7046029254386353131)
  let ki1 = k1 ^ mull(sgw_u32(idx), -4658895280553007687)
  digest_lo[0] -= sgw_l1_lo_k(slab_w0[0], slab_w1[0], slab_w2[0], slab_w3[0], ki0, ki1)
  digest_hi[0] -= sgw_l1_hi_k(slab_w0[0], slab_w1[0], slab_w2[0], slab_w3[0], ki0, ki1)
  slab_w0[0] ^= sgw_u32(dw0)
  slab_w1[0] ^= sgw_u32(dw1)
  slab_w2[0] ^= sgw_u32(dw2)
  slab_w3[0] ^= sgw_u32(dw3)
  digest_lo[0] += sgw_l1_lo_k(slab_w0[0], slab_w1[0], slab_w2[0], slab_w3[0], ki0, ki1)
  digest_hi[0] += sgw_l1_hi_k(slab_w0[0], slab_w1[0], slab_w2[0], slab_w3[0], ki0, ki1)
}

/-- 1d. MetaCavityTower2M / git-worlds N2/N5 sparse XOR delta splice (`_back` = exact memcmp == 0 unwind). -/
law sg_meta_delta_splice_law(xor_mask, l1_xor, is_fast_bloom) of softgrep_world {
  meta_word[0]   ^= xor_mask
  meta_seal[0]   ^= l1_xor
  bloom_fast[0]  += (is_fast_bloom & 1)
  bloom_walks[0] += ((is_fast_bloom & 1) ^ 1)
  n5_depth[0]    += 1
}

/-- 1e. libsoftdeck 4-round balanced Feistel bijective shard (`_back` = exact O(1) index_of inverse). -/
law sg_softdeck_feistel_law(k0, k1, half_mask) of softgrep_world {
  each rd < 4 {
    feistel_l[0] ^= sgw_feistel_f(feistel_r[0], rd, k0, k1, half_mask)
    feistel_l[0] <-> feistel_r[0]
  }
}

/-- 2a. Zero-LUT Extended Binary Golay [24,12,8] algebraic encoder & syndrome (`_back` = exact uncompute). -/
law sg_golay24_encode_law(m12) of softgrep_world {
  golay_cw[0]  ^= sgw_golay_encode24(m12)
  golay_syn[0] ^= sgw_golay_syndrome12(golay_cw[0])
}

/-- 2b. Reversible Golay [24,12,8] <= 3-bit canonical snap (`_back` = exact noisy word restore). -/
law sg_golay24_snap_law(err_mask, err_weight) of softgrep_world {
  golay_syn[0] ^= sgw_golay_syndrome12(golay_cw[0])
  golay_cw[0]  ^= sgw_u24(err_mask)
  golay_err[0] ^= sgw_u24(err_mask)
  golay_wt[0]  += sgw_u32(err_weight)
  golay_syn[0] ^= sgw_golay_syndrome12(golay_cw[0])
}

/-- 2c. N3a vacuum-skip + SC-044 min/max + 64-bit trigram mask filter (`_back` = exact counter unwind). -/
law sg_n3a_chunk_filter_law(n3a_flags, byte_min, byte_max, tmask, pmask, pmin, pmax, skip_bin) of softgrep_world {
  let is_v = sgw_n3a_is_vac(n3a_flags)
  let is_b = sgw_n3a_is_bin_skip(n3a_flags, skip_bin)
  let is_r = sgw_n3a_range_miss(n3a_flags, skip_bin, byte_min, byte_max, pmin, pmax)
  let hit  = sgw_n3a_may_match(n3a_flags, skip_bin, byte_min, byte_max, tmask, pmask, pmin, pmax)
  vac_skips[0]   += is_v
  bin_skips[0]   += is_b
  range_skips[0] += is_r
  mask_hits[0]   += hit
  log_vol_q16[0] += (hit ? 0 : 65536)
}

/-- 3a. Sheaf-IPR transactional N5 speculative XOR shard rename (`_back` = exact memcmp == 0 rollback). -/
law sg_sheaf_n5_step_law(delta_sig) of softgrep_world {
  sheaf_sig[0]   ^= delta_sig
  sheaf_depth[0] += 1
}

/-- 3b. Sheaf-IPR cross-file H^1 == 0 edge cocycle check (`_back` = exact undo). -/
law sg_sheaf_edge_check_law(src_sig, dst_sig, expected_xor) of softgrep_world {
  let brk = sgw_sheaf_edge_broken(src_sig, dst_sig, expected_xor)
  sheaf_broken[0]   += brk
  sheaf_cocycles[0] += brk
}

/-- 4a. Reversible freestanding RV32I predicate VM step (OP-IMM, OP, BRANCH, ECALL; `_back` = exact step undo). -/
law sg_rv32_step_law(op, f3, f7, rd, rs1_val, rs2_val, imm, br_off) of softgrep_world {
  rv_cycles[0] += 1
  when (op ^ 115) < 1 {
    rv_halted[0] ^= 1
  }
  when (op ^ 19) < 1 {
    when sgw_rv32_imm_ok(f3) {
      when rd {
        rv_prev_rd[0] ^= sgw_rv32_imm_res(f3, rs1_val, imm)
        rv_rd_val[0] <-> rv_prev_rd[0]
      }
      rv_prev_pc[0] ^= sgw_u32(rv_pc[0] + 4)
      rv_pc[0] <-> rv_prev_pc[0]
    }
    when (sgw_rv32_imm_ok(f3) ^ 1) {
      rv_fault[0] ^= 1
    }
  }
  when (op ^ 51) < 1 {
    when sgw_rv32_reg_ok(f3, f7) {
      when rd {
        rv_prev_rd[0] ^= sgw_rv32_reg_res(f3, f7, rs1_val, rs2_val)
        rv_rd_val[0] <-> rv_prev_rd[0]
      }
      rv_prev_pc[0] ^= sgw_u32(rv_pc[0] + 4)
      rv_pc[0] <-> rv_prev_pc[0]
    }
    when (sgw_rv32_reg_ok(f3, f7) ^ 1) {
      rv_fault[0] ^= 1
    }
  }
  when (op ^ 99) < 1 {
    when sgw_rv32_br_ok(f3) {
      let take = sgw_rv32_br_take(f3, rs1_val, rs2_val)
      rv_prev_pc[0] ^= sgw_u32(rv_pc[0] + (take ? br_off : 4))
      rv_pc[0] <-> rv_prev_pc[0]
    }
    when (sgw_rv32_br_ok(f3) ^ 1) {
      rv_fault[0] ^= 1
    }
  }
}

/-- 4b. Zero-LUT 512 B `.sshp` procedural tile carrier word probe + sparse N2 XOR delta (`_back` = exact undo). -/
law sg_sshp_probe_law(law_id, word_idx, param0, param1, period_w, direct_w, delta_xor, is_skip) of softgrep_world {
  sshp_word[0]  ^= sgw_sshp_base_word(law_id, word_idx, param0, param1, period_w, direct_w) ^ delta_xor
  sshp_skips[0] += (is_skip & 1)
  sshp_hits[0]  += ((is_skip & 1) ^ 1)
}

def main : IO Unit := speak "" softgrep_world [
  sg_imp3_mac32_law.c,
  sg_hwm1_frame_seal_law.c,
  sg_l1_toggle_law.c,
  sg_meta_delta_splice_law.c,
  sg_softdeck_feistel_law.c,
  sg_golay24_encode_law.c,
  sg_golay24_snap_law.c,
  sg_n3a_chunk_filter_law.c,
  sg_sheaf_n5_step_law.c,
  sg_sheaf_edge_check_law.c,
  sg_rv32_step_law.c,
  sg_sshp_probe_law.c
]
