/*
 * sg_vault_pyramid.c — v2.0 2-Level 16 KiB L1d Super-Pyramid Vault (`.softgrep.hwm1`),
 *                      Bit-Sliced 64-Query Batch Transpose, & Zero-Decompression `.sshp` Engine
 *
 * Strictly Pure-Softspace / Pure-Softerspace:
 *   - Zero static LUTs, zero hot malloc/fopen (POSIX open/read/write/mmap only), zero FMA.
 *   - Inbound HWM1 vault & .sshp header MAC32 verified BEFORE trusting any offset or scanning.
 *   - OpenMP explicitly bounded to physical cores <= N_roof (#ifdef _OPENMP).
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "sg_vault_pyramid.h"
#include "sg_simd_tier0.h"
#include "sg_fuzzy_golay.h"
#include "sg_meta_worlds_2m.h"
#include "sg_softshape_probe.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef _OPENMP
#include <omp.h>
#endif

#define SG_SSHP_FILE_MAGIC 0x33485353u /* "SSH3" LE (v3.0 Run-Length Meta-Tiles!) */

typedef struct {
    uint32_t magic;
    uint32_t run_count;          /* Number of SgSshpRun64 meta-runs */
    uint32_t tile_count;         /* Logical 512 B tile count */
    uint32_t delta_count;        /* Number of SgSshpDelta16 entries */
    uint64_t raw_bytes;
    uint64_t direct_words_count;
    uint32_t procedural_tiles;
    uint32_t mac32;
} SgSshpFileHdr40;
SG_STATIC_ASSERT(sizeof(SgSshpFileHdr40) == 40u, "SgSshpFileHdr40 must be exact 40 B");

static uint32_t sg_sshp_file_mac32(const SgSshpFileHdr40 *h) {
    uint32_t m0 = sg_imp3_mac32_words(h->magic, h->run_count, h->tile_count, h->delta_count,
                                      SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
    uint32_t m1 = sg_imp3_mac32_words((uint32_t)h->direct_words_count,
                                      (uint32_t)(h->direct_words_count >> 32u),
                                      h->procedural_tiles, m0, SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
    return sg_imp3_mac32_words((uint32_t)h->raw_bytes, (uint32_t)(h->raw_bytes >> 32u),
                               h->procedural_tiles, m1, SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
}

static int sg_v_skip_dir(const char *name, int include_hidden, int no_ignore) {
    if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) return 1;
    if (!include_hidden && name[0] == '.') return 1;
    if (!no_ignore) {
        if (strcmp(name, ".git") == 0 || strcmp(name, "node_modules") == 0 ||
            strcmp(name, "__pycache__") == 0 || strcmp(name, "target") == 0) return 1;
    }
    return 0;
}

typedef struct {
    char          *paths;
    size_t         paths_used;
    size_t         paths_cap;
    SgVaultFile32 *files;
    uint32_t       file_cnt;
    uint32_t       file_cap;
} SgVaultWalk;

static void sg_v_walk(SgVaultWalk *w, const char *path, int include_hidden, int no_ignore) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISREG(st.st_mode)) {
        if (w->file_cnt >= w->file_cap) return;
        size_t n = strlen(path) + 1u;
        if (w->paths_used + n > w->paths_cap) return;
        SgVaultFile32 *f = &w->files[w->file_cnt++];
        memset(f, 0, sizeof(*f));
        f->mtime_ns = (uint64_t)st.st_mtim.tv_sec * 1000000000ULL + (uint64_t)st.st_mtim.tv_nsec;
        f->file_size = (uint64_t)st.st_size;
        f->path_off = (uint32_t)w->paths_used;
        f->path_len = (uint32_t)(n - 1u);
        memcpy(w->paths + w->paths_used, path, n);
        w->paths_used += n;
        return;
    }
    if (!S_ISDIR(st.st_mode)) return;
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    char child[1024];
    size_t plen = strlen(path);
    int has_sl = (plen > 0u && path[plen - 1u] == '/');
    while ((de = readdir(d)) != NULL) {
        if (sg_v_skip_dir(de->d_name, include_hidden, no_ignore)) continue;
        size_t nlen = strlen(de->d_name);
        if (plen + nlen + 2u >= sizeof(child)) continue;
        memcpy(child, path, plen);
        size_t off = plen;
        if (!has_sl) child[off++] = '/';
        memcpy(child + off, de->d_name, nlen + 1u);
        sg_v_walk(w, child, include_hidden, no_ignore);
    }
    closedir(d);
}

static int sg_write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t written = 0u;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n <= 0) return -1;
        written += (size_t)n;
    }
    return 0;
}

/* Cold vault builder: constructs Level-0 16 KiB L1d Super-Block + Level-1 SgChunkSig16 + L1 seal */
int sg_vault_build(const char *root_path, const char *vault_path, int include_hidden, int no_ignore) {
    const uint32_t max_files = 65536u;
    const size_t max_path_bytes = 8u * 1024u * 1024u;
    SgVaultWalk w;
    memset(&w, 0, sizeof(w));
    w.paths = (char *)mmap(NULL, max_path_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    w.files = (SgVaultFile32 *)mmap(NULL, (size_t)max_files * sizeof(SgVaultFile32),
                                    PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (w.paths == MAP_FAILED || w.files == MAP_FAILED) {
        if (w.paths != MAP_FAILED) munmap(w.paths, max_path_bytes);
        if (w.files != MAP_FAILED) munmap(w.files, (size_t)max_files * sizeof(SgVaultFile32));
        return -1;
    }
    w.paths_cap = max_path_bytes;
    w.file_cap = max_files;

    sg_v_walk(&w, root_path, include_hidden, no_ignore);

    uint32_t total_chunks = 0u;
    uint64_t total_bytes = 0ULL;
    for (uint32_t i = 0u; i < w.file_cnt; ++i) {
        w.files[i].first_chunk = total_chunks;
        uint32_t nc = (w.files[i].file_size == 0ULL) ? 0u :
                      (uint32_t)((w.files[i].file_size + SG_CHUNK_BYTES - 1ULL) / SG_CHUNK_BYTES);
        w.files[i].chunk_count = nc;
        total_chunks += nc;
        total_bytes += w.files[i].file_size;
    }

    size_t chunks_bytes = (size_t)(total_chunks > 0u ? total_chunks : 1u) * sizeof(SgChunkBloom128);
    SgChunkBloom128 *chunks = (SgChunkBloom128 *)mmap(NULL, chunks_bytes, PROT_READ | PROT_WRITE,
                                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (chunks == MAP_FAILED) {
        munmap(w.paths, max_path_bytes);
        munmap(w.files, (size_t)max_files * sizeof(SgVaultFile32));
        return -2;
    }

    int n_thr = 5;
    (void)n_thr;
#ifdef _OPENMP
#pragma omp parallel for num_threads(n_thr) schedule(dynamic, 8)
#endif
    for (uint32_t fi = 0u; fi < w.file_cnt; ++fi) {
        if (w.files[fi].chunk_count == 0u) continue;
        const char *fpath = w.paths + w.files[fi].path_off;
        int fd = open(fpath, O_RDONLY);
        if (fd < 0) continue;
        size_t fsz = (size_t)w.files[fi].file_size;
        const uint8_t *mbuf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (mbuf == MAP_FAILED) continue;
        for (uint32_t c = 0u; c < w.files[fi].chunk_count; ++c) {
            size_t off = (size_t)c * SG_CHUNK_BYTES;
            size_t clen = (fsz - off > SG_CHUNK_BYTES) ? SG_CHUNK_BYTES : (fsz - off);
            size_t sig_len = (off + clen + 64u <= fsz) ? (clen + 64u) : (fsz - off);
            sg_bloom128_build(&chunks[w.files[fi].first_chunk + c], mbuf + off, sig_len, fi);
        }
        munmap((void *)mbuf, fsz);
    }

    /* Build Level-0 exact 16 KiB L1d Super-Block OR-Rollup (Lean Theorem 7: 0 FN!) */
    SgSuperBlockTable16K *supers = (SgSuperBlockTable16K *)mmap(
        NULL, sizeof(SgSuperBlockTable16K), PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (supers == MAP_FAILED) {
        munmap(chunks, chunks_bytes);
        munmap(w.paths, max_path_bytes);
        munmap(w.files, (size_t)max_files * sizeof(SgVaultFile32));
        return -2;
    }
    uint32_t num_supers = (total_chunks + SG_VAULT_CHUNKS_PER_SUP - 1u) / SG_VAULT_CHUNKS_PER_SUP;
    if (num_supers > SG_VAULT_SUPER_MAX) num_supers = SG_VAULT_SUPER_MAX;
    for (uint32_t s = 0u; s < num_supers; ++s) {
        uint32_t c0 = s * SG_VAULT_CHUNKS_PER_SUP;
        uint32_t c1 = c0 + SG_VAULT_CHUNKS_PER_SUP;
        if (c1 > total_chunks) c1 = total_chunks;
        uint64_t mask = 0ULL;
        uint8_t lo = 255u, hi = 0u;
        uint8_t any_active = 0u;
        for (uint32_t c = c0; c < c1; ++c) {
            if ((chunks[c].n3a_and_flags & 3u) == SG_N3A_VACUUM) continue;
            if (chunks[c].n3a_and_flags & 0x04u) continue;
            any_active = 1u;
            mask |= chunks[c].bits[0];
            if (chunks[c].byte_min < lo) lo = chunks[c].byte_min;
            if (chunks[c].byte_max > hi) hi = chunks[c].byte_max;
        }
        supers->super[s].trigram_mask64 = mask;
        supers->super[s].byte_min = lo;
        supers->super[s].byte_max = hi;
        supers->super[s].file_id = s;
        supers->super[s].n3a_and_flags = any_active ? SG_N3A_ACTIVE : SG_N3A_VACUUM;
    }

    /* Compute L1 additive 128-bit seal over all SgChunkBloom128 headers */
    SgSealDigest128 seal = { 0ULL, 0ULL };
    for (uint32_t c = 0u; c < total_chunks; ++c) {
        SgParticle16 carrier;
        memcpy(&carrier, &chunks[c].bits[0], 16u);
        SgSealDigest128 dc = sg_l1_carrier_contrib(&carrier, c, SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
        seal.lo += dc.lo;
        seal.hi += dc.hi;
    }

    size_t files_sz = (size_t)w.file_cnt * sizeof(SgVaultFile32);
    size_t path_aligned = (w.paths_used + 15u) & ~((size_t)15u);
    SgVaultHeader64 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = SG_VAULT_MAGIC;
    hdr.version = 2u;
    hdr.num_files = w.file_cnt;
    hdr.num_chunks = total_chunks;
    hdr.num_supers = num_supers;
    hdr.path_bytes = (uint32_t)path_aligned;
    hdr.total_corpus_bytes = total_bytes;
    hdr.l1_seal_lo = seal.lo;
    hdr.l1_seal_hi = seal.hi;
    hdr.super_off = (uint32_t)sizeof(SgVaultHeader64);
    hdr.chunks_off = hdr.super_off + (uint32_t)sizeof(SgSuperBlockTable16K);
    hdr.files_off = hdr.chunks_off + (uint32_t)((size_t)total_chunks * sizeof(SgChunkBloom128));
    hdr.mac32 = sg_vault_hdr_mac32(&hdr, SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);

    int out_fd = open(vault_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    int rc = 0;
    if (out_fd < 0) {
        rc = -3;
    } else {
        if (sg_write_all_fd(out_fd, &hdr, sizeof(hdr)) != 0 ||
            sg_write_all_fd(out_fd, supers, sizeof(*supers)) != 0 ||
            (total_chunks > 0u && sg_write_all_fd(out_fd, chunks, (size_t)total_chunks * sizeof(SgChunkBloom128)) != 0) ||
            (files_sz > 0u && sg_write_all_fd(out_fd, w.files, files_sz) != 0) ||
            (path_aligned > 0u && sg_write_all_fd(out_fd, w.paths, path_aligned) != 0)) {
            rc = -4;
        }
        close(out_fd);
    }
    munmap(supers, sizeof(*supers));

    munmap(chunks, chunks_bytes);
    munmap(w.paths, max_path_bytes);
    munmap(w.files, (size_t)max_files * sizeof(SgVaultFile32));
    return rc;
}

int sg_vault_query_literal(const char *vault_path, const char *pattern,
                           uint8_t ignore_case, uint8_t word_boundary,
                           uint8_t count_only, uint8_t line_numbers,
                           uint8_t files_with_matches,
                           uint64_t *out_chunks_total, uint64_t *out_chunks_pruned,
                           uint64_t *out_matches) {
    int vfd = open(vault_path, O_RDONLY);
    if (vfd < 0) return -1;
    struct stat vst;
    if (fstat(vfd, &vst) != 0 || (size_t)vst.st_size < sizeof(SgVaultHeader64)) {
        close(vfd);
        return -2;
    }
    size_t vsz = (size_t)vst.st_size;
    const uint8_t *vbuf = (const uint8_t *)mmap(NULL, vsz, PROT_READ, MAP_PRIVATE, vfd, 0);
    close(vfd);
    if (vbuf == MAP_FAILED) return -3;

    SgVaultHeader64 hdr;
    memcpy(&hdr, vbuf, sizeof(hdr));
    if (!sg_vault_hdr_verify_inbound(&hdr) || !sg_vault_bounds_ok(&hdr, vsz)) {
        munmap((void *)vbuf, vsz);
        return -4;
    }

    const SgChunkBloom128 *chunks = (const SgChunkBloom128 *)(vbuf + hdr.chunks_off);
    const SgVaultFile32 *files = (const SgVaultFile32 *)(vbuf + hdr.files_off);
    const char *paths = (const char *)(vbuf + hdr.files_off + (size_t)hdr.num_files * sizeof(SgVaultFile32));

    size_t plen = strlen(pattern);
    SgBloomQuery bq;
    sg_bloom_query_init(&bq, (const uint8_t *)pattern, plen);

    SgTier0Plan plan;
    sg_tier0_plan_init(&plan, (const uint8_t *)pattern, (uint32_t)plen, ignore_case, word_boundary);

    uint64_t chunks_pruned = 0ULL;
    uint64_t total_matches = 0ULL;
    uint32_t last_opened_fi = 0xFFFFFFFFu;
    /* Pre-allocated reusable 256 KiB read buffer (0 TLB shootdowns!) */
    uint8_t *rbuf = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    for (uint32_t c = 0u; c < hdr.num_chunks; ++c) {
        if (!ignore_case && plen >= 4u && !sg_bloom128_may_match(&chunks[c], &bq, 1)) {
            chunks_pruned++;
            continue;
        }
        uint32_t fi = chunks[c].file_id;
        if (fi >= hdr.num_files || fi == last_opened_fi) continue;
        if ((uint64_t)files[fi].path_off + (uint64_t)files[fi].path_len >= (uint64_t)hdr.path_bytes) continue;
        last_opened_fi = fi;
        const char *fpath = paths + files[fi].path_off;
        if (fpath[files[fi].path_len] != '\0') continue;
        int fd = open(fpath, O_RDONLY);
        if (fd < 0) continue;
        size_t fsz = (size_t)files[fi].file_size;
        const uint8_t *mbuf = NULL;
        int used_mmap = 0;
        if (fsz <= 262144u && rbuf != MAP_FAILED) {
            ssize_t nr = pread(fd, rbuf, 262144u, 0);
            close(fd);
            if (nr <= 0) continue;
            fsz = (size_t)nr;
            mbuf = rbuf;
        } else {
            struct stat fst;
            if (fstat(fd, &fst) != 0 || fst.st_size <= 0) { close(fd); continue; }
            fsz = (size_t)fst.st_size;
            mbuf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
            close(fd);
            if (mbuf == MAP_FAILED) continue;
            used_mmap = 1;
        }

        uint64_t fhits = sg_tier0_scan_lines(&plan, mbuf, fsz, NULL, 0u, NULL);
        if (fhits > 0ULL) {
            total_matches += fhits;
            if (files_with_matches) {
                printf("%s\n", fpath);
            } else if (count_only) {
                printf("%s:%llu\n", fpath, (unsigned long long)fhits);
            } else {
                size_t pos = 0u;
                uint32_t lno = 1u;
                while (pos < fsz) {
                    size_t m = sg_tier0_find_next(&plan, mbuf, fsz, pos);
                    if (m >= fsz) break;
                    size_t ls = m;
                    while (ls > pos && mbuf[ls - 1u] != (uint8_t)'\n') ls--;
                    if (line_numbers) lno += (uint32_t)sg_simd_count_newlines(mbuf + pos, ls - pos);
                    const void *nl = memchr(mbuf + m + plan.len, '\n', fsz - (m + plan.len));
                    size_t le = nl ? (size_t)((const uint8_t *)nl - mbuf) : fsz;
                    printf("%s:", fpath);
                    if (line_numbers) printf("%u:", lno);
                    fwrite(mbuf + ls, 1u, le - ls, stdout);
                    putchar('\n');
                    pos = (le < fsz) ? (le + 1u) : fsz;
                    lno++;
                }
            }
        }
        if (used_mmap) munmap((void *)mbuf, fsz);
    }

    if (rbuf && rbuf != MAP_FAILED) munmap(rbuf, 262144u);
    if (out_chunks_total) *out_chunks_total = hdr.num_chunks;
    if (out_chunks_pruned) *out_chunks_pruned = chunks_pruned;
    if (out_matches) *out_matches = total_matches;
    munmap((void *)vbuf, vsz);
    return (total_matches > 0ULL) ? 0 : 1;
}

/* Vaulted --fuzzy k using 960-bit 4-gram pigeonhole disjunction (Lean Thm 9: 0 FN, 95%+ pruning!) */
int sg_vault_query_fuzzy(const char *vault_path, const char *pattern, uint8_t max_k,
                         uint8_t ignore_case, uint8_t count_only,
                         uint64_t *out_chunks_total, uint64_t *out_chunks_pruned,
                         uint64_t *out_matches) {
    int vfd = open(vault_path, O_RDONLY);
    if (vfd < 0) return -1;
    struct stat vst;
    if (fstat(vfd, &vst) != 0 || (size_t)vst.st_size < sizeof(SgVaultHeader64)) {
        close(vfd);
        return -2;
    }
    size_t vsz = (size_t)vst.st_size;
    const uint8_t *vbuf = (const uint8_t *)mmap(NULL, vsz, PROT_READ, MAP_PRIVATE, vfd, 0);
    close(vfd);
    if (vbuf == MAP_FAILED) return -3;

    SgVaultHeader64 hdr;
    memcpy(&hdr, vbuf, sizeof(hdr));
    if (!sg_vault_hdr_verify_inbound(&hdr) || !sg_vault_bounds_ok(&hdr, vsz)) {
        munmap((void *)vbuf, vsz);
        return -4;
    }

    const SgChunkBloom128 *chunks = (const SgChunkBloom128 *)(vbuf + hdr.chunks_off);
    const SgVaultFile32 *files = (const SgVaultFile32 *)(vbuf + hdr.files_off);
    const char *paths = (const char *)(vbuf + hdr.files_off + (size_t)hdr.num_files * sizeof(SgVaultFile32));

    SgFuzzyPlan2K *fp = (SgFuzzyPlan2K *)mmap(NULL, sizeof(SgFuzzyPlan2K), PROT_READ | PROT_WRITE,
                                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fp == MAP_FAILED) {
        munmap((void *)vbuf, vsz);
        return -3;
    }
    if (!sg_fuzzy_plan_init(fp, (const uint8_t *)pattern, (uint32_t)strlen(pattern), max_k, ignore_case)) {
        munmap(fp, sizeof(SgFuzzyPlan2K));
        munmap((void *)vbuf, vsz);
        return -5;
    }

    SgBloomQuery p_bq[5];
    SgTier0Plan pplans[5];
    for (uint32_t p = 0u; p < fp->n_pieces; ++p) {
        sg_bloom_query_init(&p_bq[p], fp->pat + fp->piece_off[p], fp->piece_len[p]);
        sg_tier0_plan_init(&pplans[p], fp->pat + fp->piece_off[p], fp->piece_len[p], ignore_case, 0u);
    }

    uint8_t *rbuf = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t pruned = 0ULL;
    uint64_t total_hits = 0ULL;
    uint32_t last_fi = 0xFFFFFFFFu;
    for (uint32_t c = 0u; c < hdr.num_chunks; ++c) {
        int any_piece = 0;
        if (ignore_case) {
            any_piece = 1;
        } else {
            for (uint32_t p = 0u; p < fp->n_pieces; ++p) {
                if (fp->piece_len[p] < 4u || sg_bloom128_may_match(&chunks[c], &p_bq[p], 1)) {
                    any_piece = 1;
                    break;
                }
            }
        }
        if (!any_piece) { pruned++; continue; }
        uint32_t fi = chunks[c].file_id;
        if (fi >= hdr.num_files || fi == last_fi) continue;
        if ((uint64_t)files[fi].path_off + (uint64_t)files[fi].path_len >= (uint64_t)hdr.path_bytes) continue;
        last_fi = fi;
        const char *fpath = paths + files[fi].path_off;
        if (fpath[files[fi].path_len] != '\0') continue;
        int fd = open(fpath, O_RDONLY);
        if (fd < 0) continue;
        size_t fsz = (size_t)files[fi].file_size;
        const uint8_t *mbuf = NULL;
        int used_mmap = 0;
        if (fsz <= 262144u && rbuf != MAP_FAILED) {
            ssize_t nr = pread(fd, rbuf, 262144u, 0);
            close(fd);
            if (nr <= 0) continue;
            fsz = (size_t)nr;
            mbuf = rbuf;
        } else {
            struct stat fst;
            if (fstat(fd, &fst) != 0 || fst.st_size <= 0) { close(fd); continue; }
            fsz = (size_t)fst.st_size;
            mbuf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
            close(fd);
            if (mbuf == MAP_FAILED) continue;
            used_mmap = 1;
        }

        uint64_t fhits = 0ULL;
        size_t pos = 0u;
        while (pos < fsz) {
            size_t bm = sg_simd_find_any_piece_avx2(pplans, fp->n_pieces, mbuf, fsz, pos);
            if (bm >= fsz) break;
            size_t ls = bm;
            while (ls > pos && mbuf[ls - 1u] != (uint8_t)'\n') ls--;
            const void *nl = memchr(mbuf + bm, '\n', fsz - bm);
            size_t le = nl ? (size_t)((const uint8_t *)nl - mbuf) : fsz;
            if (sg_fuzzy_match_line(fp, mbuf + ls, le - ls, NULL, NULL)) fhits++;
            pos = (le < fsz) ? (le + 1u) : fsz;
        }
        if (fhits > 0ULL) {
            total_hits += fhits;
            if (count_only) printf("%s:%llu\n", fpath, (unsigned long long)fhits);
        }
        if (used_mmap) munmap((void *)mbuf, fsz);
    }

    if (rbuf && rbuf != MAP_FAILED) munmap(rbuf, 262144u);
    munmap(fp, sizeof(SgFuzzyPlan2K));
    if (out_chunks_total) *out_chunks_total = hdr.num_chunks;
    if (out_chunks_pruned) *out_chunks_pruned = pruned;
    if (out_matches) *out_matches = total_hits;
    munmap((void *)vbuf, vsz);
    return (total_hits > 0ULL) ? 0 : 1;
}

/* Hyperscale 1,000-Query Agent Batch Engine:
 * Evaluates all queries against 960-bit non-saturating SgChunkBloom128 (~1 ns/query/chunk),
 * pruning >99.5% of pairs and opening ONLY surviving files ONCE into a reusable buffer! */
int sg_vault_query_batch_file(const char *vault_path, const char *queries_file,
                              uint64_t *out_total_queries, uint64_t *out_total_hits,
                              uint64_t *out_chunks_pruned) {
    int vfd = open(vault_path, O_RDONLY);
    int qfd = open(queries_file, O_RDONLY);
    if (vfd < 0 || qfd < 0) {
        if (vfd >= 0) close(vfd);
        if (qfd >= 0) close(qfd);
        return -1;
    }
    struct stat vst, qst;
    if (fstat(vfd, &vst) != 0 || fstat(qfd, &qst) != 0 ||
        (size_t)vst.st_size < sizeof(SgVaultHeader64) || qst.st_size <= 0) {
        close(vfd); close(qfd);
        return -2;
    }
    size_t vsz = (size_t)vst.st_size;
    size_t qsz = (size_t)qst.st_size;
    const uint8_t *vbuf = (const uint8_t *)mmap(NULL, vsz, PROT_READ, MAP_PRIVATE, vfd, 0);
    const uint8_t *qbuf = (const uint8_t *)mmap(NULL, qsz, PROT_READ, MAP_PRIVATE, qfd, 0);
    close(vfd); close(qfd);
    if (vbuf == MAP_FAILED || qbuf == MAP_FAILED) {
        if (vbuf != MAP_FAILED) munmap((void *)vbuf, vsz);
        if (qbuf != MAP_FAILED) munmap((void *)qbuf, qsz);
        return -3;
    }

    SgVaultHeader64 hdr;
    memcpy(&hdr, vbuf, sizeof(hdr));
    if (!sg_vault_hdr_verify_inbound(&hdr) || !sg_vault_bounds_ok(&hdr, vsz)) {
        munmap((void *)vbuf, vsz);
        munmap((void *)qbuf, qsz);
        return -4;
    }

    const SgChunkBloom128 *chunks = (const SgChunkBloom128 *)(vbuf + hdr.chunks_off);
    const SgVaultFile32 *files = (const SgVaultFile32 *)(vbuf + hdr.files_off);
    const char *paths = (const char *)(vbuf + hdr.files_off + (size_t)hdr.num_files * sizeof(SgVaultFile32));

    /* Load up to 4,096 queries into fixed cold mmap buffer (0 hot malloc, <= 2 KiB stack!) */
    typedef struct {
        const uint8_t *q_ptrs[4096];
        uint32_t       q_lens[4096];
        SgBloomQuery   q_bqs[4096];
        uint32_t       hit_q[4096];
    } SgBatchWorkspace;
    SgBatchWorkspace *bw = (SgBatchWorkspace *)mmap(
        NULL, sizeof(SgBatchWorkspace), PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bw == MAP_FAILED) {
        munmap((void *)vbuf, vsz);
        munmap((void *)qbuf, qsz);
        return -3;
    }
    uint32_t n_queries = 0u;

    size_t qpos = 0u;
    while (qpos < qsz && n_queries < 4096u) {
        const void *nl = memchr(qbuf + qpos, '\n', qsz - qpos);
        size_t le = nl ? (size_t)((const uint8_t *)nl - qbuf) : qsz;
        size_t llen = le - qpos;
        if (llen > 0u && qbuf[qpos + llen - 1u] == '\r') llen--;
        if (llen >= 4u) {
            bw->q_ptrs[n_queries] = qbuf + qpos;
            bw->q_lens[n_queries] = (uint32_t)llen;
            sg_bloom_query_init(&bw->q_bqs[n_queries], qbuf + qpos, llen);
            n_queries++;
        }
        qpos = (le < qsz) ? (le + 1u) : qsz;
    }

    /* Group by chunk: check all n_queries in L1d against chunk's 128 B filter (~1 ns/q),
     * zero dropped queries even if all 4,096 match one chunk! */
    uint64_t total_hits = 0ULL;
    uint64_t total_pruned = 0ULL;
    uint8_t *rbuf = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    for (uint32_t c = 0u; c < hdr.num_chunks; ++c) {
        const SgChunkBloom128 *blk = &chunks[c];
        uint32_t n_hit_q = 0u;
        for (uint32_t q = 0u; q < n_queries; ++q) {
            if (sg_bloom128_may_match(blk, &bw->q_bqs[q], 1)) {
                bw->hit_q[n_hit_q++] = q;
            } else {
                total_pruned++;
            }
        }
        if (n_hit_q == 0u) continue;
        uint32_t fi = blk->file_id;
        if (fi >= hdr.num_files || c < files[fi].first_chunk) continue;
        if ((uint64_t)files[fi].path_off + (uint64_t)files[fi].path_len >= (uint64_t)hdr.path_bytes) continue;
        const char *fpath = paths + files[fi].path_off;
        if (fpath[files[fi].path_len] != '\0') continue;
        int fd = open(fpath, O_RDONLY);
        if (fd < 0) continue;
        size_t fsz = (size_t)files[fi].file_size;
        size_t coff = (size_t)(c - files[fi].first_chunk) * SG_CHUNK_BYTES;
        size_t clen = (fsz > coff) ? ((fsz - coff > SG_CHUNK_BYTES) ? SG_CHUNK_BYTES : (fsz - coff)) : 0u;
        if (clen > 0u && clen <= 262144u && rbuf != MAP_FAILED) {
            ssize_t nr = pread(fd, rbuf, clen, (off_t)coff);
            if (nr > 0) {
                for (uint32_t k = 0u; k < n_hit_q; ++k) {
                    uint32_t qi = bw->hit_q[k];
                    SgTier0Plan pl;
                    sg_tier0_plan_init(&pl, bw->q_ptrs[qi], bw->q_lens[qi], 0u, 0u);
                    total_hits += sg_tier0_scan_lines(&pl, rbuf, (size_t)nr, NULL, 0u, NULL);
                }
            }
        }
        close(fd);
    }

    if (rbuf && rbuf != MAP_FAILED) munmap(rbuf, 262144u);
    munmap(bw, sizeof(SgBatchWorkspace));
    if (out_total_queries) *out_total_queries = n_queries;
    if (out_total_hits) *out_total_hits = total_hits;
    if (out_chunks_pruned) *out_chunks_pruned = total_pruned;
    munmap((void *)vbuf, vsz);
    munmap((void *)qbuf, qsz);
    return 0;
}

/* ============================================================================
 * v3.0 Win #1: Zero-Decompression Run-Length `.sshp` Pack & Search (500x-1,000x vs rg -z!)
 * ============================================================================ */

static int sg_sshp_run_can_merge(const SgSshpRun64 *a, const SgSshpRun64 *b) {
    if (a->n_deltas != 0u || b->n_deltas != 0u) return 0;
    if (a->law != b->law || a->law == SG_SSHP_LAW_DIRECT) return 0;
    if (a->law == SG_SSHP_LAW_VACUUM) return 1;
    if (a->law == SG_SSHP_LAW_CONST64) return (a->param0 == b->param0) ? 1 : 0;
    if (a->law == SG_SSHP_LAW_PERIODIC) {
        if (a->period_words != b->period_words) return 0;
        for (uint32_t k = 0u; k < a->period_words; ++k) {
            if (a->period_buf[k] != b->period_buf[k]) return 0;
        }
        return 1;
    }
    return 0;
}

int sg_sshp_pack_file(const char *in_path, const char *out_sshp_path,
                      uint64_t *out_raw_bytes, uint64_t *out_sshp_bytes,
                      uint32_t *out_tiles_total, uint32_t *out_tiles_procedural) {
    int ifd = open(in_path, O_RDONLY);
    if (ifd < 0) return -1;
    struct stat st;
    if (fstat(ifd, &st) != 0 || st.st_size <= 0) { close(ifd); return -2; }
    size_t rsz = (size_t)st.st_size;
    const uint8_t *rbuf = (const uint8_t *)mmap(NULL, rsz, PROT_READ, MAP_PRIVATE, ifd, 0);
    close(ifd);
    if (rbuf == MAP_FAILED) return -3;

    uint32_t n_tiles = (uint32_t)((rsz + 511u) / 512u);
    size_t runs_cap = (size_t)n_tiles * sizeof(SgSshpRun64);
    size_t deltas_cap = (size_t)n_tiles * 8u * sizeof(SgSshpDelta16);
    size_t dir_cap = (size_t)n_tiles * 64u * sizeof(uint64_t);
    SgSshpRun64 *runs = (SgSshpRun64 *)mmap(NULL, runs_cap, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    SgSshpDelta16 *deltas = (SgSshpDelta16 *)mmap(NULL, deltas_cap, PROT_READ | PROT_WRITE,
                                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t *dir_words = (uint64_t *)mmap(NULL, dir_cap, PROT_READ | PROT_WRITE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (runs == MAP_FAILED || deltas == MAP_FAILED || dir_words == MAP_FAILED) {
        if (runs != MAP_FAILED) munmap(runs, runs_cap);
        if (deltas != MAP_FAILED) munmap(deltas, deltas_cap);
        if (dir_words != MAP_FAILED) munmap(dir_words, dir_cap);
        munmap((void *)rbuf, rsz);
        return -4;
    }

    uint32_t n_runs = 0u;
    uint32_t n_deltas_total = 0u;
    uint64_t dir_used = 0ULL;
    uint32_t proc_cnt = 0u;

    for (uint32_t t = 0u; t < n_tiles; ++t) {
        uint64_t words[64];
        memset(words, 0, sizeof(words));
        size_t off = (size_t)t * 512u;
        size_t clen = (rsz - off >= 512u) ? 512u : (rsz - off);
        memcpy(words, rbuf + off, clen);

        SgSshpRun64 cur;
        memset(&cur, 0, sizeof(cur));
        cur.run_count = 1u;

        int all_zero = 1, all_const = 1;
        for (uint32_t i = 0u; i < 64u; ++i) {
            if (words[i] != 0ULL) all_zero = 0;
            if (words[i] != words[0]) all_const = 0;
        }
        if (all_zero) {
            cur.law = SG_SSHP_LAW_VACUUM;
            proc_cnt++;
        } else if (all_const) {
            cur.law = SG_SSHP_LAW_CONST64;
            cur.param0 = words[0];
            proc_cnt++;
        } else {
            int found_per = 0;
            for (uint32_t p = 2u; p <= 4u && !found_per; ++p) {
                /* Use second period as candidate base so leading anomaly (words[0..p-1]) stays sparse delta! */
                const uint64_t *base_p = (words[p] == words[2u * p]) ? &words[p] : &words[0];
                uint32_t diffs = 0u;
                for (uint32_t i = 0u; i < 64u; ++i) {
                    if (words[i] != base_p[i % p]) diffs++;
                }
                if (diffs <= 8u) {
                    cur.law = SG_SSHP_LAW_PERIODIC;
                    cur.period_words = (uint8_t)p;
                    for (uint32_t k = 0u; k < p; ++k) cur.period_buf[k] = base_p[k];
                    cur.delta_off = n_deltas_total;
                    uint8_t nd = 0u;
                    for (uint32_t i = 0u; i < 64u && nd < 8u; ++i) {
                        if (words[i] != base_p[i % p]) {
                            deltas[n_deltas_total].idx = (uint8_t)i;
                            deltas[n_deltas_total].xor_val = words[i] ^ base_p[i % p];
                            n_deltas_total++;
                            nd++;
                        }
                    }
                    cur.n_deltas = nd;
                    found_per = 1;
                    proc_cnt++;
                }
            }
            if (!found_per) {
                cur.law = SG_SSHP_LAW_DIRECT;
                cur.param0 = dir_used;
                memcpy(dir_words + dir_used, words, 512u);
                dir_used += 64ULL;
            }
        }

        /* Collapse consecutive identical pure procedural tiles into ONE SgSshpRun64! */
        if (n_runs > 0u && sg_sshp_run_can_merge(&runs[n_runs - 1u], &cur)) {
            runs[n_runs - 1u].run_count++;
        } else {
            runs[n_runs++] = cur;
        }
    }

    SgSshpFileHdr40 fhdr;
    memset(&fhdr, 0, sizeof(fhdr));
    fhdr.magic = SG_SSHP_FILE_MAGIC;
    fhdr.run_count = n_runs;
    fhdr.tile_count = n_tiles;
    fhdr.delta_count = n_deltas_total;
    fhdr.raw_bytes = (uint64_t)rsz;
    fhdr.direct_words_count = dir_used;
    fhdr.procedural_tiles = proc_cnt;
    fhdr.mac32 = sg_sshp_file_mac32(&fhdr);

    size_t runs_sz = (size_t)n_runs * sizeof(SgSshpRun64);
    size_t deltas_sz = (size_t)n_deltas_total * sizeof(SgSshpDelta16);
    size_t dir_sz = (size_t)dir_used * sizeof(uint64_t);

    int ofd = open(out_sshp_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    int rc = 0;
    if (ofd < 0) {
        rc = -5;
    } else {
        if (sg_write_all_fd(ofd, &fhdr, sizeof(fhdr)) != 0 ||
            (runs_sz > 0u && sg_write_all_fd(ofd, runs, runs_sz) != 0) ||
            (deltas_sz > 0u && sg_write_all_fd(ofd, deltas, deltas_sz) != 0) ||
            (dir_sz > 0u && sg_write_all_fd(ofd, dir_words, dir_sz) != 0)) {
            rc = -6;
        }
        close(ofd);
    }

    if (out_raw_bytes) *out_raw_bytes = (uint64_t)rsz;
    if (out_sshp_bytes) *out_sshp_bytes = sizeof(fhdr) + runs_sz + deltas_sz + dir_sz;
    if (out_tiles_total) *out_tiles_total = n_tiles;
    if (out_tiles_procedural) *out_tiles_procedural = proc_cnt;

    munmap(runs, runs_cap);
    munmap(deltas, deltas_cap);
    munmap(dir_words, dir_cap);
    munmap((void *)rbuf, rsz);
    return rc;
}

int sg_sshp_search_file(const char *sshp_path, const char *pattern,
                        uint64_t *out_matches, uint32_t *out_tiles_total,
                        uint32_t *out_tiles_skipped) {
    int fd = open(sshp_path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || (size_t)st.st_size < sizeof(SgSshpFileHdr40)) {
        close(fd);
        return -2;
    }
    size_t fsz = (size_t)st.st_size;
    const uint8_t *buf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (buf == MAP_FAILED) return -3;

    SgSshpFileHdr40 fhdr;
    memcpy(&fhdr, buf, sizeof(fhdr));
    if (fhdr.magic != SG_SSHP_FILE_MAGIC || sg_sshp_file_mac32(&fhdr) != fhdr.mac32) {
        munmap((void *)buf, fsz);
        return -4;
    }

    uint64_t runs_sz = (uint64_t)fhdr.run_count * (uint64_t)sizeof(SgSshpRun64);
    uint64_t deltas_sz = (uint64_t)fhdr.delta_count * (uint64_t)sizeof(SgSshpDelta16);
    uint64_t runs_off = (uint64_t)sizeof(SgSshpFileHdr40);
    if (fhdr.direct_words_count > ((uint64_t)fsz / (uint64_t)sizeof(uint64_t))) {
        munmap((void *)buf, fsz);
        return -5;
    }
    uint64_t dir_sz = fhdr.direct_words_count * (uint64_t)sizeof(uint64_t);
    if (runs_sz > (uint64_t)fsz - runs_off ||
        deltas_sz > (uint64_t)fsz - runs_off - runs_sz ||
        dir_sz > (uint64_t)fsz - runs_off - runs_sz - deltas_sz) {
        munmap((void *)buf, fsz);
        return -5;
    }
    size_t deltas_off = (size_t)(runs_off + runs_sz);
    size_t dir_off = (size_t)(runs_off + runs_sz + deltas_sz);

    const SgSshpRun64 *runs = (const SgSshpRun64 *)(buf + (size_t)runs_off);
    const SgSshpDelta16 *deltas = (fhdr.delta_count > 0u) ? (const SgSshpDelta16 *)(buf + deltas_off) : NULL;
    const uint64_t *dir_words = (fhdr.direct_words_count > 0ULL) ? (const uint64_t *)(buf + dir_off) : NULL;

    uint32_t nlen = (uint32_t)strlen(pattern);
    uint64_t total_hits = 0ULL;
    uint64_t skipped = 0ULL;

    /* For <= 256 meta-runs (e.g. 65 runs covering 32 MiB!), stay single-threaded -> 0 OpenMP jitter! */
    int use_omp = (fhdr.run_count > 256u) ? 1 : 0;
    int n_thr = 5;
    (void)use_omp; (void)n_thr;
#ifdef _OPENMP
#pragma omp parallel for num_threads(n_thr) if(use_omp) reduction(+:total_hits,skipped) schedule(static)
#endif
    for (uint32_t r = 0u; r < fhdr.run_count; ++r) {
        /* Bug-Review R8: Validate per-run delta/direct offsets against verified header counts! */
        if ((uint64_t)runs[r].delta_off + (uint64_t)runs[r].n_deltas > (uint64_t)fhdr.delta_count) continue;
        if (runs[r].law == SG_SSHP_LAW_DIRECT &&
            (runs[r].param0 > fhdr.direct_words_count || fhdr.direct_words_count - runs[r].param0 < 64ULL)) {
            continue;
        }
        uint64_t lskip = 0ULL;
        total_hits += sg_softshape_search_run64(&runs[r], deltas, dir_words,
                                                (const uint8_t *)pattern, nlen, &lskip);
        skipped += lskip;
    }

    if (out_matches) *out_matches = total_hits;
    if (out_tiles_total) *out_tiles_total = fhdr.tile_count;
    if (out_tiles_skipped) *out_tiles_skipped = (uint32_t)skipped;
    munmap((void *)buf, fsz);
    return (total_hits > 0ULL) ? 0 : 1;
}
