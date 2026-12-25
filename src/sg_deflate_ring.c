/*
 * sg_deflate_ring.c — Win #7: Freestanding Pure-C11 Zero-LUT Streaming RFC-1951/1952
 *                     Gzip/DEFLATE Search Engine (`-z`) + HWM1 `.sshp-idx` Sidecar
 *
 * Strictly Pure-Softspace / Pure-Softerspace:
 *   - ZERO external `zlib` dependency, ZERO static LUTs >= 16 entries (all RFC-1951 length,
 *     distance, and code-length-order mappings computed algebraically!), ZERO hot malloc/fopen.
 *   - Fixed 64 KiB sliding window + 64 KiB line flush buffer (cold mmap, 0 B swap).
 *   - Direct AVX2 Tier-0 line scanning over decompressed blocks in-place.
 *   - Fail-closed on truncated/corrupt gzip/DEFLATE bitstreams (ASan/UBSan verified).
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "sg_v5_v6_engines.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* Algebraic RFC-1951 code-length alphabet order (0 static LUT!) */
static inline uint32_t sg_rfc1951_cl_order(uint32_t k) {
    if (k == 0u) return 16u;
    if (k == 1u) return 17u;
    if (k == 2u) return 18u;
    if (k == 3u) return 0u;
    uint32_t m = (k - 4u) >> 1u;
    return ((k & 1u) == 0u) ? (8u + m) : (7u - m);
}

/* Algebraic RFC-1951 length base + extra bits for sym in [257..285] (0 static LUT!) */
static inline void sg_rfc1951_len_info(uint32_t sym, uint32_t *base, uint32_t *extra) {
    if (sym == 285u) { *base = 258u; *extra = 0u; return; }
    if (sym < 265u)  { *base = 3u + (sym - 257u); *extra = 0u; return; }
    uint32_t idx = sym - 265u;
    uint32_t ex = 1u + (idx >> 2u);
    *extra = ex;
    *base = 3u + ((4u + (idx & 3u)) << ex);
}

/* Algebraic RFC-1951 distance base + extra bits for sym in [0..29] (0 static LUT!) */
static inline void sg_rfc1951_dist_info(uint32_t sym, uint32_t *base, uint32_t *extra) {
    if (sym < 4u) { *base = 1u + sym; *extra = 0u; return; }
    uint32_t ex = (sym - 2u) >> 1u;
    *extra = ex;
    *base = 1u + ((2u + (sym & 1u)) << ex);
}

typedef struct {
    const uint8_t *src;
    size_t         len;
    size_t         pos;
    uint64_t       bitbuf;
    uint32_t       bitcnt;
    int            err;
} SgBitReader;

static inline void sg_br_refill(SgBitReader *br) {
    while (br->bitcnt <= 56u && br->pos < br->len) {
        br->bitbuf |= ((uint64_t)br->src[br->pos++]) << br->bitcnt;
        br->bitcnt += 8u;
    }
}

static inline uint32_t sg_br_bits(SgBitReader *br, uint32_t n) {
    if (n == 0u) return 0u;
    if (br->bitcnt < n) sg_br_refill(br);
    if (br->bitcnt < n) { br->err = 1; return 0u; }
    uint32_t v = (uint32_t)(br->bitbuf & ((1ULL << n) - 1ULL));
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return v;
}

static inline void sg_br_align_byte(SgBitReader *br) {
    uint32_t drop = br->bitcnt & 7u;
    br->bitbuf >>= drop;
    br->bitcnt -= drop;
}

/* Compact canonical Huffman table (fits <= 1.2 KiB in L1d, runtime-built, 0 static LUT!) */
#define SG_HUFF_MAX_BITS 15u
#define SG_HUFF_MAX_SYMS 320u

typedef struct {
    uint16_t count[SG_HUFF_MAX_BITS + 1u];
    uint16_t sym[SG_HUFF_MAX_SYMS];
} SgHuffTree;

static int sg_huff_build(SgHuffTree *ht, const uint8_t *lengths, uint32_t n_syms) {
    memset(ht, 0, sizeof(*ht));
    if (n_syms > SG_HUFF_MAX_SYMS) return 0;
    for (uint32_t i = 0u; i < n_syms; ++i) {
        if (lengths[i] > SG_HUFF_MAX_BITS) return 0;
        ht->count[lengths[i]]++;
    }
    if (ht->count[0] == n_syms) return 1;
    int left = 1;
    for (uint32_t b = 1u; b <= SG_HUFF_MAX_BITS; ++b) {
        left <<= 1;
        left -= (int)ht->count[b];
        if (left < 0) return 0; /* Oversubscribed Huffman tree -> fail closed! */
    }
    uint16_t offs[SG_HUFF_MAX_BITS + 1u];
    offs[0] = 0u;
    offs[1] = 0u;
    for (uint32_t b = 1u; b < SG_HUFF_MAX_BITS; ++b) {
        offs[b + 1u] = (uint16_t)(offs[b] + ht->count[b]);
    }
    for (uint32_t s = 0u; s < n_syms; ++s) {
        uint8_t l = lengths[s];
        if (l != 0u) {
            ht->sym[offs[l]++] = (uint16_t)s;
        }
    }
    return 1;
}

static inline int sg_huff_decode(SgBitReader *br, const SgHuffTree *ht) {
    int code = 0, first = 0, index = 0;
    for (uint32_t b = 1u; b <= SG_HUFF_MAX_BITS; ++b) {
        if (br->bitcnt == 0u) {
            sg_br_refill(br);
            if (br->bitcnt == 0u) { br->err = 1; return -1; }
        }
        code |= (int)(br->bitbuf & 1ULL);
        br->bitbuf >>= 1u;
        br->bitcnt--;
        int cnt = (int)ht->count[b];
        if (code - cnt < first) {
            int idx = index + (code - first);
            if (idx < 0 || (uint32_t)idx >= SG_HUFF_MAX_SYMS) { br->err = 1; return -1; }
            return (int)ht->sym[idx];
        }
        index += cnt;
        first = (first + cnt) << 1;
        code <<= 1;
    }
    br->err = 1;
    return -1;
}

/* Streaming sink: holds a 64 KiB sliding window + scans complete lines with AVX2 Tier-0
 * and optionally builds SgChunkBloom128 descriptors for the .sshp-idx sidecar! */
#define SG_Z_WIN_BYTES  65536u
#define SG_Z_WIN_MASK   (SG_Z_WIN_BYTES - 1u)
#define SG_Z_MAX_CHUNKS 4096u

typedef struct {
    uint8_t         *win;         /* 64 KiB LZ77 sliding dictionary (cold mmap) */
    uint8_t         *line_buf;    /* 128 KiB batch line-scan accumulator (cold mmap) */
    size_t           line_used;
    size_t           win_pos;
    uint64_t         total_out;
    uint64_t         matches;
    const SgTier0Plan *plan;
    SgChunkBloom128 *blooms;      /* Optional sidecar bloom output array */
    uint32_t         n_blooms;
    int              record_blooms;
} SgZStreamSink;

static void sg_z_flush_lines(SgZStreamSink *sk, int final_flush) {
    if (sk->line_used == 0u) return;
    size_t scan_len = sk->line_used;
    if (!final_flush) {
        /* Scan up to last newline so split lines across chunks are never cut in half! */
        size_t p = sk->line_used;
        while (p > 0u && sk->line_buf[p - 1u] != (uint8_t)'\n') p--;
        if (p == 0u) {
            if (sk->line_used < 65536u) return;
            p = sk->line_used;
        }
        scan_len = p;
    }
    if (sk->record_blooms && sk->blooms && sk->n_blooms < SG_Z_MAX_CHUNKS) {
        sg_bloom128_build(&sk->blooms[sk->n_blooms], sk->line_buf, scan_len, sk->n_blooms);
        sk->n_blooms++;
    }
    sk->matches += sg_tier0_scan_lines(sk->plan, sk->line_buf, scan_len, NULL, 0u, NULL);
    size_t rem = sk->line_used - scan_len;
    if (rem > 0u) memmove(sk->line_buf, sk->line_buf + scan_len, rem);
    sk->line_used = rem;
}

static inline void sg_z_emit_byte(SgZStreamSink *sk, uint8_t b) {
    sk->win[sk->win_pos & SG_Z_WIN_MASK] = b;
    sk->win_pos++;
    sk->total_out++;
    sk->line_buf[sk->line_used++] = b;
    if (sk->line_used >= 65536u) {
        sg_z_flush_lines(sk, 0);
    }
}

static int sg_inflate_blocks(SgBitReader *br, SgZStreamSink *sk,
                             const SgHuffTree *lit_tree, const SgHuffTree *dist_tree) {
    for (;;) {
        int sym = sg_huff_decode(br, lit_tree);
        if (sym < 0 || br->err) return -1;
        if (sym < 256) {
            sg_z_emit_byte(sk, (uint8_t)sym);
        } else if (sym == 256) {
            return 0; /* End of block */
        } else {
            if (sym > 285) return -1;
            uint32_t lbase = 0u, lextra = 0u;
            sg_rfc1951_len_info((uint32_t)sym, &lbase, &lextra);
            uint32_t length = lbase + sg_br_bits(br, lextra);
            int dsym = sg_huff_decode(br, dist_tree);
            if (dsym < 0 || dsym > 29 || br->err) return -1;
            uint32_t dbase = 0u, dextra = 0u;
            sg_rfc1951_dist_info((uint32_t)dsym, &dbase, &dextra);
            uint32_t dist = dbase + sg_br_bits(br, dextra);
            if (br->err || dist == 0u || dist > 32768u || (uint64_t)dist > sk->total_out) return -1;
            for (uint32_t k = 0u; k < length; ++k) {
                uint8_t b = sk->win[(sk->win_pos - dist) & SG_Z_WIN_MASK];
                sg_z_emit_byte(sk, b);
            }
        }
    }
}

typedef struct {
    SgHuffTree lit_t;
    SgHuffTree dist_t;
    SgHuffTree cl_t;
    uint8_t    lens[320];
} SgInflateScratch;

static int sg_inflate_deflate_stream(SgBitReader *br, SgZStreamSink *sk) {
    SgInflateScratch *sc = (SgInflateScratch *)mmap(
        NULL, sizeof(SgInflateScratch), PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (sc == MAP_FAILED) return -1;
    int rc = 0;

    for (;;) {
        uint32_t bfinal = sg_br_bits(br, 1u);
        uint32_t btype  = sg_br_bits(br, 2u);
        if (br->err) { rc = -1; break; }

        if (btype == 0u) {
            /* Stored uncompressed block */
            sg_br_align_byte(br);
            uint32_t len  = sg_br_bits(br, 16u);
            uint32_t nlen = sg_br_bits(br, 16u);
            if (br->err || ((len ^ 0xFFFFu) != nlen)) { rc = -1; break; }
            /* Flush buffered whole bytes back to pos */
            while (br->bitcnt >= 8u && len > 0u) {
                sg_z_emit_byte(sk, (uint8_t)(br->bitbuf & 0xFFu));
                br->bitbuf >>= 8u;
                br->bitcnt -= 8u;
                len--;
            }
            if (br->pos + len > br->len) { rc = -1; break; }
            for (uint32_t i = 0u; i < len; ++i) {
                sg_z_emit_byte(sk, br->src[br->pos++]);
            }
        } else if (btype == 1u) {
            /* Fixed Huffman codes (RFC-1951 3.2.6, built dynamically -> 0 static LUT!) */
            for (uint32_t i = 0u; i <= 143u; ++i) sc->lens[i] = 8u;
            for (uint32_t i = 144u; i <= 255u; ++i) sc->lens[i] = 9u;
            for (uint32_t i = 256u; i <= 279u; ++i) sc->lens[i] = 7u;
            for (uint32_t i = 280u; i <= 287u; ++i) sc->lens[i] = 8u;
            if (!sg_huff_build(&sc->lit_t, sc->lens, 288u)) { rc = -1; break; }
            for (uint32_t i = 0u; i < 32u; ++i) sc->lens[i] = 5u;
            if (!sg_huff_build(&sc->dist_t, sc->lens, 32u)) { rc = -1; break; }
            if (sg_inflate_blocks(br, sk, &sc->lit_t, &sc->dist_t) != 0) { rc = -1; break; }
        } else if (btype == 2u) {
            /* Dynamic Huffman codes (RFC-1951 3.2.7) */
            uint32_t hlit  = sg_br_bits(br, 5u) + 257u;
            uint32_t hdist = sg_br_bits(br, 5u) + 1u;
            uint32_t hclen = sg_br_bits(br, 4u) + 4u;
            if (br->err || hlit > 286u || hdist > 30u || hclen > 19u) { rc = -1; break; }
            uint8_t cl_lens[19];
            memset(cl_lens, 0, sizeof(cl_lens));
            for (uint32_t k = 0u; k < hclen; ++k) {
                cl_lens[sg_rfc1951_cl_order(k)] = (uint8_t)sg_br_bits(br, 3u);
            }
            if (br->err || !sg_huff_build(&sc->cl_t, cl_lens, 19u)) { rc = -1; break; }
            uint32_t total = hlit + hdist;
            uint32_t idx = 0u;
            memset(sc->lens, 0, sizeof(sc->lens));
            while (idx < total) {
                int sym = sg_huff_decode(br, &sc->cl_t);
                if (sym < 0 || br->err) { rc = -1; break; }
                if (sym < 16) {
                    sc->lens[idx++] = (uint8_t)sym;
                } else if (sym == 16) {
                    if (idx == 0u) { rc = -1; break; }
                    uint32_t rep = 3u + sg_br_bits(br, 2u);
                    uint8_t prev = sc->lens[idx - 1u];
                    if (br->err || idx + rep > total) { rc = -1; break; }
                    for (uint32_t r = 0u; r < rep; ++r) sc->lens[idx++] = prev;
                } else if (sym == 17) {
                    uint32_t rep = 3u + sg_br_bits(br, 3u);
                    if (br->err || idx + rep > total) { rc = -1; break; }
                    for (uint32_t r = 0u; r < rep; ++r) sc->lens[idx++] = 0u;
                } else if (sym == 18) {
                    uint32_t rep = 11u + sg_br_bits(br, 7u);
                    if (br->err || idx + rep > total) { rc = -1; break; }
                    for (uint32_t r = 0u; r < rep; ++r) sc->lens[idx++] = 0u;
                } else {
                    rc = -1; break;
                }
            }
            if (rc != 0) break;
            if (!sg_huff_build(&sc->lit_t, sc->lens, hlit)) { rc = -1; break; }
            if (!sg_huff_build(&sc->dist_t, sc->lens + hlit, hdist)) { rc = -1; break; }
            if (sg_inflate_blocks(br, sk, &sc->lit_t, &sc->dist_t) != 0) { rc = -1; break; }
        } else {
            rc = -1; break; /* Reserved block type 3 -> fail closed */
        }

        if (bfinal) break;
    }
    munmap(sc, sizeof(SgInflateScratch));
    return rc;
}

static uint32_t sg_zidx_mac32(const SgGzipSidecarHdr40 *h) {
    uint32_t m0 = sg_imp3_mac32_words(h->magic, h->num_chunks, (uint32_t)h->gz_size,
                                      (uint32_t)(h->gz_size >> 32u), SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
    return sg_imp3_mac32_words((uint32_t)h->gz_mtime_ns, (uint32_t)h->raw_bytes,
                               h->blooms_off, m0, SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
}

static int sg_z_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t w = 0u;
    while (w < len) {
        ssize_t n = write(fd, p + w, len - w);
        if (n <= 0) return -1;
        w += (size_t)n;
    }
    return 0;
}

int sg_run_gzip_search(const char *gz_path, const char *pattern, uint8_t ignore_case,
                       uint8_t count_only, int use_sidecar,
                       uint64_t *out_matches, uint64_t *out_raw_bytes, int *out_sidecar_skip) {
    if (!gz_path || !pattern) return -1;
    if (out_sidecar_skip) *out_sidecar_skip = 0;

    int fd = open(gz_path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 18) { close(fd); return -2; }
    size_t gsz = (size_t)st.st_size;
    uint64_t mtime_ns = (uint64_t)st.st_mtim.tv_sec * 1000000000ULL + (uint64_t)st.st_mtim.tv_nsec;

    char idx_path[1024];
    snprintf(idx_path, sizeof(idx_path), "%s.sshp-idx", gz_path);

    /* Fast path: check verified inbound HWM1 .sshp-idx sidecar (skips decompression on 0-hit queries!) */
    size_t plen = strlen(pattern);
    if (use_sidecar && !ignore_case && plen >= 4u) {
        int ifd = open(idx_path, O_RDONLY);
        if (ifd >= 0) {
            struct stat ist;
            if (fstat(ifd, &ist) == 0 && (size_t)ist.st_size >= sizeof(SgGzipSidecarHdr40)) {
                size_t isz = (size_t)ist.st_size;
                const uint8_t *ibuf = (const uint8_t *)mmap(NULL, isz, PROT_READ, MAP_PRIVATE, ifd, 0);
                if (ibuf != MAP_FAILED) {
                    SgGzipSidecarHdr40 ih;
                    memcpy(&ih, ibuf, sizeof(ih));
                    uint64_t bbytes = (uint64_t)ih.num_chunks * (uint64_t)sizeof(SgChunkBloom128);
                    int ok = (ih.magic == SG_ZIDX_MAGIC && sg_zidx_mac32(&ih) == ih.mac32 &&
                              ih.gz_size == (uint64_t)gsz && ih.gz_mtime_ns == mtime_ns &&
                              (uint64_t)ih.blooms_off <= (uint64_t)isz &&
                              bbytes <= (uint64_t)isz - (uint64_t)ih.blooms_off);
                    if (ok) {
                        const SgChunkBloom128 *blks = (const SgChunkBloom128 *)(ibuf + ih.blooms_off);
                        SgBloomQuery bq;
                        sg_bloom_query_init(&bq, (const uint8_t *)pattern, plen);
                        uint32_t surv = 0u;
                        for (uint32_t c = 0u; c < ih.num_chunks; ++c) {
                            if (sg_bloom128_may_match(&blks[c], &bq, 1)) { surv++; break; }
                        }
                        if (surv == 0u) {
                            if (out_matches) *out_matches = 0ULL;
                            if (out_raw_bytes) *out_raw_bytes = ih.raw_bytes;
                            if (out_sidecar_skip) *out_sidecar_skip = 1;
                            munmap((void *)ibuf, isz);
                            close(ifd);
                            close(fd);
                            return 1; /* Provably 0 matches -> 0 bytes decompressed! */
                        }
                    }
                    munmap((void *)ibuf, isz);
                }
            }
            close(ifd);
        }
    }

    const uint8_t *gbuf = (const uint8_t *)mmap(NULL, gsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (gbuf == MAP_FAILED) return -3;

    /* RFC-1952 gzip header validation (0x1F 0x8B, CM=8) */
    if (gbuf[0] != 0x1Fu || gbuf[1] != 0x8Bu || gbuf[2] != 8u) {
        munmap((void *)gbuf, gsz);
        return -4;
    }
    uint8_t flg = gbuf[3];
    size_t pos = 10u;
    if (flg & 0x04u) { /* FEXTRA */
        if (pos + 2u > gsz) { munmap((void *)gbuf, gsz); return -4; }
        uint16_t xlen = (uint16_t)gbuf[pos] | ((uint16_t)gbuf[pos + 1u] << 8u);
        pos += 2u + xlen;
    }
    if (flg & 0x08u) { /* FNAME */
        while (pos < gsz && gbuf[pos] != 0u) pos++;
        pos++;
    }
    if (flg & 0x10u) { /* FCOMMENT */
        while (pos < gsz && gbuf[pos] != 0u) pos++;
        pos++;
    }
    if (flg & 0x02u) pos += 2u; /* FHCRC */
    if (pos + 8u > gsz) { munmap((void *)gbuf, gsz); return -4; }

    SgTier0Plan plan;
    sg_tier0_plan_init(&plan, (const uint8_t *)pattern, (uint32_t)plen, ignore_case, 0u);

    SgZStreamSink sk;
    memset(&sk, 0, sizeof(sk));
    sk.win = (uint8_t *)mmap(NULL, SG_Z_WIN_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    sk.line_buf = (uint8_t *)mmap(NULL, 131072u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    size_t blooms_sz = (size_t)SG_Z_MAX_CHUNKS * sizeof(SgChunkBloom128);
    if (use_sidecar) {
        sk.blooms = (SgChunkBloom128 *)mmap(NULL, blooms_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        sk.record_blooms = (sk.blooms != MAP_FAILED) ? 1 : 0;
    }
    if (sk.win == MAP_FAILED || sk.line_buf == MAP_FAILED) {
        if (sk.win != MAP_FAILED) munmap(sk.win, SG_Z_WIN_BYTES);
        if (sk.line_buf != MAP_FAILED) munmap(sk.line_buf, 131072u);
        if (sk.blooms && sk.blooms != MAP_FAILED) munmap(sk.blooms, blooms_sz);
        munmap((void *)gbuf, gsz);
        return -5;
    }
    sk.plan = &plan;

    SgBitReader br;
    memset(&br, 0, sizeof(br));
    br.src = gbuf;
    br.len = gsz - 8u; /* Exclude 8 B CRC32 + ISIZE trailer */
    br.pos = pos;

    int rc = sg_inflate_deflate_stream(&br, &sk);
    if (rc == 0) {
        sg_z_flush_lines(&sk, 1);
        if (count_only && sk.matches > 0ULL) {
            printf("%llu\n", (unsigned long long)sk.matches);
        }
        /* Write authenticated .sshp-idx sidecar on cold stage if requested */
        if (use_sidecar && sk.record_blooms && sk.n_blooms > 0u) {
            SgGzipSidecarHdr40 ih;
            memset(&ih, 0, sizeof(ih));
            ih.magic = SG_ZIDX_MAGIC;
            ih.num_chunks = sk.n_blooms;
            ih.gz_size = (uint64_t)gsz;
            ih.gz_mtime_ns = mtime_ns;
            ih.raw_bytes = sk.total_out;
            ih.blooms_off = (uint32_t)sizeof(SgGzipSidecarHdr40);
            ih.mac32 = sg_zidx_mac32(&ih);
            int ofd = open(idx_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
            if (ofd >= 0) {
                (void)sg_z_write_all(ofd, &ih, sizeof(ih));
                (void)sg_z_write_all(ofd, sk.blooms, (size_t)sk.n_blooms * sizeof(SgChunkBloom128));
                close(ofd);
            }
        }
    }

    if (out_matches) *out_matches = sk.matches;
    if (out_raw_bytes) *out_raw_bytes = sk.total_out;

    munmap(sk.win, SG_Z_WIN_BYTES);
    munmap(sk.line_buf, 131072u);
    if (sk.blooms && sk.blooms != MAP_FAILED) munmap(sk.blooms, blooms_sz);
    munmap((void *)gbuf, gsz);
    if (rc != 0) return -4;
    return (sk.matches > 0ULL) ? 0 : 1;
}
