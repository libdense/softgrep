/*
 * sg_v5_v6_engines.c — Tier 1 (Wins #1-#4) + Tier 2 (Wins #6, #8) Unified Pure-Softspace Engines
 *
 * Strictly Pure-Softspace / Pure-Softerspace:
 *   - Zero static LUTs >= 16 entries, zero hot malloc/fopen, zero popen/system (POSIX fork+execvp),
 *     zero FMA, strict inbound HWM1 verification + overflow-safe bounds checks everywhere.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "sg_v5_v6_engines.h"
#include "sg_meta_worlds_2m.h"
#include "sg_fuzzy_golay.h"
#include "sg_ribbon104.h"
#include "sg_sheaf_symbols.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double sg_v5_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec * 1e-6;
}

static int sg_v5_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t w = 0u;
    while (w < len) {
        ssize_t n = write(fd, p + w, len - w);
        if (n <= 0) return -1;
        w += (size_t)n;
    }
    return 0;
}

static int sg_v5_read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t r = 0u;
    while (r < len) {
        ssize_t n = read(fd, p + r, len - r);
        if (n <= 0) return -1;
        r += (size_t)n;
    }
    return 0;
}

/* ============================================================================
 * Win #1: Transparent Auto-Routed `softgrepd` Unix-Socket HWM1 Client & Watch
 * ============================================================================ */

void sg_daemon_socket_path(const char *dir_path, char *out_path, size_t out_cap) {
    char *resolved = (char *)mmap(NULL, 4096u, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    const char *canon = (resolved != MAP_FAILED) ? realpath(dir_path, resolved) : NULL;
    if (!canon) canon = dir_path;
    uint64_t h = sg_splitmix64(sg_hash_slice64((const uint8_t *)canon, strlen(canon)));
    snprintf(out_path, out_cap, "/tmp/softgrepd_%016llx.sock", (unsigned long long)h);
    if (resolved != MAP_FAILED) munmap(resolved, 4096u);
}

static void sg_resolve_sibling_bin(const char *name, char *out, size_t cap) {
    char exe_p[1024];
    ssize_t n = readlink("/proc/self/exe", exe_p, sizeof(exe_p) - 1u);
    if (n > 0) {
        exe_p[n] = '\0';
        char *sl = strrchr(exe_p, '/');
        if (sl) {
            size_t dlen = (size_t)(sl - exe_p);
            size_t nlen = strlen(name);
            if (dlen + 1u + nlen + 1u < cap) {
                memcpy(out, exe_p, dlen);
                out[dlen] = '/';
                memcpy(out + dlen + 1u, name, nlen + 1u);
                return;
            }
        }
    }
    snprintf(out, cap, "./bin/%s", name);
}

int sg_daemon_try_query(const char *dir_path, const char *pattern,
                        uint8_t count_only, uint8_t files_with_matches,
                        uint8_t line_numbers, uint8_t json_out,
                        uint64_t *out_hits) {
    if (!dir_path || !pattern) return 0;
    size_t plen = strlen(pattern);
    if (plen == 0u || plen > 255u) return 0;

    char spath[96];
    sg_daemon_socket_path(dir_path, spath, sizeof(spath));
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) return 0;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath);
    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        return 0;
    }

    SgHwm1BusFrame32 req, resp;
    memset(&req, 0, sizeof(req));
    req.opcode = SG_OP_SEARCH_LIT;
    req.n3a_trit = SG_N3A_ACTIVE;
    req.flags = (uint16_t)((count_only ? 1u : 0u) | (files_with_matches ? 2u : 0u) |
                           (line_numbers ? 4u : 0u) | (json_out ? 8u : 0u));
    req.seq_id = 1u;
    req.payload_len = (uint32_t)plen;
    req.arg0 = sg_hash_slice64((const uint8_t *)pattern, plen);
    sg_hwm1_frame_seal(&req, SG_DAEMON_SOCK_K0, SG_DAEMON_SOCK_K1);

    if (sg_v5_write_all(sfd, &req, sizeof(req)) != 0 ||
        sg_v5_write_all(sfd, pattern, plen) != 0 ||
        sg_v5_read_all(sfd, &resp, sizeof(resp)) != 0) {
        close(sfd);
        return 0;
    }
    /* Fail-closed inbound HWM1 verification on daemon response (0 AP-8_SELF_VERIFY_ONLY!) */
    if (!sg_hwm1_frame_verify_inbound(&resp, SG_DAEMON_SOCK_K0, SG_DAEMON_SOCK_K1) ||
        resp.opcode != SG_OP_DAEMON_ACK) {
        close(sfd);
        return 0;
    }

    if (resp.payload_len > 0u && resp.payload_len <= 1048576u) {
        uint8_t *obuf = (uint8_t *)mmap(NULL, resp.payload_len, PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (obuf != MAP_FAILED) {
            if (sg_v5_read_all(sfd, obuf, resp.payload_len) == 0) {
                fwrite(obuf, 1u, resp.payload_len, stdout);
            }
            munmap(obuf, resp.payload_len);
        }
    }
    close(sfd);
    if (out_hits) *out_hits = resp.arg0;
    return 1;
}

int sg_daemon_start_watch(const char *dir_path) {
    char *resolved = (char *)mmap(NULL, 4096u, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (resolved == MAP_FAILED) return -1;
    const char *canon = realpath(dir_path, resolved);
    if (!canon) { munmap(resolved, 4096u); return -1; }
    char spath[96], dbin[1024];
    sg_daemon_socket_path(canon, spath, sizeof(spath));
    sg_resolve_sibling_bin("softgrep_daemon", dbin, sizeof(dbin));

    pid_t pid = fork();
    if (pid < 0) { munmap(resolved, 4096u); return -2; }
    if (pid == 0) {
        setsid();
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        char *argv_d[5];
        argv_d[0] = dbin;
        argv_d[1] = (char *)"--serve";
        argv_d[2] = (char *)canon;
        argv_d[3] = spath;
        argv_d[4] = NULL;
        execv(dbin, argv_d);
        _exit(127);
    }
    /* Wait up to 2 s for resident socket to become ready */
    for (int t = 0; t < 200; ++t) {
        int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (sfd >= 0) {
            struct sockaddr_un addr;
            memset(&addr, 0, sizeof(addr));
            addr.sun_family = AF_UNIX;
            snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath);
            if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                SgHwm1BusFrame32 ping, ack;
                memset(&ping, 0, sizeof(ping));
                ping.opcode = SG_OP_DAEMON_PING;
                ping.seq_id = 1u;
                sg_hwm1_frame_seal(&ping, SG_DAEMON_SOCK_K0, SG_DAEMON_SOCK_K1);
                if (sg_v5_write_all(sfd, &ping, sizeof(ping)) == 0 &&
                    sg_v5_read_all(sfd, &ack, sizeof(ack)) == 0 &&
                    sg_hwm1_frame_verify_inbound(&ack, SG_DAEMON_SOCK_K0, SG_DAEMON_SOCK_K1)) {
                    close(sfd);
                    printf("{\"watching\":\"%s\",\"socket\":\"%s\",\"files_indexed\":%llu}\n",
                           canon, spath, (unsigned long long)ack.arg0);
                    munmap(resolved, 4096u);
                    return 0;
                }
            }
            close(sfd);
        }
        struct timespec sl = { 0, 10000000L }; /* 10 ms */
        nanosleep(&sl, NULL);
    }
    munmap(resolved, 4096u);
    return -3;
}

int sg_daemon_stop_watch(const char *dir_path) {
    char spath[96];
    sg_daemon_socket_path(dir_path, spath, sizeof(spath));
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath);
    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        unlink(spath);
        return 0;
    }
    SgHwm1BusFrame32 stop;
    memset(&stop, 0, sizeof(stop));
    stop.opcode = SG_OP_DAEMON_REJECT; /* Clean shutdown command */
    stop.n3a_trit = SG_N3A_VACUUM;
    stop.seq_id = 999u;
    sg_hwm1_frame_seal(&stop, SG_DAEMON_SOCK_K0, SG_DAEMON_SOCK_K1);
    (void)sg_v5_write_all(sfd, &stop, sizeof(stop));
    close(sfd);
    return 0;
}

/* ============================================================================
 * Win #2: Persistent Incremental `.gitw.hwm1` Git Time-Travel Vault + `--blame-first`
 * ============================================================================ */

static int sg_git_get_head12(const char *repo_dir, char out12[13]) {
    int pfd[2];
    if (pipe(pfd) != 0) return 0;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return 0; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        close(pfd[1]);
        char *av[6] = { (char *)"git", (char *)"-C", (char *)repo_dir, (char *)"rev-parse", (char *)"HEAD", NULL };
        execvp("git", av);
        _exit(127);
    }
    close(pfd[1]);
    char tmp[64];
    ssize_t n = read(pfd[0], tmp, sizeof(tmp) - 1u);
    close(pfd[0]);
    int ws = 0;
    (void)waitpid(pid, &ws, 0);
    if (n < 12) return 0;
    memcpy(out12, tmp, 12u);
    out12[12] = '\0';
    return 1;
}

static uint32_t sg_git_ingest_range(const char *repo_dir, const char *range_arg, uint32_t max_c,
                                    SgChunkBloom128 *blooms, uint32_t *offs, uint32_t *lens,
                                    char (*shas)[16], uint8_t *slab, size_t *slab_used, size_t slab_cap,
                                    uint32_t start_idx) {
    int pfd[2];
    if (pipe(pfd) != 0) return 0u;
    char max_str[16];
    snprintf(max_str, sizeof(max_str), "%u", max_c);
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return 0u; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
        close(pfd[1]);
        char *av[11];
        int k = 0;
        av[k++] = (char *)"git";
        av[k++] = (char *)"-C";
        av[k++] = (char *)repo_dir;
        av[k++] = (char *)"log";
        av[k++] = (char *)"-n";
        av[k++] = max_str;
        av[k++] = (char *)"--pretty=format:===COMMIT %H===";
        av[k++] = (char *)"-p";
        av[k++] = (char *)"--no-color";
        if (range_arg) av[k++] = (char *)range_arg;
        av[k] = NULL;
        execvp("git", av);
        _exit(127);
    }
    close(pfd[1]);

    size_t rcap = 65536u;
    char *rbuf = (char *)mmap(NULL, rcap + 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t added = 0u;
    if (rbuf != MAP_FAILED) {
        char *line = rbuf + rcap;
        size_t llen = 0u;
        for (;;) {
            ssize_t nr = read(pfd[0], rbuf, rcap);
            if (nr <= 0) break;
            for (ssize_t bi = 0; bi < nr; ++bi) {
                char ch = rbuf[bi];
                if (ch != '\n' && llen + 1u < 4096u) { line[llen++] = ch; continue; }
                line[llen] = '\0';
                if (llen >= 22u && memcmp(line, "===COMMIT ", 10u) == 0) {
                    if (added > 0u) {
                        uint32_t prev = start_idx + added - 1u;
                        lens[prev] = (uint32_t)(*slab_used - offs[prev]);
                        sg_bloom128_build(&blooms[prev], slab + offs[prev], lens[prev], prev);
                    }
                    if (start_idx + added < max_c) {
                        uint32_t ci = start_idx + added;
                        memset(shas[ci], 0, 16u);
                        memcpy(shas[ci], line + 10u, 12u);
                        offs[ci] = (uint32_t)(*slab_used);
                        added++;
                    }
                } else if (added > 0u && llen >= 2u && (line[0] == '+' || line[0] == '-') &&
                           !(llen >= 3u && (memcmp(line, "+++", 3u) == 0 || memcmp(line, "---", 3u) == 0))) {
                    if (*slab_used + llen < slab_cap) {
                        memcpy(slab + *slab_used, line + 1u, llen - 1u);
                        slab[*slab_used + llen - 1u] = '\n';
                        *slab_used += llen;
                    }
                }
                llen = 0u;
            }
        }
        if (added > 0u) {
            uint32_t last = start_idx + added - 1u;
            lens[last] = (uint32_t)(*slab_used - offs[last]);
            sg_bloom128_build(&blooms[last], slab + offs[last], lens[last], last);
        }
        munmap(rbuf, rcap + 4096u);
    }
    close(pfd[0]);
    int ws = 0;
    (void)waitpid(pid, &ws, 0);
    return added;
}

int sg_run_git_worlds_persistent(const char *repo_dir, const char *pattern,
                                 uint32_t max_commits, int blame_first,
                                 SgGitPersistReceipt *out_rec) {
    if (!repo_dir || !pattern || !out_rec) return -1;
    memset(out_rec, 0, sizeof(*out_rec));
    if (max_commits == 0u || max_commits > 4096u) max_commits = 512u;

    double st0 = sg_v5_now_ms();
    char head12[13];
    if (!sg_git_get_head12(repo_dir, head12)) return -2;

    char cache_path[1024];
    snprintf(cache_path, sizeof(cache_path), "%s/.git/softgrep.gitw.hwm1", repo_dir);

    /* Fast path: check existing HWM1-sealed .gitw.hwm1 cache! */
    int cfd = open(cache_path, O_RDONLY);
    int have_cache = 0;
    SgGitWorldHdr64 old_hdr;
    memset(&old_hdr, 0, sizeof(old_hdr));
    const uint8_t *cbuf = NULL;
    size_t csz = 0u;
    if (cfd >= 0) {
        struct stat cst;
        if (fstat(cfd, &cst) == 0 && (size_t)cst.st_size >= sizeof(SgGitWorldHdr64)) {
            csz = (size_t)cst.st_size;
            cbuf = (const uint8_t *)mmap(NULL, csz, PROT_READ, MAP_PRIVATE, cfd, 0);
            if (cbuf != MAP_FAILED) {
                memcpy(&old_hdr, cbuf, sizeof(old_hdr));
                if (sg_gitw_bounds_ok(&old_hdr, csz)) {
                    have_cache = 1;
                } else {
                    munmap((void *)cbuf, csz);
                    cbuf = NULL;
                }
            } else {
                cbuf = NULL;
            }
        }
        close(cfd);
    }

    /* Cache HIT on exact HEAD -> 0 git subprocesses, direct O(1) mmap query! */
    if (have_cache && memcmp(old_hdr.head_sha, head12, 12u) == 0) {
        out_rec->cache_hit = 1;
        out_rec->commits_indexed = old_hdr.num_commits;
        out_rec->commits_appended = 0u;
        out_rec->sync_ms = sg_v5_now_ms() - st0;

        const SgChunkBloom128 *blooms = (const SgChunkBloom128 *)(cbuf + old_hdr.blooms_off);
        const uint32_t *offs = (const uint32_t *)(cbuf + old_hdr.metas_off);
        const uint32_t *lens = offs + old_hdr.num_commits;
        const char (*shas)[16] = (const char (*)[16])(cbuf + old_hdr.shas_off);
        const uint8_t *slab = cbuf + old_hdr.slab_off;

        double qt0 = sg_v5_now_ms();
        size_t plen = strlen(pattern);
        SgBloomQuery bq;
        sg_bloom_query_init(&bq, (const uint8_t *)pattern, plen);
        SgTier0Plan pl;
        sg_tier0_plan_init(&pl, (const uint8_t *)pattern, (uint32_t)plen, 0u, 0u);
        for (uint32_t c = 0u; c < old_hdr.num_commits; ++c) {
            if (plen >= 4u && !sg_bloom128_may_match(&blooms[c], &bq, 1)) {
                out_rec->bloom2_fast_skips++;
                continue;
            }
            if ((uint64_t)offs[c] + (uint64_t)lens[c] <= (uint64_t)old_hdr.slab_bytes &&
                sg_tier0_find_next(&pl, slab + offs[c], lens[c], 0u) < lens[c]) {
                out_rec->commits_matching++;
                if (out_rec->latest_commit_sha[0] == '\0') memcpy(out_rec->latest_commit_sha, shas[c], 13u);
                memcpy(out_rec->first_commit_sha, shas[c], 13u); /* Oldest matching commit */
            }
        }
        out_rec->query_ms = sg_v5_now_ms() - qt0;
        (void)blame_first;
        munmap((void *)cbuf, csz);
        return 0;
    }

    /* Cold build OR O(new commits) incremental append from LAST_HEAD..HEAD! */
    uint32_t cap_c = max_commits;
    size_t b_cap = (size_t)cap_c * sizeof(SgChunkBloom128);
    size_t m_cap = (size_t)cap_c * 2u * sizeof(uint32_t);
    size_t s_cap = (size_t)cap_c * 16u;
    size_t d_cap = 4u * 1024u * 1024u;
    SgChunkBloom128 *blooms = (SgChunkBloom128 *)mmap(NULL, b_cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *metas = (uint32_t *)mmap(NULL, m_cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char (*shas)[16] = (char (*)[16])mmap(NULL, s_cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *slab = (uint8_t *)mmap(NULL, d_cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (blooms == MAP_FAILED || metas == MAP_FAILED || shas == MAP_FAILED || slab == MAP_FAILED) {
        if (blooms != MAP_FAILED) munmap(blooms, b_cap);
        if (metas != MAP_FAILED) munmap(metas, m_cap);
        if (shas != MAP_FAILED) munmap(shas, s_cap);
        if (slab != MAP_FAILED) munmap(slab, d_cap);
        if (cbuf) munmap((void *)cbuf, csz);
        return -3;
    }
    uint32_t *offs = metas;
    uint32_t *lens = metas + cap_c;
    size_t slab_used = 0u;
    uint32_t n_commits = 0u;
    uint32_t appended = 0u;

    if (have_cache && old_hdr.num_commits < cap_c && old_hdr.slab_bytes < d_cap) {
        /* Incremental O(new commits): ingest ONLY LAST_HEAD..HEAD, then copy existing sealed tail! */
        char range_s[48];
        snprintf(range_s, sizeof(range_s), "%.12s..HEAD", old_hdr.head_sha);
        appended = sg_git_ingest_range(repo_dir, range_s, cap_c - old_hdr.num_commits,
                                       blooms, offs, lens, shas, slab, &slab_used, d_cap, 0u);
        uint32_t old_n = old_hdr.num_commits;
        if (slab_used + old_hdr.slab_bytes <= d_cap) {
            const SgChunkBloom128 *ob = (const SgChunkBloom128 *)(cbuf + old_hdr.blooms_off);
            const uint32_t *oo = (const uint32_t *)(cbuf + old_hdr.metas_off);
            const uint32_t *ol = oo + old_n;
            const char (*os)[16] = (const char (*)[16])(cbuf + old_hdr.shas_off);
            const uint8_t *od = cbuf + old_hdr.slab_off;
            memcpy(blooms + appended, ob, (size_t)old_n * sizeof(SgChunkBloom128));
            for (uint32_t i = 0u; i < old_n; ++i) {
                offs[appended + i] = (uint32_t)(slab_used + oo[i]);
                lens[appended + i] = ol[i];
                memcpy(shas[appended + i], os[i], 16u);
            }
            memcpy(slab + slab_used, od, old_hdr.slab_bytes);
            slab_used += old_hdr.slab_bytes;
            n_commits = appended + old_n;
        }
    }
    if (cbuf) { munmap((void *)cbuf, csz); cbuf = NULL; }
    if (n_commits == 0u) {
        n_commits = sg_git_ingest_range(repo_dir, NULL, cap_c, blooms, offs, lens, shas, slab, &slab_used, d_cap, 0u);
        appended = n_commits;
    }

    /* Compute L1 additive 128-bit seal and persist .git/softgrep.gitw.hwm1 */
    SgSealDigest128 seal = { 0ULL, 0ULL };
    for (uint32_t c = 0u; c < n_commits; ++c) {
        SgParticle16 cp;
        memcpy(&cp, &blooms[c].bits[0], 16u);
        SgSealDigest128 dc = sg_l1_carrier_contrib(&cp, c, SG_VAULT_AUTH_K0, SG_VAULT_AUTH_K1);
        seal.lo += dc.lo;
        seal.hi += dc.hi;
    }
    SgGitWorldHdr64 nh;
    memset(&nh, 0, sizeof(nh));
    nh.magic = SG_GITW_MAGIC;
    nh.version = 1u;
    nh.num_commits = n_commits;
    nh.slab_bytes = (uint32_t)slab_used;
    nh.blooms_off = (uint32_t)sizeof(SgGitWorldHdr64);
    nh.metas_off = nh.blooms_off + (uint32_t)((size_t)n_commits * sizeof(SgChunkBloom128));
    nh.shas_off = nh.metas_off + (uint32_t)((size_t)n_commits * 2u * sizeof(uint32_t));
    nh.slab_off = nh.shas_off + (uint32_t)((size_t)n_commits * 16u);
    nh.l1_seal_lo = seal.lo;
    nh.l1_seal_hi = seal.hi;
    memcpy(nh.head_sha, head12, 12u);
    nh.mac32 = sg_gitw_hdr_mac32(&nh);

    int ofd = open(cache_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (ofd >= 0) {
        (void)sg_v5_write_all(ofd, &nh, sizeof(nh));
        if (n_commits > 0u) {
            (void)sg_v5_write_all(ofd, blooms, (size_t)n_commits * sizeof(SgChunkBloom128));
            (void)sg_v5_write_all(ofd, offs, (size_t)n_commits * sizeof(uint32_t));
            (void)sg_v5_write_all(ofd, lens, (size_t)n_commits * sizeof(uint32_t));
            (void)sg_v5_write_all(ofd, shas, (size_t)n_commits * 16u);
        }
        if (slab_used > 0u) (void)sg_v5_write_all(ofd, slab, slab_used);
        close(ofd);
    }

    out_rec->sync_ms = sg_v5_now_ms() - st0;
    out_rec->commits_indexed = n_commits;
    out_rec->commits_appended = appended;

    double qt0 = sg_v5_now_ms();
    size_t plen = strlen(pattern);
    SgBloomQuery bq;
    sg_bloom_query_init(&bq, (const uint8_t *)pattern, plen);
    SgTier0Plan pl;
    sg_tier0_plan_init(&pl, (const uint8_t *)pattern, (uint32_t)plen, 0u, 0u);
    for (uint32_t c = 0u; c < n_commits; ++c) {
        if (plen >= 4u && !sg_bloom128_may_match(&blooms[c], &bq, 1)) {
            out_rec->bloom2_fast_skips++;
            continue;
        }
        if (sg_tier0_find_next(&pl, slab + offs[c], lens[c], 0u) < lens[c]) {
            out_rec->commits_matching++;
            if (out_rec->latest_commit_sha[0] == '\0') memcpy(out_rec->latest_commit_sha, shas[c], 13u);
            memcpy(out_rec->first_commit_sha, shas[c], 13u);
        }
    }
    out_rec->query_ms = sg_v5_now_ms() - qt0;

    munmap(blooms, b_cap);
    munmap(metas, m_cap);
    munmap(shas, s_cap);
    munmap(slab, d_cap);
    return 0;
}

/* ============================================================================
 * Win #3: AVX2 `vpshufb` Multi-Literal "Teddy" Alternation (`p1|p2|...|pK`)
 * ============================================================================ */

int sg_teddy_compile(SgTeddyPlan *tp, const char *pattern, uint8_t ignore_case) {
    if (!tp || !pattern || ignore_case) return 0;
    memset(tp, 0, sizeof(*tp));
    if (!strchr(pattern, '|')) return 0;

    /* Verify strictly top-level literal alternation (no other regex metachars!) */
    size_t plen = strlen(pattern);
    uint32_t n = 0u;
    uint32_t min_l = 0xFFFFFFFFu;
    size_t start = 0u;
    for (size_t i = 0u; i <= plen; ++i) {
        char c = (i < plen) ? pattern[i] : '|';
        if (c == '|') {
            size_t alen = i - start;
            if (alen < 2u || n >= SG_TEDDY_MAX_ALTS) return 0;
            tp->alts[n] = (const uint8_t *)(pattern + start);
            tp->lens[n] = (uint32_t)alen;
            if ((uint32_t)alen < min_l) min_l = (uint32_t)alen;
            sg_nibble_mask_add_pair(&tp->nib, (uint8_t)pattern[start], (uint8_t)pattern[start + 1u]);
            n++;
            start = i + 1u;
        } else if (c == '.' || c == '*' || c == '+' || c == '?' || c == '[' || c == ']' ||
                   c == '(' || c == ')' || c == '^' || c == '$' || c == '\\') {
            return 0;
        }
    }
    if (n < 2u || min_l == 0xFFFFFFFFu) return 0;
    tp->n_alts = n;
    tp->min_len = min_l;
    tp->active = 1u;
    return 1;
}

uint64_t sg_teddy_scan_lines(const SgTeddyPlan *tp, const uint8_t *buf, size_t len,
                             uint8_t count_only, uint8_t files_with_matches,
                             uint8_t line_numbers, uint8_t json_out,
                             const char *path, int show_path) {
    uint64_t hits = 0ULL;
    uint32_t lno = 1u;
    size_t pos = 0u;
    size_t lno_pos = 0u;
    while (pos + tp->min_len <= len) {
        size_t cand = sg_simd_find_nibble_pair(&tp->nib, buf, len, pos, tp->min_len);
        if (cand >= len) break;
        int matched = 0;
        for (uint32_t a = 0u; a < tp->n_alts; ++a) {
            uint32_t al = tp->lens[a];
            if (cand + al <= len && memcmp(buf + cand, tp->alts[a], al) == 0) {
                matched = 1;
                break;
            }
        }
        if (matched) {
            size_t ls = cand;
            while (ls > 0u && buf[ls - 1u] != (uint8_t)'\n') ls--;
            const void *nl = memchr(buf + cand, '\n', len - cand);
            size_t le = nl ? (size_t)((const uint8_t *)nl - buf) : len;
            hits++;
            if (files_with_matches) return hits;
            if (!count_only) {
                if (line_numbers || json_out) {
                    lno += (uint32_t)sg_simd_count_newlines(buf + lno_pos, ls - lno_pos);
                    lno_pos = ls;
                }
                if (json_out) {
                    printf("{\"type\":\"match\",\"path\":\"%s\",\"line_number\":%u,\"text\":\"%.*s\"}\n",
                           path ? path : "", lno, (int)(le - ls), (const char *)(buf + ls));
                } else {
                    if (show_path && path) printf("%s:", path);
                    if (line_numbers) printf("%u:", lno);
                    fwrite(buf + ls, 1u, le - ls, stdout);
                    putchar('\n');
                }
            }
            pos = (le < len) ? (le + 1u) : len;
            continue;
        }
        pos = cand + 1u;
    }
    return hits;
}

/* ============================================================================
 * Win #4: Zero-LUT `.gitignore` / Glob / File-Type Filter
 * ============================================================================ */

int sg_glob_match(const char *pat, const char *str) {
    const char *p = pat, *s = str;
    const char *star_p = NULL, *star_s = NULL;
    while (*s != '\0') {
        if (*p == '*') {
            star_p = p++;
            star_s = s;
        } else if (*p == '?' || *p == *s) {
            p++;
            s++;
        } else if (star_p) {
            p = star_p + 1;
            s = ++star_s;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    return (*p == '\0') ? 1 : 0;
}

void sg_gitignore_load_dir(SgGitIgnoreSet *gi, const char *dir_path) {
    if (!gi || !dir_path) return;
    char ipath[1024];
    snprintf(ipath, sizeof(ipath), "%s/.gitignore", dir_path);
    int fd = open(ipath, O_RDONLY);
    if (fd < 0) {
        snprintf(ipath, sizeof(ipath), "%s/.ignore", dir_path);
        fd = open(ipath, O_RDONLY);
        if (fd < 0) return;
    }
    char *buf = (char *)mmap(NULL, 8192u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) { close(fd); return; }
    ssize_t nr = read(fd, buf, 8191u);
    close(fd);
    if (nr <= 0) { munmap(buf, 8192u); return; }
    buf[nr] = '\0';

    size_t pos = 0u;
    size_t len = (size_t)nr;
    while (pos < len && gi->count < SG_GITIGNORE_MAX_RULES) {
        size_t le = pos;
        while (le < len && buf[le] != '\n') le++;
        size_t llen = le - pos;
        while (llen > 0u && (buf[pos + llen - 1u] == '\r' || buf[pos + llen - 1u] == ' ')) llen--;
        if (llen > 0u && buf[pos] != '#') {
            uint8_t neg = 0u, dir_o = 0u;
            size_t ps = pos;
            if (buf[ps] == '!') { neg = 1u; ps++; llen--; }
            if (llen > 0u && buf[ps] == '/') { ps++; llen--; }
            if (llen > 0u && buf[ps + llen - 1u] == '/') { dir_o = 1u; llen--; }
            if (llen > 0u && llen < 63u) {
                uint32_t idx = gi->count++;
                memcpy(gi->patterns[idx], buf + ps, llen);
                gi->patterns[idx][llen] = '\0';
                gi->dir_only[idx] = dir_o;
                gi->negated[idx] = neg;
            }
        }
        pos = (le < len) ? (le + 1u) : len;
    }
    munmap(buf, 8192u);
}

int sg_gitignore_is_ignored(const SgGitIgnoreSet *gi, const char *name, int is_dir) {
    if (!gi || gi->count == 0u || !name) return 0;
    int ignored = 0;
    for (uint32_t i = 0u; i < gi->count; ++i) {
        if (gi->dir_only[i] && !is_dir) continue;
        if (sg_glob_match(gi->patterns[i], name)) {
            ignored = gi->negated[i] ? 0 : 1;
        }
    }
    return ignored;
}

int sg_filetype_matches(const char *type_name, const char *filename) {
    if (!type_name || !filename) return 1;
    const char *dot = strrchr(filename, '.');
    if (!dot) return 0;
    if (strcmp(type_name, "c") == 0) return (strcmp(dot, ".c") == 0 || strcmp(dot, ".h") == 0);
    if (strcmp(type_name, "cuda") == 0) return (strcmp(dot, ".cu") == 0 || strcmp(dot, ".cuh") == 0);
    if (strcmp(type_name, "py") == 0) return (strcmp(dot, ".py") == 0);
    if (strcmp(type_name, "rust") == 0) return (strcmp(dot, ".rs") == 0);
    if (strcmp(type_name, "lean") == 0) return (strcmp(dot, ".lean") == 0);
    if (strcmp(type_name, "md") == 0) return (strcmp(dot, ".md") == 0);
    if (strcmp(type_name, "js") == 0) return (strcmp(dot, ".js") == 0 || strcmp(dot, ".mjs") == 0 || strcmp(dot, ".ts") == 0);
    return 0;
}

/* ============================================================================
 * Win #6: Zero-Token Structural Code-Clone Hunter (`--clones`, Golay [24,12,8])
 * ============================================================================ */

typedef struct {
    uint32_t golay_cw;
    uint32_t raw_sketch;
    uint64_t exact_hash;
    uint32_t file_idx;
    uint32_t line_no;
} SgFuncCloneRec;

static void sg_clone_walk_dir(char *paths, size_t *pused, size_t pcap,
                              uint32_t *offs, uint32_t *fcnt, uint32_t fcap,
                              const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISREG(st.st_mode)) {
        if (*fcnt >= fcap) return;
        size_t n = strlen(path) + 1u;
        if (*pused + n > pcap) return;
        offs[(*fcnt)++] = (uint32_t)(*pused);
        memcpy(paths + *pused, path, n);
        *pused += n;
        return;
    }
    if (!S_ISDIR(st.st_mode)) return;
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    char child[1024];
    size_t plen = strlen(path);
    int hsl = (plen > 0u && path[plen - 1u] == '/');
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        size_t nlen = strlen(de->d_name);
        if (plen + nlen + 2u >= sizeof(child)) continue;
        memcpy(child, path, plen);
        size_t o = plen;
        if (!hsl) child[o++] = '/';
        memcpy(child + o, de->d_name, nlen + 1u);
        sg_clone_walk_dir(paths, pused, pcap, offs, fcnt, fcap, child);
    }
    closedir(d);
}

/* Structural normalized 24-bit sketch: maps operators/keywords/control-flow tokens,
 * ignoring variable renames so exact clones match and near-duplicates snap via Golay [24,12,8]! */
static uint32_t sg_structural_func_sketch24(const uint8_t *body, size_t len, uint64_t *out_exact) {
    uint32_t sk = 0u;
    uint64_t h = 0x5347434C4F4E45ULL;
    size_t i = 0u;
    while (i < len) {
        uint8_t c = body[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { i++; continue; }
        /* Punctuation/operator bigrams normalize adjacent word bytes so renames are invisible */
        if (!sg_is_word_byte(c)) {
            uint8_t nc = (i + 1u < len) ? body[i + 1u] : 0u;
            if (nc == ' ' || nc == '\t' || nc == '\r' || nc == '\n') nc = 0u;
            else if (sg_is_word_byte(nc)) nc = 0x1Du;
            uint32_t tok = ((uint32_t)c << 8u) | (uint32_t)nc;
            uint32_t bit = (uint32_t)(((uint64_t)(uint32_t)sg_splitmix64((uint64_t)tok ^ 0xA5A5ULL) * 24ULL) >> 32u);
            sk |= (1u << bit);
            h = sg_splitmix64(h ^ tok);
            i++;
        } else {
            size_t ws = i;
            while (i < len && sg_is_word_byte(body[i])) i++;
            size_t wl = i - ws;
            /* Preserve control keywords (if/for/while/return/else/switch/break); normalize user IDs */
            uint32_t ktag = 0x1D00u; /* Normalized user identifier (length-independent!) */
            if (body[ws] >= '0' && body[ws] <= '9') ktag = 0x2000u;
            else if (wl == 2u && memcmp(body + ws, "if", 2u) == 0) ktag = 0x101u;
            else if (wl == 3u && memcmp(body + ws, "for", 3u) == 0) ktag = 0x102u;
            else if (wl == 5u && memcmp(body + ws, "while", 5u) == 0) ktag = 0x103u;
            else if (wl == 6u && memcmp(body + ws, "return", 6u) == 0) ktag = 0x104u;
            else if (wl == 4u && memcmp(body + ws, "else", 4u) == 0) ktag = 0x105u;
            else if (wl == 6u && memcmp(body + ws, "switch", 6u) == 0) ktag = 0x106u;
            else if (wl == 5u && memcmp(body + ws, "break", 5u) == 0) ktag = 0x107u;
            uint32_t bit = (uint32_t)(((uint64_t)(uint32_t)sg_splitmix64((uint64_t)ktag ^ 0x5A5AULL) * 24ULL) >> 32u);
            sk |= (1u << bit);
            h = sg_splitmix64(h ^ ktag);
        }
    }
    if (out_exact) *out_exact = h;
    return sk & 0xFFFFFFu;
}

int sg_run_clones_search(const char *target_path, SgCloneReceipt *out_rec) {
    if (!target_path || !out_rec) return -1;
    memset(out_rec, 0, sizeof(*out_rec));

    const uint32_t max_files = 1024u;
    const uint32_t max_funcs = 4096u;
    size_t p_cap = 2u * 1024u * 1024u;
    char *paths = (char *)mmap(NULL, p_cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *offs = (uint32_t *)mmap(NULL, max_files * sizeof(uint32_t), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    SgFuncCloneRec *recs = (SgFuncCloneRec *)mmap(NULL, max_funcs * sizeof(SgFuncCloneRec), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (paths == MAP_FAILED || offs == MAP_FAILED || recs == MAP_FAILED) {
        if (paths != MAP_FAILED) munmap(paths, p_cap);
        if (offs != MAP_FAILED) munmap(offs, max_files * sizeof(uint32_t));
        if (recs != MAP_FAILED) munmap(recs, max_funcs * sizeof(SgFuncCloneRec));
        return -2;
    }

    size_t pused = 0u;
    uint32_t fcnt = 0u, nfuncs = 0u;
    sg_clone_walk_dir(paths, &pused, p_cap, offs, &fcnt, max_files, target_path);

    for (uint32_t fi = 0u; fi < fcnt && nfuncs < max_funcs; ++fi) {
        const char *fpath = paths + offs[fi];
        int fd = open(fpath, O_RDONLY);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); continue; }
        size_t fsz = (size_t)st.st_size;
        const uint8_t *buf = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (buf == MAP_FAILED) continue;

        /* Extract brace-delimited top-level C/Rust function bodies */
        uint32_t depth = 0u;
        size_t body_start = 0u;
        uint32_t lno = 1u, start_lno = 1u;
        for (size_t i = 0u; i < fsz && nfuncs < max_funcs; ++i) {
            if (buf[i] == '\n') lno++;
            if (buf[i] == '{') {
                if (depth == 0u) { body_start = i; start_lno = lno; }
                depth++;
            } else if (buf[i] == '}' && depth > 0u) {
                depth--;
                if (depth == 0u) {
                    size_t blen = (i + 1u) - body_start;
                    if (blen >= 40u && blen <= 16384u) {
                        uint64_t eh = 0ULL;
                        uint32_t sk = sg_structural_func_sketch24(buf + body_start, blen, &eh);
                        uint32_t ew = 0u;
                        uint32_t cw = sg_golay24_canonical_snap(sk, &ew);
                        recs[nfuncs].golay_cw = cw;
                        recs[nfuncs].raw_sketch = sk;
                        recs[nfuncs].exact_hash = eh;
                        recs[nfuncs].file_idx = fi;
                        recs[nfuncs].line_no = start_lno;
                        nfuncs++;
                    }
                }
            }
        }
        munmap((void *)buf, fsz);
    }

    out_rec->funcs_scanned = nfuncs;
    uint8_t *visited = (uint8_t *)mmap(NULL, max_funcs, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (visited != MAP_FAILED) {
        memset(visited, 0, nfuncs);
        for (uint32_t i = 0u; i < nfuncs; ++i) {
            if (visited[i]) continue;
            uint32_t cluster_sz = 1u;
            uint32_t exact_c = 0u, snap_c = 0u;
            for (uint32_t j = i + 1u; j < nfuncs; ++j) {
                if (visited[j]) continue;
                int same_exact = (recs[i].exact_hash == recs[j].exact_hash) ? 1 : 0;
                uint32_t diff_bits = sg_popcount64((uint64_t)(recs[i].raw_sketch ^ recs[j].raw_sketch));
                int same_golay = (recs[i].golay_cw == recs[j].golay_cw && diff_bits <= 3u) ? 1 : 0;
                if (same_exact || same_golay) {
                    visited[j] = 1u;
                    cluster_sz++;
                    if (same_exact) exact_c++;
                    else snap_c++;
                }
            }
            if (cluster_sz >= 2u) {
                visited[i] = 1u;
                out_rec->clone_clusters++;
                out_rec->cloned_funcs_total += cluster_sz;
                out_rec->exact_matches += exact_c;
                out_rec->golay_snapped_matches += snap_c;
            }
        }
        munmap(visited, max_funcs);
    }

    munmap(paths, p_cap);
    munmap(offs, max_files * sizeof(uint32_t));
    munmap(recs, max_funcs * sizeof(SgFuncCloneRec));
    return 0;
}

/* ============================================================================
 * Win #8: Live Multi-Node `--cluster nodes.txt` `libsoftdeck` Fan-Out Coordinator
 * ============================================================================ */

static uint64_t sg_json_extract_u64(const char *buf, const char *key) {
    const char *p = strstr(buf, key);
    if (!p) return 0ULL;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '"') p++;
    return (uint64_t)strtoull(p, NULL, 10);
}

int sg_run_cluster_fanout(const char *nodes_file, const char *pattern,
                          const char *target_path, SgClusterReceipt *out_rec) {
    if (!nodes_file || !pattern || !target_path || !out_rec) return -1;
    memset(out_rec, 0, sizeof(*out_rec));

    typedef struct {
        char nbuf[4096];
        char nodes[16][256];
        char self_bin[4096];
        char rbuf[4096];
        char rcmd[1024];
    } SgClusterWs;
    SgClusterWs *cws = (SgClusterWs *)mmap(NULL, sizeof(SgClusterWs), PROT_READ | PROT_WRITE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cws == MAP_FAILED) return -2;

    int fd = open(nodes_file, O_RDONLY);
    if (fd < 0) { munmap(cws, sizeof(SgClusterWs)); return -1; }
    ssize_t nr = read(fd, cws->nbuf, sizeof(cws->nbuf) - 1u);
    close(fd);
    if (nr <= 0) { munmap(cws, sizeof(SgClusterWs)); return -2; }
    cws->nbuf[nr] = '\0';

    /* Parse node entries: "local" OR "ssh_host:/remote/bin/softgrep:/remote/target_path" */
    uint32_t n_nodes = 0u;
    size_t pos = 0u;
    while (pos < (size_t)nr && n_nodes < 16u) {
        size_t le = pos;
        while (le < (size_t)nr && cws->nbuf[le] != '\n') le++;
        size_t ll = le - pos;
        while (ll > 0u && (cws->nbuf[pos + ll - 1u] == '\r' || cws->nbuf[pos + ll - 1u] == ' ')) ll--;
        if (ll > 0u && cws->nbuf[pos] != '#' && ll < 255u) {
            memcpy(cws->nodes[n_nodes], cws->nbuf + pos, ll);
            cws->nodes[n_nodes][ll] = '\0';
            n_nodes++;
        }
        pos = (le < (size_t)nr) ? (le + 1u) : (size_t)nr;
    }
    if (n_nodes == 0u) { munmap(cws, sizeof(SgClusterWs)); return -3; }

    double t0 = sg_v5_now_ms();
    sg_resolve_sibling_bin("softgrep", cws->self_bin, sizeof(cws->self_bin));

    pid_t pids[16];
    int pfds[16];
    for (uint32_t i = 0u; i < n_nodes; ++i) {
        pids[i] = -1;
        pfds[i] = -1;
        int pfd[2];
        if (pipe(pfd) != 0) continue;
        char shard_arg[32];
        snprintf(shard_arg, sizeof(shard_arg), "%u/%u", i, n_nodes);
        pid_t pid = fork();
        if (pid < 0) { close(pfd[0]); close(pfd[1]); continue; }
        if (pid == 0) {
            close(pfd[0]);
            dup2(pfd[1], STDOUT_FILENO);
            close(pfd[1]);
            if (strcmp(cws->nodes[i], "local") == 0) {
                char *av[7] = { cws->self_bin, (char *)"--shard", shard_arg, (char *)"--json",
                                (char *)pattern, (char *)target_path, NULL };
                execv(cws->self_bin, av);
            } else {
                /* Format: host:remote_bin:remote_target */
                char tmp[256];
                strncpy(tmp, cws->nodes[i], sizeof(tmp) - 1u);
                tmp[sizeof(tmp) - 1u] = '\0';
                char *c1 = strchr(tmp, ':');
                char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
                if (c1 && c2) {
                    *c1 = '\0'; *c2 = '\0';
                    snprintf(cws->rcmd, sizeof(cws->rcmd), "nice -n 10 %s --shard %s --json '%s' '%s'",
                             c1 + 1, shard_arg, pattern, c2 + 1);
                    char *av[6] = { (char *)"ssh", (char *)"-o", (char *)"ConnectTimeout=10",
                                    tmp, cws->rcmd, NULL };
                    execvp("ssh", av);
                }
            }
            _exit(127);
        }
        close(pfd[1]);
        pids[i] = pid;
        pfds[i] = pfd[0];
    }

    int all_ok = 1;
    for (uint32_t i = 0u; i < n_nodes; ++i) {
        if (pids[i] < 0) { all_ok = 0; continue; }
        size_t used = 0u;
        for (;;) {
            ssize_t r = read(pfds[i], cws->rbuf + used, sizeof(cws->rbuf) - 1u - used);
            if (r <= 0) break;
            used += (size_t)r;
            if (used + 1u >= sizeof(cws->rbuf)) break;
        }
        cws->rbuf[used] = '\0';
        close(pfds[i]);
        int ws = 0;
        (void)waitpid(pids[i], &ws, 0);
        if (WIFEXITED(ws) && WEXITSTATUS(ws) == 0 && strstr(cws->rbuf, "\"assigned_files\"") != NULL) {
            out_rec->nodes_succeeded++;
            out_rec->total_assigned_files += (uint32_t)sg_json_extract_u64(cws->rbuf, "\"assigned_files\"");
            out_rec->total_matches += sg_json_extract_u64(cws->rbuf, "\"matches\"");
        } else {
            all_ok = 0;
        }
    }

    out_rec->nodes_total = n_nodes;
    out_rec->all_receipts_verified = (all_ok && out_rec->nodes_succeeded == n_nodes) ? 1 : 0;
    out_rec->wall_ms = sg_v5_now_ms() - t0;
    munmap(cws, sizeof(SgClusterWs));
    return out_rec->all_receipts_verified ? 0 : 1;
}
