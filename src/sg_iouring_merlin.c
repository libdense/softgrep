/*
 * sg_iouring_merlin.c — Raw Linux SYS_io_uring + Fixed-Buffer Merlin Tunnel
 * Zero external liburing dependency, zero fopen, zero hot heap allocations.
 */
#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "sg_iouring_merlin.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#if defined(__linux__) && defined(__x86_64__)
#include <linux/io_uring.h>
#include <sys/syscall.h>
#if defined(__NR_io_uring_setup) && defined(__NR_io_uring_enter) && defined(__NR_io_uring_register)
#define SG_HAS_LINUX_IOURING 1
#else
#define SG_HAS_LINUX_IOURING 0
#endif
#else
#define SG_HAS_LINUX_IOURING 0
#endif

#if SG_HAS_LINUX_IOURING
static inline int sg_sys_io_uring_setup(unsigned entries, struct io_uring_params *p) {
    return (int)syscall(__NR_io_uring_setup, entries, p);
}

static inline int sg_sys_io_uring_enter(int fd, unsigned to_submit, unsigned min_complete,
                                        unsigned flags) {
    return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

static inline int sg_sys_io_uring_register(int fd, unsigned opcode, const void *arg,
                                           unsigned nr_args) {
    return (int)syscall(__NR_io_uring_register, fd, opcode, arg, nr_args);
}
#endif

int sg_iou_init(SgIoUringMerlin *m) {
    if (!m) return -1;
    memset(m, 0, sizeof(*m));
    m->ring_fd = -1;

    /* Allocate 4 x 1 MiB page-aligned fixed buffers once at cold startup */
    for (uint32_t i = 0u; i < SG_IOU_FIXED_SLOTS; ++i) {
        void *p = mmap(NULL, SG_IOU_FIXED_CHUNK_B, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            sg_iou_destroy(m);
            return -2;
        }
        m->fixed_slab[i] = p;
        m->fixed_len[i] = SG_IOU_FIXED_CHUNK_B;
    }

#if SG_HAS_LINUX_IOURING
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    int rfd = sg_sys_io_uring_setup(SG_IOU_QD, &p);
    if (rfd < 0) {
        m->iouring_active = 0;
        return 0;
    }
    m->ring_fd = rfd;
    m->sq_entries = p.sq_entries;
    m->cq_entries = p.cq_entries;

    size_t sring_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cring_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        if (cring_sz > sring_sz) sring_sz = cring_sz;
        cring_sz = sring_sz;
    }
    void *sq_ptr = mmap(NULL, sring_sz, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQ_RING);
    if (sq_ptr == MAP_FAILED) {
        close(rfd);
        m->ring_fd = -1;
        return 0;
    }
    void *cq_ptr = sq_ptr;
    if (!(p.features & IORING_FEAT_SINGLE_MMAP)) {
        cq_ptr = mmap(NULL, cring_sz, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_CQ_RING);
        if (cq_ptr == MAP_FAILED) {
            munmap(sq_ptr, sring_sz);
            close(rfd);
            m->ring_fd = -1;
            return 0;
        }
    }
    size_t sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
    void *sqes = mmap(NULL, sqes_sz, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQES);
    if (sqes == MAP_FAILED) {
        if (cq_ptr != sq_ptr) munmap(cq_ptr, cring_sz);
        munmap(sq_ptr, sring_sz);
        close(rfd);
        m->ring_fd = -1;
        return 0;
    }

    m->sq_ring_ptr = sq_ptr;
    m->sq_ring_sz = sring_sz;
    m->cq_ring_ptr = cq_ptr;
    m->cq_ring_sz = cring_sz;
    m->sqes_ptr = sqes;
    m->sqes_sz = sqes_sz;

    uint8_t *sb = (uint8_t *)sq_ptr;
    uint8_t *cb = (uint8_t *)cq_ptr;
    m->sq_head      = (uint32_t *)(sb + p.sq_off.head);
    m->sq_tail      = (uint32_t *)(sb + p.sq_off.tail);
    m->sq_ring_mask = (uint32_t *)(sb + p.sq_off.ring_mask);
    m->sq_array     = (uint32_t *)(sb + p.sq_off.array);
    m->cq_head      = (uint32_t *)(cb + p.cq_off.head);
    m->cq_tail      = (uint32_t *)(cb + p.cq_off.tail);
    m->cq_ring_mask = (uint32_t *)(cb + p.cq_off.ring_mask);
    m->cqes_ptr     = (void *)(cb + p.cq_off.cqes);

    struct iovec iovs[SG_IOU_FIXED_SLOTS];
    for (uint32_t i = 0u; i < SG_IOU_FIXED_SLOTS; ++i) {
        iovs[i].iov_base = m->fixed_slab[i];
        iovs[i].iov_len  = m->fixed_len[i];
    }
    if (sg_sys_io_uring_register(rfd, IORING_REGISTER_BUFFERS, iovs, SG_IOU_FIXED_SLOTS) == 0) {
        m->fixed_bufs_registered = 1;
    }
    m->iouring_active = 1;
#endif
    return 0;
}

void sg_iou_destroy(SgIoUringMerlin *m) {
    if (!m) return;
#if SG_HAS_LINUX_IOURING
    if (m->ring_fd >= 0) {
        if (m->fixed_bufs_registered) {
            (void)sg_sys_io_uring_register(m->ring_fd, IORING_UNREGISTER_BUFFERS, NULL, 0u);
        }
        if (m->sqes_ptr && m->sqes_sz) munmap(m->sqes_ptr, m->sqes_sz);
        if (m->cq_ring_ptr && m->cq_ring_ptr != m->sq_ring_ptr && m->cq_ring_sz) {
            munmap(m->cq_ring_ptr, m->cq_ring_sz);
        }
        if (m->sq_ring_ptr && m->sq_ring_sz) munmap(m->sq_ring_ptr, m->sq_ring_sz);
        close(m->ring_fd);
    }
#endif
    for (uint32_t i = 0u; i < SG_IOU_FIXED_SLOTS; ++i) {
        if (m->fixed_slab[i] && m->fixed_len[i]) {
            munmap(m->fixed_slab[i], m->fixed_len[i]);
            m->fixed_slab[i] = NULL;
        }
    }
    memset(m, 0, sizeof(*m));
    m->ring_fd = -1;
}

int sg_iou_read_batch4(SgIoUringMerlin *m, const int fds[4], const uint64_t offsets[4],
                       const size_t lens[4], uint32_t count, ssize_t out_nread[4]) {
    if (!m || count == 0u || count > SG_IOU_FIXED_SLOTS) return -1;
    for (uint32_t i = 0u; i < count; ++i) out_nread[i] = -1;

#if SG_HAS_LINUX_IOURING
    if (m->iouring_active && m->ring_fd >= 0) {
        struct io_uring_sqe *sqes = (struct io_uring_sqe *)m->sqes_ptr;
        uint32_t sq_mask = *m->sq_ring_mask;
        uint32_t tail = *m->sq_tail;
        for (uint32_t i = 0u; i < count; ++i) {
            size_t rlen = lens[i];
            if (rlen > m->fixed_len[i]) rlen = m->fixed_len[i];
            uint32_t idx = tail & sq_mask;
            struct io_uring_sqe *sqe = &sqes[idx];
            memset(sqe, 0, sizeof(*sqe));
            sqe->opcode    = m->fixed_bufs_registered ? IORING_OP_READ_FIXED : IORING_OP_READ;
            sqe->fd        = fds[i];
            sqe->off       = offsets[i];
            sqe->addr      = (uint64_t)(uintptr_t)m->fixed_slab[i];
            sqe->len       = (uint32_t)rlen;
            sqe->buf_index = (uint16_t)i;
            sqe->user_data = (uint64_t)i;
            m->sq_array[idx] = idx;
            tail++;
        }
        atomic_thread_fence(memory_order_release);
        *m->sq_tail = tail;

        int ret;
        do {
            ret = sg_sys_io_uring_enter(m->ring_fd, count, count, IORING_ENTER_GETEVENTS);
        } while (ret < 0 && errno == EINTR);
        if (ret < 0) return -1;

        struct io_uring_cqe *cqes = (struct io_uring_cqe *)m->cqes_ptr;
        uint32_t cq_mask = *m->cq_ring_mask;
        uint32_t head = *m->cq_head;
        uint32_t done = 0u;
        while (done < count) {
            atomic_thread_fence(memory_order_acquire);
            if (head == *m->cq_tail) {
                (void)sg_sys_io_uring_enter(m->ring_fd, 0u, count - done, IORING_ENTER_GETEVENTS);
                continue;
            }
            struct io_uring_cqe *cqe = &cqes[head & cq_mask];
            uint32_t slot = (uint32_t)cqe->user_data;
            if (slot < count) {
                out_nread[slot] = (ssize_t)cqe->res;
                if (cqe->res > 0) {
                    m->total_bytes_read += (uint64_t)cqe->res;
                    if (m->fixed_bufs_registered) m->fixed_buf_hits++;
                }
            }
            head++;
            done++;
        }
        atomic_thread_fence(memory_order_release);
        *m->cq_head = head;
        m->total_reads += count;
        if (count > 1u) m->syscalls_saved += (uint64_t)(count - 1u);
        return 0;
    }
#endif

    for (uint32_t i = 0u; i < count; ++i) {
        size_t rlen = lens[i];
        if (rlen > m->fixed_len[i]) rlen = m->fixed_len[i];
        ssize_t nr = pread(fds[i], m->fixed_slab[i], rlen, (off_t)offsets[i]);
        out_nread[i] = nr;
        if (nr > 0) m->total_bytes_read += (uint64_t)nr;
        m->total_reads++;
    }
    return 0;
}

/* v3.0 Win #4: Linked IOSQE_IO_LINK (READ_FIXED -> CLOSE) batch in ONE io_uring_enter! */
int sg_iou_read_and_close_linked4(SgIoUringMerlin *m, const int fds[4],
                                  const size_t lens[4], uint32_t count,
                                  ssize_t out_nread[4]) {
    if (!m || count == 0u || count > SG_IOU_FIXED_SLOTS) return -1;
    for (uint32_t i = 0u; i < count; ++i) out_nread[i] = -1;

#if SG_HAS_LINUX_IOURING
    if (m->iouring_active && m->ring_fd >= 0) {
        struct io_uring_sqe *sqes = (struct io_uring_sqe *)m->sqes_ptr;
        uint32_t sq_mask = *m->sq_ring_mask;
        uint32_t tail = *m->sq_tail;
        uint32_t total_ops = count * 2u; /* Each file = READ_FIXED (linked) -> CLOSE */
        for (uint32_t i = 0u; i < count; ++i) {
            size_t rlen = lens[i];
            if (rlen > m->fixed_len[i]) rlen = m->fixed_len[i];
            /* SQE 0: IORING_OP_READ_FIXED with IOSQE_IO_LINK */
            uint32_t idx0 = tail & sq_mask;
            struct io_uring_sqe *sqe0 = &sqes[idx0];
            memset(sqe0, 0, sizeof(*sqe0));
            sqe0->opcode    = m->fixed_bufs_registered ? IORING_OP_READ_FIXED : IORING_OP_READ;
            sqe0->flags     = IOSQE_IO_LINK;
            sqe0->fd        = fds[i];
            sqe0->off       = 0ULL;
            sqe0->addr      = (uint64_t)(uintptr_t)m->fixed_slab[i];
            sqe0->len       = (uint32_t)rlen;
            sqe0->buf_index = (uint16_t)i;
            sqe0->user_data = (uint64_t)(i * 2u);
            m->sq_array[idx0] = idx0;
            tail++;

            /* SQE 1: IORING_OP_CLOSE linked immediately after READ completes */
            uint32_t idx1 = tail & sq_mask;
            struct io_uring_sqe *sqe1 = &sqes[idx1];
            memset(sqe1, 0, sizeof(*sqe1));
            sqe1->opcode    = IORING_OP_CLOSE;
            sqe1->fd        = fds[i];
            sqe1->user_data = (uint64_t)(i * 2u + 1u);
            m->sq_array[idx1] = idx1;
            tail++;
        }
        atomic_thread_fence(memory_order_release);
        *m->sq_tail = tail;

        int ret;
        do {
            ret = sg_sys_io_uring_enter(m->ring_fd, total_ops, total_ops, IORING_ENTER_GETEVENTS);
        } while (ret < 0 && errno == EINTR);
        if (ret < 0) {
            for (uint32_t i = 0u; i < count; ++i) close(fds[i]);
            return -1;
        }

        struct io_uring_cqe *cqes = (struct io_uring_cqe *)m->cqes_ptr;
        uint32_t cq_mask = *m->cq_ring_mask;
        uint32_t head = *m->cq_head;
        uint32_t done = 0u;
        while (done < total_ops) {
            atomic_thread_fence(memory_order_acquire);
            if (head == *m->cq_tail) {
                (void)sg_sys_io_uring_enter(m->ring_fd, 0u, total_ops - done, IORING_ENTER_GETEVENTS);
                continue;
            }
            struct io_uring_cqe *cqe = &cqes[head & cq_mask];
            uint32_t tag = (uint32_t)cqe->user_data;
            if ((tag & 1u) == 0u) {
                uint32_t slot = tag >> 1u;
                if (slot < count) {
                    out_nread[slot] = (ssize_t)cqe->res;
                    if (cqe->res > 0) {
                        m->total_bytes_read += (uint64_t)cqe->res;
                        if (m->fixed_bufs_registered) m->fixed_buf_hits++;
                    }
                }
            }
            head++;
            done++;
        }
        atomic_thread_fence(memory_order_release);
        *m->cq_head = head;
        m->total_reads += count;
        /* Saved (2*count - 1) syscalls vs separate pread() + close()! */
        m->syscalls_saved += (uint64_t)(total_ops - 1u);
        return 0;
    }
#endif
    for (uint32_t i = 0u; i < count; ++i) {
        size_t rlen = lens[i];
        if (rlen > m->fixed_len[i]) rlen = m->fixed_len[i];
        ssize_t nr = pread(fds[i], m->fixed_slab[i], rlen, 0);
        close(fds[i]);
        out_nread[i] = nr;
        if (nr > 0) m->total_bytes_read += (uint64_t)nr;
        m->total_reads++;
    }
    return 0;
}

ssize_t sg_iou_read_slot(SgIoUringMerlin *m, int fd, uint32_t slot_idx,
                         uint64_t offset, size_t len) {
    if (!m || slot_idx >= SG_IOU_FIXED_SLOTS) return -1;
    int fds[4] = { fd, -1, -1, -1 };
    uint64_t offs[4] = { offset, 0ULL, 0ULL, 0ULL };
    size_t lens[4] = { len, 0u, 0u, 0u };
    ssize_t nread[4] = { -1, -1, -1, -1 };
    if (slot_idx == 0u) {
        if (sg_iou_read_batch4(m, fds, offs, lens, 1u, nread) == 0) return nread[0];
        return -1;
    }
    if (len > m->fixed_len[slot_idx]) len = m->fixed_len[slot_idx];
    ssize_t nr = pread(fd, m->fixed_slab[slot_idx], len, (off_t)offset);
    if (nr > 0) m->total_bytes_read += (uint64_t)nr;
    m->total_reads++;
    return nr;
}

static uint64_t sg_parse_proc_u64_key(const char *buf, size_t len, const char *key) {
    size_t klen = strlen(key);
    for (size_t i = 0u; i + klen < len; ++i) {
        if ((i == 0u || buf[i - 1u] == '\n') && memcmp(buf + i, key, klen) == 0) {
            size_t p = i + klen;
            while (p < len && (buf[p] == ' ' || buf[p] == '\t')) p++;
            uint64_t val = 0ULL;
            while (p < len && buf[p] >= '0' && buf[p] <= '9') {
                val = val * 10ULL + (uint64_t)(buf[p] - '0');
                p++;
            }
            return val;
        }
    }
    return 0ULL;
}

void sg_read_proc_mem_and_io(uint64_t *out_rss_kb, uint64_t *out_swap_kb,
                             uint64_t *out_write_bytes) {
    if (out_rss_kb) *out_rss_kb = 0ULL;
    if (out_swap_kb) *out_swap_kb = 0ULL;
    if (out_write_bytes) *out_write_bytes = 0ULL;

    char *tmp = (char *)mmap(NULL, 4096u, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmp == MAP_FAILED) return;
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, tmp, 4095u);
        close(fd);
        if (n > 0) {
            tmp[n] = '\0';
            if (out_rss_kb) *out_rss_kb = sg_parse_proc_u64_key(tmp, (size_t)n, "VmRSS:");
            if (out_swap_kb) *out_swap_kb = sg_parse_proc_u64_key(tmp, (size_t)n, "VmSwap:");
        }
    }
    fd = open("/proc/self/io", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, tmp, 4095u);
        close(fd);
        if (n > 0) {
            tmp[n] = '\0';
            if (out_write_bytes) *out_write_bytes = sg_parse_proc_u64_key(tmp, (size_t)n, "write_bytes:");
        }
    }
    munmap(tmp, 4096u);
}
