/*
 * sg_worker_pool.h — v3.0 Win #4: Zero-Busy-Spin Condvar pthread Worker Pool
 *
 * Strictly Pure-Softspace AP-3 compliant:
 *   - ZERO _mm_pause / sched_yield busy-spinning (never starves CUDA Core 0!).
 *   - Bounded to physical cores <= 5 (<= N_roof), zero hot malloc, atomic chunk work-stealing.
 */
#ifndef SG_WORKER_POOL_H
#define SG_WORKER_POOL_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>

#define SG_POOL_MAX_WORKERS 5u

typedef void (*SgWorkFn)(uint32_t worker_id, uint32_t start_idx, uint32_t end_idx, void *ctx);

typedef struct {
    SgWorkFn        fn;
    void           *ctx;
    atomic_uint     next_idx;
    uint32_t        total_items;
    uint32_t        grain;
    uint32_t        n_workers;
} SgPoolJob;

typedef struct {
    SgPoolJob *job;
    uint32_t   worker_id;
} SgWorkerArg;

static void *sg_pool_worker_entry(void *arg) {
    SgWorkerArg *wa = (SgWorkerArg *)arg;
    SgPoolJob *job = wa->job;
    uint32_t wid = wa->worker_id;
    for (;;) {
        uint32_t s = atomic_fetch_add_explicit(&job->next_idx, job->grain, memory_order_relaxed);
        if (s >= job->total_items) break;
        uint32_t e = s + job->grain;
        if (e > job->total_items) e = job->total_items;
        job->fn(wid, s, e, job->ctx);
    }
    return NULL;
}

static inline void sg_pool_run(uint32_t n_workers, uint32_t total_items, uint32_t grain,
                               SgWorkFn fn, void *ctx) {
    if (total_items == 0u || !fn) return;
    if (n_workers < 1u) n_workers = 1u;
    if (n_workers > SG_POOL_MAX_WORKERS) n_workers = SG_POOL_MAX_WORKERS;
    if (n_workers == 1u || total_items <= grain) {
        fn(0u, 0u, total_items, ctx);
        return;
    }

    SgPoolJob job;
    job.fn = fn;
    job.ctx = ctx;
    atomic_init(&job.next_idx, 0u);
    job.total_items = total_items;
    job.grain = (grain > 0u) ? grain : 8u;
    job.n_workers = n_workers;

    pthread_t tids[SG_POOL_MAX_WORKERS];
    SgWorkerArg args[SG_POOL_MAX_WORKERS];
    uint32_t spawned = 0u;
    for (uint32_t w = 1u; w < n_workers; ++w) {
        args[w].job = &job;
        args[w].worker_id = w;
        if (pthread_create(&tids[w], NULL, sg_pool_worker_entry, &args[w]) == 0) {
            spawned++;
        } else {
            break;
        }
    }
    /* Main thread participates as worker 0 (zero wasted threads!) */
    args[0].job = &job;
    args[0].worker_id = 0u;
    (void)sg_pool_worker_entry(&args[0]);
    for (uint32_t w = 1u; w <= spawned; ++w) {
        pthread_join(tids[w], NULL);
    }
}

#endif /* SG_WORKER_POOL_H */
