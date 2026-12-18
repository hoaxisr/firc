#ifndef TUNVLESS_DESYNC2_D2DIAL_H
#define TUNVLESS_DESYNC2_D2DIAL_H

#include <pthread.h>
#include <stdint.h>

#include "firc/strategy_ir.h"
#include "desync2/d2io.h"
#include "desync2/d2pool.h"
#include "desync2/d2raw.h"
#include "dialer.h"

/*
 * Manual Desync2 dialer_ops adapter (PR-4 S5 flow + PR-5 S8 raw).
 *
 * One established TCP fd per flow is owned by a single d2_attempt_t; the
 * stack session stores only a small control header (fd/phase/pointers/flow
 * address + one compact raw lease handoff token).  No second connection, no
 * spare, no fallback, no UDP/QUIC path; a raw attempt's raw socket lives only
 * inside the engine attempt and is never exposed through dialer_ops.fd or the
 * epoll owner.  The process first-flight pool (1 MiB) is caller-owned; the
 * context lock serializes its allocator across worker threads (no global
 * allocator hooks).  The context owns the process raw lease/fd ledger
 * (initialized once in d2dial_ctx_init) shared by all attempts; raw_ops/rng
 * fields are optional test/production hooks (NULL raw_ops -> d2_raw_ops_sys,
 * NULL rng -> engine OS RNG).
 */
typedef struct d2dial_ctx {
    d2_pool_t *pool;
    const firc_d2_ir_t *ir;
    const d2_io_ops_t *io;         /* NULL -> d2_io_sys */
    int (*prepare_sock)(int fd);   /* existing mark/bind (tr_sock_prepare) */
    uint64_t (*now_ms)(void);      /* NULL -> CLOCK_MONOTONIC */
    const d2_raw_ops_t *raw_ops;   /* NULL -> d2_raw_ops_sys */
    d2_raw_rng_fn raw_rng;         /* NULL -> engine OS RNG */
    void *raw_rng_ud;
    d2_lease_ledger_t raw_ledger;  /* process raw lease/fd ledger */
    int lock_inited;
    pthread_mutex_t lock;
} d2dial_ctx_t;

/*
 * Initializes a dialer context.  pool and ir must stay alive for every session
 * lifetime; io NULL selects d2_io_sys; prepare_sock is required for connect
 * (NULL refuses connection setup rather than dialing unmarked).  Returns 0 on
 * success, -1 on invalid arguments/mutex initialization failure.
 */
int d2dial_ctx_init(d2dial_ctx_t *c, d2_pool_t *pool, const firc_d2_ir_t *ir,
                    const d2_io_ops_t *io, int (*prepare_sock)(int fd),
                    uint64_t (*now_ms)(void));
void d2dial_ctx_destroy(d2dial_ctx_t *c);

extern const struct dialer_ops desync_dialer2;

#endif /* TUNVLESS_DESYNC2_D2DIAL_H */
