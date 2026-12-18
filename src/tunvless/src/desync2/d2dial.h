#ifndef TUNVLESS_DESYNC2_D2DIAL_H
#define TUNVLESS_DESYNC2_D2DIAL_H

#include <pthread.h>
#include <stdint.h>

#include "firc/strategy_ir.h"
#include "desync2/d2io.h"
#include "desync2/d2pool.h"
#include "dialer.h"

/*
 * Manual flow-only Desync2 dialer_ops adapter (PR-4/5 S5).
 *
 * One established TCP fd per flow is owned by a single d2_attempt_t; the
 * stack session stores only a small control header (fd/phase/pointers/flow
 * address).  No second connection, no spare, no fallback, no UDP/QUIC path.
 * The process first-flight pool (1 MiB) is caller-owned; the context lock
 * serializes its allocator across worker threads (no global allocator hooks).
 */
typedef struct d2dial_ctx {
    d2_pool_t *pool;
    const firc_d2_ir_t *ir;
    const d2_io_ops_t *io;         /* NULL -> d2_io_sys */
    int (*prepare_sock)(int fd);   /* existing mark/bind (tr_sock_prepare) */
    uint64_t (*now_ms)(void);      /* NULL -> CLOCK_MONOTONIC */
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
