#ifndef TUNVLESS_DESYNC2_D2PROBE_H
#define TUNVLESS_DESYNC2_D2PROBE_H

#include <stddef.h>
#include <stdint.h>

#include "firc/strategy_ir.h"
#include "desync2/d2engine.h"
#include "desync2/d2io.h"
#include "desync2/d2pool.h"
#include "desync2/d2raw.h"
#include "desync/dsypolicy.h"

/*
 * PR-7 D2 active probe adapter (pol_engine_probe for D2).
 *
 * Executes one D2 candidate probe using the same PR-4/5 d2_attempt_t engine
 * attempt contract as live execution, on a separate fresh TCP connection
 * owned and closed by the probe (never the live flow socket, no user payload
 * or stream duplication, no retry on the same fd).  The caller supplies:
 *   - a connected, nonblocking probe TCP fd; this module owns it from entry
 *     and closes it exactly once on every outcome (win/loss/NA/local/
 *     cancel/timeout/error) through cfg->io->close;
 *   - the bounded synthetic control input (ClientHello/equivalent,
 *     1..D2PROBE_HELLO_MAX bytes, no PSK/early data; built by the caller with
 *     dsyl_tls_hello() into the existing learner hello buffer);
 *   - a bounded overall timeout in milliseconds;
 *   - short lock/unlock callbacks serializing the shared attempt pool, raw
 *     lease ledger and engine calls across threads, plus now/wait/stale
 *     callbacks.  wait(fd, events, ms) returns 1 ready, 0 timeout,
 *     -1 stop/shutdown and -2 stale (job or policy generation changed).
 *     No lock is held while waiting/polling.
 *
 * Ownership/cleanup invariants:
 *   - pool block: one d2_pool_alloc(sizeof(d2_attempt_t)) from the shared
 *     1 MiB runtime pool, released exactly once via d2_pool_release after
 *     d2_attempt_close (never on wait/stale paths without cleanup).
 *   - raw lease handoff: APPLIED takes an active raw lease token with
 *     d2_attempt_take_raw_lease() BEFORE d2_attempt_close(); the TCP fd is
 *     closed first and the token is released via d2_raw_lease_release()
 *     strictly AFTER that close, exactly once.
 *   - fd: engine closes the fd on abort/transport/cancel; owner closes the
 *     pristine/APPLIED fd via cfg->io->close.  No retry on the same fd ever.
 *   - Results: APPLIED + valid first bytes (dsyl_tls_verdict > 0, not alert
 *     0x15) -> POL_WIN "ok"; alert/bad/reset/silent/timeout after apply ->
 *     POL_TRANSPORT_FAIL; NOT_APPLICABLE pre-mutation -> POL_NOT_APPLICABLE
 *     (mutated=0); LOCAL_ERROR_CLEAN pre-mutation -> POL_LOCAL_ERROR
 *     mutated=0; LOCAL_ABORT -> POL_LOCAL_ERROR mutated=1; cancelled by
 *     stop/stale -> return 1 with *out zeroed (no verdict/stats).
 *
 * Return value: 0 = classified result in *out (including LOCAL_ERROR),
 * 1 = cancelled by stop/shutdown or stale generation (no verdict; *out
 * zeroed), -1 = invalid arguments/internal failure (*out LOCAL_ERROR when
 * out != NULL).
 */

#define D2PROBE_HELLO_MAX 4096u

struct d2probe_hooks {
    void *ud;
    void (*lock)(void *ud);
    void (*unlock)(void *ud);
    uint64_t (*now_ms)(void *ud);
    int (*wait)(void *ud, int fd, short events, int ms);
    int (*stale)(void *ud); /* optional, NULL = never stale */
};

struct d2probe_cfg {
    const d2_io_ops_t *io;              /* mandatory send/recv/close/shutdown/setsockopt */
    const d2_raw_ops_t *raw_ops;        /* NULL => d2_raw_ops_sys */
    d2_pool_t *pool;                    /* mandatory shared bounded attempt pool */
    d2_lease_ledger_t *raw_ledger;      /* shared raw lease/fd ledger (may be NULL) */
    d2_raw_rng_fn rng;                  /* NULL => engine OS RNG */
    void *rng_ud;
    const firc_d2_ir_t *ir;             /* borrowed immutable registry IR */
    int fd;                             /* connected probe TCP fd owned by probe */
    uint16_t dport;                     /* effective profile/flow destination port */
    uint32_t timeout_ms;                /* overall probe bound (engine + reply) */
    const struct d2probe_hooks *hooks;  /* mandatory */
};

int d2probe_execute(const struct d2probe_cfg *cfg, const uint8_t *hello, size_t hello_len,
                    struct pol_result *out);

#endif /* TUNVLESS_DESYNC2_D2PROBE_H */
