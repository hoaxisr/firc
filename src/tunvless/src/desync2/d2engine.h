#ifndef TUNVLESS_DESYNC2_D2ENGINE_H
#define TUNVLESS_DESYNC2_D2ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "firc/strategy_ir.h"
#include "desync2/d2.h"
#include "desync2/d2flight.h"
#include "desync2/d2io.h"
#include "desync2/d2pool.h"

/*
 * Single-attempt flow-only engine (PR-4/5 S4).
 *
 * Contract:
 *  - One attempt owns exactly one nonblocking TCP fd from open until a
 *    terminal result is delivered.  The owner supplies absolute monotonic
 *    milliseconds; the engine never sleeps, never calls the clock, never
 *    spawns threads and never touches another fd.
 *  - d2_attempt_open requires a non-NULL io table providing send, recv,
 *    close, shutdown and setsockopt (all mandatory); a missing op returns
 *    D2_ERR_INVAL before any fd/attempt state change.  `shutdown` backs
 *    finish; `setsockopt` backs the post-commit SO_LINGER{1,0} abortive RST
 *    close and never degrades to normal close.  read/getsockopt are not used
 *    by the flow engine.
 *  - open -> collecting -> planning -> ready_to_commit -> committed -> relay.
 *    Pre-commit terminal errors are clean (not_applicable / local_error_clean):
 *    the fd is returned pristine and an owned buffer contains every accepted
 *    byte in original order (never a rewritten tlsrec copy).  Commit is the
 *    first send syscall attempt of the flow plan; after commit errors are
 *    local_abort or transport_failure, the fd is abortively closed
 *    (SO_LINGER {1,0} + close) and no original/suffix bytes are resent.
 *  - After the plan and all accepted after-flight bytes are handed to the
 *    kernel, the plan and data buffers are released, phase becomes relay and
 *    result APPLIED is set.  The fd stays open and belongs to the owner;
 *    relay_send/relay_recv are direct nonblocking calls with no D2 copy,
 *    allocation, timer or pool accounting.
 *  - All flow resources are charged to explicit pool quotas (64 KiB stream
 *    data, 16 KiB plan) and released exactly once on every terminal path;
 *    the clean-result owned buffer is held until owned_bytes_release/close.
 *  - Due/delay semantics: delay_ms is attached to plan steps as an absolute
 *    deadline measured from completion of the previous step; due returns
 *    next_ms=0 when waiting for socket writability (EPOLLOUT), a positive
 *    millisecond timer for collection/admission/delay, and -2 when the
 *    attempt is terminal or has no timer (open/relay).  One step call performs
 *    at most one D2_QUANTUM_BYTES pass; a failed EAGAIN send is not retried in
 *    a loop.
 *  - PR-4 is flow-only: raw-requirement strategies never execute here; the
 *    flow plan builder rejects them and the engine turns that into a clean
 *    pre-commit result with fd and accepted bytes returned.
 */

#define D2_ATTEMPT_MAGIC 0x44324154u /* "D2AT" */
#define D2_ATTEMPT_EINTR_RETRIES 16u

enum d2_send_result {
    D2_SEND_OK = 0,    /* all n bytes accepted (or queued) by the attempt */
    D2_SEND_AGAIN = 1, /* no bytes accepted; caller may retry later */
    D2_SEND_FATAL = 2, /* attempt terminated; inspect result */
    D2_SEND_INVAL = 3  /* invalid argument or illegal state (no change) */
};

typedef struct d2_attempt_cfg {
    int fd;
    const d2_io_ops_t *io;
    d2_pool_t *pool;
    const firc_d2_ir_t *ir;
    uint16_t dport;
    bool ipv6; /* flow family; PR-4 flow execution is identical for v4/v6 */
} d2_attempt_cfg_t;

typedef struct d2_attempt {
    uint32_t magic;
    int fd;
    const d2_io_ops_t *io;
    d2_pool_t *pool;
    const firc_d2_ir_t *ir;
    uint16_t dport;
    bool ipv6;
    enum d2_phase phase;
    enum d2_attempt_result result;
    bool result_delivered;
    bool closed;
    bool fd_active;          /* engine currently owns fd */
    bool committed;          /* commit boundary crossed */
    bool plan_wait;          /* planning waiting for pool/plan resources */
    bool delay_armed;
    bool owned_data_pending; /* clean result holds data buffer */
    bool fin_pending;
    bool fin_done;
    uint64_t first_ms;
    uint64_t collect_deadline_ms;
    uint64_t admit_deadline_ms;
    uint64_t retry_at_ms;
    uint64_t delay_until_ms;
    d2_quota_t data_q;
    d2_quota_t plan_q;
    uint8_t *buf;
    size_t buf_cap;
    size_t accepted_len;
    d2_flight_collector_t col;
    d2_flight_view_t flight_view;
    d2_flow_plan_t *plan;
    uint32_t step_idx;
    uint32_t step_lit_off;
    uint32_t step_input_off;
    uint32_t suffix_sent;
    bool data_started;
} d2_attempt_t;

int d2_attempt_open(d2_attempt_t *att, const d2_attempt_cfg_t *cfg);

/* Accept/queue bytes.  n==0 in OPEN is the server-first clean passthrough signal. */
enum d2_send_result d2_attempt_send(d2_attempt_t *att, const uint8_t *data, size_t n,
                                    uint64_t now_ms);

/* Advance deadlines, planning retries and at most one quantum of socket writes. */
int d2_attempt_step(d2_attempt_t *att, uint64_t now_ms);

/*
 * Advance one step and compute the next timer:
 *   next_ms > 0 : wake after that many milliseconds (collection/admission/delay)
 *   next_ms == 0: wait for socket writability (EPOLLOUT)
 *   next_ms == -2: nothing will wait (terminal, open, relay)
 */
int d2_attempt_due(d2_attempt_t *att, uint64_t now_ms, int *next_ms);

/*
 * Half-close.  Pre-commit: does not start the strategy; returns clean
 * not_applicable with accepted bytes so the owner can passthrough and FIN.
 * Post-commit: defers shutdown(SHUT_WR) until applied (before result APPLIED),
 * never before all accepted bytes are handed to the kernel.  After APPLIED it
 * performs shutdown(SHUT_WR) directly.
 */
int d2_attempt_finish(d2_attempt_t *att, uint64_t now_ms);

/* Owner cancellation: closes fd (abortively after commit), frees all resources. */
int d2_attempt_cancel(d2_attempt_t *att, uint64_t now_ms);

/* Idempotent cleanup.  Never closes a fd already returned to the owner. */
int d2_attempt_close(d2_attempt_t *att, uint64_t now_ms);

/* One-shot terminal result delivery (second call returns D2_ERR_NOENT). */
int d2_attempt_result(d2_attempt_t *att, enum d2_attempt_result *out);
enum d2_attempt_result d2_attempt_peek_result(const d2_attempt_t *att);
const char *d2_attempt_result_name(enum d2_attempt_result r);
enum d2_phase d2_attempt_phase(const d2_attempt_t *att);
int d2_attempt_fd(const d2_attempt_t *att);

/* State-transition table accessors (exposed for exhaustive unit tests). */
bool d2_attempt_transition_allowed(enum d2_phase from, enum d2_phase to);
bool d2_attempt_result_allowed(enum d2_phase phase, enum d2_attempt_result result);

/* Owned bytes returned by a clean pre-commit result. */
const uint8_t *d2_attempt_owned_bytes(const d2_attempt_t *att, size_t *len);
bool d2_attempt_owned_bytes_release(d2_attempt_t *att);

/* Direct relay operations after APPLIED; raw ssize_t / -1 with errno. */
ssize_t d2_attempt_relay_send(d2_attempt_t *att, const void *data, size_t len);
ssize_t d2_attempt_relay_recv(d2_attempt_t *att, void *buf, size_t cap);

#endif /* TUNVLESS_DESYNC2_D2ENGINE_H */
