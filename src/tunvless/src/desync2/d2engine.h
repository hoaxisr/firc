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
#include "desync2/d2raw.h"

/*
 * Single-attempt flow + IPv4 raw engine (PR-4/5 S4 + PR-5 S8).
 *
 * Contract:
 *  - One attempt owns exactly one nonblocking TCP fd from open until a
 *    terminal result is delivered.  The owner supplies absolute monotonic
 *    milliseconds; the engine never sleeps, never calls the clock, never
 *    spawns threads and never touches another fd.  A raw socket opened for a
 *    raw attempt lives only inside the attempt/repair handle (never exposed
 *    via d2_attempt_fd or dialer_ops.fd and never returned to the epoll
 *    owner).
 *  - d2_attempt_open requires a non-NULL io table providing send, recv,
 *    close, shutdown and setsockopt (all mandatory); a missing op returns
 *    D2_ERR_INVAL before any fd/attempt state change.  `shutdown` backs
 *    finish; `setsockopt` backs the post-commit SO_LINGER{1,0} abortive RST
 *    close of the flow path and never degrades to normal close.  read/
 *    getsockopt are not used by the flow engine.
 *  - open -> collecting -> planning -> ready_to_commit -> committed -> relay.
 *    Pre-commit terminal errors are clean (not_applicable / local_error_clean):
 *    the fd is returned pristine and an owned buffer contains every accepted
 *    byte in original order (never a rewritten tlsrec copy or raw frame).
 *    Commit is the first irreversible action: the first send syscall attempt
 *    of the flow plan, or raw fixation (successful d2_repair_prepare, whose
 *    TCP_REPAIR ON is the commit boundary).  Once no clean rollback remains
 *    errors are local_abort or transport_failure, the TCP fd is abortively
 *    closed (SO_LINGER {1,0} + close) and no original/suffix bytes are resent.
 *  - Flow planning (PR-4) is unchanged; the flow planner is mixed-aware:
 *    whole-IR raw bits do not reject a selected flow-only profile.  Raw
 *    planning (PR-5 S8), all before any socket mutation:
 *      * whole-IR raw requirement + IPv6 flow => clean NOT_APPLICABLE before
 *        attrs/peer/plan/socket (d2_raw_strategy_passthrough_ipv6);
 *      * if whole-IR requirements contain raw bits, d2_raw_ir_check(ir) must
 *        be OK (NON_CONSUMING / UNSUPPORTED / INVAL / other => clean
 *        LOCAL_ERROR_CLEAN before attrs; startup rejects the same IRs);
 *      * the selected profile (d2_select_profile) is classified explicitly
 *        (never inferred from d2_raw_plan_build's NOT_APPLICABLE status):
 *        flow-only stages => flow planner; raw stages => raw path; same-
 *        profile flow+raw or unknown => clean LOCAL_ERROR_CLEAN; no matching
 *        profile => clean NOT_APPLICABLE;
 *      * raw path: d2_raw_attrs_read (read-only inherited attrs) -> failure
 *        clean LOCAL_ERROR_CLEAN; d2_raw_plan_build with attrs.pmtu/ts_ok ->
 *        NOT_APPLICABLE / NO_TS (timestamps required but not negotiated)
 *        clean NOT_APPLICABLE, UNSUPPORTED/TOO_LARGE/INVAL/NON_CONSUMING
 *        clean LOCAL_ERROR_CLEAN; d2_raw_peer_check -> DATA/EOF clean
 *        NOT_APPLICABLE (server already spoke before commit), ERR/INVAL
 *        clean LOCAL_ERROR_CLEAN; then grow the flight buffer to 64 KiB.
 *        Plan/data allocation failures wait (bounded admission deadline) and
 *        retry from scratch; expiry is clean LOCAL_ERROR_CLEAN.  No raw
 *        socket, lease or repair state exists until commit.
 *  - Raw commit: in READY_TO_COMMIT the lazy raw socket is opened through
 *    d2_raw_sock_open (fd quota; failure closes nothing and returns clean
 *    LOCAL_ERROR_CLEAN) and attached to a fresh repair state, then
 *    d2_repair_prepare(prefix = raw_plan.consumed) runs.  The phase becomes
 *    COMMITTED only when no clean rollback remains:
 *      * ERR_LIMIT / ERR_ATTR / ERR_REPAIR_ON with repair phase IDLE
 *        (confirmed SO_SNDBUF restore or unchanged): close the raw socket via
 *        the abort wrapper (which never touches the TCP fd in IDLE) and
 *        return clean LOCAL_ERROR_CLEAN with pristine fd/original bytes;
 *      * SNDBUF_UNCONFIRMED (pre-commit restore unconfirmed, lease held) or
 *        committed errors (SNAPSHOT): phase -> COMMITTED and the abort
 *        wrapper closes raw + abortively closes TCP + releases the lease
 *        exactly once; result LOCAL_ABORT (never clean/passthrough).
 *    On prepare OK: phase -> COMMITTED, d2_repair_queue (single full write of
 *    the original consumed prefix), d2_repair_exit (strictly
 *    TCP_REPAIR_OFF_NO_WP; failures already aborted by the helpers map to
 *    LOCAL_ABORT), tuple from attrs + repair snd_nxt/rcv_nxt, and
 *    d2_raw_sender_init with absolute deadline now + D2_RAW_ATTEMPT_DEADLINE_MS.
 *  - Raw send/apply: one step performs at most one d2_raw_send_step pass
 *    (<= D2_QUANTUM_FRAMES) or one suffix write pass (<= D2_QUANTUM_BYTES);
 *    no loop/spin.  MORE => due next_ms 0; WAIT => positive delay/backoff/
 *    deadline from d2_raw_sender_next_ms; DEADLINE/LOCAL_ERROR/INVAL =>
 *    LOCAL_ABORT; TRANSPORT_ERROR => TRANSPORT_FAILURE; all failures after
 *    commit use the abort wrapper (raw closed, TCP RST closed, lease released
 *    once, no original/suffix resend).  After all frames are sent the raw
 *    socket is closed (fd token released) BEFORE the normal nonblocking suffix
 *    write (buf[consumed..accepted_len]) with partial/EAGAIN/EINTR handling
 *    (EAGAIN -> due next_ms 0; bytes already written are never resent).
 *    After the suffix and optional deferred shutdown, SO_SNDBUF is restored
 *    via d2_repair_restore_sendbuf: confirmed => lease already released;
 *    unconfirmed => the still-active lease token moves to the attempt
 *    (d2_attempt_raw_lease_active/take) for owner handoff and is released by
 *    the owner exactly once AFTER closing the TCP fd.  Plan/data blocks are
 *    released on APPLIED; phase becomes RELAY, fd_active=false, TCP fd stays
 *    open and belongs to the owner.
 *  - Lease handoff contract: d2_attempt_raw_lease_active(att) is true after
 *    APPLIED iff the raw lease was not confirmed restored; the owner MUST
 *    call d2_attempt_take_raw_lease(att, &token) before d2_attempt_close().
 *    d2_attempt_close() on APPLIED with an untaken active lease returns
 *    D2_ERR_STATE and frees nothing (no silent ledger token leak).  The owner
 *    releases the token via d2_raw_lease_release() after closing the TCP fd.
 *  - finish: while raw committed it sets fin_pending and defers SHUT_WR until
 *    APPLIED (after frames + suffix); before commit it returns clean
 *    NOT_APPLICABLE with original accepted bytes and opens no raw socket.
 *    cancel/close of a committed raw attempt uses the abort wrapper (raw
 *    close, RST TCP, lease release) and returns CANCELLED; pre-commit cancel
 *    only closes the TCP fd.  All paths are idempotent and release each
 *    resource exactly once.
 *  - Attempt storage: raw plan uses the 16 KiB plan_q block (<= D2_PLAN_MAX);
 *    frame scratch (D2_RAW_FRAME_MAX = 1192 bytes) lives inside the pool-
 *    allocated attempt struct, never on the stack; no VLA/alloca.
 *  - Relay: after APPLIED, relay_send/relay_recv are direct nonblocking calls
 *    with no D2 copy, allocation, timer or pool accounting.
 *  - Due/delay semantics: next_ms=0 when waiting for socket writability or a
 *    ready-now raw pass (EPOLLOUT wake; raw fd is never added to epoll), a
 *    positive millisecond timer for collection/admission/delay/raw WAIT, and
 *    -2 when the attempt is terminal or has no timer (open/relay).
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
    bool ipv6; /* flow family; raw requires IPv4, raw-required on IPv6 => passthrough */
    /* PR-5 S8 raw hooks (all optional; production defaults are safe):
     * raw_ops NULL -> &d2_raw_ops_sys (non-Linux ENOSYS stub);
     * raw_ledger NULL -> per-attempt local ledger owned by the attempt (the
     *   d2dial context always passes its shared process ledger);
     * rng NULL -> OS RNG (os_rand_seed/getrandom wrapper) for MD5 decoy bytes. */
    const d2_raw_ops_t *raw_ops;
    d2_lease_ledger_t *raw_ledger;
    d2_raw_rng_fn rng;
    void *rng_ud;
} d2_attempt_cfg_t;

enum d2_engine_path {
    D2_PATH_NONE = 0,
    D2_PATH_FLOW = 1,
    D2_PATH_RAW = 2
};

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
    /* PR-5 S8 raw attempt state (only touched when the raw path is selected). */
    const d2_raw_ops_t *raw_ops;
    d2_lease_ledger_t *raw_ledger;
    d2_lease_ledger_t local_raw_ledger;
    d2_raw_rng_fn rng;
    void *rng_ud;
    uint8_t path;            /* enum d2_engine_path, decided once at planning */
    uint8_t raw_stage;       /* 0 none, 1 raw frames, 2 suffix */
    bool raw_lease_held;     /* APPLIED lease token held until owner takes it */
    d2_raw_plan_t *raw_plan;
    d2_raw_attrs_t raw_attrs;
    d2_raw_sock_t raw_sock;
    d2_repair_t repair;
    d2_raw_sender_t raw_sender;
    d2_raw_tuple_t raw_tuple;
    d2_raw_lease_t raw_lease_token;
    uint8_t raw_frame[D2_RAW_FRAME_MAX]; /* frame scratch, never on stack */
} d2_attempt_t;

int d2_attempt_open(d2_attempt_t *att, const d2_attempt_cfg_t *cfg);

/* Accept/queue bytes.  n==0 in OPEN is the server-first clean passthrough signal. */
enum d2_send_result d2_attempt_send(d2_attempt_t *att, const uint8_t *data, size_t n,
                                    uint64_t now_ms);

/* Advance deadlines, planning retries and at most one quantum of socket/raw work. */
int d2_attempt_step(d2_attempt_t *att, uint64_t now_ms);

/*
 * Advance one step and compute the next timer:
 *   next_ms > 0 : wake after that many milliseconds (collection/admission/delay/raw wait)
 *   next_ms == 0: wait for TCP socket writability or a ready-now raw pass (EPOLLOUT)
 *   next_ms == -2: nothing will wait (terminal, open, relay)
 */
int d2_attempt_due(d2_attempt_t *att, uint64_t now_ms, int *next_ms);

/*
 * Half-close.  Pre-commit: does not start the strategy (and opens no raw
 * socket); returns clean not_applicable with accepted bytes so the owner can
 * passthrough and FIN.  Post-commit: defers shutdown(SHUT_WR) until applied
 * (after raw frames + suffix and before result APPLIED).  After APPLIED it
 * performs shutdown(SHUT_WR) directly.
 */
int d2_attempt_finish(d2_attempt_t *att, uint64_t now_ms);

/* Owner cancellation: closes fd (abortively after commit/raw via RST+lease
 * release), frees all resources; result CANCELLED. */
int d2_attempt_cancel(d2_attempt_t *att, uint64_t now_ms);

/* Idempotent cleanup.  Never closes a fd already returned to the owner.
 * Returns D2_ERR_STATE without freeing when result is APPLIED and the active
 * raw lease token has not been taken yet (owner must take it first). */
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

/*
 * Raw lease handoff after APPLIED (see contract above).  active() is true iff
 * the attempt still holds a lease token that was not confirmed restored by
 * SO_SNDBUF restore.  take() moves the token to the caller and clears the
 * attempt's hold; returns false (and zeroes out) when no token is held.
 */
bool d2_attempt_raw_lease_active(const d2_attempt_t *att);
bool d2_attempt_take_raw_lease(d2_attempt_t *att, d2_raw_lease_t *out);

/* Direct relay operations after APPLIED; raw ssize_t / -1 with errno. */
ssize_t d2_attempt_relay_send(d2_attempt_t *att, const void *data, size_t len);
ssize_t d2_attempt_relay_recv(d2_attempt_t *att, void *buf, size_t cap);

#endif /* TUNVLESS_DESYNC2_D2ENGINE_H */
