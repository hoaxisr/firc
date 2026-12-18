#ifndef FIRC_TUNADMIT_H
#define FIRC_TUNADMIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "firc/err.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"
#include "firc/tunsnap.h"

/*
 * Pure supervisor B-4 admission ledger, single-flight D2 decode gate,
 * temporary launch budget, restart pre-check and immutable last-good manager.
 *
 * This module owns no processes, threads, sockets, TUN devices, timers or
 * event loop.  The supervisor's loop thread calls these functions and drives
 * all timing explicitly with now_ms / wait_ms values; the small internal mutex
 * only makes each ledger operation atomic and is held briefly (no callbacks,
 * no blocking waits, no I/O).  Fake process tables/spawn/waitpid/ready events
 * exercise the full lifecycle in tests; the next integration stage wires the
 * real tunsup/tunrun spawn/reap/ready events and tunsnap FD export.
 *
 * One ledger per supervisor process:
 *   - FIRC_ADMIT_REGISTRY_BUDGET (4 MiB) bounds the sum of resident PR-1
 *     snapshot reservations of all live/launched-not-confirmed-reaped child
 *     launches.  Each launch reservation is
 *     firc_snapshot_reserve_t.resident_bytes from the PR-1 estimate on the
 *     exact snapshot handle bytes (the full registry: D1 descriptors/strings/
 *     containers + D2 IR/canonical/metadata/assets).  The D2 part is separately
 *     bounded by FIRC_ADMIT_D2_SET_MAX (512 KiB); the per-strategy 64 KiB
 *     DOC_LIMIT comes from PR-1 estimate/decode and is mapped through
 *     firc_admit_refusal_from_strategy_error().  D1-only and D1+D2 snapshots
 *     therefore consume their actual conservative estimate, not a fixed
 *     512 KiB per tunnel.  Existing legacy D1 children that pass no snapshot
 *     FD/reservation do not acquire a launch reservation.
 *   - A reservation is acquired atomically (in launch_acquire) before spawn,
 *     is recorded with pid=0 until launch_spawned() records the real pid,
 *     stays held across ready() and the whole child lifetime, is released
 *     immediately on launch_spawn_failed() (no PID exists), and otherwise is
 *     released only by launch_confirm_reap() after confirmed waitpid/reap.
 *     terminate()/reaping()/timeout/control loss/stale ready never release.
 *     The reservation is not reduced at ready and is never shared by old and
 *     new launches; each launch gets a fresh globally unique uid and
 *     monotonic generation.
 *   - Snapshot handle refs are retained from the tunsnap cache per launch and
 *     per last-good slot; identical content dedupes by content key.  On ready
 *     the launch's handle becomes the tunnel's last-good snapshot (new ref
 *     retained, previous last-good ref released).  Old handles are freed
 *     deterministically when their refcount reaches zero, which for a still
 *     live old process happens only after that process is confirmed reaped
 *     (launch ref released) and no last-good ref remains.  A third live cache
 *     generation is refused by the tunsnap cache before any launch/spawn.
 *   - launch_confirm_reap(), launch_spawn_failed() and tunnel_forget()/
 *     shutdown() reject foreign uid, stale/wrong generation, wrong pid,
 *     double release and invalid state without underflow or double accounting.
 *
 * Single-flight D2 decode gate and temporary launch budget:
 *   - At most one gate ticket owns the host-wide D2 snapshot decode launch.
 *     gate_acquire() either returns ACQUIRED immediately, enqueues a bounded
 *     waiter (WAITING with retry_ms, no blocking) with a finite caller-driven
 *     deadline now_ms+wait_ms, or explicitly refuses BUSY.  gate_poll() is
 *     polled with caller clock now_ms and grants the earliest unexpired waiter
 *     once the gate is free.  The gate stays held across spawn/decode/startup
 *     and is released automatically when the bound launch commits ready or is
 *     confirmed reaped, or on spawn failure; it is never held for the child's
 *     post-ready lifetime.  Wait queue capacity is fixed (FIRC_ADMIT_MAX_WAITERS);
 *     expired waiters return structured BUSY/wait_timeout.
 *   - Temporary budget: while (and only while) the single gate owner is
 *     starting a D2 launch, temp_enter() books transport_bytes <= 2 MiB and
 *     workspace_bytes <= workspace_limit (the caller passes
 *     reserve_estimate(snapshot).resident_bytes) with at most one active set.
 *     These bytes are separate from the 4 MiB resident ledger (they do not
 *     change total_reserved_bytes), but are accounted and peak-tracked in the
 *     ledger, and are released by temp_leave(), ready/reap/spawn-failed gate
 *     release, or gate release.  Child-side buffer/workspace freeing after
 *     decode is the child's responsibility; the supervisor books the
 *     single-flight window.
 *
 * Restart pre-check matrix (plan_restart / atomic launch_acquire):
 *   others = reservations of all live or launched-not-reaped records except
 *   this tunnel's old launch.  old and new reservations are always separate.
 *     others + old + new <= 4 MiB -> OVERLAP: old keeps serving with its
 *       existing reservation; new gets a separate reservation; on new failure
 *       before ready only new is killed/reaped/released, old stays live and
 *       keeps serving with no restart and no second reservation.
 *     else others + max(old,new) <= 4 MiB -> STOP_REAP_FIRST: old must be
 *       stopped, confirmed reaped and its reservation released before a new
 *       separate reservation is acquired; last-good stays immutable.  On new
 *       failure before ready only new is reaped/released and the old tunnel
 *       is brought back from last-good with a fresh separate reservation
 *       (space is guaranteed by the max pre-check).
 *     else -> REFUSED explicitly with structured SET_LIMIT/budget + ledger
 *       details BEFORE stopping old; old tunnel, reservation and candidates
 *       are untouched.
 *   G8 TUN-device caveat: this pure ledger supports both overlap styles.  It
 *   does not decide whether the supervisor keeps old alive only through new
 *   decode/probe and then stops/reaps old before new TUN creation (plan
 *   recommendation A), or holds old until new full ready on a separate/temp
 *   device (B).  Integration can call terminate/reaping/confirm_reap on old at
 *   whatever phase it chooses while new stays reserved/spawned; phase APIs are
 *   explicit and no hidden TUN architecture choice is made here.  With style
 *   A, a TUN/ready failure after stopping old is handled by the stop/reap-first
 *   rollback path (last-good reacquire with a fresh reservation), not by
 *   keeping old alive until new ready.  When the new launch is confirmed
 *   ready, its handle becomes last-good; a later failure is an ordinary
 *   restart from the new last-good, not a rollback to the previous snapshot.
 *
 * Structured refusals: every refusal carries firc_admit_refusal_kind_t (NONE,
 * DOC_LIMIT, SET_LIMIT, ADMISSION, BUSY), a stable short code string, a
 * diagnostic why string with numbers, and a ledger snapshot.  Logic branches
 * only on enum/error codes and result codes, never by parsing why.  These are
 * pure API/UI-seam fields; no HTTP fields are introduced here.
 */

#define FIRC_ADMIT_REGISTRY_BUDGET ((size_t)4u * 1024u * 1024u)
#define FIRC_ADMIT_D2_SET_MAX ((size_t)512u * 1024u)
#define FIRC_ADMIT_D2_STRATEGY_MAX ((size_t)64u * 1024u)
#define FIRC_ADMIT_TRANSPORT_MAX ((size_t)2u * 1024u * 1024u)
#define FIRC_ADMIT_MAX_RECORDS 64u
#define FIRC_ADMIT_MAX_TUNNELS 64u
#define FIRC_ADMIT_MAX_WAITERS 8u
#define FIRC_ADMIT_GATE_WAIT_MAX_MS 60000u
#define FIRC_ADMIT_TUNNEL_ID_MAX 16u
#define FIRC_ADMIT_CODE_MAX 40u
#define FIRC_ADMIT_WHY_MAX 192u

typedef struct firc_admit firc_admit_t;

typedef enum firc_admit_role {
    FIRC_ADMIT_ROLE_OLD = 0,
    FIRC_ADMIT_ROLE_NEW = 1,
    FIRC_ADMIT_ROLE_ROLLBACK = 2
} firc_admit_role_t;

typedef enum firc_admit_state {
    FIRC_ADMIT_STATE_RESERVED = 0,
    FIRC_ADMIT_STATE_SPAWNED = 1,
    FIRC_ADMIT_STATE_READY = 2,
    FIRC_ADMIT_STATE_TERMINATING = 3,
    FIRC_ADMIT_STATE_REAPING = 4,
    FIRC_ADMIT_STATE_REAPED = 5
} firc_admit_state_t;

typedef enum firc_admit_refusal_kind {
    FIRC_ADMIT_REFUSE_NONE = 0,
    FIRC_ADMIT_REFUSE_DOC_LIMIT = 1,
    FIRC_ADMIT_REFUSE_SET_LIMIT = 2,
    FIRC_ADMIT_REFUSE_ADMISSION = 3,
    FIRC_ADMIT_REFUSE_BUSY = 4
} firc_admit_refusal_kind_t;

typedef enum firc_admit_branch {
    FIRC_ADMIT_BRANCH_FRESH = 0,
    FIRC_ADMIT_BRANCH_OVERLAP = 1,
    FIRC_ADMIT_BRANCH_STOP_REAP_FIRST = 2,
    FIRC_ADMIT_BRANCH_REFUSED = 3
} firc_admit_branch_t;

typedef enum firc_admit_gate_status {
    FIRC_ADMIT_GATE_ACQUIRED = 0,
    FIRC_ADMIT_GATE_WAITING = 1,
    FIRC_ADMIT_GATE_BUSY = 2,
    FIRC_ADMIT_GATE_ERROR = 3
} firc_admit_gate_status_t;

typedef struct firc_admit_ledger {
    size_t budget_bytes;
    size_t total_reserved_bytes;
    size_t free_bytes;
    size_t peak_reserved_bytes;
    size_t reserved_records; /* active records with reservation held (state != REAPED) */
    size_t ready_records;
    size_t active_records; /* slots in use, including REAPED tombstones */
    size_t max_records;
    uint64_t total_acquired;
    uint64_t total_released;
    uint64_t spawn_failures;
    uint64_t total_ready;
    uint64_t total_refused;
    uint64_t rejected_releases;
    uint64_t double_releases;
    uint64_t rejected_transitions;
    /* Single-flight D2 decode gate (independent of the 4 MiB resident total). */
    bool gate_held;
    uint64_t gate_owner_ticket;
    uint64_t gate_acquired_count;
    uint64_t gate_released_count;
    uint64_t gate_busy_count;
    uint64_t gate_timeout_count;
    size_t gate_wait_queue;
    size_t gate_wait_queue_peak;
    /* Temporary launch budget, explicitly not part of total_reserved_bytes. */
    bool temp_active;
    uint64_t temp_owner_ticket;
    size_t temp_transport_bytes;
    size_t temp_workspace_bytes;
    size_t temp_total_bytes;
    size_t temp_peak_transport_bytes;
    size_t temp_peak_workspace_bytes;
    size_t temp_peak_total_bytes;
    size_t temp_transport_max;
    uint64_t temp_enters;
    uint64_t temp_leaves;
    /* Last-good snapshot references currently owned by the controller. */
    size_t last_good_refs;
} firc_admit_ledger_t;

typedef struct firc_admit_refusal {
    firc_admit_refusal_kind_t kind; /* NONE when allowed */
    char code[FIRC_ADMIT_CODE_MAX]; /* stable token, never parsed for logic */
    char why[FIRC_ADMIT_WHY_MAX]; /* human diagnostics with numbers */
    /* Diagnostics for structured refusals (never parsed for logic):
       old_uid/old_generation identify the named old record when it exists;
       new_uid/generation are the proposed next acquisition identifiers (the
       next uid and the tunnel's next generation), or 0 when unavailable or
       exhausted.  A refused call never consumes them. */
    uint64_t old_uid;
    uint64_t new_uid;
    uint64_t generation;
    uint64_t old_generation;
    size_t others_bytes;
    size_t old_reserve_bytes;
    size_t new_reserve_bytes;
    size_t needed_bytes;
    size_t budget_bytes;
    size_t total_reserved_bytes;
    size_t free_bytes;
    firc_admit_ledger_t ledger;
} firc_admit_refusal_t;

typedef struct firc_admit_result {
    firc_err_t err;
    firc_admit_refusal_t refusal;
    firc_admit_ledger_t ledger;
    uint64_t uid;
    uint64_t generation;
    uint64_t handle_generation;
    uint64_t gate_ticket;
    firc_admit_gate_status_t gate_status;
    uint32_t retry_ms;
    firc_admit_role_t role;
    firc_admit_state_t state;
    bool owns_gate;
    size_t reservation_bytes;
} firc_admit_result_t;

typedef struct firc_admit_record {
    bool active; /* slot in use, including REAPED tombstone */
    bool reservation_held; /* active and state != REAPED */
    uint64_t uid;
    uint64_t generation;
    char tunnel_id[FIRC_ADMIT_TUNNEL_ID_MAX];
    firc_admit_role_t role;
    size_t reservation_bytes;
    size_t d2_resident_bytes;
    size_t serialized_bytes;
    size_t entries;
    size_t d2_documents;
    pid_t pid; /* 0 until launch_spawned() records the real pid */
    firc_admit_state_t state;
    firc_tunsnap_handle_t *handle; /* retained launch ref; NULL after release */
    uint64_t handle_generation;
    bool owns_gate;
    uint64_t gate_ticket;
} firc_admit_record_t;

typedef struct firc_admit_launch_req {
    char tunnel_id[FIRC_ADMIT_TUNNEL_ID_MAX];
    firc_admit_role_t role;
    /* PR-1 estimate on the exact snapshot handle bytes; reservation =
     * estimate.resident_bytes and estimate.serialized_bytes must equal the
     * handle length. */
    firc_snapshot_reserve_t estimate;
    const firc_tunsnap_handle_t *handle; /* required live handle */
    /* 0 none; otherwise current gate owner ticket bound to this launch. */
    uint64_t gate_ticket;
    /* 0 fresh/after old confirmed reaped; nonzero = overlap restart atomic
     * re-check against this live old record uid (same tunnel). */
    uint64_t restart_old_uid;
} firc_admit_launch_req_t;

typedef struct firc_admit_plan {
    firc_admit_branch_t branch;
    firc_err_t err;
    firc_admit_refusal_t refusal; /* kind NONE/code empty when allowed */
    firc_admit_ledger_t ledger;
    uint64_t old_uid;
    bool old_found;
    size_t budget_bytes;
    size_t others_bytes;
    size_t old_reserve_bytes;
    size_t new_reserve_bytes;
    size_t overlap_total_bytes;
    size_t stop_first_total_bytes;
    bool overlap_fits;
    bool stop_first_fits;
    size_t total_reserved_bytes;
    size_t free_bytes;
} firc_admit_plan_t;

typedef struct firc_admit_last_good {
    bool present;
    char tunnel_id[FIRC_ADMIT_TUNNEL_ID_MAX];
    firc_tunsnap_handle_t *handle; /* borrowed while controller holds its ref */
    uint64_t handle_generation;
    uint64_t launch_generation;
    firc_snapshot_reserve_t estimate;
    size_t reservation_bytes;
} firc_admit_last_good_t;

/* Stable string forms for structured result fields. */
const char *firc_admit_refusal_kind_str(firc_admit_refusal_kind_t kind);
const char *firc_admit_branch_str(firc_admit_branch_t branch);
const char *firc_admit_role_str(firc_admit_role_t role);
const char *firc_admit_state_str(firc_admit_state_t state);

/*
 * Creates the single supervisor admission controller over cache.  cache must
 * outlive the controller (the controller retains/releases handle refs through
 * it).  Returns NULL on allocation/mutex failure.
 */
firc_admit_t *firc_admit_new(firc_tunsnap_cache_t *cache);

/* Releases all still-retained controller handle refs (launch + last-good),
 * then destroys the controller.  Normal shutdown should first reap all
 * launches and call firc_admit_shutdown(); this cleanup is a leak backstop. */
void firc_admit_free(firc_admit_t *admit);

/* True when no reservation/handle/gate/temp/last-good ref remains. */
bool firc_admit_is_clean(firc_admit_t *admit);

/* Copies the current ledger snapshot / record readout. */
void firc_admit_ledger_snapshot(firc_admit_t *admit, firc_admit_ledger_t *out);
size_t firc_admit_records(firc_admit_t *admit, firc_admit_record_t *out, size_t cap);
bool firc_admit_record_get(firc_admit_t *admit, uint64_t uid, firc_admit_record_t *out);
bool firc_admit_last_good_get(firc_admit_t *admit, const char *tunnel_id,
                              firc_admit_last_good_t *out);

/*
 * Child/preflight grant check and structured-error mapping helpers.
 * firc_admit_check_grant validates the conservative PR-1 estimate shape and
 * requires granted_reserve >= estimate.resident_bytes:
 *   - serialized_bytes > 2 MiB or d2_resident_bytes > 512 KiB -> SET_LIMIT;
 *   - serialized_bytes == 0 or resident_bytes == 0 -> DOC_LIMIT/estimate_invalid;
 *     d2_resident_bytes is the unified D2-set accounting (metadata counted
 *     conservatively twice) and may legitimately exceed the whole-registry
 *     resident_bytes for metadata-heavy D2 sets;
 *   - granted_reserve < resident_bytes (including granted_reserve == 0, which
 *     is a zero/short grant, not "no reservation") -> SET_LIMIT/grant_insufficient.
 * A granted_reserve larger than the estimate is accepted (>= contract); the
 * supervisor always reserves exactly estimate.resident_bytes.
 * firc_admit_refusal_from_strategy_error maps PR-1 DOC_LIMIT/SET_LIMIT/OTHER
 * (e.g. estimate/decode/child bad_config) without parsing text; field/why are
 * diagnostics only.  ref.kind=DOC_LIMIT code "strategy_doc_limit",
 * SET_LIMIT code "strategy_set_limit", otherwise ADMISSION code "strategy_error".
 */
firc_err_t firc_admit_check_grant(const firc_snapshot_reserve_t *estimate, size_t granted_reserve,
                                  firc_admit_refusal_t *out);
void firc_admit_refusal_from_strategy_error(firc_admit_t *admit,
                                            const firc_strategy_error_t *serr,
                                            firc_admit_refusal_t *out);

/*
 * Pure restart pre-check (mutates no ledger/gate/handle state).  old_uid == 0
 * checks a fresh launch; old_uid != 0 names the live/not-reaped old record of
 * tunnel_id.  new_reserve_bytes is the new launch's estimate.resident_bytes.
 * Returns FIRC_OK for FRESH/OVERLAP/STOP_REAP_FIRST; for REFUSED returns the
 * refusal error code with out->branch == REFUSED and structured reason/ledger.
 * Callers must still call launch_acquire(), which re-checks atomically.
 */
firc_err_t firc_admit_plan_restart(firc_admit_t *admit, const char *tunnel_id, uint64_t old_uid,
                                   size_t new_reserve_bytes, firc_admit_plan_t *out);

/*
 * Atomically validates req.estimate (limits + exact handle length), checks
 * slot/tunnel table capacity, checks fresh or overlap-restart placement from
 * req.restart_old_uid, verifies/binds req.gate_ticket if nonzero, retains one
 * snapshot handle ref and records a RESERVED launch (uid, per-tunnel
 * generation, reservation_bytes = estimate.resident_bytes, pid 0).  No state
 * is changed on refusal.  Spawn must not be called unless this returns OK.
 */
firc_err_t firc_admit_launch_acquire(firc_admit_t *admit, const firc_admit_launch_req_t *req,
                                     firc_admit_result_t *out);

/* RESERVED (pid 0) -> SPAWNED with the real positive pid; reservation kept. */
firc_err_t firc_admit_launch_spawned(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                     pid_t pid, firc_admit_result_t *out);

/* RESERVED (spawn failed before PID existed) -> immediate release of
 * reservation, handle ref, bound gate/temp; slot becomes REAPED tombstone.
 * Later/foreign/stale calls are rejected without underflow. */
firc_err_t firc_admit_launch_spawn_failed(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                          firc_admit_result_t *out);

/* SPAWNED with matching pid -> READY; reservation retained; launch handle
 * becomes tunnel last-good (new ref retained, old last-good ref released);
 * bound gate/temp released.  Failed before ready never calls this. */
firc_err_t firc_admit_launch_ready(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                   pid_t pid, firc_admit_result_t *out);

/* SPAWNED/READY -> TERMINATING (idempotent while TERMINATING); never releases.
 * Use for kill request/SIGTERM/timeout/control loss/crash observation. */
firc_err_t firc_admit_launch_terminate(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                       pid_t pid, firc_admit_result_t *out);

/* SPAWNED/READY/TERMINATING -> REAPING (idempotent); never releases. */
firc_err_t firc_admit_launch_reaping(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                     pid_t pid, firc_admit_result_t *out);

/* SPAWNED/READY/TERMINATING/REAPING with matching pid -> confirmed reap:
 * releases only this launch's reservation, launch handle ref and bound
 * gate/temp; slot becomes REAPED tombstone.  Double/foreign/stale/pid
 * mismatch/RESERVED/no-PID calls are rejected without underflow. */
firc_err_t firc_admit_launch_confirm_reap(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                          pid_t pid, firc_admit_result_t *out);

/* Releases last-good ref for tunnel_id once no non-reaped launch remains for
 * it (otherwise STATE/admission tunnel_busy); safe when no last-good exists. */
firc_err_t firc_admit_tunnel_forget(firc_admit_t *admit, const char *tunnel_id,
                                    firc_admit_result_t *out);

/* Supervisor shutdown: refuses while any non-reaped launch reservation
 * remains, otherwise releases every last-good ref and clears gate/waiters/
 * temp/tunnel state. */
firc_err_t firc_admit_shutdown(firc_admit_t *admit, firc_admit_result_t *out);

/*
 * Single-flight D2 decode gate (caller-driven clock; never blocks/sleeps).
 * gate_acquire: returns ACQUIRED (ticket in out->gate_ticket) if free, WAITING
 * (out->retry_ms = wait_ms, ticket to poll) if enqueued behind current
 * owner/queue, or FIRC_ERR_AGAIN + BUSY/refusal for immediate busy/wait queue
 * full.  wait_ms must be <= FIRC_ADMIT_GATE_WAIT_MAX_MS; 0 means immediate.
 * gate_poll: for a ticket returns ACQUIRED, WAITING (retry_ms = remaining),
 * BUSY + FIRC_ERR_TIMEOUT (kind BUSY/code wait_timeout) once its deadline
 * passed, or NOENT/unknown ticket after consumption.
 * gate_release: only the current owner ticket releases; foreign/double
 * release is rejected without effect.  Releasing also clears the temp budget
 * if owned by that ticket and clears owns_gate on any bound launch record.
 */
firc_err_t firc_admit_gate_acquire(firc_admit_t *admit, uint64_t now_ms, uint32_t wait_ms,
                                   firc_admit_result_t *out);
firc_err_t firc_admit_gate_poll(firc_admit_t *admit, uint64_t ticket, uint64_t now_ms,
                                firc_admit_result_t *out);
firc_err_t firc_admit_gate_release(firc_admit_t *admit, uint64_t ticket,
                                    firc_admit_result_t *out);

/*
 * Temporary launch budget (separate from 4 MiB resident ledger, at most one
 * active set while gate_ticket owns the single-flight gate):
 * transport_bytes <= FIRC_ADMIT_TRANSPORT_MAX (2 MiB);
 * workspace_bytes <= workspace_limit (caller supplies
 * estimate.resident_bytes, the PR-1 reserve estimate);
 * transport+workspace overflow refused.  Other ticket/active set refused.
 * temp_leave clears only the matching current temp owner (double/foreign leave
 * rejected without underflow).
 */
firc_err_t firc_admit_temp_enter(firc_admit_t *admit, uint64_t gate_ticket, size_t transport_bytes,
                                 size_t workspace_bytes, size_t workspace_limit,
                                 firc_admit_result_t *out);
firc_err_t firc_admit_temp_leave(firc_admit_t *admit, uint64_t gate_ticket,
                                 firc_admit_result_t *out);

#endif /* FIRC_TUNADMIT_H */
