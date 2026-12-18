#include "firc/tunadmit.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct admit_record {
    bool active;
    uint64_t uid;
    uint64_t generation;
    char tunnel_id[FIRC_ADMIT_TUNNEL_ID_MAX];
    firc_admit_role_t role;
    firc_snapshot_reserve_t estimate;
    size_t reservation_bytes;
    pid_t pid;
    firc_admit_state_t state;
    firc_tunsnap_handle_t *handle;
    uint64_t handle_generation;
    bool owns_gate;
    uint64_t gate_ticket;
} admit_record_t;

typedef struct admit_tunnel {
    bool used;
    char id[FIRC_ADMIT_TUNNEL_ID_MAX];
    uint64_t next_generation;
    bool has_last_good;
    firc_tunsnap_handle_t *last_good;
    uint64_t last_good_handle_gen;
    uint64_t last_good_launch_gen;
    firc_snapshot_reserve_t last_good_estimate;
} admit_tunnel_t;

typedef struct admit_waiter {
    bool used;
    bool queued;
    bool expired;
    uint64_t ticket;
    uint64_t seq;
    uint64_t deadline_ms;
} admit_waiter_t;

struct firc_admit {
    pthread_mutex_t lock;
    firc_tunsnap_cache_t *cache;
    admit_record_t records[FIRC_ADMIT_MAX_RECORDS];
    admit_tunnel_t tunnels[FIRC_ADMIT_MAX_TUNNELS];
    admit_waiter_t waiters[FIRC_ADMIT_MAX_WAITERS];
    uint64_t next_uid;
    uint64_t next_ticket;
    uint64_t next_waiter_seq;
    size_t total_reserved;
    size_t peak_reserved;
    uint64_t total_acquired;
    uint64_t total_released;
    uint64_t spawn_failures;
    uint64_t total_ready;
    uint64_t total_refused;
    uint64_t rejected_releases;
    uint64_t double_releases;
    uint64_t rejected_transitions;
    bool gate_held;
    uint64_t gate_owner_ticket;
    uint64_t gate_acquired_count;
    uint64_t gate_released_count;
    uint64_t gate_busy_count;
    uint64_t gate_timeout_count;
    size_t wait_queue_peak;
    bool temp_active;
    uint64_t temp_owner_ticket;
    size_t temp_transport_bytes;
    size_t temp_workspace_bytes;
    size_t temp_total_bytes;
    size_t temp_peak_transport_bytes;
    size_t temp_peak_workspace_bytes;
    size_t temp_peak_total_bytes;
    uint64_t temp_enters;
    uint64_t temp_leaves;
};

static size_t sat_add_size(size_t a, size_t b) {
    if (a > SIZE_MAX - b) { return SIZE_MAX; }
    return a + b;
}

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) { return UINT64_MAX; }
    return a + b;
}

static bool valid_tunnel_id(const char *id) {
    if (id == NULL || id[0] == '\0') { return false; }
    size_t n = strlen(id);
    return n < FIRC_ADMIT_TUNNEL_ID_MAX;
}

static void copy_id(char dst[FIRC_ADMIT_TUNNEL_ID_MAX], const char *src) {
    (void)snprintf(dst, FIRC_ADMIT_TUNNEL_ID_MAX, "%s", src != NULL ? src : "");
}

const char *firc_admit_refusal_kind_str(firc_admit_refusal_kind_t kind) {
    switch (kind) {
    case FIRC_ADMIT_REFUSE_NONE: return "none";
    case FIRC_ADMIT_REFUSE_DOC_LIMIT: return "DOC_LIMIT";
    case FIRC_ADMIT_REFUSE_SET_LIMIT: return "SET_LIMIT";
    case FIRC_ADMIT_REFUSE_ADMISSION: return "admission";
    case FIRC_ADMIT_REFUSE_BUSY: return "busy";
    }
    return "unknown";
}

const char *firc_admit_branch_str(firc_admit_branch_t branch) {
    switch (branch) {
    case FIRC_ADMIT_BRANCH_FRESH: return "fresh";
    case FIRC_ADMIT_BRANCH_OVERLAP: return "overlap";
    case FIRC_ADMIT_BRANCH_STOP_REAP_FIRST: return "stop_reap_first";
    case FIRC_ADMIT_BRANCH_REFUSED: return "refused";
    }
    return "unknown";
}

const char *firc_admit_role_str(firc_admit_role_t role) {
    switch (role) {
    case FIRC_ADMIT_ROLE_OLD: return "old";
    case FIRC_ADMIT_ROLE_NEW: return "new";
    case FIRC_ADMIT_ROLE_ROLLBACK: return "rollback";
    }
    return "unknown";
}

const char *firc_admit_state_str(firc_admit_state_t state) {
    switch (state) {
    case FIRC_ADMIT_STATE_RESERVED: return "reserved";
    case FIRC_ADMIT_STATE_SPAWNED: return "spawned";
    case FIRC_ADMIT_STATE_READY: return "ready";
    case FIRC_ADMIT_STATE_TERMINATING: return "terminating";
    case FIRC_ADMIT_STATE_REAPING: return "reaping";
    case FIRC_ADMIT_STATE_REAPED: return "reaped";
    }
    return "unknown";
}

/* ---- locked helpers ----------------------------------------------------- */

static admit_record_t *find_record_locked(firc_admit_t *a, uint64_t uid) {
    if (uid == 0) { return NULL; }
    for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
        if (a->records[i].active && a->records[i].uid == uid) { return &a->records[i]; }
    }
    return NULL;
}

static admit_tunnel_t *find_tunnel_locked(firc_admit_t *a, const char *id) {
    for (size_t i = 0; i < FIRC_ADMIT_MAX_TUNNELS; i++) {
        if (a->tunnels[i].used && strcmp(a->tunnels[i].id, id) == 0) { return &a->tunnels[i]; }
    }
    return NULL;
}

/*
 * Diagnostics only: fill the proposed/known launch identifiers in a refusal
 * when the caller has not already supplied them.  new_uid and generation are
 * the values the next successful acquisition would receive; they are not
 * consumed by a refused call.  old_uid/old_generation identify the named old
 * record when it exists in the ledger.  No logic branches on these fields.
 */
static void fill_refusal_ids_locked(firc_admit_t *a, const char *tunnel_id, uint64_t old_uid,
                                    firc_admit_refusal_t *ref) {
    if (a == NULL || ref == NULL) { return; }
    if (ref->old_uid == 0 && old_uid != 0) { ref->old_uid = old_uid; }
    admit_record_t *old = old_uid != 0 ? find_record_locked(a, old_uid) : NULL;
    if (old != NULL) {
        if (ref->old_uid == 0) { ref->old_uid = old->uid; }
        if (ref->old_generation == 0) { ref->old_generation = old->generation; }
    }
    if (ref->new_uid == 0 && a->next_uid != UINT64_MAX) { ref->new_uid = a->next_uid + 1; }
    if (ref->generation == 0 && tunnel_id != NULL && valid_tunnel_id(tunnel_id)) {
        admit_tunnel_t *tun = find_tunnel_locked(a, tunnel_id);
        if (tun != NULL && tun->next_generation != UINT64_MAX) {
            ref->generation = tun->next_generation + 1;
        }
    }
}

static bool tunnel_has_live_record_locked(const firc_admit_t *a, const char *id) {
    for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
        const admit_record_t *r = &a->records[i];
        if (r->active && r->state != FIRC_ADMIT_STATE_REAPED && strcmp(r->tunnel_id, id) == 0) {
            return true;
        }
    }
    return false;
}

static size_t queued_waiters_locked(const firc_admit_t *a) {
    size_t n = 0;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS; i++) {
        if (a->waiters[i].used && a->waiters[i].queued) { n++; }
    }
    return n;
}

static void snapshot_locked(const firc_admit_t *a, firc_admit_ledger_t *out) {
    memset(out, 0, sizeof *out);
    out->budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
    out->total_reserved_bytes = a->total_reserved;
    out->free_bytes = a->total_reserved <= FIRC_ADMIT_REGISTRY_BUDGET
                          ? FIRC_ADMIT_REGISTRY_BUDGET - a->total_reserved
                          : 0u;
    out->peak_reserved_bytes = a->peak_reserved;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
        const admit_record_t *r = &a->records[i];
        if (!r->active) { continue; }
        out->active_records++;
        if (r->state != FIRC_ADMIT_STATE_REAPED) {
            out->reserved_records++;
            if (r->state == FIRC_ADMIT_STATE_READY) { out->ready_records++; }
        }
    }
    out->max_records = FIRC_ADMIT_MAX_RECORDS;
    out->total_acquired = a->total_acquired;
    out->total_released = a->total_released;
    out->spawn_failures = a->spawn_failures;
    out->total_ready = a->total_ready;
    out->total_refused = a->total_refused;
    out->rejected_releases = a->rejected_releases;
    out->double_releases = a->double_releases;
    out->rejected_transitions = a->rejected_transitions;
    out->gate_held = a->gate_held;
    out->gate_owner_ticket = a->gate_owner_ticket;
    out->gate_acquired_count = a->gate_acquired_count;
    out->gate_released_count = a->gate_released_count;
    out->gate_busy_count = a->gate_busy_count;
    out->gate_timeout_count = a->gate_timeout_count;
    size_t q = queued_waiters_locked(a);
    out->gate_wait_queue = q;
    out->gate_wait_queue_peak = a->wait_queue_peak;
    out->temp_active = a->temp_active;
    out->temp_owner_ticket = a->temp_owner_ticket;
    out->temp_transport_bytes = a->temp_transport_bytes;
    out->temp_workspace_bytes = a->temp_workspace_bytes;
    out->temp_total_bytes = a->temp_total_bytes;
    out->temp_peak_transport_bytes = a->temp_peak_transport_bytes;
    out->temp_peak_workspace_bytes = a->temp_peak_workspace_bytes;
    out->temp_peak_total_bytes = a->temp_peak_total_bytes;
    out->temp_transport_max = FIRC_ADMIT_TRANSPORT_MAX;
    out->temp_enters = a->temp_enters;
    out->temp_leaves = a->temp_leaves;
    size_t lg = 0;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_TUNNELS; i++) {
        if (a->tunnels[i].used && a->tunnels[i].has_last_good) { lg++; }
    }
    out->last_good_refs = lg;
}

static void copy_code(char dst[FIRC_ADMIT_CODE_MAX], const char *code) {
    (void)snprintf(dst, FIRC_ADMIT_CODE_MAX, "%s", code != NULL ? code : "");
}

static void set_why_va(char dst[FIRC_ADMIT_WHY_MAX], const char *fmt, va_list ap)
    __attribute__((format(printf, 2, 0)));

static void set_why_va(char dst[FIRC_ADMIT_WHY_MAX], const char *fmt, va_list ap) {
    if (dst == NULL) { return; }
    if (fmt == NULL) {
        dst[0] = '\0';
        return;
    }
    (void)vsnprintf(dst, FIRC_ADMIT_WHY_MAX, fmt, ap);
}

static firc_err_t admit_fail_locked(firc_admit_t *a, firc_admit_result_t *out, firc_err_t err,
                                    firc_admit_refusal_kind_t kind, const char *code,
                                    uint64_t old_uid, size_t others, size_t old_res,
                                    size_t new_res, size_t needed,
                                    const char *fmt, ...) __attribute__((format(printf, 11, 12)));

static firc_err_t admit_fail_locked(firc_admit_t *a, firc_admit_result_t *out, firc_err_t err,
                                    firc_admit_refusal_kind_t kind, const char *code,
                                    uint64_t old_uid, size_t others, size_t old_res,
                                    size_t new_res, size_t needed,
                                    const char *fmt, ...) {
    memset(out, 0, sizeof *out);
    out->err = err;
    firc_admit_refusal_t *ref = &out->refusal;
    ref->kind = kind;
    copy_code(ref->code, code);
    va_list ap;
    va_start(ap, fmt);
    set_why_va(ref->why, fmt, ap);
    va_end(ap);
    ref->old_uid = old_uid;
    ref->others_bytes = others;
    ref->old_reserve_bytes = old_res;
    ref->new_reserve_bytes = new_res;
    ref->needed_bytes = needed;
    ref->budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
    ref->total_reserved_bytes = a != NULL ? a->total_reserved : 0u;
    ref->free_bytes = ref->total_reserved_bytes <= FIRC_ADMIT_REGISTRY_BUDGET
                          ? FIRC_ADMIT_REGISTRY_BUDGET - ref->total_reserved_bytes
                          : 0u;
    if (a != NULL) {
        snapshot_locked(a, &ref->ledger);
        a->total_refused++;
    }
    out->ledger = ref->ledger;
    return err;
}

#define RES_FAIL(a, out, err, kind, code, ...) \
    admit_fail_locked((a), (out), (err), (kind), (code), 0u, 0u, 0u, 0u, 0u, __VA_ARGS__)

static firc_err_t admit_ok_locked(firc_admit_t *a, firc_admit_result_t *out) {
    snapshot_locked(a, &out->ledger);
    out->refusal.ledger = out->ledger;
    out->refusal.kind = FIRC_ADMIT_REFUSE_NONE;
    out->err = FIRC_OK;
    return FIRC_OK;
}

static bool tunnel_prepare_acquire_locked(firc_admit_t *a, const char *id, admit_tunnel_t **slot_out,
                                          uint64_t *gen_out, bool *is_new_out) {
    admit_tunnel_t *t = find_tunnel_locked(a, id);
    if (t != NULL) {
        if (t->next_generation == UINT64_MAX) { return false; }
        *slot_out = t;
        *gen_out = t->next_generation + 1u;
        *is_new_out = false;
        return true;
    }
    admit_tunnel_t *candidate = NULL;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_TUNNELS; i++) {
        if (!a->tunnels[i].used) {
            candidate = &a->tunnels[i];
            break;
        }
    }
    if (candidate == NULL) {
        for (size_t i = 0; i < FIRC_ADMIT_MAX_TUNNELS; i++) {
            admit_tunnel_t *tun = &a->tunnels[i];
            if (!tun->has_last_good && !tunnel_has_live_record_locked(a, tun->id)) {
                candidate = tun;
                break;
            }
        }
    }
    if (candidate == NULL) { return false; }
    *slot_out = candidate;
    *gen_out = 1u;
    *is_new_out = true;
    return true;
}

static void temp_clear_locked(firc_admit_t *a) {
    if (!a->temp_active) { return; }
    a->temp_active = false;
    a->temp_owner_ticket = 0;
    a->temp_transport_bytes = 0;
    a->temp_workspace_bytes = 0;
    a->temp_total_bytes = 0;
    a->temp_leaves++;
}

static void gate_release_internal_locked(firc_admit_t *a, uint64_t ticket) {
    if (a->gate_held && a->gate_owner_ticket == ticket) {
        a->gate_held = false;
        a->gate_owner_ticket = 0;
        a->gate_released_count++;
    }
    if (a->temp_active && a->temp_owner_ticket == ticket) { temp_clear_locked(a); }
    for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
        admit_record_t *r = &a->records[i];
        if (r->active && r->owns_gate && r->gate_ticket == ticket) { r->owns_gate = false; }
    }
}

static void purge_expired_waiters_locked(firc_admit_t *a, uint64_t now_ms) {
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS; i++) {
        admit_waiter_t *w = &a->waiters[i];
        if (w->used && w->queued && now_ms >= w->deadline_ms) {
            w->queued = false;
            w->expired = true;
            a->gate_timeout_count++;
        }
    }
}

static size_t waiter_free_slot_locked(const firc_admit_t *a) {
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS; i++) {
        if (!a->waiters[i].used) { return i; }
    }
    return FIRC_ADMIT_MAX_WAITERS;
}

/* ---- lifecycle ---------------------------------------------------------- */

firc_admit_t *firc_admit_new(firc_tunsnap_cache_t *cache) {
    if (cache == NULL) { return NULL; }
    firc_admit_t *a = calloc(1, sizeof *a);
    if (a == NULL) { return NULL; }
    if (pthread_mutex_init(&a->lock, NULL) != 0) {
        free(a);
        return NULL;
    }
    a->cache = cache;
    return a;
}

void firc_admit_free(firc_admit_t *admit) {
    if (admit == NULL) { return; }
    pthread_mutex_lock(&admit->lock);
    if (admit->cache != NULL) {
        firc_strategy_error_t serr;
        for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
            admit_record_t *r = &admit->records[i];
            if (r->active && r->handle != NULL) {
                (void)firc_tunsnap_cache_release(admit->cache, r->handle, r->handle_generation, &serr);
                r->handle = NULL;
            }
        }
        for (size_t i = 0; i < FIRC_ADMIT_MAX_TUNNELS; i++) {
            admit_tunnel_t *t = &admit->tunnels[i];
            if (t->used && t->has_last_good && t->last_good != NULL) {
                (void)firc_tunsnap_cache_release(admit->cache, t->last_good, t->last_good_handle_gen,
                                                 &serr);
                t->has_last_good = false;
                t->last_good = NULL;
            }
        }
    }
    pthread_mutex_unlock(&admit->lock);
    (void)pthread_mutex_destroy(&admit->lock);
    free(admit);
}

bool firc_admit_is_clean(firc_admit_t *admit) {
    if (admit == NULL) { return true; }
    pthread_mutex_lock(&admit->lock);
    bool clean = admit->total_reserved == 0 && !admit->gate_held && !admit->temp_active &&
                 queued_waiters_locked(admit) == 0;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS && clean; i++) {
        const admit_record_t *r = &admit->records[i];
        if (r->active && r->handle != NULL) { clean = false; }
    }
    for (size_t i = 0; i < FIRC_ADMIT_MAX_TUNNELS && clean; i++) {
        if (admit->tunnels[i].used && admit->tunnels[i].has_last_good) { clean = false; }
    }
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS && clean; i++) {
        if (admit->waiters[i].used) { clean = false; }
    }
    pthread_mutex_unlock(&admit->lock);
    return clean;
}

void firc_admit_ledger_snapshot(firc_admit_t *admit, firc_admit_ledger_t *out) {
    if (out == NULL) { return; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { return; }
    pthread_mutex_lock(&admit->lock);
    snapshot_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
}

static void record_copy(const admit_record_t *src, firc_admit_record_t *dst) {
    memset(dst, 0, sizeof *dst);
    dst->active = src->active;
    dst->reservation_held = src->active && src->state != FIRC_ADMIT_STATE_REAPED;
    dst->uid = src->uid;
    dst->generation = src->generation;
    copy_id(dst->tunnel_id, src->tunnel_id);
    dst->role = src->role;
    dst->reservation_bytes = src->reservation_bytes;
    dst->d2_resident_bytes = src->estimate.d2_resident_bytes;
    dst->serialized_bytes = src->estimate.serialized_bytes;
    dst->entries = src->estimate.entries;
    dst->d2_documents = src->estimate.d2_documents;
    dst->pid = src->pid;
    dst->state = src->state;
    dst->handle = src->handle;
    dst->handle_generation = src->handle_generation;
    dst->owns_gate = src->owns_gate;
    dst->gate_ticket = src->gate_ticket;
}

size_t firc_admit_records(firc_admit_t *admit, firc_admit_record_t *out, size_t cap) {
    if (admit == NULL) { return 0u; }
    pthread_mutex_lock(&admit->lock);
    size_t total = 0;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
        if (!admit->records[i].active) { continue; }
        if (out != NULL && total < cap) { record_copy(&admit->records[i], &out[total]); }
        total++;
    }
    pthread_mutex_unlock(&admit->lock);
    return total;
}

bool firc_admit_record_get(firc_admit_t *admit, uint64_t uid, firc_admit_record_t *out) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    if (admit == NULL || out == NULL || uid == 0) { return false; }
    pthread_mutex_lock(&admit->lock);
    admit_record_t *r = find_record_locked(admit, uid);
    if (r != NULL) { record_copy(r, out); }
    pthread_mutex_unlock(&admit->lock);
    return r != NULL;
}

bool firc_admit_last_good_get(firc_admit_t *admit, const char *tunnel_id,
                              firc_admit_last_good_t *out) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    if (admit == NULL || out == NULL || !valid_tunnel_id(tunnel_id)) { return false; }
    pthread_mutex_lock(&admit->lock);
    admit_tunnel_t *t = find_tunnel_locked(admit, tunnel_id);
    if (t != NULL && t->used && t->has_last_good && t->last_good != NULL) {
        out->present = true;
        copy_id(out->tunnel_id, t->id);
        out->handle = t->last_good;
        out->handle_generation = t->last_good_handle_gen;
        out->launch_generation = t->last_good_launch_gen;
        out->estimate = t->last_good_estimate;
        out->reservation_bytes = t->last_good_estimate.resident_bytes;
    }
    pthread_mutex_unlock(&admit->lock);
    return out->present;
}

/* ---- estimate/grant helpers --------------------------------------------- */

static firc_err_t refusal_set(firc_admit_refusal_t *out, firc_err_t err,
                              firc_admit_refusal_kind_t kind, const char *code,
                              const char *fmt, ...) __attribute__((format(printf, 5, 6)));

static firc_err_t refusal_set(firc_admit_refusal_t *out, firc_err_t err,
                              firc_admit_refusal_kind_t kind, const char *code,
                              const char *fmt, ...) {
    if (out == NULL) { return err; }
    out->kind = kind;
    copy_code(out->code, code);
    va_list ap;
    va_start(ap, fmt);
    set_why_va(out->why, fmt, ap);
    va_end(ap);
    return err;
}

firc_err_t firc_admit_check_grant(const firc_snapshot_reserve_t *estimate, size_t granted_reserve,
                                  firc_admit_refusal_t *out) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    if (estimate == NULL || out == NULL) { return FIRC_ERR_INVAL; }
    out->kind = FIRC_ADMIT_REFUSE_NONE;
    out->budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
    out->new_reserve_bytes = estimate->resident_bytes;
    out->needed_bytes = estimate->resident_bytes;
    out->free_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
    if (estimate->serialized_bytes == 0 || estimate->resident_bytes == 0) {
        return refusal_set(out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_DOC_LIMIT, "estimate_invalid",
                           "reserve estimate is malformed (resident=%zu d2=%zu serialized=%zu)",
                           estimate->resident_bytes, estimate->d2_resident_bytes,
                           estimate->serialized_bytes);
    }
    if (estimate->serialized_bytes > FIRC_TUNSNAP_MAX_BYTES) {
        return refusal_set(out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT, "serialized_limit",
                           "snapshot serialized %zu exceeds %zu bytes", estimate->serialized_bytes,
                           FIRC_TUNSNAP_MAX_BYTES);
    }
    if (estimate->d2_resident_bytes > FIRC_ADMIT_D2_SET_MAX) {
        return refusal_set(out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT, "d2_set_limit",
                           "D2 resident set %zu exceeds %zu bytes", estimate->d2_resident_bytes,
                           FIRC_ADMIT_D2_SET_MAX);
    }
    if (granted_reserve < estimate->resident_bytes) {
        return refusal_set(out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT, "grant_insufficient",
                           "granted reservation %zu is below estimate %zu", granted_reserve,
                           estimate->resident_bytes);
    }
    return FIRC_OK;
}

void firc_admit_refusal_from_strategy_error(firc_admit_t *admit, const firc_strategy_error_t *serr,
                                            firc_admit_refusal_t *out) {
    if (out == NULL) { return; }
    memset(out, 0, sizeof *out);
    if (admit != NULL) {
        pthread_mutex_lock(&admit->lock);
        snapshot_locked(admit, &out->ledger);
        pthread_mutex_unlock(&admit->lock);
    }
    out->budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
    firc_admit_refusal_kind_t kind = FIRC_ADMIT_REFUSE_ADMISSION;
    const char *code = "strategy_error";
    if (serr != NULL) {
        if (serr->kind == FIRC_STRATEGY_ERROR_DOC_LIMIT) {
            kind = FIRC_ADMIT_REFUSE_DOC_LIMIT;
            code = "strategy_doc_limit";
        } else if (serr->kind == FIRC_STRATEGY_ERROR_SET_LIMIT) {
            kind = FIRC_ADMIT_REFUSE_SET_LIMIT;
            code = "strategy_set_limit";
        }
    }
    out->kind = kind;
    copy_code(out->code, code);
    if (serr == NULL) {
        (void)snprintf(out->why, sizeof out->why, "%s", "missing strategy error");
    } else {
        (void)snprintf(out->why, sizeof out->why, "%.95s: %.93s",
                       serr->field[0] != '\0' ? serr->field : "-",
                       serr->why[0] != '\0' ? serr->why : firc_strategy_error_kind_str(serr->kind));
    }
}

/* ---- restart pre-check -------------------------------------------------- */

firc_err_t firc_admit_plan_restart(firc_admit_t *admit, const char *tunnel_id, uint64_t old_uid,
                                   size_t new_reserve_bytes, firc_admit_plan_t *out) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    if (admit == NULL || out == NULL) { return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    out->err = FIRC_OK;
    out->refusal.kind = FIRC_ADMIT_REFUSE_NONE;
    out->budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
    snapshot_locked(admit, &out->ledger);
    out->refusal.ledger = out->ledger;
    out->total_reserved_bytes = admit->total_reserved;
    out->free_bytes = admit->total_reserved <= FIRC_ADMIT_REGISTRY_BUDGET
                          ? FIRC_ADMIT_REGISTRY_BUDGET - admit->total_reserved
                          : 0u;
    if (!valid_tunnel_id(tunnel_id) || new_reserve_bytes == 0) {
        out->branch = FIRC_ADMIT_BRANCH_REFUSED;
        out->err = refusal_set(&out->refusal, FIRC_ERR_INVAL, FIRC_ADMIT_REFUSE_ADMISSION,
                               "invalid_reservation",
                               "invalid tunnel id or zero new reservation (%zu)", new_reserve_bytes);
        out->refusal.ledger = out->ledger;
        fill_refusal_ids_locked(admit, tunnel_id, old_uid, &out->refusal);
        pthread_mutex_unlock(&admit->lock);
        return out->err;
    }
    admit_record_t *old = NULL;
    if (old_uid != 0) {
        old = find_record_locked(admit, old_uid);
        if (old == NULL || old->state == FIRC_ADMIT_STATE_REAPED ||
            strcmp(old->tunnel_id, tunnel_id) != 0) {
            out->branch = FIRC_ADMIT_BRANCH_REFUSED;
            out->old_uid = old_uid;
            out->old_found = false;
            out->err = refusal_set(&out->refusal, FIRC_ERR_NOENT, FIRC_ADMIT_REFUSE_ADMISSION,
                                   "old_not_found",
                                   "old launch uid %llu is not a live/not-reaped record of tunnel %s",
                                   (unsigned long long)old_uid, tunnel_id);
            out->refusal.old_uid = old_uid;
            out->refusal.ledger = out->ledger;
            fill_refusal_ids_locked(admit, tunnel_id, old_uid, &out->refusal);
            pthread_mutex_unlock(&admit->lock);
            return out->err;
        }
    }
    size_t total = admit->total_reserved;
    size_t old_res = old != NULL ? old->reservation_bytes : 0u;
    size_t others = total >= old_res ? total - old_res : 0u;
    size_t overlap_total = sat_add_size(sat_add_size(others, old_res), new_reserve_bytes);
    size_t max_res = old_res > new_reserve_bytes ? old_res : new_reserve_bytes;
    size_t stop_total = sat_add_size(others, max_res);
    bool overlap_fits = overlap_total <= FIRC_ADMIT_REGISTRY_BUDGET;
    bool stop_fits = stop_total <= FIRC_ADMIT_REGISTRY_BUDGET;

    out->old_uid = old_uid;
    out->old_found = old != NULL;
    out->others_bytes = others;
    out->old_reserve_bytes = old_res;
    out->new_reserve_bytes = new_reserve_bytes;
    out->overlap_total_bytes = overlap_total;
    out->stop_first_total_bytes = stop_total;
    out->overlap_fits = overlap_fits;
    out->stop_first_fits = stop_fits;

    firc_err_t err = FIRC_OK;
    if (old == NULL) {
        if (new_reserve_bytes > FIRC_ADMIT_REGISTRY_BUDGET || !overlap_fits) {
            out->branch = FIRC_ADMIT_BRANCH_REFUSED;
            err = refusal_set(&out->refusal, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT, "budget",
                              "fresh launch reservation %zu exceeds free budget (others=%zu "
                              "total=%zu budget=%zu)",
                              new_reserve_bytes, others, overlap_total, FIRC_ADMIT_REGISTRY_BUDGET);
            out->err = err;
        } else {
            out->branch = FIRC_ADMIT_BRANCH_FRESH;
        }
    } else if (overlap_fits) {
        out->branch = FIRC_ADMIT_BRANCH_OVERLAP;
    } else if (stop_fits) {
        out->branch = FIRC_ADMIT_BRANCH_STOP_REAP_FIRST;
    } else {
        out->branch = FIRC_ADMIT_BRANCH_REFUSED;
        err = refusal_set(&out->refusal, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT, "budget",
                          "restart refused before stopping old: others=%zu + max(old=%zu,new=%zu) "
                          "= %zu > budget=%zu (overlap=%zu)",
                          others, old_res, new_reserve_bytes, stop_total,
                          FIRC_ADMIT_REGISTRY_BUDGET, overlap_total);
        out->err = err;
    }
    if (err != FIRC_OK) {
        out->refusal.old_uid = old_uid;
        out->refusal.others_bytes = others;
        out->refusal.old_reserve_bytes = old_res;
        out->refusal.new_reserve_bytes = new_reserve_bytes;
        out->refusal.needed_bytes = stop_total;
        out->refusal.budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
        out->refusal.total_reserved_bytes = total;
        out->refusal.free_bytes = out->free_bytes;
        out->refusal.ledger = out->ledger;
        fill_refusal_ids_locked(admit, tunnel_id, old_uid, &out->refusal);
    }
    pthread_mutex_unlock(&admit->lock);
    return err;
}

/* ---- launch lifecycle --------------------------------------------------- */

static firc_err_t launch_acquire_locked(firc_admit_t *a, const firc_admit_launch_req_t *req,
                                        firc_admit_result_t *out) {
    if (req == NULL || !valid_tunnel_id(req->tunnel_id)) {
        return RES_FAIL(a, out, FIRC_ERR_INVAL, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_argument",
                        "launch acquire requires a valid tunnel id");
    }
    if (req->role != FIRC_ADMIT_ROLE_OLD && req->role != FIRC_ADMIT_ROLE_NEW &&
        req->role != FIRC_ADMIT_ROLE_ROLLBACK) {
        return RES_FAIL(a, out, FIRC_ERR_INVAL, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_argument",
                        "launch acquire role is invalid");
    }
    if (req->handle == NULL || !firc_tunsnap_handle_is_active(req->handle)) {
        return RES_FAIL(a, out, FIRC_ERR_INVAL, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_argument",
                        "launch acquire requires an active snapshot handle");
    }
    const firc_snapshot_reserve_t *e = &req->estimate;
    size_t new_res = e->resident_bytes;
    if (e->serialized_bytes == 0 || new_res == 0) {
        return admit_fail_locked(a, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_DOC_LIMIT,
                                 "estimate_invalid", req->restart_old_uid, 0u, 0u, new_res, new_res,
                                 "malformed PR-1 reserve estimate (resident=%zu d2=%zu "
                                 "serialized=%zu)",
                                 new_res, e->d2_resident_bytes, e->serialized_bytes);
    }
    if (e->serialized_bytes > FIRC_TUNSNAP_MAX_BYTES) {
        return admit_fail_locked(a, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                 "serialized_limit", req->restart_old_uid, 0u, 0u, new_res, new_res,
                                 "estimate serialized %zu exceeds %zu bytes", e->serialized_bytes,
                                 FIRC_TUNSNAP_MAX_BYTES);
    }
    if (e->d2_resident_bytes > FIRC_ADMIT_D2_SET_MAX) {
        return admit_fail_locked(a, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                 "d2_set_limit", req->restart_old_uid, 0u, 0u, new_res, new_res,
                                 "estimate D2 resident set %zu exceeds %zu bytes",
                                 e->d2_resident_bytes, FIRC_ADMIT_D2_SET_MAX);
    }
    if (firc_tunsnap_handle_len(req->handle) != e->serialized_bytes) {
        return admit_fail_locked(a, out, FIRC_ERR_INVAL, FIRC_ADMIT_REFUSE_ADMISSION,
                                 "estimate_mismatch", req->restart_old_uid, 0u, 0u, new_res, new_res,
                                 "estimate serialized %zu does not match snapshot handle length %zu",
                                 e->serialized_bytes, firc_tunsnap_handle_len(req->handle));
    }
    if (a->next_uid == UINT64_MAX) {
        return admit_fail_locked(a, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                 "ledger_full", req->restart_old_uid, 0u, 0u, new_res, new_res,
                                 "launch uid counter exhausted");
    }
    size_t rec_idx = FIRC_ADMIT_MAX_RECORDS;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
        if (!a->records[i].active || a->records[i].state == FIRC_ADMIT_STATE_REAPED) {
            rec_idx = i;
            break;
        }
    }
    if (rec_idx == FIRC_ADMIT_MAX_RECORDS) {
        return admit_fail_locked(a, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT, "ledger_full",
                                 req->restart_old_uid, a->total_reserved, 0u, new_res,
                                 sat_add_size(a->total_reserved, new_res),
                                 "launch ledger has %u non-reaped records (max %u)", FIRC_ADMIT_MAX_RECORDS,
                                 FIRC_ADMIT_MAX_RECORDS);
    }
    admit_tunnel_t *tun = NULL;
    uint64_t new_gen = 0;
    bool tun_new = false;
    if (!tunnel_prepare_acquire_locked(a, req->tunnel_id, &tun, &new_gen, &tun_new)) {
        return admit_fail_locked(a, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                 "tunnel_table_full", req->restart_old_uid, a->total_reserved, 0u,
                                 new_res, sat_add_size(a->total_reserved, new_res),
                                 "tunnel generation table is full");
    }
    size_t total = a->total_reserved;
    size_t old_res = 0;
    size_t others = total;
    if (req->restart_old_uid != 0) {
        admit_record_t *old = find_record_locked(a, req->restart_old_uid);
        if (old == NULL || old->state == FIRC_ADMIT_STATE_REAPED ||
            strcmp(old->tunnel_id, req->tunnel_id) != 0) {
            return admit_fail_locked(a, out, FIRC_ERR_NOENT, FIRC_ADMIT_REFUSE_ADMISSION,
                                     "old_not_found", req->restart_old_uid, total, 0u, new_res,
                                     sat_add_size(total, new_res),
                                     "overlap restart old uid %llu is not a live record of tunnel %s",
                                     (unsigned long long)req->restart_old_uid, req->tunnel_id);
        }
        old_res = old->reservation_bytes;
        others = total >= old_res ? total - old_res : 0u;
    }
    size_t needed = sat_add_size(sat_add_size(others, old_res), new_res);
    if (total > FIRC_ADMIT_REGISTRY_BUDGET || needed > FIRC_ADMIT_REGISTRY_BUDGET) {
        return admit_fail_locked(a, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT, "budget",
                                 req->restart_old_uid, others, old_res, new_res, needed,
                                 "launch reservation %zu refused: others=%zu old=%zu new=%zu "
                                 "total=%zu budget=%zu", new_res, others, old_res, new_res, needed,
                                 FIRC_ADMIT_REGISTRY_BUDGET);
    }
    if (req->gate_ticket != 0) {
        if (!a->gate_held || a->gate_owner_ticket != req->gate_ticket) {
            return admit_fail_locked(a, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                     "gate_not_owned", req->restart_old_uid, others, old_res, new_res,
                                     needed, "launch gate ticket %llu is not the current gate owner",
                                     (unsigned long long)req->gate_ticket);
        }
        for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
            const admit_record_t *r = &a->records[i];
            if (r->active && r->owns_gate && r->gate_ticket == req->gate_ticket) {
                return admit_fail_locked(a, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                         "gate_already_bound", req->restart_old_uid, others, old_res,
                                         new_res, needed,
                                         "launch gate ticket %llu is already bound to uid %llu",
                                         (unsigned long long)req->gate_ticket,
                                         (unsigned long long)r->uid);
            }
        }
    }
    uint64_t hgen = firc_tunsnap_handle_generation(req->handle);
    firc_tunsnap_handle_t *held = NULL;
    firc_strategy_error_t serr;
    firc_err_t rr = firc_tunsnap_cache_retain(a->cache, req->handle, hgen, &held, &serr);
    if (rr != FIRC_OK) {
        firc_admit_refusal_kind_t kind = FIRC_ADMIT_REFUSE_ADMISSION;
        if (serr.kind == FIRC_STRATEGY_ERROR_SET_LIMIT) { kind = FIRC_ADMIT_REFUSE_SET_LIMIT; }
        else if (serr.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT) { kind = FIRC_ADMIT_REFUSE_DOC_LIMIT; }
        return admit_fail_locked(a, out, rr, kind, "handle_retain_failed", req->restart_old_uid,
                                 others, old_res, new_res, needed,
                                 "snapshot handle retain failed: %s",
                                 serr.why[0] != '\0' ? serr.why : "cache refused");
    }
    if (tun_new) {
        memset(tun, 0, sizeof *tun);
        tun->used = true;
        copy_id(tun->id, req->tunnel_id);
        tun->next_generation = 0;
    }
    tun->next_generation = new_gen;
    admit_record_t *rec = &a->records[rec_idx];
    memset(rec, 0, sizeof *rec);
    rec->active = true;
    rec->uid = ++a->next_uid;
    rec->generation = new_gen;
    copy_id(rec->tunnel_id, req->tunnel_id);
    rec->role = req->role;
    rec->estimate = *e;
    rec->reservation_bytes = new_res;
    rec->pid = 0;
    rec->state = FIRC_ADMIT_STATE_RESERVED;
    rec->handle = held;
    rec->handle_generation = hgen;
    rec->owns_gate = req->gate_ticket != 0;
    rec->gate_ticket = req->gate_ticket;
    a->total_reserved += new_res;
    if (a->total_reserved > a->peak_reserved) { a->peak_reserved = a->total_reserved; }
    a->total_acquired++;
    out->uid = rec->uid;
    out->generation = rec->generation;
    out->handle_generation = rec->handle_generation;
    out->role = rec->role;
    out->state = rec->state;
    out->reservation_bytes = rec->reservation_bytes;
    out->owns_gate = rec->owns_gate;
    out->gate_ticket = rec->gate_ticket;
    return admit_ok_locked(a, out);
}

firc_err_t firc_admit_launch_acquire(firc_admit_t *admit, const firc_admit_launch_req_t *req,
                                     firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    firc_err_t r = launch_acquire_locked(admit, req, out);
    if (r != FIRC_OK && out->refusal.kind != FIRC_ADMIT_REFUSE_NONE) {
        fill_refusal_ids_locked(admit, req != NULL ? req->tunnel_id : NULL,
                                req != NULL ? req->restart_old_uid : 0, &out->refusal);
    }
    pthread_mutex_unlock(&admit->lock);
    return r;
}

static firc_err_t lookup_transition_locked(firc_admit_t *a, firc_admit_result_t *out, uint64_t uid,
                                           uint64_t generation, pid_t pid, bool release_op,
                                           admit_record_t **rec_out) {
    if (uid == 0) {
        return RES_FAIL(a, out, FIRC_ERR_INVAL, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_argument",
                        "launch uid is zero");
    }
    admit_record_t *rec = find_record_locked(a, uid);
    if (rec == NULL) {
        if (release_op) { a->rejected_releases++; }
        else { a->rejected_transitions++; }
        return RES_FAIL(a, out, FIRC_ERR_NOENT, FIRC_ADMIT_REFUSE_ADMISSION, "foreign_release",
                        "no active launch record with uid %llu", (unsigned long long)uid);
    }
    if (rec->generation != generation) {
        if (release_op) { a->rejected_releases++; }
        else { a->rejected_transitions++; }
        return RES_FAIL(a, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "stale_generation",
                        "launch uid %llu generation %llu does not match current %llu",
                        (unsigned long long)uid, (unsigned long long)generation,
                        (unsigned long long)rec->generation);
    }
    if (pid != 0 && rec->pid != 0 && rec->pid != pid && rec->state != FIRC_ADMIT_STATE_REAPED) {
        if (release_op) { a->rejected_releases++; }
        else { a->rejected_transitions++; }
        return RES_FAIL(a, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "pid_mismatch",
                        "launch uid %llu pid %lld does not match recorded pid %lld",
                        (unsigned long long)uid, (long long)pid, (long long)rec->pid);
    }
    *rec_out = rec;
    return FIRC_OK;
}

firc_err_t firc_admit_launch_spawned(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                     pid_t pid, firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    admit_record_t *rec = NULL;
    firc_err_t r = lookup_transition_locked(admit, out, uid, generation, 0, false, &rec);
    if (r != FIRC_OK || rec == NULL) {
        if (r == FIRC_OK) {
            r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_record",
                         "launch transition lookup returned no record");
        }
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state != FIRC_ADMIT_STATE_RESERVED) {
        admit->rejected_transitions++;
        if (rec->state == FIRC_ADMIT_STATE_REAPED) { admit->double_releases++; }
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "launch uid %llu cannot be spawned from state %s",
                     (unsigned long long)uid, firc_admit_state_str(rec->state));
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (pid <= 0) {
        r = RES_FAIL(admit, out, FIRC_ERR_INVAL, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_pid",
                     "spawned pid must be positive");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    rec->pid = pid;
    rec->state = FIRC_ADMIT_STATE_SPAWNED;
    out->uid = rec->uid;
    out->generation = rec->generation;
    out->handle_generation = rec->handle_generation;
    out->role = rec->role;
    out->state = rec->state;
    out->reservation_bytes = rec->reservation_bytes;
    out->owns_gate = rec->owns_gate;
    out->gate_ticket = rec->gate_ticket;
    r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_launch_spawn_failed(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                          firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    admit_record_t *rec = NULL;
    firc_err_t r = lookup_transition_locked(admit, out, uid, generation, 0, true, &rec);
    if (r != FIRC_OK || rec == NULL) {
        if (r == FIRC_OK) {
            r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_record",
                         "launch transition lookup returned no record");
        }
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state == FIRC_ADMIT_STATE_REAPED) {
        admit->double_releases++;
        admit->rejected_releases++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "double_release",
                     "launch uid %llu was already released/reaped", (unsigned long long)uid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state != FIRC_ADMIT_STATE_RESERVED) {
        admit->rejected_releases++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "spawn failure only valid for reserved launch uid %llu (state %s)",
                     (unsigned long long)uid, firc_admit_state_str(rec->state));
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    firc_strategy_error_t serr;
    if (rec->handle != NULL &&
        firc_tunsnap_cache_release(admit->cache, rec->handle, rec->handle_generation, &serr) != FIRC_OK) {
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "handle_release_failed",
                     "snapshot handle release failed: %s",
                     serr.why[0] != '\0' ? serr.why : "cache refused");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    rec->handle = NULL;
    rec->handle_generation = 0;
    if (rec->owns_gate) { gate_release_internal_locked(admit, rec->gate_ticket); }
    rec->owns_gate = false;
    admit->total_reserved -= rec->reservation_bytes;
    rec->state = FIRC_ADMIT_STATE_REAPED;
    rec->pid = 0;
    admit->spawn_failures++;
    admit->total_released++;
    out->uid = rec->uid;
    out->generation = rec->generation;
    out->role = rec->role;
    out->state = rec->state;
    out->reservation_bytes = rec->reservation_bytes;
    out->owns_gate = false;
    r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_launch_ready(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                   pid_t pid, firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    admit_record_t *rec = NULL;
    firc_err_t r = lookup_transition_locked(admit, out, uid, generation, pid, false, &rec);
    if (r != FIRC_OK || rec == NULL) {
        if (r == FIRC_OK) {
            r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_record",
                         "launch transition lookup returned no record");
        }
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state == FIRC_ADMIT_STATE_REAPED) {
        admit->rejected_transitions++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "ready for reaped launch uid %llu is ignored", (unsigned long long)uid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state != FIRC_ADMIT_STATE_SPAWNED || rec->pid <= 0 || rec->pid != pid) {
        admit->rejected_transitions++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "ready requires spawned launch uid %llu with matching pid (state %s pid %lld, got %lld)",
                     (unsigned long long)uid, firc_admit_state_str(rec->state), (long long)rec->pid,
                     (long long)pid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    admit_tunnel_t *tun = find_tunnel_locked(admit, rec->tunnel_id);
    if (tun == NULL) {
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "tunnel_missing",
                     "no tunnel entry for launch uid %llu", (unsigned long long)uid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    firc_strategy_error_t serr;
    firc_tunsnap_handle_t *new_lg = NULL;
    if (firc_tunsnap_cache_retain(admit->cache, rec->handle, rec->handle_generation, &new_lg,
                                  &serr) != FIRC_OK) {
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "handle_retain_failed",
                     "last-good handle retain failed: %s",
                     serr.why[0] != '\0' ? serr.why : "cache refused");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (tun->has_last_good && tun->last_good != NULL) {
        if (firc_tunsnap_cache_release(admit->cache, tun->last_good, tun->last_good_handle_gen, &serr) !=
            FIRC_OK) {
            firc_strategy_error_t serr2;
            (void)firc_tunsnap_cache_release(admit->cache, new_lg, rec->handle_generation, &serr2);
            r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                         "handle_release_failed", "previous last-good release failed: %s",
                         serr.why[0] != '\0' ? serr.why : "cache refused");
            pthread_mutex_unlock(&admit->lock);
            return r;
        }
    }
    tun->used = true;
    copy_id(tun->id, rec->tunnel_id);
    tun->has_last_good = true;
    tun->last_good = new_lg;
    tun->last_good_handle_gen = rec->handle_generation;
    tun->last_good_launch_gen = rec->generation;
    tun->last_good_estimate = rec->estimate;
    rec->state = FIRC_ADMIT_STATE_READY;
    admit->total_ready++;
    if (rec->owns_gate) { gate_release_internal_locked(admit, rec->gate_ticket); }
    out->uid = rec->uid;
    out->generation = rec->generation;
    out->handle_generation = rec->handle_generation;
    out->role = rec->role;
    out->state = rec->state;
    out->reservation_bytes = rec->reservation_bytes;
    out->owns_gate = rec->owns_gate;
    out->gate_ticket = rec->gate_ticket;
    r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_launch_terminate(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                       pid_t pid, firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    admit_record_t *rec = NULL;
    firc_err_t r = lookup_transition_locked(admit, out, uid, generation, pid, false, &rec);
    if (r != FIRC_OK || rec == NULL) {
        if (r == FIRC_OK) {
            r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_record",
                         "launch transition lookup returned no record");
        }
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state == FIRC_ADMIT_STATE_REAPED) {
        admit->rejected_transitions++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "launch uid %llu was already reaped/released", (unsigned long long)uid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (pid <= 0 || rec->pid <= 0 || rec->pid != pid) {
        admit->rejected_transitions++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "pid_mismatch",
                     "terminate uid %llu requires positive matching pid (recorded %lld)",
                     (unsigned long long)uid, (long long)rec->pid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state == FIRC_ADMIT_STATE_TERMINATING) {
        /* idempotent: no release */
    } else if (rec->state == FIRC_ADMIT_STATE_SPAWNED || rec->state == FIRC_ADMIT_STATE_READY) {
        rec->state = FIRC_ADMIT_STATE_TERMINATING;
    } else {
        admit->rejected_transitions++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "launch uid %llu cannot terminate from state %s", (unsigned long long)uid,
                     firc_admit_state_str(rec->state));
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    out->uid = rec->uid;
    out->generation = rec->generation;
    out->handle_generation = rec->handle_generation;
    out->role = rec->role;
    out->state = rec->state;
    out->reservation_bytes = rec->reservation_bytes;
    out->owns_gate = rec->owns_gate;
    out->gate_ticket = rec->gate_ticket;
    r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_launch_reaping(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                     pid_t pid, firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    admit_record_t *rec = NULL;
    firc_err_t r = lookup_transition_locked(admit, out, uid, generation, pid, false, &rec);
    if (r != FIRC_OK || rec == NULL) {
        if (r == FIRC_OK) {
            r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_record",
                         "launch transition lookup returned no record");
        }
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state == FIRC_ADMIT_STATE_REAPED) {
        admit->rejected_transitions++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "launch uid %llu was already reaped/released", (unsigned long long)uid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (pid <= 0 || rec->pid <= 0 || rec->pid != pid) {
        admit->rejected_transitions++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "pid_mismatch",
                     "reaping uid %llu requires positive matching pid (recorded %lld)",
                     (unsigned long long)uid, (long long)rec->pid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state == FIRC_ADMIT_STATE_REAPING) {
        /* idempotent: no release */
    } else if (rec->state == FIRC_ADMIT_STATE_SPAWNED || rec->state == FIRC_ADMIT_STATE_READY ||
               rec->state == FIRC_ADMIT_STATE_TERMINATING) {
        rec->state = FIRC_ADMIT_STATE_REAPING;
    } else {
        admit->rejected_transitions++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "launch uid %llu cannot enter reaping from state %s", (unsigned long long)uid,
                     firc_admit_state_str(rec->state));
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    out->uid = rec->uid;
    out->generation = rec->generation;
    out->handle_generation = rec->handle_generation;
    out->role = rec->role;
    out->state = rec->state;
    out->reservation_bytes = rec->reservation_bytes;
    out->owns_gate = rec->owns_gate;
    out->gate_ticket = rec->gate_ticket;
    r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_launch_confirm_reap(firc_admit_t *admit, uint64_t uid, uint64_t generation,
                                          pid_t pid, firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    admit_record_t *rec = NULL;
    firc_err_t r = lookup_transition_locked(admit, out, uid, generation, pid, true, &rec);
    if (r != FIRC_OK || rec == NULL) {
        if (r == FIRC_OK) {
            r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_record",
                         "launch transition lookup returned no record");
        }
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state == FIRC_ADMIT_STATE_REAPED) {
        admit->double_releases++;
        admit->rejected_releases++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "double_release",
                     "launch uid %llu was already confirmed reaped/released",
                     (unsigned long long)uid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (rec->state == FIRC_ADMIT_STATE_RESERVED || rec->pid <= 0) {
        admit->rejected_releases++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "invalid_state",
                     "launch uid %llu has no child pid (state %s); use spawn_failed",
                     (unsigned long long)uid, firc_admit_state_str(rec->state));
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (pid <= 0 || rec->pid != pid) {
        admit->rejected_releases++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "pid_mismatch",
                     "confirm_reap uid %llu pid %lld does not match recorded pid %lld",
                     (unsigned long long)uid, (long long)pid, (long long)rec->pid);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    firc_strategy_error_t serr;
    if (rec->handle != NULL &&
        firc_tunsnap_cache_release(admit->cache, rec->handle, rec->handle_generation, &serr) != FIRC_OK) {
        admit->rejected_releases++;
        r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION, "handle_release_failed",
                     "launch snapshot handle release failed: %s",
                     serr.why[0] != '\0' ? serr.why : "cache refused");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    rec->handle = NULL;
    rec->handle_generation = 0;
    if (rec->owns_gate) { gate_release_internal_locked(admit, rec->gate_ticket); }
    rec->owns_gate = false;
    admit->total_reserved -= rec->reservation_bytes;
    rec->state = FIRC_ADMIT_STATE_REAPED;
    admit->total_released++;
    out->uid = rec->uid;
    out->generation = rec->generation;
    out->role = rec->role;
    out->state = rec->state;
    out->reservation_bytes = rec->reservation_bytes;
    out->owns_gate = false;
    r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_tunnel_forget(firc_admit_t *admit, const char *tunnel_id,
                                    firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    if (!valid_tunnel_id(tunnel_id)) {
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_INVAL, FIRC_ADMIT_REFUSE_ADMISSION,
                                "invalid_argument", "tunnel forget requires a valid tunnel id");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (tunnel_has_live_record_locked(admit, tunnel_id)) {
        admit->rejected_transitions++;
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                "tunnel_busy",
                                "tunnel %s still has a non-reaped launch reservation",
                                tunnel_id);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    admit_tunnel_t *t = find_tunnel_locked(admit, tunnel_id);
    if (t != NULL) {
        if (t->has_last_good && t->last_good != NULL) {
            firc_strategy_error_t serr;
            if (firc_tunsnap_cache_release(admit->cache, t->last_good, t->last_good_handle_gen, &serr) !=
                FIRC_OK) {
                firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                        "handle_release_failed", "last-good release failed: %s",
                                        serr.why[0] != '\0' ? serr.why : "cache refused");
                pthread_mutex_unlock(&admit->lock);
                return r;
            }
        }
        memset(t, 0, sizeof *t);
    }
    firc_err_t r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_shutdown(firc_admit_t *admit, firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    for (size_t i = 0; i < FIRC_ADMIT_MAX_RECORDS; i++) {
        const admit_record_t *r = &admit->records[i];
        if (r->active && r->state != FIRC_ADMIT_STATE_REAPED) {
            firc_err_t rr = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                     "live_reservations",
                                     "cannot shut down: launch uid %llu is still %s",
                                     (unsigned long long)r->uid, firc_admit_state_str(r->state));
            pthread_mutex_unlock(&admit->lock);
            return rr;
        }
    }
    firc_strategy_error_t serr;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_TUNNELS; i++) {
        admit_tunnel_t *t = &admit->tunnels[i];
        if (t->used && t->has_last_good && t->last_good != NULL) {
            if (firc_tunsnap_cache_release(admit->cache, t->last_good, t->last_good_handle_gen,
                                           &serr) != FIRC_OK) {
                firc_err_t rr = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                         "handle_release_failed", "last-good release failed: %s",
                                         serr.why[0] != '\0' ? serr.why : "cache refused");
                pthread_mutex_unlock(&admit->lock);
                return rr;
            }
        }
        memset(t, 0, sizeof *t);
    }
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS; i++) { memset(&admit->waiters[i], 0, sizeof admit->waiters[i]); }
    if (admit->gate_held) {
        admit->gate_held = false;
        admit->gate_owner_ticket = 0;
        admit->gate_released_count++;
    }
    temp_clear_locked(admit);
    firc_err_t r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

/* ---- single-flight gate and temporary budget ---------------------------- */

firc_err_t firc_admit_gate_acquire(firc_admit_t *admit, uint64_t now_ms, uint32_t wait_ms,
                                   firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    if (wait_ms > FIRC_ADMIT_GATE_WAIT_MAX_MS) {
        out->err = FIRC_ERR_INVAL;
        out->gate_status = FIRC_ADMIT_GATE_ERROR;
        return FIRC_ERR_INVAL;
    }
    pthread_mutex_lock(&admit->lock);
    purge_expired_waiters_locked(admit, now_ms);
    size_t queued = queued_waiters_locked(admit);
    if (!admit->gate_held && queued == 0) {
        if (admit->next_ticket == UINT64_MAX) {
            firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                    "gate_ticket_exhausted", "single-flight gate ticket counter exhausted");
            out->gate_status = FIRC_ADMIT_GATE_ERROR;
            pthread_mutex_unlock(&admit->lock);
            return r;
        }
        uint64_t ticket = ++admit->next_ticket;
        admit->gate_held = true;
        admit->gate_owner_ticket = ticket;
        admit->gate_acquired_count++;
        out->gate_status = FIRC_ADMIT_GATE_ACQUIRED;
        out->gate_ticket = ticket;
        out->retry_ms = 0;
        out->uid = 0;
        firc_err_t r = admit_ok_locked(admit, out);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (wait_ms == 0) {
        admit->gate_busy_count++;
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_AGAIN, FIRC_ADMIT_REFUSE_BUSY, "gate_busy",
                                "single-flight D2 decode gate held by ticket %llu (%zu waiting)",
                                (unsigned long long)admit->gate_owner_ticket, queued);
        out->gate_status = FIRC_ADMIT_GATE_BUSY;
        out->gate_ticket = 0;
        out->retry_ms = 0;
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    size_t wi = waiter_free_slot_locked(admit);
    if (wi == FIRC_ADMIT_MAX_WAITERS) {
        admit->gate_busy_count++;
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_AGAIN, FIRC_ADMIT_REFUSE_BUSY,
                                "wait_queue_full", "single-flight wait queue is full (%u waiters)",
                                FIRC_ADMIT_MAX_WAITERS);
        out->gate_status = FIRC_ADMIT_GATE_BUSY;
        out->gate_ticket = 0;
        out->retry_ms = 0;
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (admit->next_ticket == UINT64_MAX) {
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                "gate_ticket_exhausted", "single-flight gate ticket counter exhausted");
        out->gate_status = FIRC_ADMIT_GATE_ERROR;
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    uint64_t ticket = ++admit->next_ticket;
    admit_waiter_t *w = &admit->waiters[wi];
    memset(w, 0, sizeof *w);
    w->used = true;
    w->queued = true;
    w->ticket = ticket;
    w->seq = ++admit->next_waiter_seq;
    w->deadline_ms = sat_add_u64(now_ms, (uint64_t)wait_ms);
    size_t qnow = queued_waiters_locked(admit);
    if (qnow > admit->wait_queue_peak) { admit->wait_queue_peak = qnow; }
    out->gate_status = FIRC_ADMIT_GATE_WAITING;
    out->gate_ticket = ticket;
    out->retry_ms = wait_ms;
    firc_err_t r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

static bool waiter_is_earliest_locked(const firc_admit_t *a, const admit_waiter_t *target) {
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS; i++) {
        const admit_waiter_t *w = &a->waiters[i];
        if (w != target && w->used && w->queued && w->seq < target->seq) { return false; }
    }
    return true;
}

firc_err_t firc_admit_gate_poll(firc_admit_t *admit, uint64_t ticket, uint64_t now_ms,
                                firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    purge_expired_waiters_locked(admit, now_ms);
    if (admit->gate_held && admit->gate_owner_ticket == ticket && ticket != 0) {
        out->gate_status = FIRC_ADMIT_GATE_ACQUIRED;
        out->gate_ticket = ticket;
        out->retry_ms = 0;
        firc_err_t r = admit_ok_locked(admit, out);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    admit_waiter_t *w = NULL;
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS; i++) {
        if (admit->waiters[i].used && admit->waiters[i].ticket == ticket && ticket != 0) {
            w = &admit->waiters[i];
            break;
        }
    }
    if (w == NULL) {
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_NOENT, FIRC_ADMIT_REFUSE_ADMISSION,
                                "unknown_gate_ticket", "gate ticket %llu is not known",
                                (unsigned long long)ticket);
        out->gate_status = FIRC_ADMIT_GATE_ERROR;
        out->gate_ticket = ticket;
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (w->expired) {
        w->used = false;
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_TIMEOUT, FIRC_ADMIT_REFUSE_BUSY, "wait_timeout",
                                "single-flight gate wait expired for ticket %llu",
                                (unsigned long long)ticket);
        out->gate_status = FIRC_ADMIT_GATE_BUSY;
        out->gate_ticket = ticket;
        out->retry_ms = 0;
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (!w->queued) {
        w->used = false;
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                "invalid_gate_ticket", "gate ticket %llu is not queued",
                                (unsigned long long)ticket);
        out->gate_status = FIRC_ADMIT_GATE_ERROR;
        out->gate_ticket = ticket;
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (!admit->gate_held && waiter_is_earliest_locked(admit, w)) {
        w->used = false;
        admit->gate_held = true;
        admit->gate_owner_ticket = ticket;
        admit->gate_acquired_count++;
        out->gate_status = FIRC_ADMIT_GATE_ACQUIRED;
        out->gate_ticket = ticket;
        out->retry_ms = 0;
        firc_err_t r = admit_ok_locked(admit, out);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    uint64_t remaining = w->deadline_ms > now_ms ? w->deadline_ms - now_ms : 0u;
    if (remaining > UINT32_MAX) { remaining = UINT32_MAX; }
    out->gate_status = FIRC_ADMIT_GATE_WAITING;
    out->gate_ticket = ticket;
    out->retry_ms = (uint32_t)remaining;
    firc_err_t r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_gate_release(firc_admit_t *admit, uint64_t ticket, firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    if (!admit->gate_held) {
        admit->rejected_transitions++;
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                "double_gate_release", "single-flight gate is not held");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (ticket == 0 || admit->gate_owner_ticket != ticket) {
        admit->rejected_transitions++;
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                "foreign_gate_release",
                                "gate ticket %llu does not own the single-flight gate (owner %llu)",
                                (unsigned long long)ticket,
                                (unsigned long long)admit->gate_owner_ticket);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    gate_release_internal_locked(admit, ticket);
    out->gate_ticket = ticket;
    out->gate_status = FIRC_ADMIT_GATE_ACQUIRED;
    out->owns_gate = false;
    firc_err_t r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_temp_enter(firc_admit_t *admit, uint64_t gate_ticket, size_t transport_bytes,
                                 size_t workspace_bytes, size_t workspace_limit,
                                 firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    if (gate_ticket == 0 || !admit->gate_held || admit->gate_owner_ticket != gate_ticket) {
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                "gate_not_owned",
                                "temp budget requires the current single-flight gate owner ticket");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (admit->temp_active) {
        firc_err_t r = admit_fail_locked(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                         "temp_busy", 0u, 0u, 0u, transport_bytes,
                                         admit->temp_total_bytes,
                                         "temporary launch budget already active: transport=%zu "
                                         "workspace=%zu total=%zu",
                                         admit->temp_transport_bytes, admit->temp_workspace_bytes,
                                         admit->temp_total_bytes);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (transport_bytes > FIRC_ADMIT_TRANSPORT_MAX) {
        firc_err_t r = admit_fail_locked(admit, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                         "temp_transport_limit", 0u, 0u, 0u, transport_bytes,
                                         transport_bytes,
                                         "transport buffer %zu exceeds %zu bytes", transport_bytes,
                                         FIRC_ADMIT_TRANSPORT_MAX);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (workspace_bytes > workspace_limit) {
        firc_err_t r = admit_fail_locked(admit, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                         "temp_workspace_limit", 0u, 0u, 0u, workspace_bytes,
                                         workspace_bytes,
                                         "decode workspace %zu exceeds reserve estimate %zu bytes",
                                         workspace_bytes, workspace_limit);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (workspace_bytes > SIZE_MAX - transport_bytes) {
        firc_err_t r = admit_fail_locked(admit, out, FIRC_ERR_LIMIT, FIRC_ADMIT_REFUSE_SET_LIMIT,
                                         "temp_workspace_limit", 0u, 0u, 0u, workspace_bytes,
                                         SIZE_MAX, "temporary launch budget total overflows size_t");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    admit->temp_active = true;
    admit->temp_owner_ticket = gate_ticket;
    admit->temp_transport_bytes = transport_bytes;
    admit->temp_workspace_bytes = workspace_bytes;
    admit->temp_total_bytes = transport_bytes + workspace_bytes;
    if (admit->temp_transport_bytes > admit->temp_peak_transport_bytes) {
        admit->temp_peak_transport_bytes = admit->temp_transport_bytes;
    }
    if (admit->temp_workspace_bytes > admit->temp_peak_workspace_bytes) {
        admit->temp_peak_workspace_bytes = admit->temp_workspace_bytes;
    }
    if (admit->temp_total_bytes > admit->temp_peak_total_bytes) {
        admit->temp_peak_total_bytes = admit->temp_total_bytes;
    }
    admit->temp_enters++;
    out->gate_ticket = gate_ticket;
    firc_err_t r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}

firc_err_t firc_admit_temp_leave(firc_admit_t *admit, uint64_t gate_ticket, firc_admit_result_t *out) {
    firc_admit_result_t sink;
    if (out == NULL) { out = &sink; }
    memset(out, 0, sizeof *out);
    if (admit == NULL) { out->err = FIRC_ERR_INVAL; return FIRC_ERR_INVAL; }
    pthread_mutex_lock(&admit->lock);
    if (!admit->temp_active) {
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                "temp_not_active", "temporary launch budget is not active");
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    if (gate_ticket == 0 || admit->temp_owner_ticket != gate_ticket) {
        firc_err_t r = RES_FAIL(admit, out, FIRC_ERR_STATE, FIRC_ADMIT_REFUSE_ADMISSION,
                                "temp_foreign_owner",
                                "ticket %llu does not own the active temporary launch budget (owner %llu)",
                                (unsigned long long)gate_ticket,
                                (unsigned long long)admit->temp_owner_ticket);
        pthread_mutex_unlock(&admit->lock);
        return r;
    }
    temp_clear_locked(admit);
    out->gate_ticket = gate_ticket;
    firc_err_t r = admit_ok_locked(admit, out);
    pthread_mutex_unlock(&admit->lock);
    return r;
}
