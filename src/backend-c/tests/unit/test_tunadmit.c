#include "greatest.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "firc/err.h"
#include "firc/strategy.h"
#include "firc/tunadmit.h"
#include "firc/tunsnap.h"

#define MIB ((size_t)1024u * 1024u)
#define KIB ((size_t)1024u)
#define SNAP_A "snap-A01"
#define SNAP_B "snap-B02"
#define SNAP_C "snap-C03"
#define SNAP_LEN 8u

typedef struct fixture {
    firc_tunsnap_cache_t *cache;
    firc_admit_t *adm;
} fixture_t;

static int fx_init(fixture_t *fx) {
    memset(fx, 0, sizeof *fx);
    fx->cache = firc_tunsnap_cache_new();
    ASSERT(fx->cache != NULL);
    fx->adm = firc_admit_new(fx->cache);
    ASSERT(fx->adm != NULL);
    PASS();
}

static void fx_free(fixture_t *fx) {
    firc_admit_free(fx->adm);
    fx->adm = NULL;
    firc_tunsnap_cache_free(fx->cache);
    fx->cache = NULL;
}

static int new_handle(fixture_t *fx, const char *bytes, firc_tunsnap_handle_t **out) {
    firc_tunsnap_handle_t *h = NULL;
    firc_strategy_error_t err;
    *out = NULL;
    ASSERT_EQ(SNAP_LEN, strlen(bytes));
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(fx->cache, (const uint8_t *)bytes, SNAP_LEN, &h, &err));
    ASSERT(h != NULL);
    *out = h;
    PASS();
}

#define NEW_HANDLE(var, fx, bytes)          \
    firc_tunsnap_handle_t *var = NULL;      \
    CHECK_CALL(new_handle((fx), (bytes), &(var)))

static int drop_handle_gen(fixture_t *fx, const firc_tunsnap_handle_t *h, uint64_t gen) {
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(fx->cache, h, gen, &err));
    PASS();
}

static int drop_handle(fixture_t *fx, const firc_tunsnap_handle_t *h) {
    CHECK_CALL(drop_handle_gen(fx, h, firc_tunsnap_handle_generation(h)));
    PASS();
}

static firc_snapshot_reserve_t est(size_t resident, size_t d2) {
    firc_snapshot_reserve_t e;
    memset(&e, 0, sizeof e);
    e.resident_bytes = resident;
    e.d2_resident_bytes = d2;
    e.entries = 71;
    e.d2_documents = 0;
    e.serialized_bytes = SNAP_LEN;
    return e;
}

static firc_admit_launch_req_t launch_req(const char *tunnel, firc_admit_role_t role, size_t resident,
                                          size_t d2, const firc_tunsnap_handle_t *h) {
    firc_admit_launch_req_t r;
    memset(&r, 0, sizeof r);
    (void)snprintf(r.tunnel_id, sizeof r.tunnel_id, "%s", tunnel);
    r.role = role;
    r.estimate = est(resident, d2);
    r.handle = h;
    return r;
}

static firc_admit_ledger_t ledger_of(fixture_t *fx) {
    firc_admit_ledger_t l;
    firc_admit_ledger_snapshot(fx->adm, &l);
    return l;
}

static int kill_reap_pid(fixture_t *fx, uint64_t uid, uint64_t gen, pid_t pid) {
    firc_admit_result_t r;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx->adm, uid, gen, pid, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_TERMINATING, r.state);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx->adm, uid, gen, pid, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_REAPING, r.state);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx->adm, uid, gen, pid, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_REAPED, r.state);
    PASS();
}

static int spawn_ready_pid(fixture_t *fx, uint64_t uid, uint64_t gen, pid_t pid) {
    firc_admit_result_t r;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx->adm, uid, gen, pid, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_SPAWNED, r.state);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx->adm, uid, gen, pid, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_READY, r.state);
    PASS();
}

TEST full_lifecycle_budget_retention_and_reap_release(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    uint64_t hgen = firc_tunsnap_handle_generation(h);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    ASSERT_EQ(1u, firc_tunsnap_cache_count(fx.cache));

    firc_admit_plan_t plan;
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t1", 0, 1u * MIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_FRESH, plan.branch);
    ASSERT(plan.old_uid == 0 && !plan.old_found);
    ASSERT_EQ(0u, plan.others_bytes);
    ASSERT_EQ(0u, plan.old_reserve_bytes);
    ASSERT_EQ(1u * MIB, plan.new_reserve_bytes);
    ASSERT_EQ(1u * MIB, plan.overlap_total_bytes);
    ASSERT_EQ(1u * MIB, plan.stop_first_total_bytes);
    ASSERT(plan.overlap_fits && plan.stop_first_fits);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_NONE, plan.refusal.kind);

    firc_admit_launch_req_t req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 128u * KIB, h);
    firc_admit_result_t r;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uid = r.uid;
    uint64_t gen = r.generation;
    ASSERT(uid > 0 && gen == 1);
    ASSERT_EQ(hgen, r.handle_generation);
    ASSERT_EQ(FIRC_ADMIT_STATE_RESERVED, r.state);
    ASSERT_EQ(FIRC_ADMIT_ROLE_NEW, r.role);
    ASSERT_EQ(1u * MIB, r.reservation_bytes);
    ASSERT(!r.owns_gate);
    firc_admit_ledger_t l = ledger_of(&fx);
    ASSERT_EQ(FIRC_ADMIT_REGISTRY_BUDGET, l.budget_bytes);
    ASSERT_EQ(1u * MIB, l.total_reserved_bytes);
    ASSERT_EQ(3u * MIB, l.free_bytes);
    ASSERT_EQ(1u, l.reserved_records);
    ASSERT_EQ(1u, l.total_acquired);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h)); /* fixture ref + launch ref */

    firc_admit_record_t rec;
    ASSERT(firc_admit_record_get(fx.adm, uid, &rec));
    ASSERT(rec.active && rec.reservation_held);
    ASSERT_EQ(uid, rec.uid);
    ASSERT_EQ(gen, rec.generation);
    ASSERT_STR_EQ("t1", rec.tunnel_id);
    ASSERT_EQ(FIRC_ADMIT_ROLE_NEW, rec.role);
    ASSERT_EQ(FIRC_ADMIT_STATE_RESERVED, rec.state);
    ASSERT_EQ(0, rec.pid);
    ASSERT_EQ(1u * MIB, rec.reservation_bytes);
    ASSERT_EQ(128u * KIB, rec.d2_resident_bytes);
    ASSERT_EQ((size_t)SNAP_LEN, rec.serialized_bytes);
    ASSERT_EQ(71u, rec.entries);
    ASSERT(rec.handle == h && rec.handle_generation == hgen);
    ASSERT(!rec.owns_gate);

    /* Spawn marks the real pid and keeps the reservation; bad pid is refused. */
    ASSERT_EQ(FIRC_ERR_INVAL, firc_admit_launch_spawned(fx.adm, uid, gen, 0, &r));
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, uid, gen, 4321, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_SPAWNED, r.state);
    ASSERT(firc_admit_record_get(fx.adm, uid, &rec));
    ASSERT_EQ(4321, rec.pid);
    ASSERT_EQ(FIRC_ADMIT_STATE_SPAWNED, rec.state);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);

    /* Ready with wrong pid does nothing; correct ready keeps reservation and commits last-good. */
    ASSERT(firc_admit_launch_ready(fx.adm, uid, gen, 9999, &r) != FIRC_OK);
    l = ledger_of(&fx);
    ASSERT_EQ(1u * MIB, l.total_reserved_bytes);
    firc_admit_last_good_t lg;
    ASSERT(!firc_admit_last_good_get(fx.adm, "t1", &lg));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx.adm, uid, gen, 4321, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_READY, r.state);
    l = ledger_of(&fx);
    ASSERT_EQ(1u * MIB, l.total_reserved_bytes);
    ASSERT_EQ(1u, l.ready_records);
    ASSERT_EQ(1u, l.last_good_refs);
    ASSERT_EQ(3u, firc_tunsnap_handle_refcount(h)); /* fixture + launch + last-good */
    ASSERT(firc_admit_last_good_get(fx.adm, "t1", &lg));
    ASSERT(lg.present && lg.handle == h && lg.handle_generation == hgen);
    ASSERT_EQ(gen, lg.launch_generation);
    ASSERT_EQ(1u * MIB, lg.reservation_bytes);
    ASSERT_EQ(1u * MIB, lg.estimate.resident_bytes);

    /* Kill/reaping/waits never release; only confirmed reap does. */
    ASSERT(firc_admit_launch_terminate(fx.adm, uid, gen, 1, &r) != FIRC_OK);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uid, gen, 4321, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_TERMINATING, r.state);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uid, gen, 4321, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_TERMINATING, r.state);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx.adm, uid, gen, 4321, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_REAPING, r.state);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx.adm, uid, gen, 4321, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_REAPING, r.state);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    l = ledger_of(&fx);
    uint64_t rejected_before = l.rejected_releases;
    ASSERT(firc_admit_launch_confirm_reap(fx.adm, uid, gen + 1, 4321, &r) != FIRC_OK);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_ADMISSION, r.refusal.kind);
    ASSERT_STR_EQ("admission", firc_admit_refusal_kind_str(r.refusal.kind));
    ASSERT_STR_EQ("stale_generation", r.refusal.code);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uid, gen, 4321, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_REAPED, r.state);
    l = ledger_of(&fx);
    ASSERT_EQ(0u, l.total_reserved_bytes);
    ASSERT_EQ(FIRC_ADMIT_REGISTRY_BUDGET, l.free_bytes);
    ASSERT_EQ(l.rejected_releases, rejected_before + 1u);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h)); /* fixture + last-good */
    ASSERT(firc_admit_last_good_get(fx.adm, "t1", &lg));
    ASSERT(lg.present && lg.handle == h);
    ASSERT(firc_admit_record_get(fx.adm, uid, &rec));
    ASSERT(rec.active && !rec.reservation_held && rec.state == FIRC_ADMIT_STATE_REAPED);
    ASSERT(rec.handle == NULL && rec.pid == 4321);

    /* Double reap rejected without underflow, no handle ref change. */
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_confirm_reap(fx.adm, uid, gen, 4321, &r));
    ASSERT_STR_EQ("double_release", r.refusal.code);
    l = ledger_of(&fx);
    ASSERT_EQ(0u, l.total_reserved_bytes);
    ASSERT_EQ(FIRC_ADMIT_REGISTRY_BUDGET, l.free_bytes);
    ASSERT(l.double_releases >= 1u);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h));
    ASSERT(firc_admit_shutdown(fx.adm, &r) == FIRC_OK);
    ASSERT(firc_admit_is_clean(fx.adm));
    /* last-good was released by shutdown; only fixture ref remains. */
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    ASSERT(!firc_admit_last_good_get(fx.adm, "t1", &lg));
    CHECK_CALL(drop_handle_gen(&fx, h, hgen));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST budget_exact_boundaries_mixed_sizes_and_variable_registries(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_result_t r;

    /* 2 MiB D1-only + 1.5 MiB D1+D2 + 0.5 MiB = exactly 4 MiB. */
    firc_admit_launch_req_t req = launch_req("big", FIRC_ADMIT_ROLE_NEW, 2u * MIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t u_big = r.uid, g_big = r.generation;
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, u_big, g_big, 1001, &r));
    req = launch_req("mid", FIRC_ADMIT_ROLE_NEW, 1536u * KIB, 256u * KIB, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t u_mid = r.uid, g_mid = r.generation;
    ASSERT_EQ(3584u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, u_mid, g_mid, 1002, &r));
    req = launch_req("small", FIRC_ADMIT_ROLE_NEW, 512u * KIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t u_small = r.uid, g_small = r.generation;
    ASSERT_EQ(4u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(0u, ledger_of(&fx).free_bytes);

    /* +1 byte refused with structured SET_LIMIT/budget and ledger details. */
    req = launch_req("over", FIRC_ADMIT_ROLE_NEW, 1, 0, h);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_EQ(0u, r.uid);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, r.refusal.kind);
    ASSERT_STR_EQ("SET_LIMIT", firc_admit_refusal_kind_str(r.refusal.kind));
    ASSERT_STR_EQ("budget", r.refusal.code);
    ASSERT(r.refusal.why[0] != '\0');
    ASSERT_EQ(4u * MIB, r.refusal.ledger.total_reserved_bytes);
    ASSERT_EQ(4u * MIB, r.refusal.ledger.budget_bytes);
    ASSERT_EQ(0u, r.refusal.ledger.free_bytes);
    ASSERT_EQ(4u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(3u, ledger_of(&fx).reserved_records);
    ASSERT(firc_tunsnap_handle_refcount(h) == 4u); /* fixture + 3 launches */

    /* Hold through ready; reservation stays. Then reap one and retry exactly. */
    CHECK_CALL(spawn_ready_pid(&fx, u_small, g_small, 1003));
    ASSERT_EQ(4u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, ledger_of(&fx).last_good_refs);
    ASSERT(firc_admit_launch_acquire(fx.adm, &req, &r) == FIRC_ERR_LIMIT);
    CHECK_CALL(kill_reap_pid(&fx, u_small, g_small, 1003));
    ASSERT_EQ(3584u * KIB, ledger_of(&fx).total_reserved_bytes);
    req = launch_req("over", FIRC_ADMIT_ROLE_NEW, 512u * KIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t u_retry = r.uid, g_retry = r.generation;
    ASSERT_EQ(4u * MIB, ledger_of(&fx).total_reserved_bytes);
    CHECK_CALL(kill_reap_pid(&fx, u_big, g_big, 1001));
    CHECK_CALL(kill_reap_pid(&fx, u_mid, g_mid, 1002));
    /* Retry record was RESERVED (never spawned): spawn_failed releases immediately. */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawn_failed(fx.adm, u_retry, g_retry, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, ledger_of(&fx).spawn_failures);
    /* last-good for "small" still held; forget and release. */
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "small", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST variable_small_registries_fit_more_and_hold_at_budget(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    uint64_t uids[8], gens[8];
    for (unsigned i = 0; i < 8u; i++) {
        char tun[16];
        (void)snprintf(tun, sizeof tun, "s%u", i);
        firc_admit_launch_req_t req = launch_req(tun, FIRC_ADMIT_ROLE_NEW, 512u * KIB, 64u * KIB, h);
        firc_admit_result_t r;
        ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
        uids[i] = r.uid;
        gens[i] = r.generation;
        CHECK_CALL(spawn_ready_pid(&fx, uids[i], gens[i], (pid_t)(200 + i)));
    }
    firc_admit_ledger_t l = ledger_of(&fx);
    ASSERT_EQ(4u * MIB, l.total_reserved_bytes);
    ASSERT_EQ(8u, l.ready_records);
    ASSERT_EQ(8u, l.last_good_refs);
    ASSERT_EQ(8u, l.reserved_records);
    /* 8 launches + 8 last-good per tunnel + fixture ref share one handle. */
    ASSERT_EQ(17u, firc_tunsnap_handle_refcount(h));
    ASSERT_EQ(1u, firc_tunsnap_cache_count(fx.cache));

    char tun[16];
    (void)snprintf(tun, sizeof tun, "s%u", 8u);
    firc_admit_launch_req_t req = launch_req(tun, FIRC_ADMIT_ROLE_NEW, 1, 0, h);
    firc_admit_result_t r;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_STR_EQ("budget", r.refusal.code);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, r.refusal.kind);
    ASSERT_EQ(4u * MIB, r.refusal.ledger.total_reserved_bytes);

    /* Reap one holding tunnel: space becomes exactly one small registry. */
    CHECK_CALL(kill_reap_pid(&fx, uids[0], gens[0], 200));
    ASSERT_EQ(3584u * KIB, ledger_of(&fx).total_reserved_bytes);
    req = launch_req(tun, FIRC_ADMIT_ROLE_NEW, 512u * KIB, 64u * KIB, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t u9 = r.uid, g9 = r.generation;
    ASSERT_EQ(4u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawn_failed(fx.adm, u9, g9, &r));
    for (unsigned i = 1; i < 8u; i++) {
        CHECK_CALL(kill_reap_pid(&fx, uids[i], gens[i], (pid_t)(200 + i)));
    }
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(8u, ledger_of(&fx).last_good_refs);
    for (unsigned i = 0; i < 9u; i++) {
        char t2[16];
        (void)snprintf(t2, sizeof t2, "s%u", i);
        ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, t2, &r));
    }
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST spawn_failure_immediate_release_and_double_reject(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_result_t r;
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 1000, 0, &r));
    uint64_t gate = r.gate_ticket;
    ASSERT_EQ(FIRC_ADMIT_GATE_ACQUIRED, r.gate_status);
    ASSERT(gate > 0);
    firc_admit_launch_req_t req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 128u * KIB, h);
    req.gate_ticket = gate;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uid = r.uid, gen = r.generation;
    ASSERT(r.owns_gate);
    ASSERT_EQ(gate, r.gate_ticket);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h));
    ASSERT_EQ(FIRC_OK, firc_admit_temp_enter(fx.adm, gate, 1024u, 512u * KIB, 1u * MIB, &r));
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT(ledger_of(&fx).temp_active);

    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawn_failed(fx.adm, uid, gen, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_REAPED, r.state);
    firc_admit_ledger_t l = ledger_of(&fx);
    ASSERT_EQ(0u, l.total_reserved_bytes);
    ASSERT_EQ(4u * MIB, l.free_bytes);
    ASSERT_EQ(1u, l.spawn_failures);
    ASSERT_EQ(1u, l.total_released);
    ASSERT(!l.gate_held);
    ASSERT_EQ(0u, l.gate_owner_ticket);
    ASSERT(!l.temp_active);
    ASSERT_EQ(0u, l.temp_total_bytes);
    ASSERT(l.temp_leaves >= 1u);
    ASSERT(l.gate_released_count >= 1u);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    firc_admit_record_t rec;
    ASSERT(firc_admit_record_get(fx.adm, uid, &rec));
    ASSERT(rec.active && !rec.reservation_held && rec.state == FIRC_ADMIT_STATE_REAPED);
    ASSERT(rec.handle == NULL && rec.pid == 0);

    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_spawn_failed(fx.adm, uid, gen, &r));
    ASSERT_STR_EQ("double_release", r.refusal.code);
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    l = ledger_of(&fx);
    ASSERT(l.double_releases >= 1u && l.rejected_releases >= 1u);
    /* Re-spawn of the reaped record is rejected. */
    ASSERT(firc_admit_launch_spawned(fx.adm, uid, gen, 77, &r) != FIRC_OK);
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST double_foreign_stale_pid_and_reserved_release_matrix(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_result_t r;
    firc_admit_launch_req_t req = launch_req("ta", FIRC_ADMIT_ROLE_OLD, 1u * MIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t ua = r.uid, ga = r.generation;
    req = launch_req("tb", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t ub = r.uid, gb = r.generation;
    req = launch_req("tc", FIRC_ADMIT_ROLE_NEW, 512u * KIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uc = r.uid, gc = r.generation;
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(4u, firc_tunsnap_handle_refcount(h)); /* fixture + 3 launches */

    CHECK_CALL(spawn_ready_pid(&fx, ua, ga, 10));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, ub, gb, 20, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx.adm, ub, gb, 20, &r));

    /* Foreign/stale/pid mismatch reserve rejections never change totals. */
    uint64_t rejected = ledger_of(&fx).rejected_releases;
    ASSERT_EQ(FIRC_ERR_NOENT, firc_admit_launch_confirm_reap(fx.adm, 999999, 1, 10, &r));
    ASSERT_STR_EQ("foreign_release", r.refusal.code);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_confirm_reap(fx.adm, ua, ga + 1, 10, &r));
    ASSERT_STR_EQ("stale_generation", r.refusal.code);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_confirm_reap(fx.adm, ua, ga, 99, &r));
    ASSERT_STR_EQ("pid_mismatch", r.refusal.code);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_confirm_reap(fx.adm, uc, gc, 1, &r));
    ASSERT_STR_EQ("invalid_state", r.refusal.code);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_spawn_failed(fx.adm, ua, ga, &r));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_admit_launch_confirm_reap(fx.adm, 0, ga, 10, &r));
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(6u, firc_tunsnap_handle_refcount(h)); /* fixture + 3 launches + 2 last-good */
    ASSERT_EQ(ledger_of(&fx).rejected_releases, rejected + 5u);
    /* Stale ready for reaped/wrong-state launch is ignored (no release/swap). */
    ASSERT(firc_admit_launch_ready(fx.adm, ua, ga, 10, &r) != FIRC_OK);
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);

    /* Spawn-failed releases reserved C only; wrong generation still rejected. */
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_spawn_failed(fx.adm, uc, gc + 1, &r));
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawn_failed(fx.adm, uc, gc, &r));
    ASSERT_EQ(2048u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(5u, firc_tunsnap_handle_refcount(h)); /* fixture + A/B launch + lastgood A/B */

    /* Reap A: releases its 1 MiB ref, last-good A survives independently. */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, ua, ga, 10, &r));
    ASSERT_EQ(1024u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(4u, firc_tunsnap_handle_refcount(h)); /* fixture + B launch + lastgood A + lastgood B */
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_confirm_reap(fx.adm, ua, ga, 10, &r));
    ASSERT_STR_EQ("double_release", r.refusal.code);
    ASSERT_EQ(1024u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, ub, gb, 20, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(3u, firc_tunsnap_handle_refcount(h)); /* fixture + lastgood A + lastgood B */
    ASSERT_EQ(2u, ledger_of(&fx).last_good_refs);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_confirm_reap(fx.adm, ub, gb, 20, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);

    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "ta", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "tb", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "tc", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST single_flight_two_launches_wait_busy_timeout_and_release_rules(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_result_t r;

    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 1000, 0, &r));
    uint64_t g1 = r.gate_ticket;
    ASSERT_EQ(FIRC_ADMIT_GATE_ACQUIRED, r.gate_status);
    firc_admit_ledger_t l = ledger_of(&fx);
    ASSERT(l.gate_held && l.gate_owner_ticket == g1);

    /* Immediate second acquire is explicit BUSY with ledger; no state change. */
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_admit_gate_acquire(fx.adm, 1000, 0, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_BUSY, r.gate_status);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_BUSY, r.refusal.kind);
    ASSERT_STR_EQ("busy", firc_admit_refusal_kind_str(r.refusal.kind));
    ASSERT_STR_EQ("gate_busy", r.refusal.code);
    ASSERT_EQ(0u, r.gate_ticket);
    l = ledger_of(&fx);
    ASSERT_EQ(1u, l.gate_busy_count);
    ASSERT(l.gate_held && l.gate_owner_ticket == g1);
    ASSERT_EQ(1u, l.gate_acquired_count);
    ASSERT_EQ(0u, l.total_acquired);

    /* Bounded waiter: WAITING with remaining time, then timeout via caller clock. */
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 1000, 500, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_WAITING, r.gate_status);
    uint64_t w1 = r.gate_ticket;
    ASSERT(w1 > 0 && w1 != g1 && r.retry_ms == 500);
    ASSERT_EQ(1u, ledger_of(&fx).gate_wait_queue);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_poll(fx.adm, w1, 1200, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_WAITING, r.gate_status);
    ASSERT_EQ(300u, r.retry_ms);
    ASSERT_EQ(FIRC_ERR_TIMEOUT, firc_admit_gate_poll(fx.adm, w1, 1500, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_BUSY, r.gate_status);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_BUSY, r.refusal.kind);
    ASSERT_STR_EQ("wait_timeout", r.refusal.code);
    l = ledger_of(&fx);
    ASSERT_EQ(1u, l.gate_timeout_count);
    ASSERT_EQ(0u, l.gate_wait_queue);
    ASSERT(l.gate_held && l.gate_owner_ticket == g1);
    ASSERT_EQ(FIRC_ERR_NOENT, firc_admit_gate_poll(fx.adm, w1, 1500, &r));
    ASSERT_STR_EQ("unknown_gate_ticket", r.refusal.code);

    /* FIFO waiter grant after owner release, plus foreign/double gate release rejection. */
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 1600, 1000, &r));
    uint64_t w2 = r.gate_ticket;
    ASSERT_EQ(FIRC_ADMIT_GATE_WAITING, r.gate_status);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 1600, 1000, &r));
    uint64_t w3 = r.gate_ticket;
    ASSERT_EQ(FIRC_ADMIT_GATE_WAITING, r.gate_status);
    ASSERT_EQ(2u, ledger_of(&fx).gate_wait_queue);
    ASSERT_EQ(2u, ledger_of(&fx).gate_wait_queue_peak);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_gate_release(fx.adm, 999999, &r));
    ASSERT_STR_EQ("foreign_gate_release", r.refusal.code);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_release(fx.adm, g1, &r));
    ASSERT(!ledger_of(&fx).gate_held);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_poll(fx.adm, w2, 1700, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_ACQUIRED, r.gate_status);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_poll(fx.adm, w3, 1700, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_WAITING, r.gate_status);
    ASSERT(r.retry_ms > 0);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_gate_release(fx.adm, g1, &r));
    ASSERT_STR_EQ("foreign_gate_release", r.refusal.code);
    /* w3 remains queued behind w2; releasing w2 does not grant it until polled. */
    ASSERT_EQ(FIRC_OK, firc_admit_gate_release(fx.adm, w2, &r));
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_gate_release(fx.adm, w2, &r));
    ASSERT_STR_EQ("double_gate_release", r.refusal.code);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_poll(fx.adm, w3, 1700, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_ACQUIRED, r.gate_status);

    /* Two-launch scenario: bind w3 to launch A, second gate request waits, A
     * ready releases gate; second launches and holds gate until confirmed reap. */
    firc_admit_launch_req_t req = launch_req("ta", FIRC_ADMIT_ROLE_OLD, 1u * MIB, 128u * KIB, h);
    req.gate_ticket = w3;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t ua = r.uid, ga = r.generation;
    ASSERT(r.owns_gate && r.gate_ticket == w3);
    ASSERT_EQ(FIRC_OK, firc_admit_temp_enter(fx.adm, w3, 1024u, 256u * KIB, 1u * MIB, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, ua, ga, 301, &r));
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_admit_gate_acquire(fx.adm, 2000, 0, &r));
    ASSERT_STR_EQ("gate_busy", r.refusal.code);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 2000, 1000, &r));
    uint64_t wb = r.gate_ticket;
    ASSERT_EQ(FIRC_ADMIT_GATE_WAITING, r.gate_status);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes); /* second launch not reserved yet */
    ASSERT_EQ(FIRC_OK, firc_admit_gate_poll(fx.adm, wb, 2100, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_WAITING, r.gate_status);
    ASSERT_EQ(900u, r.retry_ms);

    /* A ready -> gate/temp released, A reservation retained. */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx.adm, ua, ga, 301, &r));
    ASSERT_EQ(FIRC_ADMIT_STATE_READY, r.state);
    ASSERT(!r.owns_gate);
    l = ledger_of(&fx);
    ASSERT(!l.gate_held);
    ASSERT(!l.temp_active);
    ASSERT_EQ(1u, l.temp_enters);
    ASSERT(l.temp_leaves >= 1u);
    ASSERT_EQ(1u * MIB, l.total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_poll(fx.adm, wb, 2200, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_ACQUIRED, r.gate_status);
    ASSERT(ledger_of(&fx).gate_held && ledger_of(&fx).gate_owner_ticket == wb);

    /* B reserved separately, fails before ready; gate held through kill/reap. */
    req = launch_req("tb", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 128u * KIB, h);
    req.gate_ticket = wb;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t ub = r.uid, gb = r.generation;
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_temp_enter(fx.adm, wb, 1024u, 512u * KIB, 1u * MIB, &r));
    ASSERT(ledger_of(&fx).temp_active);
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, ub, gb, 302, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, ub, gb, 302, &r));
    ASSERT(ledger_of(&fx).gate_held);
    ASSERT(ledger_of(&fx).temp_active);
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx.adm, ub, gb, 302, &r));
    ASSERT(ledger_of(&fx).gate_held);
    ASSERT(ledger_of(&fx).temp_active);
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, ub, gb, 302, &r));
    ASSERT(!ledger_of(&fx).gate_held);
    ASSERT(!ledger_of(&fx).temp_active);
    ASSERT_EQ(0u, ledger_of(&fx).temp_total_bytes);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes); /* A keeps its reservation */
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_gate_release(fx.adm, wb, &r));
    ASSERT_STR_EQ("double_gate_release", r.refusal.code);

    /* A was ready; failure after ready is ordinary reap (reservation released only on reap). */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, ua, ga, 301, &r));
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, ua, ga, 301, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, ledger_of(&fx).last_good_refs);
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "ta", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST gate_wait_queue_bounded_and_ready_auto_release(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_result_t r;
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 10, 0, &r));
    uint64_t owner = r.gate_ticket;
    uint64_t tickets[FIRC_ADMIT_MAX_WAITERS];
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS; i++) {
        ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 10, 60000, &r));
        ASSERT_EQ(FIRC_ADMIT_GATE_WAITING, r.gate_status);
        tickets[i] = r.gate_ticket;
    }
    ASSERT_EQ(FIRC_ADMIT_MAX_WAITERS, ledger_of(&fx).gate_wait_queue);
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_admit_gate_acquire(fx.adm, 20, 100, &r));
    ASSERT_EQ(FIRC_ADMIT_GATE_BUSY, r.gate_status);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_BUSY, r.refusal.kind);
    ASSERT_STR_EQ("wait_queue_full", r.refusal.code);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_admit_gate_acquire(fx.adm, 20, FIRC_ADMIT_GATE_WAIT_MAX_MS + 1u, &r));
    /* Expire and consume all waiters; none ever acquires concurrently. */
    for (size_t i = 0; i < FIRC_ADMIT_MAX_WAITERS; i++) {
        ASSERT_EQ(FIRC_ERR_TIMEOUT, firc_admit_gate_poll(fx.adm, tickets[i], 70000, &r));
        ASSERT_EQ(FIRC_ADMIT_GATE_BUSY, r.gate_status);
        ASSERT_EQ(FIRC_ADMIT_REFUSE_BUSY, r.refusal.kind);
        ASSERT_STR_EQ("wait_timeout", r.refusal.code);
    }
    ASSERT_EQ(0u, ledger_of(&fx).gate_wait_queue);
    ASSERT(ledger_of(&fx).gate_held && ledger_of(&fx).gate_owner_ticket == owner);
    ASSERT_EQ(FIRC_ADMIT_MAX_WAITERS, ledger_of(&fx).gate_timeout_count);

    /* Launch bound to owner: ready auto-releases gate and active temp budget. */
    firc_admit_launch_req_t req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 0, h);
    req.gate_ticket = owner;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uid = r.uid, gen = r.generation;
    ASSERT(r.owns_gate);
    ASSERT_EQ(FIRC_OK, firc_admit_temp_enter(fx.adm, owner, 2u * MIB, 1u * MIB, 1u * MIB, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, uid, gen, 77, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx.adm, uid, gen, 77, &r));
    ASSERT(!r.owns_gate);
    firc_admit_ledger_t l = ledger_of(&fx);
    ASSERT(!l.gate_held);
    ASSERT(!l.temp_active);
    ASSERT_EQ(0u, l.temp_total_bytes);
    ASSERT_EQ(1u * MIB, l.total_reserved_bytes);
    ASSERT_EQ(3u * MIB, l.temp_peak_total_bytes);
    firc_admit_record_t rec;
    ASSERT(firc_admit_record_get(fx.adm, uid, &rec));
    ASSERT(!rec.owns_gate);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uid, gen, 77, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uid, gen, 77, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "t1", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST temp_budget_separate_accounted_limits_and_release(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_result_t r;

    /* Temp budget requires current gate ownership. */
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_temp_enter(fx.adm, 0, 1, 0, 0, &r));
    ASSERT_STR_EQ("gate_not_owned", r.refusal.code);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 100, 0, &r));
    uint64_t g1 = r.gate_ticket;
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_temp_enter(fx.adm, g1 + 1, 1, 0, 0, &r));
    ASSERT_STR_EQ("gate_not_owned", r.refusal.code);

    /* Max transport 2 MiB + workspace <= estimate 1 MiB; separate from resident. */
    ASSERT_EQ(FIRC_OK, firc_admit_temp_enter(fx.adm, g1, 2u * MIB, 1u * MIB, 1u * MIB, &r));
    firc_admit_ledger_t l = ledger_of(&fx);
    ASSERT(l.temp_active && l.temp_owner_ticket == g1);
    ASSERT_EQ(2u * MIB, l.temp_transport_bytes);
    ASSERT_EQ(1u * MIB, l.temp_workspace_bytes);
    ASSERT_EQ(3u * MIB, l.temp_total_bytes);
    ASSERT_EQ(3u * MIB, l.temp_peak_total_bytes);
    ASSERT_EQ(2u * MIB, l.temp_transport_max);
    ASSERT_EQ(0u, l.total_reserved_bytes);
    ASSERT_EQ(4u * MIB, l.free_bytes);
    ASSERT_EQ(1u, l.temp_enters);

    /* Resident 4 MiB still fits alongside active temp budget: budgets are separate. */
    firc_admit_launch_req_t req = launch_req("big", FIRC_ADMIT_ROLE_NEW, 4u * MIB, 0, h);
    req.gate_ticket = g1;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uid = r.uid, gen = r.generation;
    l = ledger_of(&fx);
    ASSERT_EQ(4u * MIB, l.total_reserved_bytes);
    ASSERT_EQ(0u, l.free_bytes);
    ASSERT(l.temp_active);
    ASSERT_EQ(3u * MIB, l.temp_total_bytes);
    /* At most one active temp set; second enter refused without touching peaks. */
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_temp_enter(fx.adm, g1, 1024, 1024, 4u * MIB, &r));
    ASSERT_STR_EQ("temp_busy", r.refusal.code);
    ASSERT_EQ(1u, ledger_of(&fx).temp_enters);
    ASSERT_EQ(4u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(3u * MIB, ledger_of(&fx).temp_peak_total_bytes);

    /* Ready releases gate and temp; resident reservation remains 4 MiB. */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, uid, gen, 501, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx.adm, uid, gen, 501, &r));
    l = ledger_of(&fx);
    ASSERT(!l.gate_held && !l.temp_active);
    ASSERT_EQ(0u, l.temp_total_bytes);
    ASSERT_EQ(4u * MIB, l.total_reserved_bytes);
    ASSERT_EQ(3u * MIB, l.temp_peak_total_bytes);
    ASSERT_EQ(2u * MIB, l.temp_peak_transport_bytes);
    ASSERT_EQ(1u * MIB, l.temp_peak_workspace_bytes);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_temp_leave(fx.adm, g1, &r));
    ASSERT_STR_EQ("temp_not_active", r.refusal.code);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uid, gen, 501, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uid, gen, 501, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "big", &r));

    /* Explicit limits and foreign/double leave rejection. */
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 200, 0, &r));
    uint64_t g2 = r.gate_ticket;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_temp_enter(fx.adm, g2, 2u * MIB + 1u, 0, 0, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, r.refusal.kind);
    ASSERT_STR_EQ("temp_transport_limit", r.refusal.code);
    ASSERT(!ledger_of(&fx).temp_active);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_temp_enter(fx.adm, g2, 0, 1u * MIB + 1u, 1u * MIB, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, r.refusal.kind);
    ASSERT_STR_EQ("temp_workspace_limit", r.refusal.code);
    ASSERT(!ledger_of(&fx).temp_active);
    ASSERT_EQ(FIRC_OK, firc_admit_temp_enter(fx.adm, g2, 0, 0, 0, &r));
    ASSERT(ledger_of(&fx).temp_active);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_temp_leave(fx.adm, g2 + 1, &r));
    ASSERT_STR_EQ("temp_foreign_owner", r.refusal.code);
    ASSERT(ledger_of(&fx).temp_active);
    ASSERT_EQ(FIRC_OK, firc_admit_temp_leave(fx.adm, g2, &r));
    ASSERT(!ledger_of(&fx).temp_active);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_temp_leave(fx.adm, g2, &r));
    ASSERT_STR_EQ("temp_not_active", r.refusal.code);
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_release(fx.adm, g2, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST restart_matrix_overlap_stop_first_refusal_and_boundaries(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_result_t r;
    firc_admit_plan_t plan;

    /* Old tunnel "t" 1 MiB ready, other "o" 2 MiB ready => total 3 MiB, others 2 MiB. */
    firc_admit_launch_req_t req = launch_req("t", FIRC_ADMIT_ROLE_OLD, 1u * MIB, 128u * KIB, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uold = r.uid, gold = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uold, gold, 11));
    req = launch_req("o", FIRC_ADMIT_ROLE_OLD, 2u * MIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uoth = r.uid, goth = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uoth, goth, 12));
    ASSERT_EQ(3u * MIB, ledger_of(&fx).total_reserved_bytes);

    /* overlap exact 4 MiB: others 2 + old 1 + new 1 = 4 fits. */
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t", uold, 1u * MIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_OVERLAP, plan.branch);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_NONE, plan.refusal.kind);
    ASSERT(plan.old_found && plan.old_uid == uold);
    ASSERT_EQ(2u * MIB, plan.others_bytes);
    ASSERT_EQ(1u * MIB, plan.old_reserve_bytes);
    ASSERT_EQ(1u * MIB, plan.new_reserve_bytes);
    ASSERT_EQ(4u * MIB, plan.overlap_total_bytes);
    ASSERT_EQ(3u * MIB, plan.stop_first_total_bytes);
    ASSERT(plan.overlap_fits && plan.stop_first_fits);
    ASSERT_EQ(FIRC_ADMIT_REGISTRY_BUDGET, plan.budget_bytes);
    ASSERT_EQ(3u * MIB, plan.total_reserved_bytes);
    ASSERT_STR_EQ("overlap", firc_admit_branch_str(plan.branch));

    /* overlap 4.5 > 4, stop-first max(1,1.5)+2 = 3.5 <= 4. */
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t", uold, 1536u * KIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_STOP_REAP_FIRST, plan.branch);
    ASSERT(!plan.overlap_fits && plan.stop_first_fits);
    ASSERT_EQ(4608u * KIB, plan.overlap_total_bytes);
    ASSERT_EQ(3584u * KIB, plan.stop_first_total_bytes);
    ASSERT_STR_EQ("stop_reap_first", firc_admit_branch_str(plan.branch));

    /* overlap 5 > 4, stop-first 2 + max(1,2) = 4 exact. */
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t", uold, 2u * MIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_STOP_REAP_FIRST, plan.branch);
    ASSERT_EQ(5u * MIB, plan.overlap_total_bytes);
    ASSERT_EQ(4u * MIB, plan.stop_first_total_bytes);

    /* +1 refuses before stopping old; plan is pure (no ledger counter mutation). */
    firc_admit_ledger_t before = ledger_of(&fx);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_plan_restart(fx.adm, "t", uold, 2u * MIB + 1u, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_REFUSED, plan.branch);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, plan.refusal.kind);
    ASSERT_STR_EQ("budget", plan.refusal.code);
    ASSERT_STR_EQ("refused", firc_admit_branch_str(plan.branch));
    ASSERT_EQ(4u * MIB + 1u, plan.stop_first_total_bytes);
    ASSERT_EQ(2u * MIB, plan.others_bytes);
    ASSERT_EQ(1u * MIB, plan.old_reserve_bytes);
    ASSERT_EQ(2u * MIB + 1u, plan.new_reserve_bytes);
    ASSERT_EQ(4u * MIB + 1u, plan.refusal.needed_bytes);
    ASSERT_EQ(4u * MIB, plan.refusal.budget_bytes);
    ASSERT_EQ(3u * MIB, plan.refusal.ledger.total_reserved_bytes);
    /* Structured identifiers are populated as proposed diagnostics on refusal. */
    ASSERT_EQ(uold, plan.refusal.old_uid);
    ASSERT_EQ(gold, plan.refusal.old_generation);
    ASSERT(plan.refusal.new_uid > 0);
    ASSERT_EQ(gold + 1, plan.refusal.generation);
    firc_admit_ledger_t after = ledger_of(&fx);
    ASSERT_EQ(before.total_reserved_bytes, after.total_reserved_bytes);
    ASSERT_EQ(before.total_refused, after.total_refused);
    ASSERT_EQ(before.total_acquired, after.total_acquired);
    firc_admit_record_t rec;
    ASSERT(firc_admit_record_get(fx.adm, uold, &rec));
    ASSERT(rec.state == FIRC_ADMIT_STATE_READY && rec.reservation_bytes == 1u * MIB);

    /* Atomic overlap acquire re-checks budget and refuses +1 leaving old untouched. */
    req = launch_req("t", FIRC_ADMIT_ROLE_NEW, 2u * MIB + 1u, 0, h);
    req.restart_old_uid = uold;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_STR_EQ("budget", r.refusal.code);
    ASSERT_EQ(uold, r.refusal.old_uid);
    ASSERT_EQ(gold, r.refusal.old_generation);
    ASSERT(r.refusal.new_uid > 0);
    ASSERT_EQ(gold + 1, r.refusal.generation);
    ASSERT_EQ(3u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(2u, ledger_of(&fx).reserved_records);
    ASSERT(firc_admit_record_get(fx.adm, uold, &rec));
    ASSERT(rec.state == FIRC_ADMIT_STATE_READY && rec.reservation_bytes == 1u * MIB);

    /* Unknown/stale old uid refused. */
    ASSERT_EQ(FIRC_ERR_NOENT, firc_admit_plan_restart(fx.adm, "t", 999999, 1u * MIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_ADMISSION, plan.refusal.kind);
    ASSERT_STR_EQ("old_not_found", plan.refusal.code);
    ASSERT_EQ(999999u, plan.refusal.old_uid);
    ASSERT_EQ(0u, plan.refusal.old_generation);
    ASSERT(plan.refusal.new_uid > 0);
    ASSERT_EQ(gold + 1, plan.refusal.generation);
    ASSERT_EQ(FIRC_ERR_NOENT, firc_admit_plan_restart(fx.adm, "o", uold, 1u * MIB, &plan));
    ASSERT_STR_EQ("old_not_found", plan.refusal.code);
    ASSERT_EQ(uold, plan.refusal.old_uid);
    ASSERT_EQ(gold, plan.refusal.old_generation);
    ASSERT(plan.refusal.new_uid > 0);
    ASSERT_EQ(goth + 1, plan.refusal.generation);

    /* Fresh plan with occupied budget. */
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_plan_restart(fx.adm, "x", 0, 1u * MIB + 1u, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_REFUSED, plan.branch);
    ASSERT_STR_EQ("budget", plan.refusal.code);
    ASSERT_EQ(4u * MIB + 1u, plan.overlap_total_bytes);

    /* Stop-first when new is smaller than old: others=3, old=1, new=0.5 => stop=4. */
    CHECK_CALL(kill_reap_pid(&fx, uoth, goth, 12));
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t", uold, 3u * MIB - 512u * KIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_OVERLAP, plan.branch); /* 1 + (2.5) = 3.5 exactly-ish */
    /* Cleanup old + last-good. */
    CHECK_CALL(kill_reap_pid(&fx, uold, gold, 11));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "t", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "o", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));

    /* Second setup for stop-first with smaller new: others 3 MiB, old 1 MiB. */
    req = launch_req("t", FIRC_ADMIT_ROLE_OLD, 1u * MIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uold2 = r.uid, gold2 = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uold2, gold2, 21));
    req = launch_req("o", FIRC_ADMIT_ROLE_OLD, 3u * MIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uoth2 = r.uid, goth2 = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uoth2, goth2, 22));
    ASSERT_EQ(4u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t", uold2, 512u * KIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_STOP_REAP_FIRST, plan.branch);
    ASSERT_EQ(3u * MIB, plan.others_bytes);
    ASSERT_EQ(1u * MIB, plan.old_reserve_bytes);
    ASSERT_EQ(512u * KIB, plan.new_reserve_bytes);
    ASSERT_EQ(4u * MIB, plan.stop_first_total_bytes);
    ASSERT(plan.overlap_total_bytes > FIRC_ADMIT_REGISTRY_BUDGET);
    ASSERT(plan.stop_first_total_bytes <= FIRC_ADMIT_REGISTRY_BUDGET);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_plan_restart(fx.adm, "t", uold2, 1u * MIB + 1u, &plan));
    ASSERT_STR_EQ("budget", plan.refusal.code);

    CHECK_CALL(kill_reap_pid(&fx, uold2, gold2, 21));
    CHECK_CALL(kill_reap_pid(&fx, uoth2, goth2, 22));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "t", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "o", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST restart_overlap_failure_old_stays_and_success_last_good_refcounts(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h1, &fx, SNAP_A);
    uint64_t gen_h1 = firc_tunsnap_handle_generation(h1);
    firc_admit_result_t r;
    firc_admit_launch_req_t req = launch_req("t", FIRC_ADMIT_ROLE_OLD, 1u * MIB, 128u * KIB, h1);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uold = r.uid, gold = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uold, gold, 101));
    ASSERT_EQ(3u, firc_tunsnap_handle_refcount(h1)); /* fixture + old launch + last-good */
    CHECK_CALL(drop_handle_gen(&fx, h1, gen_h1)); /* fixture drops; old + last-good remain */
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h1));
    ASSERT_EQ(1u, firc_tunsnap_cache_count(fx.cache));

    NEW_HANDLE(h2, &fx, SNAP_B);
    uint64_t gen_h2 = firc_tunsnap_handle_generation(h2);
    ASSERT_EQ(2u, firc_tunsnap_cache_count(fx.cache));
    firc_admit_plan_t plan;
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t", uold, 1536u * KIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_OVERLAP, plan.branch);

    /* Overlap launch N1: old stays READY with its own reservation, new fails before ready. */
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 1000, 0, &r));
    uint64_t g1 = r.gate_ticket;
    req = launch_req("t", FIRC_ADMIT_ROLE_NEW, 1536u * KIB, 256u * KIB, h2);
    req.gate_ticket = g1;
    req.restart_old_uid = uold;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t unew = r.uid, gnew = r.generation;
    ASSERT(unew != uold && gnew > gold);
    ASSERT(r.owns_gate);
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h2)); /* fixture + new launch */
    CHECK_CALL(drop_handle_gen(&fx, h2, gen_h2)); /* fixture drops; new launch only */
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h2));
    ASSERT_EQ(2u, ledger_of(&fx).reserved_records);
    ASSERT_EQ(1u, ledger_of(&fx).last_good_refs);
    firc_admit_last_good_t lg;
    firc_admit_record_t rec;
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h1 && lg.launch_generation == gold);

    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, unew, gnew, 202, &r));
    /* A delayed/stale READY naming the old generation is rejected and never
     * confirms the new launch, releases a reservation or swaps last-good. */
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_launch_ready(fx.adm, uold, gold, 101, &r));
    ASSERT_STR_EQ("invalid_state", r.refusal.code);
    ASSERT(firc_admit_record_get(fx.adm, unew, &rec));
    ASSERT(rec.state == FIRC_ADMIT_STATE_SPAWNED && rec.reservation_bytes == 1536u * KIB);
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h1 && lg.launch_generation == gold);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, unew, gnew, 202, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx.adm, unew, gnew, 202, &r));
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT(ledger_of(&fx).gate_held);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, unew, gnew, 202, &r));
    /* Overlap rollback outcome: old stays live, keeps reservation, no restart/swap. */
    ASSERT(firc_admit_record_get(fx.adm, uold, &rec));
    ASSERT(rec.state == FIRC_ADMIT_STATE_READY && rec.reservation_bytes == 1u * MIB);
    ASSERT_EQ(1u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT(!ledger_of(&fx).gate_held);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h1)); /* old launch + last-good */
    ASSERT(!firc_tunsnap_handle_is_active(h2)); /* new handle refcount hit 0 */
    ASSERT_EQ(1u, firc_tunsnap_cache_count(fx.cache));
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h1 && lg.launch_generation == gold);

    /* New content again and second overlap launch N2 succeeds -> last-good swaps. */
    NEW_HANDLE(h3, &fx, SNAP_B);
    uint64_t gen_h3 = firc_tunsnap_handle_generation(h3);
    ASSERT_EQ(2u, firc_tunsnap_cache_count(fx.cache));
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 2000, 0, &r));
    uint64_t g2 = r.gate_ticket;
    req = launch_req("t", FIRC_ADMIT_ROLE_NEW, 1536u * KIB, 256u * KIB, h3);
    req.gate_ticket = g2;
    req.restart_old_uid = uold;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t unew2 = r.uid, gnew2 = r.generation;
    ASSERT(unew2 != unew && gnew2 > gnew);
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);
    CHECK_CALL(drop_handle_gen(&fx, h3, gen_h3));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h3));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, unew2, gnew2, 203, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx.adm, unew2, gnew2, 203, &r));
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes); /* both kept */
    ASSERT(firc_admit_record_get(fx.adm, uold, &rec));
    ASSERT(rec.state == FIRC_ADMIT_STATE_READY && rec.reservation_bytes == 1u * MIB);
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h3 && lg.launch_generation == gnew2);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h1)); /* old launch only; last-good ref released */
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h3)); /* new launch + last-good */
    ASSERT(firc_tunsnap_handle_is_active(h1));
    ASSERT_EQ(2u, firc_tunsnap_cache_count(fx.cache));
    ASSERT(!ledger_of(&fx).gate_held);

    /* Third generation refused before spawn while old process still alive (old launch holds h1). */
    firc_strategy_error_t serr;
    firc_tunsnap_handle_t *h4 = NULL;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_tunsnap_cache_acquire(fx.cache, (const uint8_t *)SNAP_C, SNAP_LEN,
                                                        &h4, &serr));
    ASSERT(h4 == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, serr.kind);
    ASSERT_EQ(2560u * KIB, ledger_of(&fx).total_reserved_bytes);

    /* Old confirmed reaped releases its reservation and last launch ref -> h1 freed. */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uold, gold, 101, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx.adm, uold, gold, 101, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uold, gold, 101, &r));
    ASSERT_EQ(1536u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT(!firc_tunsnap_handle_is_active(h1));
    ASSERT_EQ(1u, firc_tunsnap_cache_count(fx.cache));
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h3));
    NEW_HANDLE(h4b, &fx, SNAP_C);
    ASSERT_EQ(2u, firc_tunsnap_cache_count(fx.cache));
    CHECK_CALL(drop_handle(&fx, h4b));
    ASSERT_EQ(1u, firc_tunsnap_cache_count(fx.cache));

    /* New process after ready fails/restarts ordinarily; last-good remains h3. */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, unew2, gnew2, 203, &r));
    ASSERT_EQ(1536u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, unew2, gnew2, 203, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h3)); /* last-good only */
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h3 && lg.launch_generation == gnew2);
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "t", &r));
    ASSERT(!firc_tunsnap_handle_is_active(h3));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    fx_free(&fx);
    PASS();
}

TEST restart_stop_reap_first_rollback_and_success_last_good(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    firc_admit_result_t r;
    firc_admit_plan_t plan;
    firc_admit_last_good_t lg;

    /* Setup: old "t" 1 MiB ready, other "o" 2 MiB ready (3 MiB total). */
    NEW_HANDLE(h1, &fx, SNAP_A);
    uint64_t h1gen = firc_tunsnap_handle_generation(h1);
    firc_admit_launch_req_t req = launch_req("t", FIRC_ADMIT_ROLE_OLD, 1u * MIB, 128u * KIB, h1);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uold = r.uid, gold = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uold, gold, 11));
    req = launch_req("o", FIRC_ADMIT_ROLE_OLD, 2u * MIB, 0, h1);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uoth = r.uid, goth = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uoth, goth, 12));
    CHECK_CALL(drop_handle_gen(&fx, h1, h1gen));
    ASSERT_EQ(4u, firc_tunsnap_handle_refcount(h1)); /* old + o + 2 last-good */
    ASSERT_EQ(3u * MIB, ledger_of(&fx).total_reserved_bytes);

    NEW_HANDLE(h2, &fx, SNAP_B);
    uint64_t h2gen = firc_tunsnap_handle_generation(h2);
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t", uold, 1536u * KIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_STOP_REAP_FIRST, plan.branch);

    /* Stop/reap old first; last-good h1 survives via last-good table + other "o". */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uold, gold, 11, &r));
    ASSERT_EQ(3u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx.adm, uold, gold, 11, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uold, gold, 11, &r));
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(3u, firc_tunsnap_handle_refcount(h1)); /* o + 2 last-good */
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h1 && lg.reservation_bytes == 1u * MIB);

    /* New N reserved in freed space, spawns, fails before ready: only N released. */
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 100, 0, &r));
    uint64_t g1 = r.gate_ticket;
    req = launch_req("t", FIRC_ADMIT_ROLE_NEW, 1536u * KIB, 256u * KIB, h2);
    req.gate_ticket = g1;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t unew = r.uid, gnew = r.generation;
    ASSERT(gnew > gold && unew != uold);
    ASSERT_EQ(3584u * KIB, ledger_of(&fx).total_reserved_bytes);
    CHECK_CALL(drop_handle_gen(&fx, h2, h2gen));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h2));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, unew, gnew, 21, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, unew, gnew, 21, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx.adm, unew, gnew, 21, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, unew, gnew, 21, &r));
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT(!ledger_of(&fx).gate_held);
    ASSERT(!firc_tunsnap_handle_is_active(h2));
    ASSERT_EQ(1u, firc_tunsnap_cache_count(fx.cache)); /* h1 only */
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h1 && lg.launch_generation == gold);
    ASSERT_EQ(3u, firc_tunsnap_handle_refcount(h1));

    /* Rollback from last-good with a fresh separate reservation. */
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 200, 0, &r));
    uint64_t g2 = r.gate_ticket;
    firc_admit_launch_req_t rb;
    memset(&rb, 0, sizeof rb);
    (void)snprintf(rb.tunnel_id, sizeof rb.tunnel_id, "%s", "t");
    rb.role = FIRC_ADMIT_ROLE_ROLLBACK;
    rb.estimate = lg.estimate;
    rb.handle = lg.handle;
    rb.gate_ticket = g2;
    ASSERT_EQ(1u * MIB, rb.estimate.resident_bytes);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &rb, &r));
    uint64_t urb = r.uid, grb = r.generation;
    ASSERT(r.role == FIRC_ADMIT_ROLE_ROLLBACK);
    ASSERT(urb != unew && urb != uold && grb > gnew);
    ASSERT(r.owns_gate);
    ASSERT_EQ(3u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(4u, firc_tunsnap_handle_refcount(h1));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, urb, grb, 22, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx.adm, urb, grb, 22, &r));
    ASSERT_EQ(3u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT(!ledger_of(&fx).gate_held);
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h1 && lg.launch_generation == grb);
    ASSERT_EQ(4u, firc_tunsnap_handle_refcount(h1)); /* rollback launch + last-good + o + last-good o */
    ASSERT(!firc_tunsnap_handle_is_active(h2)); /* new handle freed after its reap */

    /* Cleanup rollback run and other tunnel. */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, urb, grb, 22, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, urb, grb, 22, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uoth, goth, 12, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uoth, goth, 12, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(2u, ledger_of(&fx).last_good_refs);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h1)); /* last-good t + last-good o */
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "t", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "o", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    ASSERT(!firc_tunsnap_handle_is_active(h1));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST restart_stop_first_success_commits_new_last_good(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    firc_admit_result_t r;
    firc_admit_plan_t plan;
    firc_admit_last_good_t lg;
    NEW_HANDLE(h1, &fx, SNAP_A);
    uint64_t h1gen = firc_tunsnap_handle_generation(h1);
    firc_admit_launch_req_t req = launch_req("t", FIRC_ADMIT_ROLE_OLD, 1u * MIB, 128u * KIB, h1);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uold = r.uid, gold = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uold, gold, 11));
    req = launch_req("o", FIRC_ADMIT_ROLE_OLD, 2u * MIB, 0, h1);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uoth = r.uid, goth = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, uoth, goth, 12));
    CHECK_CALL(drop_handle_gen(&fx, h1, h1gen));
    ASSERT_EQ(4u, firc_tunsnap_handle_refcount(h1)); /* old + o + 2 last-good */
    ASSERT_EQ(FIRC_OK, firc_admit_plan_restart(fx.adm, "t", uold, 1536u * KIB, &plan));
    ASSERT_EQ(FIRC_ADMIT_BRANCH_STOP_REAP_FIRST, plan.branch);

    /* Stop/reap old first, release old reservation, last-good stays immutable. */
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uold, gold, 11, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_reaping(fx.adm, uold, gold, 11, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uold, gold, 11, &r));
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(3u, firc_tunsnap_handle_refcount(h1)); /* o + last-good t + last-good o */
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h1 && lg.launch_generation == gold);

    NEW_HANDLE(h2, &fx, SNAP_B);
    uint64_t h2gen = firc_tunsnap_handle_generation(h2);
    ASSERT_EQ(FIRC_OK, firc_admit_gate_acquire(fx.adm, 100, 0, &r));
    uint64_t g1 = r.gate_ticket;
    req = launch_req("t", FIRC_ADMIT_ROLE_NEW, 1536u * KIB, 256u * KIB, h2);
    req.gate_ticket = g1;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t unew = r.uid, gnew = r.generation;
    ASSERT(gnew > gold && unew != uold);
    ASSERT(r.owns_gate);
    ASSERT_EQ(3584u * KIB, ledger_of(&fx).total_reserved_bytes);
    CHECK_CALL(drop_handle_gen(&fx, h2, h2gen));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h2));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, unew, gnew, 21, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_ready(fx.adm, unew, gnew, 21, &r));
    ASSERT_EQ(3584u * KIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT(!ledger_of(&fx).gate_held);
    ASSERT(firc_admit_last_good_get(fx.adm, "t", &lg));
    ASSERT(lg.handle == h2 && lg.launch_generation == gnew);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h1)); /* o + last-good o; old last-good ref released */
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h2)); /* new launch + last-good t */
    ASSERT_EQ(2u, ledger_of(&fx).last_good_refs);
    ASSERT_EQ(2u, firc_tunsnap_cache_count(fx.cache));

    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, unew, gnew, 21, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, unew, gnew, 21, &r));
    ASSERT_EQ(2u * MIB, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h2));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uoth, goth, 12, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uoth, goth, 12, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h1));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "t", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "o", &r));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST grant_checks_estimate_validation_and_strategy_error_mapping(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_refusal_t ref;
    firc_snapshot_reserve_t e = est(1u * MIB, 128u * KIB);
    ASSERT_EQ(FIRC_OK, firc_admit_check_grant(&e, 1u * MIB, &ref));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_NONE, ref.kind);
    ASSERT_EQ(FIRC_OK, firc_admit_check_grant(&e, 2u * MIB, &ref));
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_check_grant(&e, 1u * MIB - 1u, &ref));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, ref.kind);
    ASSERT_STR_EQ("grant_insufficient", ref.code);
    ASSERT(ref.why[0] != '\0');
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_check_grant(&e, 0, &ref));
    ASSERT_STR_EQ("grant_insufficient", ref.code);

    firc_snapshot_reserve_t bad = est(1u * MIB, 512u * KIB + 1u);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_check_grant(&bad, 1u * MIB, &ref));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, ref.kind);
    ASSERT_STR_EQ("d2_set_limit", ref.code);
    bad = est(1u * MIB, 0);
    bad.serialized_bytes = 2u * MIB + 1u;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_check_grant(&bad, 1u * MIB, &ref));
    ASSERT_STR_EQ("serialized_limit", ref.code);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, ref.kind);
    bad = est(1u * MIB, 0);
    bad.serialized_bytes = 0;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_check_grant(&bad, 1u * MIB, &ref));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_DOC_LIMIT, ref.kind);
    ASSERT_STR_EQ("estimate_invalid", ref.code);
    ASSERT_STR_EQ("DOC_LIMIT", firc_admit_refusal_kind_str(ref.kind));
    bad = est(0, 0);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_check_grant(&bad, 1u * MIB, &ref));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_DOC_LIMIT, ref.kind);
    bad = est(1u * MIB, 1u * MIB + 1u);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_check_grant(&bad, 1u * MIB, &ref));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, ref.kind);
    ASSERT_STR_EQ("d2_set_limit", ref.code);
    /* PR-1 D2-set accounting counts metadata conservatively twice and may exceed
       the whole-registry resident estimate for metadata-heavy D2 sets. */
    bad = est(100u * KIB, 200u * KIB);
    ASSERT_EQ(FIRC_OK, firc_admit_check_grant(&bad, 100u * KIB, &ref));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_NONE, ref.kind);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_admit_check_grant(NULL, 0, &ref));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_admit_check_grant(&e, 0, NULL));

    /* Strategy error mapping keeps DOC_LIMIT/SET_LIMIT/OTHER distinct, no text parsing. */
    firc_strategy_error_t serr;
    firc_strategy_error_clear(&serr);
    firc_strategy_error_set(&serr, FIRC_STRATEGY_ERROR_DOC_LIMIT, "strategy", "per-doc limit");
    firc_admit_refusal_from_strategy_error(fx.adm, &serr, &ref);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_DOC_LIMIT, ref.kind);
    ASSERT_STR_EQ("strategy_doc_limit", ref.code);
    ASSERT(ref.why[0] != '\0');
    ASSERT_EQ(0u, ref.ledger.total_reserved_bytes);
    firc_strategy_error_set(&serr, FIRC_STRATEGY_ERROR_SET_LIMIT, "snapshot", "set limit");
    firc_admit_refusal_from_strategy_error(fx.adm, &serr, &ref);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, ref.kind);
    ASSERT_STR_EQ("strategy_set_limit", ref.code);
    firc_strategy_error_set(&serr, FIRC_STRATEGY_ERROR_OTHER, "x", "oom");
    firc_admit_refusal_from_strategy_error(fx.adm, &serr, &ref);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_ADMISSION, ref.kind);
    ASSERT_STR_EQ("strategy_error", ref.code);
    firc_admit_refusal_from_strategy_error(NULL, NULL, &ref);
    ASSERT_EQ(FIRC_ADMIT_REFUSE_ADMISSION, ref.kind);

    /* Launch acquire estimate validation refuses before state/handle-ref changes. */
    firc_admit_launch_req_t req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 512u * KIB + 1u, h);
    firc_admit_result_t r;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, r.refusal.kind);
    ASSERT_STR_EQ("d2_set_limit", r.refusal.code);
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    ASSERT_EQ(0u, firc_admit_records(fx.adm, NULL, 0));

    req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 0, h);
    req.estimate.serialized_bytes = SNAP_LEN + 1u;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_ADMISSION, r.refusal.kind);
    ASSERT_STR_EQ("estimate_mismatch", r.refusal.code);
    req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 0, h);
    req.estimate.serialized_bytes = 0;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_DOC_LIMIT, r.refusal.kind);
    ASSERT_STR_EQ("estimate_invalid", r.refusal.code);
    req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 0, 0, h);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_DOC_LIMIT, r.refusal.kind);
    req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 1u * MIB + 1u, h);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, r.refusal.kind);
    ASSERT_STR_EQ("d2_set_limit", r.refusal.code);
    req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 0, h);
    req.estimate.serialized_bytes = 2u * MIB + 1u;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_SET_LIMIT, r.refusal.kind);
    ASSERT_STR_EQ("serialized_limit", r.refusal.code);
    req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 0, NULL);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_EQ(FIRC_ADMIT_REFUSE_ADMISSION, r.refusal.kind);
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));

    /* Invalid/inactive handle refused; valid launch succeeds after refusals. */
    NEW_HANDLE(tmp, &fx, SNAP_B);
    uint64_t tgen = firc_tunsnap_handle_generation(tmp);
    CHECK_CALL(drop_handle_gen(&fx, tmp, tgen));
    req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 128u * KIB, tmp);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_admit_launch_acquire(fx.adm, &req, &r));
    ASSERT_STR_EQ("invalid_argument", r.refusal.code);
    req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 1u * MIB, 128u * KIB, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t uid = r.uid, gen = r.generation;
    ASSERT_EQ(FIRC_OK, firc_admit_launch_spawn_failed(fx.adm, uid, gen, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

TEST tunnel_forget_shutdown_and_tombstone_slot_reuse(void) {
    fixture_t fx;
    CHECK_CALL(fx_init(&fx));
    NEW_HANDLE(h, &fx, SNAP_A);
    firc_admit_result_t r;
    firc_admit_launch_req_t req = launch_req("t1", FIRC_ADMIT_ROLE_NEW, 512u * KIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t u1 = r.uid, g1 = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, u1, g1, 50));
    ASSERT_EQ(3u, firc_tunsnap_handle_refcount(h)); /* fixture + launch + last-good */
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_tunnel_forget(fx.adm, "t1", &r));
    ASSERT_STR_EQ("tunnel_busy", r.refusal.code);
    ASSERT_EQ(FIRC_ERR_STATE, firc_admit_shutdown(fx.adm, &r));
    ASSERT_STR_EQ("live_reservations", r.refusal.code);
    ASSERT_EQ(512u * KIB, ledger_of(&fx).total_reserved_bytes);

    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, u1, g1, 50, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, u1, g1, 50, &r));
    ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h)); /* fixture + last-good */
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "t1", &r));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    firc_admit_last_good_t lg;
    ASSERT(!firc_admit_last_good_get(fx.adm, "t1", &lg));
    ASSERT_EQ(FIRC_OK, firc_admit_tunnel_forget(fx.adm, "t1", &r));

    /* Shutdown releases a remaining last-good ref deterministically. */
    req = launch_req("t2", FIRC_ADMIT_ROLE_NEW, 512u * KIB, 0, h);
    ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
    uint64_t u2 = r.uid, g2 = r.generation;
    CHECK_CALL(spawn_ready_pid(&fx, u2, g2, 51));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, u2, g2, 51, &r));
    ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, u2, g2, 51, &r));
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    ASSERT(!firc_admit_last_good_get(fx.adm, "t2", &lg));

    /* Fixed record table recycles REAPED tombstone slots (70 sequential launches). */
    for (unsigned i = 0; i < 70u; i++) {
        req = launch_req("loop", FIRC_ADMIT_ROLE_NEW, 512u * KIB, 0, h);
        ASSERT_EQ(FIRC_OK, firc_admit_launch_acquire(fx.adm, &req, &r));
        uint64_t uid = r.uid, gen = r.generation;
        ASSERT_EQ(FIRC_OK, firc_admit_launch_spawned(fx.adm, uid, gen, (pid_t)(1000 + i), &r));
        ASSERT_EQ(FIRC_OK, firc_admit_launch_terminate(fx.adm, uid, gen, (pid_t)(1000 + i), &r));
        ASSERT_EQ(FIRC_OK, firc_admit_launch_confirm_reap(fx.adm, uid, gen, (pid_t)(1000 + i), &r));
        ASSERT_EQ(0u, ledger_of(&fx).total_reserved_bytes);
        ASSERT(ledger_of(&fx).active_records <= 2u);
        ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    }
    ASSERT_EQ(1u, firc_admit_records(fx.adm, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_admit_shutdown(fx.adm, &r));
    ASSERT(firc_admit_is_clean(fx.adm));
    CHECK_CALL(drop_handle(&fx, h));
    ASSERT(firc_tunsnap_cache_is_clean(fx.cache));
    fx_free(&fx);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(full_lifecycle_budget_retention_and_reap_release);
    RUN_TEST(budget_exact_boundaries_mixed_sizes_and_variable_registries);
    RUN_TEST(variable_small_registries_fit_more_and_hold_at_budget);
    RUN_TEST(spawn_failure_immediate_release_and_double_reject);
    RUN_TEST(double_foreign_stale_pid_and_reserved_release_matrix);
    RUN_TEST(single_flight_two_launches_wait_busy_timeout_and_release_rules);
    RUN_TEST(gate_wait_queue_bounded_and_ready_auto_release);
    RUN_TEST(temp_budget_separate_accounted_limits_and_release);
    RUN_TEST(restart_matrix_overlap_stop_first_refusal_and_boundaries);
    RUN_TEST(restart_overlap_failure_old_stays_and_success_last_good_refcounts);
    RUN_TEST(restart_stop_reap_first_rollback_and_success_last_good);
    RUN_TEST(restart_stop_first_success_commits_new_last_good);
    RUN_TEST(grant_checks_estimate_validation_and_strategy_error_mapping);
    RUN_TEST(tunnel_forget_shutdown_and_tombstone_slot_reuse);
    GREATEST_MAIN_END();
}
