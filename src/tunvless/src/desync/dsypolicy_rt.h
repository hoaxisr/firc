#ifndef TUNVLESS_DSYPOLICY_RT_H
#define TUNVLESS_DSYPOLICY_RT_H

#include <stddef.h>
#include <stdint.h>

#include "desync2/d2registry.h"
#include "desync2/d2caps.h"
#include "desync2/d2io.h"
#include "desync2/d2pool.h"
#include "desync2/d2raw.h"

/*
 * PR-6 policy runtime integration (WP3/WP6 child side).
 *
 * Owns the per-process policy context, borrowed candidate view adapter,
 * strict .policy load / .desync import, COW saver thread, policy/saver status
 * events, control-driven clear/epoch/fallback, row emission (X-04 D1+D2) and
 * the policy learner provider.  The decoded d2_registry_t is borrowed and must
 * outlive the runtime; the runtime never frees or copies registry entries/IR.
 *
 * The context is created only for --desync-policy auto mode (one per child).
 * Manual and legacy auto paths never touch this module.
 */

struct dsypolicy_rt;
struct pol_ctx;
struct d2policy_cands;

typedef int (*dsypolicy_fb_up_fn)(void *ud);

/*
 * Loads/imports policy state and completes the initial durable save before
 * returning:
 *   - .policy exists: strict pol_io_read_file -> unknown-ID filter ->
 *     pol_load_begin/entry/intro/finish; corrupt/IO errors fail startup and
 *     never overwrite the file or import .desync;
 *   - .policy absent: strict read-only dsymem_import_read on legacy_path if
 *     present (corrupt fails without creating .policy or modifying .desync);
 *     otherwise/missing legacy -> empty policy with the default D1 baseline;
 *   - adds D1 TCP 0..45, QUIC 0..24 and D2 candidates from registry via
 *     d2policy_cands_build (no ID/name copies);
 *   - starts the single bounded saver thread and waits for the initial forced
 *     save; any initial save failure (FAILED or DURABILITY_UNKNOWN) fails init.
 * now_s_override != 0 replaces wall time for the load/import TTL check
 * (tests); 0 uses current realtime seconds.
 */
int dsypolicy_rt_init(struct dsypolicy_rt **out, const char *policy_path, const char *legacy_path,
                      d2_registry_t *registry, uint32_t fallback_mark, int p0_live_intro,
                      uint64_t now_s_override, char *why, size_t why_len);

/*
 * Extended runtime init used by tests and by production wiring that needs
 * injectable D2 runtime seams.  All-zero/absent opts behave like
 * dsypolicy_rt_init(): caps_override NULL runs the one-shot real local raw
 * capability probe when needed, d2_io/d2_raw_ops NULL select the production
 * syscall tables and d2_raw_rng NULL selects the engine OS RNG.
 */
struct dsypolicy_rt_opts {
    const d2_caps_t *caps_override; /* local raw-cap classification override */
    const d2_io_ops_t *d2_io;       /* NULL => d2_io_sys */
    const d2_raw_ops_t *d2_raw_ops; /* NULL => d2_raw_ops_sys */
    d2_raw_rng_fn d2_raw_rng;
    void *d2_raw_rng_ud;
    uint16_t d2_test_dport; /* test-only engine profile-port override; 0=flow port */
};

int dsypolicy_rt_init_ex(struct dsypolicy_rt **out, const char *policy_path,
                         const char *legacy_path, d2_registry_t *registry,
                         uint32_t fallback_mark, int p0_live_intro, uint64_t now_s_override,
                         const struct dsypolicy_rt_opts *opts, char *why, size_t why_len);

/* Final flush + saver stop/join + learner stop; idempotent.  Must be called
 * before free on normal teardown (signal stop hook may call it and let
 * _exit release memory). */
void dsypolicy_rt_shutdown(struct dsypolicy_rt *rt);
/* Releases policy context (after shutdown), candidate arrays, saver and rt.
 * Does not free the borrowed registry. */
void dsypolicy_rt_free(struct dsypolicy_rt *rt);

/* Accessors for the live coordinator. */
struct pol_ctx *dsypolicy_rt_pol(const struct dsypolicy_rt *rt);
const struct d2policy_cands *dsypolicy_rt_cands(const struct dsypolicy_rt *rt);
const char *dsypolicy_rt_policy_path(const struct dsypolicy_rt *rt);

/*
 * Per-process D2 live execution context (WP4): one bounded 1 MiB attempt pool
 * and one shared raw lease/fd ledger owned by the runtime, completely
 * separate from the policy/saver/learner arenas.  The pool arena is allocated
 * with d2_pool_init() and torn down on shutdown/free; active attempts are
 * always released by the coordinator before teardown.  The short d2 lock
 * serializes pool/ledger access and per-attempt engine calls across stack
 * worker/connector threads.  Tests may inject io/raw ops/RNG via init_ex or
 * dsypolicy_rt_d2_set_hooks().
 */
d2_pool_t *dsypolicy_rt_d2_pool(struct dsypolicy_rt *rt);
d2_lease_ledger_t *dsypolicy_rt_d2_raw_ledger(const struct dsypolicy_rt *rt);
void dsypolicy_rt_d2_lock(struct dsypolicy_rt *rt);
void dsypolicy_rt_d2_unlock(struct dsypolicy_rt *rt);
const d2_io_ops_t *dsypolicy_rt_d2_io(const struct dsypolicy_rt *rt);
const d2_raw_ops_t *dsypolicy_rt_d2_raw_ops(const struct dsypolicy_rt *rt);
d2_raw_rng_fn dsypolicy_rt_d2_raw_rng(const struct dsypolicy_rt *rt);
void *dsypolicy_rt_d2_raw_rng_ud(const struct dsypolicy_rt *rt);
uint16_t dsypolicy_rt_d2_test_dport(const struct dsypolicy_rt *rt);
int dsypolicy_rt_d2_pool_stats(const struct dsypolicy_rt *rt, d2_pool_stats_t *out);
void dsypolicy_rt_d2_set_hooks(struct dsypolicy_rt *rt, const d2_io_ops_t *io,
                               const d2_raw_ops_t *raw_ops, d2_raw_rng_fn rng, void *rng_ud);

/* Optional fallback state query used by row emission and the policy learner
 * sweep provider (production wires it to the dialer's fallback_up atomic). */
void dsypolicy_rt_set_fallback_query(struct dsypolicy_rt *rt, dsypolicy_fb_up_fn fn, void *ud);
int dsypolicy_rt_fallback_up(const struct dsypolicy_rt *rt);

/* Starts the existing learner workers eagerly in policy provider mode
 * (existing tests/explicit callers; no new threads/queue).  Returns 0 on
 * success. */
int dsypolicy_rt_learner_start(struct dsypolicy_rt *rt, uint32_t mark);

/* PR-7 lazy learner configuration: installs the provider callbacks without
 * creating worker threads.  The existing 2 workers are created on the first
 * suitable probe/fallback submission (dsylearn_submit/_probe), used by
 * desync_tunnel_run_policy when fallback is configured or the policy has
 * probeable non-legacy candidates (pol_needs_probe_worker).  Returns 0 on
 * success. */
int dsypolicy_rt_learner_configure(struct dsypolicy_rt *rt, uint32_t mark);

/* Control events/rows. */
void dsypolicy_rt_emit_policy(struct dsypolicy_rt *rt);
void dsypolicy_rt_emit_recent(struct dsypolicy_rt *rt);
void dsypolicy_rt_tick(struct dsypolicy_rt *rt);
void dsypolicy_rt_epoch(struct dsypolicy_rt *rt, const char *token);
void dsypolicy_rt_clear(struct dsypolicy_rt *rt, uint64_t seq);
void dsypolicy_rt_fallback(struct dsypolicy_rt *rt, int up);

#endif
