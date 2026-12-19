#ifndef TUNVLESS_DSYPOLICY_H
#define TUNVLESS_DSYPOLICY_H

/*
 * Desync2 unified Auto policy core (PR-6 WP1).
 *
 * Pure policy/memory/lease/intro/row engine for D1 and D2 candidates.  This
 * module owns no registry, no IR, no engine, no threads, no sockets and no
 * files.  Candidate descriptors are borrowed immutable views (id bytes,
 * strategy name, engine, protocol mask, legacy slot, opaque handle); the
 * policy never copies IDs/names/IR/requirements, never generates strategy
 * IDs or content hashes, and never parses JSON/IR.  All time values are
 * supplied by the caller (now_s / now_ms).  One context exists per auto
 * process/tunnel; there are no globals or cross-tunnel state.
 *
 * Locking contract: the context has one internal short-lived mutex for
 * state/lease/COW operations.  No callback, I/O, engine call, network or
 * blocking wait runs under it.  Saver hooks (if installed) are invoked after
 * the mutex is dropped.  COW snapshot accessors are lock-free once acquired
 * and read only immutable borrowed/refcounted state; release under short lock.
 *
 * D1 formulas (keys, normalization, weights, rank, learned, sweep, record,
 * levels suppression, live loser, pending, fb_silent, TTL, eviction, epoch,
 * clear, fallback, concurrency table) are implemented independently here and
 * are bitwise-equivalent to the frozen Desync1 contract for D1-only inputs.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- structural limits / constants (POLICY §7.2, §8.1) ------------------ */

#define POLICY_LIVE_CAP ((size_t)4u * 1024u * 1024u)        /* policy live pool */
#define POLICY_SNAPSHOT_CAP ((size_t)1u * 1024u * 1024u)    /* retained COW snapshots */
#define POLICY_MAX_ENTRIES 1024u
#define POLICY_MAX_INTRO_KEYS 128u
#define POLICY_MAX_INTRO_IDS 32u
#define POLICY_MAX_BASELINE 256u
#define POLICY_ID_MAX 128u                 /* opaque candidate ID bytes */
#define POLICY_KEY_MAX 288u                /* canonical key incl. NUL */
#define POLICY_HOST_MAX 253u
#define POLICY_HOSTS_MAX 8u
#define POLICY_HOSTKEY_MAX 96u             /* "host:<...>" entry host key */
#define POLICY_TOKEN_MAX 15u
#define POLICY_REASON_MAX 24u              /* incl. NUL; stored reason <= 23 bytes */
#define POLICY_TTL_S 86400u
#define POLICY_MAX_LEVELS 3u
#define POLICY_CAT_MAX_ATTEMPTS 3u         /* DSYCAT_MAX_ATTEMPTS for probe slot */
#define POLICY_FORMAT_MAX_STATS 256u       /* structural .policy stats_n bound */
#define POLICY_MAX_CONCURRENT 2u           /* per (proto + lowercased host) */
#define POLICY_ACT_MAX 64u                 /* concurrency table slots */
#define POLICY_ACT_GLOBAL (POLICY_MAX_CONCURRENT * 16u) /* 32 global permits */
#define POLICY_LOCAL_COOLDOWN_MS (60u * 1000u)

/* Policy format flags (shared with WP2 .policy codec). */
#define POLICY_FLAG_CLEARED 0x0001u
#define POLICY_FLAG_TOMBSTONE 0x0002u

/* Return codes: POL_STALE is distinct from stream_next's 1 = candidate. */
#define POL_OK 0
#define POL_STALE 2
#define POL_ERR (-1)
#define POL_ERR_INVAL (-2)
#define POL_ERR_NOMEM (-3)
#define POL_ERR_CAP (-4)
#define POL_ERR_NOENT (-5)

/* Protocols: index for policy APIs (uint8_t proto). */
enum pol_proto { POL_PROTO_TCP = 0, POL_PROTO_QUIC = 1 };

/* Protocol capability bits in pol_candidate_desc.proto_mask (PR-1 bit values). */
#define POL_PROTO_BIT_TCP 0x01u
#define POL_PROTO_BIT_UDP 0x02u
#define POL_PROTO_BIT_QUIC 0x04u
#define POL_PROTO_BIT_KNOWN (POL_PROTO_BIT_TCP | POL_PROTO_BIT_UDP | POL_PROTO_BIT_QUIC)

/* Engine values match PR-1 firc_strategy_engine_t (1 = D1, 2 = D2). */
enum pol_engine { POL_ENGINE_D1 = 1, POL_ENGINE_D2 = 2 };

/* Candidate descriptor flags.  LEGACY membership is computed by the policy
 * from the baseline ID set, never supplied by the adapter. */
#define POL_CAND_PLAIN 0x01u      /* D1 slot 0 no-op (never intro-probed) */
#define POL_CAND_CAN_PLAY 0x02u   /* live-eligible runtime capability */
#define POL_CAND_CAN_PROBE 0x04u  /* probe-eligible runtime capability */
#define POL_CAND_DEFAULT_FLAGS (POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE)

/* Outcome/retry contract shared with engine adapters (POLICY §4.1). */
enum pol_outcome {
    POL_WIN = 0,
    POL_TRANSPORT_FAIL = 1,
    POL_NOT_APPLICABLE = 2,
    POL_LOCAL_ERROR = 3
};

enum pol_retry_scope {
    POL_RETRY_NONE = 0,
    POL_RETRY_NEW_CONN_FLIGHT = 1
};

struct pol_result {
    uint8_t outcome;      /* enum pol_outcome */
    uint8_t mutated;      /* adapter mutated the flow/socket before outcome */
    uint8_t retry_scope;  /* enum pol_retry_scope */
    uint8_t reserved;
    uint32_t latency_ms;
    char reason[POLICY_REASON_MAX]; /* short D1-compatible reason, NUL-terminated */
};

/* ---- candidate descriptor views (borrowed, never copied) ---------------- */

struct pol_candidate_desc {
    const uint8_t *id;         /* borrowed opaque ID slice (registry-owned) */
    uint16_t id_len;           /* 1..POLICY_ID_MAX */
    const char *strategy_name; /* borrowed immutable name (may be NULL in tests) */
    uint8_t engine;            /* POL_ENGINE_D1 / POL_ENGINE_D2 */
    uint8_t proto_mask;        /* POL_PROTO_BIT_* */
    uint8_t flags;             /* POL_CAND_* */
    int16_t legacy_slot;       /* D1 0..45/0..24; D2 must be -1 */
    uint8_t has_legacy_slot;   /* 1 only for D1 (slot 0 included) */
    uint8_t reserved;
    const void *handle;        /* opaque borrowed registry handle */
};

struct pol_candidate_ref {
    uint16_t index;    /* index into the candidate descriptor array */
    uint16_t reserved;
    const void *handle; /* equals desc[index].handle */
};

struct pol_id_slice {
    const uint8_t *id; /* borrowed bytes */
    uint16_t id_len;
};

/*
 * Candidate descriptor builder helper for the PR-6 adapter.  The adapter
 * wraps a d2_entry_view_t / registry entry into this pointer-only view:
 *   id = (const uint8_t *)entry->id, id_len = strlen(entry->id)
 *   strategy_name = entry->name, engine = entry->engine (1/2)
 *   proto_mask = entry->protocols (TCP 0x01 / QUIC 0x04)
 *   legacy_slot = view->d1 ? view->d1->slot : -1
 *   has_legacy_slot = view->d1 ? 1 : 0
 *   flags = PLAIN for D1 slot 0 (plus play/probe), CAN_PLAY/CAN_PROBE from
 *           static/local capabilities; handle = opaque registry pointer.
 * The policy keeps only the caller's descriptor array pointer and never
 * dereferences handle or copies id/name bytes.
 */
static inline void pol_candidate_desc_init(struct pol_candidate_desc *d, const uint8_t *id,
                                           size_t id_len, const char *strategy_name,
                                           uint8_t engine, uint8_t proto_mask,
                                           int16_t legacy_slot, int has_legacy_slot,
                                           uint8_t flags, const void *handle) {
    if (d == NULL) { return; }
    d->id = id;
    d->id_len = (uint16_t)id_len;
    d->strategy_name = strategy_name;
    d->engine = engine;
    d->proto_mask = proto_mask;
    d->flags = flags;
    d->legacy_slot = legacy_slot;
    d->has_legacy_slot = has_legacy_slot ? 1u : 0u;
    d->reserved = 0;
    d->handle = handle;
}

const char *pol_engine_name(uint8_t engine); /* "desync1" / "desync2" / "unknown" */
const char *pol_proto_name(uint8_t proto);   /* "tcp" / "quic" / "unknown" */
uint8_t pol_proto_bit(uint8_t proto);        /* POL_PROTO_BIT_TCP/QUIC or 0 */

/* ---- saver hooks: policy core performs no file I/O ---------------------- */

struct pol_saver_hooks {
    void *ctx;
    /* O(1) non-blocking wake from event loop; invoked without policy.mu. */
    void (*request_save)(void *ctx, int force);
    /* Blocking barrier for control/API/startup thread, never event loop.
     * Returns 0 once durable_gen >= min_gen without error. */
    int (*flush_wait)(void *ctx, uint32_t min_gen, int *save_error, char *why,
                      size_t why_len);
    /* Final flush + join saver (or NULL when no saver thread exists). */
    int (*shutdown)(void *ctx, int *save_error, char *why, size_t why_len);
};

/* ---- lifecycle ---------------------------------------------------------- */

struct pol_ctx;
struct pol_snapshot;

#define POL_OPEN_NO_LIVE_INTRO 0x01u /* disable PR-6 P0 live intro placement */

struct pol_open_opts {
    const struct pol_candidate_desc *cand; /* borrowed array; must outlive ctx */
    size_t ncand;                          /* <= 65535; no fixed policy cand cap */
    const struct pol_id_slice *baseline;   /* NULL => built-in D1 candidates;
                                              non-NULL => baseline ID list matched
                                              to current candidates (unknown IDs
                                              dropped; descriptor slices borrowed) */
    size_t nbaseline;                      /* <= POLICY_MAX_BASELINE */
    uint64_t now_s;
    uint32_t max_entries;                  /* 0 => POLICY_MAX_ENTRIES */
    uint8_t flags;                         /* POL_OPEN_* */
    struct pol_saver_hooks hooks;
};

/* Default open: default D1 baseline, max_entries=POLICY_MAX_ENTRIES, P0 intro
 * enabled, no saver hooks.  policy_path/legacy_desync_path are accepted for
 * lifecycle compatibility only: the core never opens/reads/writes files. */
int pol_open(struct pol_ctx **out, const char *policy_path, const char *legacy_desync_path,
             const struct pol_candidate_desc *cand, size_t ncand, uint64_t now_s,
             char *why, size_t why_len);

int pol_open_opts(struct pol_ctx **out, const struct pol_open_opts *opts, char *why,
                  size_t why_len);

/* Calls hooks.shutdown (outside lock) when installed; never performs IO. */
int pol_shutdown(struct pol_ctx *p, uint64_t now_mono_s, uint64_t now_wall_s,
                 int *save_error, char *why, size_t why_len);

void pol_free(struct pol_ctx *p);

/* ---- candidate views / order / baseline -------------------------------- */

size_t pol_candidate_count(const struct pol_ctx *p);
const struct pol_candidate_desc *pol_candidate_desc_at(const struct pol_ctx *p, size_t index);
int pol_candidate_ref_at(const struct pol_ctx *p, uint16_t index,
                         struct pol_candidate_ref *out);
/* Candidate index by exact opaque ID bytes; returns POL_OK or POL_ERR_NOENT. */
int pol_candidate_find_id(const struct pol_ctx *p, const uint8_t *id, size_t id_len,
                          uint16_t *index);
/* Frozen runtime base order for one protocol: D1 by legacy slot (0..45 TCP,
 * 0..24 QUIC, including slot 0), then D2 bytewise by ID.  Returns total count. */
size_t pol_candidate_order(const struct pol_ctx *p, uint8_t proto,
                           struct pol_candidate_ref *out, size_t cap);
int pol_candidate_is_legacy(const struct pol_ctx *p, const struct pol_candidate_ref *c);
int pol_needs_probe_worker(const struct pol_ctx *p);

/* ---- COW snapshot for WP2 saver (no I/O here) --------------------------- */

struct pol_snap_entry_info {
    const char *key;
    uint64_t updated;
    uint64_t switched;
    uint8_t nhosts;
    uint8_t reserved;
    uint16_t stats_n;
};

struct pol_snap_stat {
    const uint8_t *id; /* borrowed candidate ID slice */
    uint16_t id_len;
    uint16_t reserved;
    uint32_t s;
    uint32_t n;
    double ewma;
    const char *reason; /* borrowed NUL-terminated reason */
};

struct pol_snap_intro {
    uint8_t proto;
    uint8_t route_len;
    uint8_t host_len;
    uint8_t tried_n;
    const char *route;
    const char *host;
    const uint64_t *tried_fp;
};

/* Acquire immutable snapshot (entries with stats_n>0 only, sorted by key;
 * stats presented sorted by ID; baseline sorted by ID; intro sorted by
 * (proto,route,host); tried fps sorted).  Snapshot metadata and retired entry
 * versions are charged against POLICY_SNAPSHOT_CAP; acquisition fails with
 * POL_ERR_CAP if the cap would be exceeded.  acquire_at skips expired entries
 * without mutating live state. */
int pol_snapshot_acquire(struct pol_ctx *p, const struct pol_snapshot **out);
int pol_snapshot_acquire_at(struct pol_ctx *p, uint64_t now_s,
                            const struct pol_snapshot **out);
void pol_snapshot_release(struct pol_ctx *p, const struct pol_snapshot *snap);

uint32_t pol_snapshot_gen(const struct pol_snapshot *snap);
uint32_t pol_snapshot_policy_gen(const struct pol_snapshot *snap);
uint16_t pol_snapshot_flags(const struct pol_snapshot *snap);
const char *pol_snapshot_token(const struct pol_snapshot *snap);
size_t pol_snapshot_baseline_count(const struct pol_snapshot *snap);
int pol_snapshot_baseline_at(const struct pol_snapshot *snap, size_t i,
                             const uint8_t **id, uint16_t *len);
size_t pol_snapshot_entry_count(const struct pol_snapshot *snap);
int pol_snapshot_entry_info(const struct pol_snapshot *snap, size_t i,
                            struct pol_snap_entry_info *out);
int pol_snapshot_entry_host(const struct pol_snapshot *snap, size_t i, size_t h,
                            const char **host);
int pol_snapshot_entry_stat(const struct pol_snapshot *snap, size_t i, size_t k,
                            struct pol_snap_stat *out);
size_t pol_snapshot_intro_count(const struct pol_snapshot *snap);
int pol_snapshot_intro_at(const struct pol_snapshot *snap, size_t i,
                          struct pol_snap_intro *out);

/* ---- save/clear/epoch/fallback/save-completion hooks -------------------- */

int pol_request_save(struct pol_ctx *p, int force); /* O(1), no lock held across hook */
int pol_save_complete(struct pol_ctx *p, uint32_t gen, int save_error, const char *why);
int pol_flush_wait(struct pol_ctx *p, uint32_t min_gen, uint32_t *durable_gen,
                   int *save_error, char *why, size_t why_len);
int pol_clear_begin(struct pol_ctx *p, uint32_t *clear_gen);
uint32_t pol_clear_gen(const struct pol_ctx *p);
int pol_clear_pending(const struct pol_ctx *p);
int pol_clear_durable(struct pol_ctx *p, uint32_t clear_gen, int *save_error, char *why,
                      size_t why_len);
uint32_t pol_generation(const struct pol_ctx *p);
uint32_t pol_save_gen(const struct pol_ctx *p);
uint32_t pol_durable_gen(const struct pol_ctx *p);
int pol_epoch_token(struct pol_ctx *p, const char *token); /* 1 changed, 0 unchanged/invalid */
int pol_fallback_set(struct pol_ctx *p, int up);           /* up resets fb_silent */
int pol_fallback_up(const struct pol_ctx *p);
int pol_save_request_pending(const struct pol_ctx *p);
const char *pol_token(const struct pol_ctx *p, char out[POLICY_TOKEN_MAX + 1]);
int pol_set_p0_live_intro(struct pol_ctx *p, int enabled);

/* ---- loading/import staging (WP2 codec / strict .desync importer) -------- */

struct pol_load_stat {
    const uint8_t *id; /* opaque ID bytes; matched against candidates */
    uint16_t id_len;
    uint32_t s;
    uint32_t n;
    double ewma;
    const char *reason; /* NUL-terminated, <= 23 bytes */
};

struct pol_load_entry {
    const char *key;
    uint64_t updated;
    uint64_t switched;
    const char *const *hosts;
    uint8_t nhosts;
    const struct pol_load_stat *stats;
    uint16_t nstats;
};

struct pol_load_result {
    size_t loaded_entries;
    size_t dropped_entries;
    size_t unknown_stats;
};

int pol_load_begin(struct pol_ctx *p, const char *token, uint16_t flags,
                   const struct pol_id_slice *baseline, size_t nbaseline, char *why,
                   size_t why_len);
int pol_load_entry(struct pol_ctx *p, const struct pol_load_entry *e,
                   struct pol_load_result *res, char *why, size_t why_len);
int pol_load_intro(struct pol_ctx *p, uint8_t proto, const char *route, const char *host,
                   const uint64_t *tried_fp, size_t ntried, char *why, size_t why_len);
int pol_load_finish(struct pol_ctx *p, char *why, size_t why_len);

/* ---- record / lookup (D1 frozen formulas, sparse D1+D2 candidates) ------ */

/* Direct classified record on a specific candidate (levels 1..3, live 0/1).
 * Equivalent to the legacy D1 record for D1-only candidates. */
int pol_record(struct pol_ctx *p, uint8_t proto, const char *host,
               const struct pol_candidate_ref *c, int success, uint32_t latency_ms,
               const char *reason, uint64_t now_s, int levels, int live);
int pol_peek(struct pol_ctx *p, uint8_t proto, const char *host, uint16_t cand_index,
             uint64_t now_s, double *score);
size_t pol_rank(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now_s,
                struct pol_candidate_ref *out, size_t cap);
int pol_learned(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now_s,
                struct pol_candidate_ref *out);
int pol_closed_quic(struct pol_ctx *p, const char *host, uint64_t now_s);
int pol_fb_silent_on(struct pol_ctx *p, const char *host);
void pol_fb_silent_set(struct pol_ctx *p, const char *host, uint64_t now_s);
void pol_fb_silent_reset(struct pol_ctx *p);
int pol_record_plain_host_loss(struct pol_ctx *p, uint32_t gen, uint8_t proto,
                               const char *host, const char *reason, uint32_t latency_ms,
                               uint64_t now_s, int live);
size_t pol_drop_expired(struct pol_ctx *p, uint64_t now_s);

/* ---- streams / leases / generation ------------------------------------- */

struct pol_stream {
    uint32_t lease_id;
    uint32_t gen;
    uint16_t attempts;
    uint16_t tried;
    uint16_t cur;
    uint16_t order_n;
    uint16_t intro_index; /* valid when has_intro */
    uint8_t has_intro;
    uint8_t lease_active;
    uint8_t probe;
    uint8_t stopped;
    uint8_t learned_boost;
    uint8_t reserved[3];
    const uint16_t *order; /* policy-pool candidate indices; valid while active */
};

int pol_stream_begin(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now_s,
                     int has_fallback, int fallback_up,
                     const struct pol_candidate_ref *front, int learned_boost,
                     struct pol_stream *st);
/* Returns 1 with candidate, 0 exhausted, POL_STALE if stale, negative on error.
 * Does not advance the cursor. */
int pol_stream_next(struct pol_ctx *p, struct pol_stream *st,
                    struct pol_candidate_ref *out, uint64_t now_s);
int pol_stream_skip(struct pol_ctx *p, struct pol_stream *st,
                    const struct pol_candidate_ref *c);
int pol_stream_verdict(struct pol_ctx *p, struct pol_stream *st,
                       const struct pol_candidate_ref *c, const struct pol_result *r,
                       uint64_t now_s, uint64_t now_ms);
void pol_stream_end(struct pol_ctx *p, struct pol_stream *st); /* idempotent */
int pol_stream_tried(const struct pol_stream *st);

/* ---- learner sweep / intro fairness / probe verdict / cooldown ---------- */

/* Returns candidate count (with intro first when offered; at most one intro
 * per call) or 0 when probe gate suppresses new probes.  Marks intro ledger.
 * probe_only jobs (P1 mandatory probe-only, including no-fallback mode) use
 * the same order (intro candidate first, then the ordinary D1/D2 sweep
 * order) and the same gate probe_allowed = has_fallback ? fallback_up : 1;
 * they never mark the ledger when the gate suppresses the sweep. */
int pol_sweep_plan(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now_s,
                   int has_fallback, int fallback_up, int probe_only,
                   struct pol_candidate_ref *out, size_t cap);

/* Non-mutating P1 probe-only trigger query: returns 1 with the next
 * unoffered intro candidate (same conditions as pol_sweep_plan's intro:
 * non-legacy, not no-op, CAN_PROBE, not cooled down, no host/parent/global
 * observations for current route+proto, not in the intro ledger) and the
 * probe gate probe_allowed = has_fallback ? fallback_up : 1 satisfied.
 * Never marks the intro ledger; the ledger offer is recorded when the
 * learner worker actually plans the sweep (pol_sweep_plan). */
int pol_probe_offer_available(struct pol_ctx *p, uint8_t proto, const char *host,
                              uint64_t now_s, int has_fallback, int fallback_up,
                              struct pol_candidate_ref *out);
/* Probe verdict: requires the probe job scope (proto, normalized host) because
 * stats live in host/parent/global keys and the intro ledger is scoped by
 * (proto, route, host).  gen is checked first; stale verdicts change nothing. */
int pol_probe_verdict(struct pol_ctx *p, uint32_t gen, uint8_t proto, const char *host,
                      const struct pol_candidate_ref *c, const struct pol_result *r,
                      uint64_t now_s, int host_only, int live);
int pol_probe_intro_mark(struct pol_ctx *p, const struct pol_candidate_ref *c,
                         uint8_t outcome, uint64_t now_s);
int pol_intro_tried(const struct pol_ctx *p, uint8_t proto, const char *host,
                    const struct pol_candidate_ref *c);
int pol_local_unavailable(struct pol_ctx *p, const struct pol_candidate_ref *c,
                          uint64_t now_ms);
int pol_is_locally_unavailable(const struct pol_ctx *p, const struct pol_candidate_ref *c,
                               uint64_t now_ms);

/* ---- memory rows (D1 + D2, pointer-only, no owned strings) -------------- */

struct pol_mem_row {
    char host[POLICY_HOST_MAX + 1];
    uint8_t proto;
    uint8_t engine; /* POL_ENGINE_D1 / POL_ENGINE_D2 */
    const uint8_t *strategy_id; /* borrowed ID slice (registry), never owned */
    uint16_t strategy_id_len;
    uint16_t wins_pad;
    const char *strategy_name; /* borrowed immutable name pointer */
    uint8_t has_legacy_slot;   /* 1 only for D1 (including slot 0) */
    int16_t legacy_slot;       /* D1 slot; -1 and never emitted for D2 */
    uint8_t closed;            /* QUIC closed; D2 MVP TCP = 0 */
    uint8_t reserved;
    uint32_t wins;
    uint32_t losses;
    uint64_t at;
};

size_t pol_card_rows(struct pol_ctx *p, struct pol_mem_row *out, size_t cap,
                     size_t mem_cap, uint64_t now_s);
size_t pol_take_changed(struct pol_ctx *p, struct pol_mem_row *out, size_t cap,
                        uint64_t now_s);

/* ---- accounting / diagnostics ------------------------------------------- */

struct pol_accounting {
    size_t live_bytes;
    size_t live_cap;
    size_t snapshot_bytes;
    size_t snapshot_cap;
    size_t entries;          /* live table slots */
    size_t live_entry_blocks;
    size_t retired_entry_blocks; /* held by snapshots */
    size_t leases;
    size_t snapshots;
    size_t candidate_count;
    size_t baseline_n;
    size_t intro_keys;
    size_t order_bytes;
    size_t baseline_bytes;
    size_t unavailable_bytes;
    size_t legacy_bytes;
    size_t table_bytes;
    size_t ctx_bytes;
};

int pol_accounting(const struct pol_ctx *p, struct pol_accounting *out);
/* Exact accounted bytes of one entry block holding `stats_cap` stat slots
 * (key + hosts + header + sparse stats array). */
size_t pol_pool_entry_cost(size_t stats_cap);

#ifdef __cplusplus
}
#endif

#endif /* TUNVLESS_DSYPOLICY_H */
