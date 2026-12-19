#ifndef STEER_DSYLEARN_H
#define STEER_DSYLEARN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"
#include "dsymem.h"
#include "dsypolicy.h"

#define DSYL_WORKERS 2
#define DSYL_JOBS 16
#define DSYL_BACKOFF_NAMES 128

struct dsyl_bucket {
    uint32_t mt;
    uint64_t last_ms;
};

void dsyl_bucket_init(struct dsyl_bucket *b, uint64_t now_ms);
uint64_t dsyl_bucket_take(struct dsyl_bucket *b, uint64_t now_ms);

struct dsyl_bo {
    uint8_t proto;
    uint8_t fails;
    char name[DSYMEM_HOST_MAX + 1];
    uint64_t until_ms;
};

struct dsyl_backoff {
    struct dsyl_bo v[DSYL_BACKOFF_NAMES];
    int n;
};

int dsyl_backoff_blocked(const struct dsyl_backoff *b, uint8_t proto, const char *name, uint64_t now_ms,
                         uint64_t *until_ms);
void dsyl_backoff_fail(struct dsyl_backoff *b, uint8_t proto, const char *name, uint64_t now_ms);
void dsyl_backoff_reset(struct dsyl_backoff *b);
void dsyl_backoff_forget(struct dsyl_backoff *b, uint8_t proto, const char *name);

struct dsyl_job {
    uint8_t proto;
    char name[DSYMEM_HOST_MAX + 1];
    uint8_t addr[4]; /* IPv4 target only (see IPv6 decision in dsylearn.c) */
    uint16_t port;
    uint32_t gen;
    uint32_t pgen; /* policy generation for provider jobs (0 in legacy mode) */
    uint8_t probe_only; /* 1 = P1 mandatory probe-only intro job (no fallback) */
};

/*
 * Policy provider seam for the existing learner workers (PR-6 WP3 + PR-7).
 * Legacy dsylearn_start(mem, mark) leaves the provider unset and executes the
 * unchanged dsymem sweep.  Provider mode reuses the same 2 workers, 128 KiB
 * stacks, queue 16, 2 active probes, token bucket, backoff, epoch/clear/
 * fallback-down/in-flight completion and via/changed APIs.
 *
 * PR-7: the same 2 workers/queue/bucket/backoff execute D2 candidates via
 * the optional probe_d2 executor on a separate fresh TCP connection owned by
 * the probe (never a live flow socket).  No new threads/queue/scheduler are
 * created for D2 or probe-only jobs.  Lazy start: policy Auto uses
 * dsylearn_configure_provider() so the two workers are created only when the
 * first suitable probe/fallback job is actually queued; legacy
 * dsylearn_start()/dsylearn_start_provider() stay eager for existing
 * tests/e2e.
 */
#define DSYL_POLICY_PLAN_MAX 128
#define DSYL_D2_PROBE_TIMEOUT_MS 5000u

struct dsyl_probe_item {
    uint16_t index; /* provider candidate index */
    uint16_t slot;  /* D1 legacy slot (engine == D1); 0 for D2 */
    uint8_t engine; /* POL_ENGINE_D1 / POL_ENGINE_D2 (0 treated as D1) */
};

struct dsyl_wait_ops {
    void *ud;
    uint64_t (*now_ms)(void *ud);
    /* Returns 1 ready, 0 timeout, -1 stop/shutdown, -2 stale job/policy gen. */
    int (*wait)(void *ud, int fd, short events, int ms);
    int (*stale)(void *ud); /* optional; NULL = not stale */
};

struct dsyl_provider {
    void *ctx;
    uint32_t (*generation)(void *ctx);
    int (*sweep_plan)(void *ctx, uint8_t proto, const char *host, uint64_t now_s, int probe_only,
                      struct dsyl_probe_item *out, size_t cap);
    int (*record_plain_loss)(void *ctx, uint32_t pgen, uint8_t proto, const char *host,
                             uint32_t latency_ms, const char *reason, uint64_t now_s);
    int (*probe_verdict)(void *ctx, uint32_t pgen, uint8_t proto, const char *host,
                         const struct dsyl_probe_item *item, const struct pol_result *res,
                         uint64_t now_s, int host_only, int live);
    /* Optional PR-7 D2 active probe executor.  Called with a freshly
     * connected probe TCP fd owned and closed on every outcome by the
     * executor.  Returns 0 with *res classified, 1 cancelled by stop/stale
     * (*res zeroed), -1 invalid/internal (*res LOCAL_ERROR). */
    int (*probe_d2)(void *ctx, uint32_t pgen, uint8_t proto, const char *host,
                    uint16_t item_index, uint16_t port, int fd, uint32_t timeout_ms,
                    const uint8_t *hello, size_t hello_len,
                    const struct dsyl_wait_ops *wait, struct pol_result *res);
};

int dsylearn_start_provider(const struct dsyl_provider *prov, uint32_t mark);
/* Lazy provider configuration: stores provider/mark/reset state without
 * creating worker threads.  The existing 2 workers are created on the first
 * suitable (non-backoff-blocked, actually queued) probe/fallback submission.
 * Returns 0 on success, -1 on invalid provider/eventfd failure. */
int dsylearn_configure_provider(const struct dsyl_provider *prov, uint32_t mark);
/* Lock-order helpers (learner.mu -> callback): bump/wipe called under the
 * learner lock; epoch drops queue/backoff/changes only when bump returns
 * non-zero, clear drops only on wipe returning 0. */
int dsylearn_policy_epoch(int (*bump)(void *ud), void *ud);
int dsylearn_policy_clear(int (*wipe)(void *ud), void *ud);

struct dsyl_queue {
    struct dsyl_job v[DSYL_JOBS];
    int n;
    struct dsyl_job run[DSYL_WORKERS];
    int nrun;
};

int dsyl_queue_push(struct dsyl_queue *q, const struct dsyl_job *j);

int dsyl_play_bounded(int fd, uint32_t mark, const uint8_t *hello, size_t n, const struct dsy_profile *prof);

int dsylearn_start(struct dsy_mem *mem, uint32_t mark);
void dsylearn_stop(void);
int dsylearn_submit(enum dsy_proto p, const char *name, const uint8_t addr[4], uint16_t port, uint64_t now_ms);
/* P1 mandatory probe-only job (intro trigger, no fallback redirection). */
int dsylearn_submit_probe(enum dsy_proto p, const char *name, const uint8_t addr[4],
                          uint16_t port, uint64_t now_ms);
bool dsylearn_epoch(struct dsy_mem *m, const char *token);
void dsylearn_clear(struct dsy_mem *m);
void dsylearn_fallback_down(void);

struct dsyl_changed {
    uint8_t proto;
    char name[DSYMEM_HOST_MAX + 1];
};

#define DSYL_RECENT 32

struct dsyl_changes {
    struct dsyl_changed v[DSYL_BACKOFF_NAMES];
    int n;
    bool over;
};

void dsyl_changes_add(struct dsyl_changes *c, uint8_t proto, const char *name);
size_t dsyl_changes_take(struct dsyl_changes *c, struct dsyl_changed *out, size_t cap, bool *over);
size_t dsyl_card_rows(struct dsy_mem *m, const struct dsyl_changed *ch, size_t nch, bool over, struct dsy_top *out,
                      size_t cap, size_t mem_cap, uint64_t now_s);
size_t dsylearn_card(struct dsy_mem *m, struct dsy_top *out, size_t cap, size_t mem_cap, uint64_t now_s);
extern void (*dsyl_card_hook)(void);

int dsylearn_via(enum dsy_proto p, const char *name, uint64_t now_ms, bool *learning, uint64_t *retry_at_wall);
size_t dsylearn_take_changed(struct dsyl_changed *out, size_t cap);

#endif
