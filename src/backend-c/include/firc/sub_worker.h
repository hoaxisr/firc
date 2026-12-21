#ifndef FIRC_SUB_WORKER_H
#define FIRC_SUB_WORKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/cancel.h"
#include "firc/err.h"
#include "firc/fetchvia.h"
#include "firc/hash.h"
#include "firc/id.h"
#include "firc/models.h"

/* one waiting slot per (group id, list id); jobs fold by that pair, so syncing one list repeatedly fills one slot */
#define FIRC_SUB_WORKER_CAPACITY 4096

#define FIRC_SUB_WHY_GROUP_DOWN "the group's interface is not up"
#define FIRC_SUB_WHY_ROUTE_PENDING "the route has not come up since the start"

typedef struct firc_sub_job firc_sub_job_t;
typedef bool (*firc_sub_route_fn)(void *ud, const firc_sub_job_t *job, firc_cancel_t *cancel, uint32_t *mark,
                                  char *why, size_t why_cap);
typedef bool (*firc_sub_resolve_fn)(void *ud, const firc_sub_job_t *job, uint32_t mark, firc_cancel_t *cancel,
                                    const char *host, char *addrs, size_t cap);

struct firc_sub_job {
    firc_id_t group_id;
    firc_id_t list_id;
    char *url;
    firc_via_kind_t via;
    char target[FIRC_FETCH_VIA_CAP];
    bool automatic;
    uint32_t mark;
    firc_sub_route_fn route;
    firc_sub_resolve_fn resolve;
    void *route_ud;
    bool has_hash;
    uint8_t expected_hash[FIRC_SHA256_DIGEST_LEN];
    uint64_t seq;
    bool cache_first;
};

typedef enum firc_sub_event_kind {
    FIRC_SUB_EV_STARTED,  /* the worker took the job */
    FIRC_SUB_EV_PROGRESS, /* stage + counters */
    FIRC_SUB_EV_RESULT,   /* one of the three results below */
} firc_sub_event_kind_t;

/* firc_sub_stage_t lives in models.h: a list carries the last stage it was told about */

typedef enum firc_sub_result_kind {
    FIRC_SUB_RESULT_ERROR,
    FIRC_SUB_RESULT_UNCHANGED, /* the body hashed to what the job expected */
    FIRC_SUB_RESULT_PARSED,
} firc_sub_result_kind_t;

typedef struct firc_sub_event {
    firc_sub_event_kind_t kind;
    firc_id_t group_id;
    firc_id_t list_id;
    uint64_t seq;

    firc_sub_stage_t stage;
    size_t bytes, total;
    size_t lines;

    firc_sub_result_kind_t result;
    firc_err_t err;
    long http_status;
    uint8_t hash[FIRC_SHA256_DIGEST_LEN];
    firc_sub_rules_t rules;
    size_t dropped;
    size_t unconstrained;
    const char *why;
    char why_text[192];
    bool route_refused;
    bool from_cache;
    int64_t cached_at;
    struct firc_sub_event *next;
} firc_sub_event_t;

/* called on the WORKER thread; true: the receiver took ownership (firc_sub_event_free when done); false: refused, the caller keeps it */
typedef bool (*firc_sub_event_fn)(void *ud, firc_sub_event_t *ev);

/* Frees the event and the rules it carries. NULL-safe. */
void firc_sub_event_free(firc_sub_event_t *ev);

/* Runs one job on the calling thread: emits STARTED, PROGRESS, then one RESULT via emit (no queue).
 * A refused PROGRESS is freed; a refused STARTED or RESULT is offered again until taken or cancel is raised.
 * cancel may be NULL; once raised, the loop frees further events (this job's result included) instead of emitting.
 * cache_dir NULL: no list cache is read or written. */
void firc_sub_job_run(const firc_sub_job_t *job, const char *cache_dir, firc_cancel_t *cancel,
                      firc_sub_event_fn emit, void *ud);

typedef struct firc_sub_worker firc_sub_worker_t;

/* capacity bounds jobs WAITING (a follow-up counts, the running job doesn't); NULL on OOM or capacity 0.
 * cache_dir NULL: no list cache; else its stale temp files are removed here. */
firc_sub_worker_t *firc_sub_worker_new(size_t capacity, firc_sub_event_fn emit, void *ud,
                                       const char *cache_dir);

firc_err_t firc_sub_worker_start(firc_sub_worker_t *w);

/* Raises the cancel token, joins the thread, frees whatever was still queued. NULL-safe. */
void firc_sub_worker_free(firc_sub_worker_t *w);

/* Takes ownership of job->url even on error; folds by group_id (waiting replaced, running gets a follow-up). */
firc_err_t firc_sub_worker_enqueue(firc_sub_worker_t *w, firc_sub_job_t *job);

void firc_sub_worker_cut_group(firc_sub_worker_t *w, firc_id_t group_id);

bool firc_sub_worker_running_via(firc_sub_worker_t *w, firc_id_t *group_id, uint32_t *mark);

void firc_sub_worker_cut_targets(firc_sub_worker_t *w);

void firc_sub_worker_set_routed_hook_for_test(void (*fn)(void *ud), void *ud);

/* How many jobs are waiting to start (waiting + follow-up); tests only. */
size_t firc_sub_worker_waiting_for_test(firc_sub_worker_t *w);

#endif /* FIRC_SUB_WORKER_H */
