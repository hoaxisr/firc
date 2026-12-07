#ifndef FIRC_TEST_APP_LISTS_UTIL_H
#define FIRC_TEST_APP_LISTS_UTIL_H

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "firc/app.h"
#include "firc/loop.h"
#include "firc/ruleset.h"

static inline firc_id_t list_at(firc_app_t *app, firc_id_t gid, size_t i)
{
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, gid);
    const firc_group_t *g = rs != NULL ? firc_ruleset_group(rs) : NULL;
    firc_id_t none = {{0, 0, 0, 0}};
    return g != NULL && i < g->n_lists ? g->lists[i]->id : none;
}

static inline firc_id_t list0(firc_app_t *app, firc_id_t gid) { return list_at(app, gid, 0); }

static int64_t g_lists_wall_s;

static inline int64_t lists_wall_s(void) { return g_lists_wall_s != 0 ? g_lists_wall_s : (int64_t)time(NULL); }

typedef struct lists_req {
    _Atomic int refs;
    _Atomic int done;
    firc_app_t *app;
    firc_id_t id;
    firc_id_t list_id;
    char url[256];
    bool request;
    firc_err_t err;
    bool found;
    firc_sub_sync_state_t state;
    bool applying;
    uint32_t last_update;
} lists_req_t;

static inline void lists_req_unref(lists_req_t *r)
{
    if (atomic_fetch_sub(&r->refs, 1) == 1) { free(r); }
}

static inline void lists_req_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    lists_req_t *r = ud;
    if (r->request) {
        r->err = r->url[0] != '\0' ? firc_app_set_list_url(r->app, r->id, r->list_id, r->url) : FIRC_OK;
    }
    firc_ruleset_t *rs = firc_app_find_group_by_id(r->app, r->id);
    const firc_group_t *g = rs != NULL ? firc_ruleset_group(rs) : NULL;
    const firc_group_list_t *l = NULL;
    for (size_t i = 0; g != NULL && i < g->n_lists; i++) {
        if (firc_id_equal(g->lists[i]->id, r->list_id)) { l = g->lists[i]; }
    }
    r->found = l != NULL;
    if (l != NULL) {
        r->last_update = l->last_update;
    }
    if (r->request && r->err == FIRC_OK) { r->err = firc_app_request_sync(r->app, r->id, r->list_id); }
    if (l != NULL) {
        r->state = l->sync_state;
        r->applying = l->sync_progress.applying;
    }
    atomic_store(&r->done, 1);
    lists_req_unref(r);
}

static inline bool lists_req_run(firc_loop_t *loop, lists_req_t *out)
{
    lists_req_t *r = malloc(sizeof(*r));
    if (r == NULL) { return false; }
    *r = *out;
    atomic_init(&r->refs, 2);
    atomic_init(&r->done, 0);
    if (firc_loop_post(loop, lists_req_cb, r) != FIRC_OK) {
        free(r);
        return false;
    }
    bool ok = false;
    for (int waited = 0; waited < 10000; waited++) {
        if (atomic_load(&r->done)) {
            ok = true;
            break;
        }
        struct timespec ts = {0, 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    if (ok) {
        memcpy(out, r, sizeof(*out));
    }
    lists_req_unref(r);
    return ok;
}

static inline firc_err_t lists_sync_by_request_at(firc_app_t *app, firc_loop_t *loop, firc_id_t id, firc_id_t list_id,
                                               int64_t now, const char *url, bool *changed)
{
    *changed = false;
    g_lists_wall_s = now;
    lists_req_t r;
    memset(&r, 0, sizeof r);
    r.app = app;
    r.id = id;
    r.list_id = list_id;
    r.request = true;
    if (url != NULL) { snprintf(r.url, sizeof r.url, "%s", url); }
    if (!lists_req_run(loop, &r)) { return FIRC_ERR_IO; }
    if (r.err != FIRC_OK) { return r.err; }
    uint32_t before = r.last_update;
    r.request = false;
    for (int waited = 0; waited < 2000; waited++) {
        if (!lists_req_run(loop, &r)) { return FIRC_ERR_IO; }
        if (!r.found) { return FIRC_ERR_NOENT; }
        if (r.state != FIRC_SUB_SYNC_QUEUED && r.state != FIRC_SUB_SYNC_FETCHING && !r.applying) {
            *changed = r.last_update != before;
            return r.state == FIRC_SUB_SYNC_ERROR ? FIRC_ERR_UPSTREAM : FIRC_OK;
        }
        struct timespec ts = {0, 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return FIRC_ERR_IO;
}

static inline firc_err_t lists_sync_by_request(firc_app_t *app, firc_loop_t *loop, firc_id_t id, firc_id_t list_id,
                                               int64_t now, const char *url, bool *changed)
{
    firc_err_t err = lists_sync_by_request_at(app, loop, id, list_id, now, url, changed);
    g_lists_wall_s = 0;
    return err;
}

#endif
