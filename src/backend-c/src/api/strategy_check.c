#include "firc/strategies_api.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "firc/json.h"
#include "firc/stratcheck.h"
#include "firc/tunnet.h"
#include "firc/tstrat.h"
#include "firc/tunproto.h"
#include "groups_internal.h"
#include "strategies_internal.h"

typedef struct {
    const char *site[FIRC_STRATCHECK_SITES];
    size_t n_sites;
    int pick[FIRC_STRATCHECK_STRATEGIES];
    size_t n_pick;
    firc_sc_set_t set;
    const char *tunnel;
} asked_t;

static bool refuse_value(firc_http_res_t *res, const char *error, const char *arg)
{
    firc_strat_no_t no;
    write_refusal(res, firc_strat_refuse(&no, 400, DSY_NO_VALUE, arg, "%s", error), no.why, no.code, no.arg, NULL);
    return false;
}

static bool read_sites(const cJSON *list, asked_t *a, firc_http_res_t *res)
{
    int n = cJSON_IsArray(list) ? cJSON_GetArraySize(list) : 0;
    if (n < 1 || n > FIRC_STRATCHECK_SITES) {
        return refuse_value(res, "sites is a list of 1 to 5 names", "sites");
    }
    const cJSON *one = NULL;
    cJSON_ArrayForEach(one, list) {
        if (!cJSON_IsString(one)) {
            return refuse_value(res, "sites is a list of 1 to 5 names", "sites");
        }
        const char *host = one->valuestring;
        if (!firc_stratcheck_host_ok(host)) {
            return refuse_value(res, "not a site name", host);
        }
        for (size_t i = 0; i < a->n_sites; i++) {
            if (strcasecmp(a->site[i], host) == 0) {
                return refuse_value(res, "the site is named twice", host);
            }
        }
        a->site[a->n_sites++] = host;
    }
    return true;
}

static bool read_pick(const cJSON *list, asked_t *a, firc_http_res_t *res)
{
    int n = cJSON_IsArray(list) ? cJSON_GetArraySize(list) : 0;
    if (n < 1 || n > FIRC_STRATCHECK_STRATEGIES) {
        return refuse_value(res, "pick is a list of 1 to 128 strategy numbers", "pick");
    }
    const cJSON *one = NULL;
    cJSON_ArrayForEach(one, list) {
        if (!cJSON_IsNumber(one) || one->valuedouble != (double)one->valueint) {
            return refuse_value(res, "pick is a list of 1 to 128 strategy numbers", "pick");
        }
        for (size_t i = 0; i < a->n_pick; i++) {
            if (a->pick[i] == one->valueint) {
                return refuse_value(res, "a strategy is picked twice", "pick");
            }
        }
        a->pick[a->n_pick++] = one->valueint;
    }
    return true;
}

static bool is_quic(const char *id) { return strncmp(id, "quic:", 5) == 0; }

static bool bundled(const char *id)
{
    return strcmp(id, "none") != 0 && strncmp(id, "user:", 5) != 0 && firc_dsy_strategy_ok(id, is_quic(id));
}

static bool read_builtin(const cJSON *list, firc_sc_strategy_t *out, asked_t *a, firc_http_res_t *res)
{
    int n = cJSON_IsArray(list) ? cJSON_GetArraySize(list) : 0;
    if (n < 1 || n > FIRC_STRATCHECK_STRATEGIES) {
        return refuse_value(res, "builtin is a list of 1 to 128 ids", "builtin");
    }
    const cJSON *one = NULL;
    cJSON_ArrayForEach(one, list) {
        if (!cJSON_IsString(one)) {
            return refuse_value(res, "builtin is a list of 1 to 128 ids", "builtin");
        }
        const char *id = one->valuestring;
        if (!bundled(id)) {
            return refuse_value(res, "not the id of a bundled strategy", id);
        }
        for (const cJSON *before = list->child; before != one; before = before->next) {
            if (strcmp(before->valuestring, id) == 0) {
                return refuse_value(res, "a strategy is picked twice", id);
            }
        }
        out[a->n_pick] = (firc_sc_strategy_t){.n = (int)a->n_pick + 1, .quic = is_quic(id), .id = id};
        a->n_pick++;
    }
    return true;
}

static bool read_find(const cJSON *find, asked_t *a, firc_http_res_t *res)
{
    const char *name = cJSON_IsString(find) ? find->valuestring : "";
    int set = 0;
    while (set < FIRC_SC_SET_N && strcmp(name, firc_sc_set_names[set]) != 0) {
        set++;
    }
    if (set == FIRC_SC_SET_N) {
        return refuse_value(res, "find is quick, full or quic", "find");
    }
    a->set = (firc_sc_set_t)set;
    return a->n_sites == 1 || refuse_value(res, "a search takes one site", "sites");
}

static bool take_picked(const asked_t *a, const firc_strat_found_t *found, firc_sc_strategy_t *out,
                        firc_http_res_t *res)
{
    for (size_t i = 0; i < a->n_pick; i++) {
        const struct dsy_cand *c = NULL;
        for (size_t k = 0; c == NULL && k < found->n; k++) {
            c = found->v[k].number == a->pick[i] ? &found->v[k] : NULL;
        }
        if (c == NULL) {
            return refuse_value(res, "the text has no strategy of this number", "pick");
        }
        if (c->state != DSY_CAND_OK) {
            write_refusal(res, 400, c->u.why, c->u.code, c->u.arg, NULL);
            return false;
        }
        out[i] = (firc_sc_strategy_t){.n = c->number, .text = c->text, .quic = c->u.prof.proto == DSY_QUIC};
    }
    return true;
}

static const firc_tunnel_t *desync_named(const firc_tunrun_t *run, const char *id)
{
    const firc_tunnels_t *all = run != NULL ? firc_tunrun_config(run) : NULL;
    for (size_t i = 0; all != NULL && i < all->n; i++) {
        if (all->t[i].enable && all->t[i].desync && (id[0] == 0 || strcmp(all->t[i].id, id) == 0)) {
            return &all->t[i];
        }
    }
    return NULL;
}

static bool read_tunnel(const firc_tunrun_t *run, const cJSON *body, asked_t *a, firc_http_res_t *res)
{
    const cJSON *tunnel = cJSON_GetObjectItemCaseSensitive(body, "tunnel");
    if (tunnel == NULL) {
        return true;
    }
    if (!cJSON_IsString(tunnel) || tunnel->valuestring[0] == 0 || desync_named(run, tunnel->valuestring) == NULL) {
        return refuse_value(res, "tunnel is an enabled desync tunnel", "tunnel");
    }
    a->tunnel = tunnel->valuestring;
    return true;
}

static uint32_t desync_mark(const firc_tunrun_t *run, const char *id)
{
    const firc_tunnel_t *t = desync_named(run, id);
    uint32_t mark = 0;
    bool held = false;
    return t != NULL && firc_tunrun_mark_of(run, t->id, &mark, &held) ? mark : 0;
}

static uint32_t uplink_now(void *run, const char *tunnel)
{
    const firc_tunnel_t *t = desync_named(run, tunnel);
    if (t == NULL) {
        return 0;
    }
    uint32_t way = 2166136261U ^ desync_mark(run, tunnel);
    const char *dev = firc_tunnet_uplink_device(t, firc_tunrun_config(run));
    for (; dev != NULL && *dev != 0; dev++) {
        way = (way ^ (uint8_t)*dev) * 16777619U;
    }
    return way;
}

static void write_id(firc_http_res_t *res, int status, cJSON *o, uint32_t id)
{
    if (o == NULL || cJSON_AddNumberToObject(o, "id", id) == NULL) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, status, o);
}

static void start(firc_tunnels_ctx_t *ctx, firc_http_res_t *res, const asked_t *a, const firc_sc_strategy_t *picked)
{
    const char *asked = a->tunnel != NULL ? a->tunnel : "";
    const firc_tunnel_t *t = desync_named(ctx->run, asked);
    const uint32_t mark = desync_mark(ctx->run, asked);
    if (t != NULL && t->uplink != FIRC_UPLINK_AUTO && mark == 0) {
        write_refusal(res, 503, "the uplink of the desync tunnel is not set up", "no_uplink", t->device, NULL);
        return;
    }
    uint32_t id = 0;
    firc_err_t err = FIRC_ERR_NOMEM;
    if (ctx->check == NULL) {
        ctx->check = firc_stratcheck_new(firc_http_res_loop(res), ctx->doh);
    }
    firc_stratcheck_opts_t o = {
        .binary = ctx->binary,
        .files = firc_strat_files_dir(),
        .strategies = firc_strat_dir(),
        .mark = mark,
        .resolver = {"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
        .pool = ctx->app != NULL ? firc_app_pool(ctx->app) : NULL,
        .uplink = t != NULL ? uplink_now : NULL,
        .ud = ctx->run,
    };
    if (t != NULL) {
        snprintf(o.tunnel, sizeof o.tunnel, "%s", t->id);
    }
    if (ctx->check != NULL) {
        err = picked != NULL ? firc_stratcheck_start(ctx->check, &o, a->site, a->n_sites, picked, a->n_pick, &id)
                             : firc_stratcheck_find(ctx->check, &o, a->site[0], a->set, &id);
    }
    if (err != FIRC_OK) {
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    write_id(res, 202, cJSON_CreateObject(), id);
}

static void check_text(firc_tunnels_ctx_t *ctx, firc_http_res_t *res, const asked_t *a, const char *text)
{
    firc_strat_found_t found;
    firc_strat_no_t no;
    int status = firc_strat_parse(firc_strat_dir(), text, &found, &no);
    if (status != 200) {
        write_refusal(res, status, no.why, no.code, no.arg, NULL);
        return;
    }
    firc_sc_strategy_t picked[FIRC_STRATCHECK_STRATEGIES];
    if (take_picked(a, &found, picked, res)) {
        start(ctx, res, a, picked);
    }
    firc_strat_found_free(&found);
}

static void read_check(firc_tunnels_ctx_t *ctx, firc_http_res_t *res, const cJSON *body)
{
    const cJSON *text = cJSON_GetObjectItemCaseSensitive(body, "text");
    const cJSON *find = cJSON_GetObjectItemCaseSensitive(body, "find");
    const cJSON *pick = cJSON_GetObjectItemCaseSensitive(body, "pick");
    const cJSON *builtin = cJSON_GetObjectItemCaseSensitive(body, "builtin");
    asked_t a = {.n_sites = 0};
    if (!read_sites(cJSON_GetObjectItemCaseSensitive(body, "sites"), &a, res) || !read_tunnel(ctx->run, body, &a, res)) {
        return;
    }
    if (builtin != NULL) {
        firc_sc_strategy_t picked[FIRC_STRATCHECK_STRATEGIES] = {0};
        if (find != NULL || pick != NULL || text != NULL) {
            refuse_value(res, "builtin goes without text, pick and find", "builtin");
        } else if (read_builtin(builtin, picked, &a, res)) {
            start(ctx, res, &a, picked);
        }
    } else if (find != NULL) {
        if (read_find(find, &a, res)) {
            start(ctx, res, &a, NULL);
        }
    } else if (read_pick(pick, &a, res)) {
        if (cJSON_IsString(text)) {
            check_text(ctx, res, &a, text->valuestring);
        } else {
            refuse_value(res, "text must be a string", "text");
        }
    }
}

static void handle_start(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    const firc_stratcheck_view_t *v = ctx->check != NULL ? firc_stratcheck_view(ctx->check) : NULL;
    if (v != NULL && v->state == FIRC_SC_RUNNING) {
        cJSON *o = firc_json_error("a check is running");
        if (o != NULL && cJSON_AddStringToObject(o, "code", "running") == NULL) {
            cJSON_Delete(o);
            o = NULL;
        }
        write_id(res, 409, o, v->id);
        return;
    }
    if (ctx->doh == NULL) {
        write_refusal(res, 503, "DNS over HTTPS is not running", "no_doh", "", NULL);
        return;
    }
    cJSON *body = read_body(req, res, "text");
    if (body != NULL) {
        read_check(ctx, res, body);
        cJSON_Delete(body);
    }
}

static bool add_score(cJSON *o, const char *state, const firc_sc_cell_t *c)
{
    return cJSON_AddStringToObject(o, "state", state) != NULL &&
           cJSON_AddNumberToObject(o, "opened", c->opened) != NULL &&
           cJSON_AddNumberToObject(o, "tried", c->tried) != NULL;
}

static const char *const protos[] = {"tcp", "quic"};

static bool add_view(cJSON *o, const firc_stratcheck_view_t *v)
{
    if (cJSON_AddNumberToObject(o, "id", v->id) == NULL ||
        cJSON_AddStringToObject(o, "state", firc_sc_state_names[v->state]) == NULL ||
        cJSON_AddStringToObject(o, "mode", v->find ? "find" : "check") == NULL ||
        (v->tunnel[0] != 0 && cJSON_AddStringToObject(o, "tunnel", v->tunnel) == NULL) ||
        (v->find && v->state == FIRC_SC_DONE &&
         cJSON_AddStringToObject(o, "end", firc_sc_end_names[v->end]) == NULL) ||
        (v->find && cJSON_AddNumberToObject(o, "found", v->found) == NULL) ||
        cJSON_AddNumberToObject(o, "done", v->done) == NULL || cJSON_AddNumberToObject(o, "total", v->total) == NULL ||
        cJSON_AddNumberToObject(o, "leftS", v->left_s) == NULL) {
        return false;
    }
    cJSON *sites = cJSON_AddArrayToObject(o, "sites");
    cJSON *pick = cJSON_AddArrayToObject(o, "pick");
    cJSON *rows = cJSON_AddArrayToObject(o, "rows");
    if (sites == NULL || pick == NULL || rows == NULL) {
        return false;
    }
    for (size_t i = 0; i < v->n_sites; i++) {
        const firc_sc_site_t *s = &v->site[i];
        cJSON *one = add_object(sites);
        if (one == NULL || cJSON_AddStringToObject(one, "host", s->host) == NULL) {
            return false;
        }
        for (int q = 0; q < 2; q++) {
            cJSON *base = v->plays[q] ? cJSON_AddObjectToObject(one, protos[q]) : NULL;
            if (v->plays[q] && (base == NULL || !add_score(base, firc_sc_site_names[s->base[q].state], &s->base[q]))) {
                return false;
            }
        }
    }
    for (size_t r = 0; r < v->n_rows; r++) {
        cJSON *n = cJSON_CreateNumber(v->row[r].n);
        if (n == NULL || !cJSON_AddItemToArray(pick, n)) {
            cJSON_Delete(n);
            return false;
        }
        cJSON *row = add_object(rows);
        cJSON *cells = row != NULL && cJSON_AddNumberToObject(row, "n", v->row[r].n) != NULL &&
                               (v->row[r].id[0] == 0 || cJSON_AddStringToObject(row, "id", v->row[r].id) != NULL) &&
                               cJSON_AddStringToObject(row, "proto", protos[v->row[r].quic]) != NULL
                           ? cJSON_AddArrayToObject(row, "cells")
                           : NULL;
        for (size_t i = 0; i < v->n_sites; i++) {
            const firc_sc_cell_t *c = &v->row[r].cell[i];
            cJSON *one = cells != NULL ? add_object(cells) : NULL;
            if (one == NULL || !add_score(one, firc_sc_cell_names[c->state], c)) {
                return false;
            }
        }
    }
    return true;
}

static void handle_view(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    static const firc_stratcheck_view_t none = {.state = FIRC_SC_IDLE};
    const firc_tunnels_ctx_t *ctx = ud;
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || !add_view(o, ctx->check != NULL ? firc_stratcheck_view(ctx->check) : &none)) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static bool add_find(cJSON *list, const firc_sc_find_t *f, const firc_strat_about_t *about)
{
    cJSON *o = add_object(list);
    return o != NULL && cJSON_AddStringToObject(o, "text", f->text) != NULL && add_parts(o, f->parts, f->n_parts) &&
           cJSON_AddStringToObject(o, "name", about->name) != NULL &&
           cJSON_AddNumberToObject(o, "family", f->family) != NULL &&
           cJSON_AddNumberToObject(o, "opened", f->opened) != NULL &&
           cJSON_AddNumberToObject(o, "tried", f->tried) != NULL && cJSON_AddNumberToObject(o, "ms", f->ms) != NULL &&
           (about->same[0] == 0 || cJSON_AddStringToObject(o, "same", about->same) != NULL);
}

static cJSON *finds_json(const firc_sc_finds_t *f, const firc_strat_about_t *about)
{
    cJSON *o = cJSON_CreateObject();
    cJSON *list = cJSON_AddNumberToObject(o, "id", f->id) != NULL &&
                          cJSON_AddStringToObject(o, "site", f->site) != NULL &&
                          cJSON_AddStringToObject(o, "set", f->site[0] != 0 ? firc_sc_set_names[f->set] : "") != NULL &&
                          (f->tunnel[0] == 0 || cJSON_AddStringToObject(o, "tunnel", f->tunnel) != NULL)
                      ? cJSON_AddArrayToObject(o, "found")
                      : NULL;
    bool ok = list != NULL;
    for (size_t i = 0; ok && i < f->n; i++) {
        ok = add_find(list, &f->v[i], &about[i]);
    }
    if (!ok) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static void handle_finds(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    static firc_sc_finds_t none;
    const firc_tunnels_ctx_t *ctx = ud;
    const firc_sc_finds_t *f = ctx->check != NULL ? firc_stratcheck_finds(ctx->check) : &none;
    uint64_t idents[FIRC_STRATCHECK_FINDS];
    for (size_t i = 0; i < f->n; i++) {
        idents[i] = f->v[i].ident;
    }
    firc_strat_about_t *about = malloc((f->n + 1) * sizeof *about);
    int err = about != NULL ? firc_strat_about(firc_strat_dir(), idents, f->n, about) : ENOMEM;
    cJSON *o = err == 0 ? finds_json(f, about) : NULL;
    free(about);
    if (o != NULL) {
        firc_http_res_write_json(res, 200, o);
    } else {
        firc_http_res_write_error(res, 500, err != 0 ? strerror(err) : "out of memory");
    }
}

static void handle_stop(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    const firc_tunnels_ctx_t *ctx = ud;
    const char *text = firc_http_req_query(req, "id");
    size_t digits = text != NULL ? strspn(text, "0123456789") : 0;
    if (text != NULL && text[digits] != 0) {
        refuse_value(res, "id is a number", "id");
        return;
    }
    errno = 0;
    unsigned long long id = text != NULL ? strtoull(text, NULL, 10) : 0;
    if (ctx->check != NULL && errno == 0 && id <= UINT32_MAX) {
        firc_stratcheck_stop(ctx->check, (uint32_t)id);
    }
    firc_http_res_write(res, 204, NULL, NULL, 0);
}

void firc_strategy_check_register_routes(firc_httpd_t *h, firc_tunnels_ctx_t *ctx)
{
    must_route(h, "POST", "/api/v1/strategy-check", handle_start, ctx);
    must_route(h, "GET", "/api/v1/strategy-check", handle_view, ctx);
    must_route(h, "DELETE", "/api/v1/strategy-check", handle_stop, ctx);
    must_route(h, "GET", "/api/v1/strategy-finds", handle_finds, ctx);
}
