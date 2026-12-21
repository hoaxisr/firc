#include "firc/strategies_api.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/bytebuf.h"
#include "firc/ruleset.h"
#include "firc/tstrat.h"
#include "firc/tunproto.h"
#include "dsygolden.h"
#include "groups_internal.h"

#define ROWS_CAP (1 + DSY_BUILTIN_N + FIRC_DSY_QUIC_N + 256)
#define WHY_CAP 256

static const char *const kinds[] = {"none", "golden", "silver", "user", "quic"};
_Static_assert(sizeof kinds / sizeof *kinds == FIRC_STRAT_KIND_N, "one name per strategy kind");

static bool require_run(const firc_tunnels_ctx_t *ctx, firc_http_res_t *res)
{
    if (ctx->run == NULL) {
        firc_http_res_write_error(res, 503, "tunnels are not running");
        return false;
    }
    return true;
}

static bool add_row(cJSON *a, const firc_strat_t *r)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || !cJSON_AddItemToArray(a, o)) {
        cJSON_Delete(o);
        return false;
    }
    return cJSON_AddStringToObject(o, "id", r->id) != NULL && cJSON_AddStringToObject(o, "name", r->name) != NULL &&
           cJSON_AddStringToObject(o, "kind", kinds[r->kind]) != NULL &&
           cJSON_AddStringToObject(o, "text", r->text) != NULL &&
           (r->note[0] == 0 || cJSON_AddStringToObject(o, "note", r->note) != NULL) &&
           (r->error[0] == 0 || cJSON_AddStringToObject(o, "error", r->error) != NULL);
}

static void handle_list(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    (void)ud;
    firc_strat_t *rows = malloc(ROWS_CAP * sizeof *rows);
    size_t n = 0;
    int err = rows != NULL ? firc_strat_list(firc_strat_dir(), rows, ROWS_CAP, &n) : ENOMEM;
    if (err != 0) {
        free(rows);
        firc_http_res_write_error(res, 500, strerror(err));
        return;
    }
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_AddArrayToObject(o, "strategies");
    bool ok = a != NULL;
    for (size_t i = 0; ok && i < n; i++) {
        ok = add_row(a, &rows[i]);
    }
    firc_strat_free(rows, n);
    free(rows);
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static void handle_add(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    cJSON *body = parse_body_json(req);
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(body, "name");
    const cJSON *text = cJSON_GetObjectItemCaseSensitive(body, "text");
    if (!cJSON_IsString(name) || !cJSON_IsString(text)) {
        cJSON_Delete(body);
        firc_http_res_write_error(res, 400, "name and text must be strings");
        return;
    }
    char id[48];
    snprintf(id, sizeof id, "user:%s", name->valuestring);
    cJSON *o = cJSON_CreateObject();
    if (cJSON_AddStringToObject(o, "id", id) == NULL) {
        cJSON_Delete(o);
        cJSON_Delete(body);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    char why[WHY_CAP];
    int status = firc_strat_add(firc_strat_dir(), name->valuestring, text->valuestring, why, sizeof why);
    cJSON_Delete(body);
    if (status != 201) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, status, why);
        return;
    }
    firc_http_res_write_json(res, 201, o);
    (void)firc_tunrun_restart_desync(ctx->run);
}

static bool pins(const firc_group_t *g, const char *name)
{
    for (size_t i = 0; i < g->n_rules; i++) {
        const char *tcp = g->rules[i]->strategy_tcp;
        if (tcp != NULL && strncmp(tcp, "user:", 5) == 0 && strcmp(tcp + 5, name) == 0) {
            return true;
        }
    }
    return false;
}

static firc_err_t pinned_by(const firc_tunnels_ctx_t *ctx, const char *name, firc_bytebuf_t *b, bool *any)
{
    firc_err_t err = firc_bytebuf_append_str(b, "strategy ");
    if (err == FIRC_OK) {
        err = firc_bytebuf_append_str(b, name);
    }
    if (err == FIRC_OK) {
        err = firc_bytebuf_append_str(b, " is pinned by groups ");
    }
    *any = false;
    size_t n = ctx->app != NULL ? firc_app_user_group_count(ctx->app) : 0;
    for (size_t i = 0; err == FIRC_OK && i < n; i++) {
        const firc_group_t *g = firc_ruleset_group(firc_app_user_group_at(ctx->app, i));
        if (g == NULL || !pins(g, name)) {
            continue;
        }
        if (*any) {
            err = firc_bytebuf_append_str(b, ", ");
        }
        if (err == FIRC_OK) {
            err = firc_bytebuf_append_str(b, g->name != NULL ? g->name : "");
        }
        *any = true;
    }
    if (err == FIRC_OK) {
        err = firc_bytebuf_append_byte(b, 0);
    }
    return err;
}

static void handle_remove(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    const char *name = firc_http_req_param(req, "name");
    firc_bytebuf_t msg;
    firc_bytebuf_init(&msg);
    bool any = false;
    firc_err_t err = pinned_by(ctx, name, &msg, &any);
    if (err != FIRC_OK || any) {
        firc_http_res_write_error(res, err != FIRC_OK ? 500 : 409,
                                  err != FIRC_OK ? "out of memory" : (const char *)msg.data);
        firc_bytebuf_free(&msg);
        return;
    }
    firc_bytebuf_free(&msg);
    char why[WHY_CAP];
    int status = firc_strat_remove(firc_strat_dir(), name, why, sizeof why);
    if (status != 204) {
        firc_http_res_write_error(res, status, why);
        return;
    }
    firc_http_res_write(res, 204, NULL, NULL, 0);
    (void)firc_tunrun_restart_desync(ctx->run);
}

void firc_strategies_register_routes(firc_httpd_t *h, firc_tunnels_ctx_t *ctx)
{
    must_route(h, "GET", "/api/v1/strategies", handle_list, ctx);
    must_route(h, "POST", "/api/v1/strategies", handle_add, ctx);
    must_route(h, "DELETE", "/api/v1/strategies/{name}", handle_remove, ctx);
}
