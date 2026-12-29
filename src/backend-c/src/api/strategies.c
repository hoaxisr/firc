#include "firc/strategies_api.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/bytebuf.h"
#include "firc/hash.h"
#include "firc/json.h"
#include "firc/ruleset.h"
#include "firc/tfiles.h"
#include "firc/tstrat.h"
#include "firc/tunproto.h"
#include "dsygolden.h"
#include "groups_internal.h"
#include "strategies_internal.h"

#define ROWS_CAP (1 + DSY_BUILTIN_N + FIRC_DSY_QUIC_N + 256)
#define NAMES_SHOWN 32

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

static bool holds_zero(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (b[i] == 0) {
            return true;
        }
        if (b[i] != '\\') {
            continue;
        }
        i++;
        if (i == n || b[i] != 'u') {
            continue;
        }
        bool some = false;
        for (size_t k = 1; k <= 4; k++) {
            if (i + k >= n || !isxdigit(b[i + k])) {
                return true;
            }
            some = some || b[i + k] != '0';
        }
        if (!some) {
            return true;
        }
    }
    return false;
}

static bool add_string(cJSON *a, const char *s)
{
    cJSON *one = cJSON_CreateString(s);
    if (one == NULL || !cJSON_AddItemToArray(a, one)) {
        cJSON_Delete(one);
        return false;
    }
    return true;
}

static bool add_users(cJSON *o, const firc_file_t *f)
{
    cJSON *a = cJSON_AddArrayToObject(o, "usedBy");
    bool ok = a != NULL;
    for (size_t i = 0; ok && i < f->n_users; i++) {
        ok = add_string(a, f->users[i]);
    }
    return ok;
}

static void write_reason(firc_http_res_t *res, int status, const char *error, const char *code, const char *arg,
                         const char *name, const firc_file_t *used)
{
    cJSON *o = firc_json_error(error);
    if (o == NULL || (code[0] != 0 && (cJSON_AddStringToObject(o, "code", code) == NULL ||
                                       cJSON_AddStringToObject(o, "arg", arg) == NULL)) ||
        (name != NULL && cJSON_AddStringToObject(o, "name", name) == NULL) || (used != NULL && !add_users(o, used))) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, status, o);
}

void write_refusal(firc_http_res_t *res, int status, const char *error, const char *code, const char *arg,
                   const char *name)
{
    write_reason(res, status, error, code, arg, name, NULL);
}

cJSON *read_body(firc_http_req_t *req, firc_http_res_t *res, const char *field)
{
    size_t n = 0;
    const uint8_t *b = firc_http_req_body(req, &n);
    if (holds_zero(b, n)) {
        write_refusal(res, 400, "a zero byte in the text", "value", field, NULL);
        return NULL;
    }
    cJSON *body = parse_body_json(req);
    if (body == NULL) {
        write_refusal(res, 400, "not a JSON body", "value", field, NULL);
    }
    return body;
}

cJSON *add_object(cJSON *a)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || !cJSON_AddItemToArray(a, o)) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static bool add_pair(cJSON *a, const char *k1, const char *v1, const char *k2, const char *v2)
{
    cJSON *o = a != NULL ? add_object(a) : NULL;
    return o != NULL && cJSON_AddStringToObject(o, k1, v1) != NULL && cJSON_AddStringToObject(o, k2, v2) != NULL;
}

static bool add_notes(cJSON *o, const struct dsy_note *notes)
{
    if (notes[0].code == NULL) {
        return true;
    }
    cJSON *a = cJSON_AddArrayToObject(o, "notes");
    for (int i = 0; i < DSY_NOTES_MAX && notes[i].code != NULL; i++) {
        if (!add_pair(a, "code", notes[i].code, "arg", notes[i].arg)) {
            return false;
        }
    }
    return a != NULL;
}

bool add_parts(cJSON *o, const struct dsy_part *parts, size_t n)
{
    cJSON *a = cJSON_AddArrayToObject(o, "parts");
    for (size_t i = 0; i < n; i++) {
        if (!add_pair(a, "kind", parts[i].kind, "arg", parts[i].arg)) {
            return false;
        }
    }
    return a != NULL;
}

static bool add_reason(cJSON *o, const char *error, const char *code, const char *arg)
{
    return code[0] == 0 ||
           (cJSON_AddStringToObject(o, "error", error) != NULL && cJSON_AddStringToObject(o, "code", code) != NULL &&
            cJSON_AddStringToObject(o, "arg", arg) != NULL);
}

static bool pins(const firc_group_t *g, const char *name)
{
    for (size_t i = 0; i < g->n_rules; i++) {
        const char *const ids[2] = {g->rules[i]->strategy_tcp, g->rules[i]->strategy_quic};
        for (size_t p = 0; p < 2; p++) {
            if (ids[p] != NULL && strncmp(ids[p], "user:", 5) == 0 && strcmp(ids[p] + 5, name) == 0) {
                return true;
            }
        }
    }
    return false;
}

static bool add_groups(cJSON *o, const firc_app_t *app, const char *name)
{
    cJSON *a = NULL;
    size_t n = app != NULL ? firc_app_user_group_count(app) : 0;
    for (size_t i = 0; i < n; i++) {
        const firc_group_t *g = firc_ruleset_group(firc_app_user_group_at(app, i));
        if (g == NULL || !pins(g, name)) {
            continue;
        }
        if (a == NULL && (a = cJSON_AddArrayToObject(o, "groups")) == NULL) {
            return false;
        }
        if (!add_string(a, g->name != NULL ? g->name : "")) {
            return false;
        }
    }
    return true;
}

static bool add_stats(cJSON *o, const firc_tunrun_own_t *tun, size_t n_tun, const char *id)
{
    const firc_dsy_own_t *own[FIRC_TUN_MAX];
    const char *seen[FIRC_TUN_MAX * NAMES_SHOWN] = {NULL};
    size_t n_own = 0, n_seen = 0;
    double tried = 0, won = 0;
    for (size_t i = 0; i < n_tun; i++) {
        for (size_t k = 0; k < tun[i].n; k++) {
            if (strcmp(tun[i].v[k].id, id) == 0) {
                own[n_own++] = &tun[i].v[k];
                tried += tun[i].v[k].tried;
                won += tun[i].v[k].won;
                break;
            }
        }
    }
    cJSON *names = cJSON_CreateArray();
    bool ok = names != NULL;
    for (size_t rank = 0; ok && rank < NAMES_SHOWN; rank++) {
        for (size_t i = 0; ok && i < n_own; i++) {
            if (rank >= own[i]->n_names) {
                continue;
            }
            const char *name = own[i]->names[rank];
            size_t at = 0;
            while (at < n_seen && strcmp(seen[at], name) != 0) {
                at++;
            }
            if (at < n_seen) {
                tried--;
                won--;
                continue;
            }
            seen[n_seen++] = name;
            ok = n_seen > NAMES_SHOWN || add_string(names, name);
        }
    }
    cJSON *s = ok ? cJSON_AddObjectToObject(o, "stats") : NULL;
    if (s == NULL || cJSON_AddNumberToObject(s, "tried", tried) == NULL ||
        cJSON_AddNumberToObject(s, "won", won) == NULL || !cJSON_AddItemToObject(s, "names", names)) {
        cJSON_Delete(names);
        return false;
    }
    return true;
}

static bool add_proto(cJSON *o, bool quic)
{
    return cJSON_AddStringToObject(o, "proto", quic ? "quic" : "tcp") != NULL;
}

static bool add_row(cJSON *a, const firc_strat_t *r, const firc_app_t *app, const firc_tunrun_own_t *tun, size_t n_tun)
{
    bool own = r->kind == FIRC_STRAT_USER && r->id[0] != 0;
    cJSON *o = add_object(a);
    return o != NULL && cJSON_AddStringToObject(o, "id", r->id) != NULL &&
           cJSON_AddStringToObject(o, "name", r->name) != NULL &&
           cJSON_AddStringToObject(o, "kind", kinds[r->kind]) != NULL &&
           (r->kind != FIRC_STRAT_USER || add_proto(o, r->quic)) &&
           cJSON_AddStringToObject(o, "text", r->text) != NULL && add_parts(o, r->parts, r->n_parts) &&
           add_notes(o, r->notes) && add_reason(o, r->error, r->code, r->arg) &&
           (!own || (add_groups(o, app, r->name) && add_stats(o, tun, n_tun, r->id)));
}

static bool own_row(const firc_strat_t *r)
{
    return r->kind == FIRC_STRAT_USER && r->id[0] != 0;
}

static bool named_in(const struct dsy_order *o, size_t from, size_t to, const char *name)
{
    for (size_t i = from; i < to; i++) {
        if (strcmp(o->names[i], name) == 0) {
            return true;
        }
    }
    return false;
}

static bool add_side(cJSON *a, const struct dsy_order *o, size_t from, size_t to, const firc_strat_t *rows, size_t n,
                     bool unnamed)
{
    bool ok = a != NULL;
    for (size_t i = 0; ok && unnamed && i < n; i++) {
        ok = !own_row(&rows[i]) || named_in(o, 0, o->n, rows[i].name) || add_string(a, rows[i].name);
    }
    for (size_t k = from; ok && k < to; k++) {
        for (size_t i = 0; ok && i < n; i++) {
            ok = !own_row(&rows[i]) || strcmp(rows[i].name, o->names[k]) != 0 || add_string(a, rows[i].name);
        }
    }
    return ok;
}

static bool add_order(cJSON *o, const firc_strat_t *rows, size_t n)
{
    struct dsy_order *ord = malloc(sizeof *ord);
    if (ord == NULL) {
        return false;
    }
    bool ok = true;
    if (dsy_order_read(firc_strat_dir(), ord) == 1) {
        cJSON *v = cJSON_AddObjectToObject(o, "order");
        ok = v != NULL && add_side(cJSON_AddArrayToObject(v, "above"), ord, 0, ord->above, rows, n, true) &&
             add_side(cJSON_AddArrayToObject(v, "below"), ord, ord->above, ord->n, rows, n, false);
    }
    free(ord);
    return ok;
}

static void handle_list(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    const firc_tunnels_ctx_t *ctx = ud;
    firc_strat_t *rows = malloc(ROWS_CAP * sizeof *rows);
    size_t n = 0;
    int err = rows != NULL ? firc_strat_list(firc_strat_dir(), rows, ROWS_CAP, &n) : ENOMEM;
    if (err != 0) {
        free(rows);
        firc_http_res_write_error(res, 500, strerror(err));
        return;
    }
    firc_tunrun_own_t tun[FIRC_TUN_MAX];
    size_t n_tun = ctx->run != NULL ? firc_tunrun_desync_own(ctx->run, tun) : 0;
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_AddArrayToObject(o, "strategies");
    bool ok = a != NULL && cJSON_AddBoolToObject(o, "running", n_tun > 0) != NULL;
    for (size_t i = 0; ok && i < n; i++) {
        ok = add_row(a, &rows[i], ctx->app, tun, n_tun);
    }
    ok = ok && add_order(o, rows, n);
    firc_strat_free(rows, n);
    free(rows);
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static const char *state_of(const struct dsy_cand *c, const firc_strat_about_t *about)
{
    static const char *const states[] = {
        [DSY_CAND_OK] = "ok", [DSY_CAND_FILE] = "file", [DSY_CAND_REFUSED] = "refused"};
    return about->same[0] != 0 ? "known" : states[c->state];
}

static bool add_found(cJSON *a, const struct dsy_cand *c, const firc_strat_about_t *about)
{
    struct dsy_part parts[DSY_PARTS_MAX];
    int n = dsy_describe(&c->u.prof, parts, DSY_PARTS_MAX);
    cJSON *o = add_object(a);
    if (o == NULL || cJSON_AddNumberToObject(o, "n", c->number) == NULL ||
        cJSON_AddStringToObject(o, "state", state_of(c, about)) == NULL || !add_proto(o, c->u.prof.proto == DSY_QUIC) ||
        cJSON_AddStringToObject(o, "name", about->name) == NULL || cJSON_AddStringToObject(o, "text", c->text) == NULL ||
        !add_parts(o, parts, (size_t)n) || !add_notes(o, c->u.notes) ||
        !add_reason(o, c->u.why, c->u.code, c->u.arg) ||
        (about->same[0] != 0 && cJSON_AddStringToObject(o, "same", about->same) == NULL)) {
        return false;
    }
    if (about->file[0] == 0) {
        return true;
    }
    cJSON *f = cJSON_AddObjectToObject(o, "file");
    return f != NULL && cJSON_AddStringToObject(f, "name", about->file) != NULL &&
           cJSON_AddNumberToObject(f, "at", (double)about->at) != NULL;
}

static void handle_parse(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)ud;
    cJSON *body = read_body(req, res, "text");
    if (body == NULL) {
        return;
    }
    const cJSON *text = cJSON_GetObjectItemCaseSensitive(body, "text");
    if (!cJSON_IsString(text)) {
        cJSON_Delete(body);
        write_refusal(res, 400, "text must be a string", "value", "text", NULL);
        return;
    }
    firc_strat_found_t found;
    firc_strat_no_t no;
    int status = firc_strat_parse(firc_strat_dir(), text->valuestring, &found, &no);
    cJSON_Delete(body);
    if (status != 200) {
        write_refusal(res, status, no.why, no.code, no.arg, NULL);
        return;
    }
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_AddArrayToObject(o, "found");
    bool ok = a != NULL && cJSON_AddNumberToObject(o, "free", (double)found.free) != NULL &&
              cJSON_AddNumberToObject(o, "freeQuic", (double)found.free_quic) != NULL;
    for (size_t i = 0; ok && i < found.n; i++) {
        ok = add_found(a, &found.v[i], &found.about[i]);
    }
    firc_strat_found_free(&found);
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static bool read_list(const cJSON *list, firc_strat_new_t *v, size_t cap)
{
    size_t n = 0;
    const cJSON *one = NULL;
    cJSON_ArrayForEach(one, list) {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(one, "name");
        const cJSON *text = cJSON_GetObjectItemCaseSensitive(one, "text");
        if (n == cap || !cJSON_IsString(name) || !cJSON_IsString(text)) {
            return false;
        }
        v[n++] = (firc_strat_new_t){name->valuestring, text->valuestring};
    }
    return n > 0;
}

static cJSON *added_answer(const firc_strat_new_t *v, size_t n)
{
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_AddArrayToObject(o, "added");
    bool ok = a != NULL;
    for (size_t i = 0; ok && i < n; i++) {
        char id[48];
        cJSON *one = add_object(a);
        snprintf(id, sizeof id, "user:%s", v[i].name);
        ok = one != NULL && cJSON_AddStringToObject(one, "id", id) != NULL;
    }
    if (!ok) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static bool add_all(const cJSON *list, firc_http_res_t *res)
{
    size_t n = cJSON_IsArray(list) ? (size_t)cJSON_GetArraySize(list) : 0;
    firc_strat_new_t *v = calloc(n + 1, sizeof *v);
    cJSON *o = NULL;
    int status = 500;
    if (v == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
    } else if (!read_list(list, v, n)) {
        write_refusal(res, 400, "strategies is a list of name and text", "value", "strategies", NULL);
    } else if ((o = added_answer(v, n)) == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
    } else {
        firc_strat_no_t no;
        status = firc_strat_add_all(firc_strat_dir(), v, n, &no);
        if (status == 201) {
            firc_http_res_write_json(res, 201, o);
        } else {
            cJSON_Delete(o);
            write_refusal(res, status, no.why, no.code, no.arg, no.at < n ? v[no.at].name : NULL);
        }
    }
    free(v);
    return status == 201;
}

static void handle_add(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    cJSON *body = read_body(req, res, "strategies");
    if (body == NULL) {
        return;
    }
    bool added = add_all(cJSON_GetObjectItemCaseSensitive(body, "strategies"), res);
    cJSON_Delete(body);
    if (added) {
        (void)firc_tunrun_restart_desync(ctx->run);
    }
}

static firc_err_t join(firc_bytebuf_t *b, const char *name)
{
    firc_err_t err = b->len > 0 ? firc_bytebuf_append_str(b, ", ") : FIRC_OK;
    return err == FIRC_OK ? firc_bytebuf_append_str(b, name) : err;
}

static firc_err_t pinned_by(const firc_tunnels_ctx_t *ctx, const char *name, firc_bytebuf_t *b, bool *any)
{
    firc_err_t err = FIRC_OK;
    size_t n = ctx->app != NULL ? firc_app_user_group_count(ctx->app) : 0;
    *any = false;
    for (size_t i = 0; err == FIRC_OK && i < n; i++) {
        const firc_group_t *g = firc_ruleset_group(firc_app_user_group_at(ctx->app, i));
        if (g == NULL || !pins(g, name)) {
            continue;
        }
        err = join(b, g->name != NULL ? g->name : "");
        *any = true;
    }
    return err == FIRC_OK ? firc_bytebuf_append_byte(b, 0) : err;
}

static void write_used(firc_http_res_t *res, const char *what, const char *name, const char *how,
                       const firc_bytebuf_t *users, const firc_file_t *file)
{
    const char *arg = (const char *)users->data;
    size_t cap = strlen(what) + strlen(name) + strlen(how) + strlen(arg) + 1;
    char *error = malloc(cap);
    if (error == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    snprintf(error, cap, "%s%s%s%s", what, name, how, arg);
    write_reason(res, 409, error, "used", arg, NULL, file);
    free(error);
}

static void handle_remove(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    const char *name = firc_http_req_param(req, "name");
    firc_bytebuf_t groups;
    firc_bytebuf_init(&groups);
    bool any = false;
    firc_err_t err = pinned_by(ctx, name, &groups, &any);
    if (err != FIRC_OK) {
        firc_http_res_write_error(res, 500, "out of memory");
    } else if (any) {
        write_used(res, "strategy ", name, " is pinned by groups ", &groups, NULL);
    }
    firc_bytebuf_free(&groups);
    if (err != FIRC_OK || any) {
        return;
    }
    firc_strat_no_t no;
    bool changed = false;
    int status = firc_strat_remove(firc_strat_dir(), name, &changed, &no);
    if (status != 204) {
        write_refusal(res, status, no.why, no.code, no.arg, NULL);
        return;
    }
    firc_http_res_write(res, 204, NULL, NULL, 0);
    if (changed) {
        (void)firc_tunrun_restart_desync(ctx->run);
    }
}

static bool read_names(const cJSON *list, const char **v, size_t *n)
{
    const cJSON *one = NULL;
    if (!cJSON_IsArray(list)) {
        return false;
    }
    cJSON_ArrayForEach(one, list) {
        if (!cJSON_IsString(one)) {
            return false;
        }
        v[(*n)++] = one->valuestring;
    }
    return true;
}

static void handle_order(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    cJSON *body = read_body(req, res, "order");
    if (body == NULL) {
        return;
    }
    const cJSON *above = cJSON_GetObjectItemCaseSensitive(body, "above");
    const cJSON *below = cJSON_GetObjectItemCaseSensitive(body, "below");
    size_t na = 0, nb = 0;
    size_t cap = (cJSON_IsArray(above) ? (size_t)cJSON_GetArraySize(above) : 0) +
                 (cJSON_IsArray(below) ? (size_t)cJSON_GetArraySize(below) : 0);
    const char **v = malloc((cap + 1) * sizeof *v);
    if (v == NULL) {
        write_refusal(res, 500, "out of memory", "io", "", NULL);
    } else if (!read_names(above, v, &na) || !read_names(below, v + na, &nb)) {
        write_refusal(res, 400, "order is above and below, lists of names", "value", "order", NULL);
    } else {
        firc_strat_no_t no;
        int status = firc_strat_order_put(firc_strat_dir(), v, na + nb, na, &no);
        if (status == 204) {
            firc_http_res_write(res, 204, NULL, NULL, 0);
            if (ctx->run != NULL) {
                firc_tunrun_desync_order(ctx->run);
            }
        } else {
            write_refusal(res, status, no.why, no.code, no.arg, NULL);
        }
    }
    free(v);
    cJSON_Delete(body);
}

static void handle_files(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    (void)ud;
    firc_file_t files[DSY_FILES_MAX];
    firc_strat_no_t no;
    size_t n = 0;
    int status = firc_files_list(firc_strat_dir(), files, &n, &no);
    if (status != 200) {
        write_refusal(res, status, no.why, no.code, no.arg, NULL);
        return;
    }
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_AddArrayToObject(o, "files");
    bool ok = a != NULL;
    for (size_t i = 0; ok && i < n; i++) {
        cJSON *f = add_object(a);
        ok = f != NULL && cJSON_AddStringToObject(f, "name", files[i].name) != NULL &&
             cJSON_AddNumberToObject(f, "size", (double)files[i].size) != NULL &&
             cJSON_AddNumberToObject(f, "at", (double)files[i].at) != NULL && add_users(f, &files[i]);
    }
    firc_files_free(files, n);
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static void answer_file(firc_tunnels_ctx_t *ctx, firc_http_res_t *res, const char *name, int status,
                        const firc_file_t *used, bool changed, const firc_strat_no_t *no)
{
    if (status == 204) {
        firc_http_res_write(res, 204, NULL, NULL, 0);
        if (changed) {
            (void)firc_tunrun_restart_desync(ctx->run);
        }
        return;
    }
    if (used->n_users == 0) {
        write_refusal(res, status, no->why, no->code, no->arg, NULL);
        return;
    }
    firc_bytebuf_t names;
    firc_bytebuf_init(&names);
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; err == FIRC_OK && i < used->n_users; i++) {
        err = join(&names, used->users[i]);
    }
    if (err == FIRC_OK) {
        err = firc_bytebuf_append_byte(&names, 0);
    }
    if (err == FIRC_OK) {
        write_used(res, "file ", name, " is used by strategies ", &names, used);
    } else {
        firc_http_res_write_error(res, 500, "out of memory");
    }
    firc_bytebuf_free(&names);
}

static void handle_put_file(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    cJSON *body = read_body(req, res, "data");
    if (body == NULL) {
        return;
    }
    const char *name = firc_http_req_param(req, "name");
    const cJSON *data = cJSON_GetObjectItemCaseSensitive(body, "data");
    const char *text = cJSON_IsString(data) ? data->valuestring : NULL;
    size_t cap = text != NULL ? strlen(text) + 1 : 1, n = 0;
    uint8_t *bytes = malloc(cap);
    if (bytes == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
    } else if (text == NULL || firc_base64_decode(text, cap - 1, bytes, cap, &n) != 0) {
        write_refusal(res, 400, "data must be base64", "value", "data", NULL);
    } else {
        firc_file_t used;
        firc_strat_no_t no;
        bool changed = false;
        int status = firc_files_put(firc_strat_dir(), name, bytes, n, &used, &changed, &no);
        answer_file(ctx, res, name, status, &used, changed, &no);
        firc_files_free(&used, 1);
    }
    free(bytes);
    cJSON_Delete(body);
}

static void handle_file(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)ud;
    uint8_t *bytes;
    size_t n;
    firc_strat_no_t no;
    int status = firc_files_read(firc_strat_dir(), firc_http_req_param(req, "name"), &bytes, &n, &no);
    if (status != 200) {
        write_refusal(res, status, no.why, no.code, no.arg, NULL);
        return;
    }
    char *text = malloc(firc_base64_encoded_len(n) + 1);
    cJSON *o = cJSON_CreateObject();
    if (text != NULL) {
        firc_base64_encode(bytes, n, text);
    }
    if (text != NULL && cJSON_AddStringToObject(o, "data", text) != NULL) {
        firc_http_res_write_json(res, 200, o);
    } else {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
    }
    free(text);
    free(bytes);
}

static void handle_remove_file(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    const char *name = firc_http_req_param(req, "name");
    firc_file_t used;
    firc_strat_no_t no;
    bool changed = false;
    int status = firc_files_remove(firc_strat_dir(), name, &used, &changed, &no);
    answer_file(ctx, res, name, status, &used, changed, &no);
    firc_files_free(&used, 1);
}

void firc_strategies_register_routes(firc_httpd_t *h, firc_tunnels_ctx_t *ctx)
{
    must_route(h, "GET", "/api/v1/strategies", handle_list, ctx);
    must_route(h, "POST", "/api/v1/strategies/parse", handle_parse, ctx);
    must_route(h, "POST", "/api/v1/strategies", handle_add, ctx);
    must_route(h, "PUT", "/api/v1/strategies/order", handle_order, ctx);
    must_route(h, "DELETE", "/api/v1/strategies/{name}", handle_remove, ctx);
    must_route(h, "GET", "/api/v1/strategy-files", handle_files, ctx);
    must_route(h, "GET", "/api/v1/strategy-files/{name}", handle_file, ctx);
    must_route(h, "PUT", "/api/v1/strategy-files/{name}", handle_put_file, ctx);
    must_route(h, "DELETE", "/api/v1/strategy-files/{name}", handle_remove_file, ctx);
}
