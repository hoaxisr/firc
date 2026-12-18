#include "firc/strategies_api.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "firc/err.h"
#include "firc/json.h"
#include "firc/log.h"
#include "firc/strategy_ir.h"
#include "firc/strategy_limits.h"

#define JSON_TYPE "application/json; charset=utf-8"

static void must_route(firc_httpd_t *h, const char *method, const char *pattern, firc_http_handler_fn fn,
                       void *ud) {
    if (firc_httpd_route(h, method, pattern, fn, ud) != FIRC_OK) {
        FIRC_ERROR("failed to register route %s %s", method, pattern);
    }
}

static bool put(cJSON *o, const char *key, cJSON *v) {
    if (v == NULL) { return false; }
    if (!cJSON_AddItemToObject(o, key, v)) {
        cJSON_Delete(v);
        return false;
    }
    return true;
}

static const char *engine_name(firc_strategy_engine_t engine) {
    switch (engine) {
    case FIRC_ENGINE_DESYNC1: return "desync1";
    case FIRC_ENGINE_DESYNC2: return "desync2";
    }
    return "";
}

static const char *source_name(firc_strategy_source_t source) {
    switch (source) {
    case FIRC_SOURCE_BUILTIN_D1: return "builtin-d1";
    case FIRC_SOURCE_EXTERNAL_D2: return "external-d2";
    }
    return "";
}

static cJSON *tags_json(const firc_snapshot_entry_t *e) {
    cJSON *tags = cJSON_CreateArray();
    if (tags == NULL) { return NULL; }
    bool has_noop = false;
    for (size_t i = 0; e->tags != NULL && i < e->n_tags; i++) {
        const char *tag = e->tags[i] != NULL ? e->tags[i] : "";
        if (strcmp(tag, "noop") == 0) { has_noop = true; }
        cJSON *item = cJSON_CreateString(tag);
        if (item == NULL || !cJSON_AddItemToArray(tags, item)) {
            cJSON_Delete(item);
            cJSON_Delete(tags);
            return NULL;
        }
    }
    /* PR-1 D1 metadata does not tag slot 0; expose the no-op tag as view metadata only. */
    if (!has_noop && e->source == FIRC_SOURCE_BUILTIN_D1 && e->engine == FIRC_ENGINE_DESYNC1 &&
        e->d1.slot == 0) {
        cJSON *item = cJSON_CreateString("noop");
        if (item == NULL || !cJSON_AddItemToArray(tags, item)) {
            cJSON_Delete(item);
            cJSON_Delete(tags);
            return NULL;
        }
    }
    return tags;
}

static cJSON *protocols_json(uint32_t protocols) {
    cJSON *arr = cJSON_CreateArray();
    if (arr == NULL) { return NULL; }
    static const struct {
        uint32_t bit;
        const char *token;
    } tokens[] = {
        {FIRC_PROTO_TCP, "tcp"},
        {FIRC_PROTO_QUIC, "quic"},
        {FIRC_PROTO_UDP, "udp"},
    };
    for (size_t i = 0; i < sizeof tokens / sizeof tokens[0]; i++) {
        if ((protocols & tokens[i].bit) == 0) { continue; }
        cJSON *item = cJSON_CreateString(tokens[i].token);
        if (item == NULL || !cJSON_AddItemToArray(arr, item)) {
            cJSON_Delete(item);
            cJSON_Delete(arr);
            return NULL;
        }
    }
    return arr;
}

cJSON *firc_strategy_json(const firc_snapshot_entry_t *e) {
    if (e == NULL) { return NULL; }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL) { return NULL; }
    if (!put(o, "id", cJSON_CreateString(e->id)) ||
        !put(o, "engine", cJSON_CreateString(engine_name(e->engine))) ||
        !put(o, "name", cJSON_CreateString(e->name != NULL ? e->name : "")) ||
        !put(o, "description", cJSON_CreateString(e->description != NULL ? e->description : "")) ||
        !put(o, "tags", tags_json(e)) ||
        !put(o, "protocols", protocols_json(e->protocols)) ||
        !put(o, "source", cJSON_CreateString(source_name(e->source))) ||
        !put(o, "valid", cJSON_CreateBool(e->valid)) ||
        !put(o, "compatible", cJSON_CreateBool(e->compatible)) ||
        !put(o, "unavailableReason", cJSON_CreateString(e->unavailable_reason))) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

/* Deterministic ASCII/UTF-8 case-insensitive fold; non-ASCII bytes compare bytewise. */
static int name_fold_cmp(const char *a, const char *b) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (;;) {
        unsigned char ca = *pa;
        unsigned char cb = *pb;
        if (ca >= (unsigned char)'A' && ca <= (unsigned char)'Z') {
            ca = (unsigned char)(ca - (unsigned char)'A' + (unsigned char)'a');
        }
        if (cb >= (unsigned char)'A' && cb <= (unsigned char)'Z') {
            cb = (unsigned char)(cb - (unsigned char)'A' + (unsigned char)'a');
        }
        if (ca != cb) { return ca < cb ? -1 : 1; }
        if (ca == 0) { return 0; }
        pa++;
        pb++;
    }
}

/* API JSON-view order: case-insensitive name, exact name, then bytewise ID. */
static int view_entry_cmp(const void *pa, const void *pb) {
    const firc_snapshot_entry_t *const *a = pa;
    const firc_snapshot_entry_t *const *b = pb;
    const char *na = (*a)->name != NULL ? (*a)->name : "";
    const char *nb = (*b)->name != NULL ? (*b)->name : "";
    int c = name_fold_cmp(na, nb);
    if (c != 0) { return c; }
    c = strcmp(na, nb);
    if (c != 0) { return c < 0 ? -1 : 1; }
    c = strcmp((*a)->id, (*b)->id);
    return c < 0 ? -1 : (c > 0 ? 1 : 0);
}

static void write_oom(firc_http_res_t *res) {
    firc_http_res_write_error(res, 500, firc_err_str(FIRC_ERR_NOMEM));
}

static void handle_strategies(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    const firc_snapshot_t *snap = ud;
    if (snap == NULL) {
        firc_http_res_write_error(res, 500, "strategy catalog is not available");
        return;
    }
    cJSON *root = cJSON_CreateObject();
    cJSON *arr = cJSON_CreateArray();
    if (root == NULL || arr == NULL || !put(root, "strategies", arr)) {
        if (arr != NULL && root == NULL) { cJSON_Delete(arr); }
        cJSON_Delete(root);
        write_oom(res);
        return;
    }

    size_t count = snap->count;
    const firc_snapshot_entry_t **view = NULL;
    if (count > 0) {
        if (snap->entries == NULL || count > SIZE_MAX / sizeof *view) {
            cJSON_Delete(root);
            write_oom(res);
            return;
        }
        view = malloc(count * sizeof *view);
        if (view == NULL) {
            cJSON_Delete(root);
            write_oom(res);
            return;
        }
        for (size_t i = 0; i < count; i++) { view[i] = &snap->entries[i]; }
        if (count > 1u) { qsort(view, count, sizeof *view, view_entry_cmp); }
    }

    bool ok = true;
    for (size_t i = 0; i < count && ok; i++) {
        cJSON *item = firc_strategy_json(view[i]);
        if (item == NULL || !cJSON_AddItemToArray(arr, item)) {
            if (item != NULL) { cJSON_Delete(item); }
            ok = false;
        }
    }
    free(view);
    if (!ok) {
        cJSON_Delete(root);
        write_oom(res);
        return;
    }
    char *text = firc_json_dump(root);
    cJSON_Delete(root);
    if (text == NULL) {
        write_oom(res);
        return;
    }
    size_t len = strlen(text);
    if (!firc_strategy_limits_serialized_ok(len)) {
        free(text);
        firc_http_res_write_error(res, 500, "strategy catalog view limit exceeded");
        return;
    }
    firc_http_res_take(res, 200, JSON_TYPE, (uint8_t *)text, len);
}

void firc_strategies_register_routes(firc_httpd_t *h, const firc_snapshot_t *snap) {
    if (h == NULL) { return; }
    must_route(h, "GET", "/api/v1/strategies", handle_strategies, (void *)snap);
}
