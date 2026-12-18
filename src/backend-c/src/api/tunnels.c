#include "firc/tunnels_api.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "firc/inbound_check.h"
#include "firc/json.h"
#include "firc/log.h"
#include "firc/paths.h"
#include "firc/ruleset.h"
#include "firc/settings.h"
#include "firc/strategies_api.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"
#include "firc/tunnel_strategy.h"
#include "firc/tunnels_desync_json.h"
#include "groups_internal.h"

#define PROBE_TIMEOUT_S 3
#define PROBE_JOBS 8

struct tun_probe_call {
    firc_tunnels_ctx_t *ctx;
    firc_tunprobe_t *probe;
    firc_http_deferred_t *pending;
    char (*keys)[192];
    char **links;
    size_t n;
    char *saved;
};

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int64_t wall_s_of(int64_t at_mono_ms)
{
    if (at_mono_ms <= 0) {
        return 0;
    }
    return (int64_t)time(NULL) - (mono_ms() - at_mono_ms) / 1000;
}

static void write_tun_error(firc_http_res_t *res, int status, const char *why, const char *field, const char *tunnel)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "error", why) == NULL ||
        (field != NULL ? cJSON_AddStringToObject(o, "field", field) : cJSON_AddNullToObject(o, "field")) == NULL ||
        (tunnel != NULL ? cJSON_AddStringToObject(o, "tunnel", tunnel) : cJSON_AddNullToObject(o, "tunnel")) == NULL) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, status, o);
}

/* Durable-clear failure shape: existing {error, field, tunnel} plus durabilityUnknown. */
static void write_policy_clear_error(firc_http_res_t *res, int status, const char *why, const char *tunnel,
                                     bool durability_unknown)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "error", why != NULL ? why : "") == NULL ||
        cJSON_AddStringToObject(o, "field", "policy") == NULL ||
        cJSON_AddStringToObject(o, "tunnel", tunnel != NULL ? tunnel : "") == NULL ||
        cJSON_AddBoolToObject(o, "durabilityUnknown", durability_unknown) == NULL) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, status, o);
}

static char *policy_clear_error_body(const char *why, const char *tunnel, bool durability_unknown)
{
    cJSON *o = cJSON_CreateObject();
    bool ok = o != NULL && cJSON_AddStringToObject(o, "error", why != NULL ? why : "") != NULL &&
              cJSON_AddStringToObject(o, "field", "policy") != NULL &&
              cJSON_AddStringToObject(o, "tunnel", tunnel != NULL ? tunnel : "") != NULL &&
              cJSON_AddBoolToObject(o, "durabilityUnknown", durability_unknown) != NULL;
    char *text = ok ? firc_json_dump(o) : NULL;
    cJSON_Delete(o);
    return text;
}

/* Optional policy/saver status fields; omitted entirely when the slot has no policy event. */
static bool put_policy_values(cJSON *o, const char *state, const char *error, bool has_gen, uint64_t gen)
{
    if (o == NULL) {
        return true;
    }
    if (state != NULL && state[0] != '\0' && cJSON_AddStringToObject(o, "policyState", state) == NULL) {
        return false;
    }
    if (error != NULL && error[0] != '\0' && cJSON_AddStringToObject(o, "policyError", error) == NULL) {
        return false;
    }
    if (has_gen && cJSON_AddNumberToObject(o, "policyDurableGen", (double)gen) == NULL) {
        return false;
    }
    return true;
}

static bool put_policy_fields(cJSON *o, const firc_tun_state_t *st)
{
    if (st == NULL) {
        return true;
    }
    return put_policy_values(o, st->policy_state, st->policy_error, st->has_policy_durable_gen,
                             st->policy_durable_gen);
}

static cJSON *strings_json(char *const *v, size_t n)
{
    cJSON *a = cJSON_CreateArray();
    for (size_t i = 0; a != NULL && i < n; i++) {
        cJSON *s = cJSON_CreateString(v[i]);
        if (s == NULL || !cJSON_AddItemToArray(a, s)) {
            cJSON_Delete(s);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

static bool put_item(cJSON *o, const char *key, cJSON *v)
{
    if (v == NULL) {
        return false;
    }
    if (!cJSON_AddItemToObject(o, key, v)) {
        cJSON_Delete(v);
        return false;
    }
    return true;
}

static const char *uplink_kind(firc_uplink_kind_t k)
{
    return k == FIRC_UPLINK_IFACE ? "iface" : k == FIRC_UPLINK_TUNNEL ? "tunnel" : "auto";
}

static cJSON *source_json(const firc_tun_src_t *src)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "id", src->id) == NULL) {
        cJSON_Delete(o);
        return NULL;
    }
    bool ok;
    if (src->kind == FIRC_TUN_SRC_LINK) {
        ok = cJSON_AddStringToObject(o, "kind", "link") != NULL &&
             cJSON_AddStringToObject(o, "link", src->link != NULL ? src->link : "") != NULL;
    } else {
        ok = cJSON_AddStringToObject(o, "kind", "subscription") != NULL &&
             cJSON_AddStringToObject(o, "name", src->sub.name) != NULL &&
             cJSON_AddStringToObject(o, "url", src->sub.url != NULL ? src->sub.url : "") != NULL &&
             cJSON_AddNumberToObject(o, "interval", src->sub.interval_s) != NULL;
        if (ok && src->sub.n_headers > 0) {
            cJSON *h = cJSON_CreateObject();
            for (size_t i = 0; h != NULL && i < src->sub.n_headers; i++) {
                if (cJSON_AddStringToObject(h, src->sub.headers[i].name, src->sub.headers[i].value) == NULL) {
                    cJSON_Delete(h);
                    h = NULL;
                }
            }
            ok = put_item(o, "headers", h);
        }
    }
    if (!ok) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static cJSON *inbounds_json(const firc_tunnel_t *t)
{
    cJSON *a = cJSON_CreateArray();
    for (size_t i = 0; a != NULL && i < t->n_inb; i++) {
        const firc_tun_inbound_t *b = &t->inb[i];
        cJSON *o = cJSON_CreateObject();
        bool ok = o != NULL && cJSON_AddNumberToObject(o, "port", b->port) != NULL &&
                  cJSON_AddStringToObject(o, "listen", b->listen) != NULL &&
                  cJSON_AddStringToObject(o, "node", b->node) != NULL &&
                  cJSON_AddStringToObject(o, "user", b->user) != NULL &&
                  cJSON_AddStringToObject(o, "password", b->password) != NULL && cJSON_AddItemToArray(a, o);
        if (!ok) {
            cJSON_Delete(o);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

static cJSON *tunnel_json(const firc_tunnel_t *t)
{
    cJSON *o = cJSON_CreateObject();
    cJSON *up = cJSON_CreateObject();
    cJSON *src = cJSON_CreateArray();
    cJSON *adv = cJSON_CreateObject();
    bool ok = o != NULL && up != NULL && src != NULL && adv != NULL;
    ok = ok && cJSON_AddStringToObject(up, "kind", uplink_kind(t->uplink)) != NULL &&
         cJSON_AddStringToObject(up, "ref", t->uplink_ref) != NULL;
    for (size_t i = 0; ok && i < t->n_src; i++) {
        cJSON *s = source_json(&t->src[i]);
        ok = s != NULL && cJSON_AddItemToArray(src, s);
        if (!ok) {
            cJSON_Delete(s);
        }
    }
    ok = ok && cJSON_AddNumberToObject(adv, "timeout", t->timeout_s) != NULL &&
         cJSON_AddBoolToObject(adv, "insecure", t->insecure) != NULL &&
         cJSON_AddStringToObject(adv, "ca", t->ca) != NULL &&
         cJSON_AddStringToObject(adv, "fingerprint", t->fingerprint) != NULL &&
         cJSON_AddBoolToObject(adv, "kernelTcp", t->kernel_tcp) != NULL;
    ok = ok && cJSON_AddStringToObject(o, "id", t->id) != NULL &&
         cJSON_AddStringToObject(o, "device", t->device) != NULL &&
         cJSON_AddStringToObject(o, "description", t->description) != NULL &&
         cJSON_AddBoolToObject(o, "enable", t->enable) != NULL &&
         cJSON_AddBoolToObject(o, "routerPolicies", t->router_policies) != NULL;
    if (ok) {
        ok = put_item(o, "uplink", up);
        up = NULL;
    }
    if (ok) {
        ok = put_item(o, "sources", src);
        src = NULL;
    }
    ok = ok && cJSON_AddStringToObject(o, "filter", t->filter != NULL ? t->filter : "") != NULL &&
         cJSON_AddStringToObject(o, "filterNot", t->filter_not != NULL ? t->filter_not : "") != NULL &&
         put_item(o, "order", strings_json(t->order, t->n_order)) &&
         put_item(o, "exclude", strings_json(t->exclude, t->n_exclude)) &&
         put_item(o, "inbounds", inbounds_json(t)) && cJSON_AddNumberToObject(o, "active", t->active) != NULL &&
         cJSON_AddStringToObject(o, "by", t->by) != NULL &&
         cJSON_AddNumberToObject(o, "interval", t->interval_s) != NULL &&
         cJSON_AddNumberToObject(o, "silence", t->silence_s) != NULL &&
         cJSON_AddBoolToObject(o, "failback", t->failback) != NULL &&
         cJSON_AddBoolToObject(o, "desync", t->desync) != NULL;
    if (ok && t->desync_fallback[0] != '\0') {
        ok = cJSON_AddStringToObject(o, "desyncFallback", t->desync_fallback) != NULL;
    }
    if (ok && t->strategy_mode == FIRC_STRATEGY_MANUAL) {
        ok = cJSON_AddStringToObject(o, "strategyMode", "manual") != NULL &&
             cJSON_AddStringToObject(o, "strategy", t->strategy) != NULL;
    }
    if (ok) {
        ok = put_item(o, "advanced", adv);
        adv = NULL;
    }
    cJSON_Delete(up);
    cJSON_Delete(src);
    cJSON_Delete(adv);
    if (!ok) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static cJSON *tunnels_json(const firc_tunnels_t *all)
{
    cJSON *a = cJSON_CreateArray();
    for (size_t i = 0; a != NULL && i < all->n; i++) {
        cJSON *t = tunnel_json(&all->t[i]);
        if (t == NULL || !cJSON_AddItemToArray(a, t)) {
            cJSON_Delete(t);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

static cJSON *secs_value(const cJSON *v)
{
    if (!cJSON_IsNumber(v)) {
        return cJSON_Duplicate(v, true);
    }
    char b[64];
    double d = v->valuedouble;
    if (d > -1e15 && d < 1e15 && d == (double)(long long)d) {
        snprintf(b, sizeof b, "%llds", (long long)d);
    } else {
        snprintf(b, sizeof b, "%gs", d);
    }
    return cJSON_CreateString(b);
}

static bool add_shaped(cJSON *o, const char *key, cJSON *v)
{
    return put_item(o, key, v);
}

static cJSON *shape_uplink(const cJSON *v)
{
    if (!cJSON_IsObject(v)) {
        return cJSON_Duplicate(v, true);
    }
    const cJSON *kind = cJSON_GetObjectItemCaseSensitive(v, "kind");
    const cJSON *ref = cJSON_GetObjectItemCaseSensitive(v, "ref");
    const char *k = cJSON_IsString(kind) ? kind->valuestring : "";
    if (strcmp(k, "auto") == 0) {
        return cJSON_CreateString("auto");
    }
    if (strcmp(k, "iface") != 0 && strcmp(k, "tunnel") != 0) {
        return cJSON_CreateString("");
    }
    const char *r = cJSON_IsString(ref) ? ref->valuestring : "";
    size_t len = strlen(k) + strlen(r) + 2;
    char *b = malloc(len);
    if (b == NULL) {
        return NULL;
    }
    snprintf(b, len, "%s:%s", k, r);
    cJSON *s = cJSON_CreateString(b);
    free(b);
    return s;
}

static cJSON *shape_source(const cJSON *v)
{
    if (!cJSON_IsObject(v)) {
        return cJSON_Duplicate(v, true);
    }
    cJSON *o = cJSON_CreateObject();
    cJSON *sub = NULL;
    const cJSON *kind = cJSON_GetObjectItemCaseSensitive(v, "kind");
    bool is_sub = cJSON_IsString(kind) && strcmp(kind->valuestring, "subscription") == 0;
    bool is_link = cJSON_IsString(kind) && strcmp(kind->valuestring, "link") == 0;
    if (is_sub) {
        sub = cJSON_CreateObject();
    }
    bool ok = o != NULL && (!is_sub || sub != NULL);
    const cJSON *it;
    cJSON_ArrayForEach(it, v)
    {
        if (!ok) {
            break;
        }
        if (cJSON_IsNull(it) || strcmp(it->string, "kind") == 0) {
            continue;
        }
        bool sub_field = is_sub && (strcmp(it->string, "name") == 0 || strcmp(it->string, "url") == 0 ||
                                    strcmp(it->string, "interval") == 0 ||
                                    strcmp(it->string, "headers") == 0);
        if (!sub_field) {
            ok = add_shaped(o, it->string, cJSON_Duplicate(it, true));
        } else if (strcmp(it->string, "interval") == 0) {
            ok = add_shaped(sub, "interval", secs_value(it));
        } else {
            ok = add_shaped(sub, it->string, cJSON_Duplicate(it, true));
        }
    }
    if (ok && is_sub) {
        ok = add_shaped(o, "subscription", sub);
        sub = NULL;
    } else if (ok && !is_link && kind != NULL) {
        ok = add_shaped(o, "kind", cJSON_Duplicate(kind, true));
    }
    cJSON_Delete(sub);
    if (!ok) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static cJSON *shape_sources(const cJSON *v)
{
    if (!cJSON_IsArray(v)) {
        return cJSON_Duplicate(v, true);
    }
    cJSON *a = cJSON_CreateArray();
    const cJSON *it;
    cJSON_ArrayForEach(it, v)
    {
        cJSON *s = a != NULL ? shape_source(it) : NULL;
        if (s == NULL || !cJSON_AddItemToArray(a, s)) {
            cJSON_Delete(s);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

static cJSON *shape_advanced(const cJSON *v)
{
    if (!cJSON_IsObject(v)) {
        return cJSON_Duplicate(v, true);
    }
    cJSON *o = cJSON_CreateObject();
    const cJSON *it;
    cJSON_ArrayForEach(it, v)
    {
        if (o == NULL || cJSON_IsNull(it)) {
            continue;
        }
        cJSON *x = strcmp(it->string, "timeout") == 0 ? secs_value(it) : cJSON_Duplicate(it, true);
        if (!add_shaped(o, it->string, x)) {
            cJSON_Delete(o);
            return NULL;
        }
    }
    return o;
}

static cJSON *shape_inbound(const cJSON *v)
{
    if (!cJSON_IsObject(v)) {
        return cJSON_Duplicate(v, true);
    }
    cJSON *o = cJSON_CreateObject();
    const cJSON *it;
    cJSON_ArrayForEach(it, v)
    {
        bool empty_auth = cJSON_IsString(it) && it->valuestring[0] == 0 &&
                          (strcmp(it->string, "user") == 0 || strcmp(it->string, "password") == 0);
        if (o == NULL || cJSON_IsNull(it) || empty_auth) {
            continue;
        }
        if (!add_shaped(o, it->string, cJSON_Duplicate(it, true))) {
            cJSON_Delete(o);
            return NULL;
        }
    }
    return o;
}

static cJSON *shape_inbounds(const cJSON *v)
{
    if (!cJSON_IsArray(v)) {
        return cJSON_Duplicate(v, true);
    }
    cJSON *a = cJSON_CreateArray();
    const cJSON *it;
    cJSON_ArrayForEach(it, v)
    {
        cJSON *x = a != NULL ? shape_inbound(it) : NULL;
        if (x == NULL || !cJSON_AddItemToArray(a, x)) {
            cJSON_Delete(x);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

static cJSON *shape_tunnel(const cJSON *v)
{
    if (!cJSON_IsObject(v)) {
        return cJSON_Duplicate(v, true);
    }
    cJSON *o = cJSON_CreateObject();
    const cJSON *it;
    cJSON_ArrayForEach(it, v)
    {
        if (o == NULL || cJSON_IsNull(it)) {
            continue;
        }
        const char *k = it->string;
        cJSON *x;
        if (strcmp(k, "uplink") == 0) {
            x = shape_uplink(it);
        } else if (strcmp(k, "sources") == 0) {
            x = shape_sources(it);
        } else if (strcmp(k, "interval") == 0 || strcmp(k, "silence") == 0) {
            x = secs_value(it);
        } else if (strcmp(k, "advanced") == 0) {
            x = shape_advanced(it);
        } else if (strcmp(k, "inbounds") == 0) {
            x = shape_inbounds(it);
        } else {
            x = cJSON_Duplicate(it, true);
        }
        if (!add_shaped(o, k, x)) {
            cJSON_Delete(o);
            return NULL;
        }
    }
    return o;
}

typedef struct {
    firc_tun_err_t err;
    char field[96];
    char tunnel[64];
    bool has_field, has_tunnel;
} load_err_t;

static void map_where(const cJSON *arr, load_err_t *le)
{
    const char *w = le->err.where;
    le->has_field = true;
    snprintf(le->field, sizeof le->field, "tunnels");
    if (strncmp(w, "tunnels[", 8) != 0) {
        return;
    }
    char *end = NULL;
    unsigned long i = strtoul(w + 8, &end, 10);
    if (end == w + 8 || *end != ']') {
        return;
    }
    const cJSON *t = cJSON_GetArrayItem(arr, (int)i);
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(t, "id");
    if (cJSON_IsString(id)) {
        le->has_tunnel = true;
        snprintf(le->tunnel, sizeof le->tunnel, "%.63s", id->valuestring);
    }
    const char *rest = end + 1;
    if (*rest != '.') {
        le->has_field = false;
        return;
    }
    char f[96];
    snprintf(f, sizeof f, "%s", rest + 1);
    char *sub = strstr(f, ".subscription");
    if (sub != NULL) {
        memmove(sub, sub + 13, strlen(sub + 13) + 1);
    }
    snprintf(le->field, sizeof le->field, "%s", f);
}

typedef enum { T_STR, T_BOOL, T_NUM, T_ARR, T_OBJ } jtype_t;

typedef struct {
    const char *key;
    jtype_t type;
} jkey_t;

static const jkey_t TUNNEL_KEYS[] = {
    {"id", T_STR},     {"device", T_STR},  {"enable", T_BOOL},  {"uplink", T_OBJ},
    {"sources", T_ARR}, {"filter", T_STR},  {"filterNot", T_STR}, {"order", T_ARR},    {"exclude", T_ARR},
    {"active", T_NUM}, {"by", T_STR},      {"interval", T_NUM}, {"silence", T_NUM}, {"failback", T_BOOL}, {"desync", T_BOOL}, {"desyncFallback", T_STR},
    {"strategyMode", T_STR}, {"strategy", T_STR},
    {"advanced", T_OBJ}, {"description", T_STR}, {"inbounds", T_ARR}, {"routerPolicies", T_BOOL},
};
static const jkey_t INBOUND_KEYS[] = {
    {"port", T_NUM}, {"listen", T_STR}, {"node", T_STR}, {"user", T_STR}, {"password", T_STR}};
static const jkey_t UPLINK_KEYS[] = {{"kind", T_STR}, {"ref", T_STR}};
static const jkey_t ADVANCED_KEYS[] = {
    {"timeout", T_NUM}, {"insecure", T_BOOL}, {"ca", T_STR}, {"fingerprint", T_STR}, {"kernelTcp", T_BOOL}};
static const jkey_t SOURCE_KEYS[] = {{"id", T_STR},   {"kind", T_STR}, {"link", T_STR},
                                     {"name", T_STR}, {"url", T_STR},  {"interval", T_NUM}, {"headers", T_OBJ}};

static bool type_is(const cJSON *v, jtype_t t)
{
    switch (t) {
    case T_STR:
        return cJSON_IsString(v);
    case T_BOOL:
        return cJSON_IsBool(v);
    case T_NUM:
        return cJSON_IsNumber(v);
    case T_ARR:
        return cJSON_IsArray(v);
    case T_OBJ:
    default:
        return cJSON_IsObject(v);
    }
}

static const char *type_why(jtype_t t)
{
    switch (t) {
    case T_STR:
        return "must be a string";
    case T_BOOL:
        return "must be true or false";
    case T_NUM:
        return "must be a number";
    case T_ARR:
        return "must be a list";
    case T_OBJ:
    default:
        return "must be an object";
    }
}

static bool refuse_type(load_err_t *le, const char *why, const char *field)
{
    snprintf(le->err.why, sizeof le->err.why, "%s", why);
    snprintf(le->field, sizeof le->field, "%s", field);
    le->has_field = true;
    return false;
}

static bool keys_typed(const cJSON *o, const jkey_t *keys, size_t n, const char *prefix, load_err_t *le)
{
    for (size_t i = 0; i < n; i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, keys[i].key);
        if (v != NULL && !cJSON_IsNull(v) && !type_is(v, keys[i].type)) {
            char f[96];
            snprintf(f, sizeof f, "%s%s", prefix, keys[i].key);
            return refuse_type(le, type_why(keys[i].type), f);
        }
    }
    return true;
}

static bool strings_typed(const cJSON *a, const char *name, load_err_t *le)
{
    int i = 0;
    const cJSON *v;
    cJSON_ArrayForEach(v, a)
    {
        if (!cJSON_IsString(v)) {
            char f[96];
            snprintf(f, sizeof f, "%s[%d]", name, i);
            return refuse_type(le, "must be a string", f);
        }
        i++;
    }
    return true;
}

static bool tunnel_typed(const cJSON *t, load_err_t *le)
{
    if (!cJSON_IsObject(t)) {
        snprintf(le->err.why, sizeof le->err.why, "must be a tunnel");
        return false;
    }
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(t, "id");
    if (cJSON_IsString(id)) {
        le->has_tunnel = true;
        snprintf(le->tunnel, sizeof le->tunnel, "%.63s", id->valuestring);
    }
    if (!keys_typed(t, TUNNEL_KEYS, sizeof TUNNEL_KEYS / sizeof TUNNEL_KEYS[0], "", le)) {
        return false;
    }
    const cJSON *up = cJSON_GetObjectItemCaseSensitive(t, "uplink");
    const cJSON *adv = cJSON_GetObjectItemCaseSensitive(t, "advanced");
    if ((cJSON_IsObject(up) && !keys_typed(up, UPLINK_KEYS, 2, "uplink.", le)) ||
        (cJSON_IsObject(adv) && !keys_typed(adv, ADVANCED_KEYS, 5, "advanced.", le)) ||
        !strings_typed(cJSON_GetObjectItemCaseSensitive(t, "order"), "order", le) ||
        !strings_typed(cJSON_GetObjectItemCaseSensitive(t, "exclude"), "exclude", le)) {
        return false;
    }
    int ib = 0;
    const cJSON *inb;
    cJSON_ArrayForEach(inb, cJSON_GetObjectItemCaseSensitive(t, "inbounds"))
    {
        char prefix[40];
        snprintf(prefix, sizeof prefix, "inbounds[%d]", ib);
        if (!cJSON_IsObject(inb)) {
            return refuse_type(le, "must be an object", prefix);
        }
        snprintf(prefix, sizeof prefix, "inbounds[%d].", ib++);
        if (!keys_typed(inb, INBOUND_KEYS, sizeof INBOUND_KEYS / sizeof INBOUND_KEYS[0], prefix, le)) {
            return false;
        }
    }
    int i = 0;
    const cJSON *src;
    cJSON_ArrayForEach(src, cJSON_GetObjectItemCaseSensitive(t, "sources"))
    {
        char prefix[32];
        snprintf(prefix, sizeof prefix, "sources[%d]", i);
        if (!cJSON_IsObject(src)) {
            return refuse_type(le, "must be an object", prefix);
        }
        snprintf(prefix, sizeof prefix, "sources[%d].", i);
        if (!keys_typed(src, SOURCE_KEYS, sizeof SOURCE_KEYS / sizeof SOURCE_KEYS[0], prefix, le)) {
            return false;
        }
        const cJSON *hv;
        cJSON_ArrayForEach(hv, cJSON_GetObjectItemCaseSensitive(src, "headers"))
        {
            if (!cJSON_IsString(hv)) {
                snprintf(prefix, sizeof prefix, "sources[%d].headers", i);
                return refuse_type(le, "must be a string", prefix);
            }
        }
        i++;
    }
    return true;
}

static bool set_typed(const cJSON *arr, load_err_t *le)
{
    const cJSON *t;
    cJSON_ArrayForEach(t, arr)
    {
        load_err_t one;
        memset(&one, 0, sizeof one);
        if (!tunnel_typed(t, &one)) {
            *le = one;
            return false;
        }
    }
    return true;
}

static firc_err_t load_json(const cJSON *arr, firc_tunnels_t *out, load_err_t *le)
{
    memset(le, 0, sizeof *le);
    memset(out, 0, sizeof *out);
    if (!set_typed(arr, le)) {
        return FIRC_ERR_INVAL;
    }
    cJSON *root = cJSON_CreateObject();
    cJSON *list = cJSON_CreateArray();
    bool ok = root != NULL && list != NULL;
    const cJSON *it;
    cJSON_ArrayForEach(it, arr)
    {
        cJSON *t = ok ? shape_tunnel(it) : NULL;
        ok = t != NULL && cJSON_AddItemToArray(list, t);
        if (!ok) {
            cJSON_Delete(t);
        }
    }
    if (ok) {
        ok = put_item(root, "tunnels", list);
        list = NULL;
    }
    char *text = ok ? cJSON_PrintUnformatted(root) : NULL;
    cJSON_Delete(list);
    cJSON_Delete(root);
    if (text == NULL) {
        return FIRC_ERR_NOMEM;
    }
    firc_err_t err = firc_tunnels_load_buffer(out, text, strlen(text), &le->err);
    free(text);
    if (err == FIRC_ERR_INVAL) {
        map_where(arr, le);
    }
    return err;
}

static void write_load_error(firc_http_res_t *res, firc_err_t err, const load_err_t *le)
{
    if (err == FIRC_ERR_INVAL) {
        write_tun_error(res, 400, le->err.why, le->has_field ? le->field : NULL, le->has_tunnel ? le->tunnel : NULL);
    } else {
        firc_http_res_write_error(res, 500, firc_err_str(err));
    }
}

static bool require_run(firc_tunnels_ctx_t *ctx, firc_http_res_t *res)
{
    if (ctx->run == NULL) {
        firc_http_res_write_error(res, 503, "tunnels are not running");
        return false;
    }
    return true;
}

static void handle_get(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || !put_item(o, "tunnels", tunnels_json(firc_tunrun_saved(ctx->run)))) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static const firc_tunnel_t *saved_tunnel(firc_tunnels_ctx_t *ctx, const char *id)
{
    const firc_tunnels_t *cur = firc_tunrun_saved(ctx->run);
    for (size_t i = 0; id != NULL && i < cur->n; i++) {
        if (strcmp(cur->t[i].id, id) == 0) {
            return &cur->t[i];
        }
    }
    return NULL;
}

static void prune_held(firc_tunnels_ctx_t *ctx, firc_tunnels_t *set)
{
    for (size_t i = 0; i < set->n; i++) {
        firc_tunnel_t *t = &set->t[i];
        firc_tun_body_t *b = calloc(t->n_src + 1, sizeof *b);
        if (b == NULL) {
            continue;
        }
        const firc_tunnel_t *saved = saved_tunnel(ctx, t->id);
        size_t nb = firc_tunsubs_held(ctx->subs, saved != NULL ? saved : t, t, b, t->n_src);
        size_t dropped = 0;
        (void)firc_tun_nodes_prune(t, 0, b, nb, &dropped);
        free(b);
    }
}

static void handle_put(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    cJSON *body = parse_body_json(req);
    const cJSON *arr = cJSON_GetObjectItemCaseSensitive(body, "tunnels");
    if (!cJSON_IsArray(arr)) {
        cJSON_Delete(body);
        write_tun_error(res, 400, "must be a list", "tunnels", NULL);
        return;
    }
    firc_tunnels_t set;
    load_err_t le;
    firc_err_t err = load_json(arr, &set, &le);
    bool loaded = err == FIRC_OK;
    if (loaded && ctx->app != NULL) {
        err = firc_inbounds_check(&set, ctx->run, firc_app_running_settings(ctx->app), &le.err);
        if (err == FIRC_ERR_INVAL) {
            map_where(arr, &le);
        }
    }
    /* Manual strategy check: static catalog compatibility and the build engine gate only; runtime and
       admission/memory limits are decided by the supervisor at start, never in PUT. */
    if (err == FIRC_OK) {
        for (size_t i = 0; i < set.n; i++) {
            const firc_tunnel_t *t = &set.t[i];
            if (!t->desync || t->strategy_mode != FIRC_STRATEGY_MANUAL) {
                continue;
            }
            char why[sizeof le.err.why];
            firc_err_t serr = firc_tunnel_strategy_check(t, ctx->strategies, NULL, why, sizeof why);
            if (serr != FIRC_OK) {
                memset(&le.err, 0, sizeof le.err);
                snprintf(le.err.why, sizeof le.err.why, "%s", why);
                snprintf(le.field, sizeof le.field, "strategy");
                snprintf(le.tunnel, sizeof le.tunnel, "%.63s", t->id);
                le.has_field = true;
                le.has_tunnel = true;
                err = FIRC_ERR_INVAL;
                break;
            }
        }
    }
    cJSON_Delete(body);
    if (err != FIRC_OK) {
        if (loaded) {
            firc_tunnels_free(&set);
        }
        write_load_error(res, err, &le);
        return;
    }
    prune_held(ctx, &set);
    err = firc_tunnels_save_file(&set, ctx->path);
    if (err != FIRC_OK) {
        firc_tunnels_free(&set);
        FIRC_ERROR("tunnels: %s not written: %s", ctx->path, firc_err_str(err));
        firc_http_res_write_error(res, 500, "tunnels.yaml not written");
        return;
    }
    uint64_t seq = firc_tunrun_start_seq(ctx->run);
    err = firc_tunrun_apply(ctx->run, &set);
    bool taken = set.t == NULL;
    if (!taken) {
        /* Keep the saved set visible through GET /tunnels while /state reports the old applied config. */
        firc_tunrun_remember_saved(ctx->run, &set);
    }
    firc_tunnels_free(&set);
    if (!taken) {
        FIRC_ERROR("tunnels saved, not applied: %s; next reload applies them", firc_err_str(err));
        firc_http_res_write_error(res, 500, "saved, but not applied");
        return;
    }
    if (err != FIRC_OK) {
        FIRC_WARN("tunnels: applied with errors: %s", firc_err_str(err));
    }
    const firc_tunnels_t *cur = firc_tunrun_saved(ctx->run);
    cJSON *o = cJSON_CreateObject();
    cJSON *restarted = cJSON_CreateArray();
    cJSON *updated = cJSON_CreateArray();
    bool ok = o != NULL && restarted != NULL && updated != NULL;
    for (size_t i = 0; ok && i < cur->n; i++) {
        bool started = firc_tunrun_started(ctx->run, cur->t[i].id) > seq;
        cJSON *list = started ? restarted : firc_tunrun_updated(ctx->run, cur->t[i].id) > seq ? updated : NULL;
        if (list != NULL) {
            cJSON *s = cJSON_CreateString(cur->t[i].device);
            ok = s != NULL && cJSON_AddItemToArray(list, s);
            if (!ok) {
                cJSON_Delete(s);
            }
        }
    }
    ok = ok && put_item(o, "tunnels", tunnels_json(cur));
    if (ok) {
        ok = put_item(o, "restarted", restarted);
        restarted = NULL;
    }
    if (ok) {
        ok = put_item(o, "updated", updated);
        updated = NULL;
    }
    cJSON_Delete(restarted);
    cJSON_Delete(updated);
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static const char *status_name(firc_tun_status_t s)
{
    switch (s) {
    case FIRC_TUN_ST_STARTING:
        return "starting";
    case FIRC_TUN_ST_UP:
        return "up";
    case FIRC_TUN_ST_NO_NODE:
        return "no_node";
    case FIRC_TUN_ST_BACKOFF:
        return "backoff";
    case FIRC_TUN_ST_BAD_CONFIG:
        return "bad_config";
    case FIRC_TUN_ST_WAITING:
        return "waiting";
    case FIRC_TUN_ST_UPLINK_DOWN:
        return "uplink_down";
    case FIRC_TUN_ST_ROUTER:
        return "router";
    case FIRC_TUN_ST_OFF:
    default:
        return "off";
    }
}

static bool read_counter(const char *root, const char *dev, const char *which, uint64_t *out)
{
    char path[256];
    snprintf(path, sizeof path, "%s/%s/statistics/%s", root, dev, which);
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return false;
    }
    char line[32];
    bool ok = fgets(line, sizeof line, f) != NULL;
    fclose(f);
    if (!ok) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(line, &end, 10);
    if (errno != 0 || end == line || (*end != '\n' && *end != 0)) {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static void rate_of_key(firc_tunnels_ctx_t *ctx, const char *dev, uint64_t rx, uint64_t tx, uint64_t *rx_bps,
                        uint64_t *tx_bps)
{
    int64_t now = mono_ms();
    size_t n = sizeof ctx->rates / sizeof ctx->rates[0];
    firc_tun_rate_t *slot = NULL;
    for (size_t i = 0; i < n && slot == NULL; i++) {
        if (strcmp(ctx->rates[i].dev, dev) == 0) {
            slot = &ctx->rates[i];
        }
    }
    if (slot != NULL) {
        int64_t dt = now - slot->at_ms;
        if (dt <= 0) {
            return;
        }
        if (rx >= slot->rx && tx >= slot->tx) {
            *rx_bps = (rx - slot->rx) * 1000u / (uint64_t)dt;
            *tx_bps = (tx - slot->tx) * 1000u / (uint64_t)dt;
        }
    } else {
        slot = &ctx->rates[0];
        for (size_t i = 0; i < n; i++) {
            if (ctx->rates[i].dev[0] == 0 || ctx->rates[i].at_ms < slot->at_ms) {
                slot = &ctx->rates[i];
                if (slot->dev[0] == 0) {
                    break;
                }
            }
        }
        snprintf(slot->dev, sizeof slot->dev, "%s", dev);
    }
    slot->rx = rx;
    slot->tx = tx;
    slot->at_ms = now;
}

static void rates_of(firc_tunnels_ctx_t *ctx, const char *dev, uint64_t *rx_bps, uint64_t *tx_bps)
{
    *rx_bps = 0;
    *tx_bps = 0;
    const char *root = ctx->sysfs_net != NULL ? ctx->sysfs_net : "/sys/class/net";
    uint64_t rx = 0, tx = 0;
    if (!read_counter(root, dev, "rx_bytes", &rx) || !read_counter(root, dev, "tx_bytes", &tx)) {
        return;
    }
    uint64_t krx = 0, ktx = 0;
    (void)firc_tunrun_ktcp_bytes(ctx->run, dev, &krx, &ktx);
    rate_of_key(ctx, dev, rx + krx, tx + ktx, rx_bps, tx_bps);
}

static cJSON *ms_or_null(int ms)
{
    return ms >= 0 ? cJSON_CreateNumber((double)ms) : cJSON_CreateNull();
}

static bool add_code(cJSON *o, bool ok, const char *code, const char *arg)
{
    return ok || (cJSON_AddStringToObject(o, "code", code[0] != 0 ? code : "other") != NULL &&
                  (arg[0] == 0 || cJSON_AddStringToObject(o, "arg", arg) != NULL));
}

static cJSON *check_json(firc_tunnels_ctx_t *ctx, const char *id, const char *key)
{
    firc_tun_check_t c;
    if (!firc_tunrun_node_check(ctx->run, id, key, &c)) {
        return cJSON_CreateNull();
    }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddBoolToObject(o, "ok", c.ok) == NULL ||
        !cJSON_AddItemToObject(o, "handshakeMs", ms_or_null(c.hs_ms)) ||
        !cJSON_AddItemToObject(o, "firstByteMs", ms_or_null(c.ttfb_ms)) ||
        cJSON_AddNumberToObject(o, "at", (double)wall_s_of(c.at_ms)) == NULL ||
        cJSON_AddNumberToObject(o, "ageS", (double)((mono_ms() - c.at_ms) / 1000)) == NULL ||
        (c.why[0] != 0 && cJSON_AddStringToObject(o, "why", c.why) == NULL) || !add_code(o, c.ok, c.code, c.arg)) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static cJSON *node_state_json(firc_tunnels_ctx_t *ctx, const firc_tun_state_t *st, const firc_tun_node_t *row)
{
    const char *state = "reserve";
    const char *skip = "";
    int64_t since = 0;
    bool v6 = false;
    if (row->excluded) {
        state = "excluded";
    } else if (row->over_cap || row->skip_reason[0] != 0) {
        state = "skipped";
        skip = row->over_cap ? "over the 256-node limit" : row->skip_reason;
    } else if (st->n_active > 0 && firc_tunrun_node_active(ctx->run, st->id, row->key)) {
        state = "active";
        v6 = firc_tunrun_node_v6(ctx->run, st->id, row->key);
    } else if (firc_tunrun_node_down(ctx->run, st->id, row->key, &since)) {
        state = "down";
    }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "key", row->key) == NULL ||
        cJSON_AddStringToObject(o, "name", row->name) == NULL ||
        cJSON_AddStringToObject(o, "source", row->source) == NULL ||
        cJSON_AddStringToObject(o, "state", state) == NULL ||
        cJSON_AddNumberToObject(o, "since", (double)wall_s_of(since)) == NULL ||
        cJSON_AddStringToObject(o, "skipReason", skip) == NULL ||
        !cJSON_AddItemToObject(o, "check", check_json(ctx, st->id, row->key)) ||
        (v6 && cJSON_AddTrueToObject(o, "v6") == NULL)) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static cJSON *sub_state_json(firc_tunnels_ctx_t *ctx, const firc_tun_src_t *src, uint32_t mark)
{
    firc_tun_sub_state_t ss;
    memset(&ss, 0, sizeof ss);
    if (ctx->subs == NULL || firc_tunsubs_state(ctx->subs, src->sub.url, mark, firc_tun_sub_headers_sig(&src->sub), &ss) == 0) {
        memset(&ss, 0, sizeof ss);
    }
    int64_t ok_s = ss.last_ok_ms / 1000;
    int64_t try_s = ss.last_try_ms / 1000;
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "name", src->sub.name) == NULL ||
        cJSON_AddNumberToObject(o, "nodes", (double)ss.nodes) == NULL ||
        cJSON_AddNumberToObject(o, "lastOk", (double)ok_s) == NULL ||
        cJSON_AddNumberToObject(o, "lastTry", (double)try_s) == NULL ||
        cJSON_AddStringToObject(o, "error", ss.error) == NULL ||
        cJSON_AddBoolToObject(o, "fetching", ss.fetching) == NULL) {
        cJSON_Delete(o);
        return NULL;
    }
    cJSON *usage = ss.info.have ? cJSON_CreateObject() : cJSON_CreateNull();
    bool ok = usage != NULL &&
              (!ss.info.have ||
               (cJSON_AddNumberToObject(usage, "used", (double)(ss.info.upload + ss.info.download)) != NULL &&
                cJSON_AddNumberToObject(usage, "total", (double)ss.info.total) != NULL &&
                cJSON_AddNumberToObject(usage, "expire", (double)ss.info.expire) != NULL));
    if (!ok || !cJSON_AddItemToObject(o, "usage", usage)) {
        cJSON_Delete(usage);
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static cJSON *groups_of(firc_tunnels_ctx_t *ctx, const char *device)
{
    cJSON *a = cJSON_CreateArray();
    size_t n = ctx->app != NULL ? firc_app_user_group_count(ctx->app) : 0;
    for (size_t i = 0; a != NULL && i < n; i++) {
        const firc_group_t *g = firc_ruleset_group(firc_app_user_group_at(ctx->app, i));
        if (g == NULL || !firc_group_has_iface(g, device)) {
            continue;
        }
        cJSON *s = cJSON_CreateString(g->name != NULL ? g->name : "");
        if (s == NULL || !cJSON_AddItemToArray(a, s)) {
            cJSON_Delete(s);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

static cJSON *skipped_json(firc_tunnels_ctx_t *ctx, uint16_t port)
{
    cJSON *a = cJSON_CreateArray();
    const firc_xt_acl_t *acl = ctx->app != NULL ? firc_app_ktcp_skipped(ctx->app) : NULL;
    if (a == NULL || port == 0 || acl == NULL) {
        return a;
    }
    for (size_t i = 0; i < acl->n; i++) {
        cJSON *s = cJSON_CreateString(acl->iface[i]);
        if (s == NULL || !cJSON_AddItemToArray(a, s)) {
            cJSON_Delete(s);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

static const char *off_word(firc_tunnels_ctx_t *ctx, const firc_tunnel_t *t)
{
    if (firc_tunnel_tcp_port(t) == 0 || ctx->app == NULL) {
        return "";
    }
    switch (firc_app_ktcp_off(ctx->app)) {
    case FIRC_KTCP_OFF_ACL:
        return "acl";
    case FIRC_KTCP_OFF_KERNEL:
        return "kernel";
    case FIRC_KTCP_OFF_REFUSED:
        return "refused";
    case FIRC_KTCP_OFF_NONE:
        break;
    }
    return "";
}

static cJSON *inbounds_state_json(firc_tunnels_ctx_t *ctx, const firc_tunnel_t *t, const firc_tun_state_t *st)
{
    cJSON *a = cJSON_CreateArray();
    for (size_t i = 0; a != NULL && i < st->n_ib && i < FIRC_TUN_MAX_INBOUNDS; i++) {
        const firc_tun_ib_state_t *ib = &st->ib[i];
        char key[sizeof ctx->rates[0].dev];
        snprintf(key, sizeof key, "%s:%u", t->device, (unsigned)ib->port);
        uint64_t rx_bps = 0, tx_bps = 0;
        rate_of_key(ctx, key, ib->rx, ib->tx, &rx_bps, &tx_bps);
        cJSON *o = cJSON_CreateObject();
        bool ok = o != NULL && cJSON_AddNumberToObject(o, "port", ib->port) != NULL &&
                  cJSON_AddStringToObject(o, "state", ib->state) != NULL &&
                  cJSON_AddStringToObject(o, "why", ib->why) != NULL &&
                  cJSON_AddNumberToObject(o, "rxBps", (double)rx_bps) != NULL &&
                  cJSON_AddNumberToObject(o, "txBps", (double)tx_bps) != NULL && cJSON_AddItemToArray(a, o);
        if (!ok) {
            cJSON_Delete(o);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

static const char *opkg_state_name(firc_opkg_state_t s)
{
    switch (s) {
    case FIRC_OPKG_READY:
        return "ready";
    case FIRC_OPKG_FAILED:
        return "failed";
    case FIRC_OPKG_FOREIGN:
        return "foreign";
    case FIRC_OPKG_PENDING:
        break;
    }
    return "pending";
}

static const char *pol_state_name(firc_opkg_pol_t p)
{
    switch (p) {
    case FIRC_OPKG_POL_ON:
        return "on";
    case FIRC_OPKG_POL_FAILED:
        return "failed";
    case FIRC_OPKG_POL_OFF:
        break;
    }
    return "off";
}

static bool put_router(cJSON *o, firc_tunnels_ctx_t *ctx, const firc_tunnel_t *t)
{
    firc_opkgtun_seen_t r;
    if (!firc_tunrun_router_of(ctx->run, t->id, &r)) {
        return true;
    }
    cJSON *x = cJSON_CreateObject();
    cJSON *p = cJSON_CreateObject();
    bool ok = x != NULL && p != NULL && cJSON_AddStringToObject(x, "name", r.name) != NULL &&
              cJSON_AddStringToObject(x, "state", opkg_state_name(r.state)) != NULL &&
              cJSON_AddBoolToObject(x, "saved", r.saved) != NULL &&
              cJSON_AddStringToObject(x, "error", r.error) != NULL &&
              cJSON_AddStringToObject(p, "state", pol_state_name(r.policies)) != NULL &&
              cJSON_AddStringToObject(p, "error", r.pol_error) != NULL;
    if (ok) {
        ok = put_item(x, "policies", p);
        p = NULL;
    }
    cJSON_Delete(p);
    if (!ok) {
        cJSON_Delete(x);
        return false;
    }
    return put_item(o, "router", x);
}

static const char *strategy_apply_state(const firc_tunnel_t *t, const firc_tun_state_t *st,
                                        const firc_tun_applied_t *ap)
{
    if (!t->enable) {
        return "off";
    }
    bool manual = t->strategy_mode == FIRC_STRATEGY_MANUAL;
    if (st->status == FIRC_TUN_ST_BAD_CONFIG || ap->rejected) {
        return "error";
    }
    bool matches = ap->run_cfg_known && ap->mode == t->strategy_mode &&
                   (!manual || strcmp(ap->strategy, t->strategy) == 0);
    if (matches) {
        if (ap->live && st->status == FIRC_TUN_ST_UP) {
            return "applied";
        }
        if (st->status == FIRC_TUN_ST_STARTING || st->status == FIRC_TUN_ST_BACKOFF ||
            st->status == FIRC_TUN_ST_WAITING || st->status == FIRC_TUN_ST_UP) {
            return "pending";
        }
    }
    return "not_applied";
}

static cJSON *tunnel_state_json(firc_tunnels_ctx_t *ctx, const firc_tunnel_t *t, const firc_tun_state_t *st)
{
    cJSON *o = cJSON_CreateObject();
    cJSON *active = cJSON_CreateArray();
    cJSON *nodes = cJSON_CreateArray();
    cJSON *subs = cJSON_CreateArray();
    bool ok = o != NULL && active != NULL && nodes != NULL && subs != NULL;
    for (size_t i = 0; ok && i < st->n_active && i < 8; i++) {
        cJSON *s = cJSON_CreateString(st->active[i]);
        ok = s != NULL && cJSON_AddItemToArray(active, s);
        if (!ok) {
            cJSON_Delete(s);
        }
    }
    const firc_tun_nodes_t *rows = firc_tunrun_nodes(ctx->run, t->id);
    for (size_t i = 0; ok && rows != NULL && i < rows->n; i++) {
        cJSON *n = node_state_json(ctx, st, &rows->v[i]);
        ok = n != NULL && cJSON_AddItemToArray(nodes, n);
        if (!ok) {
            cJSON_Delete(n);
        }
    }
    uint32_t mark = 0;
    bool held = false;
    (void)firc_tunrun_mark_of(ctx->run, t->id, &mark, &held);
    for (size_t i = 0; ok && i < t->n_src; i++) {
        if (t->src[i].kind != FIRC_TUN_SRC_SUB) {
            continue;
        }
        cJSON *s = sub_state_json(ctx, &t->src[i], mark);
        ok = s != NULL && cJSON_AddItemToArray(subs, s);
        if (!ok) {
            cJSON_Delete(s);
        }
    }
    uint64_t rx = 0, tx = 0;
    rates_of(ctx, t->device, &rx, &tx);
    ok = ok && cJSON_AddStringToObject(o, "id", t->id) != NULL &&
         cJSON_AddStringToObject(o, "device", t->device) != NULL && cJSON_AddBoolToObject(o, "enable", t->enable) != NULL &&
         cJSON_AddStringToObject(o, "status", status_name(st->status)) != NULL &&
         cJSON_AddStringToObject(o, "why", st->why) != NULL && put_router(o, ctx, t);
    if (ok && t->desync) {
        ok = cJSON_AddNumberToObject(o, "desyncKeys", (double)firc_tunrun_desync_count(ctx->run, t->id)) != NULL;
    }
    if (ok && t->desync) {
        firc_tun_applied_t ap;
        (void)firc_tunrun_applied(ctx->run, t->id, &ap);
        ok = cJSON_AddStringToObject(o, "strategyApplyState", strategy_apply_state(t, st, &ap)) != NULL;
        if (ok && t->enable && ap.has_child) {
            ok = cJSON_AddStringToObject(o, "appliedStrategyMode",
                                         ap.mode == FIRC_STRATEGY_MANUAL ? "manual" : "auto") != NULL;
            if (ok && ap.mode == FIRC_STRATEGY_MANUAL && ap.strategy[0] != '\0') {
                ok = cJSON_AddStringToObject(o, "appliedStrategy", ap.strategy) != NULL;
            }
        }
        if (ok) {
            ok = put_policy_fields(o, st);
        }
    }
    if (ok && t->desync && t->desync_fallback[0] != '\0') {
        cJSON *fb = cJSON_CreateObject();
        ok = fb != NULL && cJSON_AddStringToObject(fb, "target", t->desync_fallback) != NULL &&
             cJSON_AddBoolToObject(fb, "up", firc_tunrun_fallback_up(ctx->run, t->id)) != NULL;
        if (ok) {
            ok = put_item(o, "fallback", fb);
        } else {
            cJSON_Delete(fb);
        }
    }
    if (ok) {
        ok = put_item(o, "active", active);
        active = NULL;
    }
    if (ok) {
        ok = put_item(o, "nodes", nodes);
        nodes = NULL;
    }
    ok = ok && cJSON_AddNumberToObject(o, "since", (double)wall_s_of(st->since_ms)) != NULL &&
         cJSON_AddNumberToObject(o, "backoffS", st->backoff_s) != NULL &&
         cJSON_AddNumberToObject(o, "lastExit", st->last_exit) != NULL &&
         cJSON_AddBoolToObject(o, "uplinkOk", st->uplink_ok) != NULL &&
         cJSON_AddNumberToObject(o, "tcpPort", st->tcp_port) != NULL &&
         put_item(o, "tcpSkipped", skipped_json(ctx, st->tcp_port)) &&
         cJSON_AddStringToObject(o, "tcpOff", off_word(ctx, t)) != NULL &&
         cJSON_AddNumberToObject(o, "rxBps", (double)rx) != NULL &&
         cJSON_AddNumberToObject(o, "txBps", (double)tx) != NULL &&
         put_item(o, "groups", groups_of(ctx, t->device)) && put_item(o, "inbounds", inbounds_state_json(ctx, t, st));
    if (ok) {
        ok = put_item(o, "subscriptions", subs);
        subs = NULL;
    }
    cJSON_Delete(active);
    cJSON_Delete(nodes);
    cJSON_Delete(subs);
    if (!ok) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static void handle_state(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    const firc_tunnels_t *cur = firc_tunrun_saved(ctx->run);
    firc_tun_state_t states[FIRC_TUN_MAX];
    size_t n = firc_tunrun_states(ctx->run, states, FIRC_TUN_MAX);
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_CreateArray();
    bool ok = o != NULL && a != NULL;
    for (size_t i = 0; ok && i < cur->n && i < FIRC_TUN_MAX; i++) {
        const firc_tunnel_t *tun = &cur->t[i];
        firc_tun_state_t st;
        memset(&st, 0, sizeof st);
        snprintf(st.id, sizeof st.id, "%s", tun->id);
        snprintf(st.device, sizeof st.device, "%s", tun->device);
        st.status = FIRC_TUN_ST_OFF;
        st.uplink_ok = true;
        for (size_t k = 0; k < n && k < FIRC_TUN_MAX; k++) {
            if (strcmp(states[k].id, tun->id) == 0) {
                st = states[k];
                break;
            }
        }
        cJSON *t = tunnel_state_json(ctx, tun, &st);
        ok = t != NULL && cJSON_AddItemToArray(a, t);
        if (!ok) {
            cJSON_Delete(t);
        }
    }
    if (ok) {
        ok = put_item(o, "tunnels", a);
        a = NULL;
    }
    cJSON_Delete(a);
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static bool refuse_desync(firc_http_res_t *res, const firc_tunnel_t *t)
{
    if (t == NULL || !t->desync) {
        return false;
    }
    firc_http_res_write_error(res, 409, "a desync tunnel has no nodes");
    return true;
}

static const firc_tunnel_t *desync_target(firc_tunnels_ctx_t *ctx, firc_http_req_t *req, firc_http_res_t *res)
{
    if (!require_run(ctx, res)) {
        return NULL;
    }
    const firc_tunnel_t *saved = saved_tunnel(ctx, firc_http_req_param(req, "id"));
    if (saved == NULL) {
        firc_http_res_write_error(res, 404, "no tunnel with this id");
        return NULL;
    }
    if (!saved->desync) {
        firc_http_res_write_error(res, 409, "not a desync tunnel");
        return NULL;
    }
    return saved;
}

cJSON *firc_desync_row_json(const firc_desync_row_t *row)
{
    if (row == NULL) {
        return NULL;
    }
    cJSON *e = cJSON_CreateObject();
    bool ok = e != NULL && cJSON_AddStringToObject(e, "key", row->key != NULL ? row->key : "") != NULL;
    if (ok && !row->d2) {
        ok = cJSON_AddNumberToObject(e, "id", row->id) != NULL;
    }
    ok = ok && cJSON_AddNumberToObject(e, "wins", (double)row->wins) != NULL &&
         cJSON_AddNumberToObject(e, "losses", (double)row->losses) != NULL &&
         cJSON_AddNumberToObject(e, "at", (double)row->at) != NULL &&
         cJSON_AddStringToObject(e, "proto", row->quic ? "quic" : "tcp") != NULL &&
         cJSON_AddBoolToObject(e, "closed", row->closed) != NULL;
    if (ok && row->via != FIRC_DSY_VIA_NONE) {
        ok = cJSON_AddStringToObject(e, "via", row->via == FIRC_DSY_VIA_FALLBACK ? "fallback" : "desync") != NULL &&
             cJSON_AddBoolToObject(e, "learning", row->learning) != NULL &&
             cJSON_AddNumberToObject(e, "retryAt", (double)row->retry_at) != NULL;
    }
    if (ok) {
        if (row->d2) {
            ok = cJSON_AddStringToObject(e, "engine", "desync2") != NULL &&
                 cJSON_AddStringToObject(e, "strategyId", row->strategy_id != NULL ? row->strategy_id : "") != NULL &&
                 cJSON_AddStringToObject(e, "strategyName", row->strategy_name != NULL ? row->strategy_name : "") != NULL;
        } else if (row->have_strategy && row->strategy_id != NULL) {
            ok = cJSON_AddStringToObject(e, "engine", "desync1") != NULL &&
                 cJSON_AddStringToObject(e, "strategyId", row->strategy_id) != NULL &&
                 cJSON_AddStringToObject(e, "strategyName", row->strategy_name != NULL ? row->strategy_name : "") != NULL;
        }
    }
    if (!ok) {
        cJSON_Delete(e);
        return NULL;
    }
    return e;
}

static const firc_snapshot_entry_t *d1_strategy_of(const firc_snapshot_t *snap, bool quic, int slot)
{
    if (snap == NULL || snap->entries == NULL || slot < 0) {
        return NULL;
    }
    uint32_t protocol = quic ? FIRC_PROTO_QUIC : FIRC_PROTO_TCP;
    int max = quic ? 24 : 45;
    if (slot > max) {
        return NULL;
    }
    for (size_t i = 0; i < snap->count; i++) {
        const firc_snapshot_entry_t *e = &snap->entries[i];
        if (e->source != FIRC_SOURCE_BUILTIN_D1 || e->engine != FIRC_ENGINE_DESYNC1) {
            continue;
        }
        if (e->d1.protocols == protocol && e->d1.slot == (uint8_t)slot && e->protocols == protocol) {
            return e;
        }
    }
    return NULL;
}

static const firc_snapshot_entry_t *strategy_by_id(const firc_snapshot_t *snap, const char *id)
{
    if (snap == NULL || snap->entries == NULL || id == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < snap->count; i++) {
        if (strcmp(snap->entries[i].id, id) == 0) {
            return &snap->entries[i];
        }
    }
    return NULL;
}

static cJSON *desync_groups(firc_tunnels_ctx_t *ctx, const char *device, const firc_dsy_entry_t *rows, size_t n)
{
    cJSON *a = cJSON_CreateArray();
    const firc_ruleset_snapshot_t *snap = firc_app_dns_snapshot(ctx->app);
    for (size_t i = 0; a != NULL && snap != NULL && i < snap->n_groups; i++) {
        const firc_group_snapshot_t *gs = snap->groups[i];
        firc_ruleset_t *rs = firc_app_find_group_by_id(ctx->app, gs->id);
        const firc_group_t *g = rs != NULL ? firc_ruleset_group(rs) : NULL;
        if (g == NULL || !g->enable || !firc_group_has_iface(g, device)) {
            continue;
        }
        char id[FIRC_ID_STR_LEN];
        firc_id_format(g->id, id);
        cJSON *o = cJSON_CreateObject();
        cJSON *keys = cJSON_CreateArray();
        bool ok = o != NULL && keys != NULL && cJSON_AddStringToObject(o, "id", id) != NULL &&
                  cJSON_AddStringToObject(o, "name", g->name != NULL ? g->name : "") != NULL;
        for (size_t j = 0; ok && j < n; j++) {
            bool seen = false;
            for (size_t k = 0; k < j; k++) {
                if (strcmp(rows[j].key, rows[k].key) == 0) {
                    seen = true;
                    break;
                }
            }
            if (!seen && firc_matcher_match(gs->matcher, rows[j].key)) {
                cJSON *s = cJSON_CreateString(rows[j].key);
                ok = s != NULL && cJSON_AddItemToArray(keys, s);
                if (!ok) {
                    cJSON_Delete(s);
                }
            }
        }
        if (ok) {
            ok = put_item(o, "keys", keys);
            keys = NULL;
        }
        cJSON_Delete(keys);
        if (!ok || !cJSON_AddItemToArray(a, o)) {
            cJSON_Delete(o);
            cJSON_Delete(a);
            return NULL;
        }
    }
    return a;
}

/* Optional policy status of tunnel id copied from its supervisor slot into o. */
static bool desync_policy_fields(firc_tunnels_ctx_t *ctx, const char *id, cJSON *o)
{
    firc_tun_policy_status_t pst;
    if (!firc_tunrun_policy_status(ctx->run, id, &pst)) {
        return true;
    }
    return put_policy_values(o, pst.policy_state, pst.policy_error, pst.has_policy_durable_gen,
                             pst.policy_durable_gen);
}

static void handle_desync_snapshot(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    const firc_tunnel_t *t = desync_target(ctx, req, res);
    if (t == NULL) {
        return;
    }
    if (t->strategy_mode == FIRC_STRATEGY_MANUAL) {
        cJSON *o = cJSON_CreateObject();
        cJSON *keys = cJSON_CreateArray();
        bool ok = o != NULL && keys != NULL;
        if (ok) {
            ok = cJSON_AddStringToObject(o, "strategyMode", "manual") != NULL &&
                 cJSON_AddStringToObject(o, "strategy", t->strategy) != NULL;
        }
        if (ok) {
            ok = put_item(o, "keys", keys);
            keys = NULL;
        }
        cJSON_Delete(keys);
        if (ok) {
            const firc_snapshot_entry_t *e = strategy_by_id(ctx->strategies, t->strategy);
            if (e != NULL) {
                cJSON *info = firc_strategy_json(e);
                ok = info != NULL && put_item(o, "strategyInfo", info);
            }
        }
        if (ok) {
            ok = desync_policy_fields(ctx, t->id, o);
        }
        if (!ok) {
            cJSON_Delete(o);
            firc_http_res_write_error(res, 500, "out of memory");
            return;
        }
        firc_http_res_write_json(res, 200, o);
        return;
    }
    firc_dsy_entry_t rows[FIRC_TUN_DSY_KEEP];
    size_t n = firc_tunrun_desync_snapshot(ctx->run, t->id, rows, FIRC_TUN_DSY_KEEP);
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_CreateArray();
    bool ok = o != NULL && a != NULL;
    for (size_t i = 0; ok && i < n; i++) {
        firc_desync_row_t row;
        memset(&row, 0, sizeof row);
        row.key = rows[i].key;
        row.wins = rows[i].wins;
        row.losses = rows[i].losses;
        row.at = rows[i].at;
        row.via = rows[i].via;
        row.learning = rows[i].learning;
        row.retry_at = rows[i].retry_at;
        bool is_d2 = rows[i].engine == FIRC_DSY_ENGINE_D2 || !rows[i].has_legacy_slot;
        if (is_d2) {
            /* X-04 D2 form: engine/strategyId/strategyName, never an id key. */
            if (rows[i].strategy_id[0] == '\0') {
                continue; /* unresolvable D2 row is dropped with a diagnostic, never rendered as id 0 */
            }
            row.d2 = true;
            row.quic = false;
            row.closed = false;
            row.strategy_id = rows[i].strategy_id;
            row.strategy_name = rows[i].strategy_name;
            if (row.strategy_name[0] == '\0') {
                const firc_snapshot_entry_t *e = strategy_by_id(ctx->strategies, rows[i].strategy_id);
                if (e != NULL && e->name != NULL) {
                    row.strategy_name = e->name;
                }
            }
        } else {
            int slot = rows[i].has_legacy_slot ? rows[i].legacy_slot : rows[i].id;
            row.id = slot;
            row.quic = rows[i].quic;
            row.closed = rows[i].closed;
            const firc_snapshot_entry_t *e = d1_strategy_of(ctx->strategies, rows[i].quic, slot);
            if (e != NULL) {
                row.have_strategy = true;
                row.strategy_id = e->id;
                row.strategy_name = e->name != NULL ? e->name : "";
            } else if (rows[i].strategy_id[0] != '\0') {
                /* No catalog snapshot: use the identity carried by the row itself when present. */
                row.have_strategy = true;
                row.strategy_id = rows[i].strategy_id;
                row.strategy_name = rows[i].strategy_name;
            }
        }
        cJSON *el = firc_desync_row_json(&row);
        ok = el != NULL && cJSON_AddItemToArray(a, el);
        if (!ok) {
            cJSON_Delete(el);
        }
    }
    if (ok) {
        ok = put_item(o, "keys", a);
        a = NULL;
    }
    cJSON_Delete(a);
    if (ok) {
        cJSON *groups = desync_groups(ctx, t->device, rows, n);
        if (groups == NULL) {
            ok = false;
        } else if (cJSON_GetArraySize(groups) > 0) {
            ok = put_item(o, "groups", groups);
        } else {
            cJSON_Delete(groups);
        }
    }
    if (ok) {
        ok = desync_policy_fields(ctx, t->id, o);
    }
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

struct tun_clear_call {
    tun_clear_call_t *next;
    firc_tunnels_ctx_t *ctx;
    char id[16];
    firc_http_deferred_t *pending;
};

static void clear_call_unlink(firc_tunnels_ctx_t *ctx, tun_clear_call_t *c)
{
    tun_clear_call_t **p = &ctx->clear;
    while (*p != NULL) {
        if (*p == c) {
            *p = c->next;
            c->next = NULL;
            return;
        }
        p = &(*p)->next;
    }
}

/* Runs on the loop thread when the child's matching policy_op arrives, the clear times out,
   or the child/stop interrupts it: 204 only on confirmed durable success, else 500/503 JSON. */
static void clear_call_done(const char *id, const firc_policy_op_result_t *res, void *ud)
{
    tun_clear_call_t *c = ud;
    firc_tunnels_ctx_t *ctx = c->ctx;
    clear_call_unlink(ctx, c);
    if (res != NULL && res->ok) {
        firc_http_deferred_finish(c->pending, 204, NULL, NULL, 0);
        free(c);
        return;
    }
    bool durability_unknown = res != NULL && res->durability_unknown;
    const char *why = res != NULL && res->error[0] != '\0'
                          ? res->error
                          : (durability_unknown ? "POLICY_IO_DURABILITY_UNKNOWN: policy clear failed"
                                                : "POLICY_IO_FAILED: policy clear failed");
    char *body = policy_clear_error_body(why, id != NULL ? id : c->id, durability_unknown);
    if (body == NULL) {
        firc_http_deferred_finish(c->pending, 500, NULL, NULL, 0);
    } else {
        firc_http_deferred_finish(c->pending, durability_unknown ? 503 : 500,
                                  "application/json; charset=utf-8", (uint8_t *)body, strlen(body));
    }
    free(c);
}

/* The HTTP client disconnected while a policy clear was pending: forget it without finishing. */
static void clear_call_client_left(void *ud)
{
    tun_clear_call_t *c = ud;
    firc_tunnels_ctx_t *ctx = c->ctx;
    firc_tunrun_desync_clear_cancel(ctx->run, c->id);
    clear_call_unlink(ctx, c);
    firc_http_deferred_drop(c->pending);
    free(c);
}

static void handle_desync_clear(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    const firc_tunnel_t *t = desync_target(ctx, req, res);
    if (t == NULL) {
        return;
    }
    if (t->strategy_mode == FIRC_STRATEGY_MANUAL) {
        firc_http_res_write_error(res, 409, "a manual tunnel has no strategy memory");
        return;
    }
    if (!firc_tunnel_policy_enabled() && !firc_tunrun_policy_auto_running(ctx->run, t->id)) {
        /* Legacy default Auto: byte-for-byte old immediate semantics (clear command or unlink .desync). */
        firc_err_t rc = firc_tunrun_desync_clear(ctx->run, t->id);
        if (rc == FIRC_ERR_INVAL) {
            firc_http_res_write_error(res, 409, "a manual tunnel has no strategy memory");
            return;
        }
        if (rc == FIRC_ERR_STATE) {
            firc_http_res_write_error(res, 503, "the tunnel is starting or stopping, try again");
            return;
        }
        if (rc == FIRC_ERR_NOENT) {
            firc_http_res_write_error(res, 503, "the tunnel is not running yet, try again");
            return;
        }
        if (rc == FIRC_ERR_SYS) {
            firc_http_res_write_error(res, 500, "the memory file cannot be removed");
            return;
        }
        if (rc != FIRC_OK) {
            firc_http_res_write_error(res, 500, "the clear could not be sent to the tunnel");
            return;
        }
        firc_http_res_write(res, 204, NULL, NULL, 0);
        return;
    }
    /* Policy-mode Auto: running child is answered later via a deferred response once the child's
       matching policy_op arrives; stopped Auto writes the durable TOMBSTONE and answers now. */
    tun_clear_call_t *call = calloc(1, sizeof *call);
    if (call == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    call->ctx = ctx;
    (void)snprintf(call->id, sizeof call->id, "%s", t->id);
    firc_desync_clear_result_t r = firc_tunrun_desync_clear_begin(ctx->run, t->id, clear_call_done, call);
    if (r.rc == FIRC_DESYNC_CLEAR_QUEUED) {
        call->pending = firc_http_res_defer(res, clear_call_client_left, call);
        if (call->pending == NULL) {
            firc_tunrun_desync_clear_cancel(ctx->run, call->id);
            free(call);
            firc_http_res_write_error(res, 500, "out of memory");
            return;
        }
        call->next = ctx->clear;
        ctx->clear = call;
        return;
    }
    free(call);
    switch (r.rc) {
    case FIRC_DESYNC_CLEAR_OK:
        firc_http_res_write(res, 204, NULL, NULL, 0);
        return;
    case FIRC_DESYNC_CLEAR_MANUAL:
        firc_http_res_write_error(res, 409, "a manual tunnel has no strategy memory");
        return;
    case FIRC_DESYNC_CLEAR_STATE:
        firc_http_res_write_error(res, 503, "the tunnel is starting or stopping, try again");
        return;
    case FIRC_DESYNC_CLEAR_NOENT:
        firc_http_res_write_error(res, 503, "the tunnel is not running yet, try again");
        return;
    case FIRC_DESYNC_CLEAR_BUSY:
        write_policy_clear_error(res, 503,
                                 r.error[0] != '\0' ? r.error : "a clear is already in progress for this tunnel",
                                 t->id, false);
        return;
    case FIRC_DESYNC_CLEAR_DURABILITY_UNKNOWN:
        write_policy_clear_error(res, 503,
                                 r.error[0] != '\0' ? r.error : "POLICY_IO_DURABILITY_UNKNOWN: policy clear failed",
                                 t->id, true);
        return;
    case FIRC_DESYNC_CLEAR_IO_FAILED:
        write_policy_clear_error(res, 500,
                                 r.error[0] != '\0' ? r.error : "POLICY_IO_FAILED: policy clear failed", t->id,
                                 false);
        return;
    case FIRC_DESYNC_CLEAR_SYS:
        firc_http_res_write_error(res, 500, "the memory file cannot be removed");
        return;
    case FIRC_DESYNC_CLEAR_ERR:
    default:
        firc_http_res_write_error(res, 500, "the clear could not be sent to the tunnel");
        return;
    }
}

static void handle_refresh(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    const char *id = firc_http_req_param(req, "id");
    const firc_tunnel_t *saved = saved_tunnel(ctx, id);
    if (saved == NULL) {
        firc_http_res_write_error(res, 404, "no tunnel with this id");
        return;
    }
    if (refuse_desync(res, saved)) {
        return;
    }
    bool queued = ctx->subs != NULL && firc_tunsubs_refresh(ctx->subs, id) == FIRC_OK;
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddBoolToObject(o, "queued", queued) == NULL) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 202, o);
}

static void handle_restart(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    firc_err_t err = firc_tunrun_restart(ctx->run, firc_http_req_param(req, "id"));
    if (err == FIRC_ERR_NOENT) {
        firc_http_res_write_error(res, 404, "no tunnel with this id");
        return;
    }
    if (err != FIRC_OK) {
        firc_http_res_write_error(res, 409, "the tunnel has no process to restart");
        return;
    }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddBoolToObject(o, "queued", true) == NULL) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 202, o);
}

static bool replace_item(cJSON *o, const char *key, cJSON *v)
{
    if (v == NULL) {
        return false;
    }
    if (cJSON_GetObjectItemCaseSensitive(o, key) != NULL) {
        return cJSON_ReplaceItemInObjectCaseSensitive(o, key, v) != 0;
    }
    return put_item(o, key, v);
}

static bool load_draft(firc_tunnels_ctx_t *ctx, const cJSON *draft, firc_http_res_t *res, firc_tunnels_t *set,
                       size_t *at)
{
    if (!cJSON_IsObject(draft)) {
        write_tun_error(res, 400, "must be a tunnel", "tunnel", NULL);
        return false;
    }
    const cJSON *did = cJSON_GetObjectItemCaseSensitive(draft, "id");
    cJSON *arr = tunnels_json(firc_tunrun_saved(ctx->run));
    cJSON *copy = cJSON_Duplicate(draft, true);
    bool ok = arr != NULL && copy != NULL && replace_item(copy, "enable", cJSON_CreateFalse());
    int pos = -1;
    for (int i = 0; ok && i < cJSON_GetArraySize(arr); i++) {
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(arr, i), "id");
        if (cJSON_IsString(did) && cJSON_IsString(id) && strcmp(id->valuestring, did->valuestring) == 0) {
            pos = i;
        }
    }
    if (ok && pos >= 0) {
        ok = cJSON_ReplaceItemInArray(arr, pos, copy) != 0;
    } else if (ok) {
        pos = cJSON_GetArraySize(arr);
        ok = cJSON_AddItemToArray(arr, copy) != 0;
    }
    if (!ok) {
        cJSON_Delete(copy);
        cJSON_Delete(arr);
        firc_http_res_write_error(res, 500, "out of memory");
        return false;
    }
    load_err_t le;
    firc_err_t err = load_json(arr, set, &le);
    cJSON_Delete(arr);
    if (err != FIRC_OK) {
        write_load_error(res, err, &le);
        return false;
    }
    *at = (size_t)pos;
    return true;
}

static bool same_uplink(const firc_tunnel_t *a, const firc_tunnel_t *b)
{
    return a->uplink == b->uplink && strcmp(a->uplink_ref, b->uplink_ref) == 0;
}

static bool usable_mark(firc_tunnels_ctx_t *ctx, const firc_tunnel_t *t, uint32_t *mark)
{
    *mark = 0;
    if (t->uplink == FIRC_UPLINK_AUTO) {
        return true;
    }
    const firc_tunnel_t *saved = saved_tunnel(ctx, t->id);
    bool held = false;
    if (saved == NULL || !same_uplink(saved, t) || !firc_tunrun_mark_of(ctx->run, t->id, mark, &held)) {
        return false;
    }
    return *mark != 0 && held;
}

static const firc_tun_body_t *bodies_of(firc_tunnels_ctx_t *ctx, size_t *n)
{
    *n = 0;
    return ctx->subs != NULL ? firc_tunsubs_bodies(ctx->subs, n) : NULL;
}

static bool body_cached(const firc_tun_body_t *b, size_t n, const char *url, uint32_t mark, uint64_t hsig)
{
    for (size_t i = 0; i < n; i++) {
        if (b[i].mark == mark && b[i].hsig == hsig && b[i].url != NULL && strcmp(b[i].url, url) == 0) {
            return true;
        }
    }
    return false;
}

static cJSON *speed_json(const firc_st_result_t *r)
{
    cJSON *o = cJSON_CreateObject();
    bool ok = o != NULL &&
              (r->down.ok ? cJSON_AddNumberToObject(o, "down", r->down.mbps) : cJSON_AddNullToObject(o, "down")) != NULL &&
              (r->up.ok ? cJSON_AddNumberToObject(o, "up", r->up.mbps) : cJSON_AddNullToObject(o, "up")) != NULL &&
              cJSON_AddStringToObject(o, "downWhy", r->down.ok ? "" : r->down.why) != NULL &&
              cJSON_AddStringToObject(o, "upWhy", r->up.ok ? "" : r->up.why) != NULL &&
              cJSON_AddNumberToObject(o, "at", (double)r->at) != NULL &&
              cJSON_AddStringToObject(o, "server", r->server) != NULL &&
              cJSON_AddStringToObject(o, "ports", r->ports) != NULL;
    if (!ok) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static uint64_t node_fp(const firc_tunnel_t *t, const char *link)
{
    return firc_speedtest_fp(link, t->insecure, t->ca, t->fingerprint, (int)t->uplink, t->uplink_ref);
}

static cJSON *preview_json(firc_tunnels_ctx_t *ctx, const firc_tunnel_t *t, const firc_tun_nodes_t *nodes,
                           const firc_tun_body_t *b, size_t nb, uint32_t mark)
{
    cJSON *o = cJSON_CreateObject();
    cJSON *rows = cJSON_CreateArray();
    cJSON *subs = cJSON_CreateArray();
    bool ok = o != NULL && rows != NULL && subs != NULL;
    for (size_t i = 0; ok && i < nodes->n; i++) {
        const firc_tun_node_t *r = &nodes->v[i];
        cJSON *x = cJSON_CreateObject();
        ok = x != NULL && cJSON_AddStringToObject(x, "key", r->key) != NULL &&
             cJSON_AddStringToObject(x, "name", r->name) != NULL &&
             cJSON_AddStringToObject(x, "source", r->source) != NULL &&
             cJSON_AddBoolToObject(x, "isNew", r->is_new) != NULL &&
             cJSON_AddBoolToObject(x, "excluded", r->excluded) != NULL &&
             cJSON_AddBoolToObject(x, "overCap", r->over_cap) != NULL &&
             cJSON_AddStringToObject(x, "skipReason", r->skip_reason) != NULL;
        const firc_st_result_t *sp = ok && r->link != NULL && t->id[0] != 0
                                         ? firc_speedtest_result(ctx->speed, t->id, r->key, node_fp(t, r->link))
                                         : NULL;
        ok = ok && (sp == NULL || put_item(x, "speed", speed_json(sp))) && cJSON_AddItemToArray(rows, x);
        if (!ok) {
            cJSON_Delete(x);
        }
    }
    for (size_t i = 0; ok && i < t->n_src; i++) {
        const firc_tun_src_t *src = &t->src[i];
        if (src->kind != FIRC_TUN_SRC_SUB) {
            continue;
        }
        cJSON *x = cJSON_CreateObject();
        ok = x != NULL && cJSON_AddStringToObject(x, "name", src->sub.name) != NULL &&
             cJSON_AddBoolToObject(x, "cached", b != NULL && body_cached(b, nb, src->sub.url, mark, firc_tun_sub_headers_sig(&src->sub))) != NULL &&
             cJSON_AddItemToArray(subs, x);
        if (!ok) {
            cJSON_Delete(x);
        }
    }
    if (ok) {
        ok = put_item(o, "nodes", rows);
        rows = NULL;
    }
    ok = ok && cJSON_AddNumberToObject(o, "matched", (double)nodes->matched) != NULL &&
         cJSON_AddNumberToObject(o, "total", (double)nodes->total) != NULL;
    if (ok) {
        ok = put_item(o, "subscriptions", subs);
        subs = NULL;
    }
    cJSON_Delete(rows);
    cJSON_Delete(subs);
    if (!ok) {
        cJSON_Delete(o);
        return NULL;
    }
    return o;
}

static void handle_preview(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    cJSON *body = parse_body_json(req);
    firc_tunnels_t set;
    size_t at = 0;
    bool ok = load_draft(ctx, cJSON_GetObjectItemCaseSensitive(body, "tunnel"), res, &set, &at);
    cJSON_Delete(body);
    if (!ok) {
        return;
    }
    const firc_tunnel_t *t = &set.t[at];
    if (refuse_desync(res, t)) {
        firc_tunnels_free(&set);
        return;
    }
    const firc_tunnel_t *saved = saved_tunnel(ctx, t->id);
    firc_tun_body_t *b = t->n_src > 0 ? calloc(t->n_src, sizeof *b) : NULL;
    if (t->n_src > 0 && b == NULL) {
        firc_tunnels_free(&set);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    size_t nb = firc_tunsubs_held(ctx->subs, saved != NULL ? saved : t, t, b, t->n_src);
    firc_tun_nodes_t nodes;
    firc_err_t err = firc_tun_nodes_build(t, 0, b, nb, &nodes);
    cJSON *o = err == FIRC_OK ? preview_json(ctx, t, &nodes, b, nb, 0) : NULL;
    if (err == FIRC_OK) {
        firc_tun_nodes_free(&nodes);
    }
    free(b);
    firc_tunnels_free(&set);
    if (o == NULL) {
        firc_http_res_write_error(res, 500, err == FIRC_OK ? "out of memory" : firc_err_str(err));
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static void call_free(tun_probe_call_t *c)
{
    for (size_t i = 0; c->links != NULL && i < c->n; i++) {
        free(c->links[i]);
    }
    free(c->links);
    free(c->saved);
    free(c->keys);
    free(c);
}

static bool add_probe_row(cJSON *a, const char *key, const firc_tunprobe_row_t *r)
{
    cJSON *x = cJSON_CreateObject();
    bool ok = x != NULL && cJSON_AddStringToObject(x, "key", key) != NULL &&
              cJSON_AddBoolToObject(x, "ok", r->have && r->ok) != NULL &&
              (r->have && r->ok ? cJSON_AddNumberToObject(x, "handshakeMs", r->handshake_ms)
                                : cJSON_AddNullToObject(x, "handshakeMs")) != NULL &&
              (r->have && r->ok ? cJSON_AddNumberToObject(x, "firstByteMs", r->first_byte_ms)
                                : cJSON_AddNullToObject(x, "firstByteMs")) != NULL &&
              cJSON_AddStringToObject(x, "why", !r->have ? "no answer" : r->why) != NULL &&
              add_code(x, r->have && r->ok, r->code, r->arg) && cJSON_AddItemToArray(a, x);
    if (!ok) {
        cJSON_Delete(x);
    }
    return ok;
}

static void probe_done(const firc_tunprobe_row_t *rows, size_t n, void *ud)
{
    tun_probe_call_t *c = ud;
    c->ctx->probe = NULL;
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_CreateArray();
    bool ok = o != NULL && a != NULL;
    for (size_t i = 0; ok && i < n && i < c->n; i++) {
        const firc_tunprobe_row_t *r = &rows[i];
        if (c->saved != NULL && r->have && r->ok && c->ctx->run != NULL) {
            firc_tunrun_node_answered(c->ctx->run, c->saved, c->keys[i]);
        }
        ok = add_probe_row(a, c->keys[i], r);
    }
    if (ok) {
        ok = put_item(o, "nodes", a);
        a = NULL;
    }
    cJSON_Delete(a);
    size_t m = 0;
    for (size_t i = 0; c->saved != NULL && i < n && i < c->n; i++) {
        if (rows[i].have && rows[i].ok) {
            char *x = c->links[m];
            c->links[m++] = c->links[i];
            c->links[i] = x;
        }
    }
    if (m > 0 && c->ctx->run != NULL) {
        firc_tunrun_wake(c->ctx->run, c->saved, (const char *const *)c->links, m);
    }
    char *text = ok ? firc_json_dump(o) : NULL;
    cJSON_Delete(o);
    if (text == NULL) {
        static const char fail[] = "{\"error\":\"out of memory\"}";
        firc_http_deferred_finish(c->pending, 500, "application/json; charset=utf-8", (uint8_t *)strdup(fail),
                                  sizeof fail - 1);
    } else {
        firc_http_deferred_finish(c->pending, 200, "application/json; charset=utf-8", (uint8_t *)text,
                                  strlen(text));
    }
    call_free(c);
}

static void probe_client_left(void *ud)
{
    tun_probe_call_t *c = ud;
    c->ctx->probe = NULL;
    firc_tunprobe_cancel(c->probe);
    firc_http_deferred_drop(c->pending);
    call_free(c);
}

static bool probe_target(firc_tunnels_ctx_t *ctx, const cJSON *body, firc_http_res_t *res, firc_tunnels_t *set,
                         const firc_tunnel_t **t)
{
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(body, "id");
    if (cJSON_IsString(id)) {
        *t = saved_tunnel(ctx, id->valuestring);
        if (*t == NULL) {
            firc_http_res_write_error(res, 404, "no tunnel with this id");
            return false;
        }
        return true;
    }
    size_t at = 0;
    if (!load_draft(ctx, cJSON_GetObjectItemCaseSensitive(body, "tunnel"), res, set, &at)) {
        return false;
    }
    *t = &set->t[at];
    return true;
}

static bool key_chosen(const cJSON *keys, const char *key)
{
    if (keys == NULL) {
        return true;
    }
    const cJSON *k = NULL;
    cJSON_ArrayForEach(k, keys)
    {
        if (strcmp(k->valuestring, key) == 0) {
            return true;
        }
    }
    return false;
}

static bool collect_probe_links(tun_probe_call_t *c, firc_tun_nodes_t *nodes, const firc_tunnel_t *t, uint32_t mark,
                                const firc_tun_body_t *b, size_t nb, const cJSON *keys)
{
    const char **capped = calloc(nodes->n + 1, sizeof *capped);
    if (capped == NULL) {
        return false;
    }
    size_t nc = 0;
    for (size_t i = 0; i < nodes->n; i++) {
        if ((nodes->v[i].link != NULL || nodes->v[i].over_cap) && key_chosen(keys, nodes->v[i].key)) {
            c->links[c->n] = nodes->v[i].link;
            nodes->v[i].link = NULL;
            snprintf(c->keys[c->n], sizeof c->keys[c->n], "%s", nodes->v[i].key);
            if (c->links[c->n] == NULL) {
                capped[nc++] = c->keys[c->n];
            }
            c->n++;
        }
    }
    char **got = calloc(nc + 1, sizeof *got);
    bool ok = got != NULL && (nc == 0 || firc_tun_nodes_links_of(t, mark, b, nb, capped, nc, got) == FIRC_OK);
    size_t m = 0;
    size_t k = 0;
    for (size_t i = 0; i < c->n; i++) {
        if (c->links[i] == NULL) {
            c->links[i] = ok ? got[k] : NULL;
            k++;
        }
        if (c->links[i] != NULL) {
            c->links[m] = c->links[i];
            if (m != i) {
                c->links[i] = NULL;
                memcpy(c->keys[m], c->keys[i], sizeof c->keys[m]);
            }
            m++;
        }
    }
    c->n = m;
    free(got);
    free(capped);
    return ok;
}

static const char *check_url(const firc_tunnels_ctx_t *ctx)
{
    return ctx->app != NULL ? firc_app_running_settings(ctx->app)->check.url : NULL;
}

static void start_probe(firc_tunnels_ctx_t *ctx, firc_http_res_t *res, const firc_tunnel_t *t, uint32_t mark,
                        bool saved, const cJSON *keys)
{
    size_t nb = 0;
    const firc_tun_body_t *b = bodies_of(ctx, &nb);
    firc_tunnel_t all = *t;
    all.exclude = NULL;
    all.n_exclude = 0;
    firc_tun_nodes_t nodes;
    firc_err_t err = firc_tun_nodes_build(&all, mark, b, nb, &nodes);
    if (err != FIRC_OK) {
        firc_http_res_write_error(res, 500, firc_err_str(err));
        return;
    }
    tun_probe_call_t *c = calloc(1, sizeof *c);
    if (c != NULL) {
        c->links = calloc(nodes.n + 1, sizeof *c->links);
        c->keys = calloc(nodes.n + 1, sizeof *c->keys);
        c->saved = saved ? strdup(t->id) : NULL;
    }
    if (c == NULL || c->links == NULL || c->keys == NULL || (saved && c->saved == NULL)) {
        if (c != NULL) {
            call_free(c);
        }
        firc_tun_nodes_free(&nodes);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    if (!collect_probe_links(c, &nodes, &all, mark, b, nb, keys)) {
        call_free(c);
        firc_tun_nodes_free(&nodes);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    if (c->n == 0) {
        call_free(c);
        firc_tun_nodes_free(&nodes);
        cJSON *o = cJSON_CreateObject();
        if (o == NULL || cJSON_AddArrayToObject(o, "nodes") == NULL) {
            cJSON_Delete(o);
            firc_http_res_write_error(res, 500, "out of memory");
            return;
        }
        firc_http_res_write_json(res, 200, o);
        return;
    }
    firc_tunprobe_opts_t o = {.binary = ctx->binary,
                              .mark = mark,
                              .insecure = t->insecure,
                              .ca = t->ca,
                              .fingerprint = t->fingerprint,
                              .check_url = check_url(ctx),
                              .timeout_s = PROBE_TIMEOUT_S,
                              .jobs = PROBE_JOBS,
                              .kill_after_ms = firc_tunprobe_deadline_ms(c->n, PROBE_JOBS)};
    c->ctx = ctx;
    err = firc_tunprobe_start(firc_http_res_loop(res), &o, c->links, c->n, probe_done, c, &c->probe);
    firc_tun_nodes_free(&nodes);
    if (err != FIRC_OK) {
        call_free(c);
        FIRC_WARN("tunnels: probe not started: %s", firc_err_str(err));
        firc_http_res_write_error(res, 500, "probe not started");
        return;
    }
    if (!saved) {
        for (size_t i = 0; i < c->n; i++) {
            free(c->links[i]);
            c->links[i] = NULL;
        }
    }
    c->pending = firc_http_res_defer(res, probe_client_left, c);
    if (c->pending == NULL) {
        firc_tunprobe_cancel(c->probe);
        call_free(c);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    ctx->probe = c;
}

static void handle_probe(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    if (ctx->probe != NULL) {
        firc_http_res_write_error(res, 409, "a probe is already running");
        return;
    }
    cJSON *body = parse_body_json(req);
    const cJSON *keys = cJSON_GetObjectItemCaseSensitive(body, "keys");
    bool keys_ok = keys == NULL || cJSON_IsArray(keys);
    for (const cJSON *k = keys_ok && keys != NULL ? keys->child : NULL; k != NULL; k = k->next) {
        keys_ok = keys_ok && cJSON_IsString(k);
    }
    if (!keys_ok) {
        cJSON_Delete(body);
        firc_http_res_write_error(res, 400, "keys must be an array of strings");
        return;
    }
    firc_tunnels_t set = {0};
    const firc_tunnel_t *t = NULL;
    bool ok = probe_target(ctx, body, res, &set, &t) && !refuse_desync(res, t);
    if (ok) {
        uint32_t mark = 0;
        if (!usable_mark(ctx, t, &mark)) {
            firc_http_res_write_error(res, 409, "save first");
        } else {
            start_probe(ctx, res, t, mark, set.n == 0, keys);
        }
    }
    cJSON_Delete(body);
    firc_tunnels_free(&set);
}

static void handle_probe_rows(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    firc_tunnels_ctx_t *ctx = ud;
    tun_probe_call_t *c = ctx->probe;
    const firc_tunprobe_row_t *rows = c != NULL ? firc_tunprobe_rows(c->probe) : NULL;
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_CreateArray();
    bool ok = o != NULL && a != NULL && cJSON_AddNumberToObject(o, "total", c != NULL ? (double)c->n : 0) != NULL;
    for (size_t i = 0; ok && rows != NULL && i < c->n; i++) {
        if (rows[i].have) {
            ok = add_probe_row(a, c->keys[i], &rows[i]);
        }
    }
    if (ok) {
        ok = put_item(o, "nodes", a);
        a = NULL;
    }
    cJSON_Delete(a);
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

static const char *iperf3_bin(const firc_tunnels_ctx_t *ctx)
{
    static const char *const bins[] = {FIRC_IPERF3_BINS};
    if (ctx->iperf3 != NULL) {
        return access(ctx->iperf3, X_OK) == 0 ? ctx->iperf3 : NULL;
    }
    for (size_t i = 0; i < sizeof bins / sizeof bins[0]; i++) {
        if (access(bins[i], X_OK) == 0) {
            return bins[i];
        }
    }
    return NULL;
}

static int speed_node(firc_tunnels_ctx_t *ctx, const char *id, const char *key, const firc_tunnel_t **out, char **link,
                      uint32_t *mark, const char **why)
{
    *link = NULL;
    const firc_tunnel_t *t = saved_tunnel(ctx, id);
    *out = t;
    if (t == NULL) {
        *why = "no tunnel with this id";
        return 404;
    }
    if (!t->enable) {
        *why = "the tunnel is off";
        return 409;
    }
    if (!usable_mark(ctx, t, mark)) {
        *why = "the tunnel's uplink is not up";
        return 409;
    }
    size_t nb = 0;
    const firc_tun_body_t *b = bodies_of(ctx, &nb);
    firc_tun_nodes_t nodes;
    if (firc_tun_nodes_build(t, *mark, b, nb, &nodes) != FIRC_OK) {
        *why = "out of memory";
        return 500;
    }
    int status = 404;
    *why = "no node with this key";
    for (size_t i = 0; i < nodes.n; i++) {
        firc_tun_node_t *r = &nodes.v[i];
        if (strcmp(r->key, key) != 0) {
            continue;
        }
        status = 409;
        *why = r->excluded ? "the node is excluded" : r->link == NULL ? "the node is not used by the tunnel" : NULL;
        if (*why == NULL) {
            *link = r->link;
            r->link = NULL;
            status = 0;
        }
        break;
    }
    firc_tun_nodes_free(&nodes);
    return status;
}

static firc_speedtest_t *speed_of(firc_tunnels_ctx_t *ctx, firc_http_res_t *res)
{
    if (ctx->speed == NULL) {
        ctx->speed = firc_speedtest_new(firc_http_res_loop(res));
    }
    if (ctx->speed == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
    }
    return ctx->speed;
}

static const char *const PHASES[] = {"idle", "preparing", "download", "upload", "finishing"};

static void write_speed_state(firc_tunnels_ctx_t *ctx, firc_http_res_t *res, int status)
{
    const char *tunnel = NULL;
    const char *key = NULL;
    firc_st_phase_t ph = firc_speedtest_phase(ctx->speed, &tunnel, &key);
    cJSON *o = cJSON_CreateObject();
    bool ok = o != NULL && cJSON_AddBoolToObject(o, "iperf3", iperf3_bin(ctx) != NULL) != NULL;
    if (ok && ph != FIRC_ST_IDLE) {
        cJSON *r = cJSON_AddObjectToObject(o, "running");
        ok = r != NULL && cJSON_AddStringToObject(r, "tunnel", tunnel) != NULL &&
             cJSON_AddStringToObject(r, "key", key) != NULL && cJSON_AddStringToObject(r, "phase", PHASES[ph]) != NULL;
    } else if (ok) {
        ok = cJSON_AddNullToObject(o, "running") != NULL;
    }
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, status, o);
}

static void handle_speed_get(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    firc_tunnels_ctx_t *ctx = ud;
    if (speed_of(ctx, res) != NULL) {
        write_speed_state(ctx, res, 200);
    }
}

static void write_speed_refusal(firc_http_res_t *res, int status, const char *why, bool no_iperf3)
{
    cJSON *o = cJSON_CreateObject();
    if (o == NULL || cJSON_AddStringToObject(o, "error", why) == NULL ||
        (no_iperf3 && cJSON_AddBoolToObject(o, "iperf3", false) == NULL)) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, status, o);
}

static void handle_speed_start(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_tunnels_ctx_t *ctx = ud;
    if (!require_run(ctx, res)) {
        return;
    }
    firc_speedtest_t *st = speed_of(ctx, res);
    if (st == NULL) {
        return;
    }
    cJSON *body = parse_body_json(req);
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(body, "id");
    const cJSON *key = cJSON_GetObjectItemCaseSensitive(body, "key");
    const char *tunnel = NULL;
    const char *running = NULL;
    const firc_app_config_t *cfg = ctx->app != NULL ? firc_app_saved_settings(ctx->app) : NULL;
    const firc_tunnel_t *t = NULL;
    char *link = NULL;
    uint32_t mark = 0;
    const char *why = NULL;
    int status = 0;
    uint16_t first = 0;
    uint16_t last = 0;
    if (!cJSON_IsString(id) || !cJSON_IsString(key) || strlen(key->valuestring) >= sizeof ((firc_st_result_t *)NULL)->key) {
        status = 400;
        why = "id and key must be strings, the key at most 191 bytes";
    } else if (refuse_desync(res, saved_tunnel(ctx, id->valuestring))) {
        cJSON_Delete(body);
        return;
    } else if (firc_speedtest_phase(st, &tunnel, &running) != FIRC_ST_IDLE) {
        status = 409;
        why = "a speed test is already running";
    } else if (iperf3_bin(ctx) == NULL) {
        write_speed_refusal(res, 409, "iperf3 not found", true);
        cJSON_Delete(body);
        return;
    } else if (cfg == NULL || !firc_iperf_host_ok(cfg->speedtest.host) ||
               !firc_iperf_ports_parse(cfg->speedtest.ports, &first, &last)) {
        status = 409;
        why = "app.speedtest.host and ports do not name an iperf3 server";
    } else {
        status = speed_node(ctx, id->valuestring, key->valuestring, &t, &link, &mark, &why);
    }
    if (status == 0) {
        firc_st_job_t j = {.tunvless = ctx->binary,
                           .iperf3 = iperf3_bin(ctx),
                           .tunnel = t->id,
                           .key = key->valuestring,
                           .link = link,
                           .fp = node_fp(t, link),
                           .mark = mark,
                           .insecure = t->insecure,
                           .ca = t->ca,
                           .fingerprint = t->fingerprint,
                           .check_url = check_url(ctx),
                           .timeout_s = t->timeout_s,
                           .host = cfg->speedtest.host,
                           .port = first,
                           .port_last = last};
        firc_err_t err = firc_speedtest_start(st, &j);
        status = err == FIRC_OK ? 202 : err == FIRC_ERR_STATE ? 409 : 500;
        why = err == FIRC_ERR_STATE ? "the last test is still stopping" : "the speed test did not start";
        if (err != FIRC_OK && err != FIRC_ERR_STATE) {
            FIRC_WARN("speedtest: not started: %s", firc_err_str(err));
        }
    }
    free(link);
    cJSON_Delete(body);
    if (status == 202) {
        write_speed_state(ctx, res, 202);
    } else {
        write_speed_refusal(res, status, why, false);
    }
}

static void handle_speed_cancel(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    firc_tunnels_ctx_t *ctx = ud;
    if (speed_of(ctx, res) != NULL) {
        firc_speedtest_cancel(ctx->speed);
        write_speed_state(ctx, res, 200);
    }
}

static void handle_headers(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    firc_tunnels_ctx_t *ctx = ud;
    const firc_subhdr_set_t *d = ctx->subs != NULL ? firc_tunsubs_defaults(ctx->subs) : NULL;
    cJSON *o = cJSON_CreateObject();
    cJSON *a = cJSON_CreateArray();
    bool ok = o != NULL && a != NULL;
    for (size_t i = 0; ok && d != NULL && i < d->n; i++) {
        cJSON *x = cJSON_CreateObject();
        ok = x != NULL && cJSON_AddStringToObject(x, "name", d->h[i].name) != NULL &&
             cJSON_AddStringToObject(x, "value", d->h[i].value) != NULL && cJSON_AddItemToArray(a, x);
        if (!ok) {
            cJSON_Delete(x);
        }
    }
    if (ok) {
        ok = put_item(o, "headers", a);
        a = NULL;
    }
    cJSON_Delete(a);
    if (!ok) {
        cJSON_Delete(o);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    firc_http_res_write_json(res, 200, o);
}

void firc_tunnels_register_routes(firc_httpd_t *h, firc_tunnels_ctx_t *ctx)
{
    must_route(h, "GET", "/api/v1/tunnels", handle_get, ctx);
    must_route(h, "PUT", "/api/v1/tunnels", handle_put, ctx);
    must_route(h, "GET", "/api/v1/tunnels/state", handle_state, ctx);
    must_route(h, "GET", "/api/v1/tunnels/headers", handle_headers, ctx);
    must_route(h, "POST", "/api/v1/tunnels/preview", handle_preview, ctx);
    must_route(h, "POST", "/api/v1/tunnels/probe", handle_probe, ctx);
    must_route(h, "GET", "/api/v1/tunnels/probe", handle_probe_rows, ctx);
    must_route(h, "GET", "/api/v1/tunnels/speedtest", handle_speed_get, ctx);
    must_route(h, "POST", "/api/v1/tunnels/speedtest", handle_speed_start, ctx);
    must_route(h, "DELETE", "/api/v1/tunnels/speedtest", handle_speed_cancel, ctx);
    must_route(h, "POST", "/api/v1/tunnels/{id}/refresh", handle_refresh, ctx);
    must_route(h, "POST", "/api/v1/tunnels/{id}/restart", handle_restart, ctx);
    must_route(h, "GET", "/api/v1/tunnels/{id}/desync", handle_desync_snapshot, ctx);
    must_route(h, "POST", "/api/v1/tunnels/{id}/desync/clear", handle_desync_clear, ctx);
}

void firc_tunnels_api_close(firc_tunnels_ctx_t *ctx)
{
    if (ctx == NULL) {
        return;
    }
    while (ctx->clear != NULL) {
        tun_clear_call_t *c = ctx->clear;
        ctx->clear = c->next;
        c->next = NULL;
        firc_tunrun_desync_clear_cancel(ctx->run, c->id);
        firc_http_deferred_drop(c->pending);
        free(c);
    }
    firc_speedtest_free(ctx->speed);
    ctx->speed = NULL;
    if (ctx->probe == NULL) {
        return;
    }
    tun_probe_call_t *c = ctx->probe;
    ctx->probe = NULL;
    firc_tunprobe_cancel(c->probe);
    firc_http_deferred_drop(c->pending);
    call_free(c);
}
