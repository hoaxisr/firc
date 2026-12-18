#include "firc/tunproto.h"
#include "firc/utf8.h"

#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <stdio.h>
#include <string.h>

size_t firc_tun_lines_feed(firc_tun_lines_t *l, const char *data, size_t n, firc_tun_line_fn fn, void *ud)
{
    size_t dropped = 0;
    for (size_t i = 0; i < n; i++) {
        char c = data[i];
        if (l->dropping) {
            if (c == '\n')
                l->dropping = false;
            continue;
        }
        if (c == '\n') {
            l->buf[l->len] = '\0';
            fn(l->buf, l->len, ud);
            l->len = 0;
        } else if (l->len == FIRC_TUN_LINE_MAX - 1) {
            l->dropping = true;
            l->len = 0;
            dropped++;
        } else {
            l->buf[l->len++] = c;
        }
    }
    return dropped;
}

firc_log_level_t firc_tun_err_level(const char *line, size_t len, size_t *skip)
{
    static const char head[] = "tunvless[";
    static const struct {
        const char *name;
        firc_log_level_t level;
    } tags[] = {
        {"debug]", FIRC_LOG_DEBUG},
        {"info]", FIRC_LOG_INFO},
        {"warn]", FIRC_LOG_WARN},
        {"error]", FIRC_LOG_ERROR},
    };
    *skip = 0;
    size_t hl = sizeof head - 1;
    if (len <= hl || memcmp(line, head, hl) != 0) {
        return FIRC_LOG_INFO;
    }
    for (size_t i = 0; i < sizeof tags / sizeof tags[0]; i++) {
        size_t at = hl + strlen(tags[i].name);
        if (len <= at || memcmp(line + hl, tags[i].name, at - hl) != 0 ||
            (line[at] != ':' && line[at] != ' ')) {
            continue;
        }
        if (line[at] == ':') {
            at++;
        }
        while (at < len && line[at] == ' ') {
            at++;
        }
        *skip = at;
        return tags[i].level;
    }
    return FIRC_LOG_INFO;
}

static bool copy_str(const cJSON *obj, const char *key, char *dst, size_t cap)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!cJSON_IsString(v) || !v->valuestring)
        return false;
    snprintf(dst, cap, "%s", v->valuestring);
    return true;
}

static bool count_of(const cJSON *v, int *out)
{
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0) || v->valuedouble > 1e9)
        return false;
    *out = (int)v->valuedouble;
    return true;
}

static bool whole_of(const cJSON *v, int *out)
{
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0) || v->valuedouble > 1e9 ||
        v->valuedouble != (double)(int)v->valuedouble)
        return false;
    *out = (int)v->valuedouble;
    return true;
}

static bool parse_ack(const cJSON *root, firc_tev_t *out)
{
    return whole_of(cJSON_GetObjectItemCaseSensitive(root, "lines"), &out->lines) &&
           whole_of(cJSON_GetObjectItemCaseSensitive(root, "count"), &out->count) &&
           whole_of(cJSON_GetObjectItemCaseSensitive(root, "refused"), &out->refused) &&
           whole_of(cJSON_GetObjectItemCaseSensitive(root, "next"), &out->next);
}

static bool opt_index(const cJSON *root, int *out)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, "index");
    return v == NULL || count_of(v, out);
}

static bool parse_active(const cJSON *root, firc_tev_t *out)
{
    const cJSON *arr = cJSON_GetObjectItemCaseSensitive(root, "nodes");
    if (!cJSON_IsArray(arr) || cJSON_GetArraySize(arr) > 8)
        return false;
    const cJSON *it;
    cJSON_ArrayForEach(it, arr)
    {
        if (!cJSON_IsString(it) || !it->valuestring)
            return false;
        snprintf(out->active[out->n_active++], sizeof(out->active[0]), "%s", it->valuestring);
    }
    const cJSON *v6 = cJSON_GetObjectItemCaseSensitive(root, "v6");
    if (cJSON_IsArray(v6) && (size_t)cJSON_GetArraySize(v6) == out->n_active) {
        bool flags[8] = {false};
        size_t j = 0;
        bool all_bool = true;
        cJSON_ArrayForEach(it, v6)
        {
            all_bool = all_bool && cJSON_IsBool(it);
            flags[j++] = cJSON_IsTrue(it);
        }
        if (all_bool)
            memcpy(out->active_v6, flags, sizeof flags);
    }
    const cJSON *ix = cJSON_GetObjectItemCaseSensitive(root, "index");
    if (ix == NULL)
        return true;
    if (!cJSON_IsArray(ix) || (size_t)cJSON_GetArraySize(ix) != out->n_active)
        return false;
    size_t k = 0;
    cJSON_ArrayForEach(it, ix)
    {
        if (!count_of(it, &out->active_index[k++]))
            return false;
    }
    return true;
}

static bool opt_port(const cJSON *root, uint16_t *out)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, "tcpPort");
    if (v == NULL)
        return true;
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0) || v->valuedouble > 65535 ||
        v->valuedouble != (double)(long)v->valuedouble)
        return false;
    *out = (uint16_t)v->valuedouble;
    return true;
}

static bool parse_fake(const cJSON *root, uint8_t out[4])
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, "fake");
    return cJSON_IsString(v) && v->valuestring && inet_pton(AF_INET, v->valuestring, out) == 1;
}

static bool u32_of(const cJSON *v, uint32_t *out)
{
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0) || v->valuedouble > 4294967295.0 ||
        (double)(uint32_t)v->valuedouble != v->valuedouble)
        return false;
    *out = (uint32_t)v->valuedouble;
    return true;
}

static bool u64_of(const cJSON *v, uint64_t *out)
{
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0) || v->valuedouble > 9007199254740991.0 ||
        (double)(uint64_t)v->valuedouble != v->valuedouble) {
        return false;
    }
    *out = (uint64_t)v->valuedouble;
    return true;
}

static void copy_clamped(const char *src, char *dst, size_t cap)
{
    if (cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    int n = firc_utf8_clamp(src, (int)cap - 1);
    if (n < 0) {
        n = 0;
    }
    memcpy(dst, src, (size_t)n);
    dst[n] = '\0';
}

/* Optional string field: absent is fine (present=false); wrong type or an
   over-long value is rejected.  dst must have room for the trailing NUL. */
static bool opt_id_str(const cJSON *root, const char *key, char *dst, size_t cap, bool *present)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, key);
    if (present != NULL) {
        *present = v != NULL;
    }
    if (v == NULL) {
        return true;
    }
    if (!cJSON_IsString(v) || v->valuestring == NULL) {
        return false;
    }
    size_t n = strlen(v->valuestring);
    if (n >= cap) {
        return false;
    }
    memcpy(dst, v->valuestring, n + 1);
    return true;
}

/* Optional display-name field: bounded and UTF-8 safely clamped. */
static bool opt_name_str(const cJSON *root, const char *key, char *dst, size_t cap)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, key);
    if (v == NULL) {
        dst[0] = '\0';
        return true;
    }
    if (!cJSON_IsString(v) || v->valuestring == NULL) {
        return false;
    }
    copy_clamped(v->valuestring, dst, cap);
    return true;
}

static bool req_port(const cJSON *root, uint16_t *out)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, "port");
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 1) || v->valuedouble > 65535 ||
        v->valuedouble != (double)(long)v->valuedouble)
        return false;
    *out = (uint16_t)v->valuedouble;
    return true;
}

static bool parse_inbound(const cJSON *root, firc_tev_t *out)
{
    if (!req_port(root, &out->ib_port) || !copy_str(root, "state", out->istate, sizeof(out->istate)))
        return false;
    if (strcmp(out->istate, "up") != 0 && strcmp(out->istate, "busy") != 0 && strcmp(out->istate, "no-node") != 0)
        return false;
    const cJSON *w = cJSON_GetObjectItemCaseSensitive(root, "why");
    return w == NULL || copy_str(root, "why", out->why, sizeof(out->why));
}

static bool host_key(const cJSON *root, char *dst)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, "key");
    if (!cJSON_IsString(v) || !v->valuestring)
        return false;
    size_t n = strlen(v->valuestring);
    if (n == 0 || n > FIRC_DSY_KEY_MAX)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = v->valuestring[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-'))
            return false;
    }
    memcpy(dst, v->valuestring, n + 1);
    return true;
}

static bool parse_via(const cJSON *root, firc_tev_t *out)
{
    const cJSON *via = cJSON_GetObjectItemCaseSensitive(root, "via");
    if (via != NULL) {
        if (!cJSON_IsString(via) || via->valuestring == NULL)
            return false;
        if (strcmp(via->valuestring, "desync") == 0)
            out->dsy_via = FIRC_DSY_VIA_DESYNC;
        else if (strcmp(via->valuestring, "fallback") == 0)
            out->dsy_via = FIRC_DSY_VIA_FALLBACK;
        else
            return false;
    }
    const cJSON *learning = cJSON_GetObjectItemCaseSensitive(root, "learning");
    const cJSON *retry = cJSON_GetObjectItemCaseSensitive(root, "retryAt");
    if ((learning != NULL || retry != NULL) && out->dsy_via != FIRC_DSY_VIA_FALLBACK)
        return false;
    if (learning != NULL) {
        if (!cJSON_IsBool(learning))
            return false;
        out->dsy_learning = cJSON_IsTrue(learning);
    }
    if (retry != NULL) {
        uint32_t at = 0;
        if (!u32_of(retry, &at))
            return false;
        out->retry_at = at;
    }
    return true;
}

static bool parse_dsy_engine(const cJSON *root, firc_tev_t *out)
{
    const cJSON *eng = cJSON_GetObjectItemCaseSensitive(root, "engine");
    if (eng == NULL) {
        out->dsy_engine = FIRC_DSY_ENGINE_D1;
        return true;
    }
    if (!cJSON_IsString(eng) || eng->valuestring == NULL) {
        return false;
    }
    if (strcmp(eng->valuestring, "desync1") == 0) {
        out->dsy_engine = FIRC_DSY_ENGINE_D1;
        return true;
    }
    if (strcmp(eng->valuestring, "desync2") == 0) {
        out->dsy_engine = FIRC_DSY_ENGINE_D2;
        return true;
    }
    return false;
}

static bool parse_dsy_d1(const cJSON *root, firc_tev_t *out)
{
    uint32_t id = 0;
    uint32_t at = 0;
    if (!host_key(root, out->key) || !u32_of(cJSON_GetObjectItemCaseSensitive(root, "id"), &id) ||
        id > FIRC_DSY_ID_MAX || !u32_of(cJSON_GetObjectItemCaseSensitive(root, "wins"), &out->wins) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "losses"), &out->losses) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "at"), &at) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "keys"), &out->dsy_keys)) {
        return false;
    }
    const cJSON *legacy = cJSON_GetObjectItemCaseSensitive(root, "legacySlot");
    if (legacy != NULL) {
        uint32_t ls = 0;
        if (!u32_of(legacy, &ls) || ls != id) {
            return false;
        }
    }
    if (!opt_id_str(root, "strategyId", out->dsy_strategy_id, sizeof out->dsy_strategy_id, NULL) ||
        !opt_name_str(root, "strategyName", out->dsy_strategy_name, sizeof out->dsy_strategy_name)) {
        return false;
    }
    const cJSON *proto = cJSON_GetObjectItemCaseSensitive(root, "proto");
    if (proto != NULL) {
        if (!cJSON_IsString(proto) || proto->valuestring == NULL) {
            return false;
        }
        if (strcmp(proto->valuestring, "quic") == 0) {
            out->dsy_quic = true;
        } else if (strcmp(proto->valuestring, "tcp") != 0) {
            return false;
        }
    }
    const cJSON *closed = cJSON_GetObjectItemCaseSensitive(root, "closed");
    if (closed != NULL) {
        if (!cJSON_IsBool(closed) || (cJSON_IsTrue(closed) && !out->dsy_quic)) {
            return false;
        }
        out->dsy_closed = cJSON_IsTrue(closed);
    }
    if (!parse_via(root, out)) {
        return false;
    }
    out->dsy_id = (int)id;
    out->dsy_has_legacy_slot = true;
    out->dsy_legacy_slot = (int)id;
    out->dsy_has_keys = true;
    out->at = at;
    return true;
}

static bool parse_dsy_d2(const cJSON *root, firc_tev_t *out)
{
    /* D2 rows never carry a numeric legacy id/slot in any form (not even 0/null). */
    if (cJSON_GetObjectItemCaseSensitive(root, "id") != NULL ||
        cJSON_GetObjectItemCaseSensitive(root, "legacySlot") != NULL) {
        return false;
    }
    uint32_t at = 0;
    if (!host_key(root, out->key) || !opt_id_str(root, "strategyId", out->dsy_strategy_id,
                                                   sizeof out->dsy_strategy_id, NULL) ||
        out->dsy_strategy_id[0] == '\0' ||
        !opt_name_str(root, "strategyName", out->dsy_strategy_name, sizeof out->dsy_strategy_name) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "wins"), &out->wins) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "losses"), &out->losses) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "at"), &at)) {
        return false;
    }
    const cJSON *keys = cJSON_GetObjectItemCaseSensitive(root, "keys");
    if (keys != NULL) {
        if (!u32_of(keys, &out->dsy_keys)) {
            return false;
        }
        out->dsy_has_keys = true;
    }
    const cJSON *proto = cJSON_GetObjectItemCaseSensitive(root, "proto");
    if (proto != NULL) {
        if (!cJSON_IsString(proto) || proto->valuestring == NULL || strcmp(proto->valuestring, "tcp") != 0) {
            return false;
        }
    }
    const cJSON *closed = cJSON_GetObjectItemCaseSensitive(root, "closed");
    if (closed != NULL) {
        if (!cJSON_IsBool(closed) || cJSON_IsTrue(closed)) {
            return false;
        }
        out->dsy_closed = false;
    }
    if (!parse_via(root, out)) {
        return false;
    }
    out->dsy_quic = false;
    out->dsy_has_legacy_slot = false;
    out->dsy_legacy_slot = 0;
    out->dsy_id = 0;
    out->at = at;
    return true;
}

static bool parse_dsy(const cJSON *root, firc_tev_t *out)
{
    const cJSON *reset = cJSON_GetObjectItemCaseSensitive(root, "reset");
    if (reset != NULL) {
        if (!u32_of(cJSON_GetObjectItemCaseSensitive(root, "keys"), &out->dsy_keys)) {
            return false;
        }
        out->dsy_has_keys = true;
        out->dsy_reset = cJSON_IsTrue(reset);
        return out->dsy_reset;
    }
    if (!parse_dsy_engine(root, out)) {
        return false;
    }
    if (out->dsy_engine == FIRC_DSY_ENGINE_D2) {
        return parse_dsy_d2(root, out);
    }
    return parse_dsy_d1(root, out);
}

static bool opt_ms(const cJSON *root, const char *key, int *out)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, key);
    *out = -1;
    if (v == NULL)
        return true;
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= -1) || v->valuedouble > 3600000 ||
        v->valuedouble != (double)(int)v->valuedouble)
        return false;
    *out = (int)v->valuedouble;
    return true;
}

bool firc_tun_code_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= sizeof(((firc_tev_t *)0)->code))
        return false;
    for (size_t i = 0; i < n; i++) {
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_'))
            return false;
    }
    return true;
}

static void check_code(const cJSON *root, firc_tev_t *out)
{
    const cJSON *c = cJSON_GetObjectItemCaseSensitive(root, "code");
    if (c != NULL)
        snprintf(out->code, sizeof out->code, "%s",
                 cJSON_IsString(c) && c->valuestring != NULL && firc_tun_code_ok(c->valuestring) ? c->valuestring
                                                                                                  : "other");
    const cJSON *a = cJSON_GetObjectItemCaseSensitive(root, "arg");
    if (cJSON_IsString(a) && a->valuestring != NULL) {
        int n = firc_utf8_clamp(a->valuestring, (int)sizeof(out->arg) - 1);
        memcpy(out->arg, a->valuestring, (size_t)n);
        out->arg[n] = 0;
    }
}

static bool parse_check(const cJSON *root, firc_tev_t *out)
{
    const cJSON *ok = cJSON_GetObjectItemCaseSensitive(root, "ok");
    const cJSON *w = cJSON_GetObjectItemCaseSensitive(root, "why");
    if (!copy_str(root, "node", out->node, sizeof(out->node)) || !cJSON_IsBool(ok) || !opt_index(root, &out->index) ||
        !opt_ms(root, "handshake_ms", &out->hs_ms) || !opt_ms(root, "first_byte_ms", &out->ttfb_ms))
        return false;
    out->check_ok = cJSON_IsTrue(ok);
    check_code(root, out);
    return w == NULL || copy_str(root, "why", out->why, sizeof(out->why));
}

static bool parse_refused(const cJSON *root, firc_tev_t *out)
{
    const cJSON *c = cJSON_GetObjectItemCaseSensitive(root, "code");
    const cJSON *w = cJSON_GetObjectItemCaseSensitive(root, "why");
    if (!whole_of(cJSON_GetObjectItemCaseSensitive(root, "line"), &out->line) || out->line < 1 || c == NULL ||
        !cJSON_IsString(w) || w->valuestring == NULL)
        return false;
    snprintf(out->code, sizeof out->code, "%s",
             cJSON_IsString(c) && c->valuestring != NULL && firc_tun_code_ok(c->valuestring) ? c->valuestring : "other");
    int n = firc_utf8_clamp(w->valuestring, 95);
    memcpy(out->why, w->valuestring, (size_t)n);
    out->why[n] = 0;
    return true;
}

static bool parse_svc(const cJSON *root, firc_tev_t *out)
{
    const cJSON *u = cJSON_GetObjectItemCaseSensitive(root, "url");
    const cJSON *ok = cJSON_GetObjectItemCaseSensitive(root, "ok");
    if (!cJSON_IsString(u) || u->valuestring == NULL || !cJSON_IsBool(ok))
        return false;
    size_t n = strlen(u->valuestring);
    if (n > FIRC_TUN_SVC_URL_MAX)
        return false;
    memcpy(out->svc_url, u->valuestring, n + 1);
    out->svc_ok = cJSON_IsTrue(ok);
    return true;
}

static bool parse_policy(const cJSON *root, firc_tev_t *out)
{
    const cJSON *state = cJSON_GetObjectItemCaseSensitive(root, "state");
    if (!cJSON_IsString(state) || state->valuestring == NULL) {
        return false;
    }
    if (strcmp(state->valuestring, "active") != 0 && strcmp(state->valuestring, "error") != 0 &&
        strcmp(state->valuestring, "manual") != 0) {
        return false;
    }
    snprintf(out->policy_state, sizeof out->policy_state, "%s", state->valuestring);
    const cJSON *path = cJSON_GetObjectItemCaseSensitive(root, "path");
    if (path != NULL && !cJSON_IsString(path)) {
        return false;
    }
    const cJSON *gen = cJSON_GetObjectItemCaseSensitive(root, "durableGen");
    if (gen != NULL) {
        if (!u64_of(gen, &out->policy_durable_gen)) {
            return false;
        }
        out->policy_has_durable_gen = true;
    }
    const cJSON *err = cJSON_GetObjectItemCaseSensitive(root, "lastSaveError");
    if (err != NULL) {
        if (!cJSON_IsString(err) || err->valuestring == NULL) {
            return false;
        }
        copy_clamped(err->valuestring, out->policy_error, sizeof out->policy_error);
        out->policy_has_error = true;
    }
    return true;
}

static bool parse_policy_op(const cJSON *root, firc_tev_t *out)
{
    const cJSON *op = cJSON_GetObjectItemCaseSensitive(root, "op");
    if (op != NULL) {
        if (!cJSON_IsString(op) || op->valuestring == NULL || strcmp(op->valuestring, "clear") != 0) {
            return false;
        }
    }
    snprintf(out->policy_op, sizeof out->policy_op, "%s", "clear");
    const cJSON *ok = cJSON_GetObjectItemCaseSensitive(root, "ok");
    if (!u64_of(cJSON_GetObjectItemCaseSensitive(root, "seq"), &out->policy_op_seq) || !cJSON_IsBool(ok)) {
        return false;
    }
    out->policy_op_ok = cJSON_IsTrue(ok);
    const cJSON *err = cJSON_GetObjectItemCaseSensitive(root, "error");
    if (err != NULL) {
        if (!cJSON_IsString(err) || err->valuestring == NULL) {
            return false;
        }
        copy_clamped(err->valuestring, out->policy_op_error, sizeof out->policy_op_error);
    }
    const cJSON *kind = cJSON_GetObjectItemCaseSensitive(root, "errorKind");
    if (kind != NULL) {
        if (!cJSON_IsString(kind) || kind->valuestring == NULL) {
            return false;
        }
        if (kind->valuestring[0] == '\0') {
            /* Empty string is the same as an absent kind (legacy/old child). */
        } else if (strcmp(kind->valuestring, "io_failed") == 0 ||
                   strcmp(kind->valuestring, "durability_unknown") == 0 ||
                   strcmp(kind->valuestring, "other") == 0) {
            snprintf(out->policy_op_error_kind, sizeof out->policy_op_error_kind, "%s", kind->valuestring);
        } else {
            /* Unknown machine kind falls back to the generic class. */
            snprintf(out->policy_op_error_kind, sizeof out->policy_op_error_kind, "%s", "other");
        }
    }
    return true;
}

static bool parse_bad_config(const cJSON *root, firc_tev_t *out)
{
    const cJSON *k = cJSON_GetObjectItemCaseSensitive(root, "kind");
    if (!cJSON_IsString(k) || k->valuestring == NULL) { return false; }
    if (strcmp(k->valuestring, "doc_limit") != 0 && strcmp(k->valuestring, "set_limit") != 0 &&
        strcmp(k->valuestring, "admission") != 0 && strcmp(k->valuestring, "busy") != 0 &&
        strcmp(k->valuestring, "other") != 0) {
        return false;
    }
    snprintf(out->bad_kind, sizeof out->bad_kind, "%s", k->valuestring);
    const cJSON *w = cJSON_GetObjectItemCaseSensitive(root, "why");
    return w == NULL || copy_str(root, "why", out->why, sizeof(out->why));
}

static bool parse_fields(const cJSON *root, const char *type, firc_tev_t *out)
{
    if (strcmp(type, "ready") == 0) {
        out->kind = FIRC_TEV_READY;
        return copy_str(root, "dev", out->dev, sizeof(out->dev)) && opt_port(root, &out->tcp_port);
    }
    if (strcmp(type, "active") == 0) {
        out->kind = FIRC_TEV_ACTIVE;
        return parse_active(root, out);
    }
    if (strcmp(type, "node_down") == 0) {
        out->kind = FIRC_TEV_NODE_DOWN;
        return copy_str(root, "node", out->node, sizeof(out->node)) &&
               copy_str(root, "why", out->why, sizeof(out->why)) && opt_index(root, &out->index);
    }
    if (strcmp(type, "node_up") == 0) {
        out->kind = FIRC_TEV_NODE_UP;
        return copy_str(root, "node", out->node, sizeof(out->node)) && opt_index(root, &out->index);
    }
    if (strcmp(type, "check") == 0) {
        out->kind = FIRC_TEV_CHECK;
        return parse_check(root, out);
    }
    if (strcmp(type, "svc") == 0) {
        out->kind = FIRC_TEV_SVC;
        return parse_svc(root, out);
    }
    if (strcmp(type, "nodes") == 0) {
        out->kind = FIRC_TEV_NODES;
        return parse_ack(root, out);
    }
    if (strcmp(type, "refused") == 0) {
        out->kind = FIRC_TEV_REFUSED;
        return parse_refused(root, out);
    }
    if (strcmp(type, "map") == 0 || strcmp(type, "close") == 0) {
        out->kind = type[0] == 'm' ? FIRC_TEV_MAP : FIRC_TEV_CLOSE;
        return count_of(cJSON_GetObjectItemCaseSensitive(root, "count"), &out->count);
    }
    if (strcmp(type, "miss") == 0) {
        out->kind = FIRC_TEV_MISS;
        return parse_fake(root, out->fake);
    }
    if (strcmp(type, "bytes") == 0) {
        out->kind = FIRC_TEV_BYTES;
        return u32_of(cJSON_GetObjectItemCaseSensitive(root, "rx"), &out->rx) &&
               u32_of(cJSON_GetObjectItemCaseSensitive(root, "tx"), &out->tx);
    }
    if (strcmp(type, "inbound") == 0) {
        out->kind = FIRC_TEV_INBOUND;
        return parse_inbound(root, out);
    }
    if (strcmp(type, "ibytes") == 0) {
        out->kind = FIRC_TEV_IBYTES;
        return req_port(root, &out->ib_port) &&
               u32_of(cJSON_GetObjectItemCaseSensitive(root, "rx"), &out->rx) &&
               u32_of(cJSON_GetObjectItemCaseSensitive(root, "tx"), &out->tx);
    }
    if (strcmp(type, "inbounds") == 0) {
        out->kind = FIRC_TEV_INBOUNDS;
        return parse_ack(root, out);
    }
    if (strcmp(type, "dsy") == 0) {
        out->kind = FIRC_TEV_DSY;
        return parse_dsy(root, out);
    }
    if (strcmp(type, "pins_full") == 0) {
        out->kind = FIRC_TEV_PINS_FULL;
        return true;
    }
    if (strcmp(type, "no_node") == 0) {
        out->kind = FIRC_TEV_NO_NODE;
        const cJSON *r = cJSON_GetObjectItemCaseSensitive(root, "retry");
        if (!cJSON_IsNumber(r) || !(r->valuedouble >= 0) || r->valuedouble > 86400)
            return false;
        out->retry_s = (int)r->valuedouble;
        return true;
    }
    if (strcmp(type, "d2_prepared") == 0) {
        out->kind = FIRC_TEV_D2_PREPARED;
        return true;
    }
    if (strcmp(type, "bad_config") == 0) {
        out->kind = FIRC_TEV_BAD_CONFIG;
        return parse_bad_config(root, out);
    }
    if (strcmp(type, "policy") == 0) {
        out->kind = FIRC_TEV_POLICY;
        return parse_policy(root, out);
    }
    if (strcmp(type, "policy_op") == 0) {
        out->kind = FIRC_TEV_POLICY_OP;
        return parse_policy_op(root, out);
    }
    return false;
}

static bool escaped_nul(const char *line, size_t len)
{
    static const char nul[] = "\\u0000";
    size_t n = sizeof nul - 1;
    for (size_t i = 0; i + n <= len; i++) {
        if (memcmp(line + i, nul, n) == 0)
            return true;
    }
    return false;
}

static void unset_indexes(firc_tev_t *out)
{
    out->index = -1;
    out->pos = -1;
    for (size_t i = 0; i < 8; i++) {
        out->active_index[i] = -1;
        out->active_pos[i] = -1;
    }
}

void firc_tun_event_parse(const char *line, size_t len, firc_tev_t *out)
{
    memset(out, 0, sizeof(*out));
    unset_indexes(out);
    out->kind = FIRC_TEV_BAD;
    const char *end = NULL;
    cJSON *root = cJSON_ParseWithLengthOpts(line, len, &end, 0);
    if (!root)
        return;
    while (end && end < line + len && (*end == ' ' || *end == '\t' || *end == '\r'))
        end++;
    if (!end || end != line + len) {
        cJSON_Delete(root);
        return;
    }
    const cJSON *type = cJSON_GetObjectItemCaseSensitive(root, "type");
    bool ok = cJSON_IsObject(root) && cJSON_IsString(type) && type->valuestring &&
              parse_fields(root, type->valuestring, out) &&
              ((out->kind != FIRC_TEV_DSY && out->kind != FIRC_TEV_SVC && out->kind != FIRC_TEV_POLICY &&
                out->kind != FIRC_TEV_POLICY_OP) ||
               !escaped_nul(line, len));
    cJSON_Delete(root);
    if (!ok) {
        memset(out, 0, sizeof(*out));
        unset_indexes(out);
        out->kind = FIRC_TEV_BAD;
    }
}
