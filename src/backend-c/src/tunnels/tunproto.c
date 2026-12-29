#include "firc/tunproto.h"
#include "firc/utf8.h"
#include "dsygolden.h"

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

static bool opt_port(const cJSON *root, const char *key, uint16_t *out)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, key);
    if (v == NULL)
        return true;
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0) || v->valuedouble > 65535 ||
        v->valuedouble != (double)(long)v->valuedouble)
        return false;
    *out = (uint16_t)v->valuedouble;
    return true;
}

static bool parse_fake(const cJSON *root, firc_ip_t *out)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, "fake");
    if (!cJSON_IsString(v) || !v->valuestring)
        return false;
    out->len = strchr(v->valuestring, ':') != NULL ? 16 : 4;
    return inet_pton(out->len == 16 ? AF_INET6 : AF_INET, v->valuestring, out->b) == 1;
}

static bool u32_of(const cJSON *v, uint32_t *out)
{
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0) || v->valuedouble > 4294967295.0 ||
        (double)(uint32_t)v->valuedouble != v->valuedouble)
        return false;
    *out = (uint32_t)v->valuedouble;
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

bool firc_dsy_key_ok(const char *key)
{
    size_t n = key != NULL ? strspn(key, "abcdefghijklmnopqrstuvwxyz0123456789.-") : 0;
    return n > 0 && n <= FIRC_DSY_KEY_MAX && key[n] == 0;
}

static bool host_of(const cJSON *v, char *dst)
{
    if (!cJSON_IsString(v) || !firc_dsy_key_ok(v->valuestring))
        return false;
    memcpy(dst, v->valuestring, strlen(v->valuestring) + 1);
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

static bool number_in(const char *s, unsigned max)
{
    unsigned v = 0;
    if (*s < '1' || *s > '9')
        return false;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return false;
        v = v * 10 + (unsigned)(*s - '0');
        if (v > max)
            return false;
    }
    return true;
}

bool firc_dsy_user_name_ok(const char *s)
{
    if (s == NULL)
        return false;
    size_t n = strlen(s);
    if (n < 1 || n > 32)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && (c == '_' || c == '-'))))
            return false;
    }
    return true;
}

bool firc_dsy_strategy_ok(const char *id, bool quic)
{
    if (id == NULL)
        return false;
    if (strcmp(id, "none") == 0)
        return true;
    if (strncmp(id, "user:", 5) == 0)
        return firc_dsy_user_name_ok(id + 5);
    if (quic)
        return strncmp(id, "quic:", 5) == 0 && number_in(id + 5, FIRC_DSY_QUIC_N);
    if (strncmp(id, "golden:", 7) == 0)
        return number_in(id + 7, DSY_GOLDEN_N);
    return strncmp(id, "silver:", 7) == 0 && number_in(id + 7, DSY_SILVER_N);
}

static bool parse_proto(const cJSON *root, firc_tev_t *out)
{
    const cJSON *proto = cJSON_GetObjectItemCaseSensitive(root, "proto");
    if (proto == NULL)
        return true;
    if (!cJSON_IsString(proto) || proto->valuestring == NULL)
        return false;
    out->dsy_quic = strcmp(proto->valuestring, "quic") == 0;
    return out->dsy_quic || strcmp(proto->valuestring, "tcp") == 0;
}

static bool parse_dsyrow(const cJSON *root, firc_tev_t *out)
{
    uint32_t at = 0, seen = 0;
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(root, "id");
    if (!host_of(cJSON_GetObjectItemCaseSensitive(root, "key"), out->key) || !cJSON_IsString(id) || id->valuestring == NULL ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "wins"), &out->wins) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "losses"), &out->losses) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "at"), &at))
        return false;
    const cJSON *touched = cJSON_GetObjectItemCaseSensitive(root, "seen");
    if (touched != NULL && !u32_of(touched, &seen))
        return false;
    if (!parse_proto(root, out))
        return false;
    const cJSON *closed = cJSON_GetObjectItemCaseSensitive(root, "closed");
    if (closed != NULL) {
        if (!cJSON_IsBool(closed) || (cJSON_IsTrue(closed) && !out->dsy_quic))
            return false;
        out->dsy_closed = cJSON_IsTrue(closed);
    }
    if (!parse_via(root, out) || !firc_dsy_strategy_ok(id->valuestring, out->dsy_quic))
        return false;
    snprintf(out->dsy_strategy, sizeof out->dsy_strategy, "%s", id->valuestring);
    out->at = at;
    out->seen = seen;
    return true;
}

static bool parse_dsy(const cJSON *root, firc_tev_t *out)
{
    if (!u32_of(cJSON_GetObjectItemCaseSensitive(root, "keys"), &out->dsy_keys)) {
        return false;
    }
    const cJSON *reset = cJSON_GetObjectItemCaseSensitive(root, "reset");
    if (reset != NULL) {
        out->dsy_reset = cJSON_IsTrue(reset);
        return out->dsy_reset;
    }
    const cJSON *gone = cJSON_GetObjectItemCaseSensitive(root, "gone");
    if (gone != NULL) {
        out->dsy_gone = cJSON_IsTrue(gone);
        return out->dsy_gone && host_of(cJSON_GetObjectItemCaseSensitive(root, "key"), out->key) &&
               parse_proto(root, out);
    }
    return parse_dsyrow(root, out);
}

static bool parse_req(const cJSON *root, firc_tev_t *out)
{
    return u32_of(cJSON_GetObjectItemCaseSensitive(root, "req"), &out->req) && out->req > 0;
}

static bool parse_dsyown(const cJSON *root, firc_tev_t *out)
{
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(root, "id");
    const cJSON *names = cJSON_GetObjectItemCaseSensitive(root, "names");
    if (!cJSON_IsString(id) || id->valuestring == NULL || strncmp(id->valuestring, "user:", 5) != 0 ||
        !firc_dsy_strategy_ok(id->valuestring, false) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "tried"), &out->own_tried) ||
        !u32_of(cJSON_GetObjectItemCaseSensitive(root, "won"), &out->own_won) || out->own_won > out->own_tried ||
        !cJSON_IsArray(names))
        return false;
    snprintf(out->dsy_strategy, sizeof out->dsy_strategy, "%s", id->valuestring);
    size_t at = 0;
    const cJSON *v;
    cJSON_ArrayForEach(v, names)
    {
        char host[FIRC_DSY_KEY_MAX + 1];
        if (out->n_own_names == FIRC_DSY_OWN_NAMES || out->n_own_names == out->own_won || !host_of(v, host))
            return false;
        size_t n = strlen(host) + 1;
        if (n > sizeof out->own_names - at)
            return false;
        memcpy(out->own_names + at, host, n);
        at += n;
        out->n_own_names++;
    }
    return true;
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

static bool parse_reason(const cJSON *root, firc_tev_t *out)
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
    const cJSON *w = cJSON_GetObjectItemCaseSensitive(root, "why");
    return w == NULL || copy_str(root, "why", out->why, sizeof(out->why));
}

static bool parse_check(const cJSON *root, firc_tev_t *out)
{
    const cJSON *ok = cJSON_GetObjectItemCaseSensitive(root, "ok");
    if (!copy_str(root, "node", out->node, sizeof(out->node)) || !cJSON_IsBool(ok) || !opt_index(root, &out->index) ||
        !opt_ms(root, "handshake_ms", &out->hs_ms) || !opt_ms(root, "first_byte_ms", &out->ttfb_ms))
        return false;
    out->check_ok = cJSON_IsTrue(ok);
    out->check_hand = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "hand"));
    return parse_reason(root, out);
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

static bool parse_pinlost(const cJSON *root, firc_tev_t *out)
{
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(root, "id");
    const cJSON *p = cJSON_GetObjectItemCaseSensitive(root, "proto");
    if (!cJSON_IsString(id) || id->valuestring == NULL || !cJSON_IsString(p) || p->valuestring == NULL)
        return false;
    bool quic = strcmp(p->valuestring, "quic") == 0;
    if ((!quic && strcmp(p->valuestring, "tcp") != 0) || strlen(id->valuestring) > FIRC_DSY_STRATEGY_MAX ||
        !firc_dsy_strategy_ok(id->valuestring, quic))
        return false;
    snprintf(out->pin_id, sizeof out->pin_id, "%s", id->valuestring);
    out->pin_quic = quic;
    return true;
}

static bool whole(const cJSON *v, double max, uint64_t *out)
{
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0) || v->valuedouble > max ||
        v->valuedouble != (double)(uint64_t)v->valuedouble)
        return false;
    *out = (uint64_t)v->valuedouble;
    return true;
}

static bool parse_bw(const cJSON *root, firc_tev_t *out)
{
    const cJSON *run = cJSON_GetObjectItemCaseSensitive(root, "running");
    const cJSON *mode = cJSON_GetObjectItemCaseSensitive(root, "mode");
    if (!cJSON_IsBool(run) || !cJSON_IsString(mode) || !mode->valuestring)
        return false;
    size_t n = strlen(mode->valuestring);
    if (n >= sizeof(out->bw_mode))
        return false;
    memcpy(out->bw_mode, mode->valuestring, n + 1);
    out->bw_running = cJSON_IsTrue(run);
    return whole(cJSON_GetObjectItemCaseSensitive(root, "spent"), 1e15, &out->bw_spent);
}

static bool parse_bw_node(const cJSON *root, firc_tev_t *out)
{
    const cJSON *mbps = cJSON_GetObjectItemCaseSensitive(root, "mbps");
    const cJSON *adm = cJSON_GetObjectItemCaseSensitive(root, "admitted");
    uint64_t age = 0;
    if (!opt_index(root, &out->index) || !copy_str(root, "node", out->node, sizeof(out->node)) ||
        !cJSON_IsNumber(mbps) || !(mbps->valuedouble >= 0) || mbps->valuedouble > 1e9 ||
        !whole(cJSON_GetObjectItemCaseSensitive(root, "bytes"), 1e15, &out->bw_bytes) ||
        !whole(cJSON_GetObjectItemCaseSensitive(root, "age"), UINT32_MAX, &age) || !cJSON_IsBool(adm))
        return false;
    out->bw_mbps = mbps->valuedouble;
    out->bw_age_s = (uint32_t)age;
    out->bw_admitted = cJSON_IsTrue(adm);
    return parse_reason(root, out);
}

static bool parse_fields(const cJSON *root, const char *type, firc_tev_t *out)
{
    if (strcmp(type, "ready") == 0) {
        out->kind = FIRC_TEV_READY;
        return copy_str(root, "dev", out->dev, sizeof(out->dev)) && opt_port(root, "tcpPort", &out->tcp_port) &&
               opt_port(root, "tcpPort6", &out->tcp_port6);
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
    if (strcmp(type, "bw") == 0) {
        out->kind = FIRC_TEV_BW;
        return parse_bw(root, out);
    }
    if (strcmp(type, "bw_node") == 0) {
        out->kind = FIRC_TEV_BW_NODE;
        return parse_bw_node(root, out);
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
        return parse_fake(root, &out->fake);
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
    if (strcmp(type, "dsyrow") == 0) {
        out->kind = FIRC_TEV_DSYROW;
        return parse_req(root, out) && parse_dsyrow(root, out);
    }
    if (strcmp(type, "dsyend") == 0) {
        out->kind = FIRC_TEV_DSYEND;
        return parse_req(root, out) && whole_of(cJSON_GetObjectItemCaseSensitive(root, "count"), &out->count);
    }
    if (strcmp(type, "flowend") == 0) {
        out->kind = FIRC_TEV_FLOWEND;
        return parse_req(root, out) && whole_of(cJSON_GetObjectItemCaseSensitive(root, "count"), &out->count);
    }
    if (strcmp(type, "dsyown") == 0) {
        out->kind = FIRC_TEV_DSYOWN;
        return parse_dsyown(root, out);
    }
    if (strcmp(type, "pins") == 0) {
        out->kind = FIRC_TEV_PINS;
        return whole_of(cJSON_GetObjectItemCaseSensitive(root, "count"), &out->count);
    }
    if (strcmp(type, "pinlost") == 0) {
        out->kind = FIRC_TEV_PINLOST;
        return parse_pinlost(root, out);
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
              ((out->kind != FIRC_TEV_DSY && out->kind != FIRC_TEV_DSYROW && out->kind != FIRC_TEV_DSYOWN && out->kind != FIRC_TEV_SVC && out->kind != FIRC_TEV_PINLOST &&
                out->kind != FIRC_TEV_BW && out->kind != FIRC_TEV_BW_NODE) ||
               !escaped_nul(line, len));
    cJSON_Delete(root);
    if (!ok) {
        memset(out, 0, sizeof(*out));
        unset_indexes(out);
        out->kind = FIRC_TEV_BAD;
    }
}

static bool flow_num(const char *s, unsigned long max, unsigned long *out)
{
    unsigned long v = 0;
    if (*s == '\0' || strlen(s) > 10)
        return false;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return false;
        v = v * 10 + (unsigned long)(*s - '0');
    }
    *out = v;
    return v <= max;
}

static bool flow_addr(const char *s, firc_ip_t *out)
{
    out->len = strchr(s, ':') != NULL ? 16 : 4;
    return inet_pton(out->len == 16 ? AF_INET6 : AF_INET, s, out->b) == 1;
}

bool firc_tun_flow_parse(const char *line, size_t len, uint32_t *req, firc_tun_flow_t *out)
{
    char buf[256], *tok[10] = {NULL}, *save = NULL;
    size_t n = 0;
    if (len >= sizeof buf)
        return false;
    memcpy(buf, line, len);
    buf[len] = '\0';
    for (char *t = strtok_r(buf, " ", &save); t != NULL && n < 10; t = strtok_r(NULL, " ", &save))
        tok[n++] = t;
    unsigned long r = 0, sp = 0, dp = 0, ix = 0;
    if (tok[7] == NULL || tok[9] != NULL || strcmp(tok[0], "flow") != 0 ||
        !flow_num(tok[1], UINT32_MAX, &r) || r == 0 || !flow_num(tok[4], 65535, &sp) || sp == 0 || !flow_num(tok[6], 65535, &dp))
        return false;
    memset(out, 0, sizeof *out);
    out->index = -1;
    out->pos = -1;
    out->udp = strcmp(tok[2], "udp") == 0;
    if ((!out->udp && strcmp(tok[2], "tcp") != 0) || !flow_addr(tok[3], &out->src) || !flow_addr(tok[5], &out->dst) ||
        out->src.len != out->dst.len)
        return false;
    out->sport = (uint16_t)sp;
    out->dport = (uint16_t)dp;
    *req = (uint32_t)r;
    if (tok[8] == NULL)
        return (out->fallback = strcmp(tok[7], "fallback") == 0);
    if (strcmp(tok[7], "node") == 0 && flow_num(tok[8], 1000000, &ix)) {
        out->index = (int)ix;
        return true;
    }
    if (strcmp(tok[7], "strategy") != 0 || !firc_dsy_strategy_ok(tok[8], out->udp))
        return false;
    snprintf(out->strategy, sizeof out->strategy, "%s", tok[8]);
    return true;
}
