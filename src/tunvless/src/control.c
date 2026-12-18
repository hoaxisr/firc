#include "control.h"
#include "ckcode.h"
#include <dirent.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_on;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

void ctl_init(int enabled) { g_on = enabled; }

static void close_inherited_fds_impl(int keep_fd) {
    enum { BATCH = 256 };
    for (;;) {
        DIR *d = opendir("/proc/self/fd");
        if (!d) break;
        int self = dirfd(d);
        int fds[BATCH];
        size_t n = 0;
        struct dirent *e;
        while (n < BATCH && (e = readdir(d)) != NULL) {
            if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
            int fd = atoi(e->d_name);
            if (fd > 2 && fd != self && fd != keep_fd) { fds[n++] = fd; }
        }
        closedir(d);
        for (size_t i = 0; i < n; i++) close(fds[i]);
        if (n < BATCH) return;
    }
    long max = sysconf(_SC_OPEN_MAX);
    if (max < 0 || max > 65536) max = 65536;
    for (int fd = 3; fd < max; fd++) {
        if (fd != keep_fd) { close(fd); }
    }
}

void ctl_close_inherited_fds(void) { close_inherited_fds_impl(-1); }

void ctl_close_inherited_fds_except(int keep_fd) { close_inherited_fds_impl(keep_fd); }

size_t ctl_json_str(char *out, size_t cap, const char *s) {
    size_t o = 0;
    if (cap < 3) return 0;
    out[o++] = '"';
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        char tmp[7];
        size_t k;
        if (c == '"' || c == '\\') { tmp[0] = '\\'; tmp[1] = (char)c; k = 2; }
        else if (c < 0x20) { snprintf(tmp, sizeof tmp, "\\u%04x", c); k = 6; }
        else { tmp[0] = (char)c; k = 1; }
        if (o + k + 2 > cap) return 0;
        memcpy(out + o, tmp, k);
        o += k;
    }
    out[o++] = '"';
    out[o] = 0;
    return o;
}

static void emit(const char *line, size_t n) {
    if (!g_on) return;
    pthread_mutex_lock(&g_mu);
    while (n > 0) {
        ssize_t w = write(1, line, n);
        if (w <= 0) break;
        line += w;
        n -= (size_t)w;
    }
    pthread_mutex_unlock(&g_mu);
}

static size_t ctl_json_str_trunc(char *out, size_t cap, const char *s) {
    char tmp[256];
    size_t full = strlen(s), len = full;
    if (len >= sizeof tmp) len = sizeof tmp - 1;
    memcpy(tmp, s, len);
    for (;;) {
        while (len && len < full && ((unsigned char)s[len] & 0xc0) == 0x80) len--;
        tmp[len] = 0;
        size_t k = ctl_json_str(out, cap, tmp);
        if (k || len == 0) {
            if (!k && cap >= 3) { memcpy(out, "\"\"", 3); return 2; }
            return k;
        }
        len--;
    }
}

static void emit1(const char *type, const char *key, const char *val) {
    char v[300], l[1024];
    ctl_json_str_trunc(v, sizeof v, val);
    int n = snprintf(l, sizeof l, "{\"type\":\"%s\",\"%s\":%s}\n", type, key, v);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_d2_prepared(void) {
    static const char l[] = "{\"type\":\"d2_prepared\"}\n";
    emit(l, sizeof l - 1);
}

void ctl_emit_bad_config(enum ctl_d2_bad_kind kind, const char *why) {
    const char *k;
    switch (kind) {
    case CTL_D2_BAD_DOC_LIMIT: k = "doc_limit"; break;
    case CTL_D2_BAD_SET_LIMIT: k = "set_limit"; break;
    case CTL_D2_BAD_ADMISSION: k = "admission"; break;
    case CTL_D2_BAD_BUSY: k = "busy"; break;
    case CTL_D2_BAD_OTHER:
    default: k = "other"; break;
    }
    char w[300], l[512];
    ctl_json_str_trunc(w, sizeof w, why ? why : "");
    int n = snprintf(l, sizeof l, "{\"type\":\"bad_config\",\"kind\":\"%s\",\"why\":%s}\n", k, w);
    if (n > 0 && (size_t)n < sizeof l) { emit(l, (size_t)n); }
}

void ctl_emit_ready(const char *dev, int tcp_port) {
    char v[300], l[1024];
    ctl_json_str_trunc(v, sizeof v, dev);
    int n = snprintf(l, sizeof l, "{\"type\":\"ready\",\"dev\":%s,\"tcpPort\":%d}\n", v, tcp_port);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

static void emit_count(const char *type, int count) {
    char l[64];
    int n = snprintf(l, sizeof l, "{\"type\":\"%s\",\"count\":%d}\n", type, count);
    emit(l, (size_t)n);
}

void ctl_emit_map(int count) { emit_count("map", count); }

void ctl_emit_close(int count) { emit_count("close", count); }

void ctl_emit_miss(const char *fake) { emit1("miss", "fake", fake); }

void ctl_emit_bytes(uint32_t rx, uint32_t tx) {
    char l[96];
    int n = snprintf(l, sizeof l, "{\"type\":\"bytes\",\"rx\":%" PRIu32 ",\"tx\":%" PRIu32 "}\n", rx, tx);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_node_up(const char *node, int index) {
    char a[300], l[1024];
    ctl_json_str_trunc(a, sizeof a, node);
    int n = snprintf(l, sizeof l, "{\"type\":\"node_up\",\"node\":%s,\"index\":%d}\n", a, index);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_node_down(const char *node, int index, const char *why) {
    char a[300], b[300], l[1024];
    ctl_json_str_trunc(a, sizeof a, node);
    ctl_json_str_trunc(b, sizeof b, why);
    int n = snprintf(l, sizeof l, "{\"type\":\"node_down\",\"node\":%s,\"index\":%d,\"why\":%s}\n",
                     a, index, b);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_check(const char *node, int index, int ok, int hs, int ttfb, const char *why, const struct ck *ck) {
    char l[1024];
    int n = snprintf(l, sizeof l, "{\"type\":\"check\",\"node\":");
    if (n <= 0 || (size_t)n >= sizeof l) { return; }
    size_t o = (size_t)n;
    char tmp[300];
    size_t k = ctl_json_str_trunc(tmp, sizeof tmp, node);
    if (k == 0 || o + k + 1u > sizeof l) { return; }
    memcpy(l + o, tmp, k);
    o += k;
    l[o] = '\0';
    n = snprintf(l + o, sizeof l - o, ",\"index\":%d,\"ok\":%s,\"handshake_ms\":%d,\"first_byte_ms\":%d",
                 index, ok ? "true" : "false", hs, ttfb);
    if (n <= 0 || (size_t)n >= sizeof l - o) { return; }
    o += (size_t)n;
    if (!ok || (why && why[0])) {
        k = ctl_json_str_trunc(tmp, sizeof tmp, why ? why : "");
        if (k == 0 || o + 7u + k + 1u > sizeof l) { return; }
        memcpy(l + o, ",\"why\":", 7u);
        o += 7u;
        l[o] = '\0';
        memcpy(l + o, tmp, k);
        o += k;
        l[o] = '\0';
    }
    if (!ok) {
        n = snprintf(l + o, sizeof l - o, ",\"code\":\"%s\"", ck_name(ck ? (int)ck->code : 0));
        if (n <= 0 || (size_t)n >= sizeof l - o) { return; }
        o += (size_t)n;
        if (ck && ck->arg[0]) {
            k = ctl_json_str_trunc(tmp, 100u, ck->arg);
            if (k == 0 || o + 7u + k + 1u > sizeof l) { return; }
            memcpy(l + o, ",\"arg\":", 7u);
            o += 7u;
            l[o] = '\0';
            memcpy(l + o, tmp, k);
            o += k;
            l[o] = '\0';
        }
    }
    if (o + 2u + 1u > sizeof l) { return; }
    memcpy(l + o, "}\n", 2u);
    o += 2u;
    l[o] = '\0';
    emit(l, o);
}

void ctl_emit_svc(const char *url, int ok) {
    char l[1700];
    int pre = snprintf(l, sizeof l, "{\"type\":\"svc\",\"url\":");
    if (pre <= 0 || (size_t)pre >= sizeof l) { return; }
    const char *sfx = ok ? ",\"ok\":true}\n" : ",\"ok\":false}\n";
    size_t sl = strlen(sfx);
    size_t cap = sizeof l - (size_t)pre - sl;
    if (cap > 1600u) { cap = 1600u; }
    if (cap <= 2u) { return; }
    size_t k = ctl_json_str(l + (size_t)pre, cap, url);
    if (k == 0 || (size_t)pre + k + sl >= sizeof l) { return; }
    memcpy(l + (size_t)pre + k, sfx, sl);
    l[(size_t)pre + k + sl] = '\0';
    emit(l, (size_t)pre + k + sl);
}

void ctl_emit_active(const char *const *names, const int *index, const int *v6, size_t cnt) {
    char l[1024], v[300], ix[192];
    if (cnt > 8) cnt = 8;
    size_t xo = (size_t)snprintf(ix, sizeof ix, "],\"index\":[");
    for (size_t i = 0; i < cnt; i++)
        xo += (size_t)snprintf(ix + xo, sizeof ix - xo, "%s%d", i ? "," : "", index[i]);
    xo += (size_t)snprintf(ix + xo, sizeof ix - xo, "],\"v6\":[");
    for (size_t i = 0; i < cnt; i++)
        xo += (size_t)snprintf(ix + xo, sizeof ix - xo, "%s%s", i ? "," : "", v6[i] ? "true" : "false");
    xo += (size_t)snprintf(ix + xo, sizeof ix - xo, "]}\n");
    size_t o = (size_t)snprintf(l, sizeof l, "{\"type\":\"active\",\"nodes\":[");
    size_t room = sizeof l - o - xo - 1;
    size_t each = cnt ? room / cnt - 1 : 0;
    if (each > sizeof v) each = sizeof v;
    for (size_t i = 0; i < cnt; i++) {
        size_t k = ctl_json_str_trunc(v, each, names[i]);
        if (i) l[o++] = ',';
        memcpy(l + o, v, k);
        o += k;
    }
    memcpy(l + o, ix, xo);
    emit(l, o + xo);
}

static void emit_ack(const char *type, const struct ctln_ack *a) {
    char l[160];
    int n = snprintf(l, sizeof l, "{\"type\":\"%s\",\"lines\":%zu,\"count\":%zu,\"refused\":%zu,\"next\":%d}\n", type,
                     a->lines, a->count, a->refused, a->next);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_nodes(const struct ctln_ack *a) { emit_ack("nodes", a); }

void ctl_emit_refused(size_t line, const char *code, const char *why) {
    char c[64], w[300], l[1024];
    if (!ctl_json_str(c, sizeof c, code)) return;
    ctl_json_str_trunc(w, sizeof w, why);
    int n = snprintf(l, sizeof l, "{\"type\":\"refused\",\"line\":%zu,\"code\":%s,\"why\":%s}\n", line, c, w);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_inbound(unsigned port, const char *state, const char *why) {
    char a[300], b[300], l[1024];
    ctl_json_str_trunc(a, sizeof a, state);
    ctl_json_str_trunc(b, sizeof b, why);
    int n = snprintf(l, sizeof l, "{\"type\":\"inbound\",\"port\":%u,\"state\":%s,\"why\":%s}\n", port, a, b);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_ibytes(unsigned port, uint32_t rx, uint32_t tx) {
    char l[128];
    int n = snprintf(l, sizeof l, "{\"type\":\"ibytes\",\"port\":%u,\"rx\":%" PRIu32 ",\"tx\":%" PRIu32 "}\n",
                     port, rx, tx);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_inbounds(const struct ctln_ack *a) { emit_ack("inbounds", a); }

void ctl_emit_pins_full(void) {
    static const char l[] = "{\"type\":\"pins_full\"}\n";
    emit(l, sizeof l - 1);
}

void ctl_emit_no_node(int retry_s) {
    char l[64];
    int n = snprintf(l, sizeof l, "{\"type\":\"no_node\",\"retry\":%d}\n", retry_s);
    emit(l, (size_t)n);
}

void ctl_emit_dsy(const char *host, unsigned id, uint32_t wins, uint32_t losses, uint64_t at, bool quic, bool closed,
                  const char *via, bool learning, uint64_t retry_at, size_t keys) {
    char k[300], l[600], v[64] = "";
    if (!ctl_json_str(k, sizeof k, host)) return;
    bool fb = via && strcmp(via, "fallback") == 0;
    if (fb && learning)
        snprintf(v, sizeof v, ",\"via\":\"fallback\",\"learning\":true");
    else if (fb && retry_at)
        snprintf(v, sizeof v, ",\"via\":\"fallback\",\"retryAt\":%" PRIu64, retry_at);
    else if (via)
        snprintf(v, sizeof v, ",\"via\":\"%s\"", fb ? "fallback" : "desync");
    int n = snprintf(l, sizeof l,
                     "{\"type\":\"dsy\",\"key\":%s,\"id\":%u,\"wins\":%" PRIu32 ",\"losses\":%" PRIu32
                     ",\"at\":%" PRIu64 "%s%s%s,\"keys\":%zu}\n",
                     k, id, wins, losses, at, quic ? ",\"proto\":\"quic\"" : "",
                     quic && closed ? ",\"closed\":true" : "", v, keys);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_dsy_reset(size_t keys) {
    char l[64];
    int n = snprintf(l, sizeof l, "{\"type\":\"dsy\",\"reset\":true,\"keys\":%zu}\n", keys);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

static int json_id_bytes(char *out, size_t cap, const uint8_t *id, size_t len) {
    if (out == NULL || cap < 3u) return 0;
    if (id == NULL || len == 0u || len > 128u) return 0;
    char tmp[132];
    memcpy(tmp, id, len);
    tmp[len] = 0;
    if (strlen(tmp) != len) return 0; /* embedded NUL: never emit malformed ID */
    return (int)ctl_json_str_trunc(out, cap, tmp);
}

void ctl_emit_dsy_row(const struct ctl_dsy_row *r) {
    if (r == NULL || r->host == NULL || r->engine == NULL) return;
    bool d2 = strcmp(r->engine, "desync2") == 0;
    bool d1 = strcmp(r->engine, "desync1") == 0;
    if (!d1 && !d2) return;
    if (d2 && (r->has_legacy_slot || r->strategy_id == NULL || r->strategy_id_len == 0u))
        return; /* never fall back to id:0 for D2 */
    if (d1 && (!r->has_legacy_slot || r->legacy_slot < 0 || r->legacy_slot > 45)) return;
    char l[1024];
    char tmp[320];
    size_t o = 0;
    int n = snprintf(l, sizeof l, "{\"type\":\"dsy\",\"key\":");
    if (n <= 0 || (size_t)n >= sizeof l) return;
    o = (size_t)n;
    size_t k = ctl_json_str_trunc(tmp, sizeof tmp, r->host);
    if (k == 0 || o + k + 1u >= sizeof l) return;
    memcpy(l + o, tmp, k);
    o += k;
    l[o] = '\0';
    if (d1) {
        n = snprintf(l + o, sizeof l - o, ",\"id\":%d,\"legacySlot\":%d", r->legacy_slot, r->legacy_slot);
        if (n <= 0 || (size_t)n >= sizeof l - o) return;
        o += (size_t)n;
        n = snprintf(l + o, sizeof l - o, ",\"engine\":\"desync1\",\"strategyId\":");
    } else {
        n = snprintf(l + o, sizeof l - o, ",\"engine\":\"desync2\",\"strategyId\":");
    }
    if (n <= 0 || (size_t)n >= sizeof l - o) return;
    o += (size_t)n;
    k = (size_t)json_id_bytes(tmp, sizeof tmp, r->strategy_id, r->strategy_id_len);
    if (k == 0 || o + k + 1u >= sizeof l) return;
    memcpy(l + o, tmp, k);
    o += k;
    l[o] = '\0';
    n = snprintf(l + o, sizeof l - o, ",\"strategyName\":");
    if (n <= 0 || (size_t)n >= sizeof l - o) return;
    o += (size_t)n;
    size_t rem = sizeof l - o;
    if (rem <= 210u) return; /* leave room for numeric/via/closed/keys suffix */
    size_t name_cap = rem - 210u;
    if (name_cap > sizeof tmp) name_cap = sizeof tmp;
    k = ctl_json_str_trunc(tmp, name_cap, r->strategy_name != NULL ? r->strategy_name : "");
    if (k == 0 || o + k + 1u >= sizeof l) return;
    memcpy(l + o, tmp, k);
    o += k;
    l[o] = '\0';
    n = snprintf(l + o, sizeof l - o,
                 ",\"wins\":%" PRIu32 ",\"losses\":%" PRIu32 ",\"at\":%" PRIu64
                 ",\"proto\":\"%s\",\"closed\":%s",
                 r->wins, r->losses, r->at, d2 ? "tcp" : (r->quic ? "quic" : "tcp"),
                 r->closed ? "true" : "false");
    if (n <= 0 || (size_t)n >= sizeof l - o) return;
    o += (size_t)n;
    l[o] = '\0';
    bool fb = r->via && strcmp(r->via, "fallback") == 0;
    if (fb && r->learning) {
        n = snprintf(l + o, sizeof l - o, ",\"via\":\"fallback\",\"learning\":true");
    } else if (fb && r->retry_at) {
        n = snprintf(l + o, sizeof l - o, ",\"via\":\"fallback\",\"retryAt\":%" PRIu64, r->retry_at);
    } else if (r->via) {
        n = snprintf(l + o, sizeof l - o, ",\"via\":\"%s\"", fb ? "fallback" : "desync");
    } else {
        n = 0;
    }
    if (n < 0 || (size_t)n >= sizeof l - o) return;
    o += (size_t)n;
    l[o] = '\0';
    n = snprintf(l + o, sizeof l - o, ",\"keys\":%zu}\n", r->keys);
    if (n <= 0 || (size_t)n >= sizeof l - o) return;
    o += (size_t)n;
    emit(l, o);
}

void ctl_emit_policy(const char *state, const char *path, uint64_t durable_gen,
                     const char *last_save_error) {
    const char *st = "active";
    if (state != NULL && strcmp(state, "error") == 0) st = "error";
    else if (state != NULL && strcmp(state, "manual") == 0) st = "manual";
    else if (state != NULL && strcmp(state, "active") == 0) st = "active";
    char l[1024], p[300], e[300];
    if (ctl_json_str_trunc(p, sizeof p, path != NULL ? path : "") == 0) return;
    if (ctl_json_str_trunc(e, sizeof e, last_save_error != NULL ? last_save_error : "") == 0) return;
    int n = snprintf(l, sizeof l,
                     "{\"type\":\"policy\",\"state\":\"%s\",\"path\":%s,\"durableGen\":%" PRIu64
                     ",\"lastSaveError\":%s}\n",
                     st, p, durable_gen, e);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_policy_op_clear(uint64_t seq, bool ok, const char *error, const char *error_kind) {
    const char *kind = "other";
    if (error_kind != NULL && strcmp(error_kind, "io_failed") == 0) kind = "io_failed";
    else if (error_kind != NULL && strcmp(error_kind, "durability_unknown") == 0)
        kind = "durability_unknown";
    char l[1024], e[600];
    if (ctl_json_str_trunc(e, sizeof e, error != NULL ? error : "") == 0) return;
    int n = snprintf(l, sizeof l,
                     "{\"type\":\"policy_op\",\"op\":\"clear\",\"seq\":%" PRIu64
                     ",\"ok\":%s,\"error\":%s,\"errorKind\":\"%s\"}\n",
                     seq, ok ? "true" : "false", e, kind);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}
