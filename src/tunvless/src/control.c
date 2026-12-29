#include "control.h"
#include "dialer.h"
#include "ckcode.h"
#include "dsymem.h"
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>


#define ROW_BACKLOG 8192
#define ROW_STEP_MS 2
#define ROW_WAIT_MS 3000

static int g_on;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

void ctl_init(int enabled) { g_on = enabled; }

void ctl_close_inherited_fds(void) {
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
            if (fd > 2 && fd != self) fds[n++] = fd;
        }
        closedir(d);
        for (size_t i = 0; i < n; i++) close(fds[i]);
        if (n < BATCH) return;
    }
    long max = sysconf(_SC_OPEN_MAX);
    if (max < 0 || max > 65536) max = 65536;
    for (int fd = 3; fd < max; fd++) close(fd);
}

static size_t utf8_len(const unsigned char *s) {
    unsigned c = s[0];
    if (c < 0xc2 || c > 0xf4) return 0;
    size_t n = c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
    for (size_t i = 1; i < n; i++)
        if ((s[i] & 0xc0) != 0x80) return 0;
    if ((c == 0xe0 && s[1] < 0xa0) || (c == 0xed && s[1] > 0x9f) || (c == 0xf0 && s[1] < 0x90) ||
        (c == 0xf4 && s[1] > 0x8f))
        return 0;
    return n;
}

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
        else if (c < 0x80) { tmp[0] = (char)c; k = 1; }
        else if ((k = utf8_len((const unsigned char *)s))) { memcpy(tmp, s, k); s += k - 1; }
        else { memcpy(tmp, "\xef\xbf\xbd", 3); k = 3; }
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
        if (w < 0 && errno == EINTR) continue;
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

void ctl_emit_ready(const char *dev, const char *version, int tcp_port, int tcp_port6) {
    char v[300], l[1024];
    char ver[300];
    ctl_json_str_trunc(v, sizeof v, dev);
    ctl_json_str_trunc(ver, sizeof ver, version);
    int n = snprintf(l, sizeof l, "{\"type\":\"ready\",\"proto\":1,\"version\":%s,\"dev\":%s,\"tcpPort\":%d,\"tcpPort6\":%d}\n",
                     ver, v, tcp_port, tcp_port6);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

static void emit_count(const char *type, int count) {
    char l[64];
    int n = snprintf(l, sizeof l, "{\"type\":\"%s\",\"count\":%d}\n", type, count);
    emit(l, (size_t)n);
}

void ctl_emit_map(int count) { emit_count("map", count); }

void ctl_emit_close(int count) { emit_count("close", count); }

void ctl_emit_pins(int count) { emit_count("pins", count); }

void ctl_emit_pinlost(const char *id, const char *proto) {
    char v[300], l[1024];
    ctl_json_str_trunc(v, sizeof v, id);
    int n = snprintf(l, sizeof l, "{\"type\":\"pinlost\",\"id\":%s,\"proto\":\"%s\"}\n", v, proto);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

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

static void put_ck(char *k, size_t cap, const struct ck *ck) {
    char c[100];
    int o = snprintf(k, cap, ",\"code\":\"%s\"", ck_name(ck ? (int)ck->code : 0));
    if (ck && ck->arg[0] && ctl_json_str_trunc(c, sizeof c, ck->arg))
        snprintf(k + o, cap - (size_t)o, ",\"arg\":%s", c);
}

void ctl_emit_node_down(const char *node, int index, const char *why, const struct ck *ck) {
    char a[300], b[300], k[140] = "", l[1024];
    ctl_json_str_trunc(a, sizeof a, node);
    ctl_json_str_trunc(b, sizeof b, why);
    if (ck) put_ck(k, sizeof k, ck);
    int n = snprintf(l, sizeof l, "{\"type\":\"node_down\",\"node\":%s,\"index\":%d,\"why\":%s%s}\n",
                     a, index, b, k);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_check(const char *node, int index, int ok, int hs, int ttfb, const char *why, const struct ck *ck) {
    ctl_emit_check_as(node, index, ok, hs, ttfb, why, ck, 0);
}

void ctl_emit_check_as(const char *node, int index, int ok, int hs, int ttfb, const char *why, const struct ck *ck,
                       int hand) {
    char a[300], b[300], w[310] = "", k[140] = "", l[1024];
    ctl_json_str_trunc(a, sizeof a, node);
    if (!ok || (why && why[0])) {
        ctl_json_str_trunc(b, sizeof b, why ? why : "");
        snprintf(w, sizeof w, ",\"why\":%s", b);
    }
    if (!ok) put_ck(k, sizeof k, ck);
    int n = snprintf(l, sizeof l,
                     "{\"type\":\"check\",\"node\":%s,\"index\":%d,\"ok\":%s,\"handshake_ms\":%d,"
                     "\"first_byte_ms\":%d%s%s%s}\n",
                     a, index, ok ? "true" : "false", hs, ttfb, w, k, hand ? ",\"hand\":true" : "");
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_svc(const char *url, int ok) {
    char a[1600], l[1700];
    if (!ctl_json_str(a, sizeof a, url)) return;
    int n = snprintf(l, sizeof l, "{\"type\":\"svc\",\"url\":%s,\"ok\":%s}\n", a, ok ? "true" : "false");
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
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

static bool dsy_body(char *out, size_t cap, const char *host, const char *id, uint32_t wins, uint32_t losses,
                     uint64_t at, uint64_t seen, bool quic, bool closed, const char *via, bool learning,
                     uint64_t retry_at) {
    char k[300], v[64] = "";
    if (!ctl_json_str(k, sizeof k, host)) return false;
    bool fb = via && strcmp(via, "fallback") == 0;
    if (fb && learning)
        snprintf(v, sizeof v, ",\"via\":\"fallback\",\"learning\":true");
    else if (fb && retry_at)
        snprintf(v, sizeof v, ",\"via\":\"fallback\",\"retryAt\":%" PRIu64, retry_at);
    else if (via)
        snprintf(v, sizeof v, ",\"via\":\"%s\"", fb ? "fallback" : "desync");
    int n = snprintf(out, cap,
                     "\"key\":%s,\"id\":\"%s\",\"wins\":%" PRIu32 ",\"losses\":%" PRIu32 ",\"at\":%" PRIu64
                     ",\"seen\":%" PRIu64 "%s%s%s",
                     k, id, wins, losses, at, seen, quic ? ",\"proto\":\"quic\"" : "",
                     quic && closed ? ",\"closed\":true" : "", v);
    return n > 0 && (size_t)n < cap;
}

void ctl_emit_dsy(const char *host, const char *id, uint32_t wins, uint32_t losses, uint64_t at, uint64_t seen,
                  bool quic, bool closed, const char *via, bool learning, uint64_t retry_at, size_t keys) {
    char b[560], l[620];
    if (!dsy_body(b, sizeof b, host, id, wins, losses, at, seen, quic, closed, via, learning, retry_at)) return;
    int n = snprintf(l, sizeof l, "{\"type\":\"dsy\",%s,\"keys\":%zu}\n", b, keys);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

static bool out_has_room(void) {
    int held = 0;
    for (int i = 0; i < ROW_WAIT_MS / ROW_STEP_MS; i++) {
        if (ioctl(1, FIONREAD, &held) != 0 || held < ROW_BACKLOG) return true;
        nanosleep(&(struct timespec){ .tv_nsec = ROW_STEP_MS * 1000000L }, NULL);
    }
    return false;
}

bool ctl_emit_dsyrow(uint32_t req, const char *host, const char *id, uint32_t wins, uint32_t losses, uint64_t at,
                     uint64_t seen, bool quic, bool closed, const char *via, bool learning, uint64_t retry_at) {
    char b[560], l[620];
    if (!dsy_body(b, sizeof b, host, id, wins, losses, at, seen, quic, closed, via, learning, retry_at)) return true;
    int n = snprintf(l, sizeof l, "{\"type\":\"dsyrow\",\"req\":%" PRIu32 ",%s}\n", req, b);
    if (!out_has_room()) return false;
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
    return true;
}

bool ctl_emit_flow(uint32_t req, int udp, const char *src, unsigned sport, const char *dst, unsigned dport,
                   const struct dial_play *p) {
    char what[64] = "", l[256];
    if (p->index >= 0) snprintf(what, sizeof what, "node %d", p->index);
    else if (p->fallback) snprintf(what, sizeof what, "fallback");
    else if (p->id[0] && !memchr(p->id, ' ', strnlen(p->id, sizeof p->id))) snprintf(what, sizeof what, "strategy %.48s", p->id);
    else return true;
    int n = snprintf(l, sizeof l, "flow %" PRIu32 " %s %s %u %s %u %s\n", req, udp ? "udp" : "tcp", src, sport, dst, dport,
                     what);
    if (!out_has_room()) return false;
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
    return true;
}

void ctl_emit_flowend(uint32_t req, size_t count) {
    char l[80];
    int n = snprintf(l, sizeof l, "{\"type\":\"flowend\",\"req\":%" PRIu32 ",\"count\":%zu}\n", req, count);
    emit(l, (size_t)n);
}

void ctl_emit_dsyend(uint32_t req, size_t count) {
    char l[80];
    int n = snprintf(l, sizeof l, "{\"type\":\"dsyend\",\"req\":%" PRIu32 ",\"count\":%zu}\n", req, count);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_dsy_gone(const char *host, bool quic, size_t keys) {
    char k[300], l[400];
    if (!ctl_json_str(k, sizeof k, host)) return;
    int n = snprintf(l, sizeof l, "{\"type\":\"dsy\",\"gone\":true,\"key\":%s%s,\"keys\":%zu}\n", k,
                     quic ? ",\"proto\":\"quic\"" : "", keys);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_dsy_reset(size_t keys) {
    char l[64];
    int n = snprintf(l, sizeof l, "{\"type\":\"dsy\",\"reset\":true,\"keys\":%zu}\n", keys);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_dsyown(const char *id, const struct dsy_own *o, char last[CTL_DSYOWN_LINE]) {
    char l[CTL_DSYOWN_LINE];
    size_t max = sizeof l - 2;
    int n = snprintf(l, sizeof l, "{\"type\":\"dsyown\",\"id\":\"%s\",\"tried\":%" PRIu32 ",\"won\":%" PRIu32 ",\"names\":[", id,
                     o->tried, o->won);
    if (n < 0 || (size_t)n + 2 > max) return;
    size_t at = (size_t)n;
    for (int i = 0; i < o->nnames; i++) {
        const char *sep = l[at - 1] == '[' ? "" : ",";
        if (at + strlen(sep) + strlen(o->names[i]) + 4 > max) continue;
        at += (size_t)sprintf(l + at, "%s\"%s\"", sep, o->names[i]);
    }
    memcpy(l + at, "]}\n", 4);
    if (strcmp(l, last) == 0) return;
    memcpy(last, l, at + 4);
    emit(l, at + 3);
}

void ctl_emit_bw(int running, const char *mode, uint64_t spent) {
    char m[64], l[160];
    ctl_json_str_trunc(m, sizeof m, mode ? mode : "");
    int n = snprintf(l, sizeof l, "{\"type\":\"bw\",\"running\":%s,\"mode\":%s,\"spent\":%" PRIu64 "}\n",
                     running ? "true" : "false", m, spent);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}

void ctl_emit_bw_node(int index, const char *node, double mbps, uint64_t bytes, int admitted, const char *why,
                      const struct ck *ck, uint64_t age_s) {
    char a[300], b[300], k[140] = "", l[1024];
    ctl_json_str_trunc(a, sizeof a, node ? node : "");
    ctl_json_str_trunc(b, sizeof b, why ? why : "");
    if (why && why[0]) put_ck(k, sizeof k, ck);
    double safe = __builtin_isfinite(mbps) ? mbps : 0.0;
    int n = snprintf(l, sizeof l,
                     "{\"type\":\"bw_node\",\"index\":%d,\"node\":%s,\"mbps\":%.1f,"
                     "\"bytes\":%" PRIu64 ",\"admitted\":%s,\"why\":%s%s,\"age\":%" PRIu64 "}\n",
                     index, a, safe, bytes, admitted ? "true" : "false", b, k, age_s);
    if (n > 0 && (size_t)n < sizeof l) emit(l, (size_t)n);
}
