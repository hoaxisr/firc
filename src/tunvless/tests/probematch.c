#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <time.h>

#include "../src/proto/transport/trdial.c"
#include "client.h"
#include "unit.h"

int run_quiet(const char *const argv[]) { (void)argv; return 0; }

enum act { A_END, A_CLOSE, A_WITH_DATA, A_DATA_LATER, A_HEAD_SPLIT, A_HOLD, A_204, A_200, A_204_SPLIT, A_TLS, A_V204, A_V200, A_VBAD, A_REJECT, A_MUTE, A_HELLO, A_SHUT, A_REFUSED, A_QUIET };

struct srv {
    pthread_t th;
    int fd;
    enum act act;
    unsigned char addr[16];
    size_t addr_n;
    int atyp;
    char domain[256];
    unsigned port;
    unsigned char pay[64];
    size_t pay_n;
};

static struct srv g_srv[4];
static const enum act *g_plan;
static int g_dials, g_attempts;
static long g_dial_ms[4];

static long mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static const unsigned char VUUID[16] = { 0x8f, 0x7d, 0x3b, 0x1a, 0x2c, 0x4e, 0x4f, 0x60,
                                         0x9a, 0x81, 0xb5, 0xd7, 0xe6, 0xc3, 0x01, 0x24 };

static void put(int fd, const void *b, size_t n) {
    ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
    (void)w;
}

static void *srv_run(void *arg) {
    struct srv *s = arg;
    unsigned char req[4096];
    size_t n = 0;
    struct timeval tv = { 0, 300000 };
    setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (n < sizeof(req)) {
        ssize_t r = read(s->fd, req + n, sizeof(req) - n);
        if (r <= 0) break;
        n += (size_t)r;
        if (memmem(req, n, "\r\n\r\n", 4)) break;
    }
    if (n > 18) {
        size_t off = 18 + req[17];
        if (n > off + 4) {
            s->atyp = req[off + 3];
            s->port = (unsigned)req[off + 1] << 8 | req[off + 2];
            size_t end = off + 4;
            if (s->atyp == 2 && n > off + 4) {
                size_t dl = req[off + 4];
                if (n >= off + 5 + dl) memcpy(s->domain, req + off + 5, dl);
                end = off + 5 + dl;
            } else {
                s->addr_n = s->atyp == 3 ? 16 : 4;
                if (n >= off + 4 + s->addr_n) memcpy(s->addr, req + off + 4, s->addr_n);
                end = off + 4 + s->addr_n;
            }
            if (n > end) {
                s->pay_n = n - end < sizeof s->pay ? n - end : sizeof s->pay;
                memcpy(s->pay, req + end, s->pay_n);
            }
        }
    }
    static const unsigned char head[2] = { 0, 0 };
    static const char data[] = "HTTP/1.1 301 Moved\r\n\r\n";
    switch (s->act) {
    case A_END: break;
    case A_CLOSE: put(s->fd, head, 2); break;
    case A_WITH_DATA: {
        unsigned char both[2 + sizeof(data) - 1];
        memcpy(both, head, 2);
        memcpy(both + 2, data, sizeof(data) - 1);
        put(s->fd, both, sizeof(both));
        break;
    }
    case A_DATA_LATER:
        put(s->fd, head, 2);
        usleep(300000);
        put(s->fd, data, sizeof(data) - 1);
        break;
    case A_HEAD_SPLIT:
        put(s->fd, head, 1);
        usleep(300000);
        put(s->fd, head + 1, 1);
        usleep(300000);
        put(s->fd, data, sizeof(data) - 1);
        break;
    case A_MUTE: {
        struct timeval none = { 0, 0 };
        setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none);
        unsigned char b;
        while (read(s->fd, &b, 1) > 0) {}
        break;
    }
    case A_HOLD: {
        put(s->fd, head, 2);
        struct timeval none = { 0, 0 };
        setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none);
        unsigned char b;
        while (read(s->fd, &b, 1) > 0) {}
        break;
    }
    case A_204:
    case A_200: {
        const char *a = s->act == A_204 ? "HTTP/1.1 204 No Content\r\n\r\n" : "HTTP/1.1 200 OK\r\n\r\n";
        unsigned char both[64];
        memcpy(both, head, 2);
        memcpy(both + 2, a, strlen(a));
        put(s->fd, both, 2 + strlen(a));
        break;
    }
    case A_204_SPLIT:
        put(s->fd, head, 2);
        put(s->fd, "HTTP/1.1 2", 10);
        usleep(300000);
        put(s->fd, "04 No Content\r\n\r\n", 18);
        break;
    case A_TLS: {
        static const unsigned char tls[] = { 0, 0, 0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00 };
        put(s->fd, tls, sizeof tls);
        break;
    }
    case A_VBAD: {
        unsigned char f[2 + 16 + 5] = { 0, 0 };
        memcpy(f + 2, VUUID, 16);
        f[18] = 9;
        put(s->fd, f, sizeof f);
        break;
    }
    case A_REJECT:
        put(s->fd, "HTTP/1.1 400 Bad\r\n\r\n", 20);
        break;
    case A_HELLO: {
        static const unsigned char hello[] = { 0, 0, 'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd', '!', '!' };
        put(s->fd, hello, sizeof hello);
        break;
    }
    case A_SHUT:
    case A_REFUSED:
        break;
    case A_QUIET: {
        struct timeval none = { 0, 0 };
        setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none);
        unsigned char b;
        while (read(s->fd, &b, 1) > 0) {}
        break;
    }
    case A_V204:
    case A_V200: {
        const char *a = s->act == A_V204 ? "HTTP/1.1 204 No Content\r\n\r\n" : "HTTP/1.1 200 OK\r\n\r\n";
        size_t an = strlen(a);
        unsigned char f[128];
        size_t k = 0;
        f[k++] = 0;
        f[k++] = 0;
        memcpy(f + k, VUUID, 16);
        k += 16;
        f[k++] = 1;
        f[k++] = 0;
        f[k++] = (unsigned char)an;
        f[k++] = 0;
        f[k++] = 3;
        memcpy(f + k, a, an);
        k += an;
        memset(f + k, 0xee, 3);
        k += 3;
        put(s->fd, f, 12);
        usleep(200000);
        put(s->fd, f + 12, 20);
        usleep(200000);
        put(s->fd, f + 32, k - 32);
        break;
    }
    }
    close(s->fd);
    return NULL;
}

static int g_quiet;

int __real_transport_open(struct transport *t, const struct tr_node *n, int timeout_s);
int __wrap_transport_open(struct transport *t, const struct tr_node *n, int timeout_s) {
    struct tr_node c = *n;
    c.security = "none";
    return __real_transport_open(t, &c, timeout_s);
}

int __real_transport_read(struct transport *t, unsigned char *d, size_t cap, size_t *got);
int __wrap_transport_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    if (g_quiet) {
        *got = 0;
        return 0;
    }
    return __real_transport_read(t, d, cap, got);
}

static int fake_dial(const char *host, uint16_t port, int timeout_s) {
    (void)host; (void)port;
    g_attempts++;
    if (g_dials >= 4 || g_plan[g_dials] == A_END) return TR_ECONNECT;
    if (g_plan[g_dials] == A_REFUSED) {
        memset(&g_srv[g_dials], 0, sizeof g_srv[0]);
        g_srv[g_dials++].act = A_REFUSED;
        return TR_ECONNREFUSED;
    }
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return TR_ESOCK;
    g_dial_ms[g_dials] = mono_ms();
    struct srv *s = &g_srv[g_dials++];
    memset(s, 0, sizeof(*s));
    s->fd = sv[1];
    s->act = g_plan[g_dials - 1];
    pthread_create(&s->th, NULL, srv_run, s);
    sock_ready(sv[0], timeout_s);
    return sv[0];
}

static void node_plain(struct vless_node *n) {
    memset(n, 0, sizeof(*n));
    snprintf(n->host, sizeof(n->host), "%s", "node.invalid");
    n->port = 443;
    snprintf(n->uuid, sizeof(n->uuid), "%s", "8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124");
    snprintf(n->type, sizeof(n->type), "%s", "tcp");
    snprintf(n->security, sizeof(n->security), "%s", "none");
}

static int run(int v6, const enum act *plan, int timeout_s, char *why, size_t why_n) {
    struct vless_node n;
    node_plain(&n);
    g_plan = plan;
    g_dials = 0;
    g_tcp_dial = fake_dial;
    why[0] = 0;
    int rc = v6 ? vless_probe6(&n, timeout_s, why, why_n) : vless_probe(&n, timeout_s, why, why_n);
    g_tcp_dial = NULL;
    for (int i = 0; i < g_dials; i++)
        if (g_srv[i].act != A_REFUSED) pthread_join(g_srv[i].th, NULL);
    return rc;
}

static void check_sub(const char *what, const char *want, const char *got);

static int run_url(const char *url, const char *flow, const enum act *plan, int timeout_s, char *why, size_t why_n) {
    struct vless_node n;
    node_plain(&n);
    if (flow) snprintf(n.flow, sizeof n.flow, "%s", flow);
    char e[128];
    probe_url_reset();
    if (url && probe_url_set(url, e, sizeof e) != 0) return -999;
    g_plan = plan;
    g_dials = 0;
    g_attempts = 0;
    g_tcp_dial = fake_dial;
    why[0] = 0;
    int rc = vless_probe(&n, timeout_s, why, why_n);
    g_tcp_dial = NULL;
    for (int i = 0; i < g_dials; i++)
        if (g_srv[i].act != A_REFUSED) pthread_join(g_srv[i].th, NULL);
    probe_url_reset();
    return rc;
}

static const char CHECK[] = "http://check.test:8080/gen_204";

static void url_cases(char *why, size_t wn) {
    static const unsigned char one[4] = { 1, 1, 1, 1 };
    {
        static const enum act p[] = { A_204, A_END };
        int rc = run_url(CHECK, NULL, p, 3, why, wn);
        check("url 204: passes", 0, rc);
        check("url 204: one dial", 1, g_dials);
        check("url 204: the target is a domain", 2, g_srv[0].atyp);
        check_str("url 204: the domain", "check.test", g_srv[0].domain);
        check("url 204: the port", 8080, (long)g_srv[0].port);
        static const char get[] = "GET /gen_204 HTTP/1.1\r\nHost: check.test:8080\r\n";
        check_mem("url 204: the request asks the path", get, g_srv[0].pay, sizeof get - 1);
    }
    {
        static const enum act p[] = { A_204_SPLIT, A_END };
        check("url 204 split after the status digits: passes", 0, run_url(CHECK, NULL, p, 3, why, wn));
    }
    {
        static const enum act p[] = { A_200, A_WITH_DATA, A_END };
        int rc = run_url(CHECK, NULL, p, 3, why, wn);
        check("url 200, 1.1.1.1 answers: passes", 0, rc);
        check("url 200, 1.1.1.1 answers: two dials", 2, g_dials);
        check("url 200, 1.1.1.1 answers: the second is a literal", 1, g_srv[1].atyp);
        check_mem("url 200, 1.1.1.1 answers: 1.1.1.1", one, g_srv[1].addr, 4);
        check("url 200, 1.1.1.1 answers: port 80", 80, (long)g_srv[1].port);
        check_sub("url 200, 1.1.1.1 answers: the reason",
                  "http://check.test:8080/gen_204 failed (the check URL answered 200, not 204), 1.1.1.1 answered", why);
        check("url 200, 1.1.1.1 answers: seen as a fallback", 1, probe_fell_back());
    }
    {
        static const enum act p[] = { A_204, A_END };
        check("url 204 after a fallback: passes", 0, run_url(CHECK, NULL, p, 3, why, wn));
        check("url 204 after a fallback: not a fallback", 0, probe_fell_back());
    }
    {
        char lurl[300];
        snprintf(lurl, sizeof lurl, "http://check.test/%0238d", 0);
        check("long url: 256 characters", 256, (long)strlen(lurl));
        static const enum act p[] = { A_200, A_WITH_DATA, A_END };
        char w[256];
        check("long url 200, 1.1.1.1 answers: passes", 0, run_url(lurl, NULL, p, 3, w, sizeof w));
        check("long url 200, 1.1.1.1 answers: seen as a fallback", 1, probe_fell_back());
    }
    {
        static const enum act p[] = { A_200, A_CLOSE, A_END };
        int rc = run_url(CHECK, NULL, p, 3, why, wn);
        check("url 200, 1.1.1.1 sends only the VLESS response: passes as without a URL", 0, rc);
        check("url 200, 1.1.1.1 sends only the VLESS response: two dials", 2, g_dials);
        check("url 200, 1.1.1.1 sends only the VLESS response: a fallback", 1, probe_fell_back());
    }
    {
        static const enum act p[] = { A_200, A_END };
        int rc = run_url(CHECK, NULL, p, 3, why, wn);
        check("url 200, built-ins unreachable: fails", TR_EIO, rc);
        check_sub("url 200, built-ins unreachable: names the URL's answer", "answered 200, not 204 (built-in targets: ", why);
        check("url 200, built-ins unreachable: not a fallback pass", 0, probe_fell_back());
    }
    {
        static const enum act p[] = { A_HOLD, A_MUTE, A_MUTE, A_END };
        long a = mono_ms();
        int rc = run_url(CHECK, NULL, p, 2, why, wn);
        long ms = mono_ms() - a;
        check("url and built-ins silent: fails", 1, rc != 0);
        check("url and built-ins silent: all three asked", 3, g_dials);
        check("url and built-ins silent: within the timeout", 1, ms < 2600);
        long second = g_dial_ms[1] - g_dial_ms[0], third = g_dial_ms[2] - g_dial_ms[0];
        check("url and built-ins silent: the URL gets half", 1, second >= 900 && second < 1300);
        check("url and built-ins silent: the built-ins share the rest", 1, third >= 1350 && third < 1800);

    }
    {
        static const enum act p[] = { A_HOLD, A_WITH_DATA, A_END };
        int rc = run_url(CHECK, NULL, p, 1, why, wn);
        check("url silent, 1.1.1.1 answers: passes", 0, rc);
        check_sub("url silent, 1.1.1.1 answers: the reason", "failed (the target sent no data", why);
    }
    {
        static const enum act p[] = { A_END };
        int rc = run_url(CHECK, NULL, p, 1, why, wn);
        check("url, node unreachable: fails", 1, rc != 0);
        check("url, node unreachable: no built-in tried", 1, g_attempts);
    }
    {
        static const enum act p[] = { A_TLS, A_END };
        int rc = run_url("https://check.test/", NULL, p, 3, why, wn);
        check("https url, TLS answer: passes", 0, rc);
        check("https url: port 443", 443, (long)g_srv[0].port);
        check("https url: a TLS record goes out", 1, g_srv[0].pay_n >= 2 && g_srv[0].pay[0] == 0x16 && g_srv[0].pay[1] == 0x03);
    }
    {
        static const enum act p[] = { A_200, A_END };
        int rc = run_url("https://check.test/", NULL, p, 3, why, wn);
        check("https url, HTTP answer: fails", TR_EIO, rc);
        check_sub("https url, HTTP answer: the reason", "check.test did not answer TLS", why);
    }
    {
        static const enum act p[] = { A_204, A_END };
        check("literal url: passes", 0, run_url("http://192.0.2.7/204", NULL, p, 3, why, wn));
        static const unsigned char lit[4] = { 192, 0, 2, 7 };
        check("literal url: an IPv4 target", 1, g_srv[0].atyp);
        check_mem("literal url: the address", lit, g_srv[0].addr, 4);
    }
    {
        static const enum act p[] = { A_V204, A_END };
        int rc = run_url(CHECK, "xtls-rprx-vision", p, 3, why, wn);
        check("vision url 204 over three reads: passes", 0, rc);
    }
    {
        static const enum act p[] = { A_VBAD, A_END };
        int rc = run_url(CHECK, "xtls-rprx-vision", p, 3, why, wn);
        check("vision url, a bad frame: fails", TR_EIO, rc);
        check_sub("vision url, a bad frame: the reason", "invalid Vision frame", why);
    }
    {
        static const enum act p[] = { A_REJECT, A_WITH_DATA, A_END };
        int rc = run_url(CHECK, NULL, p, 3, why, wn);
        check("url, key rejected: fails as a rejection", VLESS_CONN_EREJECTED, rc);
        check("url, key rejected: no built-in tried", 1, g_dials);
    }
    {
        static const enum act p[] = { A_V200, A_END };
        int rc = run_url(CHECK, "xtls-rprx-vision", p, 3, why, wn);
        check("vision url 200: fails", TR_EIO, rc);
        check_sub("vision url 200: the unwrapped status", "answered 200, not 204", why);
    }
}

static int vless_op(const void *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb) {
    return vless_probe_timed(n, timeout_s, why, why_n, hs, ttfb);
}

static int run_ck(const char *url, const char *security, const char *uuid, const enum act *plan, int timeout_s,
                  char *why, size_t why_n, struct ck *k) {
    struct vless_node n;
    node_plain(&n);
    if (security) snprintf(n.security, sizeof n.security, "%s", security);
    if (uuid) snprintf(n.uuid, sizeof n.uuid, "%s", uuid);
    char e[128];
    probe_url_reset();
    if (url && probe_url_set(url, e, sizeof e) != 0) return -999;
    g_plan = plan;
    g_dials = 0;
    g_tcp_dial = fake_dial;
    why[0] = 0;
    int hs = -1, ttfb = -1;
    memset(k, 0x5a, sizeof *k);
    int rc = ck_probe(vless_op, &n, timeout_s, why, why_n, &hs, &ttfb, k);
    g_tcp_dial = NULL;
    for (int i = 0; i < g_dials; i++)
        if (g_srv[i].act != A_REFUSED) pthread_join(g_srv[i].th, NULL);
    probe_url_reset();
    g_quiet = 0;
    return rc;
}

static void ck_is(const char *what, const char *code, const char *arg, const struct ck *k) {
    char w[160];
    snprintf(w, sizeof w, "%s: code", what);
    check_str(w, code, ck_name(k->code));
    snprintf(w, sizeof w, "%s: arg", what);
    check_str(w, arg, k->arg);
}

static void code_cases(char *why, size_t wn) {
    struct ck k;
    {
        static const enum act p[] = { A_200, A_END };
        check("code url 200, built-ins unreachable: fails", 1, run_ck(CHECK, NULL, NULL, p, 3, why, wn, &k) != 0);
        ck_is("code url 200, built-ins unreachable", "check_url", "200", &k);
    }
    {
        static const enum act p[] = { A_HELLO, A_END };
        check("code url hello: fails", 1, run_ck(CHECK, NULL, NULL, p, 3, why, wn, &k) != 0);
        ck_is("code url hello", "check_url_not_http", "", &k);
    }
    {
        static const enum act p[] = { A_200, A_END };
        check("code https url, plain bytes: fails", 1, run_ck("https://check.test/", NULL, NULL, p, 3, why, wn, &k) != 0);
        ck_is("code https url, plain bytes", "check_url_no_tls", "", &k);
    }
    {
        static const enum act p[] = { A_CLOSE, A_END };
        check("code url, the target closes: fails", 1, run_ck(CHECK, NULL, NULL, p, 3, why, wn, &k) != 0);
        ck_is("code url, the target closes", "target_no_data", "", &k);
    }
    {
        static const enum act p[] = { A_REJECT, A_END };
        check("code cover site on reality: rejected", VLESS_CONN_EREJECTED, run_ck(NULL, "reality", NULL, p, 3, why, wn, &k));
        ck_is("code cover site on reality", "decoy", "", &k);
    }
    {
        static const enum act p[] = { A_REJECT, A_END };
        check("code cover site on tls: rejected", VLESS_CONN_EREJECTED, run_ck(NULL, "tls", NULL, p, 3, why, wn, &k));
        ck_is("code cover site on tls", "other", "", &k);
    }
    {
        static const enum act p[] = { A_REFUSED, A_END };
        check("code refused: fails", TR_ECONNREFUSED, run_ck(NULL, NULL, NULL, p, 3, why, wn, &k));
        ck_is("code refused", "tcp_refused", "", &k);
        check_str("code refused: why", "node refused the TCP connection (nothing listens on that port)", why);
    }
    {
        static const enum act p[] = { A_SHUT, A_SHUT, A_END };
        check("code closes with no bytes: fails", TR_ECLOSED, run_ck(NULL, NULL, NULL, p, 3, why, wn, &k));
        ck_is("code closes with no bytes", "closed", "", &k);
    }
    {
        static const enum act p[] = { A_QUIET, A_QUIET, A_END };
        g_quiet = 1;
        check("code silent link: fails", TR_EIO, run_ck(NULL, NULL, NULL, p, 1, why, wn, &k));
        ck_is("code silent link", "vless_no_data", "", &k);
    }
    {
        static const enum act p[] = { A_SHUT, A_END };
        check("code bad uuid: fails", VLESS_CONN_EBADUUID, run_ck(NULL, NULL, "8f7d3b1a-2c4e-4f60-9a81-b5d7e6c3012z", p, 3, why, wn, &k));
        ck_is("code bad uuid", "bad_link", "uuid", &k);
    }
    {
        static const enum act p[] = { A_200, A_MUTE, A_MUTE, A_END };
        check("code url 200, built-ins silent: fails", 1, run_ck(CHECK, NULL, NULL, p, 2, why, wn, &k) != 0);
        ck_is("code url 200, built-ins silent", "check_url", "200", &k);
    }
    {
        static const enum act p[] = { A_200, A_WITH_DATA, A_END };
        check("code url 200, a built-in answers: passes", 0, run_ck(CHECK, NULL, NULL, p, 3, why, wn, &k));
        ck_is("code url 200, a built-in answers", "other", "", &k);
    }
}

static const unsigned char CF6[16] = { 0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 };
static const unsigned char GG6[16] = { 0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88 };

static void check_sub(const char *what, const char *want, const char *got) {
    int ok = strstr(got, want) != NULL;
    printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
    if (ok) { unit_pass++; return; }
    unit_fail++;
    printf("     want substring: %s\n     got:            %s\n", want, got);
}

int main(void) {
    char why[256];

    {
        /* catches: the IPv6 check passing on the VLESS response header alone */
        static const enum act p[] = { A_CLOSE, A_CLOSE, A_END };
        int rc = run(1, p, 3, why, sizeof why);
        check("v6 header then close: fails", TR_EIO, rc);
        check("v6 header then close: the second target is tried", 2, g_dials);
        check_mem("v6 header then close: first target 2606:4700:4700::1111", CF6, g_srv[0].addr, 16);
        check_mem("v6 header then close: second target 2001:4860:4860::8888", GG6, g_srv[1].addr, 16);
        check_sub("v6 header then close: the reason names the target", "the target sent no data", why);
    }
    {
        /* catches: a silent first target ending the IPv6 check before the second */
        static const enum act p[] = { A_CLOSE, A_WITH_DATA, A_END };
        int rc = run(1, p, 3, why, sizeof why);
        check("v6 first silent, second answers: passes", 0, rc);
        check("v6 first silent, second answers: two dials", 2, g_dials);
    }
    {
        /* catches: data in the same read as the header not counted as the target's answer */
        static const enum act p[] = { A_WITH_DATA, A_END };
        int rc = run(1, p, 3, why, sizeof why);
        check("v6 header and data in one read: passes", 0, rc);
        check("v6 header and data in one read: one dial", 1, g_dials);
        check_mem("v6 header and data in one read: target 2606:4700:4700::1111", CF6, g_srv[0].addr, 16);
    }
    {
        /* catches: the probe giving up after the read that carried the header */
        static const enum act p[] = { A_DATA_LATER, A_END };
        int rc = run(1, p, 3, why, sizeof why);
        check("v6 header, data in the next read: passes", 0, rc);
        check("v6 header, data in the next read: one dial", 1, g_dials);
    }
    {
        /* catches: a response header split over two reads taken as too short */
        static const enum act p[] = { A_HEAD_SPLIT, A_END };
        int rc = run(1, p, 3, why, sizeof why);
        check("v6 header split over reads, then data: passes", 0, rc);
    }
    {
        /* catches: silence after the header until the timeout counted as a pass */
        static const enum act p[] = { A_HOLD, A_HOLD, A_END };
        int rc = run(1, p, 1, why, sizeof why);
        check("v6 header then silence: fails", TR_EIO, rc);
        check("v6 header then silence: the second target is tried", 2, g_dials);
        check_sub("v6 header then silence: the reason names the target", "the target sent no data", why);
    }
    {
        /* catches: the IPv4 node check requiring the target's data */
        static const enum act p[] = { A_CLOSE, A_END };
        int rc = run(0, p, 3, why, sizeof why);
        check("v4 header then close: passes", 0, rc);
        check("v4 header then close: one dial", 1, g_dials);
        static const unsigned char one[4] = { 1, 1, 1, 1 };
        check_mem("v4 header then close: target 1.1.1.1", one, g_srv[0].addr, 4);
    }
    {
        /* catches: the IPv4 node check taking a header split over two reads as too short */
        static const enum act p[] = { A_HEAD_SPLIT, A_END };
        int rc = run(0, p, 3, why, sizeof why);
        check("v4 header split over reads: passes", 0, rc);
    }

    url_cases(why, sizeof why);
    code_cases(why, sizeof why);

    return unit_done("probematch");
}
