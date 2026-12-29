#define _GNU_SOURCE
#include "ctlinb.h"
#include "control.h"
#include "ctlnodes.h"
#include "nodes.h"
#include "vless.h"
#include "vlink.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#define LOG_W "tunvless[warn]: "
#define IB_LINES 4096

static struct {
    pthread_mutex_t mu;
    struct ib_cfg set[IB_MAX];
    size_t n;
    unsigned gen;
    int wake;
} g = { .mu = PTHREAD_MUTEX_INITIALIZER, .wake = -1 };

int ctlinb_init(void) {
    pthread_mutex_lock(&g.mu);
    if (g.wake < 0) g.wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int fd = g.wake;
    pthread_mutex_unlock(&g.mu);
    return fd < 0 ? -1 : 0;
}

int ctlinb_wake_fd(void) {
    pthread_mutex_lock(&g.mu);
    int fd = g.wake;
    pthread_mutex_unlock(&g.mu);
    return fd;
}

size_t ctlinb_take(struct ib_cfg *out, size_t cap, unsigned *gen) {
    pthread_mutex_lock(&g.mu);
    size_t n = g.n < cap ? g.n : cap;
    memcpy(out, g.set, n * sizeof(*out));
    if (gen) *gen = g.gen;
    pthread_mutex_unlock(&g.mu);
    return n;
}

static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode(const char *s, size_t n, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        int c = (unsigned char)s[i];
        if (c == '%') {
            int hi = i + 1 < n ? hexv(s[i + 1]) : -1, lo = i + 2 < n ? hexv(s[i + 2]) : -1;
            if (hi < 0 || lo < 0) return -1;
            c = hi * 16 + lo;
            i += 2;
        }
        if (c == 0 || o + 1 >= 256) return -1;
        out[o++] = (char)c;
    }
    out[o] = 0;
    return 0;
}

static int field(const char *s, size_t n, char *out) {
    if (n == 1 && s[0] == '-') {
        out[0] = 0;
        return 0;
    }
    return decode(s, n, out);
}

static int endpoint(const char *s, size_t n, struct ib_cfg *c) {
    const char *colon = memchr(s, ':', n);
    char a[16];
    struct in_addr x;
    if (!colon || (size_t)(colon - s) >= sizeof a || colon - s == 0) return -1;
    memcpy(a, s, (size_t)(colon - s));
    a[colon - s] = 0;
    if (inet_pton(AF_INET, a, &x) != 1 || !x.s_addr) return -1;
    const char *p = colon + 1;
    size_t k = n - (size_t)(p - s);
    if (k < 1 || k > 5 || strspn(p, "0123456789") < k) return -1;
    long port = strtol(p, NULL, 10);
    if (port < 1 || port > 65535) return -1;
    c->addr = x.s_addr;
    c->port = (uint16_t)port;
    return 0;
}

static int malformed(struct ctln_ref *r) {
    r->code = "malformed";
    snprintf(r->why, sizeof r->why, "malformed line");
    return -1;
}

static int parse_line(char *l, struct ib_cfg *c, struct ctln_ref *r) {
    char *f[4];
    size_t len[4];
    char *p = l;
    for (int i = 0; i < 3; i++) {
        char *sp = strchr(p, ' ');
        if (!sp) return malformed(r);
        f[i] = p;
        len[i] = (size_t)(sp - p);
        p = sp + 1;
    }
    f[3] = p;
    len[3] = strlen(p);
    memset(c, 0, sizeof(*c));
    if (endpoint(f[0], len[0], c) != 0) return malformed(r);
    if (field(f[1], len[1], c->user) != 0 || field(f[2], len[2], c->pass) != 0) return malformed(r);
    if (!c->user[0] != !c->pass[0]) return malformed(r);
    if (len[3] == 1 && f[3][0] == '-') {
        c->node = -1;
        return 0;
    }
    if (len[3] == 1 && f[3][0] == '*') {
        c->node = IB_NODE_POOL;
        return 0;
    }
    int i = ctln_take(f[3], 1, 0, r);
    if (i < 0) return -1;
    c->node = i;
    return 0;
}

int ctlinb_read_cmd(FILE *in, char **line, size_t *cap) {
    struct ib_cfg buf[IB_MAX];
    struct ctln_hosts hs = { 0 };
    size_t n = 0, lineno = 0, refused = 0;
    int ended = 0;
    ssize_t len;
    while ((len = getline(line, cap, in)) > 0) {
        while (len > 0 && ((*line)[len - 1] == '\n' || (*line)[len - 1] == '\r')) (*line)[--len] = 0;
        if (len == 0) { ended = 1; break; }
        struct ctln_ref r;
        if (++lineno > IB_LINES) {
            r.code = "too_long";
            snprintf(r.why, sizeof r.why, "past %d inbound lines", IB_LINES);
        } else if (n == IB_MAX) {
            r.code = "limit";
            snprintf(r.why, sizeof r.why, "more than %d inbounds", IB_MAX);
        } else if (parse_line(*line, &buf[n], &r) == 0) {
            if (buf[n].node >= 0) vless_node_hosts(node_at(buf[n].node), ctln_want_pin, &hs);
            n++;
            continue;
        }
        if (refused++ < CTLN_REFUSED_MAX) ctl_emit_refused(lineno, r.code, r.why);
    }
    if (!ended) {
        fprintf(stderr, LOG_W "stdin closed in the middle of an inbounds command — it is dropped\n");
        for (size_t k = 0; k < hs.n; k++) free(hs.h[k]);
        free(hs.h);
        return -1;
    }
    ctl_emit_inbounds(&(struct ctln_ack){ lineno, n, refused, nodes_count() });
    pthread_mutex_lock(&g.mu);
    memcpy(g.set, buf, n * sizeof(buf[0]));
    g.n = n;
    g.gen++;
    if (g.wake >= 0) {
        uint64_t one = 1;
        ssize_t w = write(g.wake, &one, sizeof one);
        (void)w;
    }
    pthread_mutex_unlock(&g.mu);
    if (hs.n) ctln_pin_extra(hs.h, hs.n);
    free(hs.h);
    return (int)n;
}
