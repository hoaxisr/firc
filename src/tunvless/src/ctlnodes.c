#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "ctlframe.h"
#include "ctlinb.h"
#include "ctlmap.h"
#include "ctlnodes.h"
#include "nodes.h"
#include "svcurl.h"
#include "transport.h"
#include "vless.h"
#include "vlink.h"

#define LOG_W "tunvless[warn]: "

static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    struct ctln_hooks h;
    unsigned posted, taken;
    int *idx;
    size_t n;
    int told_full;
    int hand, head;
    unsigned done;
    int *last;
    size_t last_n;
    char **xh;
    size_t xn;
} g_cn = { .mu = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER };

struct ctln_job { unsigned seq; const int *idx; size_t n; char *ok; int published; };

static const struct vless_node *vnode(int i) { return node_at(i); }

static void publish(struct ctln_job *j) {
    int *sel = malloc((j->n ? j->n : 1) * sizeof(*sel));
    if (!sel) return;
    size_t m = 0;
    for (size_t k = 0; k < j->n; k++)
        if (j->ok[k]) sel[m++] = j->idx[k];
    pthread_mutex_lock(&g_cn.mu);
    if (g_cn.posted == j->seq) {
        g_cn.h.select(sel, m);
        j->published = 1;
    }
    pthread_mutex_unlock(&g_cn.mu);
    free(sel);
}

static int superseded(void *ud) {
    const struct ctln_job *j = ud;
    pthread_mutex_lock(&g_cn.mu);
    int r = g_cn.posted != j->seq;
    pthread_mutex_unlock(&g_cn.mu);
    return r;
}

static void any_pinned(void *ud, const char *host, uint16_t port) {
    (void)port;
    *(int *)ud |= transport_pin_count(host) > 0;
}

static int node_pinned(const struct vless_node *n) {
    const struct vless_node *d = vless_dl(n);
    int any = 0;
    if (n->tt_addrs) vless_node_hosts(n, any_pinned, &any);
    else any = transport_pin_count(n->host) > 0;
    return any && (!d || transport_pin_count(d->host) > 0);
}

struct host_is { const char *host; int hit; };

static void host_is(void *ud, const char *host, uint16_t port) {
    (void)port;
    struct host_is *m = ud;
    m->hit |= !strcmp(m->host, host);
}

static void pinned(void *ud, const char *host, int ok) {
    struct ctln_job *j = ud;
    int more = 0, full = ok == TR_EPINFULL;
    for (size_t k = 0; k < j->n; k++) {
        const struct vless_node *n = vnode(j->idx[k]);
        struct host_is m = { host, 0 };
        vless_node_hosts(n, host_is, &m);
        if (!m.hit) continue;
        if (ok > 0) {
            if (node_pinned(n)) { j->ok[k] = 1; more = 1; }
        } else if (full) fprintf(stderr, LOG_W "node %s: the pin table is full — left out\n", n->name);
        else fprintf(stderr, LOG_W "node %s: %s does not resolve%s\n", n->name, host,
                     n->tt_addrs ? "" : " — left out of the candidates");
    }
    if (full) {
        pthread_mutex_lock(&g_cn.mu);
        int first = !g_cn.told_full;
        g_cn.told_full = 1;
        pthread_mutex_unlock(&g_cn.mu);
        if (first) {
            fprintf(stderr, LOG_W "pin table full: nodes with new names are left out until a restart\n");
            if (g_cn.h.pins_full) g_cn.h.pins_full();
        }
    }
    if (more) publish(j);
}

void ctln_want_pin(void *ud, const char *host, uint16_t port) {
    (void)port;
    struct ctln_hosts *s = ud;
    if (transport_pin_count(host) > 0) return;
    for (size_t i = 0; i < s->n; i++)
        if (!strcmp(s->h[i], host)) return;
    if (s->n == s->cap) {
        size_t cap = s->cap ? 2 * s->cap : 16;
        char **h = realloc(s->h, cap * sizeof *h);
        if (!h) return;
        s->h = h;
        s->cap = cap;
    }
    if ((s->h[s->n] = strdup(host))) s->n++;
}

static void apply(struct ctln_job *j) {
    struct ctln_hosts s = { 0 };
    for (size_t k = 0; k < j->n; k++) {
        const struct vless_node *n = vnode(j->idx[k]);
        if (node_pinned(n)) { j->ok[k] = 1; continue; }
        vless_node_hosts(n, ctln_want_pin, &s);
    }
    int any = 0;
    for (size_t k = 0; k < j->n; k++) any |= j->ok[k];
    if (any || !s.n) publish(j);
    if (s.n) transport_pin_hosts((const char *const *)s.h, s.n, g_cn.h.resolve_ms, pinned, superseded, j);
    if (!j->published) publish(j);
    for (size_t i = 0; i < s.n; i++) free(s.h[i]);
    free(s.h);
}

static void pinned_extra(void *ud, const char *host, int ok) {
    (void)ud;
    if (ok <= 0) fprintf(stderr, LOG_W "inbound node host %s: not pinned\n", host);
}

static void pin_extra(char **hosts, size_t n) {
    transport_pin_hosts((const char *const *)hosts, n, g_cn.h.resolve_ms, pinned_extra, NULL, NULL);
    for (size_t i = 0; i < n; i++) free(hosts[i]);
    free(hosts);
}

void ctln_pin_extra(char **hosts, size_t n) {
    char **mine = malloc(n * sizeof(*mine));
    if (!mine) {
        for (size_t i = 0; i < n; i++) free(hosts[i]);
        return;
    }
    memcpy(mine, hosts, n * sizeof(*mine));
    pthread_mutex_lock(&g_cn.mu);
    char **all = realloc(g_cn.xh, (g_cn.xn + n) * sizeof(*all));
    if (all) {
        memcpy(all + g_cn.xn, mine, n * sizeof(*all));
        g_cn.xh = all;
        g_cn.xn += n;
        pthread_cond_signal(&g_cn.cv);
    } else {
        for (size_t i = 0; i < n; i++) free(mine[i]);
    }
    pthread_mutex_unlock(&g_cn.mu);
    free(mine);
}

static void finish(const struct ctln_job *j) {
    int *ok = malloc((j->n ? j->n : 1) * sizeof(*ok));
    size_t m = 0;
    for (size_t k = 0; ok && j->ok && k < j->n; k++)
        if (j->ok[k]) ok[m++] = j->idx[k];
    pthread_mutex_lock(&g_cn.mu);
    g_cn.done = j->seq;
    free(g_cn.last);
    g_cn.last = ok;
    g_cn.last_n = m;
    int c = g_cn.posted == j->seq ? g_cn.hand - 1 : -1, in = 0;
    if (c >= 0) g_cn.hand = 0;
    for (size_t k = 0; k < m; k++) in |= ok[k] == c;
    pthread_mutex_unlock(&g_cn.mu);
    if (c >= 0 && (in || !ok)) g_cn.h.first(c);
    else if (c >= 0) g_cn.h.first_lost(c);
}

static void *resolver(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&g_cn.mu);
        while (g_cn.taken == g_cn.posted && !g_cn.xh) pthread_cond_wait(&g_cn.cv, &g_cn.mu);
        if (g_cn.xh) {
            char **xh = g_cn.xh;
            size_t xn = g_cn.xn;
            g_cn.xh = NULL;
            g_cn.xn = 0;
            pthread_mutex_unlock(&g_cn.mu);
            pin_extra(xh, xn);
            continue;
        }
        struct ctln_job j = { g_cn.posted, g_cn.idx, g_cn.n, NULL, 0 };
        g_cn.taken = g_cn.posted;
        g_cn.idx = NULL;
        g_cn.n = 0;
        pthread_mutex_unlock(&g_cn.mu);
        j.ok = calloc(j.n ? j.n : 1, 1);
        if (j.ok) apply(&j);
        finish(&j);
        free(j.ok);
        free((void *)j.idx);
    }
    return NULL;
}

int ctln_start(const struct ctln_hooks *h) {
    g_cn.h = *h;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    int err = pthread_create(&t, &a, resolver, NULL);
    pthread_attr_destroy(&a);
    return err;
}

static void post(int *idx, size_t n) {
    pthread_mutex_lock(&g_cn.mu);
    free(g_cn.idx);
    g_cn.idx = idx;
    g_cn.n = n;
    g_cn.posted++;
    pthread_cond_signal(&g_cn.cv);
    pthread_mutex_unlock(&g_cn.mu);
}

int ctln_take(const char *line, int keyed, int over, struct ctln_ref *r) {
    if (over) {
        r->code = "too_long";
        snprintf(r->why, sizeof r->why, "past the node list's %zu bytes", VLESS_CTL_NODES_MAX);
        return -1;
    }
    struct vless_node nd;
    memset(&nd, 0, sizeof(nd));
    int rc = vless_parse_url(line, &nd);
    if (rc < 0) {
        r->code = "parse";
        snprintf(r->why, sizeof r->why, "not a vless://, hysteria2:// or tt:// link");
        return -1;
    }
    if (rc > 0) {
        r->code = "unusable";
        snprintf(r->why, sizeof r->why, "%s", nd.skip_reason);
        return -1;
    }
    if (keyed) vless_name_cut(nd.name);
    int i = nodes_add(&nd, keyed ? line : NULL);
    if (i < 0) {
        r->code = "no_room";
        snprintf(r->why, sizeof r->why, "no room for another node");
    }
    return i;
}

static void refuse(size_t *refused, size_t lineno, const struct ctln_ref *r) {
    if ((*refused)++ < CTLN_REFUSED_MAX && g_cn.h.refused) g_cn.h.refused(lineno, r->code, r->why);
}

static int command(FILE *in, char **line, size_t *cap) {
    int *idx = NULL;
    size_t n = 0, icap = 0, total = 0, lineno = 0, refused = 0;
    int over = 0, ended = 0;
    ssize_t len;
    while ((len = getline(line, cap, in)) > 0) {
        total += (size_t)len;
        while (len > 0 && ((*line)[len - 1] == '\n' || (*line)[len - 1] == '\r')) (*line)[--len] = 0;
        if (len == 0) { ended = 1; break; }
        lineno++;
        if (total > VLESS_CTL_NODES_MAX) over = 1;
        struct ctln_ref r;
        if (!over && n == icap) {
            size_t nc = icap ? icap * 2 : 16;
            int *p = realloc(idx, nc * sizeof(*p));
            if (!p) {
                r.code = "no_room";
                snprintf(r.why, sizeof r.why, "no room for another node");
                refuse(&refused, lineno, &r);
                continue;
            }
            idx = p;
            icap = nc;
        }
        int i = ctln_take(*line, 1, over, &r);
        if (i < 0) {
            refuse(&refused, lineno, &r);
            continue;
        }
        int dup = 0;
        for (size_t k = 0; k < n && !dup; k++) dup = idx[k] == i;
        if (!dup) idx[n++] = i;
    }
    if (!ended) {
        fprintf(stderr, LOG_W "stdin closed in the middle of a nodes command — it is dropped\n");
        free(idx);
        return -1;
    }
    if (over)
        fprintf(stderr, LOG_W "nodes over %zu bytes — the lines after that are left out\n", VLESS_CTL_NODES_MAX);
    pthread_mutex_lock(&g_cn.mu);
    int moved = g_cn.head != (n ? idx[0] + 1 : 0);
    g_cn.head = n ? idx[0] + 1 : 0;
    if (g_cn.hand != g_cn.head) g_cn.hand = 0;
    pthread_mutex_unlock(&g_cn.mu);
    if (moved && g_cn.h.first) g_cn.h.first(-1);
    g_cn.h.ack(&(struct ctln_ack){ lineno, n, refused, nodes_count() });
    post(idx, n);
    return 0;
}

static int wake(FILE *in, char **line, size_t *cap) {
    int *idx = NULL;
    size_t n = 0, icap = 0, total = 0, lineno = 0;
    int over = 0;
    ssize_t len;
    while ((len = getline(line, cap, in)) > 0) {
        total += (size_t)len;
        while (len > 0 && ((*line)[len - 1] == '\n' || (*line)[len - 1] == '\r')) (*line)[--len] = 0;
        if (len == 0) {
            if (over)
                fprintf(stderr, LOG_W "wake over %zu bytes — the lines after that are left out\n",
                        VLESS_CTL_NODES_MAX);
            if (g_cn.h.wake) g_cn.h.wake(idx, n);
            free(idx);
            return 0;
        }
        lineno++;
        if (over || total > VLESS_CTL_NODES_MAX) { over = 1; continue; }
        int i = nodes_find(*line);
        if (i < 0) continue;
        if (n == icap) {
            size_t nc = icap ? icap * 2 : 16;
            int *p = realloc(idx, nc * sizeof(*p));
            if (!p) {
                fprintf(stderr, LOG_W "wake line %zu: no memory — left out\n", lineno);
                continue;
            }
            idx = p;
            icap = nc;
        }
        idx[n++] = i;
    }
    fprintf(stderr, LOG_W "stdin closed in the middle of a wake command — it is dropped\n");
    free(idx);
    return -1;
}

static int first_cmd(FILE *in, char **line, size_t *cap) {
    int i = -1;
    size_t lines = 0;
    ssize_t len;
    while ((len = getline(line, cap, in)) > 0) {
        while (len > 0 && ((*line)[len - 1] == '\n' || (*line)[len - 1] == '\r')) (*line)[--len] = 0;
        if (len == 0) {
            pthread_mutex_lock(&g_cn.mu);
            const char *bad = lines != 1 ? "not one link" : i < 0 ? "no such node" : i + 1 != g_cn.head ? "not first in the list" : NULL;
            int wait = !bad && g_cn.done != g_cn.posted, in = 0;
            if (wait) g_cn.hand = i + 1;
            for (size_t k = 0; !bad && !wait && k < g_cn.last_n; k++) in |= g_cn.last[k] == i;
            pthread_mutex_unlock(&g_cn.mu);
            if (bad) fprintf(stderr, LOG_W "first: %s — ignored\n", bad);
            else if (!wait && in) g_cn.h.first(i);
            else if (!wait) g_cn.h.first_lost(i);
            return 0;
        }
        if (++lines == 1) i = nodes_find(*line);
    }
    fprintf(stderr, LOG_W "stdin closed in the middle of a first command — it is dropped\n");
    return -1;
}

static int svc_interval(const char *s, int *out) {
    char *e;
    errno = 0;
    long v = strtol(s, &e, 10);
    if (errno || e == s || *e || v < 300 || v > 86400) return -1;
    *out = (int)v;
    return 0;
}

static int svc_block(FILE *in, char **line, size_t *cap, const char *head) {
    int interval = 0, bad = svc_interval(head, &interval);
    char *urls[SVC_MAX + 1];
    size_t n = 0, seen = 0;
    int ended = 0;
    ssize_t len;
    while ((len = getline(line, cap, in)) > 0) {
        while (len > 0 && ((*line)[len - 1] == '\n' || (*line)[len - 1] == '\r')) (*line)[--len] = 0;
        if (len == 0) { ended = 1; break; }
        seen++;
        if ((size_t)len > PROBE_URL_MAX) { bad = 1; continue; }
        if (n > SVC_MAX || bad) continue;
        char *c = strdup(*line);
        if (!c) { bad = 1; continue; }
        urls[n++] = c;
    }
    int rc = 0;
    if (!ended) {
        fprintf(stderr, LOG_W "stdin closed in the middle of a svc command — it is dropped\n");
        rc = -1;
    } else if (bad) {
        fprintf(stderr, LOG_W "svc block refused: the interval must be 300..86400 seconds, with %zu URL lines — old set kept\n", seen);
    } else if (g_cn.h.svc && g_cn.h.svc(interval, (const char *const *)urls, n) != 0) {
        fprintf(stderr, LOG_W "svc block refused (%zu URL lines) — old set kept\n", seen);
    }
    for (size_t i = 0; i < n; i++) free(urls[i]);
    return rc;
}

static int token_ok(const char *t) {
    size_t n = strlen(t);
    if (n == 0 || n > 15) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)t[i];
        if (c <= ' ' || c > '~' || c == '/') return 0;
    }
    return 1;
}

static int req_of(const char *s, uint32_t *req, const char **rest) {
    if (*s < '1' || *s > '9') return 0;
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || v > UINT32_MAX) return 0;
    *req = (uint32_t)v;
    *rest = end;
    return 1;
}

static int list_cmd(const char *line) {
    uint32_t req;
    const char *rest;
    if (!g_cn.h.list || strncmp(line, "list ", 5) || !req_of(line + 5, &req, &rest) || *rest) return 0;
    g_cn.h.list(req);
    return 1;
}

static int flows_cmd(const char *line) {
    uint32_t req;
    const char *rest;
    if (!g_cn.h.flows || strncmp(line, "flows ", 6) || !req_of(line + 6, &req, &rest) || *rest) return 0;
    g_cn.h.flows(req);
    return 1;
}

static int forget_cmd(const char *line) {
    uint32_t req;
    const char *rest;
    if (!g_cn.h.forget || strncmp(line, "forget ", 7) || !req_of(line + 7, &req, &rest)) return 0;
    int quic = !strncmp(rest, " quic ", 6);
    if (!quic && strncmp(rest, " tcp ", 5)) return 0;
    rest += quic ? 6 : 5;
    if (!*rest || strchr(rest, ' ')) return 0;
    g_cn.h.forget(req, quic, rest);
    return 1;
}

void ctln_read(FILE *in) {
    sl_set_interner(nodes_intern);
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    while ((len = getline(&line, &cap, in)) >= 0) {
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
        if (len == 0) continue;
        int r;
        if (!strcmp(line, "nodes")) {
            r = command(in, &line, &cap);
        } else if (!strcmp(line, "map") || !strcmp(line, "mapall")) {
            r = ctlmap_read_cmd(in, &line, &cap, line[3] == 'a');
            if (r >= 0 && g_cn.h.map_ack) g_cn.h.map_ack(r);
        } else if (g_cn.h.names_cmd && (!strcmp(line, "pins") || !strcmp(line, "pinall"))) {
            r = g_cn.h.names_cmd(in, &line, &cap, line[3] == 'a');
            if (r >= 0 && g_cn.h.names_ack) g_cn.h.names_ack(r);
        } else if (!g_cn.h.names_cmd && (!strcmp(line, "pins") || !strcmp(line, "pinall"))) {
            fprintf(stderr, LOG_W "stdin: unknown command — ignored\n");
            ctlframe_read(in, &line, &cap, "pins", NULL, NULL, NULL);
            continue;
        } else if (!strcmp(line, "inbounds")) {
            r = ctlinb_read_cmd(in, &line, &cap);
        } else if (!strcmp(line, "wake")) {
            r = wake(in, &line, &cap);
        } else if (g_cn.h.first && !strcmp(line, "first")) {
            r = first_cmd(in, &line, &cap);
        } else if (g_cn.h.svc && (!strcmp(line, "svc") || !strncmp(line, "svc ", 4))) {
            char head[16];
            snprintf(head, sizeof head, "%s", line[3] ? line + 4 : "");
            r = svc_block(in, &line, &cap, head);
        } else if (!strcmp(line, "close")) {
            r = ctlmap_read_close(in, &line, &cap);
        } else if (!strncmp(line, "epoch ", 6) && token_ok(line + 6)) {
            if (g_cn.h.epoch) g_cn.h.epoch(line + 6);
            continue;
        } else if (!strcmp(line, "clear")) {
            if (g_cn.h.clear) g_cn.h.clear();
            continue;
        } else if (!strcmp(line, "net")) {
            if (g_cn.h.net) g_cn.h.net();
            continue;
        } else if (!strcmp(line, "order")) {
            if (g_cn.h.order) g_cn.h.order();
            continue;
        } else if (!strcmp(line, "fallback up") || !strcmp(line, "fallback down")) {
            if (g_cn.h.fallback) g_cn.h.fallback(line[9] == 'u');
            continue;
        } else if (list_cmd(line) || forget_cmd(line) || flows_cmd(line)) {
            continue;
        } else {
            fprintf(stderr, LOG_W "stdin: unknown command — ignored\n");
            continue;
        }
        if (r < 0) break;
    }
    sl_set_interner(NULL);
    free(line);
}
