#ifndef FIRC_TEST_DNSPROXY_FIXTURE_H
#define FIRC_TEST_DNSPROXY_FIXTURE_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <unistd.h>

#include "firc/dnsproxy.h"
#include "firc/doh.h"
#include "firc/anscache.h"
#include "firc/events.h"
#include "firc/dnswire.h"
#include "firc/fakeip.h"
#include "firc/log.h"
#include "firc/logrep.h"
#include "firc/loop.h"
#include "firc/resolveroute.h"
#include "firc/dnspipeline.h"
#include "firc/dnsrewrite.h"
#include "firc/models.h"
#include "firc/rulesnap.h"

static bool bind_loopback(int fd, uint16_t port, uint16_t *got) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { return false; }
    if (got != NULL) {
        socklen_t l = sizeof(a);
        if (getsockname(fd, (struct sockaddr *)&a, &l) != 0) { return false; }
        *got = ntohs(a.sin_port);
    }
    return true;
}

static void ephemeral_range(unsigned *lo, unsigned *hi) {
    *lo = 32768, *hi = 60999;
    FILE *f = fopen("/proc/sys/net/ipv4/ip_local_port_range", "r");
    if (f != NULL) {
        if (fscanf(f, "%u %u", lo, hi) != 2) { *lo = 32768, *hi = 60999; }
        fclose(f);
    }
}

static bool port_free_both(uint16_t port) {
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    int t = socket(AF_INET, SOCK_STREAM, 0);
    bool ok = u >= 0 && t >= 0 && bind_loopback(u, port, NULL) && bind_loopback(t, port, NULL);
    if (u >= 0) { close(u); }
    if (t >= 0) { close(t); }
    return ok;
}

/* Ports outside the ephemeral range, from the top down, so no socket the test opens can be handed one before it is bound. */
static bool free_ports(uint16_t *a_out, uint16_t *b_out) {
    unsigned lo, hi;
    ephemeral_range(&lo, &hi);
    uint16_t *outs[2] = {a_out, b_out};
    int found = 0;
    for (unsigned cand = 65535; cand >= 1024 && found < 2; cand--) {
        if (cand >= lo && cand <= hi) { continue; }
        if (port_free_both((uint16_t)cand)) { *outs[found++] = (uint16_t)cand; }
    }
    return found == 2;
}

#define BIG_A_OVER_512 40
static unsigned g_big_a;
static unsigned g_big_aaaa;
static bool g_padded_opt;
#define STUB_BUF 2048

/* The query echoed back as an answer with one A record, 10.1.2.3, and no OPT record. */
static size_t build_answer(const uint8_t *q, size_t qlen, uint8_t *buf) {
    size_t qd_end = 12;
    while (q[qd_end] != 0) { qd_end += 1 + q[qd_end]; }
    qd_end += 1 + 4;
    memcpy(buf, q, qd_end);
    buf[2] = 0x81;
    buf[3] = 0x80;
    buf[10] = 0; buf[11] = 0;
    qlen = qd_end;
    if (g_big_a) {
        buf[6] = 0x00; buf[7] = (uint8_t)(g_big_a + g_big_aaaa);
        size_t p = qlen;
        for (unsigned i = 0; i < g_big_a; i++) {
            buf[p++] = 0xc0; buf[p++] = 0x0c;
            buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_A;
            buf[p++] = 0x00; buf[p++] = 0x01;
            buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x01; buf[p++] = 0x2c;
            buf[p++] = 0x00; buf[p++] = 0x04;
            buf[p++] = 10; buf[p++] = 1; buf[p++] = 2; buf[p++] = (uint8_t)(3 + i);
        }
        for (unsigned i = 0; i < g_big_aaaa; i++) {
            buf[p++] = 0xc0; buf[p++] = 0x0c;
            buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_AAAA;
            buf[p++] = 0x00; buf[p++] = 0x01;
            buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x01; buf[p++] = 0x2c;
            buf[p++] = 0x00; buf[p++] = 0x10;
            buf[p++] = 0x20; buf[p++] = 0x01; buf[p++] = 0x0d; buf[p++] = 0xb8;
            for (int k = 0; k < 11; k++) { buf[p++] = 0; }
            buf[p++] = (uint8_t)(1 + i);
        }
        if (g_padded_opt) {
            buf[10] = 0; buf[11] = 1;
            buf[p++] = 0;
            buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_OPT;
            buf[p++] = 0x10; buf[p++] = 0x00;
            buf[p++] = 0; buf[p++] = 0; buf[p++] = 0; buf[p++] = 0;
            buf[p++] = 0x01; buf[p++] = 0xe4;
            buf[p++] = 0x00; buf[p++] = 12;
            buf[p++] = 0x01; buf[p++] = 0xe0;
            memset(buf + p, 0, 480);
            p += 480;
        }
        return p;
    }
    buf[6] = 0x00; buf[7] = 0x02;
    size_t p = qlen;
    buf[p++] = 0xc0; buf[p++] = 0x0c;
    buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_A;
    buf[p++] = 0x00; buf[p++] = 0x01;
    buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x01; buf[p++] = 0x2c;
    buf[p++] = 0x00; buf[p++] = 0x04;
    buf[p++] = 10; buf[p++] = 1; buf[p++] = 2; buf[p++] = 3;

    memcpy(buf + p, q + 12, qd_end - 4 - 12);
    p += qd_end - 4 - 12;
    buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_AAAA;
    buf[p++] = 0x00; buf[p++] = 0x01;
    buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x01; buf[p++] = 0x2c;
    buf[p++] = 0x00; buf[p++] = 0x10;
    buf[p++] = 0x20; buf[p++] = 0x01; buf[p++] = 0x0d; buf[p++] = 0xb8;
    for (int i = 0; i < 11; i++) { buf[p++] = 0; }
    buf[p++] = 0x01;
    return p;
}

typedef struct {
    _Atomic int opens, marks, connects, sends;
    _Atomic uint32_t last_mark;
    _Atomic int fail_open, fail_open_next, fail_mark, fail_connect, fail_send;
    _Atomic int marked_fd;
    _Atomic int connects_marked;
    _Atomic int stream_opens;
    _Atomic int last_fd;
    _Atomic int stream_cut;
} rec_t;

static rec_t g_rec;

static void rec_reset(void) {
    memset(&g_rec, 0, sizeof(g_rec));
    atomic_store(&g_rec.marked_fd, -1);
}

static int rec_open(void *ud, int family, int type) {
    rec_t *r = ud;
    atomic_fetch_add(&r->opens, 1);
    if ((type & 0xf) == SOCK_STREAM) { atomic_fetch_add(&r->stream_opens, 1); }
    int e = atomic_exchange(&r->fail_open_next, 0);
    if (e == 0) { e = atomic_load(&r->fail_open); }
    if (e != 0) {
        errno = e;
        return -1;
    }
    int fd = firc_dnsproxy_sock_ops_real.open(NULL, family, type);
    atomic_store(&r->last_fd, fd);
    int was = fd;
    if (fd >= 0) { atomic_compare_exchange_strong(&r->marked_fd, &was, -1); }
    return fd;
}

static int rec_mark(void *ud, int fd, uint32_t mark) {
    rec_t *r = ud;
    atomic_fetch_add(&r->marks, 1);
    atomic_store(&r->last_mark, mark);
    atomic_store(&r->marked_fd, fd);
    int e = atomic_load(&r->fail_mark);
    if (e != 0) {
        errno = e;
        return -1;
    }
    return 0;
}

static int rec_connect(void *ud, int fd, const struct sockaddr *sa, socklen_t len) {
    rec_t *r = ud;
    atomic_fetch_add(&r->connects, 1);
    bool marked = fd == atomic_load(&r->marked_fd);
    if (marked) { atomic_fetch_add(&r->connects_marked, 1); }
    int e = marked ? atomic_load(&r->fail_connect) : 0;
    if (e != 0) {
        errno = e;
        return -1;
    }
    return firc_dnsproxy_sock_ops_real.connect(NULL, fd, sa, len);
}

static ssize_t rec_send(void *ud, int fd, const void *buf, size_t len, int flags) {
    rec_t *r = ud;
    atomic_fetch_add(&r->sends, 1);
    int e = fd == atomic_load(&r->marked_fd) ? atomic_load(&r->fail_send) : 0;
    if (e != 0) {
        errno = e;
        return -1;
    }
    int type = 0;
    socklen_t tl = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) == 0 && type == SOCK_STREAM) {
        int cut = atomic_load(&r->stream_cut);
        if (cut > 0) { atomic_store(&r->stream_cut, cut - 1); }
        if (cut == 2) { return firc_dnsproxy_sock_ops_real.send(NULL, fd, buf, 5, flags); }
        if (cut == 1) {
            errno = EAGAIN;
            return -1;
        }
    }
    return firc_dnsproxy_sock_ops_real.send(NULL, fd, buf, len, flags);
}

static const firc_dnsproxy_sock_ops_t REC_OPS = {
    .open = rec_open, .set_mark = rec_mark, .connect = rec_connect, .send = rec_send, .ud = &g_rec,
};

static const firc_dnsproxy_sock_ops_t *g_live_ops;

typedef struct {
    bool take;
    uint32_t mark;
    uint16_t ports[4];
    size_t n;
    uint64_t gen;
    uint8_t group;
    _Atomic int asked;
    _Atomic int saw_client;
    const firc_resolve_route_t *own;
    const char *name;
    uint16_t url_ids[4];
    uint16_t dot_ids[4];
    bool dns_only;
    bool no_fallback;
    uint8_t owner;
} troute_t;

static bool test_route(void *ud, const firc_dns_msg_t *q, const firc_ip_t *client, firc_dnsproxy_route_t *out) {
    troute_t *t = ud;
    (void)q;
    atomic_fetch_add(&t->asked, 1);
    if (client != NULL && client->len == 4 && client->b[0] == 127 && client->b[3] == 1) {
        atomic_store(&t->saw_client, 1);
    }
    if (!t->take) { return false; }
    memset(out, 0, sizeof(*out));
    out->group_id.b[3] = t->group ? t->group : 7;
    snprintf(out->group_name, sizeof(out->group_name), "%s", t->name != NULL ? t->name : "");
    out->mark = t->mark;
    out->gen = t->gen != 0 ? t->gen : 1;
    if (t->own != NULL) {
        snprintf(out->group_name, sizeof(out->group_name), "%s", t->own->group_name);
        out->n_servers = t->own->n_servers;
        for (size_t i = 0; i < t->own->n_servers; i++) {
            firc_resolver_addr_sockaddr(&t->own->servers[i], &out->servers[i], &out->server_lens[i]);
        }
        return true;
    }
    out->n_servers = t->n;
    for (size_t i = 0; i < t->n; i++) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&out->servers[i];
        s4->sin_family = AF_INET;
        s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        s4->sin_port = htons(t->ports[i]);
        out->server_lens[i] = sizeof(*s4);
        if (t->url_ids[i] != 0) {
            memset(&out->servers[i], 0, sizeof(out->servers[i]));
            out->server_lens[i] = 0;
            out->url_ids[i] = t->url_ids[i];
        } else if (t->dot_ids[i] != 0) {
            memset(&out->servers[i], 0, sizeof(out->servers[i]));
            out->server_lens[i] = 0;
            out->dot_ids[i] = t->dot_ids[i];
        }
    }
    out->dns_only = t->dns_only;
    out->no_fallback = t->no_fallback;
    out->owner.b[3] = t->owner;
    return true;
}

static troute_t *g_live_route;
static firc_resolve_router_t *g_live_router;
static uint32_t g_live_clamp;
static _Atomic int g_blocked_calls;
static _Atomic int g_blocked_answer = -1;
static _Atomic int g_blocked_client = -1;

static void live_blocked(void *ud, const firc_dns_msg_t *query, const firc_ip_t *client,
                         firc_block_answer_t answer) {
    (void)ud;
    (void)query;
    atomic_fetch_add(&g_blocked_calls, 1);
    atomic_store(&g_blocked_answer, (int)answer);
    atomic_store(&g_blocked_client, client != NULL && client->len == 4 ? client->b[3] : -1);
}
static _Atomic int g_answered_calls;
static _Atomic int g_answered_why = -1;
static _Atomic int g_answered_client = -1;
static _Atomic int g_answered_n = -1;
static _Atomic int g_answered_resolver = -1;

static void live_answered(void *ud, const firc_dns_msg_t *query, const uint8_t *resp, size_t rlen,
                          const firc_ip_t *client, firc_dns_decision_t why, firc_dns_resolver_t resolver) {
    (void)ud;
    (void)query;
    firc_dns_msg_t *m = NULL;
    int n = firc_dns_msg_parse(resp, rlen, &m) == FIRC_OK ? (int)m->n_answers : -1;
    firc_dns_msg_free(m);
    atomic_store(&g_answered_n, n);
    atomic_store(&g_answered_why, (int)why);
    atomic_store(&g_answered_resolver, (int)resolver);
    atomic_store(&g_answered_client, client != NULL && client->len == 4 ? client->b[3] : -1);
    atomic_fetch_add(&g_answered_calls, 1);
}

typedef struct {
    char first;
    uint8_t owner;
    bool blocked;
    bool client;
} tally_t;

static tally_t g_tallies[32];
static _Atomic int g_tally_n;
static const firc_fakeip_t *g_live_pool;
static firc_dnsproxy_route_fn g_live_route_fn;

static void live_tally(void *ud, const firc_dns_msg_t *query, const firc_ip_t *client, firc_id_t owner,
                       bool blocked) {
    (void)ud;
    int n = atomic_load(&g_tally_n);
    if (n >= (int)(sizeof(g_tallies) / sizeof(g_tallies[0]))) { return; }
    char name[256];
    g_tallies[n].first = firc_dns_msg_queried_name(query, name, sizeof(name)) ? name[0] : '?';
    g_tallies[n].owner = owner.b[3];
    g_tallies[n].blocked = blocked;
    g_tallies[n].client = client != NULL;
    atomic_store(&g_tally_n, n + 1);
}
static uint32_t g_live_timeout_ms;
static uint32_t g_live_group_timeout_ms;
static uint16_t g_live_upstream_port;
static uint32_t g_live_max_concurrent;
static uint32_t g_live_rest_ms;

/* The in-flight count once it settles to `want` (or 500 ms pass): the slot returns after the reply. */
static uint64_t inflight_settled(const firc_dnsproxy_t *p, uint64_t want) {
    for (int i = 0; i < 100 && firc_dnsproxy_inflight(p) != want; i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
        nanosleep(&ts, NULL);
    }
    return firc_dnsproxy_inflight(p);
}

static void *loop_thread(void *ud) {
    firc_loop_run((firc_loop_t *)ud);
    return NULL;
}

/* Waits until the proxy holds at least `n` answers, or two seconds. */
static void wait_held(firc_dnsproxy_t *proxy, size_t n) {
    for (int i = 0; i < 200 && firc_dnsproxy_held(proxy) < n; i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000000L};
        nanosleep(&ts, NULL);
    }
}

typedef struct {
    int tcp_fd;
    int fd;
    uint16_t port;
    _Atomic uint8_t mark;
    _Atomic int received;
    _Atomic int last_id;
    _Atomic int hold;
    _Atomic int go;
    _Atomic int stop;
    pthread_t th;
    _Atomic int rcode;
    _Atomic int a_set;
    _Atomic uint32_t a_ip;
    _Atomic int aaaa_loopback;
    _Atomic int garbage;
    _Atomic int aaaa_custom_set;
    _Atomic uint64_t aaaa_hi;
    _Atomic uint64_t aaaa_lo;
    _Atomic int second_a_sink;
    _Atomic int hold_ms;
    _Atomic int decoy_first;
    _Atomic int again;
    _Atomic int drop;
    _Atomic int tc;
    _Atomic int replied;
    _Atomic int v6only;
    _Atomic int aaaa_mode;
    _Atomic int a_delay_ms;
    _Atomic int aaaa_delay_ms;
    _Atomic int seen_a;
    _Atomic int seen_aaaa;
} stub_t;

enum { V6_ANSWER = 0, V6_NODATA, V6_SERVFAIL, V6_SILENT };
#define V6_LAST 5

static void put_soa(uint8_t *buf, size_t *pp) {
    size_t p = *pp;
    buf[p++] = 0xc0; buf[p++] = 0x0c;
    buf[p++] = 0x00; buf[p++] = 6;
    buf[p++] = 0x00; buf[p++] = 0x01;
    buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 60;
    buf[p++] = 0x00; buf[p++] = 22;
    buf[p++] = 0; buf[p++] = 0;
    for (int k = 0; k < 4; k++) {
        buf[p++] = 0; buf[p++] = 0; buf[p++] = 0; buf[p++] = 1;
    }
    buf[p++] = 0; buf[p++] = 0; buf[p++] = 0; buf[p++] = 60;
    *pp = p;
}

static int query_type(const uint8_t *q, size_t qlen, size_t *qd_end) {
    size_t e = 12;
    while (e < qlen && q[e] != 0) { e += 1 + q[e]; }
    e += 1 + 4;
    if (e > qlen) { return -1; }
    *qd_end = e;
    return (int)((unsigned)q[e - 4] << 8 | q[e - 3]);
}

static size_t build_v6only(const uint8_t *q, size_t qlen, uint8_t *buf, int mode) {
    size_t qd_end = 0;
    int qt = query_type(q, qlen, &qd_end);
    if (qt < 0 || (qt == FIRC_DNS_TYPE_AAAA && mode == V6_SILENT)) { return 0; }
    memcpy(buf, q, qd_end);
    buf[2] = 0x81;
    buf[3] = 0x80;
    memset(buf + 6, 0, 6);
    size_t p = qd_end;
    if (qt == FIRC_DNS_TYPE_AAAA && mode == V6_SERVFAIL) {
        buf[3] = 0x82;
        return p;
    }
    if (qt == FIRC_DNS_TYPE_AAAA && mode == V6_ANSWER) {
        buf[7] = 1;
        buf[p++] = 0xc0; buf[p++] = 0x0c;
        buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_AAAA;
        buf[p++] = 0x00; buf[p++] = 0x01;
        buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x01; buf[p++] = 0x2c;
        buf[p++] = 0x00; buf[p++] = 0x10;
        buf[p++] = 0x20; buf[p++] = 0x01; buf[p++] = 0x0d; buf[p++] = 0xb8;
        for (int k = 0; k < 11; k++) { buf[p++] = 0; }
        buf[p++] = V6_LAST;
        return p;
    }
    buf[9] = 1;
    put_soa(buf, &p);
    return p;
}

static void v6only_reply(stub_t *s, const uint8_t *q, size_t n, const struct sockaddr_storage *from, socklen_t fl) {
    size_t qd_end = 0;
    int qt = query_type(q, n, &qd_end);
    int delay = 0;
    int drops = atomic_load(&s->drop);
    if (drops > 0) {
        atomic_store(&s->drop, drops - 1);
        return;
    }
    if (qt == FIRC_DNS_TYPE_A) {
        delay = atomic_load(&s->a_delay_ms);
    } else if (qt == FIRC_DNS_TYPE_AAAA) {
        delay = atomic_load(&s->aaaa_delay_ms);
    }
    if (delay > 0) {
        struct timespec ts = {.tv_sec = delay / 1000, .tv_nsec = (delay % 1000) * 1000000L};
        nanosleep(&ts, NULL);
    }
    uint8_t a[STUB_BUF];
    size_t alen = build_v6only(q, n, a, atomic_load(&s->aaaa_mode));
    if (alen == 0) { return; }
    sendto(s->fd, a, alen, 0, (const struct sockaddr *)from, fl);
    atomic_fetch_add(&s->replied, 1);
}

#define STUB_A_LAST_OCTET 46

static void *stub_serve(void *arg) {
    stub_t *s = arg;
    uint8_t q[512], a[STUB_BUF];
    while (!atomic_load(&s->stop)) {
        struct sockaddr_storage from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(s->fd, q, sizeof(q), 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) { continue; }
        if (n > 1) { atomic_store(&s->last_id, q[0] << 8 | q[1]); }
        atomic_fetch_add(&s->received, 1);
        if (atomic_load(&s->v6only)) {
            size_t qd_end = 0;
            int qt = query_type(q, (size_t)n, &qd_end);
            atomic_fetch_add(qt == FIRC_DNS_TYPE_AAAA ? &s->seen_aaaa : &s->seen_a, 1);
            v6only_reply(s, q, (size_t)n, &from, fl);
            continue;
        }
        int drops = atomic_load(&s->drop);
        if (drops > 0) {
            atomic_store(&s->drop, drops - 1);
            continue;
        }
        while (atomic_load(&s->hold) && !atomic_load(&s->go) && !atomic_load(&s->stop)) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
            nanosleep(&ts, NULL);
        }
        int hm = atomic_load(&s->hold_ms);
        if (hm > 0) {
            struct timespec ts = {.tv_sec = hm / 1000, .tv_nsec = (hm % 1000) * 1000000L};
            nanosleep(&ts, NULL);
        }
        size_t alen = build_answer(q, (size_t)n, a);
        a[STUB_A_LAST_OCTET] = atomic_load(&s->mark);
        if (atomic_load(&s->tc)) { a[2] |= 0x02; }
        int rc = atomic_load(&s->rcode);
        if (rc != 0) { a[3] = (uint8_t)((a[3] & 0xf0) | (rc & 0x0f)); }
        if (atomic_load(&s->a_set)) {
            uint32_t ip = atomic_load(&s->a_ip);
            a[43] = (uint8_t)(ip >> 24);
            a[44] = (uint8_t)(ip >> 16);
            a[45] = (uint8_t)(ip >> 8);
            a[46] = (uint8_t)ip;
        }
        if (atomic_load(&s->aaaa_loopback)) {
            memset(a + 72, 0, 15);
            a[87] = 1;
        }
        if (atomic_load(&s->aaaa_custom_set)) {
            uint64_t hi = atomic_load(&s->aaaa_hi);
            uint64_t lo = atomic_load(&s->aaaa_lo);
            for (int k = 0; k < 8; k++) { a[72 + k] = (uint8_t)(hi >> (56 - 8 * k)); }
            for (int k = 0; k < 8; k++) { a[80 + k] = (uint8_t)(lo >> (56 - 8 * k)); }
        }
        if (atomic_load(&s->second_a_sink)) {
            a[7] = (uint8_t)(a[7] + 1);
            size_t p = alen;
            a[p++] = 0xc0; a[p++] = 0x0c;
            a[p++] = 0x00; a[p++] = FIRC_DNS_TYPE_A;
            a[p++] = 0x00; a[p++] = 0x01;
            a[p++] = 0x00; a[p++] = 0x00; a[p++] = 0x00; a[p++] = 0x00;
            a[p++] = 0x00; a[p++] = 0x04;
            a[p++] = 0; a[p++] = 0; a[p++] = 0; a[p++] = 0;
            alen = p;
        }
        if (atomic_load(&s->garbage)) { alen = 5; }
        int decoy = atomic_load(&s->decoy_first);
        if (decoy != 0 && alen > STUB_A_LAST_OCTET) {
            uint8_t d[STUB_BUF];
            memcpy(d, a, alen);
            d[STUB_A_LAST_OCTET] = 99;
            if (decoy == 1) {
                d[0] ^= 0xff;
                d[1] ^= 0xff;
            } else {
                d[13] = 'b';
            }
            sendto(s->fd, d, decoy == 3 ? 0 : alen, 0, (struct sockaddr *)&from, fl);
        }
        sendto(s->fd, a, alen, 0, (struct sockaddr *)&from, fl);
        if (atomic_load(&s->again)) { sendto(s->fd, a, alen, 0, (struct sockaddr *)&from, fl); }
        atomic_fetch_add(&s->replied, 1);
    }
    return NULL;
}

static bool stub_bind(stub_t *s) {
    int one = 1;
    for (int i = 0; i < 20; i++) {
        s->fd = socket(AF_INET, SOCK_DGRAM, 0);
        s->tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(s->tcp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (s->fd >= 0 && s->tcp_fd >= 0 && bind_loopback(s->fd, 0, &s->port) &&
            bind_loopback(s->tcp_fd, s->port, NULL)) {
            return true;
        }
        close(s->fd);
        close(s->tcp_fd);
    }
    return false;
}

static bool stub_start(stub_t *s, uint8_t mark) {
    memset(s, 0, sizeof(*s));
    atomic_store(&s->mark, mark);
    if (!stub_bind(s)) { return false; }
    struct timeval tv = {.tv_sec = 0, .tv_usec = 100000};
    setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (pthread_create(&s->th, NULL, stub_serve, s) != 0) {
        close(s->fd);
        close(s->tcp_fd);
        return false;
    }
    return true;
}

static void stub_stop(stub_t *s) {
    atomic_store(&s->stop, 1);
    pthread_join(s->th, NULL);
    close(s->fd);
    close(s->tcp_fd);
}

typedef struct {
    firc_loop_t *loop;
    firc_dnsproxy_t *proxy;
    uint16_t proxy_port;
    stub_t a, b, c;
    pthread_t th;
} live_t;

enum { DOH_GOOD = 0, DOH_SERVFAIL, DOH_SINK, DOH_FAIL, DOH_SILENT, DOH_BIG, DOH_REFUSE, DOH_TIMEOUT, DOH_MARK_REFUSED, DOH_LATE_TIMEOUT };

#define DOH_LATE_MS 200

#define DOH_ANSWER_OCTET 9
#define DOH_CALLS 32

struct fdoh;

typedef struct {
    struct fdoh *d;
    uint64_t ticket;
    bool live;
    firc_doh_done_fn fn;
    void *ud;
    uint8_t q[512];
    size_t qlen;
    int mode;
} fdoh_call_t;

typedef struct fdoh {
    firc_loop_t *loop;
    firc_dnsproxy_t *proxy;
    _Atomic int64_t inflight_after_fire;
    _Atomic int mode;
    _Atomic int queries, cancels, delivered;
    _Atomic int last_url, last_id, last_len;
    _Atomic uint32_t last_mark, last_timeout;
    _Atomic uint64_t last_ticket, last_cancelled;
    uint64_t next;
    fdoh_call_t calls[DOH_CALLS];
} fdoh_t;

static fdoh_t g_fdoh;
static bool g_live_doh;
static bool g_live_dot;
static _Atomic bool g_live_route_mark_on;
static _Atomic bool g_live_route_known;
static _Atomic uint32_t g_live_route_mark;
static bool g_live_router_mark;

static bool live_route_mark(void *ud, firc_id_t group_id, uint32_t *mark) {
    (void)ud;
    (void)group_id;
    *mark = atomic_load(&g_live_route_mark);
    return atomic_load(&g_live_route_known);
}

static void fdoh_fire(fdoh_call_t *c) {
    if (!c->live) { return; }
    c->live = false;
    atomic_fetch_add(&c->d->delivered, 1);
    if (c->mode == DOH_FAIL || c->mode == DOH_TIMEOUT || c->mode == DOH_MARK_REFUSED || c->mode == DOH_LATE_TIMEOUT) {
        c->fn(c->ud, NULL, 0,
              c->mode == DOH_FAIL ? FIRC_DOH_FAILED : c->mode == DOH_MARK_REFUSED ? FIRC_DOH_MARK_REFUSED : FIRC_DOH_TIMEOUT);
        if (c->d->proxy != NULL) { atomic_store(&c->d->inflight_after_fire, (int64_t)firc_dnsproxy_inflight(c->d->proxy)); }
        return;
    }
    uint8_t a[STUB_BUF];
    unsigned big = g_big_a;
    if (c->mode == DOH_BIG) { g_big_a = BIG_A_OVER_512; }
    size_t n = build_answer(c->q, c->qlen, a);
    g_big_a = big;
    if (c->mode != DOH_BIG) { a[STUB_A_LAST_OCTET] = DOH_ANSWER_OCTET; }
    if (c->mode == DOH_SERVFAIL) { a[3] = (uint8_t)((a[3] & 0xf0) | 2); }
    if (c->mode == DOH_SINK) { memset(a + STUB_A_LAST_OCTET - 3, 0, 4); }
    c->fn(c->ud, a, n, FIRC_DOH_OK);
}

static void fdoh_on_timer(firc_loop_t *loop, void *ud) {
    (void)loop;
    fdoh_fire(ud);
}

static firc_err_t fdoh_query(void *ud, uint16_t url_id, uint32_t mark, const uint8_t *q, size_t len,
                             uint32_t timeout_ms, firc_doh_done_fn fn, void *fn_ud, uint64_t *ticket) {
    fdoh_t *d = ud;
    atomic_fetch_add(&d->queries, 1);
    atomic_store(&d->last_url, url_id);
    atomic_store(&d->last_mark, mark);
    atomic_store(&d->last_timeout, timeout_ms);
    atomic_store(&d->last_len, (int)len);
    atomic_store(&d->last_id, len >= 2 ? (int)((unsigned)q[0] << 8 | q[1]) : -1);
    int mode = atomic_load(&d->mode);
    if (mode == DOH_REFUSE || len > sizeof(d->calls[0].q)) { return FIRC_ERR_NOMEM; }
    fdoh_call_t *c = &d->calls[d->next % DOH_CALLS];
    d->next++;
    c->d = d;
    c->ticket = d->next;
    c->live = true;
    c->fn = fn;
    c->ud = fn_ud;
    memcpy(c->q, q, len);
    c->qlen = len;
    c->mode = mode;
    *ticket = c->ticket;
    atomic_store(&d->last_ticket, c->ticket);
    int tid = 0;
    if (mode != DOH_SILENT) {
        (void)firc_loop_add_timer(d->loop, mode == DOH_LATE_TIMEOUT ? DOH_LATE_MS : 0, 0, fdoh_on_timer, c, &tid);
    }
    return FIRC_OK;
}

static void fdoh_cancel(void *ud, uint64_t ticket) {
    fdoh_t *d = ud;
    atomic_fetch_add(&d->cancels, 1);
    atomic_store(&d->last_cancelled, ticket);
    for (size_t i = 0; i < DOH_CALLS; i++) {
        if (d->calls[i].live && d->calls[i].ticket == ticket) { d->calls[i].live = false; }
    }
}

static firc_dot_done_fn g_fdot_fn;

static void fdot_adapt(void *ud, const uint8_t *resp, size_t len, firc_doh_status_t st) {
    firc_dot_status_t dst = FIRC_DOT_OK;
    if (st == FIRC_DOH_TIMEOUT) { dst = FIRC_DOT_TIMEOUT; }
    else if (st == FIRC_DOH_MARK_REFUSED) { dst = FIRC_DOT_MARK_REFUSED; }
    else if (st != FIRC_DOH_OK) { dst = FIRC_DOT_NET; }
    g_fdot_fn(ud, resp, len, dst);
}

static firc_err_t fdot_query(void *ud, uint16_t url_id, uint32_t mark, const uint8_t *q, size_t len,
                             uint32_t timeout_ms, firc_dot_done_fn fn, void *fn_ud, uint64_t *ticket) {
    g_fdot_fn = fn;
    return fdoh_query(ud, url_id, mark, q, len, timeout_ms, fdot_adapt, fn_ud, ticket);
}

static bool g_live_hold;
static bool g_live_cache;
static _Atomic uint64_t g_cache_skew_ms;
static _Atomic uint64_t g_health_ms;
static bool g_live_health_clock;

static uint64_t health_clock(void) { return atomic_load(&g_health_ms); }
static _Atomic int g_live_hook_calls;

static uint64_t skewed_ms(void) { return 1000000u + atomic_load(&g_cache_skew_ms); }

static _Atomic int g_live_resolver = -1;

static bool g_live_cross;
static _Atomic int g_cross_calls;
static _Atomic int g_cross_null;
static _Atomic int g_cross_resolver = -1;
static _Atomic int g_cross_rcode = -1;

static bool has_rr(const firc_dns_msg_t *msg, uint16_t type) {
    for (size_t i = 0; i < msg->n_answers; i++) {
        if (msg->answers[i].rtype == type) { return true; }
    }
    return false;
}

static firc_dns_verdict_t live_hook(firc_dns_msg_t *msg, const firc_ip_t *client,
                                    const char *network, firc_dns_resolver_t resolver, bool answered, void *ud) {
    (void)client;
    (void)network;
    (void)ud;
    (void)answered;
    atomic_fetch_add(&g_live_hook_calls, 1);
    atomic_store(&g_live_resolver, (int)resolver);
    if (g_live_cross && msg->n_questions == 1 && msg->questions[0].qtype == FIRC_DNS_TYPE_A &&
        !has_rr(msg, FIRC_DNS_TYPE_A)) {
        return FIRC_DNS_ASK_AAAA;
    }
    return g_live_hold ? FIRC_DNS_HOLD : FIRC_DNS_PASS;
}

static firc_dns_verdict_t live_cross(firc_dns_msg_t *a_msg, const firc_dns_msg_t *aaaa_msg, const firc_ip_t *client,
                                     firc_dns_resolver_t resolver, bool answered, void *ud) {
    (void)client;
    (void)ud;
    (void)answered;
    atomic_fetch_add(&g_cross_calls, 1);
    atomic_store(&g_cross_resolver, (int)resolver);
    if (aaaa_msg == NULL) {
        atomic_fetch_add(&g_cross_null, 1);
        return FIRC_DNS_PASS;
    }
    atomic_store(&g_cross_rcode, (int)(aaaa_msg->flags & 0x0fu));
    if ((aaaa_msg->flags & 0x0fu) != 0) { return FIRC_DNS_PASS; }
    for (size_t i = 0; i < aaaa_msg->n_answers; i++) {
        const firc_dns_rr_t *rr = &aaaa_msg->answers[i];
        if (rr->rtype == FIRC_DNS_TYPE_AAAA && rr->rdata_len == 16) {
            firc_ip_t fake4 = {.b = {198, 18, 0, (uint8_t)(rr->rdata[15] + 100)}, .len = 4};
            return firc_dns_msg_collapse(a_msg, &fake4, 1, NULL, 0, 60) == FIRC_OK ? FIRC_DNS_REWRITTEN : FIRC_DNS_DROP;
        }
    }
    return FIRC_DNS_PASS;
}

static firc_dns_pipeline_t *g_live_pipe;
static bool g_pipe_cross;
static _Atomic int g_pipe_calls;
static _Atomic int g_pipe_resolver = -1;
static _Atomic int g_pipe_answered = -1;
static _Atomic int g_pipe_verdict = -1;

static firc_dns_verdict_t pipe_hook(firc_dns_msg_t *msg, const firc_ip_t *client, const char *network,
                                    firc_dns_resolver_t resolver, bool answered, void *ud) {
    (void)network;
    (void)ud;
    atomic_fetch_add(&g_pipe_calls, 1);
    atomic_store(&g_pipe_resolver, (int)resolver);
    atomic_store(&g_pipe_answered, answered ? 1 : 0);
    firc_dns_verdict_t v = firc_dns_pipeline_handle_message_from(g_live_pipe, msg, (int64_t)time(NULL), client,
                                                                 resolver, answered, NULL);
    atomic_store(&g_pipe_verdict, (int)v);
    return v;
}

static firc_dns_verdict_t pipe_cross(firc_dns_msg_t *a_msg, const firc_dns_msg_t *aaaa_msg, const firc_ip_t *client,
                                     firc_dns_resolver_t resolver, bool answered, void *ud) {
    (void)ud;
    atomic_fetch_add(&g_cross_calls, 1);
    atomic_store(&g_cross_resolver, (int)resolver);
    return firc_dns_pipeline_cross_answer(g_live_pipe, a_msg, aaaa_msg, (int64_t)time(NULL), client, resolver,
                                          answered, NULL);
}

/* False when the harness could not be set up. */
static bool live_start(live_t *lv) {
    memset(lv, 0, sizeof(*lv));
    g_big_a = 0;
    g_big_aaaa = 0;
    g_padded_opt = false;
    uint16_t unused = 0;
    if (!free_ports(&lv->proxy_port, &unused)) { return false; }
    if (firc_loop_create(&lv->loop) != FIRC_OK) { return false; }
    if (!stub_start(&lv->a, 1)) {
        firc_loop_destroy(lv->loop);
        return false;
    }
    if (!stub_start(&lv->b, 2)) {
        stub_stop(&lv->a);
        firc_loop_destroy(lv->loop);
        return false;
    }
    if (!stub_start(&lv->c, 3)) {
        stub_stop(&lv->b);
        stub_stop(&lv->a);
        firc_loop_destroy(lv->loop);
        return false;
    }
    firc_dnsproxy_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.listen_addr = "127.0.0.1";
    cfg.listen_port = lv->proxy_port;
    cfg.upstream_addr = "127.0.0.1";
    cfg.upstream_port = g_live_upstream_port ? g_live_upstream_port : lv->a.port;
    cfg.timeout_ms = g_live_timeout_ms ? g_live_timeout_ms : 3000;
    cfg.group_timeout_ms = g_live_group_timeout_ms;
    cfg.max_concurrent = g_live_max_concurrent ? g_live_max_concurrent : 16;
    cfg.max_idle_conns = 2;
    cfg.hold_ms = 200;
    if (firc_dnsproxy_create(&cfg, lv->loop, g_live_pipe != NULL ? pipe_hook : live_hook, NULL, &lv->proxy) !=
        FIRC_OK) {
        stub_stop(&lv->c);
        stub_stop(&lv->b);
        stub_stop(&lv->a);
        firc_loop_destroy(lv->loop);
        return false;
    }
    if (g_live_ops != NULL) { firc_dnsproxy_set_sock_ops(lv->proxy, g_live_ops); }
    if (g_live_cache) {
        firc_dnsproxy_set_cache_clock_for_test(lv->proxy, skewed_ms);
    } else {
        firc_dnsproxy_set_cache(lv->proxy, 0, 0);
    }
    atomic_store(&g_live_hook_calls, 0);
    atomic_store(&g_cross_calls, 0);
    atomic_store(&g_cross_null, 0);
    atomic_store(&g_cross_resolver, -1);
    atomic_store(&g_cross_rcode, -1);
    if (g_live_cross) { firc_dnsproxy_set_cross(lv->proxy, live_cross, NULL); }
    atomic_store(&g_pipe_calls, 0);
    atomic_store(&g_pipe_resolver, -1);
    atomic_store(&g_pipe_answered, -1);
    atomic_store(&g_pipe_verdict, -1);
    if (g_live_pipe != NULL && g_pipe_cross) { firc_dnsproxy_set_cross(lv->proxy, pipe_cross, NULL); }
    if (g_live_route != NULL) { firc_dnsproxy_set_router(lv->proxy, test_route, g_live_route); }
    if (g_live_router != NULL) { firc_dnsproxy_set_router(lv->proxy, firc_resolve_router_decide, g_live_router); }
    if (g_live_route_fn != NULL) { firc_dnsproxy_set_router(lv->proxy, g_live_route_fn, NULL); }
    if (atomic_load(&g_live_route_mark_on)) { firc_dnsproxy_set_route_mark(lv->proxy, live_route_mark, NULL); }
    if (g_live_router_mark) { firc_dnsproxy_set_route_mark(lv->proxy, firc_resolve_router_mark, g_live_router); }
    if (g_live_clamp != 0 || g_live_pool != NULL) {
        firc_dnsproxy_set_pool(lv->proxy, g_live_pool, g_live_clamp != 0 ? g_live_clamp : 300);
    }
    atomic_store(&g_blocked_calls, 0);
    atomic_store(&g_blocked_answer, -1);
    atomic_store(&g_blocked_client, -1);
    firc_dnsproxy_set_blocked(lv->proxy, live_blocked, NULL);
    atomic_store(&g_answered_calls, 0);
    atomic_store(&g_answered_why, -1);
    atomic_store(&g_answered_client, -1);
    atomic_store(&g_answered_n, -1);
    atomic_store(&g_answered_resolver, -1);
    firc_dnsproxy_set_answered(lv->proxy, live_answered, NULL);
    atomic_store(&g_tally_n, 0);
    firc_dnsproxy_set_tally(lv->proxy, live_tally, NULL);
    firc_ip_t v4 = {.b = {198, 18, 0, 0}, .len = 4};
    firc_ip_t v6 = {.b = {0xfd, 0x00, 0x12, 0x34}, .len = 16};
    firc_dnsproxy_set_pool_prefixes(lv->proxy, &v4, 15, &v6, 48);
    if (g_live_rest_ms != 0) { firc_dnsproxy_set_health(lv->proxy, 0, g_live_rest_ms); }
    if (g_live_doh) {
        g_fdoh.loop = lv->loop;
        firc_dnsproxy_set_doh(lv->proxy, (firc_doh_ops_t){.query = fdoh_query, .cancel = fdoh_cancel, .ud = &g_fdoh});
        g_fdoh.proxy = lv->proxy;
    }
    if (g_live_dot) {
        g_fdoh.loop = lv->loop;
        firc_dnsproxy_set_dot(lv->proxy, (firc_dot_ops_t){.query = fdot_query, .cancel = fdoh_cancel, .ud = &g_fdoh});
        g_fdoh.proxy = lv->proxy;
    }
    if (g_live_health_clock) { firc_dnsproxy_set_health_clock_for_test(lv->proxy, health_clock); }
    if (firc_dnsproxy_start(lv->proxy) != FIRC_OK) {
        firc_dnsproxy_destroy(lv->proxy);
        stub_stop(&lv->c);
        stub_stop(&lv->b);
        stub_stop(&lv->a);
        firc_loop_destroy(lv->loop);
        return false;
    }
    pthread_create(&lv->th, NULL, loop_thread, lv->loop);
    return true;
}

static void live_stop(live_t *lv) {
    firc_loop_stop(lv->loop);
    pthread_join(lv->th, NULL);
    firc_dnsproxy_destroy(lv->proxy);
    stub_stop(&lv->c);
    stub_stop(&lv->b);
    stub_stop(&lv->a);
    firc_loop_destroy(lv->loop);
    g_live_ops = NULL;
    g_live_route = NULL;
    g_live_router = NULL;
    g_live_clamp = 0;
    g_live_pool = NULL;
    g_live_route_fn = NULL;
    g_live_timeout_ms = 0;
    g_live_group_timeout_ms = 0;
    g_live_upstream_port = 0;
    g_live_max_concurrent = 0;
    g_live_rest_ms = 0;
    g_live_cache = false;
    g_live_health_clock = false;
    g_live_cross = false;
    g_live_pipe = NULL;
    g_pipe_cross = false;
    g_live_doh = false;
    g_live_dot = false;
    g_fdoh.proxy = NULL;
    atomic_store(&g_live_route_mark_on, false);
    g_live_router_mark = false;
    atomic_store(&g_cache_skew_ms, 0);
}

/* A TCP connection to the proxy with three-second send and receive timeouts, or -1. */
static int tcp_open(uint16_t port) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (c < 0) { return -1; }
    struct timeval tv = {.tv_sec = 3, .tv_usec = 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in pa;
    memset(&pa, 0, sizeof(pa));
    pa.sin_family = AF_INET;
    pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    pa.sin_port = htons(port);
    if (connect(c, (struct sockaddr *)&pa, sizeof(pa)) != 0) {
        close(c);
        return -1;
    }
    return c;
}

static void hosts_rule(firc_group_t *g, const char *domain, const char *answer) {
    firc_rule_t *r = firc_rule_new();
    r->id.b[3] = (uint8_t)(g->n_rules + 1);
    firc_rule_set_type(r, "domain");
    firc_strset(&r->rule, domain);
    firc_strset(&r->answer, answer);
    r->enable = true;
    firc_group_add_rule(g, r);
}

static size_t hup_put_rr(uint8_t *a, size_t p, const uint8_t *owner, size_t olen, uint16_t type, uint32_t ttl,
                         const uint8_t *rdata, size_t rlen) {
    memcpy(a + p, owner, olen);
    p += olen;
    a[p++] = (uint8_t)(type >> 8); a[p++] = (uint8_t)type;
    a[p++] = 0; a[p++] = 1;
    a[p++] = (uint8_t)(ttl >> 24); a[p++] = (uint8_t)(ttl >> 16); a[p++] = (uint8_t)(ttl >> 8); a[p++] = (uint8_t)ttl;
    a[p++] = (uint8_t)(rlen >> 8); a[p++] = (uint8_t)rlen;
    memcpy(a + p, rdata, rlen);
    return p + rlen;
}

#endif
