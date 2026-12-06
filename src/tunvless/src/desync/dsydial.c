#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include "dsydial.h"
#include "dsymem.h"
#include "dsylearn.h"
#include "dsycat.h"
#include "dsydsm.h"
#include "dsygolden.h"
#include "dsyhello.h"
#include "dsyflow.h"
#include "dsyquic.h"
#include "dsyqplay.h"
#include "../control.h"
#include "sockmark.h"

#define DSY_FLIGHT_CAP 16384
#define DSY_HELLO_CAP 8192
#define DSY_DEFER_CAP (DSY_HELLO_CAP + TUNNEL_BUF)
#define DSY_MEM_ENTRIES 1024
#define DSY_HELLO_TIMEOUT_MS 10000
#define DSY_TRIAL_MS 5000
#define DSY_FLOW_DEADLINE_MS 10000
#define DSY_SNAPSHOT_KEYS 32
#define DSY_TICK_KEYS 64
#define DSY_TICK_MS 1000
#define DSYQ_HOLD_MS 50
#define DSYQ_WINDOW_MS 250

enum dsy_phase { PH_HOLD, PH_PASS, PH_PLAYED, PH_RELAY, PH_SEAL, PH_DEAD };

enum dsy_replay { REPLAY_NONE, REPLAY_TCP, REPLAY_PASS, REPLAY_QUIC, REPLAY_QPASS };

struct dsy_quic {
    uint8_t held[DSYQ_HELD_MAX][UDP_DGRAM_MAX];
    size_t held_n[DSYQ_HELD_MAX];
    uint8_t init[DSYQ_HELD_MAX];
    int nheld;
    struct dsy_qcrypto cr;
    uint8_t plain[4096];
};

struct dsy_sess {
    int fd;
    unsigned char *flight;
    size_t flight_n;
    size_t out_off;
    size_t out_end;
    size_t post_n;
    size_t post_off;
    uint8_t v6;
    uint8_t phase;
    uint8_t cat_active;
    uint8_t replay;
    uint8_t deferred;
    uint8_t fallback;
    uint64_t epoch;
    uint8_t udp;
    uint16_t port;
    int sock_ttl;
    struct dsy_quic *q;
    unsigned char addr[16];
    struct dsy_fsm fsm;
    struct dsy_cat cat;
    uint64_t hold_due_ms;
    uint64_t trial_due_ms;
    uint64_t flow_due_ms;
    uint64_t arm_ms;
    uint64_t dial_ms;
};

static struct dsy_mem *g_mem;
static uint32_t g_mark;
static uint32_t g_fallback_mark;
static char g_mem_path[4096];
static pthread_mutex_t g_emit_mu = PTHREAD_MUTEX_INITIALIZER;

static uint64_t dsy_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t dsy_now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec;
}

static const char *dsy_peer(const void *ctx) {
    (void)ctx;
    return "direct";
}

static void dsy_describe(const void *ctx, char *out, size_t n) {
    (void)ctx;
    snprintf(out, n, "desync (direct)");
}

static const char *dsy_strerror(int rc) { return rc ? strerror(rc > 0 ? rc : -rc) : "ok"; }

static void dsy_set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void dsy_set_block(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
}

static void dsy_sni(const struct dsy_hello *h, const unsigned char *flight, char *out, size_t cap) {
    size_t len = (h->has_host && h->host_end > h->host) ? h->host_end - h->host : 0;
    if (len >= cap) len = cap - 1;
    if (len) memcpy(out, flight + h->host, len);
    out[len] = 0;
}

static int dsy_dial(struct dsy_sess *s, int timeout_s) {
    int fam = s->v6 ? AF_INET6 : AF_INET;
    int fd = socket(fam, (s->udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno;
    if ((s->fallback ? setsockopt(fd, SOL_SOCKET, SO_MARK, &g_fallback_mark, sizeof g_fallback_mark)
                     : tr_sock_prepare(fd)) != 0) {
        close(fd);
        return EPERM;
    }
    struct timeval tv = { .tv_sec = timeout_s };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    int one = 1;
    if (!s->udp) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    int rc;
    if (s->v6) {
        struct sockaddr_in6 a;
        memset(&a, 0, sizeof a);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(s->port);
        memcpy(&a.sin6_addr, s->addr, 16);
        rc = connect(fd, (struct sockaddr *)&a, sizeof a);
    } else {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(s->port);
        memcpy(&a.sin_addr, s->addr, 4);
        rc = connect(fd, (struct sockaddr *)&a, sizeof a);
    }
    if (rc != 0) {
        int err = errno ? errno : ETIMEDOUT;
        if (err == EINPROGRESS || err == EAGAIN) err = ETIMEDOUT;
        close(fd);
        return err;
    }
    dsy_set_nonblock(fd);
    s->fd = fd;
    if (s->udp && !s->v6) {
        socklen_t sl = sizeof s->sock_ttl;
        if (getsockopt(fd, IPPROTO_IP, IP_TTL, &s->sock_ttl, &sl) != 0) s->sock_ttl = 64;
    }
    return 0;
}

static uint8_t dsy_cur_id(const struct dsy_sess *s) {
    return s->cat.cur < s->cat.n ? s->cat.order[s->cat.cur] : 0;
}

static const char *dsy_safe_host(const char *sni, char *host, size_t cap) {
    size_t i = 0;
    for (; sni[i] && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)sni[i];
        host[i] = c > ' ' && c < 0x7f ? (char)c : '?';
    }
    host[i] = 0;
    return i ? host : "(no name)";
}

static void dsy_log_line(const char *sni, enum dsy_proto p, uint8_t id, const char *verdict, const char *reason,
                         uint64_t latency_ms) {
    char host[256];
    fprintf(stderr, "tunvless[debug]: desync %s: %sstrategy %u %s (%s) in %llu ms\n",
            dsy_safe_host(sni, host, sizeof host), p == DSY_QUIC ? "quic " : "", id, verdict, reason,
            (unsigned long long)latency_ms);
}

static void dsy_log_attempt(const struct dsy_sess *s, const char *verdict, const char *reason, uint64_t latency_ms) {
    dsy_log_line(s->cat.sni, s->cat.proto, dsy_cur_id(s), verdict, reason, latency_ms);
}

static void dsy_log_dial(const char *sni, const char *why, uint64_t ms) {
    char host[256];
    fprintf(stderr, "tunvless[debug]: desync %s: dial failed (%s) in %llu ms\n", dsy_safe_host(sni, host, sizeof host),
            why ? why : "local", (unsigned long long)ms);
}

static void dsy_cat_fail(struct dsy_sess *s, const char *reason) {
    uint64_t lat = strcmp(reason, "play") != 0 && s->arm_ms ? dsy_now_ms() - s->arm_ms : 0;
    dsy_log_attempt(s, "loss", reason, lat);
    if (g_fallback_mark) {
        dsymem_record_epoch(g_mem, s->cat.proto, s->cat.sni, dsy_cur_id(s), 0, 0, reason, dsy_now_s(), s->epoch);
        s->cat.cur++;
    } else dsycat_verdict(&s->cat, 0, 0, reason, dsy_now_s());
}

static void dsy_cat_win(struct dsy_sess *s, uint32_t latency_ms) {
    dsy_log_attempt(s, "win", "ok", latency_ms);
    if (g_fallback_mark) {
        dsymem_record_epoch(g_mem, s->cat.proto, s->cat.sni, dsy_cur_id(s), 1, latency_ms, "ok", dsy_now_s(), s->epoch);
        s->cat.cur++;
    } else dsycat_verdict(&s->cat, 1, latency_ms, "ok", dsy_now_s());
}

static enum dsy_act dsy_step(struct dsy_sess *s, enum dsy_ev ev) {
    if (dsy_now_ms() >= s->flow_due_ms) s->fsm.attempts_left = 1;
    return dsy_fsm_step(&s->fsm, ev);
}

static void dsy_reset_node(struct dsy_sess *s) {
    if (s->fd < 0) return;
    struct sockaddr sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_family = AF_UNSPEC;
    connect(s->fd, &sa, sizeof sa);
}

static int dsy_retry_or_fail(struct dsy_sess *s, enum dsy_act act) {
    if (act == DSY_ACT_RETRY) {
        if (s->fd >= 0) {
            close(s->fd);
            s->fd = -1;
        }
        s->replay = REPLAY_TCP;
        return SEND_REDIAL;
    }
    if (act == DSY_ACT_FAIL_RESET) dsy_reset_node(s);
    s->phase = PH_DEAD;
    return SEND_FATAL;
}

static int dsy_flush_out(struct dsy_sess *s) {
    while (s->out_off < s->out_end) {
        ssize_t w = send(s->fd, s->flight + s->out_off, s->out_end - s->out_off, MSG_NOSIGNAL);
        if (w > 0) {
            s->out_off += (size_t)w;
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 1;
        return -1;
    }
    return 0;
}

static int dsy_flush_post(struct dsy_sess *s) {
    while (s->post_off < s->post_n) {
        ssize_t w = send(s->fd, s->flight + s->flight_n + s->post_off,
                         s->post_n - s->post_off, MSG_NOSIGNAL);
        if (w > 0) {
            s->post_off += (size_t)w;
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 1;
        return -1;
    }
    return 0;
}

static int dsy_out_pending(const struct dsy_sess *s) {
    return s->out_off < s->out_end || s->post_off < s->post_n;
}

static int dsy_defer(struct dsy_sess *s, enum dsy_replay replay, int fallback) {
    s->deferred = 0;
    s->fallback = (uint8_t)fallback;
    s->replay = (uint8_t)replay;
    return SEND_REDIAL_TAKEN;
}

static int dsy_passthru(struct dsy_sess *s) {
    if (s->deferred) return dsy_defer(s, REPLAY_PASS, 1);
    s->phase = PH_PASS;
    s->fsm.st = DSY_PASS;
    s->out_off = 0;
    s->out_end = s->flight_n;
    if (dsy_flush_out(s) < 0) {
        s->phase = PH_DEAD;
        s->fsm.st = DSY_DONE;
        return SEND_FATAL;
    }
    return SEND_OK;
}

static void dsy_arm(struct dsy_sess *s) {
    s->arm_ms = dsy_now_ms();
    s->trial_due_ms = s->arm_ms + DSY_TRIAL_MS;
    s->phase = PH_PLAYED;
    s->fsm.st = DSY_PLAYED;
}

static int dsy_play_current(struct dsy_sess *s) {
    for (;;) {
        struct dsy_profile prof;
        if (!dsycat_next(&s->cat, &prof)) {
            if (s->cat.tried == 0) return dsy_passthru(s);
            return dsy_retry_or_fail(s, dsy_step(s, DSY_EV_PLAY_FAIL));
        }
        uint8_t id = s->cat.order[s->cat.cur];
        if (id == 0) {
            s->cat.tried++;
            s->out_off = 0;
            s->out_end = s->flight_n;
            if (dsy_flush_out(s) < 0) {
                dsy_cat_fail(s, "play");
                return dsy_retry_or_fail(s, dsy_step(s, DSY_EV_PLAY_FAIL));
            }
            dsy_arm(s);
            return SEND_OK;
        }
        dsy_set_block(s->fd);
        errno = 0;
        int rc = dsy_play(s->fd, g_mark, s->flight, s->flight_n, &prof);
        int e = errno;
        dsy_set_nonblock(s->fd);
        if (rc == -2 || rc == DSY_ENOTS || (rc == -1 && e == EMSGSIZE)) {
            if (g_fallback_mark) {
                dsy_cat_fail(s, "unsupported");
                return SEND_FATAL;
            }
            s->cat.cur++;
            continue;
        }
        s->cat.tried++;
        if (rc == 0) {
            s->out_off = s->flight_n;
            s->out_end = s->flight_n;
            dsy_arm(s);
            return SEND_OK;
        }
        dsy_cat_fail(s, "play");
        return dsy_retry_or_fail(s, dsy_step(s, DSY_EV_PLAY_FAIL));
    }
}

static int dsy_qpass(struct dsy_sess *s);
static int dsy_qplay(struct dsy_sess *s);

static int dsy_connect(const void *ctx, void *sess, int timeout_s) {
    (void)ctx;
    struct dsy_sess *s = sess;
    if (s->deferred) return 0;
    for (;;) {
        uint64_t t0 = dsy_now_ms();
        if (!s->replay) s->dial_ms = t0;
        int dr = dsy_dial(s, timeout_s);
        if (dr != 0) {
            if (g_fallback_mark && s->cat_active && !s->fallback) {
                dsy_cat_fail(s, "dial");
                dsycat_end(&s->cat);
                s->cat_active = 0;
                s->fallback = 1;
                s->replay = s->udp ? REPLAY_QPASS : REPLAY_PASS;
                continue;
            }
            if (s->replay) dsy_log_dial(s->cat.sni, dsycat_dial_reason(dr), dsy_now_ms() - t0);
            return dr;
        }
        if (!s->replay) return 0;
        int replay = s->replay;
        s->replay = REPLAY_NONE;
        int r = replay == REPLAY_PASS ? dsy_passthru(s) : replay == REPLAY_QPASS ? dsy_qpass(s) :
                replay == REPLAY_QUIC ? dsy_qplay(s) : dsy_play_current(s);
        if (r == SEND_OK) return 0;
        if (r == SEND_REDIAL) continue;
        if (s->fd >= 0) {
            close(s->fd);
            s->fd = -1;
        }
        return ECONNRESET;
    }
}

static void dsy_connect_failed(const void *ctx, void *sess, int cfd, int rc) {
    (void)ctx;
    struct dsy_sess *s = sess;
    if (!s->flight || s->phase != PH_HOLD || s->flight_n) return;
    ssize_t n = recv(cfd, s->flight, DSY_HELLO_CAP, MSG_PEEK | MSG_DONTWAIT);
    if (n <= 0) return;
    struct dsy_hello h;
    if (dsy_hello_parse(s->flight, (size_t)n, &h) != 1 || !h.has_host) return;
    char sni[256];
    dsy_sni(&h, s->flight, sni, sizeof sni);
    for (char *p = sni; *p; p++) *p = (char)tolower((unsigned char)*p);
    uint64_t lat = s->dial_ms ? dsy_now_ms() - s->dial_ms : 0;
    const char *why = dsycat_dial_reason(rc);
    if (!why) {
        dsy_log_dial(sni, NULL, lat);
        return;
    }
    dsy_log_line(sni, DSY_TCP, 0, "loss", why, lat);
    dsymem_record_host(g_mem, DSY_TCP, sni, 0, 0, (uint32_t)lat, why, dsy_now_s());
}

static void dsy_take(void *dst, void *src) {
    struct dsy_sess *d = dst, *s = src;
    d->fd = s->fd;
    s->fd = -1;
}

static void dsy_close(void *sess) {
    struct dsy_sess *s = sess;
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
    if (s->cat_active) {
        dsycat_end(&s->cat);
        s->cat_active = 0;
    }
    free(s->q);
    s->q = NULL;
    free(s->flight);
    s->flight = NULL;
    s->flight_n = 0;
}

static void dsy_clear(void *sess) {
    struct dsy_sess *s = sess;
    s->fd = -1;
    s->flight = NULL;
    s->flight_n = 0;
    s->out_off = 0;
    s->out_end = 0;
    s->post_n = 0;
    s->post_off = 0;
    s->cat_active = 0;
    s->replay = 0;
    s->deferred = 0;
    s->fallback = 0;
    s->udp = 0;
    s->q = NULL;
    s->phase = PH_HOLD;
}

static int dsy_fd(const void *sess) { return ((const struct dsy_sess *)sess)->fd; }

static int dsy_has_data(const void *sess) {
    (void)sess;
    return 0;
}

static int dsy_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    (void)ctx;
    struct dsy_sess *s = sess;
    free(s->flight);
    s->flight = NULL;
    free(s->q);
    s->q = NULL;
    s->udp = (uint8_t)(udp != 0);
    if (udp && !k->v6 && k->dport == 443) {
        s->q = malloc(sizeof *s->q);
        if (!s->q) return -1;
        s->q->nheld = 0;
        memset(&s->q->cr, 0, sizeof s->q->cr);
    }
    if (!k->v6 && !udp) {
        s->flight = malloc(g_fallback_mark ? DSY_DEFER_CAP : DSY_FLIGHT_CAP);
        if (!s->flight) return -1;
    }
    s->flight_n = 0;
    s->out_off = 0;
    s->out_end = 0;
    s->post_n = 0;
    s->post_off = 0;
    s->v6 = k->v6;
    s->port = k->dport;
    s->phase = (udp ? s->q != NULL : !k->v6) ? PH_HOLD : PH_PASS;
    s->deferred = g_fallback_mark && s->phase == PH_HOLD;
    s->fallback = g_fallback_mark && s->phase == PH_PASS;
    s->cat_active = 0;
    memset(&s->cat, 0, sizeof s->cat);
    s->replay = 0;
    s->fsm.st = k->v6 ? DSY_PASS : DSY_HOLD;
    s->fsm.attempts_left = 1;
    s->hold_due_ms = dsy_now_ms() + DSY_HELLO_TIMEOUT_MS;
    s->flow_due_ms = dsy_now_ms() + DSY_FLOW_DEADLINE_MS;
    s->trial_due_ms = 0;
    s->arm_ms = 0;
    s->dial_ms = 0;
    s->sock_ttl = 64;
    memset(s->addr, 0, sizeof s->addr);
    memcpy(s->addr, k->dst.b, k->v6 ? 16 : 4);
    return 0;
}

static int dsy_usend_raw(int fd, const unsigned char *d, size_t n) {
    ssize_t w = send(fd, d, n, MSG_NOSIGNAL);
    if (w == (ssize_t)n) return SEND_OK;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return SEND_AGAIN;
    return SEND_FATAL;
}

static void dsy_qdone(struct dsy_sess *s) {
    if (s->cat_active) {
        dsycat_end(&s->cat);
        s->cat_active = 0;
    }
    free(s->q);
    s->q = NULL;
    s->phase = PH_PASS;
}

static int dsy_qpass(struct dsy_sess *s) {
    if (s->deferred) return dsy_defer(s, REPLAY_QPASS, 1);
    struct dsy_quic *q = s->q;
    int rc = SEND_OK;
    for (int i = 0; q && i < q->nheld && rc != SEND_FATAL; i++) rc = dsy_usend_raw(s->fd, q->held[i], q->held_n[i]);
    dsy_qdone(s);
    if (rc == SEND_FATAL) s->phase = PH_DEAD;
    return rc == SEND_FATAL ? SEND_FATAL : SEND_OK;
}

static int dsy_set_ttl(int fd, int ttl) { return setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl); }

static int dsy_qsend(struct dsy_sess *s, const struct dsy_qplan *plan) {
    int cur = s->sock_ttl, err = 0;
    for (int i = 0; i < plan->nd && !err; i++) {
        int ttl = plan->d[i].ttl;
        if (ttl != cur) {
            if (dsy_set_ttl(s->fd, ttl) != 0) {
                err = 1;
                break;
            }
            cur = ttl;
        }
        if (send(s->fd, plan->d[i].p, plan->d[i].n, MSG_NOSIGNAL) != (ssize_t)plan->d[i].n) err = 1;
    }
    if (cur != s->sock_ttl && dsy_set_ttl(s->fd, s->sock_ttl) != 0) return -2;
    for (int i = 0; i < s->q->nheld && !err; i++)
        if (!s->q->init[i] && dsy_usend_raw(s->fd, s->q->held[i], s->q->held_n[i]) == SEND_FATAL) err = 1;
    return err ? -1 : 0;
}

static int dsy_mtu(int fd) {
    int mtu = 0;
    socklen_t sl = sizeof mtu;
    if (getsockopt(fd, IPPROTO_IP, IP_MTU, &mtu, &sl) != 0 || mtu <= 0) mtu = 1500;
    return mtu;
}

static int dsy_qplay(struct dsy_sess *s) {
    struct dsy_quic *q = s->q;
    const uint8_t *held[DSYQ_HELD_MAX];
    size_t held_n[DSYQ_HELD_MAX];
    int nh = 0;
    for (int i = 0; i < q->nheld; i++)
        if (q->init[i]) {
            held[nh] = q->held[i];
            held_n[nh++] = q->held_n[i];
        }
    struct dsy_qplan *plan = malloc(sizeof *plan);
    if (!plan) return dsy_qpass(s);
    int mtu = dsy_mtu(s->fd);
    for (;;) {
        struct dsy_qprofile pr;
        if (!dsycat_qnext(&s->cat, &pr)) {
            free(plan);
            if (g_fallback_mark) return SEND_FATAL;
            if (s->cat.tried == 0) return dsy_qpass(s);
            dsy_qdone(s);
            return SEND_OK;
        }
        if (dsyq_plan(&pr, held, held_n, nh, s->sock_ttl, mtu, plan) != 0) {
            if (g_fallback_mark) {
                free(plan);
                dsy_cat_fail(s, "unsupported");
                return SEND_FATAL;
            }
            s->cat.cur++;
            continue;
        }
        s->cat.tried++;
        s->arm_ms = dsy_now_ms();
        int sr = dsy_qsend(s, plan);
        if (sr == -2) {
            free(plan);
            dsy_cat_fail(s, "play");
            dsy_qdone(s);
            s->phase = PH_DEAD;
            return SEND_FATAL;
        }
        if (sr != 0) {
            dsy_cat_fail(s, "play");
            continue;
        }
        free(plan);
        s->trial_due_ms = s->arm_ms + (g_fallback_mark ? 3000 : DSYQ_WINDOW_MS);
        s->phase = PH_PLAYED;
        return SEND_OK;
    }
}

static void dsy_proven(struct dsy_sess *s, enum dsy_proto proto, const char *sni, int id) {
    s->epoch = dsymem_epoch(g_mem);
    dsycat_begin(&s->cat, g_mem, proto, sni, dsy_now_s());
    s->cat.order[0] = (uint8_t)id;
    s->cat.n = 1;
    s->cat.cur = 0;
    s->cat.attempts = 1;
    s->cat_active = 1;
    s->fsm.attempts_left = 1;
}

static int dsy_qdecide(struct dsy_sess *s) {
    struct dsy_quic *q = s->q;
    struct dsy_hello h;
    if (dsy_hello_parse_hs(q->cr.buf, 4 + (size_t)q->cr.ch_len, &h) != 1 || !h.has_host) return dsy_qpass(s);
    char sni[256];
    dsy_sni(&h, q->cr.buf, sni, sizeof sni);
    if (s->deferred) {
        int id = dsymem_proven(g_mem, DSY_QUIC, sni, dsy_now_s());
        if (id >= 0) {
            dsy_proven(s, DSY_QUIC, sni, id);
            return dsy_defer(s, REPLAY_QUIC, 0);
        }
        const uint8_t *held[DSYQ_HELD_MAX];
        size_t len[DSYQ_HELD_MAX];
        int n = 0;
        for (int i = 0; i < q->nheld; i++) {
            if (!q->init[i]) continue;
            held[n] = q->held[i];
            len[n++] = q->held_n[i];
        }
        dsymem_note_fallback(g_mem, DSY_QUIC, sni, dsy_now_s());
        dsylearn_submit(DSY_QUIC, sni, s->addr, s->port, held, len, n);
        return dsy_qpass(s);
    }
    if (dsymem_closed(g_mem, sni, DSY_QCAT_MAX, dsy_now_s())) {
        char host[sizeof sni];
        fprintf(stderr, "tunvless[debug]: desync %s: quic closed, refused\n", dsy_safe_host(sni, host, sizeof host));
        dsy_qdone(s);
        s->phase = PH_DEAD;
        return SEND_REFUSE;
    }
    dsycat_begin(&s->cat, g_mem, DSY_QUIC, sni, dsy_now_s());
    s->cat_active = 1;
    return dsy_qplay(s);
}

static int dsy_qhold(struct dsy_sess *s, const unsigned char *d, size_t n) {
    struct dsy_quic *q = s->q;
    if (q->nheld == 0) s->hold_due_ms = dsy_now_ms() + DSYQ_HOLD_MS;
    int i = q->nheld++;
    memcpy(q->held[i], d, n);
    q->held_n[i] = n;
    q->init[i] = 0;
    int r = 0;
    struct dsy_qinit qi;
    size_t pl;
    uint64_t pn;
    if (dsyq_parse(d, n, &qi) == 0 && dsyq_open(&qi, d, n, q->plain, sizeof q->plain, &pl, &pn) == 0) {
        q->init[i] = 1;
        r = dsyq_crypto_add(&q->cr, q->plain, pl);
    }
    if (!q->init[0] || r < 0) return dsy_qpass(s);
    if (r == 1) return dsy_qdecide(s);
    if (q->nheld == DSYQ_HELD_MAX) return dsy_qpass(s);
    return SEND_OK;
}

static int dsy_usend(struct dsy_sess *s, const unsigned char *d, size_t n) {
    switch (s->phase) {
    case PH_HOLD:
        return dsy_qhold(s, d, n);
    case PH_PLAYED:
        return SEND_OK;
    case PH_PASS:
        return dsy_usend_raw(s->fd, d, n);
    default:
        return SEND_FATAL;
    }
}

static int dsy_udue(struct dsy_sess *s, uint64_t now_ms, int *next_ms) {
    if (s->phase == PH_HOLD) {
        if (!s->q->nheld) {
            *next_ms = -1;
            return SEND_OK;
        }
        if (now_ms < s->hold_due_ms) {
            *next_ms = (int)(s->hold_due_ms - now_ms);
            return SEND_OK;
        }
        *next_ms = -2;
        return dsy_qpass(s);
    }
    if (s->phase == PH_PLAYED) {
        if (now_ms < s->trial_due_ms) {
            *next_ms = (int)(s->trial_due_ms - now_ms);
            return SEND_OK;
        }
        int soe = 0;
        socklen_t sl = sizeof soe;
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &soe, &sl) != 0) soe = 0;
        dsy_cat_fail(s, soe ? "icmp" : "silent");
        int rc = dsy_qplay(s);
        if (rc == SEND_OK && s->phase == PH_PLAYED) {
            uint64_t now = dsy_now_ms();
            *next_ms = s->trial_due_ms > now ? (int)(s->trial_due_ms - now) : 0;
            return SEND_OK;
        }
        *next_ms = -2;
        return rc;
    }
    *next_ms = -2;
    return SEND_OK;
}

static int dsy_uread(struct dsy_sess *s, unsigned char *buf, size_t cap, size_t *got) {
    ssize_t r = recv(s->fd, buf, cap, 0);
    if (r >= 0) {
        if (s->phase == PH_PLAYED) {
            dsy_cat_win(s, (uint32_t)(dsy_now_ms() - s->arm_ms));
            dsy_qdone(s);
        }
        *got = (size_t)r;
        return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
    if (s->phase == PH_PLAYED) {
        dsy_cat_fail(s, "icmp");
        return dsy_qplay(s) == SEND_OK ? 0 : -1;
    }
    s->phase = PH_DEAD;
    return -1;
}

static size_t dsy_dgram_frame(const void *ctx, const void *sess, const unsigned char *p, size_t n, unsigned char *out,
                              size_t cap) {
    (void)ctx;
    (void)sess;
    if (n > cap) return 0;
    memcpy(out, p, n);
    return n;
}

static int dsy_run_play(struct dsy_sess *s, const struct dsy_hello *h) {
    char sni[256];
    dsy_sni(h, s->flight, sni, sizeof sni);
    if (s->deferred) {
        int id = dsymem_proven(g_mem, DSY_TCP, sni, dsy_now_s());
        if (id >= 0) {
            dsy_proven(s, DSY_TCP, sni, id);
            return dsy_defer(s, REPLAY_TCP, 0);
        }
        const uint8_t *data = s->flight;
        size_t len = h->end;
        dsymem_note_fallback(g_mem, DSY_TCP, sni, dsy_now_s());
        dsylearn_submit(DSY_TCP, sni, s->addr, s->port, &data, &len, 1);
        return dsy_passthru(s);
    }
    dsycat_begin(&s->cat, g_mem, DSY_TCP, sni, dsy_now_s());
    s->cat_active = 1;
    s->fsm.attempts_left = s->cat.attempts;
    return dsy_play_current(s);
}

static int dsy_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                    const unsigned char *d, size_t n) {
    (void)ctx;
    (void)k;
    struct dsy_sess *s = sess;
    if (udp) return dsy_usend(s, d, n);
    if (s->phase == PH_DEAD) return SEND_FATAL;
    if (s->phase == PH_PLAYED) {
        if (n == 0) return SEND_OK;
        size_t room = (g_fallback_mark ? DSY_DEFER_CAP : DSY_FLIGHT_CAP) - s->flight_n - s->post_n;
        if (n > room) {
            s->phase = PH_RELAY;
            s->fsm.st = DSY_PASS;
        } else {
            memcpy(s->flight + s->flight_n + s->post_n, d, n);
            s->post_n += n;
            return SEND_OK;
        }
    }
    if (s->phase != PH_HOLD) {
        if (dsy_out_pending(s)) return SEND_AGAIN;
        if (n == 0) return SEND_OK;
        ssize_t w = send(s->fd, d, n, MSG_NOSIGNAL);
        if (w == (ssize_t)n) return SEND_OK;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return SEND_AGAIN;
        return SEND_FATAL;
    }
    if (n == 0) return s->deferred && !s->flight_n ? dsy_passthru(s) : SEND_OK;
    size_t room = (g_fallback_mark ? DSY_DEFER_CAP : DSY_FLIGHT_CAP) - s->flight_n;
    size_t take = n < room ? n : room;
    memcpy(s->flight + s->flight_n, d, take);
    s->flight_n += take;
    struct dsy_hello h;
    int r = dsy_hello_parse(s->flight, s->flight_n, &h);
    enum dsy_ev ev;
    if (r == 1)
        ev = h.end > DSY_HELLO_CAP ? DSY_EV_HELLO_CAP
           : h.has_host              ? DSY_EV_HELLO_OK
                                      : DSY_EV_NOSNI;
    else if (r == -1)
        ev = DSY_EV_NONTLS;
    else
        ev = s->flight_n >= DSY_HELLO_CAP ? DSY_EV_HELLO_CAP : DSY_EV_BYTES;
    enum dsy_act act = dsy_fsm_step(&s->fsm, ev);
    switch (act) {
    case DSY_ACT_HOLD:
        return SEND_OK;
    case DSY_ACT_PLAY:
        return dsy_run_play(s, &h);
    case DSY_ACT_PASSTHRU:
        return dsy_passthru(s);
    default:
        s->phase = PH_DEAD;
        return SEND_FATAL;
    }
}

static int dsy_finish(const void *ctx, void *sess) {
    (void)ctx;
    struct dsy_sess *s = sess;
    if (s->phase == PH_HOLD || s->udp) return SEND_OK;
    return shutdown(s->fd, SHUT_WR) == 0 ? SEND_OK : SEND_FATAL;
}

static int dsy_due(void *sess, uint64_t now_ms, int *next_ms) {
    struct dsy_sess *s = sess;
    if (s->udp) return dsy_udue(s, now_ms, next_ms);
    if (s->phase == PH_HOLD) {
        if (now_ms < s->hold_due_ms) {
            *next_ms = (int)(s->hold_due_ms - now_ms);
            return SEND_OK;
        }
        dsy_fsm_step(&s->fsm, DSY_EV_HELLO_TIMEOUT);
        int rc = dsy_passthru(s);
        if (rc != SEND_OK) {
            *next_ms = -2;
            return rc;
        }
    }
    if (s->out_off < s->out_end) {
        int fr = dsy_flush_out(s);
        if (fr < 0) {
            *next_ms = -2;
            return SEND_FATAL;
        }
        if (fr == 1) {
            *next_ms = 0;
            return SEND_OK;
        }
    }
    if ((s->phase == PH_RELAY || s->phase == PH_SEAL) && s->post_off < s->post_n) {
        int fr = dsy_flush_post(s);
        if (fr < 0) {
            *next_ms = -2;
            return SEND_FATAL;
        }
        if (fr == 1) {
            *next_ms = 0;
            return SEND_OK;
        }
    }
    if (s->phase == PH_PLAYED) {
        if (now_ms >= s->trial_due_ms) {
            dsy_cat_fail(s, "deadline");
            *next_ms = -2;
            return dsy_retry_or_fail(s, dsy_step(s, DSY_EV_DEADLINE));
        }
        *next_ms = (int)(s->trial_due_ms - now_ms);
        return SEND_OK;
    }
    *next_ms = -2;
    return SEND_OK;
}

static void dsy_emit_tops(const struct dsy_top *t, size_t n) {
    size_t keys = n ? dsymem_keys(g_mem, dsy_now_s()) : 0;
    for (size_t i = 0; i < n; i++)
        ctl_emit_dsy(t[i].host, t[i].id, t[i].wins, t[i].losses, t[i].at, t[i].proto == DSY_QUIC, t[i].closed,
                     t[i].fallback, keys);
}

static void dsy_tick(uint64_t now_ms) {
    static uint64_t last;
    if (last && now_ms - last < DSY_TICK_MS) return;
    last = now_ms;
    struct dsy_top t[DSY_TICK_KEYS];
    pthread_mutex_lock(&g_emit_mu);
    dsy_emit_tops(t, dsymem_take_changed(g_mem, t, DSY_TICK_KEYS, dsy_now_s()));
    pthread_mutex_unlock(&g_emit_mu);
    if (g_mem_path[0]) dsymem_save_due(g_mem, g_mem_path, now_ms / 1000, dsy_now_s(), 0);
}

static int dsy_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data,
                    size_t *got) {
    struct dsy_sess *s = sess;
    *data = buf;
    *got = 0;
    if (s->udp) return dsy_uread(s, buf, cap, got);
    ssize_t r = recv(s->fd, buf, cap, 0);
    if (r > 0) {
        if (s->phase == PH_PLAYED) {
            enum dsy_ev ev = buf[0] == 0x15 ? DSY_EV_SRV_ALERT : DSY_EV_SRV_DATA;
            uint32_t lat = (uint32_t)(dsy_now_ms() - s->arm_ms);
            enum dsy_act act = dsy_fsm_step(&s->fsm, ev);
            if (act == DSY_ACT_WIN) {
                dsy_cat_win(s, lat);
                s->phase = PH_RELAY;
            } else if (act == DSY_ACT_SEAL_PASS) {
                dsy_cat_fail(s, "alert");
                s->phase = PH_SEAL;
            }
        } else if (s->phase == PH_HOLD) {
            dsy_fsm_step(&s->fsm, DSY_EV_SRV_DATA);
            s->out_off = 0;
            s->out_end = s->flight_n;
            s->phase = PH_PASS;
            if (dsy_flush_out(s) < 0) return -1;
        }
        *got = (size_t)r;
        return 0;
    }
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    if (s->phase == PH_PLAYED) {
        dsy_cat_fail(s, "rst");
        int rc = dsy_retry_or_fail(s, dsy_step(s, DSY_EV_READ_ERR));
        if (rc == SEND_REDIAL) return SEND_REDIAL;
    } else if (s->phase == PH_HOLD) {
        int rc = dsy_retry_or_fail(s, dsy_step(s, DSY_EV_READ_ERR));
        if (rc == SEND_REDIAL) return SEND_REDIAL;
    } else if (s->phase == PH_SEAL) {
        dsy_fsm_step(&s->fsm, DSY_EV_READ_ERR);
        s->phase = PH_DEAD;
    }
    return -1;
}

static int dsy_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                       dialer_emit_fn emit, void *arg) {
    (void)ctx;
    (void)sess;
    (void)udp;
    return n ? emit(arg, d, n) : 0;
}

const struct dialer_ops desync_dialer = {
    .name = "desync",
    .caps = DC_NO_UDP6,
    .sess_size = sizeof(struct dsy_sess),
    .peer = dsy_peer,
    .describe = dsy_describe,
    .strerror = dsy_strerror,
    .connect = dsy_connect,
    .connect_failed = dsy_connect_failed,
    .take = dsy_take,
    .close = dsy_close,
    .clear = dsy_clear,
    .fd = dsy_fd,
    .has_data = dsy_has_data,
    .flow_open = dsy_flow_open,
    .send = dsy_send,
    .finish = dsy_finish,
    .due = dsy_due,
    .tick = dsy_tick,
    .dgram_frame = dsy_dgram_frame,
    .read = dsy_read,
    .deliver = dsy_deliver,
};

static void dsy_save(int force) {
    if (!g_mem || !g_mem_path[0]) return;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (dsymem_save_due(g_mem, g_mem_path, (uint64_t)ts.tv_sec, dsy_now_s(), force) < 0)
        fprintf(stderr, "tunvless[warn]: desync memory not saved to %s: %s\n", g_mem_path, strerror(errno));
}

void desync_tunnel_save(void) {
    dsy_save(1);
}

void desync_tunnel_snapshot(void) {
    struct dsy_top t[DSY_SNAPSHOT_KEYS];
    pthread_mutex_lock(&g_emit_mu);
    dsy_emit_tops(t, dsymem_recent(g_mem, t, DSY_SNAPSHOT_KEYS, dsy_now_s()));
    pthread_mutex_unlock(&g_emit_mu);
}

void desync_tunnel_epoch(const char *token) {
    if (!g_mem) return;
    pthread_mutex_lock(&g_emit_mu);
    char was[DSYMEM_TOKEN_MAX + 1];
    dsymem_token(g_mem, was);
    int bumped = dsymem_epoch_token(g_mem, token);
    if (bumped)
        fprintf(stderr, "tunvless[info]: desync epoch: route token %s -> %s\n", was[0] ? was : "(none)", token);
    else if (strcmp(was, token) == 0)
        fprintf(stderr, "tunvless[debug]: desync epoch: route token %s unchanged\n", token);
    if (bumped) {
        struct dsy_top t[DSY_SNAPSHOT_KEYS];
        ctl_emit_dsy_reset(dsymem_keys(g_mem, dsy_now_s()));
        dsy_emit_tops(t, dsymem_recent(g_mem, t, DSY_SNAPSHOT_KEYS, dsy_now_s()));
    }
    pthread_mutex_unlock(&g_emit_mu);
    if (bumped) desync_tunnel_save();
}

void desync_tunnel_clear(void) {
    if (!g_mem) return;
    pthread_mutex_lock(&g_emit_mu);
    dsymem_clear(g_mem);
    ctl_emit_dsy_reset(dsymem_keys(g_mem, dsy_now_s()));
    pthread_mutex_unlock(&g_emit_mu);
    desync_tunnel_save();
}

int desync_tunnel_run(const struct tun_cfg *tc, uint32_t mark, uint32_t fallback_mark, const char *mem_path,
                      stack_ready_fn ready, void *arg) {
    g_mark = mark;
    g_fallback_mark = fallback_mark;
    g_mem = dsymem_new(DSY_MEM_ENTRIES);
    if (!g_mem) return 1;
    dsymem_set_fallback(g_mem, fallback_mark != 0);
    g_mem_path[0] = 0;
    if (mem_path && *mem_path) {
        snprintf(g_mem_path, sizeof g_mem_path, "%s", mem_path);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        dsymem_load(g_mem, mem_path, (uint64_t)ts.tv_sec);
        dsy_save(0);
    }
    static struct dialer d;
    d.ops = &desync_dialer;
    d.ctx = g_mem;
    if (g_fallback_mark) dsylearn_start(g_mem, g_mark);
    int rc = stack_run(tc, &d, ready, arg);
    if (g_fallback_mark) dsylearn_stop();
    desync_tunnel_save();
    return rc;
}
