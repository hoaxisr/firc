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
#include "dsycat.h"
#include "dsydsm.h"
#include "dsygolden.h"
#include "dsystrat.h"
#include "dsyhello.h"
#include "dsyflow.h"
#include "dsyhs.h"
#include "dsyplan.h"
#include "dsyqhdr.h"
#include "dsyquic.h"
#include "dsyqplay.h"
#include "dsyudp.h"
#include "dsyvoice.h"
#include "dsylearn.h"
#include "dsypin.h"
#include "../control.h"
#include "sockmark.h"
#include "tstack.h"

#define DSY_FLIGHT_CAP 16384
#define DSY_HELLO_CAP 8192
#define DSY_MEM_ENTRIES 1024
#define DSY_HELLO_TIMEOUT_MS 10000
#define DSY_TRIAL_MS 5000
#define DSY_FLOW_DEADLINE_MS 10000
#define DSY_KEEP_S 5
#define DSY_KEEP_PROBES 127
#define DSY_SNAPSHOT_KEYS 32
#define DSY_TICK_KEYS 64
#define DSY_CARD_ROWS (DSY_TICK_KEYS + DSYL_BACKOFF_NAMES + DSYL_RECENT)
#define DSY_TICK_MS 1000
#define DSY_STALE_MS 60000
#define DSYQ_HOLD_MS 50
#define DSYQ_WINDOW_MS 400
#define DSYV_WINDOW_MS 400
#define DSY_WATCH_MS 30000
#define DSY_WATCH_TICK_MS 500
#define DSY_FROZEN_RTOS 4
#define DSY_FROZEN_PROVEN 3
#define DSY_LISTEN_MS 50

enum dsy_phase { PH_HOLD, PH_PASS, PH_PLAYED, PH_RELAY, PH_SEAL, PH_DEAD, PH_WAIT, PH_REFUSE };
enum dsy_replay { RP_NONE, RP_PLAY, RP_PASS, RP_DIAL, RP_FALL, RP_VOICE };
enum dsy_path { DP_RACE, DP_LEARNED, DP_FALLBACK, DP_PINNED };

struct dsy_quic {
    uint8_t held[DSYQ_HELD_MAX][UDP_DGRAM_MAX];
    size_t held_n[DSYQ_HELD_MAX];
    uint8_t init[DSYQ_HELD_MAX];
    int nheld;
    struct dsy_qcrypto cr;
    uint8_t plain[4096];
};

struct dsy_voice {
    enum dsyv_kind kind;
    uint8_t first;
    uint8_t at;
    int8_t tried;
    uint8_t fall;
    uint8_t fell;
    uint8_t id[DSYV_ID];
    size_t n;
    uint8_t d[DSYV_MAX];
};

struct dsy_sess {
    int fd;
    unsigned char *flight;
    size_t flight_n;
    size_t out_off;
    size_t out_end;
    size_t post_n;
    size_t post_off;
    unsigned char *tail;
    size_t tail_n;
    size_t tail_off;
    uint8_t answer[DSY_ANSWER_MAX];
    uint8_t answer_n;
    uint8_t v6;
    uint8_t phase;
    uint8_t cat_active;
    uint8_t replay;
    uint8_t deferred;
    uint8_t dfb;
    uint32_t fb_gen;
    uint8_t path;
    uint8_t pinned;
    uint8_t redialed;
    uint8_t opened;
    uint8_t hs_failed;
    const char *hs_why;
    uint8_t hs_off;
    uint8_t udp;
    uint16_t port, sport;
    int sock_ttl;
    struct dsy_dialed at;
    struct dsy_quic *q;
    struct dsy_voice *voice;
    uint8_t fresh;
    unsigned char addr[16];
    struct dsy_fsm fsm;
    struct dsy_cat cat;
    uint64_t hold_due_ms;
    uint64_t trial_due_ms;
    uint64_t flow_due_ms;
    uint64_t end_ms;
    uint64_t arm_ms;
    uint64_t dial_ms;
    uint8_t watch;
    uint8_t won;
    uint8_t rtos;
    uint8_t proven;
    uint8_t proven_at;
    uint32_t line;
    uint64_t won_ms;
    uint64_t look_ms;
};

static struct dsy_mem *g_mem;
static uint32_t g_mark;
static uint32_t g_fallback_mark;
static int g_fallback_up;
static uint32_t g_fallback_gen;
static int g_fallback_mark_told;
static char g_mem_path[4096];
static char g_strat_dir[4096];
static int g_mem_keep;
static int g_pins_new;
static pthread_mutex_t g_emit_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_own_due;
static uint32_t g_heard_ms;
static uint32_t g_line;
static uint64_t g_own_ms;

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

static void dsy_tune(int fd, int udp, int timeout_s) {
    struct timeval tv = { .tv_sec = timeout_s };
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (!udp) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

static void dsy_keep_port(int fd, int v6, uint16_t port) {
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0) return;
    if (v6) {
        struct sockaddr_in6 a;
        memset(&a, 0, sizeof a);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(port);
        (void)bind(fd, (struct sockaddr *)&a, sizeof a);
    } else {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        (void)bind(fd, (struct sockaddr *)&a, sizeof a);
    }
}

static int dsy_dial_once(struct dsy_sess *s, int timeout_s, uint32_t fallback_mark, const struct dsy_profile *opens, int *out) {
    int fam = s->v6 ? AF_INET6 : AF_INET;
    int fd = socket(fam, (s->udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno;
    if (fallback_mark) {
        if (setsockopt(fd, SOL_SOCKET, SO_MARK, &fallback_mark, sizeof fallback_mark) != 0) {
            int e = errno ? errno : EPERM;
            if (!__atomic_exchange_n(&g_fallback_mark_told, 1, __ATOMIC_RELAXED))
                fprintf(stderr, "tunvless[warn]: cannot set mark 0x%08x on a socket to the fallback (%s)\n",
                        fallback_mark, strerror(e));
            close(fd);
            return e;
        }
    } else if (tr_sock_prepare(fd) != 0) {
        close(fd);
        return EPERM;
    }
    dsy_tune(fd, s->udp, timeout_s);
    if (s->udp && !s->voice && s->port != 53 && s->port != 443 && s->sport >= 1024) dsy_keep_port(fd, s->v6, s->sport);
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
        int raw = !opens && !s->udp && !fallback_mark && dsystrat_reads_ttl() ? dsyttl_open(tr_sock_prepare, s->addr, s->port) : -1;
        s->at = (struct dsy_dialed){0};
        rc = opens ? dsyhs_connect(-1, fd, opens, s->addr, s->port, tr_sock_prepare, DSYHS_MS, &s->at)
                   : connect(fd, (struct sockaddr *)&a, sizeof a);
        int e = opens ? rc : errno;
        if (!opens) dsyttl_read(raw, fd, &s->at);
        errno = e;
    }
    if (rc != 0) {
        int err = errno ? errno : ETIMEDOUT;
        if (err == EINPROGRESS || err == EAGAIN) err = ETIMEDOUT;
        close(fd);
        return err;
    }
    *out = fd;
    return 0;
}

static int dsy_warm_ms(const struct dsy_sess *s) {
    uint64_t now = dsy_now_ms(), due = s->end_ms - DSY_TRIAL_MS;
    if (!s->cat.tried || now + DSYHS_WARM_MS <= due) return DSYHS_WARM_MS;
    return now < due ? (int)(due - now) : 0;
}

static int dsy_dial(struct dsy_sess *s, int timeout_s, uint32_t fallback_mark, const struct dsy_profile *opens) {
    int fd = -1, warm = opens && dsy_warms(opens);
    int rc = warm ? dsyhs_warm(-1, opens, g_mark, s->addr, s->port, s->flight, s->flight_n, tr_sock_prepare, dsy_warm_ms(s), &s->at, &fd)
                  : dsy_dial_once(s, timeout_s, fallback_mark, opens, &fd);
    if (rc) return rc;
    if (warm) dsy_tune(fd, 0, timeout_s);
    dsy_set_nonblock(fd);
    s->fd = fd;
    s->answer_n = 0;
    if (!s->udp) s->at.connected = dsy_clock(fd);
    if (s->udp && !s->v6) {
        socklen_t sl = sizeof s->sock_ttl;
        if (getsockopt(fd, IPPROTO_IP, IP_TTL, &s->sock_ttl, &sl) != 0) s->sock_ttl = 64;
    }
    return 0;
}

static uint8_t dsy_opens(struct dsy_sess *s, struct dsy_profile *p) {
    for (; !s->udp && dsycat_next(&s->cat, p); s->cat.cur++) {
        uint8_t id = s->cat.order[s->cat.cur];
        if (!id || !dsy_own_handshake(p)) return 0;
        if (!s->hs_off) return id;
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

static void dsy_log_line(const char *sni, const char *how, enum dsy_proto p, int slot, const char *verdict,
                         const char *reason, uint64_t latency_ms) {
    char host[256], id[48] = "?";
    dsystrat_id(p, slot, id, sizeof id);
    fprintf(stderr, "tunvless[debug]: desync %s: %s%sstrategy %s %s (%s) in %llu ms\n",
            dsy_safe_host(sni, host, sizeof host), how, p == DSY_QUIC ? "quic " : "", id, verdict, reason,
            (unsigned long long)latency_ms);
}

static void dsy_log_attempt(const struct dsy_sess *s, const char *verdict, const char *reason, uint64_t latency_ms) {
    int pinned = s->path == DP_PINNED;
    dsy_log_line(s->cat.sni, pinned ? "pinned " : "", s->cat.proto, pinned ? s->cat.order[0] : dsy_cur_id(s), verdict,
                 reason, latency_ms);
}

static void dsy_log_dial(const char *sni, const char *why, uint64_t ms) {
    char host[256];
    fprintf(stderr, "tunvless[debug]: desync %s: dial failed (%s) in %llu ms\n", dsy_safe_host(sni, host, sizeof host),
            why ? why : "local", (unsigned long long)ms);
}

static void dsy_relearn(struct dsy_sess *s) {
    uint8_t id;
    if (!dsymem_learned(g_mem, s->cat.proto, s->cat.sni, dsy_now_s(), &id))
        dsylearn_submit(s->cat.proto, s->cat.sni, s->addr, s->port, dsy_now_ms());
}

static void dsy_handshake_lost(struct dsy_sess *s, uint64_t ms) {
    if (!s->hs_failed) return;
    dsy_log_line(s->cat.sni, "", DSY_TCP, s->hs_failed, "loss", s->hs_why, ms);
    dsymem_record(g_mem, DSY_TCP, s->cat.sni, s->hs_failed, 0, 0, s->hs_why, dsy_now_s());
    s->hs_failed = 0;
    dsy_relearn(s);
}

static void dsy_cat_fail(struct dsy_sess *s, const char *reason) {
    uint64_t lat = strcmp(reason, "play") != 0 && s->arm_ms ? dsy_now_ms() - s->arm_ms : 0;
    dsy_log_attempt(s, "loss", reason, lat);
    dsycat_verdict(&s->cat, 0, 0, reason, dsy_now_s());
    if (s->path == DP_LEARNED) dsy_relearn(s);
}

static void dsy_heard(uint64_t at_ms) {
    if ((int32_t)((uint32_t)at_ms - __atomic_load_n(&g_heard_ms, __ATOMIC_RELAXED)) > 0)
        __atomic_store_n(&g_heard_ms, (uint32_t)at_ms, __ATOMIC_RELAXED);
}

static uint64_t dsy_next_look(uint64_t now_ms) { return (now_ms / DSY_WATCH_TICK_MS + 1) * DSY_WATCH_TICK_MS; }

static void dsy_cat_win(struct dsy_sess *s, uint32_t latency_ms) {
    dsy_log_attempt(s, "win", "ok", latency_ms);
    if (s->cat.proto == DSY_TCP) {
        s->watch = 1;
        s->won = s->path == DP_PINNED ? s->cat.order[0] : dsy_cur_id(s);
        s->rtos = s->proven = s->proven_at = 0;
        s->line = __atomic_load_n(&g_line, __ATOMIC_RELAXED);
        s->won_ms = dsy_now_ms();
        s->look_ms = dsy_next_look(s->won_ms);
        dsy_heard(s->won_ms);
    }
    dsycat_verdict(&s->cat, 1, latency_ms, "ok", dsy_now_s());
}

static int dsy_tcp_info(int fd, struct tcp_info *ti) {
    socklen_t tl = sizeof *ti;
    memset(ti, 0, sizeof *ti);
    return getsockopt(fd, IPPROTO_TCP, TCP_INFO, ti, &tl);
}

static void dsy_listen(const struct dsy_sess *s, uint64_t now_ms) {
    static __thread uint64_t due_ms;
    struct tcp_info ti;
    if (now_ms < due_ms) return;
    if (dsy_tcp_info(s->fd, &ti) == 0) dsy_heard(now_ms - ti.tcpi_last_ack_recv);
    due_ms = now_ms + DSY_LISTEN_MS;
}

static int dsy_frozen(struct dsy_sess *s, uint64_t now_ms) {
    struct tcp_info ti;
    if (dsy_tcp_info(s->fd, &ti) != 0 || s->line != __atomic_load_n(&g_line, __ATOMIC_RELAXED)) return s->watch = 0;
    dsy_heard(now_ms - ti.tcpi_last_ack_recv);
    uint32_t sent_ms = (uint32_t)now_ms - ti.tcpi_last_data_sent;
    if (ti.tcpi_retransmits < s->rtos) s->proven = s->proven_at = 0;
    s->rtos = ti.tcpi_retransmits;
    if (!s->rtos) {
        if (now_ms >= s->won_ms + DSY_WATCH_MS) s->watch = 0;
        return 0;
    }
    if (s->proven_at != s->rtos && (int32_t)(__atomic_load_n(&g_heard_ms, __ATOMIC_RELAXED) - sent_ms) > 0) {
        s->proven_at = s->rtos;
        s->proven++;
    }
    return s->rtos >= DSY_FROZEN_RTOS && s->proven >= DSY_FROZEN_PROVEN;
}

static int dsy_froze(struct dsy_sess *s) {
    int pinned = s->path == DP_PINNED;
    s->watch = 0;
    dsy_log_line(s->cat.sni, pinned ? "pinned " : "", DSY_TCP, s->won, "loss", "freeze", dsy_now_ms() - s->won_ms);
    if (pinned) {
        if (g_fallback_mark) dsymem_pin_froze(g_mem, s->cat.sni, s->won, dsy_now_s());
        return SEND_OK;
    }
    dsymem_froze(g_mem, DSY_TCP, s->cat.sni, s->won, dsy_now_s());
    dsy_relearn(s);
    s->phase = PH_DEAD;
    return SEND_FATAL;
}

static enum dsy_act dsy_step(struct dsy_sess *s, enum dsy_ev ev) {
    if (dsy_now_ms() >= s->flow_due_ms) s->fsm.attempts_left = 1;
    return dsy_fsm_step(&s->fsm, ev);
}

static int dsy_fallback_up(void) { return __atomic_load_n(&g_fallback_up, __ATOMIC_SEQ_CST); }

static void dsy_drop_fd(struct dsy_sess *s) {
    if (s->fd < 0) return;
    close(s->fd);
    s->fd = -1;
}

static void dsy_log_fallback(const struct dsy_sess *s, const char *verdict, const char *reason) {
    char host[256];
    fprintf(stderr, "tunvless[debug]: desync %s: fallback %s (%s) in %llu ms\n",
            dsy_safe_host(s->cat.sni, host, sizeof host), verdict, reason,
            (unsigned long long)(s->arm_ms ? dsy_now_ms() - s->arm_ms : 0));
}

static void dsy_enter_race(struct dsy_sess *s) {
    char sni[sizeof s->cat.sni];
    memcpy(sni, s->cat.sni, sizeof sni);
    dsycat_begin(&s->cat, g_mem, s->udp ? DSY_QUIC : DSY_TCP, sni, dsy_now_s());
    s->cat_active = 1;
    s->fsm.attempts_left = s->cat.attempts;
    s->flow_due_ms = s->end_ms = dsy_now_ms() + DSY_FLOW_DEADLINE_MS + DSY_TRIAL_MS;
    s->path = DP_RACE;
}

static int dsy_to_fallback(struct dsy_sess *s) {
    dsy_drop_fd(s);
    if (s->cat_active) {
        dsycat_end(&s->cat);
        s->cat_active = 0;
    }
    s->path = DP_FALLBACK;
    s->replay = RP_FALL;
    return SEND_REDIAL;
}

static int dsy_qshut(struct dsy_sess *s) {
    free(s->q);
    s->q = NULL;
    s->phase = PH_REFUSE;
    s->replay = RP_NONE;
    s->deferred = 1;
    return SEND_REDIAL;
}

static int dsy_fallback_lost(struct dsy_sess *s, const char *reason) {
    dsy_log_fallback(s, "loss", reason);
    dsy_drop_fd(s);
    if (s->pinned || (s->udp && s->q && dsymem_closed(g_mem, s->cat.sni, dsy_now_s()))) {
        if (!s->udp) {
            s->phase = PH_DEAD;
            return SEND_FATAL;
        }
        return dsy_qshut(s);
    }
    dsy_enter_race(s);
    s->replay = RP_PLAY;
    return SEND_REDIAL;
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
        s->replay = RP_PLAY;
        return SEND_REDIAL;
    }
    if (act == DSY_ACT_FAIL_RESET) dsy_reset_node(s);
    s->phase = PH_DEAD;
    return SEND_FATAL;
}

static int dsy_after_loss(struct dsy_sess *s, enum dsy_ev ev);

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

static void dsy_drop_tail(struct dsy_sess *s) {
    free(s->tail);
    s->tail = NULL;
    s->tail_n = 0;
    s->tail_off = 0;
}

static int dsy_flush_tail(struct dsy_sess *s) {
    while (s->tail_off < s->tail_n) {
        ssize_t w = send(s->fd, s->tail + s->tail_off, s->tail_n - s->tail_off, MSG_NOSIGNAL);
        if (w > 0) {
            s->tail_off += (size_t)w;
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 1;
        return -1;
    }
    dsy_drop_tail(s);
    return 0;
}

static int dsy_keep_tail(struct dsy_sess *s, const unsigned char *d, size_t n) {
    s->tail = malloc(n);
    if (!s->tail) {
        s->phase = PH_DEAD;
        return SEND_FATAL;
    }
    memcpy(s->tail, d, n);
    s->tail_n = n;
    s->tail_off = 0;
    return SEND_OK;
}

static int dsy_out_pending(const struct dsy_sess *s) {
    return s->out_off < s->out_end || s->post_off < s->post_n || s->tail_off < s->tail_n;
}

static int dsy_passthru(struct dsy_sess *s) {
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

static int dsy_must_play(struct dsy_sess *s) {
    uint8_t id, cur = dsy_cur_id(s);
    return s->path == DP_PINNED || dsymem_own_leads(g_mem, s->cat.sni, cur, dsy_now_s()) ||
           (dsymem_learned(g_mem, DSY_TCP, s->cat.sni, dsy_now_s(), &id) && id == cur);
}

static void dsy_keep_awake(int fd, const struct dsy_profile *p) {
    int on = 1, gap = DSY_KEEP_S, probes = DSY_KEEP_PROBES, odd = 0;
    for (int i = 0; i < p->nstages; i++) odd |= p->stage[i].odd.ack;
    if (!odd) return;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &gap, sizeof gap);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &gap, sizeof gap);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof probes);
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
}

static void dsy_log_skip(const struct dsy_sess *s, uint8_t id, int rc) {
    char host[256], name[48] = "?", why[48] = "";
    dsystrat_id(DSY_TCP, id, name, sizeof name);
    if (rc == 0) snprintf(why, sizeof why, ", no time is left for its warm-up");
    else if (rc == DSY_ENOTTL) snprintf(why, sizeof why, ", the server answered with ttl %u", s->at.ttl);
    else if (rc > 0) snprintf(why, sizeof why, ", its handshake failed: %.20s", dsycat_dial_reason(rc) ? dsycat_dial_reason(rc) : "local");
    fprintf(stderr, "tunvless[debug]: desync %s: strategy %s skipped%s\n", dsy_safe_host(s->cat.sni, host, sizeof host), name, why);
}

static int dsy_play_current(struct dsy_sess *s) {
    s->fsm.st = DSY_PLAYED;
    for (;;) {
        struct dsy_profile prof;
        if (dsy_opens(s, &prof) != s->opened) {
            dsy_drop_fd(s);
            s->replay = RP_PLAY;
            return SEND_REDIAL;
        }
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
                return dsy_after_loss(s, DSY_EV_PLAY_FAIL);
            }
            dsy_arm(s);
            return SEND_OK;
        }
        dsy_set_block(s->fd);
        int rc = dsy_play(s->fd, g_mark, &s->at, s->flight, s->flight_n, &prof);
        dsy_set_nonblock(s->fd);
        if (rc == DSY_ELATE && !s->redialed && dsy_must_play(s)) {
            s->redialed = 1;
            return dsy_retry_or_fail(s, DSY_ACT_RETRY);
        }
        if (dsy_play_skipped(rc)) {
            if (s->path == DP_PINNED) {
                dsy_cat_fail(s, "play");
                return dsy_after_loss(s, DSY_EV_PLAY_FAIL);
            }
            dsy_log_skip(s, id, rc);
            dsymem_skipped(g_mem, id, rc == DSY_ENOTTL, dsy_now_s());
            if (s->path == DP_LEARNED && dsy_fallback_up()) return dsy_to_fallback(s);
            s->cat.cur++;
            continue;
        }
        s->cat.tried++;
        if (rc == 0) {
            s->out_off = s->flight_n;
            s->out_end = s->flight_n;
            dsy_keep_awake(s->fd, &prof);
            dsy_arm(s);
            return SEND_OK;
        }
        dsy_cat_fail(s, "play");
        return dsy_after_loss(s, DSY_EV_PLAY_FAIL);
    }
}

static int dsy_after_loss(struct dsy_sess *s, enum dsy_ev ev) {
    if (s->path == DP_PINNED) return dsy_fallback_up() ? dsy_to_fallback(s) : dsy_retry_or_fail(s, DSY_ACT_FAIL_RESET);
    if (s->path == DP_LEARNED) {
        if (dsy_fallback_up()) return dsy_to_fallback(s);
        s->path = DP_RACE;
    }
    return dsy_retry_or_fail(s, dsy_step(s, ev));
}

static int dsy_fallback_send(struct dsy_sess *s, uint64_t t0) {
    s->out_off = 0;
    s->out_end = s->flight_n;
    dsy_arm(s);
    s->arm_ms = t0;
    s->trial_due_ms = t0 + DSY_TRIAL_MS;
    if (dsy_flush_out(s) < 0) return dsy_fallback_lost(s, "send");
    return SEND_OK;
}

static int dsy_qpass(struct dsy_sess *s);
static int dsy_qplay(struct dsy_sess *s);
static int dsy_qfall_send(struct dsy_sess *s, uint64_t t0);
static int dsy_play_pinned(struct dsy_sess *s, const char *sni, uint8_t slot);
static int dsy_qafter_loss(struct dsy_sess *s);
static int dsy_vconnect(struct dsy_sess *s, int timeout_s);

static void dsy_dial_loss(const char *sni, int rc, uint64_t lat) {
    const char *why = dsycat_dial_reason(rc);
    if (!why) {
        dsy_log_dial(sni, NULL, lat);
        return;
    }
    dsy_log_line(sni, "", DSY_TCP, 0, "loss", why, lat);
    dsymem_record_host(g_mem, DSY_TCP, sni, 0, 0, (uint32_t)lat, why, dsy_now_s());
}

static int dsy_connect(const void *ctx, void *sess, int timeout_s) {
    (void)ctx;
    struct dsy_sess *s = sess;
    if (s->replay == RP_VOICE) return dsy_vconnect(s, timeout_s);
    for (;;) {
        uint64_t t0 = dsy_now_ms();
        if (s->deferred && !s->replay) return 0;
        if (!s->replay || s->deferred) s->dial_ms = t0;
        uint8_t how = s->replay;
        struct dsy_profile opens;
        s->opened = how == RP_PLAY ? dsy_opens(s, &opens) : 0;
        while (s->opened && dsy_warms(&opens) && dsy_warm_ms(s) < DSYHS_WARM_LEAST_MS) {
            dsy_log_skip(s, s->opened, 0);
            s->cat.cur++;
            s->opened = dsy_opens(s, &opens);
        }
        if (s->opened && dsy_warms(&opens)) s->flow_due_ms = s->end_ms - DSY_TRIAL_MS;
        int dr = how == RP_FALL ? dsy_dial(s, DSY_TRIAL_MS / 1000, g_fallback_mark, NULL)
                                : dsy_dial(s, timeout_s, 0, s->opened ? &opens : NULL);
        if (dr != 0 && s->opened && s->path != DP_PINNED) {
            int lost = dsycat_dial_reason(dr) != NULL;
            if (lost) {
                s->hs_failed = s->opened;
                s->hs_why = dsy_warms(&opens) ? "warm-up" : "connect";
            } else {
                dsymem_skipped(g_mem, s->opened, dr > 0 || dr == DSY_ENOTTL, dsy_now_s());
            }
            if (lost && s->at.alive) dsy_handshake_lost(s, dsy_now_ms() - t0);
            else dsy_log_skip(s, s->opened, dr);
            s->hs_off = 1;
            if (s->path == DP_LEARNED && dsy_fallback_up()) dsy_to_fallback(s);
            else if (s->path == DP_LEARNED) s->path = DP_RACE;
            if (lost && s->path == DP_RACE && s->cat.tried && dsy_now_ms() >= s->flow_due_ms) return dr;
            continue;
        }
        if (dr == 0 && how != RP_FALL && !s->opened) dsy_handshake_lost(s, 0);
        if (dr != 0) {
            if (how == RP_FALL) {
                s->arm_ms = t0;
                if (dsy_fallback_lost(s, "connect") != SEND_REDIAL) return dr;
                continue;
            }
            if (s->path == DP_PINNED) {
                const char *why = s->opened ? dsycat_open_reason(&opens, dr) : dsycat_dial_reason(dr);
                dsy_log_attempt(s, "loss", why ? why : dr < 0 ? "play" : "local", dsy_now_ms() - t0);
                if (dsy_fallback_up()) {
                    dsy_to_fallback(s);
                    continue;
                }
                if (!s->udp) return dr < 0 ? ECONNRESET : dr;
                dsy_qshut(s);
                continue;
            }
            if (s->udp) {
                if (how == RP_PLAY && s->path == DP_LEARNED && dsy_fallback_up()) {
                    dsy_to_fallback(s);
                    continue;
                }
                return dr;
            }
            if (s->deferred || (s->dfb && s->cat.sni[0])) {
                if (s->cat.sni[0]) dsy_dial_loss(s->cat.sni, dr, dsy_now_ms() - t0);
                if (how == RP_PLAY && s->path == DP_LEARNED) dsy_relearn(s);
                if (how == RP_PLAY && s->path == DP_LEARNED && dsy_fallback_up()) {
                    dsy_to_fallback(s);
                    continue;
                }
            } else if (s->replay) {
                dsy_log_dial(s->cat.sni, dsycat_dial_reason(dr), dsy_now_ms() - t0);
            }
            return dr;
        }
        if (!how) return 0;
        s->replay = RP_NONE;
        if (how != RP_FALL) s->deferred = 0;
        if (how == RP_DIAL) return 0;
        int r = s->udp ? (how == RP_PASS ? dsy_qpass(s) : how == RP_FALL ? dsy_qfall_send(s, t0) : dsy_qplay(s))
                       : how == RP_PASS ? dsy_passthru(s) : how == RP_FALL ? dsy_fallback_send(s, t0) : dsy_play_current(s);
        if (r == SEND_OK) return 0;
        if (r == SEND_REDIAL) continue;
        if (s->fd >= 0) {
            close(s->fd);
            s->fd = -1;
        }
        return ECONNRESET;
    }
}

static int dsy_pin(enum dsy_proto p, const char *sni, uint8_t *slot) {
    uint8_t tcp, quic;
    if (dsypin_count() == 0 || !dsypin_lookup(sni, &tcp, &quic)) return 0;
    *slot = p == DSY_QUIC ? quic : tcp;
    return *slot != DSYPIN_AUTO;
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
    uint8_t slot;
    if (dsy_pin(DSY_TCP, sni, &slot)) return;
    dsy_dial_loss(sni, rc, s->dial_ms ? dsy_now_ms() - s->dial_ms : 0);
}

static void dsy_take(void *dst, void *src) {
    struct dsy_sess *d = dst, *s = src;
    d->fd = s->fd;
    d->at = s->at;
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
    free(s->voice);
    s->voice = NULL;
    free(s->flight);
    s->flight = NULL;
    s->flight_n = 0;
    dsy_drop_tail(s);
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
    s->tail = NULL;
    s->tail_n = 0;
    s->tail_off = 0;
    s->cat_active = 0;
    s->replay = RP_NONE;
    s->deferred = 0;
    s->dfb = 0;
    s->path = DP_RACE;
    s->pinned = 0;
    s->redialed = 0;
    s->opened = 0;
    s->hs_failed = 0;
    s->hs_off = 0;
    s->watch = 0;
    s->udp = 0;
    s->q = NULL;
    s->voice = NULL;
    s->fresh = 0;
    s->phase = PH_HOLD;
}

static int dsy_fd(const void *sess) { return ((const struct dsy_sess *)sess)->fd; }

static int dsy_has_data(const void *sess) {
    (void)sess;
    return 0;
}

static int dsy_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp, int quic) {
    (void)ctx;
    (void)quic;
    struct dsy_sess *s = sess;
    free(s->flight);
    s->flight = NULL;
    free(s->q);
    s->q = NULL;
    free(s->voice);
    s->voice = NULL;
    dsy_drop_tail(s);
    s->udp = (uint8_t)(udp != 0);
    s->fresh = (uint8_t)(udp && !k->v6);
    if (udp && !k->v6 && k->dport == 443) {
        s->q = malloc(sizeof *s->q);
        if (!s->q) return -1;
        s->q->nheld = 0;
        memset(&s->q->cr, 0, sizeof s->q->cr);
    }
    if (!k->v6 && !udp) {
        s->flight = malloc(DSY_FLIGHT_CAP);
        if (!s->flight) return -1;
    }
    s->flight_n = 0;
    s->out_off = 0;
    s->out_end = 0;
    s->post_n = 0;
    s->post_off = 0;
    s->v6 = k->v6;
    s->port = k->dport;
    s->sport = k->sport;
    s->phase = (udp ? s->q != NULL : !k->v6) ? PH_HOLD : PH_PASS;
    s->cat_active = 0;
    memset(&s->cat, 0, sizeof s->cat);
    s->replay = RP_NONE;
    s->dfb = (uint8_t)(g_fallback_mark && !k->v6 && (!udp || s->q));
    s->deferred = s->dfb;
    s->path = DP_RACE;
    s->pinned = 0;
    s->redialed = 0;
    s->opened = 0;
    s->fsm.st = k->v6 ? DSY_PASS : DSY_HOLD;
    s->fsm.attempts_left = 1;
    s->hold_due_ms = dsy_now_ms() + DSY_HELLO_TIMEOUT_MS;
    s->flow_due_ms = dsy_now_ms() + DSY_FLOW_DEADLINE_MS;
    s->end_ms = s->flow_due_ms + DSY_TRIAL_MS;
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

static void dsy_vlog(const struct dsy_sess *s, const char *verdict, const char *why) {
    struct dsyv_decoy d;
    dsyv_decoy(s->voice->kind, s->voice->at, &d);
    fprintf(stderr, "tunvless[debug]: desync %s: voice %s%s %s (%s) in %llu ms\n", dsyv_name(s->voice->kind),
            s->voice->fall ? "" : "strategy ", s->voice->fall ? "fallback" : d.name, verdict, why,
            (unsigned long long)(dsy_now_ms() - s->arm_ms));
}

static void dsy_vdone(struct dsy_sess *s) {
    if (s->voice->fall) s->path = DP_FALLBACK;
    free(s->voice);
    s->voice = NULL;
    s->phase = PH_PASS;
}

static int dsy_vlost(struct dsy_sess *s, const char *why) {
    struct dsy_voice *v = s->voice;
    dsy_vlog(s, "loss", why);
    if (v->fall) {
        v->fall = 0;
    } else {
        if (++v->tried < DSYV_N) v->at = (uint8_t)dsyv_turn(v->first, v->tried);
    }
    if (!v->fell && v->tried >= DSYV_ROUND && dsy_fallback_up()) {
        v->fall = v->fell = 1;
    } else if (v->tried == DSYV_N) {
        dsy_vdone(s);
        return SEND_OK;
    }
    dsy_drop_fd(s);
    s->replay = RP_VOICE;
    return SEND_REDIAL;
}

static int dsy_vfailed(struct dsy_sess *s, const char *why) {
    if (s->voice->kind != DSYV_WIREGUARD) return dsy_vlost(s, why);
    s->phase = PH_PLAYED;
    return SEND_OK;
}

static int dsy_vplay(struct dsy_sess *s) {
    struct dsy_voice *v = s->voice;
    struct dsyv_decoy d;
    s->arm_ms = dsy_now_ms();
    dsyv_id(v->kind, v->d, v->id);
    if (v->fall) {
        if (!dsy_fallback_up()) return dsy_vlost(s, "down");
        if (dsy_usend_raw(s->fd, v->d, v->n) == SEND_FATAL) return dsy_vlost(s, "send");
        dsy_vlog(s, "takes it", "sent");
        if (v->kind != DSYV_WIREGUARD) dsy_vdone(s);
        else s->phase = PH_PLAYED;
        return SEND_OK;
    }
    dsyv_decoy(v->kind, v->at, &d);
    for (int i = 0; i < d.repeats; i++)
        if (dsy_usend_raw(s->fd, d.d, d.n) != SEND_OK) return dsy_vfailed(s, "play");
    if (dsy_usend_raw(s->fd, v->d, v->n) != SEND_OK) return dsy_vfailed(s, "play");
    s->trial_due_ms = s->arm_ms + DSYV_WINDOW_MS;
    s->phase = PH_PLAYED;
    return SEND_OK;
}

static int dsy_vconnect(struct dsy_sess *s, int timeout_s) {
    for (;;) {
        s->replay = RP_NONE;
        s->arm_ms = dsy_now_ms();
        int dr = dsy_dial(s, timeout_s, s->voice->fall ? g_fallback_mark : 0, NULL);
        int r = dr ? dsy_vlost(s, "connect") : dsy_vplay(s);
        if (r != SEND_REDIAL) return dr;
    }
}

static int dsy_vhold(struct dsy_sess *s, enum dsyv_kind k, const unsigned char *d, size_t n) {
    struct dsy_voice *v = malloc(sizeof *v);
    if (!v) return dsy_usend_raw(s->fd, d, n);
    uint8_t first = (uint8_t)dsyv_first(k);
    *v = (struct dsy_voice){.kind = k, .first = first, .at = first, .n = n};
    memcpy(v->d, d, n);
    s->voice = v;
    free(s->q);
    s->q = NULL;
    s->dfb = 0;
    if (s->deferred) {
        s->deferred = 0;
        s->replay = RP_VOICE;
        return SEND_REDIAL_TAKEN;
    }
    return dsy_vplay(s) == SEND_REDIAL ? SEND_REDIAL_TAKEN : SEND_OK;
}

static int dsy_vsend(struct dsy_sess *s, const unsigned char *d, size_t n) {
    struct dsy_voice *v = s->voice;
    if (dsyv_asks(d, n) != v->kind) return SEND_OK;
    memcpy(v->d, d, n);
    v->n = n;
    if (v->kind != DSYV_WIREGUARD) return SEND_OK;
    if (!v->fall && v->tried == DSYV_N - 1) {
        v->tried = -1;
        v->fell = 0;
    }
    return dsy_vlost(s, "silent") == SEND_REDIAL ? SEND_REDIAL_TAKEN : SEND_OK;
}

static int dsy_vdue(struct dsy_sess *s, uint64_t now_ms, int *next_ms) {
    if (s->voice->kind == DSYV_WIREGUARD) {
        *next_ms = -1;
        return SEND_OK;
    }
    if (now_ms < s->trial_due_ms) {
        *next_ms = (int)(s->trial_due_ms - now_ms);
        return SEND_OK;
    }
    *next_ms = -1;
    return dsy_vlost(s, "silent");
}

static int dsy_vread(struct dsy_sess *s, const unsigned char *d, ssize_t r, size_t *got) {
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        return dsy_vfailed(s, "icmp") == SEND_REDIAL ? SEND_REDIAL : 0;
    }
    if (!dsyv_answers(s->voice->kind, s->voice->id, d, (size_t)r)) return 0;
    dsy_vlog(s, "win", "ok");
    if (!s->voice->fall) dsyv_won(s->voice->kind, s->voice->at);
    dsy_vdone(s);
    *got = (size_t)r;
    return 0;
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
    struct dsy_quic *q = s->q;
    int rc = SEND_OK;
    for (int i = 0; q && i < q->nheld && rc != SEND_FATAL; i++) rc = dsy_usend_raw(s->fd, q->held[i], q->held_n[i]);
    dsy_qdone(s);
    if (rc == SEND_FATAL) s->phase = PH_DEAD;
    return rc == SEND_FATAL ? SEND_FATAL : SEND_OK;
}

static int dsy_qsend(struct dsy_sess *s, const struct dsy_qplan *plan) {
    int rc = dsy_udp_send(s->fd, g_mark, plan, s->sock_ttl);
    for (int i = 0; i < s->q->nheld && !rc; i++)
        if (!s->q->init[i] && dsy_usend_raw(s->fd, s->q->held[i], s->q->held_n[i]) == SEND_FATAL) rc = -1;
    return rc;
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
        int slot;
        if (!dsycat_qnext(&s->cat, &slot)) {
            free(plan);
            if (s->path == DP_PINNED) {
                if (s->cat.tried == 0) dsy_log_attempt(s, "loss", "play", 0);
                return dsy_qafter_loss(s);
            }
            if (s->cat.tried == 0) return dsy_qpass(s);
            dsy_qdone(s);
            return SEND_OK;
        }
        if (dsyq_slot_plan(slot, held, held_n, nh, s->sock_ttl, mtu, plan) != 0) {
            if (s->path != DP_PINNED) dsymem_skipped(g_mem, (uint8_t)slot, 1, dsy_now_s());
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
            free(plan);
            dsy_cat_fail(s, "play");
            return dsy_qafter_loss(s);
        }
        free(plan);
        s->trial_due_ms = s->arm_ms + DSYQ_WINDOW_MS;
        s->phase = PH_PLAYED;
        return SEND_OK;
    }
}

static int dsy_qsettle(struct dsy_sess *s, uint8_t how) {
    s->replay = how;
    s->phase = PH_WAIT;
    s->hold_due_ms = dsy_now_ms() + 1;
    return SEND_OK;
}

static int dsy_qdeny(struct dsy_sess *s) {
    dsy_qdone(s);
    s->phase = PH_DEAD;
    return SEND_REFUSE;
}

static int dsy_qrefuse(struct dsy_sess *s, const char *sni) {
    char host[256];
    fprintf(stderr, "tunvless[debug]: desync %s: quic closed, refused\n", dsy_safe_host(sni, host, sizeof host));
    return dsy_qdeny(s);
}

static int dsy_qfall_send(struct dsy_sess *s, uint64_t t0) {
    struct dsy_quic *q = s->q;
    s->arm_ms = t0;
    s->trial_due_ms = t0 + DSY_TRIAL_MS;
    s->phase = PH_PLAYED;
    s->fb_gen = __atomic_load_n(&g_fallback_gen, __ATOMIC_SEQ_CST);
    if (!dsy_fallback_up()) return dsy_fallback_lost(s, "down");
    for (int i = 0; i < q->nheld; i++)
        if (dsy_usend_raw(s->fd, q->held[i], q->held_n[i]) == SEND_FATAL) return dsy_fallback_lost(s, "send");
    return SEND_OK;
}

static int dsy_quic_spent(const char *name) {
    return dsymem_closed(g_mem, name, dsy_now_s()) || dsylearn_spent(DSY_QUIC, name, dsy_now_ms());
}

static int dsy_quic_yields(const char *name) {
    uint8_t slot;
    if (!dsy_fallback_up() || dsy_pin(DSY_QUIC, name, &slot) || dsymem_fb_silent_on(g_mem, name)) return 0;
    if (dsymem_learned(g_mem, DSY_QUIC, name, dsy_now_s(), &slot) || !dsy_quic_spent(name)) return 0;
    if (dsy_pin(DSY_TCP, name, &slot))
        return slot != DSYPIN_LOST && slot != DSYPIN_CLASH && !dsymem_pin_frozen(g_mem, name, slot, dsy_now_s());
    return !dsymem_any_frozen(g_mem, DSY_TCP, name, dsy_now_s()) &&
           dsymem_learned(g_mem, DSY_TCP, name, dsy_now_s(), &slot);
}

static int dsy_qchoose(struct dsy_sess *s, const char *sni) {
    memset(&s->cat, 0, sizeof s->cat);
    s->cat.proto = DSY_QUIC;
    snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sni);
    for (char *p = s->cat.sni; *p; p++) *p = (char)tolower((unsigned char)*p);
    int up = dsy_fallback_up();
    uint8_t id;
    int learned = 0;
    if (dsymem_fb_silent_on(g_mem, s->cat.sni)) return dsy_qrefuse(s, sni);
    if (dsy_quic_yields(s->cat.sni)) {
        dsylearn_submit(DSY_QUIC, s->cat.sni, s->addr, s->port, dsy_now_ms());
        return dsy_qrefuse(s, sni);
    }
    if (dsymem_closed(g_mem, s->cat.sni, dsy_now_s())) {
        if (!up) return dsy_qrefuse(s, sni);
    } else {
        learned = dsymem_learned(g_mem, DSY_QUIC, s->cat.sni, dsy_now_s(), &id);
    }
    if (!learned && up) {
        dsylearn_submit(DSY_QUIC, s->cat.sni, s->addr, s->port, dsy_now_ms());
        if (dsy_quic_spent(s->cat.sni) && !dsy_pin(DSY_TCP, s->cat.sni, &id) &&
            !dsymem_learned(g_mem, DSY_TCP, s->cat.sni, dsy_now_s(), &id))
            dsylearn_submit(DSY_TCP, s->cat.sni, s->addr, s->port, dsy_now_ms());
        dsy_to_fallback(s);
        return dsy_qsettle(s, RP_FALL);
    }
    dsy_enter_race(s);
    if (learned) {
        dsycat_front(&s->cat, id);
        s->cat.attempts++;
        s->path = DP_LEARNED;
    }
    return dsy_qsettle(s, RP_PLAY);
}

static int dsy_qagain(struct dsy_sess *s) {
    int slot;
    if (!dsycat_qnext(&s->cat, &slot)) return dsy_qplay(s);
    dsy_drop_fd(s);
    s->replay = RP_PLAY;
    return SEND_REDIAL;
}

static int dsy_qafter_loss(struct dsy_sess *s) {
    if (s->path == DP_PINNED) {
        if (dsy_fallback_up()) return dsy_to_fallback(s);
        dsy_qdone(s);
        s->phase = PH_REFUSE;
        return SEND_OK;
    }
    if (s->path == DP_LEARNED) {
        if (dsy_fallback_up()) return dsy_to_fallback(s);
        s->path = DP_RACE;
    }
    return dsy_qagain(s);
}

static int dsy_qdecide(struct dsy_sess *s) {
    struct dsy_quic *q = s->q;
    struct dsy_hello h;
    if (dsy_hello_parse_hs(q->cr.buf, 4 + (size_t)q->cr.ch_len, &h) != 1 || !h.has_host)
        return s->deferred ? dsy_qsettle(s, RP_PASS) : dsy_qpass(s);
    char sni[256];
    dsy_sni(&h, q->cr.buf, sni, sizeof sni);
    uint8_t slot;
    if (dsy_pin(DSY_QUIC, sni, &slot)) return dsy_play_pinned(s, sni, slot);
    if (s->dfb) return dsy_qchoose(s, sni);
    if (dsymem_closed(g_mem, sni, dsy_now_s())) return dsy_qrefuse(s, sni);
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
    if (!q->init[0] || r < 0) return s->deferred ? dsy_qsettle(s, RP_PASS) : dsy_qpass(s);
    if (r == 1) return dsy_qdecide(s);
    if (q->nheld == DSYQ_HELD_MAX) return s->deferred ? dsy_qsettle(s, RP_PASS) : dsy_qpass(s);
    return SEND_OK;
}

static int dsy_usend(struct dsy_sess *s, const unsigned char *d, size_t n) {
    if (s->voice) return dsy_vsend(s, d, n);
    if (s->fresh) {
        s->fresh = 0;
        enum dsyv_kind k = dsyv_asks(d, n);
        if (k != DSYV_NONE) return dsy_vhold(s, k, d, n);
    }
    switch (s->phase) {
    case PH_HOLD: {
        int r = dsy_qhold(s, d, n);
        return r == SEND_REDIAL ? SEND_REDIAL_TAKEN : r;
    }
    case PH_PLAYED:
        return s->path == DP_FALLBACK ? dsy_usend_raw(s->fd, d, n) : SEND_OK;
    case PH_PASS:
        return dsy_usend_raw(s->fd, d, n);
    case PH_WAIT:
        if (s->q && s->q->nheld < DSYQ_HELD_MAX && n <= sizeof s->q->held[0]) {
            int i = s->q->nheld++;
            memcpy(s->q->held[i], d, n);
            s->q->held_n[i] = n;
            s->q->init[i] = 0;
        }
        return SEND_OK;
    case PH_REFUSE:
        return SEND_REFUSE;
    default:
        return SEND_FATAL;
    }
}

static int dsy_udue(struct dsy_sess *s, uint64_t now_ms, int *next_ms) {
    if (s->voice) return dsy_vdue(s, now_ms, next_ms);
    if (s->fresh) {
        *next_ms = -1;
        return SEND_OK;
    }
    if (s->phase == PH_HOLD) {
        if (!s->q->nheld) {
            *next_ms = -1;
            return SEND_OK;
        }
        if (now_ms < s->hold_due_ms) {
            *next_ms = (int)(s->hold_due_ms - now_ms);
            return SEND_OK;
        }
        *next_ms = -1;
        if (s->deferred) {
            s->replay = RP_PASS;
            s->phase = PH_WAIT;
            return SEND_REDIAL;
        }
        return dsy_qpass(s);
    }
    if (s->phase == PH_WAIT) {
        if (now_ms < s->hold_due_ms) {
            *next_ms = (int)(s->hold_due_ms - now_ms);
            return SEND_OK;
        }
        *next_ms = -1;
        return SEND_REDIAL;
    }
    if (s->phase == PH_PLAYED) {
        if (now_ms < s->trial_due_ms) {
            *next_ms = (int)(s->trial_due_ms - now_ms);
            return SEND_OK;
        }
        if (s->path == DP_FALLBACK) {
            uint8_t id;
            if (s->pinned || __atomic_load_n(&g_fallback_gen, __ATOMIC_SEQ_CST) != s->fb_gen ||
                dsymem_learned(g_mem, DSY_QUIC, s->cat.sni, dsy_now_s(), &id)) {
                *next_ms = -1;
                return dsy_fallback_lost(s, "silent");
            }
            dsy_log_fallback(s, "loss", "silent");
            dsymem_fb_silent(g_mem, s->cat.sni, dsy_now_s());
            dsy_qdone(s);
            s->phase = PH_REFUSE;
            *next_ms = -1;
            return SEND_OK;
        }
        int soe = 0;
        socklen_t sl = sizeof soe;
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &soe, &sl) != 0) soe = 0;
        dsy_cat_fail(s, soe ? "icmp" : "silent");
        *next_ms = -1;
        return dsy_qafter_loss(s);
    }
    *next_ms = -1;
    return SEND_OK;
}

static int dsy_qheard(const struct dsy_sess *s, const unsigned char *d, size_t n) {
    struct dsy_qinit client;
    return dsyq_hdr(s->q->held[0], s->q->held_n[0], &client) == 0 && dsyq_heard(&client, d, n);
}

static int dsy_uread(struct dsy_sess *s, unsigned char *buf, size_t cap, size_t *got) {
    ssize_t r = recv(s->fd, buf, cap, 0);
    if (r > 0 && s->path != DP_FALLBACK && !(s->voice && s->voice->fall)) dsy_heard(dsy_now_ms());
    if (s->voice) return dsy_vread(s, buf, r, got);
    if (s->phase == PH_REFUSE) {
        *got = 0;
        return 0;
    }
    if (r >= 0) {
        if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) {
            dsy_log_fallback(s, "win", "ok");
            dsy_qdone(s);
        } else if (s->phase == PH_PLAYED && dsy_qheard(s, buf, (size_t)r)) {
            dsy_cat_win(s, (uint32_t)(dsy_now_ms() - s->arm_ms));
            dsy_qdone(s);
        }
        *got = (size_t)r;
        return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
    if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) return dsy_fallback_lost(s, "icmp");
    if (s->phase == PH_PLAYED) {
        dsy_cat_fail(s, "icmp");
        int rc = dsy_qafter_loss(s);
        return rc == SEND_OK ? 0 : rc == SEND_REDIAL ? SEND_REDIAL : -1;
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

static int dsy_play_or_defer(struct dsy_sess *s) {
    if (s->deferred) {
        s->replay = RP_PLAY;
        return SEND_REDIAL_TAKEN;
    }
    return dsy_play_current(s);
}

static int dsy_choose(struct dsy_sess *s, const char *sni) {
    memset(&s->cat, 0, sizeof s->cat);
    snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sni);
    for (char *p = s->cat.sni; *p; p++) *p = (char)tolower((unsigned char)*p);
    uint8_t id;
    int learned = dsymem_learned(g_mem, DSY_TCP, sni, dsy_now_s(), &id);
    if (!learned && dsy_fallback_up()) {
        dsylearn_submit(DSY_TCP, s->cat.sni, s->addr, s->port, dsy_now_ms());
        dsy_to_fallback(s);
        return SEND_REDIAL_TAKEN;
    }
    dsy_enter_race(s);
    if (learned) {
        dsycat_front(&s->cat, id);
        s->cat.attempts++;
        s->fsm.attempts_left = s->cat.attempts;
        s->path = DP_LEARNED;
    }
    return dsy_play_or_defer(s);
}

static int dsy_play_pinned(struct dsy_sess *s, const char *sni, uint8_t slot) {
    s->pinned = 1;
    if (slot == DSYPIN_LOST || slot == DSYPIN_CLASH) {
        char host[256];
        const char *end = s->udp ? "refused" : "reset";
        if (slot == DSYPIN_CLASH)
            fprintf(stderr, "tunvless[debug]: desync %s: pinned differently by two groups, %s\n",
                    dsy_safe_host(sni, host, sizeof host), end);
        else
            fprintf(stderr, "tunvless[debug]: desync %s: pinned %s strategy is not loaded, %s\n",
                    dsy_safe_host(sni, host, sizeof host), s->udp ? "quic" : "tcp", end);
        return s->udp ? dsy_qdeny(s) : dsy_retry_or_fail(s, DSY_ACT_FAIL_RESET);
    }
    dsycat_pin(&s->cat, s->udp ? DSY_QUIC : DSY_TCP, sni, slot);
    s->path = DP_PINNED;
    s->fsm.attempts_left = 1;
    if (!s->udp) return dsy_play_or_defer(s);
    return s->deferred ? dsy_qsettle(s, RP_PLAY) : dsy_qplay(s);
}

static int dsy_run_play(struct dsy_sess *s, const struct dsy_hello *h) {
    char sni[256];
    dsy_sni(h, s->flight, sni, sizeof sni);
    uint8_t slot;
    if (dsy_pin(DSY_TCP, sni, &slot)) return dsy_play_pinned(s, sni, slot);
    if (s->dfb) return dsy_choose(s, sni);
    dsycat_begin(&s->cat, g_mem, DSY_TCP, sni, dsy_now_s());
    s->cat_active = 1;
    s->fsm.attempts_left = s->cat.attempts;
    return dsy_play_current(s);
}

static int dsy_defer_pass(struct dsy_sess *s) {
    s->fsm.st = DSY_PASS;
    s->replay = RP_PASS;
    return SEND_REDIAL_TAKEN;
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
        size_t room = DSY_FLIGHT_CAP - s->flight_n - s->post_n;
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
        if (w >= 0) return dsy_keep_tail(s, d + w, n - (size_t)w);
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return SEND_AGAIN;
        return SEND_FATAL;
    }
    if (n == 0 && s->deferred && !s->flight_n) {
        s->replay = RP_DIAL;
        return SEND_REDIAL_TAKEN;
    }
    if (n == 0) return SEND_OK;
    if (n > DSY_FLIGHT_CAP - s->flight_n) return SEND_AGAIN;
    memcpy(s->flight + s->flight_n, d, n);
    s->flight_n += n;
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
        r = dsy_run_play(s, &h);
        return r == SEND_REDIAL ? SEND_REDIAL_TAKEN : r;
    case DSY_ACT_PASSTHRU:
        return s->deferred ? dsy_defer_pass(s) : dsy_passthru(s);
    default:
        s->phase = PH_DEAD;
        return SEND_FATAL;
    }
}

static int dsy_finish(const void *ctx, void *sess) {
    (void)ctx;
    struct dsy_sess *s = sess;
    if (s->deferred && !s->flight_n) s->deferred = 0;
    if (s->phase == PH_HOLD || s->udp) return SEND_OK;
    if (dsy_out_pending(s)) return SEND_AGAIN;
    s->watch = 0;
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
        if (s->deferred) {
            dsy_defer_pass(s);
            *next_ms = -1;
            return SEND_REDIAL;
        }
        if (dsy_passthru(s) == SEND_FATAL) {
            *next_ms = -1;
            return SEND_FATAL;
        }
    }
    if (s->phase == PH_RELAY && s->watch) {
        if (now_ms >= s->look_ms) {
            s->look_ms = dsy_next_look(now_ms);
            if (dsy_frozen(s, now_ms) && dsy_froze(s) != SEND_OK) {
                *next_ms = -1;
                return SEND_FATAL;
            }
        }
    } else if (s->phase == PH_RELAY && s->path != DP_FALLBACK) {
        dsy_listen(s, now_ms);
    }
    if (s->out_off < s->out_end) {
        int fr = dsy_flush_out(s);
        if (fr < 0) {
            *next_ms = -1;
            if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) return dsy_fallback_lost(s, "send");
            if (s->phase == PH_PLAYED && (s->path == DP_LEARNED || s->path == DP_PINNED)) {
                dsy_cat_fail(s, "play");
                return dsy_after_loss(s, DSY_EV_PLAY_FAIL);
            }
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
            *next_ms = -1;
            return SEND_FATAL;
        }
        if (fr == 1) {
            *next_ms = 0;
            return SEND_OK;
        }
    }
    if (s->tail_off < s->tail_n) {
        int fr = dsy_flush_tail(s);
        if (fr < 0) {
            *next_ms = -1;
            s->phase = PH_DEAD;
            return SEND_FATAL;
        }
        *next_ms = 0;
        return SEND_OK;
    }
    if (s->phase == PH_PLAYED) {
        if (now_ms >= s->trial_due_ms) {
            *next_ms = -1;
            if (s->path == DP_FALLBACK) return dsy_fallback_lost(s, "deadline");
            dsy_cat_fail(s, "deadline");
            return dsy_after_loss(s, DSY_EV_DEADLINE);
        }
        *next_ms = (int)(s->trial_due_ms - now_ms);
        return SEND_OK;
    }
    if (s->phase == PH_RELAY && s->watch) {
        *next_ms = s->look_ms > now_ms ? (int)(s->look_ms - now_ms) : 0;
        return SEND_OK;
    }
    *next_ms = -1;
    return SEND_OK;
}

static bool dsy_emit_top(const struct dsy_top *t, size_t keys, uint32_t req) {
    const char *via = NULL;
    bool learning = false;
    bool closed = t->closed;
    uint64_t retry_at = 0;
    bool yields = t->proto == DSY_QUIC && dsy_quic_yields(t->host);
    if (yields) {
        closed = true;
    } else if (g_fallback_mark) {
        int up = dsy_fallback_up();
        if (closed && up && !dsymem_fb_silent_on(g_mem, t->host)) closed = false;
        uint8_t id;
        if (dsymem_learned(g_mem, (enum dsy_proto)t->proto, t->host, dsy_now_s(), &id)) {
            via = "desync";
        } else if (up) {
            via = "fallback";
            dsylearn_via((enum dsy_proto)t->proto, t->host, dsy_now_ms(), &learning, &retry_at);
        }
    }
    char sid[48];
    if (dsystrat_id((enum dsy_proto)t->proto, t->id, sid, sizeof sid) != 0) return true;
    if (req)
        return ctl_emit_dsyrow(req, t->host, sid, t->wins, t->losses, t->at, t->seen, t->proto == DSY_QUIC, closed,
                               via, learning, retry_at);
    if (t->proto == DSY_QUIC) dsymem_tell_yields(g_mem, t->host, yields);
    ctl_emit_dsy(t->host, sid, t->wins, t->losses, t->at, t->seen, t->proto == DSY_QUIC, closed, via, learning,
                 retry_at, keys);
    return true;
}

static void dsy_emit_turned(const struct dsy_top *t, size_t n) {
    struct dsy_top quic;
    size_t keys = 0;
    for (size_t i = 0; dsy_fallback_up() && i < n; i++) {
        if (dsy_quic_yields(t[i].host) == dsymem_told_yields(g_mem, t[i].host) ||
            dsymem_top(g_mem, DSY_QUIC, t[i].host, &quic, dsy_now_s()) != 1)
            continue;
        if (!keys) keys = dsymem_keys(g_mem, dsy_now_s());
        dsy_emit_top(&quic, keys, 0);
    }
}

static void dsy_emit_stale(struct dsy_top *t, uint64_t now_ms) {
    static uint64_t began;
    static size_t at;
    if (!dsy_fallback_up()) return;
    if (!at) {
        if (!__atomic_exchange_n(&g_pins_new, 0, __ATOMIC_SEQ_CST) && now_ms - began < DSY_STALE_MS) return;
        began = now_ms;
    }
    size_t n = dsymem_told_rows(g_mem, &at, t, DSY_TICK_KEYS, dsy_now_s());
    dsy_emit_turned(t, n);
}

static void dsy_emit_tops(const struct dsy_top *t, size_t n) {
    size_t keys = n ? dsymem_keys(g_mem, dsy_now_s()) : 0;
    for (size_t i = 0; i < n; i++) dsy_emit_top(&t[i], keys, 0);
    dsy_emit_turned(t, n);
    if (n) g_own_due = 1;
}

static void dsy_emit_own(int afresh) {
    static struct dsy_own *own;
    static char (*last)[CTL_DSYOWN_LINE];
    int first = 1 + DSY_BUILTIN_N, n = dsystrat_count() - first;
    if (n <= 0) return;
    g_own_ms = dsy_now_ms();
    if (!own) own = calloc((size_t)n, sizeof *own);
    if (!last) last = calloc((size_t)n, sizeof *last);
    if (!own || !last) return;
    dsymem_owns(g_mem, first, n, own, dsy_now_s());
    for (int k = 0; k < n; k++) {
        char sid[48];
        if (afresh) last[k][0] = 0;
        if (dsystrat_id(dsystrat_quic(first + k) ? DSY_QUIC : DSY_TCP, first + k, sid, sizeof sid) == 0) ctl_emit_dsyown(sid, &own[k], last[k]);
    }
    g_own_due = 0;
}

static int dsy_may_save(void) { return g_mem_path[0] && !__atomic_load_n(&g_mem_keep, __ATOMIC_SEQ_CST); }

static void dsy_tick(uint64_t now_ms) {
    static uint64_t last;
    if (last && now_ms - last < DSY_TICK_MS) return;
    last = now_ms;
    pthread_mutex_lock(&g_emit_mu);
    if (g_fallback_mark) {
        static struct dsy_top *card;
        if (!card) card = malloc(sizeof *card * DSY_CARD_ROWS);
        if (card) {
            dsy_emit_tops(card, dsylearn_card(g_mem, card, DSY_CARD_ROWS, DSY_TICK_KEYS, dsy_now_s(), dsy_now_ms()));
            dsy_emit_stale(card, now_ms);
        }
    } else {
        struct dsy_top t[DSY_TICK_KEYS];
        dsy_emit_tops(t, dsymem_take_changed(g_mem, t, DSY_TICK_KEYS, dsy_now_s()));
    }
    if (g_own_ms && dsy_own_due(g_own_due, dsy_now_ms() - g_own_ms)) dsy_emit_own(0);
    pthread_mutex_unlock(&g_emit_mu);
    if (dsy_may_save()) dsymem_save_due(g_mem, g_mem_path, now_ms / 1000, dsy_now_s(), 0);
}

static int dsy_decoy_loss(struct dsy_sess *s) {
    dsy_cat_fail(s, "decoy");
    return dsy_after_loss(s, DSY_EV_READ_ERR) == SEND_REDIAL ? SEND_REDIAL : -1;
}

static int dsy_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data,
                    size_t *got) {
    struct dsy_sess *s = sess;
    *data = buf;
    *got = 0;
    if (s->udp) return dsy_uread(s, buf, cap, got);
    size_t held = s->answer_n;
    memcpy(buf, s->answer, held);
    if (held && s->phase == PH_RELAY) {
        s->answer_n = 0;
        *got = held;
        return 0;
    }
    ssize_t r = recv(s->fd, buf + held, cap - held, 0);
    if (r > 0) {
        size_t n = held + (size_t)r;
        if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) {
            dsy_log_fallback(s, "win", "ok");
            if (s->hs_failed) dsylearn_submit(DSY_TCP, s->cat.sni, s->addr, s->port, dsy_now_ms());
            s->phase = PH_RELAY;
            s->fsm.st = DSY_DONE;
        } else if (s->phase == PH_PLAYED) {
            int ours = dsy_hello_answered(s->flight, s->flight_n, buf, n);
            if (ours < 0) return dsy_decoy_loss(s);
            if (ours == 0 && n < sizeof s->answer) {
                memcpy(s->answer, buf, n);
                s->answer_n = (uint8_t)n;
                return 0;
            }
            enum dsy_ev ev = buf[0] == 0x15 ? DSY_EV_SRV_ALERT : DSY_EV_SRV_DATA;
            if (ev == DSY_EV_SRV_ALERT && s->path == DP_LEARNED && dsy_fallback_up()) {
                dsy_cat_fail(s, "alert");
                return dsy_to_fallback(s);
            }
            uint32_t lat = (uint32_t)(dsy_now_ms() - s->arm_ms);
            enum dsy_act act = dsy_fsm_step(&s->fsm, ev);
            if (act == DSY_ACT_WIN) {
                dsy_cat_win(s, lat);
                s->phase = PH_RELAY;
            } else if (act == DSY_ACT_SEAL_PASS) {
                dsy_cat_fail(s, "alert");
                if (s->path == DP_PINNED) return dsy_after_loss(s, DSY_EV_SRV_ALERT) == SEND_REDIAL ? SEND_REDIAL : -1;
                s->phase = PH_SEAL;
            }
        } else if (s->phase == PH_HOLD) {
            dsy_fsm_step(&s->fsm, DSY_EV_SRV_DATA);
            s->out_off = 0;
            s->out_end = s->flight_n;
            s->phase = PH_PASS;
            if (dsy_flush_out(s) < 0) return -1;
        }
        s->answer_n = 0;
        *got = n;
        return 0;
    }
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    if (r == 0 && (s->phase == PH_PASS || s->phase == PH_RELAY)) return READ_CLOSED;
    if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) return dsy_fallback_lost(s, "rst");
    if (s->phase == PH_PLAYED) {
        dsy_cat_fail(s, "rst");
        int rc = dsy_after_loss(s, DSY_EV_READ_ERR);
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

static void dsy_plays(const void *ctx, const void *sess, struct dial_play *out) {
    (void)ctx;
    const struct dsy_sess *s = sess;
    if (s->path == DP_FALLBACK) out->fallback = 1;
    else if (s->cat.n > 0)
        dsystrat_id(s->cat.proto, s->path == DP_PINNED ? s->cat.order[0] : dsy_cur_id(s), out->id, sizeof out->id);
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
    .plays = dsy_plays,
};

static void dsy_save(int force) {
    if (!g_mem || !dsy_may_save()) return;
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
    dsy_emit_own(1);
    pthread_mutex_unlock(&g_emit_mu);
}

void desync_tunnel_epoch(const char *token) {
    if (!g_mem) return;
    __atomic_fetch_add(&g_line, 1, __ATOMIC_RELAXED);
    pthread_mutex_lock(&g_emit_mu);
    char was[DSYMEM_TOKEN_MAX + 1];
    dsymem_token(g_mem, was);
    int bumped = g_fallback_mark ? dsylearn_epoch(g_mem, token) : dsymem_epoch_token(g_mem, token);
    if (bumped)
        fprintf(stderr, "tunvless[info]: desync epoch: route token %s -> %s\n", was[0] ? was : "(none)", token);
    else if (strcmp(was, token) == 0)
        fprintf(stderr, "tunvless[debug]: desync epoch: route token %s unchanged\n", token);
    if (bumped) {
        struct dsy_top t[DSY_SNAPSHOT_KEYS];
        ctl_emit_dsy_reset(dsymem_keys(g_mem, dsy_now_s()));
        dsy_emit_tops(t, dsymem_recent(g_mem, t, DSY_SNAPSHOT_KEYS, dsy_now_s()));
        dsy_emit_own(1);
    }
    pthread_mutex_unlock(&g_emit_mu);
    if (bumped) desync_tunnel_save();
}

void desync_tunnel_clear(void) {
    struct dsy_mem *m = __atomic_load_n(&g_mem, __ATOMIC_ACQUIRE);
    if (!m) return;
    __atomic_fetch_add(&g_line, 1, __ATOMIC_RELAXED);
    pthread_mutex_lock(&g_emit_mu);
    if (g_fallback_mark)
        dsylearn_clear(m);
    else
        dsymem_clear(m);
    __atomic_store_n(&g_mem_keep, 0, __ATOMIC_SEQ_CST);
    ctl_emit_dsy_reset(dsymem_keys(m, dsy_now_s()));
    dsy_emit_own(1);
    pthread_mutex_unlock(&g_emit_mu);
    desync_tunnel_save();
}

static void *dsy_list(void *arg) {
    uint32_t req = (uint32_t)(uintptr_t)arg;
    struct dsy_top *t = malloc(sizeof *t * DSY_MEM_ENTRIES);
    if (!t) return NULL;
    size_t n = dsymem_all(g_mem, t, DSY_MEM_ENTRIES, dsy_now_s()), i = 0;
    while (i < n && dsy_emit_top(&t[i], 0, req)) i++;
    free(t);
    if (i == n) ctl_emit_dsyend(req, n);
    return NULL;
}

void desync_tunnel_list(uint32_t req) {
    if (!g_mem) return;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    tstack_set(&a, 128 * 1024);
    pthread_t th;
    int err = pthread_create(&th, &a, dsy_list, (void *)(uintptr_t)req);
    pthread_attr_destroy(&a);
    if (err) fprintf(stderr, "tunvless[warn]: desync memory not listed: %s\n", strerror(err));
}

void desync_tunnel_forget(uint32_t req, int quic, const char *name) {
    if (!g_mem) return;
    enum dsy_proto p = quic ? DSY_QUIC : DSY_TCP;
    struct dsy_top t[DSY_SNAPSHOT_KEYS];
    pthread_mutex_lock(&g_emit_mu);
    int gone = dsylearn_forget(g_mem, p, name);
    if (gone) {
        __atomic_fetch_add(&g_line, 1, __ATOMIC_RELAXED);
        ctl_emit_dsy_gone(name, quic, dsymem_keys(g_mem, dsy_now_s()));
        dsy_emit_tops(t, dsymem_recent(g_mem, t, DSY_SNAPSHOT_KEYS, dsy_now_s()));
        g_own_due = 1;
    }
    pthread_mutex_unlock(&g_emit_mu);
    ctl_emit_dsyend(req, (size_t)gone);
}

void desync_tunnel_pins_changed(void) {
    __atomic_store_n(&g_pins_new, 1, __ATOMIC_SEQ_CST);
}

void desync_tunnel_order(void) {
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint8_t key[DSY_USER_MAX];
    struct dsy_mem *m = __atomic_load_n(&g_mem, __ATOMIC_ACQUIRE);
    pthread_mutex_lock(&mu);
    if (m) {
        int r = dsystrat_order(g_strat_dir[0] ? g_strat_dir : NULL, key);
        if (r < 0)
            fprintf(stderr, "tunvless[warn]: desync strategy order not read from %s/" DSY_ORDER_FILE ": %s; the order is automatic\n",
                    g_strat_dir, strerror(errno));
        dsymem_set_order(m, r > 0 ? key : NULL);
        fprintf(stderr, "tunvless[debug]: desync strategy order %s\n", r > 0 ? "set" : "automatic");
    }
    pthread_mutex_unlock(&mu);
}

void desync_tunnel_fallback(int up) {
    if (!g_fallback_mark) return;
    up = up != 0;
    if (__atomic_exchange_n(&g_fallback_up, up, __ATOMIC_SEQ_CST) == up) return;
    __atomic_add_fetch(&g_fallback_gen, 1, __ATOMIC_SEQ_CST);
    fprintf(stderr, "tunvless[info]: desync fallback %s\n", up ? "up" : "down");
    if (!up) dsylearn_fallback_down();
    else dsymem_fb_silent_reset(g_mem);
    struct dsy_top t[DSY_SNAPSHOT_KEYS];
    pthread_mutex_lock(&g_emit_mu);
    dsy_emit_tops(t, dsymem_recent(g_mem, t, DSY_SNAPSHOT_KEYS, dsy_now_s()));
    pthread_mutex_unlock(&g_emit_mu);
}

void desync_tunnel_stop(void) {
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mu);
    if (g_fallback_mark) dsylearn_stop();
    desync_tunnel_save();
    pthread_mutex_unlock(&mu);
}

int desync_tunnel_run(const struct tun_cfg *tc, uint32_t mark, uint32_t fallback_mark, const char *mem_path,
                      const char *strategies, stack_ready_fn ready, void *arg) {
    g_mem_keep = 0;
    if (dsystrat_load_dir(strategies) < 0) {
        if (errno == ENOMEM) {
            fprintf(stderr, "tunvless[error]: desync strategies not loaded: out of memory\n");
            return 1;
        }
        fprintf(stderr, "tunvless[warn]: desync strategies not read from %s: %s; the memory file is left as it is\n",
                strategies, strerror(errno));
        g_mem_keep = 1;
    } else if (errno) {
        fprintf(stderr,
                "tunvless[warn]: a desync strategy in %s or a file it names could not be read: %s; "
                "the memory file is left as it is\n",
                strategies, strerror(errno));
        g_mem_keep = 1;
    }
    g_mark = mark;
    g_fallback_mark = fallback_mark;
    snprintf(g_strat_dir, sizeof g_strat_dir, "%s", strategies ? strategies : "");
    __atomic_store_n(&g_mem, dsymem_new(DSY_MEM_ENTRIES), __ATOMIC_RELEASE);
    if (!g_mem) return 1;
    desync_tunnel_order();
    uint64_t ident[DSY_MEM_MAX];
    int nident = dsystrat_count();
    for (int i = 0; i < nident; i++) ident[i] = dsystrat_ident(i);
    dsymem_set_idents(g_mem, ident, nident);
    g_mem_path[0] = 0;
    if (mem_path && *mem_path) {
        snprintf(g_mem_path, sizeof g_mem_path, "%s", mem_path);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        dsymem_load(g_mem, mem_path, (uint64_t)ts.tv_sec);
        dsy_save(0);
    }
    if (g_fallback_mark && dsylearn_start(g_mem, mark) != 0)
        fprintf(stderr, "tunvless[warn]: desync learner not started\n");
    static struct dialer d;
    d.ops = &desync_dialer;
    d.ctx = g_mem;
    int rc = stack_run(tc, &d, ready, arg);
    desync_tunnel_stop();
    return rc;
}
