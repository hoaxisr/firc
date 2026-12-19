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
#include "dsyhello.h"
#include "dsyflow.h"
#include "dsyquic.h"
#include "dsyqplay.h"
#include "dsylearn.h"
#include "dsyadapter_d1.h"
#include "dsypolicy.h"
#include "dsypolicy_rt.h"
#include "desync2/d2.h"
#include "desync2/d2engine.h"
#include "desync2/d2flight.h"
#include "desync2/d2io.h"
#include "desync2/d2pool.h"
#include "desync2/d2raw.h"
#include "desync2/d2policy_adapter.h"
#include "../control.h"
#include "sockmark.h"

#define DSY_FLIGHT_CAP 16384
#define DSY_HELLO_CAP 8192
#define DSY_MEM_ENTRIES 1024
#define DSY_HELLO_TIMEOUT_MS 10000
#define DSY_TRIAL_MS 5000
#define DSY_FLOW_DEADLINE_MS 10000
#define DSY_SNAPSHOT_KEYS 32
#define DSY_TICK_KEYS 64
#define DSY_CARD_ROWS (DSY_TICK_KEYS + DSYL_BACKOFF_NAMES + DSYL_RECENT)
#define DSY_TICK_MS 1000
#define DSYQ_HOLD_MS 50
#define DSYQ_WINDOW_MS 250

enum dsy_phase { PH_HOLD, PH_PASS, PH_PLAYED, PH_RELAY, PH_SEAL, PH_DEAD, PH_WAIT, PH_REFUSE, PH_D2 };
enum dsy_replay { RP_NONE, RP_PLAY, RP_PASS, RP_DIAL, RP_FALL };
enum dsy_path { DP_RACE, DP_LEARNED, DP_FALLBACK, DP_PINNED };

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
    uint8_t dfb;
    uint8_t pin_unsupported;
    uint32_t fb_gen;
    uint8_t path;
    uint8_t udp;
    uint16_t port;
    int sock_ttl;
    struct dsy_quic *q;
    unsigned char addr[16];
    struct dsy_fsm fsm;
    struct dsy_cat cat;
    struct pol_stream pst;
    struct pol_candidate_ref pcur;
    uint8_t pst_active;
    uint8_t pcur_valid;
    /* WP4 live D2 execution state: only a pointer to the pool-allocated
     * attempt lives in the session; the compact raw lease handoff token and
     * replay/drain flags stay tiny. */
    void *d2att;                /* d2_attempt_t * while a D2 attempt is active */
    d2_lease_ledger_t *raw_lease_owner; /* compact handed-off raw lease token */
    uint32_t raw_lease_bytes;
    uint32_t raw_lease_id;
    uint32_t flight_hello_n;    /* TLS ClientHello boundary inside flight */
    uint8_t raw_lease_active;
    uint8_t d2_flow;            /* a D2 candidate was used on this flow */
    uint8_t d2_replayable;      /* saved first flight may be replayed on a new conn */
    uint8_t fin_want;           /* client FIN seen while a D2 attempt was active */
    uint8_t d2_fin_failed;
    uint64_t hold_due_ms;
    uint64_t trial_due_ms;
    uint64_t flow_due_ms;
    uint64_t arm_ms;
    uint64_t dial_ms;
};

static struct dsy_mem *g_mem;
static struct dsypolicy_rt *g_rt; /* non-NULL only in --desync-policy auto mode */
static uint32_t g_mark;
static uint32_t g_fallback_mark;
static int g_fallback_up;
static uint32_t g_fallback_gen;
static int g_fallback_mark_told;
static char g_mem_path[4096];
static int g_pin_set;
static struct dsy_pin g_pin;
static pthread_mutex_t g_emit_mu = PTHREAD_MUTEX_INITIALIZER;

static bool dsy_pinned(void) { return g_pin_set != 0; }
static int dsy_pol_active(void) {
    return g_rt != NULL && dsypolicy_rt_pol(g_rt) != NULL;
}
static struct pol_ctx *dsy_pol(void) { return dsypolicy_rt_pol(g_rt); }
static uint8_t dsy_pol_proto(enum dsy_proto p) {
    return p == DSY_QUIC ? (uint8_t)POL_PROTO_QUIC : (uint8_t)POL_PROTO_TCP;
}

/* Central idempotent stream-lease release: all paths (close, clear, take,
 * to_fallback, qdone, fallback loss, new race, pinned teardown) go through
 * here so neither legacy D1 concurrency slots nor policy leases leak or
 * double-decrement. */
static void dsy_release_stream(struct dsy_sess *s) {
    if (s == NULL) return;
    if (dsy_pol_active()) {
        if (s->pst_active) {
            pol_stream_end(dsy_pol(), &s->pst);
            s->pst_active = 0;
        }
        s->cat_active = 0;
        s->pcur_valid = 0;
        return;
    }
    if (s->cat_active) {
        dsycat_end(&s->cat);
        s->cat_active = 0;
    }
}

static int dsy_pol_apply_result(struct dsy_sess *s, const struct pol_result *r);
static int dsy_mem_learned_any(enum dsy_proto p, const char *sni, uint8_t *id);
static int dsy_passthru(struct dsy_sess *s);
static int dsy_passthru_d2(struct dsy_sess *s);
static int dsy_play_current_policy(struct dsy_sess *s);
static int dsy_due_core(struct dsy_sess *s, uint64_t now_ms, int *next_ms);
static int dsy_after_loss(struct dsy_sess *s, enum dsy_ev ev);
static int dsy_retry_or_fail(struct dsy_sess *s, enum dsy_act act);
static int dsy_to_fallback(struct dsy_sess *s);
static enum d2_attempt_result dsy_d2_release_attempt(struct dsy_sess *s);

/* Release a handed-off raw lease token exactly once.  Every caller must have
 * closed the TCP fd first (or confirmed the engine already closed/aborted it);
 * dsy_close_fd() enforces that ordering. */
static void dsy_release_raw_lease(struct dsy_sess *s) {
    if (s == NULL || !s->raw_lease_active) return;
    d2_raw_lease_t tok;
    memset(&tok, 0, sizeof tok);
    tok.owner = s->raw_lease_owner;
    tok.bytes = (size_t)s->raw_lease_bytes;
    tok.id = s->raw_lease_id;
    tok.active = true;
    d2_lease_ledger_t *owner = s->raw_lease_owner;
    s->raw_lease_owner = NULL;
    s->raw_lease_bytes = 0;
    s->raw_lease_id = 0;
    s->raw_lease_active = 0;
    if (owner != NULL) {
        if (dsy_pol_active()) {
            dsypolicy_rt_d2_lock(g_rt);
            (void)d2_raw_lease_release(owner, &tok);
            dsypolicy_rt_d2_unlock(g_rt);
        } else {
            (void)d2_raw_lease_release(owner, &tok);
        }
    }
}

/* Close the session TCP fd and then (strictly after close) release any
 * handed-off raw lease token.  Uses the runtime D2 io table in policy mode
 * (production d2_io_sys -> close()), preserving test observability. */
static void dsy_close_fd(struct dsy_sess *s) {
    if (s == NULL) return;
    if (s->fd >= 0) {
        int fd = s->fd;
        s->fd = -1;
        const d2_io_ops_t *io = dsy_pol_active() ? dsypolicy_rt_d2_io(g_rt) : NULL;
        if (io != NULL && io->close != NULL) (void)io->close(fd);
        else (void)close(fd);
    }
    dsy_release_raw_lease(s);
}

static const struct pol_candidate_desc *dsy_pol_cur_desc(const struct dsy_sess *s) {
    if (s == NULL || !s->pcur_valid || !dsy_pol_active()) return NULL;
    const struct pol_candidate_desc *d =
        pol_candidate_desc_at(dsy_pol(), s->pcur.index);
    if (d == NULL || d->handle != s->pcur.handle) return NULL;
    return d;
}

static int dsy_pol_cur_is_d2(const struct dsy_sess *s) {
    const struct pol_candidate_desc *d = dsy_pol_cur_desc(s);
    return d != NULL && d->engine == POL_ENGINE_D2;
}

static int dsy_pol_stream_gen_stale(const struct dsy_sess *s) {
    if (s == NULL || !dsy_pol_active() || !s->pst_active || !s->pst.lease_active) return 0;
    return pol_generation(dsy_pol()) != s->pst.gen;
}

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

static int dsy_dial(struct dsy_sess *s, int timeout_s, uint32_t fallback_mark) {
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
    if (dsy_pol_active()) {
        if (!s->pcur_valid) return 0;
        const struct pol_candidate_desc *d =
            pol_candidate_desc_at(dsy_pol(), s->pcur.index);
        if (d == NULL || d->engine != POL_ENGINE_D1 || d->has_legacy_slot != 1u ||
            d->legacy_slot < 0) return 0;
        return (uint8_t)d->legacy_slot;
    }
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

static void dsy_relearn(struct dsy_sess *s) {
    if (dsy_pinned()) return;
    uint8_t id;
    if (!dsy_mem_learned_any(s->cat.proto, s->cat.sni, &id))
        dsylearn_submit(s->cat.proto, s->cat.sni, s->addr, s->port, dsy_now_ms());
}

static int dsy_cat_fail(struct dsy_sess *s, const char *reason) {
    uint64_t lat = strcmp(reason, "play") != 0 && s->arm_ms ? dsy_now_ms() - s->arm_ms : 0;
    dsy_log_attempt(s, "loss", reason, lat);
    int vrc = POL_OK;
    if (dsy_pol_active()) {
        struct pol_result r;
        dsy_ad1_result_loss(&r, reason, 0u, 1u, (uint8_t)POL_RETRY_NONE);
        vrc = dsy_pol_apply_result(s, &r);
    } else {
        dsycat_verdict(&s->cat, 0, 0, reason, dsy_now_s());
    }
    if (!dsy_pinned() && s->path == DP_LEARNED) dsy_relearn(s);
    return vrc;
}

static int dsy_cat_win(struct dsy_sess *s, uint32_t latency_ms) {
    dsy_log_attempt(s, "win", "ok", latency_ms);
    int vrc = POL_OK;
    if (dsy_pol_active()) {
        struct pol_result r;
        dsy_ad1_result_win(&r, latency_ms);
        vrc = dsy_pol_apply_result(s, &r);
    } else {
        dsycat_verdict(&s->cat, 1, latency_ms, "ok", dsy_now_s());
    }
    return vrc;
}

static enum dsy_act dsy_step(struct dsy_sess *s, enum dsy_ev ev) {
    if (dsy_now_ms() >= s->flow_due_ms) s->fsm.attempts_left = 1;
    return dsy_fsm_step(&s->fsm, ev);
}

static int dsy_fallback_up(void) { return __atomic_load_n(&g_fallback_up, __ATOMIC_SEQ_CST); }

/* ---- policy-mode stream helpers (D1 adapter, PR-6 WP3) ------------------ */

/* PR-7 mandatory P1 probe-only trigger: when a live flow observes a host
 * whose policy scope still has an unoffered new non-legacy probeable
 * candidate (pol_probe_offer_available), enqueue a probe_only job for
 * (proto, host, addr, port) on the existing learner workers (lazy-started on
 * first suitable submission).  The live flow is never redirected or
 * duplicated; the probe uses its own separate connection.  Gate:
 * probe_allowed = has_fallback ? fallback_up : 1, implemented in the policy
 * core and checked here before submission.  IPv4 targets only: IPv6 TCP is
 * passed through by dsy_flow_open without policy/SNI observation, and IPv6
 * QUIC is refused, so live policy flows never observe an IPv6 probe target. */
static void dsy_pol_maybe_probe(struct dsy_sess *s, enum dsy_proto proto, const char *sni) {
    if (!dsy_pol_active() || dsy_pinned() || s == NULL || sni == NULL || !sni[0]) return;
    if (s->v6) return;
    struct pol_ctx *p = dsy_pol();
    if (!pol_needs_probe_worker(p)) return;
    int has_fb = g_fallback_mark != 0;
    int up = dsy_fallback_up();
    if (has_fb && !up) return; /* configured fallback down suppresses new probes */
    struct pol_candidate_ref ref;
    if (!pol_probe_offer_available(p, dsy_pol_proto(proto), sni, dsy_now_s(), has_fb, up, &ref)) {
        return;
    }
    (void)dsylearn_submit_probe(proto, sni, s->addr, s->port, dsy_now_ms());
}

static int dsy_pol_begin_stream(struct dsy_sess *s, enum dsy_proto proto, const char *sni,
                                const struct pol_candidate_ref *front, int learned_boost) {
    char sn[sizeof s->cat.sni];
    size_t i = 0;
    if (sni != NULL) {
        for (; sni[i] && i + 1 < sizeof sn; i++) {
            char c = sni[i];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            sn[i] = c;
        }
    }
    sn[i] = 0;
    dsy_release_stream(s);
    memset(&s->pst, 0, sizeof s->pst);
    s->pcur_valid = 0;
    memset(&s->cat, 0, sizeof s->cat);
    s->cat.proto = proto;
    snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sn);
    int rc = pol_stream_begin(dsy_pol(), dsy_pol_proto(proto), s->cat.sni, dsy_now_s(),
                              g_fallback_mark != 0, dsy_fallback_up(), front, learned_boost,
                              &s->pst);
    if (rc != POL_OK) {
        fprintf(stderr, "tunvless[warn]: desync policy: cannot begin stream (%d)\n", rc);
        memset(&s->pst, 0, sizeof s->pst);
        s->pst_active = 0;
        s->cat_active = 0;
        return -1;
    }
    s->pst_active = 1;
    s->cat_active = 1;
    dsy_pol_maybe_probe(s, proto, sn);
    return 0;
}

/* Policy verdict timestamps use wall-clock seconds/milliseconds consistently:
 * stream selection converts now_s to ms, so local cooldown deadlines passed
 * as now_ms must be wall ms, not the monotonic clock. */
static int dsy_pol_verdict_call(struct dsy_sess *s, const struct pol_candidate_ref *ref,
                                const struct pol_result *r) {
    uint64_t now_s = dsy_now_s();
    return pol_stream_verdict(dsy_pol(), &s->pst, ref, r, now_s, now_s * 1000u);
}

static int dsy_pol_apply_result(struct dsy_sess *s, const struct pol_result *r) {
    if (!s->pcur_valid) return POL_OK;
    int rc = dsy_pol_verdict_call(s, &s->pcur, r);
    if (rc == POL_STALE) {
        char host[256];
        fprintf(stderr, "tunvless[debug]: desync %s: policy verdict dropped: the memory changed\n",
                dsy_safe_host(s->cat.sni, host, sizeof host));
        dsy_release_stream(s);
    } else if (rc != POL_OK) {
        fprintf(stderr, "tunvless[warn]: desync policy: verdict error (%d)\n", rc);
    }
    s->pcur_valid = 0;
    return rc;
}

/* Generalized D1+D2 candidate fetch: returns 1 with the borrowed descriptor
 * in *desc_out and the D1 legacy slot in *slot_out (D2 uses -1), 0 when the
 * stream is exhausted/stale.  The D1 validation/skip path is unchanged. */
static int dsy_pol_stream_next_slot(struct dsy_sess *s,
                                    const struct pol_candidate_desc **desc_out,
                                    int *slot_out) {
    struct pol_ctx *p = dsy_pol();
    if (p == NULL || !s->pst_active) return 0;
    for (;;) {
        struct pol_candidate_ref ref;
        int rc = pol_stream_next(p, &s->pst, &ref, dsy_now_s());
        if (rc == 1) {
            const struct pol_candidate_desc *d = pol_candidate_desc_at(p, ref.index);
            if (d == NULL) {
                struct pol_result nr;
                dsy_ad1_result_na(&nr);
                int vrc = dsy_pol_verdict_call(s, &ref, &nr);
                if (vrc == POL_STALE) { dsy_release_stream(s); return 0; }
                continue;
            }
            if (d->engine == POL_ENGINE_D1) {
                if (d->has_legacy_slot != 1u) {
                    struct pol_result nr;
                    dsy_ad1_result_na(&nr);
                    int vrc = dsy_pol_verdict_call(s, &ref, &nr);
                    if (vrc == POL_STALE) { dsy_release_stream(s); return 0; }
                    continue;
                }
                int slot = d->legacy_slot;
                int max = s->cat.proto == DSY_QUIC ? DSY_QCAT_MAX : DSY_MEM_MAX - 1;
                if (slot < 0 || slot > max) {
                    struct pol_result nr;
                    dsy_ad1_result_na(&nr);
                    int vrc = dsy_pol_verdict_call(s, &ref, &nr);
                    if (vrc == POL_STALE) { dsy_release_stream(s); return 0; }
                    continue;
                }
                s->pcur = ref;
                s->pcur_valid = 1;
                if (desc_out != NULL) *desc_out = d;
                if (slot_out != NULL) *slot_out = slot;
                return 1;
            }
            if (d->engine == POL_ENGINE_D2) {
                /* D2 MVP is TCP-only; QUIC/UDP streams never execute a D2
                 * candidate.  Invalid descriptors are skipped as NA. */
                if (s->udp || d->has_legacy_slot != 0u || d->legacy_slot >= 0 ||
                    d->proto_mask != POL_PROTO_BIT_TCP ||
                    (d->flags & POL_CAND_CAN_PLAY) == 0u) {
                    struct pol_result nr;
                    dsy_ad1_result_na(&nr);
                    int vrc = dsy_pol_verdict_call(s, &ref, &nr);
                    if (vrc == POL_STALE) { dsy_release_stream(s); return 0; }
                    continue;
                }
                s->pcur = ref;
                s->pcur_valid = 1;
                if (desc_out != NULL) *desc_out = d;
                if (slot_out != NULL) *slot_out = -1;
                return 1;
            }
            struct pol_result nr;
            dsy_ad1_result_na(&nr);
            int vrc = dsy_pol_verdict_call(s, &ref, &nr);
            if (vrc == POL_STALE) { dsy_release_stream(s); return 0; }
            continue;
        }
        if (rc == 0) return 0;
        if (rc == POL_STALE) {
            char host[256];
            fprintf(stderr, "tunvless[debug]: desync %s: policy stream stale\n",
                    dsy_safe_host(s->cat.sni, host, sizeof host));
            dsy_release_stream(s);
        }
        return 0;
    }
}

static int dsy_mem_learned_any(enum dsy_proto p, const char *sni, uint8_t *id) {
    if (id != NULL) *id = 0;
    if (dsy_pol_active()) {
        struct pol_candidate_ref ref;
        if (!pol_learned(dsy_pol(), dsy_pol_proto(p), sni, dsy_now_s(), &ref)) return 0;
        const struct pol_candidate_desc *d =
            pol_candidate_desc_at(dsy_pol(), ref.index);
        if (d != NULL && d->engine == POL_ENGINE_D1 && d->has_legacy_slot == 1u &&
            d->legacy_slot >= 0 && id != NULL) {
            *id = (uint8_t)d->legacy_slot;
        }
        return 1;
    }
    return dsymem_learned(g_mem, p, sni, dsy_now_s(), id);
}

static int dsy_mem_closed_quic(const char *sni) {
    if (dsy_pol_active()) return pol_closed_quic(dsy_pol(), sni, dsy_now_s());
    return dsymem_closed(g_mem, sni, DSY_QCAT_MAX, dsy_now_s());
}

static int dsy_mem_fb_silent_on(const char *sni) {
    if (dsy_pol_active()) return pol_fb_silent_on(dsy_pol(), sni);
    return dsymem_fb_silent_on(g_mem, sni);
}

static void dsy_mem_fb_silent_set(const char *sni) {
    if (dsy_pol_active()) { pol_fb_silent_set(dsy_pol(), sni, dsy_now_s()); return; }
    dsymem_fb_silent(g_mem, sni, dsy_now_s());
}

static void dsy_drop_fd(struct dsy_sess *s) {
    if (s->fd < 0 && !s->raw_lease_active) return;
    dsy_close_fd(s);
}

static void dsy_log_fallback(const struct dsy_sess *s, const char *verdict, const char *reason) {
    char host[256];
    fprintf(stderr, "tunvless[debug]: desync %s: fallback %s (%s) in %llu ms\n",
            dsy_safe_host(s->cat.sni, host, sizeof host), verdict, reason,
            (unsigned long long)(s->arm_ms ? dsy_now_ms() - s->arm_ms : 0));
}

static void dsy_enter_race(struct dsy_sess *s) {
    if (dsy_pinned()) return;
    char sni[sizeof s->cat.sni];
    memcpy(sni, s->cat.sni, sizeof sni);
    if (dsy_pol_active()) {
        (void)dsy_pol_begin_stream(s, s->udp ? DSY_QUIC : DSY_TCP, sni, NULL, 0);
        s->fsm.attempts_left = s->pst.attempts;
        s->flow_due_ms = dsy_now_ms() + DSY_FLOW_DEADLINE_MS + DSY_TRIAL_MS;
        s->path = DP_RACE;
        return;
    }
    dsycat_begin(&s->cat, g_mem, s->udp ? DSY_QUIC : DSY_TCP, sni, dsy_now_s());
    s->cat_active = 1;
    s->fsm.attempts_left = s->cat.attempts;
    s->flow_due_ms = dsy_now_ms() + DSY_FLOW_DEADLINE_MS + DSY_TRIAL_MS;
    s->path = DP_RACE;
}

static int dsy_to_fallback(struct dsy_sess *s) {
    dsy_drop_fd(s);
    dsy_release_stream(s);
    s->path = DP_FALLBACK;
    s->replay = RP_FALL;
    return SEND_REDIAL;
}

static int dsy_fallback_lost(struct dsy_sess *s, const char *reason) {
    dsy_log_fallback(s, "loss", reason);
    dsy_drop_fd(s);
    if (dsy_pinned()) {
        if (s->cat_active) {
            dsycat_end(&s->cat);
            s->cat_active = 0;
        }
        free(s->q);
        s->q = NULL;
        s->phase = s->udp ? PH_REFUSE : PH_DEAD;
        s->replay = RP_NONE;
        s->deferred = 0;
        return SEND_FATAL;
    }
    if (s->udp && s->q && dsy_mem_closed_quic(s->cat.sni)) {
        free(s->q);
        s->q = NULL;
        s->phase = PH_REFUSE;
        s->replay = RP_NONE;
        s->deferred = 1;
        return SEND_REDIAL;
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
        if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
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

static int dsy_out_pending(const struct dsy_sess *s) {
    return s->out_off < s->out_end || s->post_off < s->post_n;
}

static int dsy_shutdown_write(struct dsy_sess *s) {
    if (s->fd < 0) return SEND_FATAL;
    if (dsy_pol_active() && s->d2_flow) {
        const d2_io_ops_t *io = dsypolicy_rt_d2_io(g_rt);
        if (io != NULL && io->shutdown != NULL) {
            return io->shutdown(s->fd, SHUT_WR) == 0 ? SEND_OK : SEND_FATAL;
        }
    }
    return shutdown(s->fd, SHUT_WR) == 0 ? SEND_OK : SEND_FATAL;
}

/* Deferred client FIN for policy flows that left PH_D2 without an APPLIED
 * engine finish (NA/local clean, or D1/fallback continuation after replay):
 * send SHUT_WR once all queued first-flight/post bytes have gone out. */
static int dsy_flush_fin_if_idle(struct dsy_sess *s) {
    if (!s->fin_want || s->fd < 0) return SEND_OK;
    if (dsy_out_pending(s)) return SEND_OK;
    int rc = dsy_shutdown_write(s);
    if (rc == SEND_OK) s->fin_want = 0;
    return rc;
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

/* ---- WP4 live D2 execution helpers -------------------------------------- */

enum dsy_d2_act {
    DSY_D2_ACT_ACTIVE = 0,   /* attempt started, engine still running */
    DSY_D2_ACT_CONTINUE,     /* clean NA: try next candidate on the pristine fd */
    DSY_D2_ACT_APPLIED,      /* strategy applied: phase PH_PLAYED, wait reply */
    DSY_D2_ACT_PASS,         /* clean stop/passthrough completed */
    DSY_D2_ACT_REDIAL,       /* retry/fallback prepared via FSM (new conn) */
    DSY_D2_ACT_FATAL         /* flow aborted / closed */
};

static int dsy_passthru_d2(struct dsy_sess *s) {
    s->phase = PH_PASS;
    s->fsm.st = DSY_PASS;
    if (s->post_off != 0u) {
        if (s->post_off < s->post_n) {
            memmove(s->flight + s->flight_n, s->flight + s->flight_n + s->post_off,
                    s->post_n - s->post_off);
            s->post_n -= s->post_off;
        } else {
            s->post_n = 0;
        }
        s->post_off = 0;
    }
    s->out_off = 0;
    s->out_end = s->flight_n + s->post_n;
    s->post_n = 0;
    s->post_off = 0;
    if (dsy_flush_out(s) < 0) {
        s->phase = PH_DEAD;
        s->fsm.st = DSY_DONE;
        return SEND_FATAL;
    }
    if (dsy_flush_fin_if_idle(s) != SEND_OK) {
        s->phase = PH_DEAD;
        s->fsm.st = DSY_DONE;
        return SEND_FATAL;
    }
    return SEND_OK;
}

/* Normalize the saved first flight to the TLS ClientHello boundary when the
 * coordinator collected extra user bytes in the same client send.  Bytes
 * beyond the ClientHello stay buffered as post-first-flight data and are
 * never handed to the engine before POL_WIN. */
static int dsy_d2_prepare_flight(struct dsy_sess *s) {
    if (s->flight == NULL || s->flight_n == 0u) return -1;
    size_t flen = s->flight_hello_n;
    if (flen == 0u || flen > s->flight_n) flen = s->flight_n;
    if (flen < s->flight_n) {
        if (s->post_off != 0u) return -1;
        size_t extra = s->flight_n - flen;
        if (flen + extra + s->post_n > DSY_FLIGHT_CAP) return -1;
        s->flight_n = (size_t)flen;
        s->post_n += extra;
    }
    s->d2_replayable = (s->flight_hello_n == s->flight_n && s->flight_n > 0u &&
                        s->flight[0] == 0x16u && s->post_n == 0u && s->post_off == 0u)
                           ? 1u
                           : 0u;
    return 0;
}

/* Release a pool-allocated attempt on a terminal result (or cancel it during
 * teardown).  On APPLIED the still-active raw lease token is taken before the
 * attempt is closed; the caller must close the TCP fd before releasing the
 * compact session token.  The engine-closed fd is reflected in s->fd. */
static enum d2_attempt_result dsy_d2_release_attempt(struct dsy_sess *s) {
    enum d2_attempt_result r = D2_RESULT_NONE;
    if (s == NULL || s->d2att == NULL || g_rt == NULL) return r;
    d2_attempt_t *att = (d2_attempt_t *)s->d2att;
    dsypolicy_rt_d2_lock(g_rt);
    r = d2_attempt_peek_result(att);
    if (r == D2_RESULT_APPLIED) {
        if (s->fin_want) {
            int frc = d2_attempt_finish(att, dsy_now_ms());
            if (frc != D2_OK) {
                s->d2_fin_failed = 1;
            } else {
                s->fin_want = 0;
            }
        }
        d2_raw_lease_t tok;
        if (d2_attempt_take_raw_lease(att, &tok)) {
            s->raw_lease_owner = tok.owner;
            s->raw_lease_bytes = (uint32_t)tok.bytes;
            s->raw_lease_id = tok.id;
            s->raw_lease_active = 1;
        }
    }
    int close_rc = d2_attempt_close(att, dsy_now_ms());
    if (close_rc != D2_OK) {
        fprintf(stderr, "tunvless[warn]: desync policy: D2 attempt close failed (%d)\n",
                close_rc);
    }
    int afd = d2_attempt_fd(att);
    if (afd < 0) s->fd = -1;
    if (close_rc == D2_OK) {
        d2_pool_t *pool = dsypolicy_rt_d2_pool(g_rt);
        if (pool != NULL) (void)d2_pool_release(pool, att);
    }
    s->d2att = NULL;
    dsypolicy_rt_d2_unlock(g_rt);
    return r;
}

static enum dsy_d2_act dsy_d2_apply_local_error(struct dsy_sess *s, uint8_t mutated) {
    struct pol_candidate_ref ref;
    memset(&ref, 0, sizeof ref);
    int have_ref = s->pcur_valid != 0u;
    if (have_ref) ref = s->pcur;
    struct pol_result r;
    dsy_ad1_result_local(&r, "local", mutated, (uint8_t)POL_RETRY_NONE);
    int vrc = have_ref ? dsy_pol_apply_result(s, &r) : POL_OK;
    if (vrc == POL_OK && have_ref && dsy_pol_active()) {
        (void)pol_local_unavailable(dsy_pol(), &ref, dsy_now_s() * 1000u);
    }
    if (mutated || s->fd < 0) {
        if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
        s->phase = PH_DEAD;
        return DSY_D2_ACT_FATAL;
    }
    /* Pristine socket: stop candidate iteration cleanly by passing the
     * original saved flight through untouched (no loss, no D1 impact). */
    int pr = dsy_passthru_d2(s);
    return pr == SEND_OK ? DSY_D2_ACT_PASS : DSY_D2_ACT_FATAL;
}

static enum dsy_d2_act dsy_d2_process_result(struct dsy_sess *s,
                                             enum d2_attempt_result res) {
    switch (res) {
    case D2_RESULT_APPLIED:
        if (s->d2_fin_failed) {
            if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
            s->phase = PH_DEAD;
            return DSY_D2_ACT_FATAL;
        }
        /* The engine already transmitted the first flight; never resend it. */
        s->out_off = s->flight_n;
        s->out_end = s->flight_n;
        dsy_arm(s);
        return DSY_D2_ACT_APPLIED;
    case D2_RESULT_NOT_APPLICABLE: {
        struct pol_result nr;
        dsy_ad1_result_na(&nr);
        int vrc = dsy_pol_apply_result(s, &nr);
        if (vrc == POL_STALE) {
            int pr = dsy_passthru_d2(s);
            return pr == SEND_OK ? DSY_D2_ACT_PASS : DSY_D2_ACT_FATAL;
        }
        if (vrc != POL_OK) {
            dsy_release_stream(s);
            int pr = dsy_passthru_d2(s);
            return pr == SEND_OK ? DSY_D2_ACT_PASS : DSY_D2_ACT_FATAL;
        }
        if (s->fin_want) {
            /* Client half-closed during the attempt: pass the saved flight
             * through and let the deferred FIN close the server side once. */
            int pr = dsy_passthru_d2(s);
            return pr == SEND_OK ? DSY_D2_ACT_PASS : DSY_D2_ACT_FATAL;
        }
        return DSY_D2_ACT_CONTINUE;
    }
    case D2_RESULT_LOCAL_ERROR_CLEAN:
        return dsy_d2_apply_local_error(s, 0u);
    case D2_RESULT_LOCAL_ABORT:
        return dsy_d2_apply_local_error(s, 1u);
    case D2_RESULT_TRANSPORT_FAILURE: {
        int safe_retry = s->d2_replayable != 0u;
        uint32_t lat = s->arm_ms ? (uint32_t)(dsy_now_ms() - s->arm_ms) : 0u;
        dsy_log_attempt(s, "loss", "rst", lat);
        struct pol_result r;
        dsy_ad1_result_loss(&r, "rst", lat, 1u,
                            safe_retry ? (uint8_t)POL_RETRY_NEW_CONN_FLIGHT
                                       : (uint8_t)POL_RETRY_NONE);
        int vrc = dsy_pol_apply_result(s, &r);
        if (vrc != POL_OK) {
            if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
            s->phase = PH_DEAD;
            return DSY_D2_ACT_FATAL;
        }
        if (!safe_retry) {
            if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
            s->phase = PH_DEAD;
            return DSY_D2_ACT_FATAL;
        }
        int arc = dsy_after_loss(s, DSY_EV_PLAY_FAIL);
        if (arc == SEND_REDIAL) return DSY_D2_ACT_REDIAL;
        if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
        s->phase = PH_DEAD;
        return DSY_D2_ACT_FATAL;
    }
    case D2_RESULT_CANCELLED:
    default:
        if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
        dsy_release_stream(s);
        s->phase = PH_DEAD;
        return DSY_D2_ACT_FATAL;
    }
}

static enum dsy_d2_act dsy_d2_begin(struct dsy_sess *s,
                                    const struct pol_candidate_desc *d) {
    const d2_entry_view_t *view = d != NULL ? (const d2_entry_view_t *)d->handle : NULL;
    if (!dsy_pol_active() || s->udp || s->fd < 0 || view == NULL || view->ir == NULL ||
        s->d2att != NULL) {
        return dsy_d2_apply_local_error(s, 0u);
    }
    if (dsy_d2_prepare_flight(s) != 0) {
        return dsy_d2_apply_local_error(s, 0u);
    }
    s->d2_flow = 1;
    s->d2_fin_failed = 0;
    s->out_off = 0;
    s->out_end = 0;
    dsypolicy_rt_d2_lock(g_rt);
    d2_pool_t *pool = dsypolicy_rt_d2_pool(g_rt);
    void *mem = pool != NULL ? d2_pool_alloc(pool, sizeof(d2_attempt_t)) : NULL;
    if (mem == NULL) {
        dsypolicy_rt_d2_unlock(g_rt);
        return dsy_d2_apply_local_error(s, 0u);
    }
    d2_attempt_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.fd = s->fd;
    cfg.io = dsypolicy_rt_d2_io(g_rt);
    cfg.pool = pool;
    cfg.ir = view->ir;
    cfg.dport = dsypolicy_rt_d2_test_dport(g_rt) != 0u ? dsypolicy_rt_d2_test_dport(g_rt)
                                                        : s->port;
    cfg.ipv6 = s->v6 != 0u;
    cfg.raw_ops = dsypolicy_rt_d2_raw_ops(g_rt);
    cfg.raw_ledger = dsypolicy_rt_d2_raw_ledger(g_rt);
    cfg.rng = dsypolicy_rt_d2_raw_rng(g_rt);
    cfg.rng_ud = dsypolicy_rt_d2_raw_rng_ud(g_rt);
    if (d2_attempt_open((d2_attempt_t *)mem, &cfg) != D2_OK) {
        (void)d2_pool_release(pool, mem);
        dsypolicy_rt_d2_unlock(g_rt);
        return dsy_d2_apply_local_error(s, 0u);
    }
    s->d2att = mem;
    s->phase = PH_D2;
    enum d2_send_result sr =
        d2_attempt_send((d2_attempt_t *)mem, s->flight, s->flight_n, dsy_now_ms());
    dsypolicy_rt_d2_unlock(g_rt);
    if (sr == D2_SEND_OK) return DSY_D2_ACT_ACTIVE;
    if (sr == D2_SEND_FATAL) {
        enum d2_attempt_result res = dsy_d2_release_attempt(s);
        return dsy_d2_process_result(s, res);
    }
    /* Unexpected AGAIN/INVAL: cancel/release the attempt (closes fd) and
     * treat as a strict local abort without statistics. */
    (void)dsy_d2_release_attempt(s);
    return dsy_d2_apply_local_error(s, 1u);
}

/* Server spoke before the strategy crossed the commit boundary.  Clean-finish
 * the attempt, account an honest NA (or local error) and pass the saved
 * client flight through on the still-pristine fd. */
static enum dsy_d2_act dsy_d2_server_first(struct dsy_sess *s) {
    if (s->d2att == NULL) return DSY_D2_ACT_FATAL;
    /* Force the clean pre-commit finish so the untouched fd and owned bytes
     * are returned (d2_attempt_close alone would cancel and close the fd). */
    dsypolicy_rt_d2_lock(g_rt);
    if (d2_attempt_peek_result((d2_attempt_t *)s->d2att) == D2_RESULT_NONE) {
        (void)d2_attempt_finish((d2_attempt_t *)s->d2att, dsy_now_ms());
    }
    dsypolicy_rt_d2_unlock(g_rt);
    enum d2_attempt_result res = dsy_d2_release_attempt(s);
    if (res == D2_RESULT_NOT_APPLICABLE) {
        struct pol_result nr;
        dsy_ad1_result_na(&nr);
        int vrc = dsy_pol_apply_result(s, &nr);
        if (vrc != POL_OK && vrc != POL_STALE) dsy_release_stream(s);
        int pr = dsy_passthru_d2(s);
        return pr == SEND_OK ? DSY_D2_ACT_PASS : DSY_D2_ACT_FATAL;
    }
    if (res == D2_RESULT_LOCAL_ERROR_CLEAN) {
        return dsy_d2_apply_local_error(s, 0u);
    }
    if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
    s->phase = PH_DEAD;
    return DSY_D2_ACT_FATAL;
}

/* Loss after a D2 strategy was APPLIED and the coordinator waited for the
 * first server byte (deadline/read error): record the classified loss, then
 * only allow fallback/redial when the saved ClientHello first flight is still
 * replayable and no post-first-flight bytes were released. */
static int dsy_d2_applied_fail(struct dsy_sess *s, const char *reason, enum dsy_ev ev) {
    int vrc = dsy_cat_fail(s, reason);
    if (vrc == POL_STALE) {
        if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
        s->phase = PH_DEAD;
        return SEND_FATAL;
    }
    if (!s->d2_replayable) {
        if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
        s->phase = PH_DEAD;
        return SEND_FATAL;
    }
    int arc = dsy_after_loss(s, ev);
    if (arc == SEND_REDIAL) return SEND_REDIAL;
    if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
    s->phase = PH_DEAD;
    return SEND_FATAL;
}

/* Stop an old-generation D2 attempt without further writes: cancel/release
 * the engine attempt (abortive after commit), close any still-owned fd (raw
 * token released strictly after TCP fd), and idempotently drop the stale
 * policy lease. */
static void dsy_d2_stale_cancel(struct dsy_sess *s) {
    if (s->d2att != NULL) (void)dsy_d2_release_attempt(s);
    if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
    dsy_release_stream(s);
    s->phase = PH_DEAD;
}

/* Advance the active D2 attempt exactly one engine step and, when terminal,
 * release and classify it.  Never blocks and never waits. */
static enum dsy_d2_act dsy_d2_step_once(struct dsy_sess *s, uint64_t now_ms, int *next_ms) {
    if (!dsy_pol_active() || s->d2att == NULL) {
        s->phase = PH_DEAD;
        return DSY_D2_ACT_FATAL;
    }
    if (dsy_pol_stream_gen_stale(s)) {
        dsy_d2_stale_cancel(s);
        return DSY_D2_ACT_FATAL;
    }
    int dnext = -2;
    dsypolicy_rt_d2_lock(g_rt);
    int drc = d2_attempt_due((d2_attempt_t *)s->d2att, now_ms, &dnext);
    enum d2_attempt_result res = d2_attempt_peek_result((d2_attempt_t *)s->d2att);
    dsypolicy_rt_d2_unlock(g_rt);
    if (drc != D2_OK) {
        (void)dsy_d2_release_attempt(s);
        uint8_t mut = (s->fd >= 0) ? 0u : 1u;
        return dsy_d2_apply_local_error(s, mut);
    }
    if (res == D2_RESULT_NONE) {
        if (next_ms != NULL) *next_ms = dnext < 0 ? 0 : dnext;
        return DSY_D2_ACT_ACTIVE;
    }
    res = dsy_d2_release_attempt(s);
    return dsy_d2_process_result(s, res);
}

static int dsy_play_current_policy(struct dsy_sess *s) {
    for (;;) {
        const struct pol_candidate_desc *cd = NULL;
        int slot = -1;
        if (!dsy_pol_stream_next_slot(s, &cd, &slot)) {
            if (s->pst.tried == 0)
                return s->d2_flow ? dsy_passthru_d2(s) : dsy_passthru(s);
            return dsy_retry_or_fail(s, dsy_step(s, DSY_EV_PLAY_FAIL));
        }
        if (cd != NULL && cd->engine == POL_ENGINE_D2) {
            enum dsy_d2_act act = dsy_d2_begin(s, cd);
            if (act == DSY_D2_ACT_ACTIVE) return SEND_OK;
            if (act == DSY_D2_ACT_CONTINUE) continue;
            if (act == DSY_D2_ACT_PASS) return SEND_OK;
            if (act == DSY_D2_ACT_REDIAL) return SEND_REDIAL;
            if (act == DSY_D2_ACT_APPLIED) return SEND_OK;
            return SEND_FATAL;
        }
        if (slot == 0) {
            s->out_off = 0;
            s->out_end = s->flight_n;
            if (dsy_flush_out(s) < 0) {
                dsy_cat_fail(s, "play");
                return dsy_after_loss(s, DSY_EV_PLAY_FAIL);
            }
            dsy_arm(s);
            if (dsy_flush_fin_if_idle(s) != SEND_OK) {
                s->phase = PH_DEAD;
                s->fsm.st = DSY_DONE;
                return SEND_FATAL;
            }
            return SEND_OK;
        }
        struct dsy_profile prof;
        if (dsy_golden(slot, &prof) != 0) {
            struct pol_result nr;
            dsy_ad1_result_na(&nr);
            dsy_pol_apply_result(s, &nr);
            continue;
        }
        dsy_set_block(s->fd);
        errno = 0;
        int rc = dsy_play(s->fd, g_mark, s->flight, s->flight_n, &prof);
        int e = errno;
        dsy_set_nonblock(s->fd);
        struct pol_result pr;
        enum dsy_ad1_play_class pc = dsy_ad1_play_map(rc, e, &pr);
        if (pc == DSY_AD1_PLAY_SKIP) {
            dsy_pol_apply_result(s, &pr);
            continue;
        }
        if (rc == 0) {
            s->out_off = s->flight_n;
            s->out_end = s->flight_n;
            dsy_arm(s);
            if (dsy_flush_fin_if_idle(s) != SEND_OK) {
                s->phase = PH_DEAD;
                s->fsm.st = DSY_DONE;
                return SEND_FATAL;
            }
            return SEND_OK;
        }
        dsy_cat_fail(s, "play");
        return dsy_after_loss(s, DSY_EV_PLAY_FAIL);
    }
}

static int dsy_play_current(struct dsy_sess *s) {
    if (dsy_pol_active()) return dsy_play_current_policy(s);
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
                return dsy_after_loss(s, DSY_EV_PLAY_FAIL);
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
        return dsy_after_loss(s, DSY_EV_PLAY_FAIL);
    }
}

static int dsy_after_loss(struct dsy_sess *s, enum dsy_ev ev) {
    if (dsy_pinned()) {
        if (dsy_fallback_up()) return dsy_to_fallback(s);
        if (s->cat_active) {
            dsycat_end(&s->cat);
            s->cat_active = 0;
        }
        s->phase = PH_DEAD;
        s->replay = RP_NONE;
        return SEND_FATAL;
    }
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
    if (dsy_flush_fin_if_idle(s) != SEND_OK) {
        s->phase = PH_DEAD;
        s->fsm.st = DSY_DONE;
        return SEND_FATAL;
    }
    return SEND_OK;
}

static int dsy_qpass(struct dsy_sess *s);
static int dsy_qplay(struct dsy_sess *s);
static int dsy_qfall_send(struct dsy_sess *s, uint64_t t0);

static void dsy_dial_loss(const char *sni, int rc, uint64_t lat) {
    if (dsy_pinned()) return;
    const char *why = dsycat_dial_reason(rc);
    if (!why) {
        dsy_log_dial(sni, NULL, lat);
        return;
    }
    dsy_log_line(sni, DSY_TCP, 0, "loss", why, lat);
    if (dsy_pol_active()) {
        uint32_t gen = pol_generation(dsy_pol());
        (void)pol_record_plain_host_loss(dsy_pol(), gen, (uint8_t)POL_PROTO_TCP, sni, why,
                                         (uint32_t)lat, dsy_now_s(), 1);
        return;
    }
    dsymem_record_host(g_mem, DSY_TCP, sni, 0, 0, (uint32_t)lat, why, dsy_now_s());
}

static int dsy_connect(const void *ctx, void *sess, int timeout_s) {
    (void)ctx;
    struct dsy_sess *s = sess;
    if (dsy_pinned() && s->pin_unsupported) {
        if (g_fallback_mark != 0 && dsy_fallback_up()) {
            int dr = dsy_dial(s, timeout_s, g_fallback_mark);
            if (dr == 0) {
                s->path = DP_FALLBACK;
                s->phase = PH_PASS;
                s->replay = RP_NONE;
                s->deferred = 0;
                s->fb_gen = __atomic_load_n(&g_fallback_gen, __ATOMIC_SEQ_CST);
                return 0;
            }
            dsy_drop_fd(s);
        }
        if (s->udp) {
            s->phase = PH_REFUSE;
            s->replay = RP_NONE;
            return 0;
        }
        s->phase = PH_DEAD;
        s->replay = RP_NONE;
        return ECONNREFUSED;
    }
    for (;;) {
        uint64_t t0 = dsy_now_ms();
        if (s->deferred && !s->replay) return 0;
        if (!s->replay || s->deferred) s->dial_ms = t0;
        uint8_t how = s->replay;
        int dr = how == RP_FALL ? dsy_dial(s, DSY_TRIAL_MS / 1000, g_fallback_mark) : dsy_dial(s, timeout_s, 0);
        if (dr != 0) {
            if (how == RP_FALL) {
                if (dsy_pinned()) {
                    s->phase = s->udp ? PH_REFUSE : PH_DEAD;
                    s->replay = RP_NONE;
                    return dr ? dr : ECONNREFUSED;
                }
                s->arm_ms = t0;
                dsy_fallback_lost(s, "connect");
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
        if (r == SEND_OK && !s->udp && dsy_pol_active() && s->phase == PH_D2) {
            /* The stack's connector calls connect() off the event loop.  Drive
             * the nonblocking engine start to its first terminal/wait point;
             * further timers/writes are serviced by dsy_due() on the loop. */
            int next_ms = -1;
            int dr = dsy_due_core(s, dsy_now_ms(), &next_ms);
            if (dr == SEND_REDIAL) r = SEND_REDIAL;
            else if (dr == SEND_FATAL) r = SEND_FATAL;
        }
        if (r == SEND_OK) return 0;
        if (r == SEND_REDIAL) continue;
        if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
        return ECONNRESET;
    }
}

static void dsy_connect_failed(const void *ctx, void *sess, int cfd, int rc) {
    (void)ctx;
    if (dsy_pinned()) return;
    struct dsy_sess *s = sess;
    if (!s->flight || s->phase != PH_HOLD || s->flight_n) return;
    ssize_t n = recv(cfd, s->flight, DSY_HELLO_CAP, MSG_PEEK | MSG_DONTWAIT);
    if (n <= 0) return;
    struct dsy_hello h;
    if (dsy_hello_parse(s->flight, (size_t)n, &h) != 1 || !h.has_host) return;
    char sni[256];
    dsy_sni(&h, s->flight, sni, sizeof sni);
    for (char *p = sni; *p; p++) *p = (char)tolower((unsigned char)*p);
    dsy_dial_loss(sni, rc, s->dial_ms ? dsy_now_ms() - s->dial_ms : 0);
}

static void dsy_take(void *dst, void *src) {
    struct dsy_sess *d = dst, *s = src;
    if (s->d2att != NULL) (void)dsy_d2_release_attempt(s);
    d->fd = s->fd;
    s->fd = -1;
    if (s->raw_lease_active) {
        d->raw_lease_owner = s->raw_lease_owner;
        d->raw_lease_bytes = s->raw_lease_bytes;
        d->raw_lease_id = s->raw_lease_id;
        d->raw_lease_active = 1;
        s->raw_lease_owner = NULL;
        s->raw_lease_bytes = 0;
        s->raw_lease_id = 0;
        s->raw_lease_active = 0;
    }
    dsy_release_stream(s);
}

static void dsy_close(void *sess) {
    struct dsy_sess *s = sess;
    if (s->d2att != NULL) (void)dsy_d2_release_attempt(s);
    if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
    s->fd = -1;
    dsy_release_stream(s);
    free(s->q);
    s->q = NULL;
    free(s->flight);
    s->flight = NULL;
    s->flight_n = 0;
    s->post_n = 0;
    s->post_off = 0;
    s->flight_hello_n = 0;
    s->d2_flow = 0;
    s->d2_replayable = 0;
    s->fin_want = 0;
    s->d2_fin_failed = 0;
}

static void dsy_clear(void *sess) {
    struct dsy_sess *s = sess;
    if (s->d2att != NULL) (void)dsy_d2_release_attempt(s);
    if (s->raw_lease_active) {
        if (s->fd >= 0) dsy_close_fd(s);
        else dsy_release_raw_lease(s);
    }
    dsy_release_stream(s);
    s->fd = -1;
    free(s->flight);
    s->flight = NULL;
    free(s->q);
    s->q = NULL;
    s->flight_n = 0;
    s->out_off = 0;
    s->out_end = 0;
    s->post_n = 0;
    s->post_off = 0;
    s->cat_active = 0;
    memset(&s->pst, 0, sizeof s->pst);
    memset(&s->pcur, 0, sizeof s->pcur);
    s->pst_active = 0;
    s->pcur_valid = 0;
    s->replay = RP_NONE;
    s->deferred = 0;
    s->dfb = 0;
    s->pin_unsupported = 0;
    s->path = DP_RACE;
    s->udp = 0;
    s->q = NULL;
    s->phase = PH_HOLD;
    s->raw_lease_owner = NULL;
    s->raw_lease_bytes = 0;
    s->raw_lease_id = 0;
    s->raw_lease_active = 0;
    s->flight_hello_n = 0;
    s->d2_flow = 0;
    s->d2_replayable = 0;
    s->fin_want = 0;
    s->d2_fin_failed = 0;
}

static int dsy_fd(const void *sess) { return ((const struct dsy_sess *)sess)->fd; }

static int dsy_has_data(const void *sess) {
    (void)sess;
    return 0;
}

static int dsy_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp, int quic) {
    (void)ctx;
    struct dsy_sess *s = sess;
    free(s->flight);
    s->flight = NULL;
    free(s->q);
    s->q = NULL;
    s->pst_active = 0;
    s->pcur_valid = 0;
    memset(&s->pst, 0, sizeof s->pst);
    memset(&s->pcur, 0, sizeof s->pcur);
    s->flight_hello_n = 0;
    s->d2_flow = 0;
    s->d2_replayable = 0;
    s->fin_want = 0;
    s->d2_fin_failed = 0;
    s->udp = (uint8_t)(udp != 0);
    s->pin_unsupported = 0;
    if (dsy_pinned()) {
        if (g_pin.proto == DSY_PIN_TCP) {
            if (!udp && !k->v6) {
                s->flight = malloc(DSY_FLIGHT_CAP);
                if (!s->flight) return -1;
            } else if (udp) {
                s->pin_unsupported = 1;
            }
        } else if (g_pin.proto == DSY_PIN_QUIC) {
            /* The stack refuses IPv6 UDP earlier (DC_NO_UDP6 -> udp6_refuse); if it
             * ever reaches here it is outside pinned QUIC D1 support too. */
            if (udp && quic && !k->v6 && k->dport == 443) {
                s->q = malloc(sizeof *s->q);
                if (!s->q) return -1;
                s->q->nheld = 0;
                memset(&s->q->cr, 0, sizeof s->q->cr);
            } else {
                s->pin_unsupported = 1;
            }
        } else {
            s->pin_unsupported = 1;
        }
        s->flight_n = 0;
        s->out_off = 0;
        s->out_end = 0;
        s->post_n = 0;
        s->post_off = 0;
        s->v6 = k->v6;
        s->port = k->dport;
        s->cat_active = 0;
        memset(&s->cat, 0, sizeof s->cat);
        s->replay = RP_NONE;
        s->dfb = 0;
        s->deferred = 0;
        s->path = DP_PINNED;
        if (s->pin_unsupported) {
            s->phase = udp ? PH_REFUSE : PH_DEAD;
            s->fsm.st = DSY_PASS;
        } else if ((udp && s->q) || (!udp && s->flight)) {
            s->phase = PH_HOLD;
            s->fsm.st = DSY_HOLD;
        } else {
            s->phase = PH_PASS;
            s->fsm.st = DSY_PASS;
        }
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
    s->flight_hello_n = 0;
    s->d2_flow = 0;
    s->d2_replayable = 0;
    s->fin_want = 0;
    s->d2_fin_failed = 0;
    s->v6 = k->v6;
    s->port = k->dport;
    s->phase = (udp ? s->q != NULL : !k->v6) ? PH_HOLD : PH_PASS;
    s->cat_active = 0;
    memset(&s->cat, 0, sizeof s->cat);
    s->replay = RP_NONE;
    s->dfb = (uint8_t)(g_fallback_mark && !k->v6 && (!udp || s->q));
    s->deferred = s->dfb;
    s->path = DP_RACE;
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
    dsy_release_stream(s);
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

static int dsy_pin_qafter_loss(struct dsy_sess *s) {
    if (dsy_fallback_up()) return dsy_to_fallback(s);
    dsy_release_stream(s);
    free(s->q);
    s->q = NULL;
    s->phase = PH_REFUSE;
    s->replay = RP_NONE;
    s->deferred = 0;
    s->path = DP_PINNED;
    return SEND_FATAL;
}

static int dsy_qplay_policy(struct dsy_sess *s) {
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
        const struct pol_candidate_desc *cd = NULL;
        int slot = 0;
        if (!dsy_pol_stream_next_slot(s, &cd, &slot)) {
            free(plan);
            if (s->pst.tried == 0) return dsy_qpass(s);
            dsy_qdone(s);
            return SEND_OK;
        }
        if (cd != NULL && cd->engine != POL_ENGINE_D1) {
            struct pol_result nr;
            dsy_ad1_result_na(&nr);
            dsy_pol_apply_result(s, &nr);
            continue;
        }
        struct dsy_qprofile pr;
        if (slot == 0) {
            memset(&pr, 0, sizeof pr);
        } else if (dsy_qgolden(slot, &pr) != 0) {
            struct pol_result nr;
            dsy_ad1_result_na(&nr);
            dsy_pol_apply_result(s, &nr);
            continue;
        }
        if (dsyq_plan(&pr, held, held_n, nh, s->sock_ttl, mtu, plan) != 0) {
            struct pol_result nr;
            dsy_ad1_result_na(&nr);
            dsy_pol_apply_result(s, &nr);
            continue;
        }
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
            if (s->path == DP_LEARNED) {
                if (dsy_fallback_up()) return dsy_to_fallback(s);
                s->path = DP_RACE;
            }
            continue;
        }
        free(plan);
        s->trial_due_ms = s->arm_ms + DSYQ_WINDOW_MS;
        s->phase = PH_PLAYED;
        return SEND_OK;
    }
}

static int dsy_qplay(struct dsy_sess *s) {
    if (dsy_pol_active()) return dsy_qplay_policy(s);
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
            if (s->cat.tried == 0) return dsy_qpass(s);
            if (dsy_pinned()) return dsy_pin_qafter_loss(s);
            dsy_qdone(s);
            return SEND_OK;
        }
        uint8_t id = s->cat.order[s->cat.cur];
        if (dsy_pinned() && id == 0) {
            s->cat.tried++;
            free(plan);
            return dsy_qpass(s);
        }
        if (dsyq_plan(&pr, held, held_n, nh, s->sock_ttl, mtu, plan) != 0) {
            s->cat.cur++;
            continue;
        }
        s->cat.tried++;
        s->arm_ms = dsy_now_ms();
        int sr = dsy_qsend(s, plan);
        if (sr == -2) {
            free(plan);
            dsy_cat_fail(s, "play");
            if (dsy_pinned()) return dsy_pin_qafter_loss(s);
            dsy_qdone(s);
            s->phase = PH_DEAD;
            return SEND_FATAL;
        }
        if (sr != 0) {
            dsy_cat_fail(s, "play");
            if (dsy_pinned()) {
                free(plan);
                return dsy_pin_qafter_loss(s);
            }
            if (s->path == DP_LEARNED) {
                if (dsy_fallback_up()) {
                    free(plan);
                    return dsy_to_fallback(s);
                }
                s->path = DP_RACE;
            }
            continue;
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

static int dsy_qrefuse(struct dsy_sess *s, const char *sni) {
    char host[256];
    fprintf(stderr, "tunvless[debug]: desync %s: quic closed, refused\n", dsy_safe_host(sni, host, sizeof host));
    dsy_qdone(s);
    s->phase = PH_DEAD;
    return SEND_REFUSE;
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

static int dsy_qchoose_policy(struct dsy_sess *s, const char *sni) {
    memset(&s->cat, 0, sizeof s->cat);
    s->cat.proto = DSY_QUIC;
    snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sni);
    for (char *p = s->cat.sni; *p; p++) *p = (char)tolower((unsigned char)*p);
    int up = dsy_fallback_up();
    struct pol_candidate_ref learned_ref;
    int learned = 0;
    if (dsy_mem_fb_silent_on(s->cat.sni)) return dsy_qrefuse(s, sni);
    if (dsy_mem_closed_quic(s->cat.sni)) {
        if (!up) return dsy_qrefuse(s, sni);
    } else {
        learned = pol_learned(dsy_pol(), (uint8_t)POL_PROTO_QUIC, s->cat.sni, dsy_now_s(),
                              &learned_ref);
    }
    if (!learned && up) {
        dsylearn_submit(DSY_QUIC, s->cat.sni, s->addr, s->port, dsy_now_ms());
        dsy_to_fallback(s);
        return dsy_qsettle(s, RP_FALL);
    }
    if (dsy_pol_begin_stream(s, DSY_QUIC, s->cat.sni, learned ? &learned_ref : NULL,
                             learned ? 1 : 0) != 0) {
        s->path = DP_RACE;
        return dsy_qsettle(s, RP_PLAY);
    }
    s->fsm.attempts_left = s->pst.attempts;
    s->flow_due_ms = dsy_now_ms() + DSY_FLOW_DEADLINE_MS + DSY_TRIAL_MS;
    s->path = learned ? DP_LEARNED : DP_RACE;
    return dsy_qsettle(s, RP_PLAY);
}

static int dsy_qchoose(struct dsy_sess *s, const char *sni) {
    if (dsy_pol_active()) return dsy_qchoose_policy(s, sni);
    if (dsy_pinned()) {
        dsycat_pin(&s->cat, DSY_QUIC, g_pin.slot);
        snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sni);
        for (char *p = s->cat.sni; *p; p++) *p = (char)tolower((unsigned char)*p);
        s->cat_active = 1;
        s->path = DP_PINNED;
        return dsy_qsettle(s, RP_PLAY);
    }
    memset(&s->cat, 0, sizeof s->cat);
    s->cat.proto = DSY_QUIC;
    snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sni);
    for (char *p = s->cat.sni; *p; p++) *p = (char)tolower((unsigned char)*p);
    int up = dsy_fallback_up();
    uint8_t id;
    int learned = 0;
    if (dsymem_fb_silent_on(g_mem, s->cat.sni)) return dsy_qrefuse(s, sni);
    if (dsymem_closed(g_mem, s->cat.sni, DSY_QCAT_MAX, dsy_now_s())) {
        if (!up) return dsy_qrefuse(s, sni);
    } else {
        learned = dsymem_learned(g_mem, DSY_QUIC, s->cat.sni, dsy_now_s(), &id);
    }
    if (!learned && up) {
        dsylearn_submit(DSY_QUIC, s->cat.sni, s->addr, s->port, dsy_now_ms());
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

static int dsy_qafter_loss(struct dsy_sess *s) {
    if (dsy_pinned()) return dsy_pin_qafter_loss(s);
    if (s->path == DP_LEARNED) {
        if (dsy_fallback_up()) return dsy_to_fallback(s);
        s->path = DP_RACE;
    }
    return dsy_qplay(s);
}

static int dsy_qdecide(struct dsy_sess *s) {
    struct dsy_quic *q = s->q;
    struct dsy_hello h;
    if (dsy_hello_parse_hs(q->cr.buf, 4 + (size_t)q->cr.ch_len, &h) != 1 || !h.has_host)
        return s->deferred ? dsy_qsettle(s, RP_PASS) : dsy_qpass(s);
    char sni[256];
    dsy_sni(&h, q->cr.buf, sni, sizeof sni);
    if (dsy_pinned()) {
        dsycat_pin(&s->cat, DSY_QUIC, g_pin.slot);
        snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sni);
        for (char *p = s->cat.sni; *p; p++) *p = (char)tolower((unsigned char)*p);
        s->cat_active = 1;
        s->path = DP_PINNED;
        return dsy_qplay(s);
    }
    if (s->dfb) return dsy_qchoose(s, sni);
    if (dsy_pol_active()) {
        if (dsy_mem_closed_quic(sni)) return dsy_qrefuse(s, sni);
        (void)dsy_pol_begin_stream(s, DSY_QUIC, sni, NULL, 0);
        s->path = DP_RACE;
        return dsy_qplay(s);
    }
    if (dsymem_closed(g_mem, sni, DSY_QCAT_MAX, dsy_now_s())) return dsy_qrefuse(s, sni);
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
    switch (s->phase) {
    case PH_HOLD:
        return dsy_qhold(s, d, n);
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
        *next_ms = -2;
        return SEND_REDIAL;
    }
    if (s->phase == PH_PLAYED) {
        if (now_ms < s->trial_due_ms) {
            *next_ms = (int)(s->trial_due_ms - now_ms);
            return SEND_OK;
        }
        if (s->path == DP_FALLBACK) {
            if (dsy_pinned()) {
                const char *why = __atomic_load_n(&g_fallback_gen, __ATOMIC_SEQ_CST) != s->fb_gen ? "down" : "silent";
                *next_ms = -2;
                return dsy_fallback_lost(s, why);
            }
            uint8_t id;
            if (__atomic_load_n(&g_fallback_gen, __ATOMIC_SEQ_CST) != s->fb_gen ||
                dsy_mem_learned_any(DSY_QUIC, s->cat.sni, &id)) {
                *next_ms = -2;
                return dsy_fallback_lost(s, "silent");
            }
            dsy_log_fallback(s, "loss", "silent");
            dsy_mem_fb_silent_set(s->cat.sni);
            dsy_qdone(s);
            s->phase = PH_REFUSE;
            *next_ms = -2;
            return SEND_OK;
        }
        int soe = 0;
        socklen_t sl = sizeof soe;
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &soe, &sl) != 0) soe = 0;
        dsy_cat_fail(s, soe ? "icmp" : "silent");
        int rc = dsy_qafter_loss(s);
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
    if (s->phase == PH_REFUSE) {
        *got = 0;
        return 0;
    }
    if (r >= 0) {
        if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) {
            dsy_log_fallback(s, "win", "ok");
            dsy_qdone(s);
        } else if (s->phase == PH_PLAYED) {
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

static int dsy_choose_policy(struct dsy_sess *s, const char *sni) {
    char low[sizeof s->cat.sni];
    size_t i = 0;
    for (; sni != NULL && sni[i] && i + 1 < sizeof low; i++) {
        char c = sni[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        low[i] = c;
    }
    low[i] = 0;
    memset(&s->cat, 0, sizeof s->cat);
    s->cat.proto = DSY_TCP;
    snprintf(s->cat.sni, sizeof s->cat.sni, "%s", low);
    int up = dsy_fallback_up();
    struct pol_candidate_ref learned_ref;
    int learned = pol_learned(dsy_pol(), (uint8_t)POL_PROTO_TCP, low, dsy_now_s(), &learned_ref);
    if (!learned && up) {
        dsylearn_submit(DSY_TCP, s->cat.sni, s->addr, s->port, dsy_now_ms());
        dsy_to_fallback(s);
        return SEND_REDIAL_TAKEN;
    }
    if (dsy_pol_begin_stream(s, DSY_TCP, low, learned ? &learned_ref : NULL,
                             learned ? 1 : 0) != 0) {
        s->path = DP_RACE;
    } else {
        s->fsm.attempts_left = s->pst.attempts;
        s->flow_due_ms = dsy_now_ms() + DSY_FLOW_DEADLINE_MS + DSY_TRIAL_MS;
        s->path = learned ? DP_LEARNED : DP_RACE;
    }
    if (s->deferred) {
        s->replay = RP_PLAY;
        return SEND_REDIAL_TAKEN;
    }
    return dsy_play_current(s);
}

static int dsy_choose(struct dsy_sess *s, const char *sni) {
    if (dsy_pol_active()) return dsy_choose_policy(s, sni);
    if (dsy_pinned()) {
        dsycat_pin(&s->cat, DSY_TCP, g_pin.slot);
        snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sni);
        for (char *p = s->cat.sni; *p; p++) *p = (char)tolower((unsigned char)*p);
        s->cat_active = 1;
        s->fsm.attempts_left = 1;
        s->path = DP_PINNED;
        return dsy_play_current(s);
    }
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
    if (s->deferred) {
        s->replay = RP_PLAY;
        return SEND_REDIAL_TAKEN;
    }
    return dsy_play_current(s);
}

static int dsy_run_play(struct dsy_sess *s, const struct dsy_hello *h) {
    char sni[256];
    dsy_sni(h, s->flight, sni, sizeof sni);
    s->flight_hello_n = (h != NULL && h->end > 0u && h->end <= s->flight_n)
                            ? (uint32_t)h->end
                            : 0u;
    if (dsy_pinned()) {
        dsycat_pin(&s->cat, DSY_TCP, g_pin.slot);
        snprintf(s->cat.sni, sizeof s->cat.sni, "%s", sni);
        for (char *p = s->cat.sni; *p; p++) *p = (char)tolower((unsigned char)*p);
        s->cat_active = 1;
        s->fsm.attempts_left = 1;
        s->path = DP_PINNED;
        return dsy_play_current(s);
    }
    if (s->dfb) return dsy_choose(s, sni);
    if (dsy_pol_active()) {
        int began = dsy_pol_begin_stream(s, DSY_TCP, sni, NULL, 0) == 0;
        s->fsm.attempts_left = began ? s->pst.attempts : 0;
        s->path = DP_RACE;
        return dsy_play_current(s);
    }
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

static int dsy_send_core(const void *ctx, void *sess, const struct flow_key *k, int udp,
                         const unsigned char *d, size_t n) {
    (void)ctx;
    (void)k;
    struct dsy_sess *s = sess;
    if (udp) return dsy_usend(s, d, n);
    if (s->phase == PH_DEAD) return SEND_FATAL;
    if (s->phase == PH_D2) {
        /* Active D2 attempt: post-first-flight user bytes are held by the
         * coordinator and never released to the engine before POL_WIN. */
        if (dsy_pol_stream_gen_stale(s)) {
            dsy_d2_stale_cancel(s);
            return SEND_FATAL;
        }
        if (n == 0) return SEND_OK;
        size_t room = DSY_FLIGHT_CAP - s->flight_n - s->post_n;
        if (n > room) return SEND_AGAIN;
        memcpy(s->flight + s->flight_n + s->post_n, d, n);
        s->post_n += n;
        s->d2_replayable = 0;
        return SEND_OK;
    }
    if (s->phase == PH_PLAYED) {
        if (n == 0) return SEND_OK;
        size_t room = DSY_FLIGHT_CAP - s->flight_n - s->post_n;
        if (n > room) {
            if (dsy_pol_cur_is_d2(s)) return SEND_AGAIN;
            s->phase = PH_RELAY;
            s->fsm.st = DSY_PASS;
            s->d2_replayable = 0;
        } else {
            memcpy(s->flight + s->flight_n + s->post_n, d, n);
            s->post_n += n;
            s->d2_replayable = 0;
            return SEND_OK;
        }
    }
    if (s->phase != PH_HOLD) {
        if (dsy_out_pending(s)) return SEND_AGAIN;
        if (n == 0) return SEND_OK;
        ssize_t w = send(s->fd, d, n, MSG_NOSIGNAL);
        if (w == (ssize_t)n) {
            s->d2_replayable = 0;
            return SEND_OK;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return SEND_AGAIN;
        return SEND_FATAL;
    }
    if (n == 0 && s->deferred && !s->flight_n) {
        s->replay = RP_DIAL;
        return SEND_REDIAL_TAKEN;
    }
    if (n == 0) return SEND_OK;
    size_t room = DSY_FLIGHT_CAP - s->flight_n;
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
        return s->deferred ? dsy_defer_pass(s) : dsy_passthru(s);
    default:
        s->phase = PH_DEAD;
        return SEND_FATAL;
    }
}

static int dsy_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                    const unsigned char *d, size_t n) {
    return dsy_send_core(ctx, sess, k, udp, d, n);
}

static int dsy_finish(const void *ctx, void *sess) {
    (void)ctx;
    struct dsy_sess *s = sess;
    if (s->deferred && !s->flight_n) s->deferred = 0;
    if (s->phase == PH_HOLD || s->udp) return SEND_OK;
    if (s->phase == PH_D2) {
        /* An active D2 attempt owns shutdown: post-commit the engine defers
         * SHUT_WR until APPLIED; pre-commit the owner records fin_want and
         * lets the attempt finish cleanly or through APPLIED. */
        if (!dsy_pol_active() || s->d2att == NULL) return SEND_FATAL;
        s->fin_want = 1;
        dsypolicy_rt_d2_lock(g_rt);
        d2_attempt_t *att = (d2_attempt_t *)s->d2att;
        enum d2_phase ep = d2_attempt_phase(att);
        int fr = D2_OK;
        if (ep == D2_PHASE_COMMITTED) fr = d2_attempt_finish(att, dsy_now_ms());
        dsypolicy_rt_d2_unlock(g_rt);
        if (fr != D2_OK) return SEND_FATAL;
        s->d2_fin_failed = 0;
        return SEND_OK;
    }
    if (s->fd < 0) return SEND_FATAL;
    /* A replayed/continued candidate can still hold post-first-flight bytes
     * in post_n until the first reply (the engine already sent the flight, or
     * the coordinator did).  Record the FIN and let due() send SHUT_WR once
     * those bytes have gone out; with nothing pending this shuts down now. */
    s->fin_want = 1;
    if (dsy_flush_fin_if_idle(s) != SEND_OK) return SEND_FATAL;
    return SEND_OK;
}

static int dsy_due_core(struct dsy_sess *s, uint64_t now_ms, int *next_ms) {
    if (s->phase == PH_D2 || (s->phase == PH_PLAYED && dsy_pol_cur_is_d2(s))) {
        if (dsy_pol_stream_gen_stale(s)) {
            dsy_d2_stale_cancel(s);
            *next_ms = -1;
            return SEND_FATAL;
        }
    }
    if (s->phase == PH_HOLD) {
        if (now_ms < s->hold_due_ms) {
            *next_ms = (int)(s->hold_due_ms - now_ms);
            return SEND_OK;
        }
        dsy_fsm_step(&s->fsm, DSY_EV_HELLO_TIMEOUT);
        if (s->deferred) {
            dsy_defer_pass(s);
            *next_ms = -2;
            return SEND_REDIAL;
        }
        if (dsy_passthru(s) == SEND_FATAL) {
            *next_ms = -2;
            return SEND_FATAL;
        }
    }
    for (;;) {
        if (s->phase != PH_D2) break;
        int dnext = -1;
        enum dsy_d2_act act = dsy_d2_step_once(s, now_ms, &dnext);
        if (act == DSY_D2_ACT_ACTIVE) {
            *next_ms = dnext < 0 ? 0 : dnext;
            return SEND_OK;
        }
        if (act == DSY_D2_ACT_CONTINUE) {
            int r = dsy_play_current_policy(s);
            if (r == SEND_REDIAL) {
                *next_ms = -1;
                return SEND_REDIAL;
            }
            if (r == SEND_FATAL) {
                *next_ms = -1;
                return SEND_FATAL;
            }
            if (s->phase == PH_D2) continue;
            break;
        }
        if (act == DSY_D2_ACT_REDIAL) {
            *next_ms = -1;
            return SEND_REDIAL;
        }
        if (act == DSY_D2_ACT_FATAL) {
            *next_ms = -1;
            return SEND_FATAL;
        }
        /* APPLIED/PASS: continue with the generic out/post/played logic. */
        break;
    }
    if (s->out_off < s->out_end) {
        int fr = dsy_flush_out(s);
        if (fr < 0) {
            *next_ms = -2;
            if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) return dsy_fallback_lost(s, "send");
            if (s->phase == PH_PLAYED && s->path == DP_LEARNED) {
                if (dsy_pol_cur_is_d2(s)) return dsy_d2_applied_fail(s, "play", DSY_EV_PLAY_FAIL);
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
            *next_ms = -2;
            return SEND_FATAL;
        }
        if (fr == 1) {
            *next_ms = 0;
            return SEND_OK;
        }
    }
    if (s->fin_want && (s->phase == PH_PASS || s->phase == PH_PLAYED || s->phase == PH_RELAY ||
                        s->phase == PH_SEAL)) {
        if (dsy_flush_fin_if_idle(s) != SEND_OK) {
            *next_ms = -2;
            s->phase = PH_DEAD;
            return SEND_FATAL;
        }
    }
    if (s->phase == PH_PLAYED) {
        if (now_ms >= s->trial_due_ms) {
            *next_ms = -2;
            if (s->path == DP_FALLBACK) return dsy_fallback_lost(s, "deadline");
            if (dsy_pol_cur_is_d2(s)) return dsy_d2_applied_fail(s, "deadline", DSY_EV_DEADLINE);
            dsy_cat_fail(s, "deadline");
            return dsy_after_loss(s, DSY_EV_DEADLINE);
        }
        *next_ms = (int)(s->trial_due_ms - now_ms);
        return SEND_OK;
    }
    *next_ms = -2;
    return SEND_OK;
}

static int dsy_due(void *sess, uint64_t now_ms, int *next_ms) {
    struct dsy_sess *s = sess;
    if (s->udp) return dsy_udue(s, now_ms, next_ms);
    return dsy_due_core(s, now_ms, next_ms);
}

static void dsy_emit_top(const struct dsy_top *t, size_t keys) {
    if (!g_mem) return;
    const char *via = NULL;
    bool learning = false;
    bool closed = t->closed;
    uint64_t retry_at = 0;
    if (g_fallback_mark) {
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
    ctl_emit_dsy(t->host, t->id, t->wins, t->losses, t->at, t->proto == DSY_QUIC, closed, via, learning, retry_at,
                 keys);
}

static void dsy_emit_tops(const struct dsy_top *t, size_t n) {
    if (!g_mem) return;
    size_t keys = n ? dsymem_keys(g_mem, dsy_now_s()) : 0;
    for (size_t i = 0; i < n; i++) dsy_emit_top(&t[i], keys);
}

static void dsy_tick(uint64_t now_ms) {
    if (dsy_pol_active()) {
        static uint64_t plast;
        if (plast && now_ms - plast < DSY_TICK_MS) return;
        plast = now_ms;
        dsypolicy_rt_tick(g_rt);
        return;
    }
    if (dsy_pinned()) return;
    static uint64_t last;
    if (last && now_ms - last < DSY_TICK_MS) return;
    last = now_ms;
    pthread_mutex_lock(&g_emit_mu);
    if (g_fallback_mark) {
        static struct dsy_top *card;
        if (!card) card = malloc(sizeof *card * DSY_CARD_ROWS);
        if (card) dsy_emit_tops(card, dsylearn_card(g_mem, card, DSY_CARD_ROWS, DSY_TICK_KEYS, dsy_now_s()));
    } else {
        struct dsy_top t[DSY_TICK_KEYS];
        dsy_emit_tops(t, dsymem_take_changed(g_mem, t, DSY_TICK_KEYS, dsy_now_s()));
    }
    pthread_mutex_unlock(&g_emit_mu);
    if (g_mem_path[0]) dsymem_save_due(g_mem, g_mem_path, now_ms / 1000, dsy_now_s(), 0);
}

static int dsy_read_redial(struct dsy_sess *s) {
    (void)s;
    return SEND_REDIAL;
}

static int dsy_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data,
                    size_t *got) {
    struct dsy_sess *s = sess;
    *data = buf;
    *got = 0;
    if (s->udp) return dsy_uread(s, buf, cap, got);
    if (s->phase == PH_D2) {
        if (!dsy_pol_active() || s->d2att == NULL) {
            s->phase = PH_DEAD;
            return -1;
        }
        if (dsy_pol_stream_gen_stale(s)) {
            dsy_d2_stale_cancel(s);
            return -1;
        }
        dsypolicy_rt_d2_lock(g_rt);
        enum d2_phase ep = d2_attempt_phase((d2_attempt_t *)s->d2att);
        dsypolicy_rt_d2_unlock(g_rt);
        if (ep != D2_PHASE_COMMITTED && ep != D2_PHASE_RELAY) {
            /* Server speaks before any strategy byte was committed: clean
             * finish and pass the original first flight through. */
            enum dsy_d2_act act = dsy_d2_server_first(s);
            if (act == DSY_D2_ACT_REDIAL) return dsy_read_redial(s);
            if (act == DSY_D2_ACT_FATAL) return -1;
            if (s->phase == PH_DEAD) return -1;
        } else {
            int dnext = -1;
            enum dsy_d2_act act = dsy_d2_step_once(s, dsy_now_ms(), &dnext);
            if (act == DSY_D2_ACT_ACTIVE) {
                *got = 0;
                return 0;
            }
            if (act == DSY_D2_ACT_CONTINUE) {
                int r = dsy_play_current_policy(s);
                if (r == SEND_REDIAL) return dsy_read_redial(s);
                if (r == SEND_FATAL) return -1;
                if (s->phase == PH_D2) {
                    *got = 0;
                    return 0;
                }
                if (s->phase == PH_DEAD) return -1;
            } else if (act == DSY_D2_ACT_REDIAL) {
                return dsy_read_redial(s);
            } else if (act == DSY_D2_ACT_FATAL) {
                return -1;
            }
            /* APPLIED/PASS: fall through to read/classify the server bytes. */
        }
        if (s->phase == PH_DEAD) return -1;
        if (s->phase != PH_PASS && s->phase != PH_PLAYED && s->phase != PH_RELAY &&
            s->phase != PH_SEAL) {
            s->phase = PH_DEAD;
            return -1;
        }
    }
    if (s->fd < 0) return -1;
    ssize_t r = recv(s->fd, buf, cap, 0);
    if (r > 0) {
        if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) {
            dsy_log_fallback(s, "win", "ok");
            s->phase = PH_RELAY;
            s->fsm.st = DSY_DONE;
        } else if (s->phase == PH_PLAYED) {
            int was_d2 = dsy_pol_cur_is_d2(s);
            if (was_d2 && dsy_pol_stream_gen_stale(s)) {
                dsy_d2_stale_cancel(s);
                return -1;
            }
            enum dsy_ev ev = buf[0] == 0x15 ? DSY_EV_SRV_ALERT : DSY_EV_SRV_DATA;
            uint32_t lat = (uint32_t)(dsy_now_ms() - s->arm_ms);
            enum dsy_act act = dsy_fsm_step(&s->fsm, ev);
            if (act == DSY_ACT_WIN) {
                int vrc = dsy_cat_win(s, lat);
                if (was_d2 && vrc == POL_STALE) {
                    if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
                    s->phase = PH_DEAD;
                    return -1;
                }
                s->phase = PH_RELAY;
            } else if (act == DSY_ACT_SEAL_PASS) {
                int vrc = dsy_cat_fail(s, "alert");
                if (was_d2 && vrc == POL_STALE) {
                    if (s->fd >= 0 || s->raw_lease_active) dsy_close_fd(s);
                    s->phase = PH_DEAD;
                    return -1;
                }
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
    if (s->phase == PH_PLAYED && s->path == DP_FALLBACK) return dsy_fallback_lost(s, "rst");
    if (s->phase == PH_PLAYED) {
        if (dsy_pol_cur_is_d2(s)) {
            int arc = dsy_d2_applied_fail(s, "rst", DSY_EV_READ_ERR);
            if (arc == SEND_REDIAL) return dsy_read_redial(s);
            return -1;
        }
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
    if (dsy_pinned() || !g_mem || !g_mem_path[0]) return;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (dsymem_save_due(g_mem, g_mem_path, (uint64_t)ts.tv_sec, dsy_now_s(), force) < 0)
        fprintf(stderr, "tunvless[warn]: desync memory not saved to %s: %s\n", g_mem_path, strerror(errno));
}

void desync_tunnel_save(void) {
    if (dsy_pol_active()) {
        (void)pol_request_save(dsy_pol(), 1);
        return;
    }
    if (dsy_pinned()) return;
    dsy_save(1);
}

void desync_tunnel_snapshot(void) {
    if (dsy_pol_active()) {
        dsypolicy_rt_emit_recent(g_rt);
        return;
    }
    if (dsy_pinned() || !g_mem) return;
    struct dsy_top t[DSY_SNAPSHOT_KEYS];
    pthread_mutex_lock(&g_emit_mu);
    dsy_emit_tops(t, dsymem_recent(g_mem, t, DSY_SNAPSHOT_KEYS, dsy_now_s()));
    pthread_mutex_unlock(&g_emit_mu);
}

void desync_tunnel_epoch(const char *token) {
    if (dsy_pol_active()) {
        dsypolicy_rt_epoch(g_rt, token);
        return;
    }
    if (dsy_pinned() || !g_mem) return;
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
    }
    pthread_mutex_unlock(&g_emit_mu);
    if (bumped) desync_tunnel_save();
}

void desync_tunnel_clear(void) {
    if (dsy_pol_active()) {
        dsypolicy_rt_clear(g_rt, 0);
        return;
    }
    if (dsy_pinned() || !g_mem) return;
    pthread_mutex_lock(&g_emit_mu);
    if (g_fallback_mark)
        dsylearn_clear(g_mem);
    else
        dsymem_clear(g_mem);
    ctl_emit_dsy_reset(dsymem_keys(g_mem, dsy_now_s()));
    pthread_mutex_unlock(&g_emit_mu);
    desync_tunnel_save();
}

void desync_tunnel_clear_seq(uint64_t seq) {
    if (dsy_pol_active()) {
        dsypolicy_rt_clear(g_rt, seq);
        return;
    }
    desync_tunnel_clear();
}

static int dsy_pol_fb_up_cb(void *ud) {
    (void)ud;
    return __atomic_load_n(&g_fallback_up, __ATOMIC_SEQ_CST);
}

void desync_tunnel_fallback(int up) {
    if (!g_fallback_mark) return;
    up = up != 0;
    if (__atomic_exchange_n(&g_fallback_up, up, __ATOMIC_SEQ_CST) == up) return;
    __atomic_add_fetch(&g_fallback_gen, 1, __ATOMIC_SEQ_CST);
    fprintf(stderr, "tunvless[info]: desync fallback %s\n", up ? "up" : "down");
    if (dsy_pol_active()) {
        dsypolicy_rt_fallback(g_rt, up);
        return;
    }
    if (dsy_pinned()) return;
    if (!up) dsylearn_fallback_down();
    else dsymem_fb_silent_reset(g_mem);
    struct dsy_top t[DSY_SNAPSHOT_KEYS];
    pthread_mutex_lock(&g_emit_mu);
    dsy_emit_tops(t, dsymem_recent(g_mem, t, DSY_SNAPSHOT_KEYS, dsy_now_s()));
    pthread_mutex_unlock(&g_emit_mu);
}

void desync_tunnel_stop(void) {
    if (g_rt != NULL) {
        dsypolicy_rt_shutdown(g_rt);
        return;
    }
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mu);
    if (dsy_pinned()) {
        pthread_mutex_unlock(&mu);
        return;
    }
    if (g_fallback_mark) dsylearn_stop();
    desync_tunnel_save();
    pthread_mutex_unlock(&mu);
}

int desync_tunnel_run(const struct tun_cfg *tc, uint32_t mark, uint32_t fallback_mark, const char *mem_path,
                      const struct dsy_pin *pin, stack_ready_fn ready, void *arg) {
    g_mark = mark;
    g_fallback_mark = fallback_mark;
    static struct dialer d;
    d.ops = &desync_dialer;
    if (pin) {
        g_pin_set = 1;
        g_pin = *pin;
        g_mem = NULL;
        g_mem_path[0] = 0;
        d.ctx = NULL;
        int rc = stack_run(tc, &d, ready, arg);
        desync_tunnel_stop();
        return rc;
    }
    g_pin_set = 0;
    memset(&g_pin, 0, sizeof g_pin);
    g_mem = dsymem_new(DSY_MEM_ENTRIES);
    if (!g_mem) return 1;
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
    d.ctx = g_mem;
    int rc = stack_run(tc, &d, ready, arg);
    desync_tunnel_stop();
    return rc;
}

int desync_tunnel_run_policy(const struct tun_cfg *tc, uint32_t mark, uint32_t fallback_mark,
                             struct dsypolicy_rt *rt, stack_ready_fn ready, void *arg) {
    if (rt == NULL) return 1;
    g_mark = mark;
    g_fallback_mark = fallback_mark;
    g_pin_set = 0;
    memset(&g_pin, 0, sizeof g_pin);
    g_mem = NULL;
    g_mem_path[0] = 0;
    g_rt = rt;
    dsypolicy_rt_set_fallback_query(rt, dsy_pol_fb_up_cb, NULL);
    static struct dialer d;
    d.ops = &desync_dialer;
    d.ctx = rt;
    /* PR-7 lazy learner: policy Auto never creates learner threads eagerly.
     * Configure the provider only when there is suitable work: configured
     * fallback (fallback sweep on first submission) or probeable non-legacy
     * candidates (P1 probe-only on first live observation).  D1-only legacy
     * policy without fallback therefore configures nothing and creates zero
     * learner threads/probes.  The existing 2 workers are created lazily on
     * the first actually queued suitable submission (dsylearn_submit/_probe). */
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    if ((g_fallback_mark != 0u || (pol != NULL && pol_needs_probe_worker(pol)))) {
        if (dsypolicy_rt_learner_configure(rt, mark) != 0)
            fprintf(stderr, "tunvless[warn]: desync policy learner not configured\n");
    }
    return stack_run(tc, &d, ready, arg);
}
