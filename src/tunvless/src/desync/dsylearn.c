#define _GNU_SOURCE
#include "dsylearn.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>

#include "dsyadapter_d1.h"
#include "dsycat.h"
#include "dsyflow.h"
#include "dsygolden.h"
#include "dsylprobe.h"
#include "dsyqplay.h"
#include "sockmark.h"
#include "tstack.h"

#define DSYL_BURST_MT 8000u
#define DSYL_TOKEN_MT 1000u
#define DSYL_RATE_MT_PER_MS 4u
#define DSYL_BACKOFF_FIRST_MS 1800000ull
#define DSYL_BACKOFF_MAX_MS 28800000ull
#define DSYL_TRIAL_MS 5000
#define DSYL_HELLO_CAP 4096
#define DSYL_STACK (128 * 1024)

void dsyl_bucket_init(struct dsyl_bucket *b, uint64_t now_ms) {
    b->mt = DSYL_BURST_MT;
    b->last_ms = now_ms;
}

uint64_t dsyl_bucket_take(struct dsyl_bucket *b, uint64_t now_ms) {
    if (now_ms > b->last_ms) {
        uint64_t add = (now_ms - b->last_ms) * DSYL_RATE_MT_PER_MS;
        uint64_t mt = b->mt + add;
        b->mt = (uint32_t)(mt > DSYL_BURST_MT ? DSYL_BURST_MT : mt);
        b->last_ms = now_ms;
    }
    if (b->mt >= DSYL_TOKEN_MT) {
        b->mt -= DSYL_TOKEN_MT;
        return 0;
    }
    return (DSYL_TOKEN_MT - b->mt + DSYL_RATE_MT_PER_MS - 1) / DSYL_RATE_MT_PER_MS;
}

static int bo_find(const struct dsyl_backoff *b, uint8_t proto, const char *name) {
    for (int i = 0; i < b->n; i++)
        if (b->v[i].proto == proto && strcmp(b->v[i].name, name) == 0) return i;
    return -1;
}

int dsyl_backoff_blocked(const struct dsyl_backoff *b, uint8_t proto, const char *name, uint64_t now_ms,
                         uint64_t *until_ms) {
    int i = bo_find(b, proto, name);
    if (i < 0 || now_ms >= b->v[i].until_ms) return 0;
    if (until_ms) *until_ms = b->v[i].until_ms;
    return 1;
}

void dsyl_backoff_fail(struct dsyl_backoff *b, uint8_t proto, const char *name, uint64_t now_ms) {
    int i = bo_find(b, proto, name);
    if (i < 0) {
        if (b->n < DSYL_BACKOFF_NAMES) {
            i = b->n++;
        } else {
            i = 0;
            for (int k = 1; k < b->n; k++)
                if (b->v[k].until_ms < b->v[i].until_ms) i = k;
        }
        memset(&b->v[i], 0, sizeof b->v[i]);
        b->v[i].proto = proto;
        snprintf(b->v[i].name, sizeof b->v[i].name, "%s", name);
    }
    struct dsyl_bo *e = &b->v[i];
    uint64_t dur = DSYL_BACKOFF_FIRST_MS;
    for (int k = 0; k < e->fails && dur < DSYL_BACKOFF_MAX_MS; k++) dur *= 2;
    if (dur > DSYL_BACKOFF_MAX_MS) dur = DSYL_BACKOFF_MAX_MS;
    if (e->fails < UINT8_MAX) e->fails++;
    e->until_ms = now_ms + dur;
}

void dsyl_backoff_reset(struct dsyl_backoff *b) { b->n = 0; }

void dsyl_backoff_forget(struct dsyl_backoff *b, uint8_t proto, const char *name) {
    int i = bo_find(b, proto, name);
    if (i >= 0) b->v[i] = b->v[--b->n];
}

static int same_job(const struct dsyl_job *a, const struct dsyl_job *b) {
    return a->proto == b->proto && strcmp(a->name, b->name) == 0;
}

int dsyl_queue_push(struct dsyl_queue *q, const struct dsyl_job *j) {
    for (int i = 0; i < q->n; i++)
        if (same_job(&q->v[i], j)) return 0;
    for (int i = 0; i < q->nrun; i++)
        if (q->run[i].gen == j->gen && same_job(&q->run[i], j)) return 0;
    if (q->n >= DSYL_JOBS) return -1;
    q->v[q->n++] = *j;
    return 1;
}

struct dsyl_state {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t th[DSYL_WORKERS];
    int nth;
    int efd;
    int stop;
    int configured; /* provider/mem configured; lazy start may still have nth == 0 */
    uint32_t gen;
    struct dsy_mem *mem;
    struct dsyl_provider prov; /* prov.generation != NULL => policy provider mode */
    uint32_t mark;
    struct dsyl_bucket bucket;
    struct dsyl_queue q;
    struct dsyl_backoff bo;
    struct dsyl_changes ch;
};

static struct dsyl_state *g_l;

void (*dsyl_card_hook)(void);

void dsyl_changes_add(struct dsyl_changes *c, uint8_t proto, const char *name) {
    for (int i = 0; i < c->n; i++)
        if (c->v[i].proto == proto && strcmp(c->v[i].name, name) == 0) return;
    if (c->n >= DSYL_BACKOFF_NAMES) {
        c->over = true;
        return;
    }
    c->v[c->n].proto = proto;
    snprintf(c->v[c->n].name, sizeof c->v[c->n].name, "%s", name);
    c->n++;
}

size_t dsyl_changes_take(struct dsyl_changes *c, struct dsyl_changed *out, size_t cap, bool *over) {
    size_t n = (size_t)c->n < cap ? (size_t)c->n : cap;
    memcpy(out, c->v, n * sizeof *out);
    c->n -= (int)n;
    memmove(c->v, c->v + n, (size_t)c->n * sizeof *c->v);
    if (over) *over = c->over;
    c->over = false;
    return n;
}

static void changed_locked(struct dsyl_state *l, uint8_t proto, const char *name) {
    dsyl_changes_add(&l->ch, proto, name);
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t wall_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec;
}

static int stopping(struct dsyl_state *l) { return __atomic_load_n(&l->stop, __ATOMIC_SEQ_CST); }

static int wait_fd(struct dsyl_state *l, int fd, short ev, int ms) {
    struct pollfd p[2] = {{.fd = l->efd, .events = POLLIN}, {.fd = fd, .events = ev}};
    uint64_t due = mono_ms() + (uint64_t)(ms > 0 ? ms : 0);
    for (;;) {
        if (stopping(l)) return -1;
        uint64_t now = mono_ms();
        int left = now >= due ? 0 : (int)(due - now);
        int r = poll(p, fd >= 0 ? 2 : 1, left);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return 0;
        if (p[0].revents) return -1;
        if (r > 0 && fd >= 0 && p[1].revents) return 1;
        if (left == 0) return 0;
    }
}

static const char *safe_host(const char *name, char *out, size_t cap) {
    size_t i = 0;
    for (; name[i] && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)name[i];
        out[i] = c > ' ' && c < 0x7f ? (char)c : '?';
    }
    out[i] = 0;
    return out;
}

static void log_verdict(const struct dsyl_job *j, uint8_t id, const char *verdict, const char *reason, uint64_t ms) {
    char h[DSYMEM_HOST_MAX + 1];
    fprintf(stderr, "tunvless[debug]: desync %s: learner %sstrategy %u %s (%s) in %llu ms\n",
            safe_host(j->name, h, sizeof h), j->proto == DSY_QUIC ? "quic " : "", id, verdict, reason,
            (unsigned long long)ms);
}

static void log_verdict_item(const struct dsyl_job *j, const struct dsyl_probe_item *it,
                             const char *verdict, const char *reason, uint64_t ms) {
    if (it != NULL && it->engine == (uint8_t)POL_ENGINE_D2) {
        char h[DSYMEM_HOST_MAX + 1];
        fprintf(stderr, "tunvless[debug]: desync %s: learner %sdesync2 strategy %u %s (%s) in %llu ms\n",
                safe_host(j->name, h, sizeof h), j->proto == DSY_QUIC ? "quic " : "",
                (unsigned)it->index, verdict, reason, (unsigned long long)ms);
        return;
    }
    log_verdict(j, (uint8_t)(it != NULL ? it->slot : 0u), verdict, reason, ms);
}

static int record_if_current(struct dsyl_state *l, const struct dsyl_job *j, uint8_t id, int success,
                             uint32_t latency_ms, const char *reason, int host_only) {
    pthread_mutex_lock(&l->mu);
    int cur = j->gen == l->gen;
    if (cur) dsymem_record_learn(l->mem, (enum dsy_proto)j->proto, j->name, id, success, latency_ms, reason,
                                 wall_s(), host_only);
    pthread_mutex_unlock(&l->mu);
    return cur;
}

static int is_stale(struct dsyl_state *l, const struct dsyl_job *j) {
    pthread_mutex_lock(&l->mu);
    int stale = j->gen != l->gen;
    pthread_mutex_unlock(&l->mu);
    return stale;
}

static int dial(struct dsyl_state *l, const struct dsyl_job *j, int *fd_out) {
    *fd_out = -1;
    int udp = j->proto == DSY_QUIC;
    int fd = socket(AF_INET, (udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno ? errno : EMFILE;
    if (tr_sock_prepare(fd) != 0) {
        close(fd);
        return EPERM;
    }
    int one = 1;
    if (!udp) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(j->port);
    memcpy(&a.sin_addr, j->addr, 4);
    int err = 0;
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        err = errno;
        if (err == EINPROGRESS) {
            int w = wait_fd(l, fd, POLLOUT, DSYL_TRIAL_MS);
            if (w < 0) {
                close(fd);
                return EINTR;
            }
            if (w == 0) {
                err = ETIMEDOUT;
            } else {
                socklen_t sl = sizeof err;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &sl) != 0) err = errno;
            }
        }
    }
    if (err) {
        close(fd);
        return err;
    }
    *fd_out = fd;
    return 0;
}

static int send_all(struct dsyl_state *l, int fd, const uint8_t *p, size_t n) {
    uint64_t due = mono_ms() + DSYL_TRIAL_MS;
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w > 0) {
            p += w;
            n -= (size_t)w;
            continue;
        }
        if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        uint64_t now = mono_ms();
        if (now >= due) return -1;
        int r = wait_fd(l, fd, POLLOUT, (int)(due - now));
        if (r < 0) return -2;
        if (r == 0) return -1;
    }
    return 0;
}

int dsyl_play_bounded(int fd, uint32_t mark, const uint8_t *hello, size_t n, const struct dsy_profile *prof) {
    int fl = fcntl(fd, F_GETFL, 0);
    struct timeval tv = {.tv_sec = 1};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    errno = 0;
    int rc = dsy_play(fd, mark, hello, n, prof);
    int e = errno;
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    errno = e;
    return rc;
}

static int reply(struct dsyl_state *l, int fd, const char **reason) {
    uint8_t buf[6];
    size_t got = 0;
    uint64_t due = mono_ms() + DSYL_TRIAL_MS;
    for (;;) {
        ssize_t r = recv(fd, buf + got, sizeof buf - got, 0);
        if (r > 0) {
            got += (size_t)r;
            int v = dsyl_tls_verdict(buf, got, reason);
            if (v != 0) return v;
            continue;
        }
        if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            *reason = "rst";
            return -1;
        }
        uint64_t now = mono_ms();
        int w = now >= due ? 0 : wait_fd(l, fd, POLLIN, (int)(due - now));
        if (w < 0) return -2;
        if (w == 0) {
            *reason = "silent";
            return -1;
        }
    }
}

struct dsyl_qprobe {
    struct dsy_qinit qi;
    uint8_t init[2][1200];
    size_t init_n[2];
    struct dsy_qplan plan;
    uint8_t rx[2048];
};

static int qplay(int fd, struct dsyl_qprobe *b, uint8_t id) {
    if (id == 0) {
        for (int i = 0; i < 2; i++)
            if (send(fd, b->init[i], b->init_n[i], MSG_NOSIGNAL) != (ssize_t)b->init_n[i]) return -1;
        return 0;
    }
    struct dsy_qprofile pr;
    if (dsy_qgolden(id, &pr) != 0) return 1;
    int ttl = 64, mtu = 0;
    socklen_t sl = sizeof ttl;
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &sl) != 0) ttl = 64;
    sl = sizeof mtu;
    if (getsockopt(fd, IPPROTO_IP, IP_MTU, &mtu, &sl) != 0 || mtu <= 0) mtu = 1500;
    const uint8_t *held[2] = {b->init[0], b->init[1]};
    if (dsyq_plan(&pr, held, b->init_n, 2, ttl, mtu, &b->plan) != 0) return 1;
    int cur = ttl;
    for (int i = 0; i < b->plan.nd; i++) {
        int want = b->plan.d[i].ttl;
        if (want != cur) {
            if (setsockopt(fd, IPPROTO_IP, IP_TTL, &want, sizeof want) != 0) return -1;
            cur = want;
        }
        if (send(fd, b->plan.d[i].p, b->plan.d[i].n, MSG_NOSIGNAL) != (ssize_t)b->plan.d[i].n) return -1;
    }
    return 0;
}

static int qreply(struct dsyl_state *l, int fd, struct dsyl_qprobe *b, const char **reason) {
    uint64_t due = mono_ms() + DSYL_TRIAL_MS;
    for (;;) {
        ssize_t r = recv(fd, b->rx, sizeof b->rx, 0);
        if (r >= 0) {
            if (dsyq_server_answer(&b->qi, b->rx, (size_t)r)) return 1;
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            *reason = "icmp";
            return -1;
        }
        uint64_t now = mono_ms();
        int w = now >= due ? 0 : wait_fd(l, fd, POLLIN, (int)(due - now));
        if (w < 0) return -2;
        if (w == 0) {
            *reason = "silent";
            return -1;
        }
    }
}

static int bucket_wait(struct dsyl_state *l) {
    for (;;) {
        pthread_mutex_lock(&l->mu);
        uint64_t wait = dsyl_bucket_take(&l->bucket, mono_ms());
        pthread_mutex_unlock(&l->mu);
        if (!wait) return 0;
        if (wait_fd(l, -1, 0, (int)wait) < 0) return -1;
    }
}

static int sweep(struct dsyl_state *l, const struct dsyl_job *j, int *stale) {
    uint8_t order[DSY_MEM_MAX];
    int quic = j->proto == DSY_QUIC;
    int n = dsymem_sweep(l->mem, (enum dsy_proto)j->proto, j->name, quic ? DSY_QCAT_MAX : DSY_MEM_MAX - 1, order,
                         DSY_MEM_MAX, wall_s());
    uint8_t *hello = quic ? NULL : malloc(DSYL_HELLO_CAP);
    struct dsyl_qprobe *qb = quic ? malloc(sizeof *qb) : NULL;
    if (quic ? !qb : !hello) {
        free(hello);
        free(qb);
        return -1;
    }
    int fd = -1, cfail = 0, won = 0;
    char h[DSYMEM_HOST_MAX + 1];
    for (int i = 0; i < n && !stopping(l); i++) {
        uint8_t id = order[i];
        if (fd < 0) {
            if (bucket_wait(l) < 0) break;
            if (is_stale(l, j)) {
                *stale = 1;
                break;
            }
            uint64_t t0 = mono_ms();
            int err = dial(l, j, &fd);
            if (err == EINTR) break;
            if (err) {
                const char *why = dsycat_dial_reason(err);
                fprintf(stderr, "tunvless[debug]: desync %s: learner dial failed (%s) in %llu ms\n",
                        safe_host(j->name, h, sizeof h), why ? why : "local", (unsigned long long)(mono_ms() - t0));
                if (!why) {
                    won = -1;
                    break;
                }
                record_if_current(l, j, 0, 0, (uint32_t)(mono_ms() - t0), why, 1);
                if (++cfail == 2) break;
                continue;
            }
            cfail = 0;
        }
        if (quic) {
            if (dsyl_quic_initials(j->name, &qb->qi, qb->init, qb->init_n) != 0) {
                won = -1;
                break;
            }
            uint64_t t0 = mono_ms();
            const char *reason = "ok";
            int v = qplay(fd, qb, id);
            if (v == 1) {
                fprintf(stderr, "tunvless[debug]: desync %s: learner quic strategy %u skipped\n",
                        safe_host(j->name, h, sizeof h), id);
                close(fd);
                fd = -1;
                continue;
            }
            if (v == 0) {
                v = qreply(l, fd, qb, &reason);
                if (v == -2) break;
            } else {
                reason = "play";
            }
            uint32_t lat = (uint32_t)(mono_ms() - t0);
            if (record_if_current(l, j, id, v == 1, lat, v == 1 ? "ok" : reason, 0)) {
                log_verdict(j, id, v == 1 ? "win" : "loss", v == 1 ? "ok" : reason, lat);
            } else {
                *stale = 1;
                fprintf(stderr, "tunvless[debug]: desync %s: learner quic strategy %u dropped: the memory changed\n",
                        safe_host(j->name, h, sizeof h), id);
            }
            close(fd);
            fd = -1;
            if (*stale) break;
            if (v == 1) {
                won = 1;
                break;
            }
            continue;
        }
        size_t hn = 0;
        if (dsyl_tls_hello(j->name, hello, DSYL_HELLO_CAP, &hn) != 0) {
            won = -1;
            break;
        }
        uint64_t t0 = mono_ms();
        const char *reason = "ok";
        int v;
        if (id == 0) {
            int sr = send_all(l, fd, hello, hn);
            if (sr == -2) break;
            v = sr == 0 ? 0 : -1;
            if (sr) reason = "play";
        } else {
            struct dsy_profile prof;
            if (dsy_golden(id, &prof) != 0) continue;
            int rc = dsyl_play_bounded(fd, l->mark, hello, hn, &prof);
            if (rc == -2 || rc == DSY_ENOTS || (rc == -1 && errno == EMSGSIZE)) {
                fprintf(stderr, "tunvless[debug]: desync %s: learner strategy %u skipped\n",
                        safe_host(j->name, h, sizeof h), id);
                continue;
            }
            if (stopping(l)) break;
            v = rc == 0 ? 0 : -1;
            if (rc) reason = "play";
        }
        if (v == 0) {
            v = reply(l, fd, &reason);
            if (v == -2) break;
        }
        uint32_t lat = (uint32_t)(mono_ms() - t0);
        if (record_if_current(l, j, id, v == 1, lat, v == 1 ? "ok" : reason, 0)) {
            log_verdict(j, id, v == 1 ? "win" : "loss", v == 1 ? "ok" : reason, lat);
        } else {
            *stale = 1;
            fprintf(stderr, "tunvless[debug]: desync %s: learner strategy %u dropped: the memory changed\n",
                    safe_host(j->name, h, sizeof h), id);
        }
        close(fd);
        fd = -1;
        if (*stale) break;
        if (v == 1) {
            won = 1;
            break;
        }
    }
    if (fd >= 0) close(fd);
    free(hello);
    free(qb);
    return won;
}

/* ---- policy-provider probe sweep (PR-6 WP3 D1 probe adapter) ------------ */

static int prov_verdict_current(struct dsyl_state *l, const struct dsyl_job *j,
                                const struct dsyl_probe_item *it, const struct pol_result *res,
                                uint64_t now_s, int host_only, int live, const char *verdict,
                                const char *reason, uint64_t ms) {
    int rc = l->prov.probe_verdict(l->prov.ctx, j->pgen, j->proto, j->name, it, res, now_s,
                                   host_only, live);
    if (rc == POL_OK) {
        log_verdict_item(j, it, verdict, reason, ms);
        return 1;
    }
    char h[DSYMEM_HOST_MAX + 1];
    if (it != NULL && it->engine == (uint8_t)POL_ENGINE_D2) {
        fprintf(stderr, "tunvless[debug]: desync %s: learner desync2 strategy %u dropped: "
                        "the memory changed\n", safe_host(j->name, h, sizeof h),
                (unsigned)it->index);
    } else {
        fprintf(stderr, "tunvless[debug]: desync %s: learner strategy %u dropped: "
                        "the memory changed\n", safe_host(j->name, h, sizeof h),
                (unsigned)(it != NULL ? it->slot : 0u));
    }
    return 0;
}

/* ---- PR-7 provider wait/stale bridge (bounded slices, eventfd wake) ----- */

struct prov_wait_ctx {
    struct dsyl_state *l;
    const struct dsyl_job *j;
};

static int prov_job_stale(struct dsyl_state *l, const struct dsyl_job *j) {
    if (is_stale(l, j)) return 1;
    if (l->prov.generation != NULL && l->prov.generation(l->prov.ctx) != j->pgen) return 1;
    return 0;
}

static uint64_t prov_wait_now(void *ud) {
    (void)ud;
    return mono_ms();
}

static int prov_wait_cb(void *ud, int fd, short ev, int ms) {
    struct prov_wait_ctx *wc = ud;
    struct dsyl_state *l = wc->l;
    const struct dsyl_job *j = wc->j;
    uint64_t due = mono_ms() + (uint64_t)(ms > 0 ? ms : 0);
    for (;;) {
        if (stopping(l)) return -1;
        if (prov_job_stale(l, j)) return -2;
        uint64_t now = mono_ms();
        int left = now >= due ? 0 : (int)(due - now);
        int slice = left > 50 ? 50 : left;
        int r = wait_fd(l, fd, ev, slice);
        if (r < 0) return -1;
        if (r > 0) return 1;
        if (now >= due) return 0;
    }
}

static int prov_stale_cb(void *ud) {
    struct prov_wait_ctx *wc = ud;
    return prov_job_stale(wc->l, wc->j);
}

/* Execute one D2 candidate probe on the freshly connected probe fd (owned
 * and always closed by the provider executor).  Returns 0 with res filled,
 * 1 cancelled (stop/stale), -1 internal/local error. */
static int prov_probe_d2(struct dsyl_state *l, const struct dsyl_job *j,
                         const struct dsyl_probe_item *it, int fd, const uint8_t *hello,
                         size_t hn, struct pol_result *res) {
    if (l->prov.probe_d2 == NULL) {
        if (fd >= 0) close(fd);
        memset(res, 0, sizeof *res);
        res->outcome = (uint8_t)POL_LOCAL_ERROR;
        res->mutated = 0;
        res->retry_scope = (uint8_t)POL_RETRY_NONE;
        snprintf(res->reason, sizeof res->reason, "%s", "local");
        return -1;
    }
    struct prov_wait_ctx wc;
    wc.l = l;
    wc.j = j;
    struct dsyl_wait_ops wops;
    memset(&wops, 0, sizeof wops);
    wops.ud = &wc;
    wops.now_ms = prov_wait_now;
    wops.wait = prov_wait_cb;
    wops.stale = prov_stale_cb;
    return l->prov.probe_d2(l->prov.ctx, j->pgen, j->proto, j->name, it->index, j->port, fd,
                            (uint32_t)DSYL_D2_PROBE_TIMEOUT_MS, hello, hn, &wops, res);
}

static int sweep_provider(struct dsyl_state *l, const struct dsyl_job *j, int *stale) {
    struct dsyl_probe_item *items = malloc(DSYL_POLICY_PLAN_MAX * sizeof *items);
    if (!items) return -1;
    int quic = j->proto == DSY_QUIC;
    int n = l->prov.sweep_plan(l->prov.ctx, j->proto, j->name, wall_s(), j->probe_only ? 1 : 0,
                               items, DSYL_POLICY_PLAN_MAX);
    if (n < 0) {
        free(items);
        return -1;
    }
    if (n > (int)DSYL_POLICY_PLAN_MAX) n = (int)DSYL_POLICY_PLAN_MAX;
    if (n == 0) {
        free(items);
        /* Probe-only jobs with no offer (gate suppressed or no intro left)
         * are neutral: no backoff change, no change/backoff churn. */
        return j->probe_only ? -1 : 0;
    }
    uint8_t *hello = quic ? NULL : malloc(DSYL_HELLO_CAP);
    struct dsyl_qprobe *qb = quic ? malloc(sizeof *qb) : NULL;
    if (quic ? !qb : !hello) {
        free(items);
        free(hello);
        free(qb);
        return -1;
    }
    int fd = -1, cfail = 0, won = 0;
    char h[DSYMEM_HOST_MAX + 1];
    struct pol_result res;
    for (int i = 0; i < n && !stopping(l); i++) {
        const struct dsyl_probe_item *it = &items[i];
        if (it->engine == (uint8_t)POL_ENGINE_D2) {
            /* D2 active probe: always a fresh connection owned/closed by the
             * probe; never reuses a D1-skip fd, never the live flow socket. */
            if (quic) continue;
            if (fd >= 0) {
                close(fd);
                fd = -1;
            }
            if (bucket_wait(l) < 0) break;
            if (prov_job_stale(l, j)) {
                *stale = 1;
                break;
            }
            uint64_t t0 = mono_ms();
            int err = dial(l, j, &fd);
            if (err == EINTR) break;
            if (err) {
                const char *why = dsycat_dial_reason(err);
                fprintf(stderr, "tunvless[debug]: desync %s: learner dial failed (%s) in %llu ms\n",
                        safe_host(j->name, h, sizeof h), why ? why : "local",
                        (unsigned long long)(mono_ms() - t0));
                if (!why) {
                    won = -1;
                    break;
                }
                /* D2 strict: a connect network error before any strategy is
                 * applied writes no D1 or D2 strategy statistics.  Stop the
                 * sweep here so a following D1 slot-0 item cannot fall into
                 * the legacy plain-loss recording path; won stays 0 so the
                 * shared host backoff applies to this probe-only job. */
                break;
            }
            cfail = 0;
            size_t hn = 0;
            if (dsyl_tls_hello(j->name, hello, DSYL_HELLO_CAP, &hn) != 0 || hn == 0 ||
                hn > DSYL_HELLO_CAP) {
                close(fd);
                fd = -1;
                won = -1;
                break;
            }
            memset(&res, 0, sizeof res);
            int prc = prov_probe_d2(l, j, it, fd, hello, hn, &res);
            fd = -1; /* probe executor owns and closes the probe fd on every outcome */
            if (prc == 1) {
                if (prov_job_stale(l, j)) *stale = 1;
                break;
            }
            if (prc < 0) {
                memset(&res, 0, sizeof res);
                res.outcome = (uint8_t)POL_LOCAL_ERROR;
                res.mutated = 0;
                res.retry_scope = (uint8_t)POL_RETRY_NONE;
                snprintf(res.reason, sizeof res.reason, "%s", "local");
            }
            if (res.outcome == (uint8_t)POL_NOT_APPLICABLE) {
                if (!prov_verdict_current(l, j, it, &res, wall_s(), 0, 0, "skip", "skip", 0)) {
                    *stale = 1;
                }
                if (*stale) break;
                continue;
            }
            if (res.outcome == (uint8_t)POL_LOCAL_ERROR) {
                const char *lr = res.reason[0] ? res.reason : "local";
                if (!prov_verdict_current(l, j, it, &res, wall_s(), 0, 0, "local", lr,
                                          res.latency_ms)) {
                    *stale = 1;
                }
                if (*stale) break;
                won = -1; /* local error stops the sweep without backoff */
                break;
            }
            int win = res.outcome == (uint8_t)POL_WIN;
            const char *lreason = win ? "ok" : (res.reason[0] ? res.reason : "bad");
            if (!prov_verdict_current(l, j, it, &res, wall_s(), 0, 0, win ? "win" : "loss",
                                      lreason, res.latency_ms)) {
                *stale = 1;
                break;
            }
            if (win) {
                won = 1;
                break;
            }
            continue;
        }
        uint8_t id = (uint8_t)it->slot;
        if (fd < 0) {
            if (bucket_wait(l) < 0) break;
            if (is_stale(l, j)) {
                *stale = 1;
                break;
            }
            uint64_t t0 = mono_ms();
            int err = dial(l, j, &fd);
            if (err == EINTR) break;
            if (err) {
                const char *why = dsycat_dial_reason(err);
                fprintf(stderr, "tunvless[debug]: desync %s: learner dial failed (%s) in %llu ms\n",
                        safe_host(j->name, h, sizeof h), why ? why : "local",
                        (unsigned long long)(mono_ms() - t0));
                if (!why) {
                    won = -1;
                    break;
                }
                int prc = l->prov.record_plain_loss(l->prov.ctx, j->pgen, j->proto, j->name,
                                                    (uint32_t)(mono_ms() - t0), why, wall_s());
                if (prc != POL_OK) {
                    *stale = 1;
                    fprintf(stderr, "tunvless[debug]: desync %s: learner plain loss dropped: "
                                    "the memory changed\n", safe_host(j->name, h, sizeof h));
                    break;
                }
                if (++cfail == 2) break;
                continue;
            }
            cfail = 0;
        }
        if (quic) {
            if (dsyl_quic_initials(j->name, &qb->qi, qb->init, qb->init_n) != 0) {
                won = -1;
                break;
            }
            uint64_t t0 = mono_ms();
            const char *reason = "ok";
            int v = qplay(fd, qb, id);
            if (v == 1) {
                fprintf(stderr, "tunvless[debug]: desync %s: learner quic strategy %u skipped\n",
                        safe_host(j->name, h, sizeof h), id);
                dsy_ad1_result_na(&res);
                if (!prov_verdict_current(l, j, it, &res, wall_s(), 0, 0, "skip", "skip", 0)) {
                    *stale = 1;
                }
                close(fd);
                fd = -1;
                if (*stale) break;
                continue;
            }
            if (v == 0) {
                v = qreply(l, fd, qb, &reason);
                if (v == -2) break;
            } else {
                reason = "play";
            }
            uint32_t lat = (uint32_t)(mono_ms() - t0);
            if (v == 1) dsy_ad1_result_win(&res, lat);
            else dsy_ad1_result_loss(&res, reason, lat, 1u, (uint8_t)POL_RETRY_NONE);
            if (!prov_verdict_current(l, j, it, &res, wall_s(), 0, 0, v == 1 ? "win" : "loss",
                                      v == 1 ? "ok" : reason, lat)) {
                *stale = 1;
            }
            close(fd);
            fd = -1;
            if (*stale) break;
            if (v == 1) {
                won = 1;
                break;
            }
            continue;
        }
        size_t hn = 0;
        if (dsyl_tls_hello(j->name, hello, DSYL_HELLO_CAP, &hn) != 0) {
            won = -1;
            break;
        }
        uint64_t t0 = mono_ms();
        const char *reason = "ok";
        int v;
        if (id == 0) {
            int sr = send_all(l, fd, hello, hn);
            if (sr == -2) break;
            v = sr == 0 ? 0 : -1;
            if (sr) reason = "play";
        } else {
            struct dsy_profile prof;
            if (dsy_golden(id, &prof) != 0) {
                dsy_ad1_result_na(&res);
                if (!prov_verdict_current(l, j, it, &res, wall_s(), 0, 0, "skip", "skip", 0)) {
                    *stale = 1;
                }
                if (*stale) break;
                continue;
            }
            int rc = dsyl_play_bounded(fd, l->mark, hello, hn, &prof);
            enum dsy_ad1_play_class pc = dsy_ad1_play_map(rc, errno, &res);
            if (pc == DSY_AD1_PLAY_SKIP) {
                fprintf(stderr, "tunvless[debug]: desync %s: learner strategy %u skipped\n",
                        safe_host(j->name, h, sizeof h), id);
                if (!prov_verdict_current(l, j, it, &res, wall_s(), 0, 0, "skip", "skip", 0)) {
                    *stale = 1;
                }
                if (*stale) break;
                continue;
            }
            if (stopping(l)) break;
            v = rc == 0 ? 0 : -1;
            if (rc) reason = "play";
        }
        if (v == 0) {
            v = reply(l, fd, &reason);
            if (v == -2) break;
        }
        uint32_t lat = (uint32_t)(mono_ms() - t0);
        if (v == 1) dsy_ad1_result_win(&res, lat);
        else dsy_ad1_result_loss(&res, reason, lat, 1u, (uint8_t)POL_RETRY_NONE);
        if (!prov_verdict_current(l, j, it, &res, wall_s(), 0, 0, v == 1 ? "win" : "loss",
                                  v == 1 ? "ok" : reason, lat)) {
            *stale = 1;
        }
        close(fd);
        fd = -1;
        if (*stale) break;
        if (v == 1) {
            won = 1;
            break;
        }
    }
    if (fd >= 0) close(fd);
    free(items);
    free(hello);
    free(qb);
    return won;
}

static void *worker(void *arg) {
    struct dsyl_state *l = arg;
    prctl(PR_SET_NAME, "dsylearn", 0, 0, 0);
    pthread_mutex_lock(&l->mu);
    for (;;) {
        while (!l->stop && l->q.n == 0) pthread_cond_wait(&l->cv, &l->mu);
        if (l->stop) break;
        struct dsyl_job j = l->q.v[0];
        l->q.n--;
        memmove(l->q.v, l->q.v + 1, sizeof l->q.v[0] * (size_t)l->q.n);
        int slot = l->q.nrun++;
        l->q.run[slot] = j;
        pthread_mutex_unlock(&l->mu);
        int stale = 0;
        int won = l->prov.generation != NULL ? sweep_provider(l, &j, &stale)
                                             : sweep(l, &j, &stale);
        pthread_mutex_lock(&l->mu);
        for (int i = 0; i < l->q.nrun; i++)
            if (l->q.run[i].gen == j.gen && same_job(&l->q.run[i], &j)) {
                l->q.run[i] = l->q.run[--l->q.nrun];
                break;
            }
        if (j.gen != l->gen) stale = 1;
        if (!stale) changed_locked(l, j.proto, j.name);
        char line[DSYMEM_HOST_MAX + 96];
        line[0] = 0;
        if (won == 1 && !stale) dsyl_backoff_forget(&l->bo, j.proto, j.name);
        if (won == 0 && !stale && !l->stop) {
            uint64_t now = mono_ms();
            dsyl_backoff_fail(&l->bo, j.proto, j.name, now);
            uint64_t until = now;
            dsyl_backoff_blocked(&l->bo, j.proto, j.name, now, &until);
            char h[DSYMEM_HOST_MAX + 1];
            snprintf(line, sizeof line, "tunvless[info]: desync %s: learner found nothing, next sweep in %llu s\n",
                     safe_host(j.name, h, sizeof h), (unsigned long long)((until - now) / 1000));
        }
        if (line[0]) {
            pthread_mutex_unlock(&l->mu);
            fputs(line, stderr);
            pthread_mutex_lock(&l->mu);
        }
    }
    pthread_mutex_unlock(&l->mu);
    return NULL;
}

static struct dsyl_state *learner(void) { return __atomic_load_n(&g_l, __ATOMIC_ACQUIRE); }

/* Create the existing 2 learner workers.  Called with l->mu held from eager
 * start or from the first suitable lazy submission; workers block on l->mu
 * until the caller unlocks.  Bounded start failure: if neither thread could
 * be created the learner is marked stopped/not configured and -1 returned
 * (submission is dropped without side effects). */
static int ensure_workers_locked(struct dsyl_state *l) {
    if (l->nth > 0) return 0;
    if (!l->configured || l->stop) return -1;
    pthread_attr_t a;
    pthread_attr_init(&a);
    tstack_set(&a, DSYL_STACK);
    pthread_t th[DSYL_WORKERS];
    int n = 0;
    for (int i = 0; i < DSYL_WORKERS; i++)
        if (pthread_create(&th[n], &a, worker, l) == 0) n++;
    pthread_attr_destroy(&a);
    if (n == 0) {
        l->stop = 1;
        l->configured = 0;
        return -1;
    }
    memcpy(l->th, th, sizeof th[0] * (size_t)n);
    l->nth = n;
    return 0;
}

static int learner_setup_common(struct dsy_mem *mem, const struct dsyl_provider *prov,
                                uint32_t mark, int lazy) {
    struct dsyl_state *l = learner();
    if (!l) {
        l = calloc(1, sizeof *l);
        if (!l) return -1;
        pthread_mutex_init(&l->mu, NULL);
        pthread_cond_init(&l->cv, NULL);
        l->efd = -1;
        __atomic_store_n(&g_l, l, __ATOMIC_RELEASE);
    }
    pthread_mutex_lock(&l->mu);
    if (l->efd >= 0) close(l->efd);
    l->efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    l->mem = mem;
    memset(&l->prov, 0, sizeof l->prov);
    if (prov != NULL) l->prov = *prov;
    l->mark = mark;
    l->nth = 0;
    l->q.n = 0;
    l->q.nrun = 0;
    l->ch.n = 0;
    l->ch.over = false;
    dsyl_backoff_reset(&l->bo);
    dsyl_bucket_init(&l->bucket, mono_ms());
    l->stop = l->efd < 0;
    l->configured = !l->stop;
    if (l->stop) {
        pthread_mutex_unlock(&l->mu);
        return -1;
    }
    int rc = 0;
    if (!lazy) { rc = ensure_workers_locked(l); }
    pthread_mutex_unlock(&l->mu);
    return rc;
}

int dsylearn_start(struct dsy_mem *mem, uint32_t mark) {
    return learner_setup_common(mem, NULL, mark, 0);
}

int dsylearn_start_provider(const struct dsyl_provider *prov, uint32_t mark) {
    if (prov == NULL || prov->generation == NULL || prov->sweep_plan == NULL ||
        prov->record_plain_loss == NULL || prov->probe_verdict == NULL)
        return -1;
    return learner_setup_common(NULL, prov, mark, 0);
}

int dsylearn_configure_provider(const struct dsyl_provider *prov, uint32_t mark) {
    if (prov == NULL || prov->generation == NULL || prov->sweep_plan == NULL ||
        prov->record_plain_loss == NULL || prov->probe_verdict == NULL)
        return -1;
    return learner_setup_common(NULL, prov, mark, 1);
}

void dsylearn_stop(void) {
    struct dsyl_state *l = learner();
    if (!l) return;
    pthread_t th[DSYL_WORKERS];
    pthread_mutex_lock(&l->mu);
    __atomic_store_n(&l->stop, 1, __ATOMIC_SEQ_CST);
    l->configured = 0;
    l->q.n = 0;
    int n = l->nth;
    l->nth = 0;
    memcpy(th, l->th, sizeof th[0] * (size_t)n);
    pthread_cond_broadcast(&l->cv);
    pthread_mutex_unlock(&l->mu);
    if (l->efd >= 0) {
        uint64_t one = 1;
        ssize_t w = write(l->efd, &one, sizeof one);
        (void)w;
    }
    for (int i = 0; i < n; i++) pthread_join(th[i], NULL);
    pthread_mutex_lock(&l->mu);
    l->q.n = 0;
    l->q.nrun = 0;
    pthread_mutex_unlock(&l->mu);
}

static int submit_common(enum dsy_proto p, const char *name, const uint8_t addr[4], uint16_t port,
                         uint64_t now_ms, int probe_only) {
    struct dsyl_state *l = learner();
    if (!l || !name || !name[0] || addr == NULL) return 0;
    struct dsyl_job j;
    memset(&j, 0, sizeof j);
    j.proto = (uint8_t)p;
    snprintf(j.name, sizeof j.name, "%s", name);
    memcpy(j.addr, addr, 4);
    j.port = port;
    j.probe_only = probe_only ? 1u : 0u;
    pthread_mutex_lock(&l->mu);
    int rc = 0;
    if (!l->stop && l->configured &&
        !dsyl_backoff_blocked(&l->bo, j.proto, j.name, now_ms, NULL)) {
        j.gen = l->gen;
        j.pgen = l->prov.generation != NULL ? l->prov.generation(l->prov.ctx) : 0u;
        rc = dsyl_queue_push(&l->q, &j);
        if (rc == 1) {
            changed_locked(l, j.proto, j.name);
            if (l->nth == 0) {
                /* Lazy start: first suitable probe/fallback submission creates
                 * the existing 2 workers.  On bounded start failure the job is
                 * removed again and the submission reports not queued. */
                if (ensure_workers_locked(l) != 0) {
                    if (l->q.n > 0) l->q.n--;
                    rc = 0;
                }
            }
            if (rc == 1) pthread_cond_signal(&l->cv);
        }
    }
    pthread_mutex_unlock(&l->mu);
    if (rc == 1) {
        char h[DSYMEM_HOST_MAX + 1];
        fprintf(stderr, "tunvless[debug]: desync %s: learner%s queued\n",
                safe_host(j.name, h, sizeof h), j.probe_only ? " probe" : "");
    }
    return rc;
}

int dsylearn_submit(enum dsy_proto p, const char *name, const uint8_t addr[4], uint16_t port, uint64_t now_ms) {
    return submit_common(p, name, addr, port, now_ms, 0);
}

int dsylearn_submit_probe(enum dsy_proto p, const char *name, const uint8_t addr[4],
                          uint16_t port, uint64_t now_ms) {
    return submit_common(p, name, addr, port, now_ms, 1);
}

static void drop_locked(struct dsyl_state *l) {
    l->gen++;
    l->q.n = 0;
    l->ch.n = 0;
    l->ch.over = false;
    dsyl_backoff_reset(&l->bo);
}

bool dsylearn_epoch(struct dsy_mem *m, const char *token) {
    struct dsyl_state *l = learner();
    if (!l) return dsymem_epoch_token(m, token);
    pthread_mutex_lock(&l->mu);
    bool bumped = dsymem_epoch_token(m, token);
    if (bumped) drop_locked(l);
    pthread_mutex_unlock(&l->mu);
    return bumped;
}

void dsylearn_clear(struct dsy_mem *m) {
    struct dsyl_state *l = learner();
    if (!l) {
        dsymem_clear(m);
        return;
    }
    pthread_mutex_lock(&l->mu);
    dsymem_clear(m);
    drop_locked(l);
    pthread_mutex_unlock(&l->mu);
}

int dsylearn_policy_epoch(int (*bump)(void *ud), void *ud) {
    struct dsyl_state *l = learner();
    if (bump == NULL) return 0;
    if (!l) return bump(ud);
    pthread_mutex_lock(&l->mu);
    int changed = bump(ud);
    if (changed) drop_locked(l);
    pthread_mutex_unlock(&l->mu);
    return changed;
}

int dsylearn_policy_clear(int (*wipe)(void *ud), void *ud) {
    struct dsyl_state *l = learner();
    if (wipe == NULL) return -1;
    if (!l) return wipe(ud);
    pthread_mutex_lock(&l->mu);
    int rc = wipe(ud);
    if (rc == 0) drop_locked(l);
    pthread_mutex_unlock(&l->mu);
    return rc;
}

void dsylearn_fallback_down(void) {
    struct dsyl_state *l = learner();
    if (!l) return;
    pthread_mutex_lock(&l->mu);
    for (int i = 0; i < l->bo.n; i++) changed_locked(l, l->bo.v[i].proto, l->bo.v[i].name);
    dsyl_backoff_reset(&l->bo);
    pthread_mutex_unlock(&l->mu);
}

int dsylearn_via(enum dsy_proto p, const char *name, uint64_t now_ms, bool *learning, uint64_t *retry_at_wall) {
    *learning = false;
    *retry_at_wall = 0;
    struct dsyl_state *l = learner();
    if (!l || !name) return 0;
    struct dsyl_job j;
    j.proto = (uint8_t)p;
    snprintf(j.name, sizeof j.name, "%s", name);
    uint64_t until = 0;
    pthread_mutex_lock(&l->mu);
    for (int i = 0; i < l->q.n && !*learning; i++) *learning = same_job(&l->q.v[i], &j);
    for (int i = 0; i < l->q.nrun && !*learning; i++) *learning = l->q.run[i].gen == l->gen && same_job(&l->q.run[i], &j);
    int blocked = !*learning && dsyl_backoff_blocked(&l->bo, j.proto, j.name, now_ms, &until);
    pthread_mutex_unlock(&l->mu);
    if (blocked) *retry_at_wall = wall_s() + (until - now_ms + 999) / 1000;
    return *learning || blocked;
}

size_t dsylearn_take_changed(struct dsyl_changed *out, size_t cap) {
    struct dsyl_state *l = learner();
    if (!l || !out) return 0;
    pthread_mutex_lock(&l->mu);
    size_t n = dsyl_changes_take(&l->ch, out, cap, NULL);
    pthread_mutex_unlock(&l->mu);
    return n;
}

static int row_seen(const struct dsy_top *t, size_t n, const struct dsy_top *r) {
    for (size_t i = 0; i < n; i++)
        if (t[i].proto == r->proto && strcmp(t[i].host, r->host) == 0) return 1;
    return 0;
}

size_t dsyl_card_rows(struct dsy_mem *m, const struct dsyl_changed *ch, size_t nch, bool over, struct dsy_top *out,
                      size_t cap, size_t mem_cap, uint64_t now_s) {
    size_t n = dsymem_take_changed(m, out, mem_cap < cap ? mem_cap : cap, now_s);
    for (size_t i = 0; i < nch && n < cap; i++) {
        if (dsymem_top(m, (enum dsy_proto)ch[i].proto, ch[i].name, &out[n], now_s) >= 0 && !row_seen(out, n, &out[n]))
            n++;
    }
    if (over && n < cap) {
        size_t room = cap - n < DSYL_RECENT ? cap - n : DSYL_RECENT;
        size_t k = dsymem_recent(m, out + n, room, now_s), base = n;
        for (size_t i = 0; i < k; i++)
            if (!row_seen(out, base, &out[base + i])) out[n++] = out[base + i];
    }
    return n;
}

size_t dsylearn_card(struct dsy_mem *m, struct dsy_top *out, size_t cap, size_t mem_cap, uint64_t now_s) {
    struct dsyl_state *l = learner();
    static struct dsyl_changed *ch;
    if (l && !ch) ch = malloc(sizeof *ch * DSYL_BACKOFF_NAMES);
    size_t nch = 0;
    bool over = false;
    if (l && ch) {
        pthread_mutex_lock(&l->mu);
        nch = dsyl_changes_take(&l->ch, ch, DSYL_BACKOFF_NAMES, &over);
        pthread_mutex_unlock(&l->mu);
    }
    if (dsyl_card_hook) dsyl_card_hook();
    return dsyl_card_rows(m, ch, nch, over, out, cap, mem_cap, now_s);
}
