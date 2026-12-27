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
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>

#include "dsycat.h"
#include "dsyflow.h"
#include "dsygolden.h"
#include "dsyhs.h"
#include "dsylprobe.h"
#include "dsystrat.h"
#include "dsytry.h"
#include "tstack.h"

#define DSYL_BURST_MT 8000u
#define DSYL_TOKEN_MT 1000u
#define DSYL_RATE_MT_PER_MS 4u
#define DSYL_BACKOFF_FIRST_MS 1800000ull
#define DSYL_BACKOFF_MAX_MS 28800000ull
#define DSYL_STACK (128 * 1024)
#define DSYL_SLICE_MS 15000
#define DSYL_YIELD 2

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

int dsyl_bucket_wait(int stop_fd, pthread_mutex_t *mu, struct dsyl_bucket *b) {
    for (;;) {
        pthread_mutex_lock(mu);
        uint64_t wait = dsyl_bucket_take(b, dsyt_now_ms());
        pthread_mutex_unlock(mu);
        if (!wait) return 0;
        if (dsyt_wait(stop_fd, -1, 0, (int)wait) < 0) return -1;
    }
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

void dsyl_backoff_fail(struct dsyl_backoff *b, uint8_t proto, const char *name, uint64_t now_ms, bool tried) {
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
    e->lapsed = false;
    e->tried = tried;
}

void dsyl_backoff_reset(struct dsyl_backoff *b) { b->n = 0; }

void dsyl_backoff_forget(struct dsyl_backoff *b, uint8_t proto, const char *name) {
    int i = bo_find(b, proto, name);
    if (i >= 0) b->v[i] = b->v[--b->n];
}

static int same_job(const struct dsyl_job *a, const struct dsyl_job *b) {
    return a->proto == b->proto && strcmp(a->name, b->name) == 0;
}

static void queue_take(struct dsyl_queue *q, int i, struct dsyl_job *out) {
    *out = q->v[i];
    q->n--;
    memmove(q->v + i, q->v + i + 1, sizeof q->v[0] * (size_t)(q->n - i));
}

int dsyl_queue_push(struct dsyl_queue *q, const struct dsyl_job *j, struct dsyl_job *out) {
    for (int i = 0; i < q->n; i++)
        if (same_job(&q->v[i], j)) return 0;
    for (int i = 0; i < q->nrun; i++)
        if (q->run[i].gen == j->gen && same_job(&q->run[i], j)) return 0;
    if (q->n >= DSYL_JOBS) {
        int i = q->n - 1;
        while (i >= 0 && !q->v[i].tried) i--;
        if (j->tried || i < 0) return -1;
        queue_take(q, i, out);
    }
    q->v[q->n++] = *j;
    return 1;
}

int dsyl_queue_fresh(const struct dsyl_queue *q) {
    for (int i = 0; i < q->n; i++)
        if (!q->v[i].tried) return i;
    return -1;
}

struct dsyl_job dsyl_queue_pop(struct dsyl_queue *q) {
    int i = dsyl_queue_fresh(q);
    if (i < 0) i = 0;
    struct dsyl_job j;
    queue_take(q, i, &j);
    j.no = ++q->popped;
    q->run[q->nrun++] = j;
    return j;
}

struct dsyl_state {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t th[DSYL_WORKERS];
    int nth;
    int efd;
    int stop;
    uint32_t gen;
    struct dsy_mem *mem;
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

void dsyl_backoff_lapse(struct dsyl_backoff *b, uint64_t now_ms, struct dsyl_changes *c) {
    for (int i = 0; i < b->n; i++) {
        struct dsyl_bo *e = &b->v[i];
        if (e->lapsed || now_ms < e->until_ms) continue;
        e->lapsed = true;
        dsyl_changes_add(c, e->proto, e->name);
    }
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

static uint64_t wall_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec;
}

static int stopping(struct dsyl_state *l) { return __atomic_load_n(&l->stop, __ATOMIC_SEQ_CST); }

static const char *safe_host(const char *name, char *out, size_t cap) {
    size_t i = 0;
    for (; name[i] && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)name[i];
        out[i] = c > ' ' && c < 0x7f ? (char)c : '?';
    }
    out[i] = 0;
    return out;
}

static const char *slot_id(enum dsy_proto p, uint8_t slot, char *out, size_t cap) {
    snprintf(out, cap, "?");
    dsystrat_id(p, slot, out, cap);
    return out;
}

static void log_verdict(const struct dsyl_job *j, uint8_t id, const char *verdict, const char *reason, uint64_t ms) {
    char h[DSYMEM_HOST_MAX + 1], sid[48];
    fprintf(stderr, "tunvless[debug]: desync %s: learner %sstrategy %s %s (%s) in %llu ms\n",
            safe_host(j->name, h, sizeof h), j->proto == DSY_QUIC ? "quic " : "", slot_id(j->proto, id, sid, sizeof sid),
            verdict, reason, (unsigned long long)ms);
}

static int current_locked(const struct dsyl_state *l, const struct dsyl_job *j) {
    if (j->gen != l->gen) return 0;
    for (int i = 0; i < l->q.nrun; i++)
        if (l->q.run[i].no == j->no) return 1;
    return 0;
}

static int record_if_current(struct dsyl_state *l, const struct dsyl_job *j, uint8_t id, int success,
                             uint32_t latency_ms, const char *reason, int host_only) {
    pthread_mutex_lock(&l->mu);
    int cur = current_locked(l, j);
    if (cur) dsymem_record_learn(l->mem, (enum dsy_proto)j->proto, j->name, id, success, latency_ms, reason,
                                 wall_s(), host_only);
    pthread_mutex_unlock(&l->mu);
    return cur;
}

static void skipped_if_current(struct dsyl_state *l, const struct dsyl_job *j, uint8_t id, int unfit) {
    pthread_mutex_lock(&l->mu);
    if (current_locked(l, j)) dsymem_skipped(l->mem, id, unfit, wall_s());
    pthread_mutex_unlock(&l->mu);
}

static void log_skipped(const struct dsyl_job *j, uint8_t id) {
    char h[DSYMEM_HOST_MAX + 1], sid[48];
    fprintf(stderr, "tunvless[debug]: desync %s: learner strategy %s skipped\n", safe_host(j->name, h, sizeof h),
            slot_id(DSY_TCP, id, sid, sizeof sid));
}

static void unopened(struct dsyl_state *l, const struct dsyl_job *j, uint8_t id, const char *why) {
    if (record_if_current(l, j, id, 0, 0, why, 0)) log_verdict(j, id, "loss", why, 0);
}

static int is_stale(struct dsyl_state *l, const struct dsyl_job *j) {
    pthread_mutex_lock(&l->mu);
    int stale = !current_locked(l, j);
    pthread_mutex_unlock(&l->mu);
    return stale;
}

int dsyl_play_bounded(int fd, uint32_t mark, const struct dsy_dialed *at, const uint8_t *hello, size_t n, const struct dsy_profile *prof) {
    int fl = fcntl(fd, F_GETFL, 0);
    struct timeval tv = {.tv_sec = 1};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    int rc = dsy_play(fd, mark, at, hello, n, prof);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    return rc;
}

static int others_wait(struct dsyl_state *l) {
    pthread_mutex_lock(&l->mu);
    int w = dsyl_queue_fresh(&l->q) >= 0;
    pthread_mutex_unlock(&l->mu);
    return w;
}

static int sweep(struct dsyl_state *l, struct dsyl_job *j, int *stale) {
    uint8_t order[DSY_MEM_MAX];
    int quic = j->proto == DSY_QUIC;
    int n = dsymem_sweep(l->mem, (enum dsy_proto)j->proto, j->name, DSY_MEM_MAX - 1, order, DSY_MEM_MAX, wall_s());
    struct dsyl_hello *hello = quic ? NULL : malloc(sizeof *hello);
    struct dsyt_qprobe *qb = quic ? malloc(sizeof *qb) : NULL;
    if (quic ? !qb : !hello) {
        free(hello);
        free(qb);
        return -1;
    }
    int fd = -1, cfail = 0, won = 0, opened = 0, answers = 0;
    uint8_t unheard = 0;
    const char *unheard_why = NULL;
    struct dsy_dialed at = {0};
    char h[DSYMEM_HOST_MAX + 1], sid[48];
    uint64_t slice_ms = dsyt_now_ms() + DSYL_SLICE_MS;
    for (int i = 0; i < n && j->tried < n && !stopping(l); i++) {
        if (j->tried && dsyt_now_ms() >= slice_ms && others_wait(l)) {
            won = DSYL_YIELD;
            break;
        }
        uint8_t id = order[i];
        struct dsy_profile prof;
        if (!quic && id && dsystrat_tcp(id, &prof) != 0) continue;
        int opens = !quic && id && dsy_own_handshake(&prof);
        int ask = opens && unheard && !answers;
        int warms = opens && !ask && dsy_warms(&prof);
        if (warms && dsyl_tls_hello(j->name, hello) != 0) {
            won = -1;
            break;
        }
        if (fd >= 0 && (opens || opened)) {
            close(fd);
            fd = -1;
        }
        if (fd < 0) {
            if (dsyl_bucket_wait(l->efd, &l->mu, &l->bucket) < 0 || (warms && dsyl_bucket_wait(l->efd, &l->mu, &l->bucket) < 0)) break;
            if (is_stale(l, j)) {
                *stale = 1;
                break;
            }
            uint64_t t0 = dsyt_now_ms();
            int err = dsyt_dial(l->efd, quic, j->addr, j->port, dsystrat_reads_ttl(), opens && !ask ? &prof : NULL, l->mark,
                                warms ? hello->b : NULL, warms ? hello->n : 0, &at, &fd);
            opened = opens && !ask;
            if (err == EINTR) break;
            if (err) {
                const char *why = warms ? dsycat_open_reason(&prof, err) : dsycat_dial_reason(err);
                if (err < 0) log_skipped(j, id);
                else fprintf(stderr, "tunvless[debug]: desync %s: learner dial failed (%s) in %llu ms\n",
                             safe_host(j->name, h, sizeof h), why ? why : "local", (unsigned long long)(dsyt_now_ms() - t0));
                if (opened) {
                    const char *loss = warms ? why : "connect";
                    if (!why) {
                        skipped_if_current(l, j, id, err > 0 || err == DSY_ENOTTL);
                    } else if (answers) {
                        unopened(l, j, id, loss);
                    } else {
                        unheard = id;
                        unheard_why = loss;
                    }
                    continue;
                }
                if (!why) {
                    won = -1;
                    break;
                }
                record_if_current(l, j, 0, 0, (uint32_t)(dsyt_now_ms() - t0), why, 1);
                if (++cfail == 2) {
                    j->cut = true;
                    break;
                }
                if (ask) i--;
                continue;
            }
            cfail = 0;
            answers |= !opened;
            if (answers && unheard) {
                unopened(l, j, unheard, unheard_why);
                unheard = 0;
            }
            if (ask) {
                i--;
                continue;
            }
        }
        if (quic) {
            if (dsyl_quic_initials(j->name, &qb->qi, qb->init, qb->init_n) != 0) {
                won = -1;
                break;
            }
            uint64_t t0 = dsyt_now_ms();
            const char *reason = "ok";
            int v = dsyt_qplay(fd, l->mark, qb, id, NULL);
            if (v == 1) {
                fprintf(stderr, "tunvless[debug]: desync %s: learner quic strategy %s skipped\n",
                        safe_host(j->name, h, sizeof h), slot_id(DSY_QUIC, id, sid, sizeof sid));
                skipped_if_current(l, j, id, 1);
                close(fd);
                fd = -1;
                continue;
            }
            if (v == 0) {
                v = dsyt_qreply(l->efd, fd, qb, &reason);
                if (v == -2) break;
            } else {
                reason = "play";
            }
            uint32_t lat = (uint32_t)(dsyt_now_ms() - t0);
            j->tried++;
            if (record_if_current(l, j, id, v == 1, lat, v == 1 ? "ok" : reason, 0)) {
                log_verdict(j, id, v == 1 ? "win" : "loss", v == 1 ? "ok" : reason, lat);
            } else {
                *stale = 1;
                fprintf(stderr, "tunvless[debug]: desync %s: learner quic strategy %s dropped: the memory changed\n",
                        safe_host(j->name, h, sizeof h), slot_id(DSY_QUIC, id, sid, sizeof sid));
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
        if (!warms && dsyl_tls_hello(j->name, hello) != 0) {
            won = -1;
            break;
        }
        uint64_t t0 = dsyt_now_ms();
        const char *reason = "ok";
        int v;
        if (id == 0) {
            int sr = dsyt_send_all(l->efd, fd, hello->b, hello->n);
            if (sr == -2) break;
            v = sr == 0 ? 0 : -1;
            if (sr) reason = "play";
        } else {
            int rc = dsyl_play_bounded(fd, l->mark, &at, hello->b, hello->n, &prof);
            if (dsy_play_skipped(rc)) {
                log_skipped(j, id);
                skipped_if_current(l, j, id, rc == DSY_ENOTTL);
                continue;
            }
            if (stopping(l)) break;
            v = rc == 0 ? 0 : -1;
            if (rc) reason = "play";
        }
        if (v == 0) {
            v = dsyt_reply(l->efd, fd, hello, id ? &prof : NULL, &reason);
            if (v == -2) break;
        }
        uint32_t lat = (uint32_t)(dsyt_now_ms() - t0);
        j->tried++;
        if (record_if_current(l, j, id, v == 1, lat, v == 1 ? "ok" : reason, 0)) {
            log_verdict(j, id, v == 1 ? "win" : "loss", v == 1 ? "ok" : reason, lat);
        } else {
            *stale = 1;
            fprintf(stderr, "tunvless[debug]: desync %s: learner strategy %s dropped: the memory changed\n",
                    safe_host(j->name, h, sizeof h), slot_id(DSY_TCP, id, sid, sizeof sid));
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
    dsyl_hello_free(hello);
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
        struct dsyl_job j = dsyl_queue_pop(&l->q);
        pthread_mutex_unlock(&l->mu);
        int stale = 0;
        int won = sweep(l, &j, &stale);
        pthread_mutex_lock(&l->mu);
        if (!current_locked(l, &j)) stale = 1;
        for (int i = 0; i < l->q.nrun; i++)
            if (l->q.run[i].no == j.no) {
                l->q.run[i] = l->q.run[--l->q.nrun];
                break;
            }
        if (won == DSYL_YIELD && !stale && !l->stop) dsyl_queue_push(&l->q, &j, NULL);
        if (!stale) changed_locked(l, j.proto, j.name);
        char line[DSYMEM_HOST_MAX + 96];
        line[0] = 0;
        if (won == 1 && !stale) dsyl_backoff_forget(&l->bo, j.proto, j.name);
        if (won == 0 && !stale && !l->stop) {
            uint64_t now = dsyt_now_ms();
            dsyl_backoff_fail(&l->bo, j.proto, j.name, now, j.tried > 0 && !j.cut);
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

int dsylearn_start(struct dsy_mem *mem, uint32_t mark) {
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
    l->mark = mark;
    l->nth = 0;
    l->q.n = 0;
    l->q.nrun = 0;
    l->ch.n = 0;
    l->ch.over = false;
    dsyl_backoff_reset(&l->bo);
    dsyl_bucket_init(&l->bucket, dsyt_now_ms());
    l->stop = l->efd < 0;
    pthread_mutex_unlock(&l->mu);
    if (l->efd < 0) return -1;
    pthread_attr_t a;
    pthread_attr_init(&a);
    tstack_set(&a, DSYL_STACK);
    pthread_t th[DSYL_WORKERS];
    int n = 0;
    for (int i = 0; i < DSYL_WORKERS; i++)
        if (pthread_create(&th[n], &a, worker, l) == 0) n++;
    pthread_attr_destroy(&a);
    pthread_mutex_lock(&l->mu);
    memcpy(l->th, th, sizeof th[0] * (size_t)n);
    l->nth = n;
    pthread_mutex_unlock(&l->mu);
    if (n == 0) {
        __atomic_store_n(&l->stop, 1, __ATOMIC_SEQ_CST);
        return -1;
    }
    return 0;
}

void dsylearn_stop(void) {
    struct dsyl_state *l = learner();
    if (!l) return;
    pthread_t th[DSYL_WORKERS];
    pthread_mutex_lock(&l->mu);
    __atomic_store_n(&l->stop, 1, __ATOMIC_SEQ_CST);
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

int dsylearn_submit(enum dsy_proto p, const char *name, const uint8_t addr[4], uint16_t port, uint64_t now_ms) {
    struct dsyl_state *l = learner();
    if (!l || !name || !name[0]) return 0;
    struct dsyl_job j;
    memset(&j, 0, sizeof j);
    j.proto = (uint8_t)p;
    snprintf(j.name, sizeof j.name, "%s", name);
    memcpy(j.addr, addr, 4);
    j.port = port;
    pthread_mutex_lock(&l->mu);
    int rc = 0;
    if (!l->stop && !dsyl_backoff_blocked(&l->bo, j.proto, j.name, now_ms, NULL)) {
        j.gen = l->gen;
        struct dsyl_job out = {0};
        rc = dsyl_queue_push(&l->q, &j, &out);
        if (out.name[0]) changed_locked(l, out.proto, out.name);
        if (rc == 1) {
            changed_locked(l, j.proto, j.name);
            pthread_cond_signal(&l->cv);
        }
    }
    pthread_mutex_unlock(&l->mu);
    if (rc == 1) {
        char h[DSYMEM_HOST_MAX + 1];
        fprintf(stderr, "tunvless[debug]: desync %s: learner queued\n", safe_host(j.name, h, sizeof h));
    }
    return rc;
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

int dsylearn_forget(struct dsy_mem *m, enum dsy_proto p, const char *name) {
    struct dsyl_state *l = learner();
    if (!l) return dsymem_forget(m, p, name);
    struct dsyl_job j;
    j.proto = (uint8_t)p;
    snprintf(j.name, sizeof j.name, "%s", name);
    pthread_mutex_lock(&l->mu);
    int gone = dsymem_forget(m, p, name);
    struct dsyl_job out;
    for (int i = l->q.n - 1; i >= 0; i--)
        if (same_job(&l->q.v[i], &j)) {
            queue_take(&l->q, i, &out);
            gone = 1;
        }
    for (int i = l->q.nrun - 1; i >= 0; i--)
        if (same_job(&l->q.run[i], &j)) {
            l->q.run[i] = l->q.run[--l->q.nrun];
            gone = 1;
        }
    for (int i = l->ch.n - 1; i >= 0; i--)
        if (l->ch.v[i].proto == j.proto && strcmp(l->ch.v[i].name, name) == 0) l->ch.v[i] = l->ch.v[--l->ch.n];
    dsyl_backoff_forget(&l->bo, j.proto, name);
    pthread_mutex_unlock(&l->mu);
    return gone;
}

void dsylearn_fallback_down(void) {
    struct dsyl_state *l = learner();
    if (!l) return;
    pthread_mutex_lock(&l->mu);
    for (int i = 0; i < l->bo.n; i++) changed_locked(l, l->bo.v[i].proto, l->bo.v[i].name);
    dsyl_backoff_reset(&l->bo);
    pthread_mutex_unlock(&l->mu);
}

int dsylearn_spent(enum dsy_proto p, const char *name, uint64_t now_ms) {
    struct dsyl_state *l = learner();
    if (!l) return 0;
    pthread_mutex_lock(&l->mu);
    int i = bo_find(&l->bo, (uint8_t)p, name);
    int spent = i >= 0 && l->bo.v[i].tried && now_ms < l->bo.v[i].until_ms;
    pthread_mutex_unlock(&l->mu);
    return spent;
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

size_t dsylearn_card(struct dsy_mem *m, struct dsy_top *out, size_t cap, size_t mem_cap, uint64_t now_s,
                     uint64_t now_ms) {
    struct dsyl_state *l = learner();
    static struct dsyl_changed *ch;
    if (l && !ch) ch = malloc(sizeof *ch * DSYL_BACKOFF_NAMES);
    size_t nch = 0;
    bool over = false;
    if (l && ch) {
        pthread_mutex_lock(&l->mu);
        dsyl_backoff_lapse(&l->bo, now_ms, &l->ch);
        nch = dsyl_changes_take(&l->ch, ch, DSYL_BACKOFF_NAMES, &over);
        pthread_mutex_unlock(&l->mu);
    }
    if (dsyl_card_hook) dsyl_card_hook();
    return dsyl_card_rows(m, ch, nch, over, out, cap, mem_cap, now_s);
}
