#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "dsylearn.h"
#include "dsyflow.h"
#include "dsyquic.h"
#include "dsyqplay.h"
#include "osrand.h"
#include "sockmark.h"
#include "tstack.h"
#include "tun.h"

#define LEARN_MAX 16
#define LEARN_WORKERS 2
#define LEARN_TCP_MS 5000
#define LEARN_QUIC_MS 3000

struct job {
    struct job *next;
    enum dsy_proto proto;
    char sni[DSYMEM_HOST_MAX + 1];
    uint64_t epoch;
    uint8_t addr[4];
    uint16_t port;
    int busy, n;
    size_t len[DSYQ_HELD_MAX];
    uint8_t data[];
};

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static struct job *g_jobs;
static int g_count, g_stop, g_nworkers;
static pthread_t g_workers[LEARN_WORKERS];
static struct dsy_mem *g_mem;
static uint32_t g_mark;

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t wall_s(void) { return (uint64_t)time(NULL); }

static int dial(const struct job *j) {
    int fd = socket(AF_INET, (j->proto == DSY_TCP ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(j->port);
    memcpy(&a.sin_addr, j->addr, 4);
    struct timeval tv = { .tv_sec = LEARN_TCP_MS / 1000 };
    int one = 1;
    if (tr_sock_prepare(fd) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) != 0 ||
        (j->proto == DSY_TCP && setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0) ||
        connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static ssize_t read_due(int fd, void *buf, size_t cap, uint64_t due) {
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= due) return -1;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int r = poll(&p, 1, (int)(due - now));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        ssize_t n = recv(fd, buf, cap, MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
        return n;
    }
}

static int send_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static const char *tcp_try(int fd, const struct job *j, int id) {
    if (id == 0) {
        if (send_all(fd, j->data, j->len[0]) != 0) return "play";
    } else {
        struct dsy_profile p;
        if (dsy_golden(id, &p) != 0) return "unsupported";
        int r = dsy_play(fd, g_mark, j->data, j->len[0], &p);
        if (r == -2 || r == DSY_ENOTS || (r == -1 && errno == EMSGSIZE)) return "unsupported";
        if (r != 0) return "play";
    }
    uint8_t head[6];
    size_t have = 0;
    uint64_t due = mono_ms() + LEARN_TCP_MS;
    while (have < sizeof head) {
        ssize_t n = read_due(fd, head + have, sizeof head - have, due);
        if (n <= 0) return n == 0 ? "rst" : "deadline";
        have += (size_t)n;
        if (head[0] == 0x15) return "alert";
    }
    return head[0] == 0x16 && head[1] == 3 && head[5] == 2 ? "ok" : "reply";
}

static int quic_initials(const struct job *j, uint8_t packets[DSYQ_HELD_MAX][UDP_DGRAM_MAX],
                         size_t *lens, struct dsy_qinit *first) {
    uint8_t dcid[20], original[20], plain[4096];
    if (os_rand_seed(dcid, sizeof dcid) != 0) return -1;
    size_t off = 0;
    for (int i = 0; i < j->n; i++) {
        struct dsy_qinit q;
        size_t len;
        uint64_t pn;
        if (dsyq_parse(j->data + off, j->len[i], &q) != 0 || q.token_len || q.dcid_len < 8 ||
            dsyq_open(&q, j->data + off, j->len[i], plain, sizeof plain, &len, &pn) != 0) return -1;
        off += j->len[i];
        if (i == 0) memcpy(original, q.dcid, q.dcid_len);
        else if (q.version != first->version || q.dcid_len != first->dcid_len ||
                 memcmp(q.dcid, original, q.dcid_len) != 0 || q.scid_len != first->scid_len ||
                 memcmp(q.scid, first->scid, q.scid_len) != 0) return -1;
        if (dsyq_rekey(&q, dcid) != 0 ||
            dsyq_seal(&q, pn, plain, len, 1200, packets[i], UDP_DGRAM_MAX, &lens[i]) != 0) return -1;
        if (i == 0) *first = q;
    }
    return 0;
}

static const char *quic_try(int fd, const struct job *j, int id) {
    uint8_t packets[DSYQ_HELD_MAX][UDP_DGRAM_MAX];
    size_t lens[DSYQ_HELD_MAX];
    const uint8_t *held[DSYQ_HELD_MAX];
    struct dsy_qinit first;
    if (quic_initials(j, packets, lens, &first) != 0) return "local";
    for (int i = 0; i < j->n; i++) held[i] = packets[i];
    struct dsy_qprofile pr = {0};
    if (id != 0 && dsy_qgolden(id, &pr) != 0) return "unsupported";
    int ttl = 64, mtu = 1500;
    socklen_t sl = sizeof ttl;
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &sl) != 0) ttl = 64;
    sl = sizeof mtu;
    if (getsockopt(fd, IPPROTO_IP, IP_MTU, &mtu, &sl) != 0 || mtu <= 0) mtu = 1500;
    struct dsy_qplan *plan = malloc(sizeof *plan);
    if (!plan) return "local";
    const char *why = "play";
    if (dsyq_plan(&pr, held, lens, j->n, ttl, mtu, plan) != 0) {
        why = "unsupported";
    } else {
        int ok = 1;
        for (int i = 0; i < plan->nd && ok; i++) {
            int v = plan->d[i].ttl;
            ok = setsockopt(fd, IPPROTO_IP, IP_TTL, &v, sizeof v) == 0 &&
                 send(fd, plan->d[i].p, plan->d[i].n, MSG_NOSIGNAL) == (ssize_t)plan->d[i].n;
        }
        if (ok) {
            uint8_t buf[UDP_DGRAM_MAX];
            struct dsy_qcrypto cr = {0};
            uint64_t due = mono_ms() + LEARN_QUIC_MS;
            why = "deadline";
            for (;;) {
                ssize_t n = read_due(fd, buf, sizeof buf, due);
                if (n <= 0) break;
                if (dsyq_server_reply(&first, buf, (size_t)n, &cr)) {
                    why = "ok";
                    break;
                }
            }
        }
    }
    free(plan);
    return why;
}

static void unlink_job(struct job *j) {
    struct job **p = &g_jobs;
    while (*p != j) p = &(*p)->next;
    *p = j->next;
}

static void append_job(struct job *j) {
    struct job **p = &g_jobs;
    while (*p) p = &(*p)->next;
    *p = j;
    j->next = NULL;
}

static struct job *next_job(void) {
    for (struct job *j = g_jobs; j; j = j->next) {
        if (!j->busy) return j;
    }
    return NULL;
}

static void *worker(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_mu);
    while (!g_stop) {
        struct job *j = next_job();
        if (!j) {
            pthread_cond_wait(&g_cond, &g_mu);
            continue;
        }
        j->busy = 1;
        pthread_mutex_unlock(&g_mu);

        uint8_t id;
        int n = dsymem_untried(g_mem, j->proto, j->sni, &id, 1, wall_s(), j->epoch);
        int again = 0;
        if (n && dsymem_proven(g_mem, j->proto, j->sni, wall_s()) < 0) {
            uint64_t start = mono_ms();
            int fd = dial(j);
            const char *why = fd < 0 ? "connect" :
                              j->proto == DSY_TCP ? tcp_try(fd, j, id) : quic_try(fd, j, id);
            if (fd >= 0) close(fd);
            int win = strcmp(why, "ok") == 0;
            if (strcmp(why, "local") != 0) {
                uint32_t ms = (uint32_t)(mono_ms() - start);
                dsymem_record_epoch(g_mem, j->proto, j->sni, id, win, win ? ms : 0, why, wall_s(), j->epoch);
                fprintf(stderr, "tunvless[debug]: desync %s: %sbackground strategy %u %s (%s) in %u ms\n",
                        j->sni, j->proto == DSY_QUIC ? "quic " : "", id, win ? "win" : "loss", why, ms);
                again = !win && dsymem_untried(g_mem, j->proto, j->sni, &id, 1, wall_s(), j->epoch) > 0;
            }
        }

        pthread_mutex_lock(&g_mu);
        unlink_job(j);
        if (again && !g_stop) {
            j->busy = 0;
            append_job(j);
        } else {
            free(j);
            g_count--;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

void dsylearn_start(struct dsy_mem *mem, uint32_t mark) {
    g_mem = mem;
    g_mark = mark;
    g_stop = 0;
    pthread_attr_t a;
    if (pthread_attr_init(&a) != 0) return;
    if (tstack_set(&a, 128 * 1024) == 0) {
        for (int i = 0; i < LEARN_WORKERS; i++) {
            if (pthread_create(&g_workers[g_nworkers], &a, worker, NULL) == 0) g_nworkers++;
        }
    }
    pthread_attr_destroy(&a);
    if (!g_nworkers) fprintf(stderr, "tunvless[warn]: no desync background workers\n");
}

void dsylearn_stop(void) {
    pthread_mutex_lock(&g_mu);
    g_stop = 1;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_mu);
    for (int i = 0; i < g_nworkers; i++) pthread_join(g_workers[i], NULL);
    while (g_jobs) {
        struct job *j = g_jobs;
        g_jobs = j->next;
        free(j);
    }
    g_nworkers = g_count = 0;
}

void dsylearn_submit(enum dsy_proto proto, const char *sni, const uint8_t *addr, uint16_t port,
                     const uint8_t *const *data, const size_t *len, int n) {
    size_t sl = strlen(sni);
    if (!g_nworkers || !sl || sl > DSYMEM_HOST_MAX || n < 1 || n > DSYQ_HELD_MAX) return;
    uint64_t epoch = dsymem_epoch(g_mem);
    uint8_t id;
    if (!dsymem_untried(g_mem, proto, sni, &id, 1, wall_s(), epoch)) return;
    size_t size = 0;
    for (int i = 0; i < n; i++) {
        if (!len[i] || len[i] > (proto == DSY_TCP ? 8192u : UDP_DGRAM_MAX)) return;
        size += len[i];
    }
    pthread_mutex_lock(&g_mu);
    if (g_stop || g_count >= LEARN_MAX) goto out;
    for (struct job *j = g_jobs; j; j = j->next) {
        if (j->proto == proto && j->epoch == epoch && strcasecmp(j->sni, sni) == 0) goto out;
    }
    struct job *j = calloc(1, sizeof *j + size);
    if (!j) goto out;
    j->proto = proto;
    j->epoch = epoch;
    memcpy(j->sni, sni, sl + 1);
    memcpy(j->addr, addr, 4);
    j->port = port;
    j->n = n;
    size_t off = 0;
    for (int i = 0; i < n; i++) {
        j->len[i] = len[i];
        memcpy(j->data + off, data[i], len[i]);
        off += len[i];
    }
    append_job(j);
    g_count++;
    pthread_cond_signal(&g_cond);
out:
    pthread_mutex_unlock(&g_mu);
}
