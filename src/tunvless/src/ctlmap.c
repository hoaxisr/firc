#define _GNU_SOURCE
#include "ctlmap.h"
#include "ctlframe.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/types.h>
#include <unistd.h>

#define LOG_W "tunvless[warn]: "
#define SLOTS_MIN 1024
#define MAP_MAX 65536
#define ASK_MAX 256
#define CLOSE_MAX 16384

struct pair { struct cm_addr fake, real; };
struct ask { struct pair p; int state; };
struct pfx { struct cm_addr base; uint8_t len, none; uint32_t ends; };

static struct {
    pthread_mutex_t mu;
    struct cm_addr pool[2];
    uint8_t len[2];
    int wake, told_full;
    struct pair *t;
    size_t slots, n, asks, closes;
    uint32_t all_ends;
    struct ask ask[ASK_MAX];
    struct pfx close[CLOSE_MAX];
} g = { .mu = PTHREAD_MUTEX_INITIALIZER, .wake = -1 };

static union { struct pair map; struct pfx close; } g_buf[CTLFRAME_LINES];

static const struct cm_addr g_no_real;

static int same(const struct cm_addr *a, const struct cm_addr *b) { return !memcmp(a->b, b->b, sizeof a->b); }

struct cm_addr cm_v4(uint32_t a_be) {
    struct cm_addr a = { { [10] = 0xff, [11] = 0xff } };
    memcpy(a.b + 12, &a_be, 4);
    return a;
}

int cm_is_v4(const struct cm_addr *a) {
    static const uint8_t mapped[12] = { [10] = 0xff, [11] = 0xff };
    return !memcmp(a->b, mapped, sizeof mapped);
}

int cm_in_prefixes(const struct cm_addr *a, const struct cm_addr *base, const uint8_t *len, size_t k) {
    for (size_t i = 0; i < k; i++) {
        size_t n = len[i] / 8, rest = len[i] % 8;
        if (cm_is_v4(a) == cm_is_v4(&base[i]) && !memcmp(a->b, base[i].b, n) &&
            (!rest || !((a->b[n] ^ base[i].b[n]) >> (8 - rest))))
            return 1;
    }
    return 0;
}

int ctlmap_init(const struct cm_addr *pool4, int len4, const struct cm_addr *pool6, int len6) {
    if (len4 < 0 || len4 > 32 || len6 < 0 || len6 > 128) return -1;
    pthread_mutex_lock(&g.mu);
    g.pool[0] = *pool4;
    g.len[0] = (uint8_t)(len4 ? 96 + len4 : 0);
    g.pool[1] = *pool6;
    g.len[1] = (uint8_t)len6;
    if (g.wake < 0) g.wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    pthread_mutex_unlock(&g.mu);
    return 0;
}

int ctlmap_wake_fd(void) {
    pthread_mutex_lock(&g.mu);
    int fd = g.wake;
    pthread_mutex_unlock(&g.mu);
    return fd;
}

static void bump(void) {
    uint64_t one = 1;
    if (g.wake >= 0) {
        ssize_t r = write(g.wake, &one, sizeof one);
        (void)r;
    }
}

int ctlmap_in_pool(const struct cm_addr *a) {
    int i = !cm_is_v4(a);
    pthread_mutex_lock(&g.mu);
    int in = g.len[i] && cm_in_prefixes(a, &g.pool[i], &g.len[i], 1);
    pthread_mutex_unlock(&g.mu);
    return in;
}

static size_t home(const struct cm_addr *fake) {
    uint32_t w[4], h = 0;
    memcpy(w, fake->b, sizeof w);
    for (int i = 0; i < 4; i++) h = (h ^ ntohl(w[i])) * 2654435761u;
    return (size_t)((uint64_t)h * g.slots >> 32);
}

static struct pair *find(const struct cm_addr *fake) {
    size_t i = home(fake);
    while (!same(&g.t[i].real, &g_no_real) && !same(&g.t[i].fake, fake)) i = (i + 1) & (g.slots - 1);
    return &g.t[i];
}

static struct pair *known(const struct cm_addr *fake) {
    struct pair *p = g.t ? find(fake) : NULL;
    return p && !same(&p->real, &g_no_real) ? p : NULL;
}

static void drop(struct pair *p) {
    size_t i = (size_t)(p - g.t), last = g.slots - 1;
    for (size_t j = (i + 1) & last; !same(&g.t[j].real, &g_no_real); j = (j + 1) & last) {
        if (((j - home(&g.t[j].fake)) & last) < ((j - i) & last)) continue;
        g.t[i] = g.t[j];
        i = j;
    }
    g.t[i].real = g_no_real;
    g.n--;
}

static int grow(void) {
    struct pair *old = g.t;
    size_t was = g.slots, slots = was ? 2 * was : SLOTS_MIN;
    struct pair *t = calloc(slots, sizeof *t);
    if (!t) return -1;
    g.t = t;
    g.slots = slots;
    for (size_t i = 0; i < was; i++)
        if (!same(&old[i].real, &g_no_real)) *find(&old[i].fake) = old[i];
    free(old);
    return 0;
}

struct cm_real cm_real_of(const struct cm_addr *real) {
    struct cm_real r = { { 0 }, !cm_is_v4(real) };
    if (r.v6) memcpy(r.b, real->b, 16);
    else memcpy(r.b, real->b + 12, 4);
    return r;
}

int ctlmap_lookup(const struct cm_addr *fake, struct cm_real *real) {
    pthread_mutex_lock(&g.mu);
    const struct pair *p = known(fake);
    int st = p ? CM_REAL : CM_NONE;
    if (p) *real = cm_real_of(&p->real);
    pthread_mutex_unlock(&g.mu);
    return st;
}

static struct ask *asked(const struct cm_addr *fake) {
    for (size_t i = 0; i < g.asks; i++)
        if (same(&g.ask[i].p.fake, fake)) return &g.ask[i];
    return NULL;
}

int ctlmap_ask(const struct cm_addr *fake) {
    int r = 0;
    pthread_mutex_lock(&g.mu);
    if (!asked(fake)) {
        const struct pair *p = known(fake);
        if (g.asks == ASK_MAX) r = -1;
        else if (p) g.ask[g.asks++] = (struct ask){ *p, CM_REAL };
        else {
            g.ask[g.asks++] = (struct ask){ { *fake, g_no_real }, CM_PENDING };
            r = 1;
        }
    }
    pthread_mutex_unlock(&g.mu);
    return r;
}

int ctlmap_answer(const struct cm_addr *fake, struct cm_real *real) {
    pthread_mutex_lock(&g.mu);
    const struct ask *a = asked(fake);
    int st = a ? a->state : CM_NONE;
    if (st == CM_REAL) *real = cm_real_of(&a->p.real);
    pthread_mutex_unlock(&g.mu);
    return st;
}

void ctlmap_unask(const struct cm_addr *fake) {
    pthread_mutex_lock(&g.mu);
    struct ask *a = asked(fake);
    if (a) *a = g.ask[--g.asks];
    pthread_mutex_unlock(&g.mu);
}

static int parse_addr(const char *s, size_t n, struct cm_addr *a) {
    char t[INET6_ADDRSTRLEN];
    struct in_addr four;
    if (n >= sizeof t) return -1;
    memcpy(t, s, n);
    t[n] = 0;
    if (inet_pton(AF_INET, t, &four) == 1) {
        *a = cm_v4(four.s_addr);
        return AF_INET;
    }
    return inet_pton(AF_INET6, t, a->b) == 1 ? AF_INET6 : -1;
}

static int parse_own(const char *s, size_t n, struct cm_addr *a) {
    int af = parse_addr(s, n, a);
    return af < 0 || (af == AF_INET6 && cm_is_v4(a)) ? -1 : 0;
}

int cm_parse_prefix(const char *s, struct cm_addr *base, uint8_t *len) {
    const char *sl = strchr(s, '/');
    if (!sl || parse_own(s, (size_t)(sl - s), base) != 0) return -1;
    int v4 = cm_is_v4(base);
    size_t k = strlen(sl + 1);
    if (k < 1 || k > (v4 ? 2 : 3) || strspn(sl + 1, "0123456789") != k) return -1;
    int n = atoi(sl + 1);
    if (n > (v4 ? 32 : 128)) return -1;
    *len = (uint8_t)(v4 ? 96 + n : n);
    return 0;
}

static int take_map(const char *l, void *ud) {
    size_t *n = ud;
    struct pair *p = &g_buf[*n].map;
    const char *sp = strchr(l, ' ');
    if (!sp || parse_own(l, (size_t)(sp - l), &p->fake) != 0 || !ctlmap_in_pool(&p->fake)) return -1;
    if (!strcmp(sp + 1, "-")) p->real = g_no_real;
    else {
        const struct cm_addr zero = cm_v4(0);
        int af = parse_addr(sp + 1, strlen(sp + 1), &p->real);
        if (af < 0 || (af == AF_INET && !cm_is_v4(&p->fake))) return -1;
        if (same(&p->real, &zero)) p->real = g_no_real;
    }
    ++*n;
    return 0;
}

static int take_close(const char *l, void *ud) {
    size_t *n = ud;
    struct pfx *p = &g_buf[*n].close;
    *p = (struct pfx){ 0 };
    if (cm_parse_prefix(l, &p->base, &p->len) != 0) return -1;
    ++*n;
    return 0;
}

static void said_bad(const char *what, size_t bad) {
    if (bad) fprintf(stderr, LOG_W "%s: %zu malformed lines left out\n", what, bad);
}

static int apply_line(const struct pair *l, int *full, int *nomem) {
    int dash = same(&l->real, &g_no_real);
    struct ask *a = asked(&l->fake);
    if (a) *a = (struct ask){ *l, dash ? CM_DENIED : CM_REAL };
    struct pair *p = known(&l->fake);
    if (dash) {
        if (p) drop(p);
        return 1;
    }
    if (p) {
        *p = *l;
        return 1;
    }
    if (g.n == MAP_MAX) {
        if (!a) *full = 1;
        return a != NULL;
    }
    if (g.n * 4 >= g.slots * 3 && grow() != 0) {
        *nomem = 1;
        return 0;
    }
    *find(&l->fake) = *l;
    g.n++;
    return 1;
}

int ctlmap_read_cmd(FILE *in, char **line, size_t *cap, int all) {
    const char *what = all ? "mapall" : "map";
    size_t n = 0, bad;
    if (ctlframe_read(in, line, cap, what, take_map, &n, &bad) != 0) return -1;
    int took = 0, full = 0, warn = 0, nomem = 0;
    pthread_mutex_lock(&g.mu);
    if (all && g.t) {
        memset(g.t, 0, g.slots * sizeof(*g.t));
        g.n = 0;
    }
    for (size_t i = 0; i < n; i++) took += apply_line(&g_buf[i].map, &full, &nomem);
    if (full && !g.told_full) g.told_full = warn = 1;
    bump();
    pthread_mutex_unlock(&g.mu);
    said_bad(what, bad);
    if (warn) fprintf(stderr, LOG_W "the address map is full (%d), later lines are dropped\n", MAP_MAX);
    if (nomem) fprintf(stderr, LOG_W "no memory for the address map — %s lines left out\n", what);
    return took;
}

int ctlmap_read_close(FILE *in, char **line, size_t *cap) {
    size_t n = 0, bad;
    if (ctlframe_read(in, line, cap, "close", take_close, &n, &bad) != 0) return -1;
    said_bad("close", bad);
    int over = 0;
    pthread_mutex_lock(&g.mu);
    for (size_t i = 0; i < n; i++) {
        if (g.closes == CLOSE_MAX) {
            for (size_t j = 0; j < g.closes; j++) g.all_ends += g.close[j].ends;
            g.closes = 0;
            over = 1;
        }
        g.close[g.closes++] = g_buf[i].close;
    }
    if (g.closes > 0) g.close[g.closes - 1].ends++;
    else g.close[g.closes++] = (struct pfx){ .none = 1, .ends = 1 };
    bump();
    pthread_mutex_unlock(&g.mu);
    if (over) fprintf(stderr, LOG_W "%d prefixes wait to be closed — every connection is closed\n", CLOSE_MAX);
    return (int)n;
}

size_t ctlmap_take_closes(struct cm_addr *base, uint8_t *len, size_t cap, int *ends) {
    pthread_mutex_lock(&g.mu);
    size_t k = 0, i = 0;
    int e = -(int)g.all_ends;
    g.all_ends = 0;
    while (!e && i < g.closes) {
        const struct pfx *p = &g.close[i];
        if (!p->none) {
            if (k == cap) break;
            base[k] = p->base;
            len[k] = p->len;
            k++;
        }
        i++;
        e = (int)p->ends;
    }
    memmove(g.close, g.close + i, (g.closes - i) * sizeof(g.close[0]));
    g.closes -= i;
    pthread_mutex_unlock(&g.mu);
    if (ends) *ends = e;
    return k;
}
