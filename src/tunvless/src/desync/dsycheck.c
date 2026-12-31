#define _GNU_SOURCE
#include "dsycheck.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <unistd.h>

#include "dsyblob.h"
#include "dsycat.h"
#include "dsyfind.h"
#include "dsyflow.h"
#include "dsylearn.h"
#include "dsylprobe.h"
#include "dsyqgold.h"
#include "dsystrat.h"
#include "dsytry.h"
#include "dsyuser.h"
#include "tstack.h"

#define TRIES 3
#define PLAYERS 4
#define PROGRESS_MS 1000
#define SITES_MAX 5
#define COLUMNS_MAX (2 * SITES_MAX)
#define HOST_MAX 253
#define PLAYER_STACK (128 * 1024)

struct cell {
    uint8_t won, tried, noconn, unsent, held, off, live;
};

struct dsyc_plan {
    size_t rows, sites;
    int live;
    struct cell cell[];
};

struct dsyc_plan *dsyc_plan_new(size_t strategies, size_t sites) {
    struct dsyc_plan *p = calloc(1, sizeof *p + (strategies + 1) * sites * sizeof *p->cell);
    if (!p) return NULL;
    p->rows = strategies + 1;
    p->sites = sites;
    return p;
}

void dsyc_plan_row(struct dsyc_plan *p, size_t row, int open) {
    for (size_t s = 0; s < p->sites; s++) p->cell[row * p->sites + s] = (struct cell){.unsent = !open};
}

void dsyc_plan_off(struct dsyc_plan *p, size_t row, size_t site) { p->cell[row * p->sites + site].off = 1; }

static int over(const struct cell *c, size_t row) {
    return c->off || c->unsent || c->noconn >= TRIES || c->tried >= TRIES || (row ? c->tried && !c->won : c->won);
}

static int may_start(const struct dsyc_plan *p, size_t row, size_t site) {
    const struct cell *base = &p->cell[site], *c = &p->cell[row * p->sites + site];
    if (row && (base->tried < TRIES || base->won)) return 0;
    if (over(c, row) || c->live >= TRIES - c->noconn) return 0;
    return c->live < (row && !c->tried ? 1 : TRIES - c->tried);
}

int dsyc_plan_next(struct dsyc_plan *p, size_t *row, size_t *site) {
    uint8_t live[COLUMNS_MAX] = {0};
    for (size_t i = 0; i < p->rows * p->sites; i++) live[i % p->sites] += p->cell[i].live;
    for (size_t r = 0; p->live < PLAYERS && r < p->rows; r++)
        for (size_t s = 0; s < p->sites; s++) {
            if (live[s] >= DSYC_SITE_LIVE || !may_start(p, r, s)) continue;
            p->cell[r * p->sites + s].live++;
            p->live++;
            *row = r;
            *site = s;
            return 1;
        }
    return p->live ? 0 : -1;
}

void dsyc_plan_done(struct dsyc_plan *p, size_t row, size_t site, enum dsy_try_end end) {
    struct cell *c = &p->cell[row * p->sites + site];
    int held = end == DSY_TRY_UNSENT || end == DSY_TRY_UNFIT, unsent = held && row && !c->won;
    c->live--;
    p->live--;
    c->won += end == DSY_TRY_WON;
    c->tried += end == DSY_TRY_WON || end == DSY_TRY_LOST;
    c->unsent |= unsent;
    c->held |= held;
    c->noconn += end == DSY_TRY_NOCONN || (held && !unsent);
}

enum dsyc_state dsyc_plan_state(const struct dsyc_plan *p, size_t row, size_t site, unsigned *opened, unsigned *tried) {
    const struct cell *c = &p->cell[row * p->sites + site];
    *opened = c->won;
    *tried = c->tried;
    if (c->live || !over(c, row)) return DSYC_RUN;
    if (c->unsent) return DSYC_UNSENT;
    if (c->noconn < TRIES) return DSYC_END;
    return !row && c->held ? DSYC_UNSENT : DSYC_NOCONN;
}

enum dsy_try_end dsy_try_tls(int stop_fd, uint32_t mark, const char *host, const uint8_t addr[4], uint16_t port,
                             const struct dsy_profile *prof, uint32_t *ms) {
    enum dsy_try_end end = DSY_TRY_UNSENT;
    struct dsyl_hello *hello = malloc(sizeof *hello);
    struct dsy_dialed at = {0};
    uint64_t t0 = 0;
    int fd = -1;
    *ms = 0;
    if (hello && dsyl_tls_hello(host, hello) == 0) {
        t0 = dsyt_now_ms();
        int err = dsyt_dial(stop_fd, 0, addr, port, prof && dsyttl_wanted(prof), prof, mark, hello->b, hello->n, &at, &fd);
        if (err == EINTR) end = DSY_TRY_STOPPED;
        else if (err == DSY_ENOTTL) end = DSY_TRY_UNFIT;
        else if (err) end = !prof || !dsy_own_handshake(prof) ? DSY_TRY_NOCONN : dsycat_dial_reason(err) ? DSY_TRY_LOST : DSY_TRY_UNSENT;
    }
    if (fd >= 0) {
        const char *reason;
        if (!prof || !dsy_warms(prof)) t0 = dsyt_now_ms();
        int rc = prof ? dsyl_play_bounded(fd, mark, &at, hello->b, hello->n, prof)
                      : dsyt_send_all(stop_fd, fd, hello->b, hello->n);
        int unsent = prof && (rc == DSY_ELOCAL || dsy_play_skipped(rc));
        if (rc == 0) rc = dsyt_reply(stop_fd, fd, hello, prof, &reason);
        if (rc == DSY_ENOTTL) end = DSY_TRY_UNFIT;
        if (!unsent) end = rc == 1 ? DSY_TRY_WON : rc == -2 ? DSY_TRY_STOPPED : DSY_TRY_LOST;
        *ms = (uint32_t)(dsyt_now_ms() - t0);
        close(fd);
    }
    dsyl_hello_free(hello);
    return end;
}

enum dsy_try_end dsy_try_quic(int stop_fd, uint32_t mark, const char *host, const uint8_t addr[4], uint16_t port, int slot,
                              const struct dsy_profile *prof, uint32_t *ms) {
    enum dsy_try_end end = DSY_TRY_UNSENT;
    struct dsyt_qprobe *b = malloc(sizeof *b);
    struct dsy_dialed at = {0};
    int fd = -1;
    *ms = 0;
    if (b && dsyl_quic_initials(host, &b->qi, b->init, b->init_n) == 0) {
        int err = dsyt_dial(stop_fd, 1, addr, port, 0, NULL, 0, NULL, 0, &at, &fd);
        if (err) end = err == EINTR ? DSY_TRY_STOPPED : DSY_TRY_NOCONN;
    }
    if (fd >= 0) {
        uint64_t t0 = dsyt_now_ms();
        const char *reason = "";
        int sent = dsyt_qplay(fd, mark, b, slot, prof);
        int closed = sent < 0 && errno == ECONNREFUSED;
        if (sent == 0) {
            int rc = dsyt_qreply(stop_fd, fd, b, &reason);
            end = rc == 1 ? DSY_TRY_WON : rc == -2 ? DSY_TRY_STOPPED : DSY_TRY_LOST;
            closed = end == DSY_TRY_LOST && strcmp(reason, "icmp") == 0;
        }
        if (sent > 0) end = DSY_TRY_UNFIT;
        if (closed) end = prof || slot ? DSY_TRY_LOST : DSY_TRY_NOCONN;
        *ms = (uint32_t)(dsyt_now_ms() - t0);
        close(fd);
    }
    free(b);
    return end;
}

struct site {
    char host[HOST_MAX + 1];
    uint8_t addr[4];
};

struct strategy {
    int number, quic_slot;
    struct dsy_profile prof;
};

struct check {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int stop_fd, over_fd, players, stopped;
    uint32_t mark;
    struct dsyl_bucket bucket;
    struct dsyc_plan *plan;
    struct dsyf *set;
    struct dsyf_hunt *hunt;
    uint64_t *known, progress_ms;
    size_t progress;
    int find;
    enum dsyf_set kind;
    struct site site[SITES_MAX];
    size_t sites, strategies;
    struct strategy strategy[DSY_SPLIT_MAX];
};

int dsyc_host_ok(const char *host) {
    size_t n = strlen(host), label = 0;
    for (size_t i = 0; i <= n; i++) {
        char c = host[i];
        if (c == '.' || !c) {
            if (label < 1 || label > 63 || host[i - 1] == '-') return 0;
            label = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (c == '-' && label)) {
            label++;
        } else {
            return 0;
        }
    }
    return n <= HOST_MAX;
}

static int tell(int stop_fd, const char *line) {
    size_t n = strlen(line);
    if (dsyt_wait(stop_fd, STDOUT_FILENO, POLLOUT, INT_MAX) != 1) return -1;
    return write(STDOUT_FILENO, line, n) == (ssize_t)n ? 0 : -1;
}

static int tell_cell(const struct check *c, size_t row, size_t site) {
    static const char *const base[] = {"wait", "closed", "unsent", "silent"};
    static const char *const cell[] = {"run", "end", "unsent", "noconn"};
    char line[HOST_MAX + 64];
    unsigned opened, tried;
    enum dsyc_state s = dsyc_plan_state(c->plan, row, site, &opened, &tried);
    const char *host = c->site[site % c->sites].host;
    if (row)
        snprintf(line, sizeof line, "cell %d %s %s %u %u\n", c->strategy[row - 1].number, host, cell[s], opened, tried);
    else
        snprintf(line, sizeof line, "%s %s %s %u %u\n", site < c->sites && c->kind != DSYF_QUIC ? "site" : "qsite", host,
                 s == DSYC_END && opened ? "open" : base[s], opened, tried);
    return tell(c->stop_fd, line);
}

static void *player(void *arg) {
    struct check *c = arg;
    size_t row = 0, site = 0;
    uint32_t ms;
    int r;
    pthread_mutex_lock(&c->mu);
    while (!c->stopped && (r = dsyc_plan_next(c->plan, &row, &site)) >= 0) {
        if (r == 0) {
            pthread_cond_wait(&c->cv, &c->mu);
            continue;
        }
        pthread_mutex_unlock(&c->mu);
        enum dsy_try_end end = DSY_TRY_STOPPED;
        if (dsyl_bucket_wait(c->stop_fd, &c->mu, &c->bucket) == 0) {
            const struct site *s = &c->site[site % c->sites];
            const struct dsy_profile *prof = row ? &c->strategy[row - 1].prof : NULL;
            const int slot = row ? c->strategy[row - 1].quic_slot : 0;
            end = site < c->sites ? dsy_try_tls(c->stop_fd, c->mark, s->host, s->addr, 443, prof, &ms)
                                  : dsy_try_quic(c->stop_fd, c->mark, s->host, s->addr, 443, slot, slot ? NULL : prof, &ms);
        }
        pthread_mutex_lock(&c->mu);
        dsyc_plan_done(c->plan, row, site, end);
        if (end == DSY_TRY_STOPPED || tell_cell(c, row, site) != 0) c->stopped = 1;
        pthread_cond_broadcast(&c->cv);
    }
    if (--c->players == 0) eventfd_write(c->over_fd, 1);
    pthread_mutex_unlock(&c->mu);
    return NULL;
}

static int tell_find(const struct check *c, const struct dsyf_find *f) {
    char line[DSYF_TEXT_MAX + 96];
    snprintf(line, sizeof line, "found %u %u %s %u %u %u %s\n", f->number, f->family, f->known ? "known" : "new", f->opened,
             f->tried, f->ms, f->text);
    return tell(c->stop_fd, line);
}

static int tell_progress(const struct check *c, int stop_fd) {
    char line[64];
    snprintf(line, sizeof line, "progress %zu %zu\n", dsyf_hunt_ended(c->hunt), dsyf_total(c->set));
    return tell(stop_fd, line);
}

static int tell_some_progress(struct check *c) {
    uint64_t now = dsyt_now_ms();
    size_t ended = dsyf_hunt_ended(c->hunt);
    if (ended == c->progress || now - c->progress_ms < PROGRESS_MS) return 0;
    c->progress = ended;
    c->progress_ms = now;
    return tell_progress(c, c->stop_fd);
}

static void *hunter(void *arg) {
    struct check *c = arg;
    const struct dsy_profile *prof = NULL;
    struct dsyf_find find;
    size_t row = 0;
    uint32_t ms = 0, wait = 0;
    int r;
    pthread_mutex_lock(&c->mu);
    while (!c->stopped && (r = dsyf_hunt_next(c->hunt, dsyt_now_ms(), &row, &prof, &wait)) >= 0) {
        if (r == 0 && !wait) {
            pthread_cond_wait(&c->cv, &c->mu);
            continue;
        }
        pthread_mutex_unlock(&c->mu);
        enum dsy_try_end end = DSY_TRY_STOPPED;
        if (r == 0)
            dsyt_wait(c->stop_fd, -1, 0, (int)wait);
        else if (dsyl_bucket_wait(c->stop_fd, &c->mu, &c->bucket) == 0)
            end = c->kind == DSYF_QUIC ? dsy_try_quic(c->stop_fd, c->mark, c->site[0].host, c->site[0].addr, 443, 0, prof, &ms)
                                       : dsy_try_tls(c->stop_fd, c->mark, c->site[0].host, c->site[0].addr, 443, prof, &ms);
        pthread_mutex_lock(&c->mu);
        if (r == 0) continue;
        int found = dsyf_hunt_done(c->hunt, dsyt_now_ms(), row, end, ms, &find);
        if (end == DSY_TRY_STOPPED || (!row && tell_cell(c, 0, 0) != 0) || (found && tell_find(c, &find) != 0) || tell_some_progress(c) != 0)
            c->stopped = 1;
        pthread_cond_broadcast(&c->cv);
    }
    if (--c->players == 0) eventfd_write(c->over_fd, 1);
    pthread_mutex_unlock(&c->mu);
    return NULL;
}

static int tell_end(const struct check *c, int stop_fd) {
    static const char *const end[] = {
        [DSYF_NONE] = "done none\n",     [DSYF_ENOUGH] = "done enough\n", [DSYF_TURNED] = "done turned\n",
        [DSYF_SILENT] = "done silent\n", [DSYF_UNSENT] = "done unsent\n"};
    if (!c->hunt) return tell(stop_fd, "done\n");
    return tell_progress(c, stop_fd) != 0 ? -1 : tell(stop_fd, end[dsyf_hunt_end(c->hunt)]);
}

static int play_all(struct check *c) {
    pthread_t th[PLAYERS];
    pthread_attr_t a;
    sigset_t set;
    int n = 0;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    struct pollfd p[3] = {{.fd = c->over_fd, .events = POLLIN},
                          {.fd = signalfd(-1, &set, SFD_CLOEXEC), .events = POLLIN},
                          {.fd = STDOUT_FILENO}};
    if (c->stop_fd < 0 || c->over_fd < 0 || p[1].fd < 0) return -1;
    pthread_attr_init(&a);
    tstack_set(&a, PLAYER_STACK);
    dsyl_bucket_init(&c->bucket, dsyt_now_ms());
    pthread_mutex_lock(&c->mu);
    while (n < (c->hunt ? DSYC_SITE_LIVE : PLAYERS) && pthread_create(&th[n], &a, c->hunt ? hunter : player, c) == 0) n++;
    c->players = n;
    pthread_mutex_unlock(&c->mu);
    pthread_attr_destroy(&a);
    if (n == 0) return -1;
    while (poll(p, 3, -1) < 0 && errno == EINTR) continue;
    if (!p[0].revents) {
        eventfd_write(c->stop_fd, 1);
        pthread_mutex_lock(&c->mu);
        c->stopped = 1;
        pthread_cond_broadcast(&c->cv);
        pthread_mutex_unlock(&c->mu);
    }
    for (int i = 0; i < n; i++) pthread_join(th[i], NULL);
    if (!c->stopped && tell_end(c, p[1].fd) != 0) c->stopped = 1;
    close(p[1].fd);
    return c->stopped ? -1 : 0;
}

static int number(const char *s, int max) {
    int v = 0;
    if (*s < '1' || *s > '9') return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        v = v * 10 + (*s - '0');
        if (v > max) return -1;
    }
    return v;
}

static int bad(const char *what) {
    fprintf(stderr, "tunvless[error]: --desync-check: %s\n", what);
    return 2;
}

static int read_site(struct check *c, const char *host, const char *addr) {
    struct site *s = &c->site[c->sites];
    if (c->sites == SITES_MAX) return bad("too many sites");
    if (!dsyc_host_ok(host)) return bad("a site has a bad name");
    if (inet_pton(AF_INET, addr, s->addr) != 1) return bad("a site has a bad address");
    for (size_t i = 0; i < c->sites; i++)
        if (strcmp(c->site[i].host, host) == 0) return bad("a site comes twice");
    snprintf(s->host, sizeof s->host, "%s", host);
    c->sites++;
    return 0;
}

static int read_number(struct check *c, const char *num, int fits) {
    struct strategy *s = &c->strategy[c->strategies];
    if (c->strategies == DSY_SPLIT_MAX) return bad("too many strategies");
    s->number = number(num, DSY_SPLIT_MAX);
    if (s->number < 0 || !fits) return bad("a strategy has a bad number or length");
    for (size_t i = 0; i < c->strategies; i++)
        if (c->strategy[i].number == s->number) return bad("a strategy number comes twice");
    return 0;
}

static int read_built_in(struct check *c, const char *num, const char *id) {
    struct strategy *s = &c->strategy[c->strategies];
    int rc = read_number(c, num, 1), quic = strncmp(id, "quic:", 5) == 0;
    if (rc) return rc;
    int slot = dsystrat_find(quic ? DSY_QUIC : DSY_TCP, id);
    if (slot < 1 || (!quic && dsystrat_tcp(slot, &s->prof) != 0)) {
        char why[200];
        snprintf(why, sizeof why, "strategy %d: no built-in strategy %s", s->number, id);
        return bad(why);
    }
    if (quic) {
        s->prof.proto = DSY_QUIC;
        s->quic_slot = slot;
    }
    c->strategies++;
    return 0;
}

static int read_strategy(struct check *c, const char *num, const char *len) {
    struct strategy *s = &c->strategy[c->strategies];
    int n = number(len, DSY_USER_TEXT_MAX), rc = read_number(c, num, n >= 0);
    char why[200];
    if (rc) return rc;
    char *text = malloc((size_t)n + 1);
    struct dsy_user *u = malloc(sizeof *u);
    if (!text || !u) {
        rc = 1;
    } else if (fread(text, 1, (size_t)n, stdin) != (size_t)n || getchar() != '\n' || memchr(text, 0, (size_t)n)) {
        snprintf(why, sizeof why, "strategy %d: the text is not %d bytes and a newline", s->number, n);
        rc = bad(why);
    } else {
        text[n] = 0;
        int r = dsy_user_parse(text, u);
        if (r == -2) {
            rc = 1;
        } else if (r) {
            snprintf(why, sizeof why, "strategy %d: %s", s->number, u->why);
            rc = bad(why);
        } else {
            s->prof = u->prof;
            c->strategies++;
        }
    }
    free(text);
    free(u);
    return rc;
}

static int read_find(struct check *c, const char *set) {
    static const char *const sets[] = {[DSYF_QUICK] = "quick", [DSYF_FULL] = "full", [DSYF_QUIC] = "quic"};
    if (c->find) return bad("find comes twice");
    for (size_t i = 0; i < sizeof sets / sizeof *sets; i++)
        if (strcmp(set, sets[i]) == 0) {
            c->find = 1;
            c->kind = (enum dsyf_set)i;
        }
    return c->find ? 0 : bad("find takes quick, full or quic");
}

static int input_ended(const struct check *c) {
    if (c->find) return c->sites == 1 && !c->strategies ? 0 : bad("find takes one site and no strategy");
    return c->sites && c->strategies ? 0 : bad("no site or no strategy");
}

static int read_input(struct check *c) {
    char line[HOST_MAX + 64], *w[4];
    for (;;) {
        int n = 0, rc = 0;
        if (!fgets(line, sizeof line, stdin)) return bad("the input ends before \"end\"");
        size_t len = strlen(line);
        if (!len || line[len - 1] != '\n') return bad("a line is too long or not finished");
        line[len - 1] = 0;
        for (char *at = line, *next; at && n < 4; at = next) {
            next = strchr(at, ' ');
            if (next) *next++ = 0;
            w[n++] = at;
        }
        if (n == 1 && strcmp(w[0], "end") == 0) return input_ended(c);
        if (n == 3 && strcmp(w[0], "site") == 0)
            rc = read_site(c, w[1], w[2]);
        else if (n == 3 && strcmp(w[0], "strategy") == 0)
            rc = read_strategy(c, w[1], w[2]);
        else if (n == 3 && strcmp(w[0], "builtin") == 0)
            rc = read_built_in(c, w[1], w[2]);
        else if (n == 2 && strcmp(w[0], "find") == 0)
            rc = read_find(c, w[1]);
        else
            rc = bad("a line is neither a site, a strategy, a built-in one, find nor \"end\"");
        if (rc) return rc;
    }
}

static int open_hunt(struct check *c, const char *strategies) {
    size_t n;
    if (tell(c->stop_fd, "progress 0 0\n") != 0) {
        c->stopped = 1;
        return -1;
    }
    if (strategies) dsystrat_load_dir(strategies);
    n = (size_t)dsystrat_count();
    c->known = malloc((n + 1) * sizeof *c->known);
    c->set = dsyf_open(c->kind);
    c->plan = dsyc_plan_new(DSYC_SITE_LIVE, 1);
    if (!c->known || !c->set || !c->plan) return -1;
    for (size_t i = 0; i < n; i++) c->known[i] = dsystrat_ident((int)i);
    c->known[n] = dsy_profile_ident(dsy_qbuiltin(DSY_QCAT_MAX));
    c->hunt = dsyf_hunt_new(c->set, c->plan, c->known, n + 1);
    if (!c->hunt) return -1;
    c->progress_ms = dsyt_now_ms();
    if (tell_progress(c, c->stop_fd) != 0) c->stopped = 1;
    return c->stopped ? -1 : 0;
}

static int open_plan(struct check *c) {
    int none[] = {1, 1};
    c->plan = dsyc_plan_new(c->strategies, 2 * c->sites);
    if (!c->plan) return -1;
    for (size_t i = 0; i < c->strategies; i++) {
        size_t other = c->strategy[i].prof.proto == DSY_QUIC ? 0 : c->sites;
        none[!other] = 0;
        for (size_t s = 0; s < c->sites; s++) dsyc_plan_off(c->plan, i + 1, other + s);
    }
    for (size_t s = 0; s < 2 * c->sites; s++)
        if (none[s >= c->sites]) dsyc_plan_off(c->plan, 0, s);
    return 0;
}

int dsyc_run(const char *blobs, const char *strategies, uint32_t mark) {
    struct check *c = calloc(1, sizeof *c);
    int rc = 1;
    if (!c) return rc;
    pthread_mutex_init(&c->mu, NULL);
    pthread_cond_init(&c->cv, NULL);
    c->mark = mark;
    c->stop_fd = eventfd(0, EFD_CLOEXEC);
    c->over_fd = eventfd(0, EFD_CLOEXEC);
    dsy_files_from(blobs);
    rc = read_input(c);
    if (rc == 0) rc = (c->find ? open_hunt(c, strategies) : open_plan(c)) == 0 && play_all(c) == 0 ? 0 : 1;
    if (rc == 1 && !c->stopped) fprintf(stderr, "tunvless[error]: --desync-check: no memory or no thread\n");
    dsyf_hunt_free(c->hunt);
    dsyf_close(c->set);
    free(c->known);
    free(c->plan);
    if (c->stop_fd >= 0) close(c->stop_fd);
    if (c->over_fd >= 0) close(c->over_fd);
    free(c);
    return rc;
}
