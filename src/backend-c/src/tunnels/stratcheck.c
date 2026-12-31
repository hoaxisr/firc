#include "firc/stratcheck.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "firc/autolist.h"
#include "firc/dnswire.h"
#include "firc/log.h"
#include "firc/rand.h"
#include "firc/settings.h"
#include "firc/spawn.h"
#include "firc/tunproto.h"

#define TRIES 3
#define ATTEMPT_MS 5000
#define ASK_MS 5000
#define SPARE_MS 30000
#define LONGEST_MS 1800000
#define FIND_MS 2500
#define FIND_SPARE_MS 600000
#define FIND_LONGEST_MS 10800000
#define REAP_MS 20
#define WATCH_MS 500
#define GRACE_MS 3000

const char *const firc_sc_state_names[FIRC_SC_STATE_N] = {"idle", "running", "done", "stopped",
                                                           "timeout", "failed", "uplink_changed"};
const char *const firc_sc_site_names[FIRC_SC_SITE_N] = {"wait", "closed", "open", "silent", "unsent",
                                                          "no_address", "no_dns"};
const char *const firc_sc_cell_names[FIRC_SC_CELL_N] = {"wait", "run", "end", "unsent", "noconn"};
const char *const firc_sc_end_names[FIRC_SC_END_N] = {"none", "enough", "turned", "silent", "unsent"};
const char *const firc_sc_set_names[FIRC_SC_SET_N] = {"quick", "full", "quic"};

static const char *const doh_whys[] = {
    [FIRC_DOH_OK] = "a bad answer",
    [FIRC_DOH_FAILED] = "failed",
    [FIRC_DOH_TIMEOUT] = "timed out",
    [FIRC_DOH_MARK_REFUSED] = "the mark was refused",
};

typedef enum { ANSWER_FAILED, ANSWER_NONE, ANSWER_FOUND } answer_t;

typedef struct {
    firc_stratcheck_t *c;
    size_t site;
    size_t resolver;
    uint64_t ticket;
    const char *why;
    bool live;
} ask_t;

struct firc_stratcheck {
    firc_loop_t *loop;
    firc_doh_t *doh;
    firc_stratcheck_opts_t o;
    firc_stratcheck_view_t v;
    firc_sc_finds_t finds;
    uint32_t last_id, warned_id;
    ask_t ask[FIRC_STRATCHECK_SITES];
    char *texts;
    size_t texts_len;
    pid_t pid;
    int in_fd, out_fd;
    char *in_buf;
    size_t in_len, in_off;
    firc_tun_lines_t lines;
    bool said_done, said_full;
    int deadline, reaper, naps, watcher;
    uint32_t uplink;
    int64_t started, due, test_ms[2];
};

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

bool firc_stratcheck_host_ok(const char *host)
{
    const char *last = strrchr(host, '.');
    return firc_iperf_host_ok(host) && last != NULL && last[1 + strspn(last + 1, "0123456789")] != 0;
}

static int64_t worst_ms(size_t attempts, size_t sites)
{
    size_t players = sites > 1 ? 4 : 2;
    return (int64_t)(attempts * ATTEMPT_MS / players);
}

int64_t firc_stratcheck_deadline_ms(size_t sites, size_t rows)
{
    int64_t ms = worst_ms(sites * TRIES * rows, sites) + SPARE_MS;
    return ms < LONGEST_MS ? ms : LONGEST_MS;
}

int64_t firc_stratcheck_find_deadline_ms(unsigned total)
{
    int64_t ms = (int64_t)total * FIND_MS + FIND_SPARE_MS;
    return ms < FIND_LONGEST_MS ? ms : FIND_LONGEST_MS;
}

void firc_stratcheck_set_deadlines_for_test(firc_stratcheck_t *c, int64_t first_ms, int64_t counted_ms)
{
    c->test_ms[0] = first_ms;
    c->test_ms[1] = counted_ms;
}

static void reap(firc_stratcheck_t *c, int flags)
{
    int st = 0;
    pid_t r = 0;
    if (c->pid <= 0) {
        return;
    }
    while ((r = waitpid(c->pid, &st, flags)) < 0 && errno == EINTR) {
    }
    if (r == 0) {
        return;
    }
    if (r == c->pid && c->v.state == FIRC_SC_FAILED) {
        FIRC_WARN("strategy check: tunvless ended before its work, %s %d", WIFEXITED(st) ? "exit" : "signal",
                  WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
    }
    c->pid = 0;
    (void)firc_loop_del_timer(c->loop, c->reaper);
    c->reaper = 0;
}

static void reap_or_kill(firc_stratcheck_t *c)
{
    reap(c, WNOHANG);
    if (c->pid > 0 && ++c->naps == GRACE_MS / REAP_MS) {
        kill(c->pid, SIGKILL);
    }
}

static void play_when_asked(firc_stratcheck_t *c);

static void reap_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_stratcheck_t *c = ud;
    reap_or_kill(c);
    if (c->pid <= 0 && c->v.state == FIRC_SC_RUNNING) {
        play_when_asked(c);
    }
}

static void close_in(firc_stratcheck_t *c)
{
    if (c->in_fd >= 0) {
        firc_loop_del_fd(c->loop, c->in_fd);
        close(c->in_fd);
        c->in_fd = -1;
    }
    free(c->in_buf);
    c->in_buf = NULL;
}

static void end(firc_stratcheck_t *c, firc_sc_state_t state)
{
    c->v.state = state;
    for (size_t i = 0; i < c->v.n_sites; i++) {
        if (c->ask[i].live) {
            firc_doh_cancel(c->doh, c->ask[i].ticket);
            c->ask[i].live = false;
        }
    }
    free(c->texts);
    c->texts = NULL;
    close_in(c);
    if (c->out_fd >= 0) {
        firc_loop_del_fd(c->loop, c->out_fd);
        close(c->out_fd);
        c->out_fd = -1;
    }
    if (c->deadline != 0) {
        (void)firc_loop_del_timer(c->loop, c->deadline);
        c->deadline = 0;
    }
    if (c->watcher != 0) {
        (void)firc_loop_del_timer(c->loop, c->watcher);
        c->watcher = 0;
    }
    if (c->pid <= 0 || c->reaper != 0) {
        return;
    }
    kill(c->pid, SIGTERM);
    c->naps = 0;
    if (firc_loop_add_timer(c->loop, REAP_MS, REAP_MS, reap_cb, c, &c->reaper) != FIRC_OK) {
        c->reaper = 0;
        kill(c->pid, SIGKILL);
        reap(c, 0);
    }
}

static int find_name(const char *const *names, int from, int n, const char *name)
{
    for (int i = from; i < n; i++) {
        if (strcmp(names[i], name) == 0) {
            return i;
        }
    }
    return -1;
}

static void take(firc_sc_cell_t *cell, int state, unsigned opened, unsigned tried)
{
    if (state >= 0 && opened <= tried && tried <= TRIES) {
        *cell = (firc_sc_cell_t){(uint8_t)state, (uint8_t)opened, (uint8_t)tried, (uint8_t)(cell->played + 1)};
    }
}

static void deadline_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_stratcheck_t *c = ud;
    c->deadline = 0;
    end(c, FIRC_SC_TIMEOUT);
}

static bool set_deadline(firc_stratcheck_t *c, int64_t ms)
{
    int timer = 0;
    int64_t test_ms = c->test_ms[c->deadline != 0];
    ms = test_ms != 0 ? test_ms : ms;
    if (firc_loop_add_timer(c->loop, (uint64_t)ms, 0, deadline_cb, c, &timer) != FIRC_OK) {
        return false;
    }
    if (c->deadline != 0) {
        (void)firc_loop_del_timer(c->loop, c->deadline);
    }
    c->deadline = timer;
    c->due = now_ms() + ms;
    return true;
}

static void drop_finds(firc_stratcheck_t *c)
{
    for (size_t i = 0; i < c->finds.n; i++) {
        free(c->finds.v[i].text);
        free(c->finds.v[i].parts);
    }
    memset(&c->finds, 0, sizeof c->finds);
}

static void on_find(firc_stratcheck_t *c, const char *line)
{
    struct dsy_part parts[DSY_PARTS_MAX];
    firc_sc_find_t f = {0};
    int at = 0;
    if (sscanf(line, "found %*u %u %*7[a-z] %u %u %u %n", &f.family, &f.opened, &f.tried, &f.ms, &at) != 4 ||
        f.opened > f.tried || f.tried > TRIES) {
        return;
    }
    for (size_t i = 0; i < c->finds.n; i++) {
        if (strcmp(c->finds.v[i].text, line + at) == 0) {
            return;
        }
    }
    if (c->finds.n == FIRC_STRATCHECK_FINDS) {
        if (!c->said_full) {
            FIRC_WARN("strategy search: more than %d finds for %s, the rest are left out", FIRC_STRATCHECK_FINDS, c->finds.site);
        }
        c->said_full = true;
        return;
    }
    struct dsy_user *u = malloc(sizeof *u);
    if (u != NULL && dsy_user_parse(line + at, u) == 0) {
        f.ident = u->ident;
        f.n_parts = (size_t)dsy_describe(&u->prof, parts, DSY_PARTS_MAX);
        f.parts = malloc((f.n_parts + 1) * sizeof *f.parts);
        f.text = strdup(line + at);
    }
    free(u);
    if (f.text == NULL || f.parts == NULL) {
        free(f.text);
        free(f.parts);
        return;
    }
    memcpy(f.parts, parts, f.n_parts * sizeof *f.parts);
    c->finds.v[c->finds.n++] = f;
    if (c->v.done < c->finds.n && c->finds.n <= c->v.total) {
        c->v.done = (unsigned)c->finds.n;
    }
}

static void on_progress(firc_stratcheck_t *c, unsigned done, unsigned total)
{
    if (done > total) {
        return;
    }
    if (c->v.total == 0 && total > 0) {
        c->started = now_ms();
        (void)set_deadline(c, firc_stratcheck_find_deadline_ms(total));
    }
    c->v.done = done;
    c->v.total = total;
}

static bool on_find_line(firc_stratcheck_t *c, const char *line, size_t len)
{
    unsigned done = 0, total = 0;
    int at = -1;
    if (strncmp(line, "found ", 6) == 0) {
        on_find(c, line);
        return true;
    }
    if (sscanf(line, "progress %u %u%n", &done, &total, &at) == 2 && at == (int)len) {
        on_progress(c, done, total);
        return true;
    }
    int word = strncmp(line, "done ", 5) == 0 ? find_name(firc_sc_end_names, 0, FIRC_SC_END_N, line + 5) : -1;
    if (word >= 0) {
        c->v.end = (firc_sc_end_t)word;
        c->said_done = true;
    }
    return word >= 0;
}

static void on_line(const char *line, size_t len, void *ud)
{
    firc_stratcheck_t *c = ud;
    if (c->v.find && on_find_line(c, line, len)) {
        return;
    }
    char host[254], state[16];
    int n = 0, at = -1, skip = c->v.plays[1] && line[0] == 'q';
    unsigned opened = 0, tried = 0;
    if (line[0] == 's' && !c->v.plays[0]) {
        return;
    }
    if (!c->v.find && strcmp(line, "done") == 0) {
        c->said_done = true;
        return;
    }
    bool cell = sscanf(line, "cell %d %253s %15s %u %u%n", &n, host, state, &opened, &tried, &at) == 5;
    if (!cell && sscanf(line + skip, "site %253s %15s %u %u%n", host, state, &opened, &tried, &at) != 4) {
        return;
    }
    size_t s = 0, r = 0;
    while (s < c->v.n_sites && strcmp(c->v.site[s].host, host) != 0) {
        s++;
    }
    while (cell && r < c->v.n_rows && c->v.row[r].n != n) {
        r++;
    }
    if (at + skip != (int)len || s == c->v.n_sites || (cell && r == c->v.n_rows)) {
        return;
    }
    if (cell) {
        take(&c->v.row[r].cell[s], find_name(firc_sc_cell_names, FIRC_SC_CELL_RUN, FIRC_SC_CELL_N, state), opened, tried);
    } else {
        take(&c->v.site[s].base[skip], find_name(firc_sc_site_names, 0, FIRC_SC_SITE_NO_ADDRESS, state), opened, tried);
    }
}

static void out_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)events;
    firc_stratcheck_t *c = ud;
    char buf[4096];
    for (int i = 0; i < FIRC_TUN_READS; i++) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n > 0) {
            (void)firc_tun_lines_feed(&c->lines, buf, (size_t)n, on_line, c);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0 || errno != EAGAIN) {
            end(c, c->said_done ? FIRC_SC_DONE : FIRC_SC_FAILED);
        }
        return;
    }
}

static void in_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)events;
    firc_stratcheck_t *c = ud;
    while (c->in_off < c->in_len) {
        ssize_t n = write(fd, c->in_buf + c->in_off, c->in_len - c->in_off);
        if (n > 0) {
            c->in_off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            return;
        }
        break;
    }
    close_in(c);
}

static bool fill_input(firc_stratcheck_t *c)
{
    size_t cap = FIRC_STRATCHECK_SITES * (sizeof c->v.site[0].host + 24) + c->texts_len + 5, o = 0;
    char *b = malloc(cap);
    if (b == NULL) {
        return false;
    }
    for (size_t i = 0; i < c->v.n_sites; i++) {
        const uint8_t *a = c->v.site[i].addr;
        if (c->v.site[i].base[0].state == FIRC_SC_SITE_WAIT) {
            o += (size_t)snprintf(b + o, cap - o, "site %s %u.%u.%u.%u\n", c->v.site[i].host, a[0], a[1], a[2], a[3]);
        }
    }
    memcpy(b + o, c->texts, c->texts_len);
    memcpy(b + o + c->texts_len, "end\n", 4);
    free(c->texts);
    c->texts = NULL;
    c->in_buf = b;
    c->in_len = o + c->texts_len + 4;
    c->in_off = 0;
    return true;
}

static bool play(firc_stratcheck_t *c, size_t sites)
{
    char mark[16];
    const char *argv[9] = {c->o.binary, "--desync-check", "--desync-blobs", c->o.files};
    size_t n = 4;
    if (c->o.mark != 0) {
        snprintf(mark, sizeof mark, "0x%x", (unsigned)c->o.mark);
        argv[n++] = "-m";
        argv[n++] = mark;
    }
    if (c->v.find) {
        argv[n++] = "--desync-strategies";
        argv[n] = c->o.strategies;
    }
    if (!fill_input(c)) {
        return false;
    }
    firc_err_t err = firc_spawn_piped(argv, &c->pid, &c->in_fd, &c->out_fd);
    if (err != FIRC_OK) {
        FIRC_WARN("strategy check: %s did not start: %s", c->o.binary, firc_err_str(err));
        return false;
    }
    c->started = now_ms();
    int64_t ms = c->v.find ? firc_stratcheck_find_deadline_ms(0) : firc_stratcheck_deadline_ms(sites, c->v.n_rows + c->v.plays[0] + c->v.plays[1]);
    return firc_loop_add_fd(c->loop, c->out_fd, EPOLLIN, out_cb, c) == FIRC_OK &&
           firc_loop_add_fd(c->loop, c->in_fd, EPOLLOUT, in_cb, c) == FIRC_OK &&
           set_deadline(c, ms);
}

static void watch_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_stratcheck_t *c = ud;
    if (c->o.uplink(c->o.ud, c->o.tunnel) != c->uplink) {
        end(c, FIRC_SC_UPLINK_CHANGED);
    }
}

static bool watch_uplink(firc_stratcheck_t *c)
{
    if (c->o.uplink == NULL || c->watcher != 0) {
        return true;
    }
    c->uplink = c->o.uplink(c->o.ud, c->o.tunnel);
    return firc_loop_add_timer(c->loop, WATCH_MS, WATCH_MS, watch_cb, c, &c->watcher) == FIRC_OK;
}

static void play_when_asked(firc_stratcheck_t *c)
{
    size_t sites = 0;
    if (!watch_uplink(c)) {
        end(c, FIRC_SC_FAILED);
        return;
    }
    for (size_t i = 0; i < c->v.n_sites; i++) {
        if (c->ask[i].live) {
            return;
        }
        sites += c->v.site[i].base[0].state == FIRC_SC_SITE_WAIT;
    }
    if (sites > 0 && c->pid > 0) {
        return;
    }
    if (sites == 0) {
        end(c, FIRC_SC_DONE);
    } else if (!play(c, sites)) {
        end(c, FIRC_SC_FAILED);
    }
}

static bool has_site(const firc_stratcheck_t *c, const uint8_t b[4])
{
    firc_ip_t ip = {.len = 4};
    firc_autolist_net_t pool;
    memcpy(ip.b, b, 4);
    size_t pools = firc_fakeip_pool_prefix(c->o.pool, 0, &pool.base, &pool.prefix) ? 1 : 0;
    return b[0] < 224 && !firc_autolist_local(&ip, &pool, pools);
}

static answer_t read_answer(const firc_stratcheck_t *c, const uint8_t *resp, size_t len, uint8_t addr[4])
{
    firc_dns_msg_t *m = NULL;
    if (resp == NULL || firc_dns_msg_parse(resp, len, &m) != FIRC_OK) {
        return ANSWER_FAILED;
    }
    int rcode = m->flags & 0x0f;
    answer_t got = rcode == 0 || rcode == FIRC_DNS_RCODE_NXDOMAIN ? ANSWER_NONE : ANSWER_FAILED;
    for (size_t i = 0; got == ANSWER_NONE && i < m->n_answers; i++) {
        const firc_dns_rr_t *rr = &m->answers[i];
        if (rr->rtype == FIRC_DNS_TYPE_A && rr->rclass == FIRC_DNS_CLASS_IN && rr->rdata_len == 4 &&
            has_site(c, rr->rdata)) {
            memcpy(addr, rr->rdata, 4);
            got = ANSWER_FOUND;
        }
    }
    firc_dns_msg_free(m);
    return got;
}

static void on_answer(void *ud, const uint8_t *resp, size_t len, firc_doh_status_t st);

static void skip_site(firc_sc_site_t *site, firc_sc_site_state_t why)
{
    site->base[0].state = why;
    site->base[1].state = why;
}

static void ask(ask_t *a)
{
    firc_stratcheck_t *c = a->c;
    firc_sc_site_t *site = &c->v.site[a->site];
    uint8_t q[12 + FIRC_DNS_MAX_NAME + 1 + 4] = {0, 0, FIRC_DNS_FLAG_RD >> 8, 0, 0, 1};
    size_t n = 0;
    bool ok = firc_dns_name_from_text(site->host, q + 12, &n);
    a->why = ok ? a->why : "not a name";
    q[12 + n + 1] = FIRC_DNS_TYPE_A;
    q[12 + n + 3] = FIRC_DNS_CLASS_IN;
    for (; ok && a->resolver < FIRC_STRATCHECK_RESOLVERS; a->resolver++) {
        uint16_t url = firc_doh_intern(c->doh, c->o.resolver[a->resolver]);
        if (url != 0 &&
            firc_doh_query(c->doh, url, c->o.mark, q, 12 + n + 4, ASK_MS, on_answer, a, &a->ticket) == FIRC_OK) {
            a->live = true;
            return;
        }
        a->why = "could not be asked";
    }
    skip_site(site, FIRC_SC_SITE_NO_DNS);
    if (c->warned_id != c->v.id) {
        c->warned_id = c->v.id;
        FIRC_WARN("strategy check: no resolver answered for %s: %s", site->host, a->why);
    }
}

static void on_answer(void *ud, const uint8_t *resp, size_t len, firc_doh_status_t st)
{
    ask_t *a = ud;
    firc_stratcheck_t *c = a->c;
    firc_sc_site_t *site = &c->v.site[a->site];
    a->live = false;
    answer_t got = st == FIRC_DOH_OK ? read_answer(c, resp, len, site->addr) : ANSWER_FAILED;
    if (got == ANSWER_FAILED) {
        a->why = doh_whys[st];
        a->resolver++;
        ask(a);
    } else if (got == ANSWER_NONE) {
        skip_site(site, FIRC_SC_SITE_NO_ADDRESS);
    }
    play_when_asked(c);
}

static char *join(const firc_sc_strategy_t *s, size_t n, size_t *len)
{
    size_t cap = 1, o = 0;
    for (size_t i = 0; i < n; i++) {
        cap += strlen(s[i].id != NULL ? s[i].id : s[i].text) + 48;
    }
    char *b = malloc(cap);
    for (size_t i = 0; b != NULL && i < n; i++) {
        o += (size_t)(s[i].id != NULL
                          ? snprintf(b + o, cap - o, "builtin %d %s\n", s[i].n, s[i].id)
                          : snprintf(b + o, cap - o, "strategy %d %zu\n%s\n", s[i].n, strlen(s[i].text), s[i].text));
    }
    *len = o;
    return b;
}

static void begin(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, char *texts, size_t len)
{
    c->texts = texts;
    c->texts_len = len;
    c->o = *o;
    c->said_done = false;
    c->said_full = false;
    c->lines.len = 0;
    c->lines.dropping = false;
    c->started = 0;
    memset(&c->v, 0, sizeof c->v);
    c->v.id = ++c->last_id;
    c->v.state = FIRC_SC_RUNNING;
    snprintf(c->v.tunnel, sizeof c->v.tunnel, "%s", o->tunnel);
}

static void name_site(char out[254], const char *site)
{
    size_t k = 0;
    for (; site[k] != 0 && k + 1 < 254; k++) {
        out[k] = (char)tolower((unsigned char)site[k]);
    }
    out[k] = 0;
}

static void ask_all(firc_stratcheck_t *c, const char *const *sites, size_t n)
{
    c->v.n_sites = n;
    for (size_t i = 0; i < n; i++) {
        name_site(c->v.site[i].host, sites[i]);
        c->ask[i] = (ask_t){.c = c, .site = i};
        ask(&c->ask[i]);
    }
    play_when_asked(c);
}

firc_err_t firc_stratcheck_start(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *const *sites,
                                 size_t n_sites, const firc_sc_strategy_t *strategies, size_t n, uint32_t *id)
{
    if (c->v.state == FIRC_SC_RUNNING) {
        return FIRC_ERR_STATE;
    }
    if (n_sites == 0 || n_sites > FIRC_STRATCHECK_SITES || n == 0 || n > FIRC_STRATCHECK_STRATEGIES) {
        return FIRC_ERR_INVAL;
    }
    size_t len = 0;
    char *texts = join(strategies, n, &len);
    if (texts == NULL) {
        return FIRC_ERR_NOMEM;
    }
    begin(c, o, texts, len);
    *id = c->v.id;
    c->v.n_rows = n;
    for (size_t i = 0; i < n; i++) {
        c->v.row[i].n = strategies[i].n;
        c->v.row[i].quic = strategies[i].quic;
        snprintf(c->v.row[i].id, sizeof c->v.row[i].id, "%s", strategies[i].id != NULL ? strategies[i].id : "");
        c->v.plays[strategies[i].quic] = true;
    }
    ask_all(c, sites, n_sites);
    return FIRC_OK;
}

firc_err_t firc_stratcheck_find(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *site, firc_sc_set_t set,
                                uint32_t *id)
{
    if (c->v.state == FIRC_SC_RUNNING) {
        return FIRC_ERR_STATE;
    }
    char line[16];
    snprintf(line, sizeof line, "find %s\n", firc_sc_set_names[set]);
    char *texts = strdup(line);
    if (texts == NULL) {
        return FIRC_ERR_NOMEM;
    }
    begin(c, o, texts, strlen(texts));
    *id = c->v.id;
    c->v.find = true;
    c->v.plays[set == FIRC_SC_QUIC] = true;
    drop_finds(c);
    c->finds.id = c->v.id;
    name_site(c->finds.site, site);
    c->finds.set = set;
    snprintf(c->finds.tunnel, sizeof c->finds.tunnel, "%s", o->tunnel);
    ask_all(c, &site, 1);
    return FIRC_OK;
}

const firc_sc_finds_t *firc_stratcheck_finds(const firc_stratcheck_t *c)
{
    return &c->finds;
}

void firc_stratcheck_stop(firc_stratcheck_t *c, uint32_t id)
{
    if (c->v.state == FIRC_SC_RUNNING && c->v.id == id) {
        end(c, FIRC_SC_STOPPED);
    }
}

static unsigned left_of(const firc_sc_cell_t *c, bool all)
{
    int noconn = c->played - c->tried;
    int spent = noconn > c->tried ? noconn : c->tried;
    return all && spent < TRIES - 1 ? (unsigned)(TRIES - spent) : 1;
}

static int64_t find_left_ms(const firc_stratcheck_t *c)
{
    const firc_stratcheck_view_t *v = &c->v;
    int64_t now = now_ms(), left = v->total - v->done;
    if (v->state != FIRC_SC_RUNNING || v->total == 0) {
        return 0;
    }
    int64_t ms = left * FIND_MS;
    if (v->done > 0) {
        int64_t paced = (now - c->started) * left / v->done;
        ms = paced < ms ? paced : ms;
    }
    ms = ms < c->due - now ? ms : c->due - now;
    return ms > 0 ? ms : 0;
}

const firc_stratcheck_view_t *firc_stratcheck_view(firc_stratcheck_t *c)
{
    firc_stratcheck_view_t *v = &c->v;
    if (v->find) {
        v->found = (unsigned)c->finds.n;
        v->left_s = (unsigned)((find_left_ms(c) + 999) / 1000);
        return v;
    }
    unsigned left = 0;
    v->done = 0;
    for (size_t s = 0; s < v->n_sites; s++) {
        const firc_sc_cell_t *base = v->site[s].base;
        for (int q = 0; q < 2; q++) {
            v->done += base[q].played;
            left += v->plays[q] && base[q].state == FIRC_SC_SITE_WAIT ? left_of(&base[q], true) : 0;
        }
        for (size_t r = 0; r < v->n_rows; r++) {
            const firc_sc_cell_t *cell = &v->row[r].cell[s];
            v->done += cell->played;
            if (base[v->row[r].quic].state <= FIRC_SC_SITE_CLOSED && cell->state <= FIRC_SC_CELL_RUN) {
                left += left_of(cell, cell->opened > 0);
            }
        }
    }
    v->total = v->done + left;
    int64_t ms = v->state == FIRC_SC_RUNNING ? worst_ms(left, v->n_sites) : 0;
    if (ms > 0 && v->done > 0) {
        int64_t paced = (now_ms() - c->started) * left / v->done;
        ms = paced < ms ? paced : ms;
    }
    v->left_s = (unsigned)((ms + 999) / 1000);
    return v;
}

firc_stratcheck_t *firc_stratcheck_new(firc_loop_t *loop, firc_doh_t *doh)
{
    firc_stratcheck_t *c = calloc(1, sizeof *c);
    if (c == NULL) {
        return NULL;
    }
    c->loop = loop;
    c->doh = doh;
    c->in_fd = -1;
    c->out_fd = -1;
    if (firc_random_bytes((uint8_t *)&c->last_id, sizeof c->last_id) != FIRC_OK) {
        c->last_id = (uint32_t)(now_ms() / 1000);
    }
    c->last_id &= 0x3fffffff;
    return c;
}

void firc_stratcheck_free(firc_stratcheck_t *c)
{
    if (c == NULL) {
        return;
    }
    end(c, FIRC_SC_STOPPED);
    while (c->pid > 0 && c->naps < 2 * GRACE_MS / REAP_MS) {
        const struct timespec nap = {0, REAP_MS * 1000000L};
        nanosleep(&nap, NULL);
        reap_or_kill(c);
    }
    if (c->reaper != 0) {
        (void)firc_loop_del_timer(c->loop, c->reaper);
    }
    drop_finds(c);
    free(c);
}
