#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "firc/doh.h"
#include "firc/fakeip.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/stratcheck.h"

#define FAKE "tests/unit/fixtures/fake_check.sh"
#define REAL "../tunvless/out/tunvless"
#define PEER "../tunvless/tests/desync-dpi-peer.py"
#define PUBLIC "104.21.32.39"

typedef struct {
    const char *host;
    const char *addr[3];
} zone_t;

typedef struct {
    int lfd;
    uint16_t port;
    char url[64];
    pthread_t thread;
    const zone_t *zone;
    int status;
    int rcode;
    atomic_int delay_ms;
    atomic_int asked;
    atomic_bool stop;
} dohd_t;

typedef struct {
    firc_loop_t *loop;
    firc_doh_t *doh;
    firc_stratcheck_t *c;
    firc_fakeip_t *pool;
    dohd_t d[2];
    firc_stratcheck_opts_t o;
    char dir[64];
} fx_t;

static fx_t g_fx;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void nap_ms(int ms)
{
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

static size_t make_answer(const dohd_t *d, const uint8_t *q, size_t n, uint8_t *out)
{
    char name[256] = "";
    size_t at = 12, o = 0;
    while (at < n && q[at] != 0) {
        size_t l = q[at++];
        if (o != 0) {
            name[o++] = '.';
        }
        memcpy(name + o, q + at, l);
        o += l;
        at += l;
    }
    name[o] = 0;
    size_t end = at + 5;
    memcpy(out, q, end);
    out[2] = 0x81;
    out[3] = (uint8_t)(0x80 | d->rcode);
    memset(out + 6, 0, 6);
    const zone_t *z = d->zone;
    while (z->host != NULL && strcmp(z->host, name) != 0) {
        z++;
    }
    for (int i = 0; i < 3 && z->addr[i] != NULL; i++) {
        static const uint8_t rr[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4};
        memcpy(out + end, rr, sizeof rr);
        inet_pton(AF_INET, z->addr[i], out + end + sizeof rr);
        end += sizeof rr + 4;
        out[7]++;
    }
    return end;
}

static void serve_one(dohd_t *d, int fd)
{
    char buf[4096];
    size_t len = 0, need = 0;
    char *body = NULL;
    while (body == NULL || len < need) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        ssize_t n = poll(&p, 1, 2000) == 1 ? recv(fd, buf + len, sizeof buf - 1 - len, 0) : 0;
        if (n <= 0) {
            return;
        }
        len += (size_t)n;
        buf[len] = 0;
        char *end = body == NULL ? strstr(buf, "\r\n\r\n") : NULL;
        if (end != NULL) {
            body = end + 4;
            const char *cl = strcasestr(buf, "content-length:");
            need = (size_t)(body - buf) + (cl != NULL ? strtoul(cl + 15, NULL, 10) : 0);
        }
    }
    atomic_fetch_add(&d->asked, 1);
    for (int i = 0; i < atomic_load(&d->delay_ms) / 10 && !atomic_load(&d->stop); i++) {
        nap_ms(10);
    }
    uint8_t ans[1024];
    size_t n = make_answer(d, (const uint8_t *)body, need - (size_t)(body - buf), ans);
    char out[2048];
    int h = snprintf(out, sizeof out,
                     "HTTP/1.1 %d X\r\nContent-Type: application/dns-message\r\nConnection: close\r\n"
                     "Content-Length: %zu\r\n\r\n",
                     d->status, n);
    memcpy(out + h, ans, n);
    (void)!send(fd, out, (size_t)h + n, MSG_NOSIGNAL);
}

static void *dohd_main(void *ud)
{
    dohd_t *d = ud;
    while (!atomic_load(&d->stop)) {
        struct pollfd p = {.fd = d->lfd, .events = POLLIN};
        if (poll(&p, 1, 20) <= 0) {
            continue;
        }
        int fd = accept4(d->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (fd >= 0) {
            serve_one(d, fd);
            close(fd);
        }
    }
    return NULL;
}

static const zone_t zone_public[] = {{"a.test", {PUBLIC, NULL}},   {"b.test", {"142.251.152.4", NULL}},
                                     {"none.test", {NULL}},        {"rutracker.org", {PUBLIC, NULL}},
                                     {"quiet.test", {"104.21.32.40", NULL}}, {NULL, {NULL}}};

static void dohd_start(dohd_t *d)
{
    d->zone = zone_public;
    d->status = 200;
    d->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof a;
    if (bind(d->lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(d->lfd, 16) != 0 ||
        getsockname(d->lfd, (struct sockaddr *)&a, &al) != 0 || pthread_create(&d->thread, NULL, dohd_main, d) != 0) {
        abort();
    }
    d->port = ntohs(a.sin_port);
    snprintf(d->url, sizeof d->url, "http://127.0.0.1:%u/dns-query", d->port);
}

static void setup(void *ud)
{
    (void)ud;
    memset(&g_fx, 0, sizeof g_fx);
    snprintf(g_fx.dir, sizeof g_fx.dir, "/tmp/firc_stratcheck_XXXXXX");
    if (tmpdirs_make(g_fx.dir) == NULL || firc_loop_create(&g_fx.loop) != FIRC_OK) {
        abort();
    }
    setenv("FAKE_CHECK_DIR", g_fx.dir, 1);
    dohd_start(&g_fx.d[0]);
    dohd_start(&g_fx.d[1]);
    g_fx.doh = firc_doh_new(g_fx.loop);
    if (g_fx.doh == NULL || firc_doh_start(g_fx.doh) != FIRC_OK) {
        abort();
    }
    g_fx.c = firc_stratcheck_new(g_fx.loop, g_fx.doh);
    g_fx.o = (firc_stratcheck_opts_t){
        .binary = FAKE, .files = "/files/here", .resolver = {g_fx.d[0].url, g_fx.d[1].url}};
}

static void teardown(void *ud)
{
    (void)ud;
    firc_stratcheck_free(g_fx.c);
    firc_doh_free(g_fx.doh);
    firc_loop_destroy(g_fx.loop);
    firc_fakeip_free(g_fx.pool);
    for (int i = 0; i < 2; i++) {
        atomic_store(&g_fx.d[i].stop, true);
        pthread_join(g_fx.d[i].thread, NULL);
        close(g_fx.d[i].lfd);
    }
    tmpdirs_sweep();
}

static uint64_t g_longest_once;

firc_err_t __real_firc_loop_add_timer(firc_loop_t *loop, uint64_t initial_ms, uint64_t interval_ms, firc_timer_cb cb,
                                      void *ud, int *out_id);
firc_err_t __wrap_firc_loop_add_timer(firc_loop_t *loop, uint64_t initial_ms, uint64_t interval_ms, firc_timer_cb cb,
                                      void *ud, int *out_id);

firc_err_t __wrap_firc_loop_add_timer(firc_loop_t *loop, uint64_t initial_ms, uint64_t interval_ms, firc_timer_cb cb,
                                      void *ud, int *out_id)
{
    if (interval_ms == 0 && initial_ms > g_longest_once) {
        g_longest_once = initial_ms;
    }
    return __real_firc_loop_add_timer(loop, initial_ms, interval_ms, cb, ud, out_id);
}

static atomic_int g_big_frees;

void __real_free(void *p);
void __wrap_free(void *p);

void __wrap_free(void *p)
{
    if (p != NULL && malloc_usable_size(p) >= 100000) {
        atomic_fetch_add(&g_big_frees, 1);
    }
    __real_free(p);
}

typedef bool (*pred_fn)(void);

typedef struct {
    int64_t deadline;
    pred_fn until;
    bool met;
} wait_t;

static void tick(firc_loop_t *loop, void *ud)
{
    wait_t *w = ud;
    w->met = w->until != NULL && w->until();
    if (w->met || now_ms() >= w->deadline) {
        firc_loop_stop(loop);
    }
}

static bool run_until(int ms, pred_fn until)
{
    wait_t w = {now_ms() + ms, until, false};
    int timer = 0;
    firc_loop_add_timer(g_fx.loop, 5, 5, tick, &w, &timer);
    firc_loop_run(g_fx.loop);
    firc_loop_del_timer(g_fx.loop, timer);
    return w.met;
}

static const firc_stratcheck_view_t *view(void)
{
    return firc_stratcheck_view(g_fx.c);
}

static bool ended(void)
{
    return view()->state != FIRC_SC_RUNNING;
}

static void path_of(char out[128], const char *name)
{
    snprintf(out, 128, "%s/%s", g_fx.dir, name);
}

static void say(const char *script)
{
    char p[128];
    path_of(p, "say");
    FILE *f = fopen(p, "we");
    if (f == NULL || fputs(script, f) < 0 || fclose(f) != 0) {
        abort();
    }
}

static size_t slurp(const char *name, char *buf, size_t cap)
{
    char p[128];
    path_of(p, name);
    buf[0] = 0;
    FILE *f = fopen(p, "re");
    if (f == NULL) {
        return 0;
    }
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = 0;
    fclose(f);
    return n;
}

static pid_t child(int nth)
{
    char buf[256];
    slurp("pids", buf, sizeof buf);
    char *at = buf;
    while (nth-- > 0 && at != NULL) {
        at = strchr(at, '\n');
        at = at != NULL ? at + 1 : NULL;
    }
    return at != NULL ? (pid_t)atoi(at) : 0;
}

static bool gone(pid_t pid)
{
    return kill(pid, 0) == -1 && errno == ESRCH;
}

static bool first_gone(void)
{
    return gone(child(0));
}

static bool first_child(void)
{
    return child(0) > 0;
}

static bool second_gone(void)
{
    return child(1) > 0 && gone(child(1));
}

static bool never_started(void)
{
    char p[128];
    path_of(p, "argv");
    return access(p, F_OK) != 0;
}

static const firc_sc_strategy_t two[] = {{1, "--lua-desync=multisplit:pos=1,midsld", false, NULL},
                                         {3, "--lua-desync=multisplit:pos=host", false, NULL}};

static firc_err_t start(uint32_t *id, const char *a, const char *b)
{
    const char *sites[] = {a, b};
    return firc_stratcheck_start(g_fx.c, &g_fx.o, sites, b != NULL ? 2 : 1, two, 2, id);
}

static bool cell_is(const firc_sc_cell_t *c, int state, int opened, int tried)
{
    return c->state == state && c->opened == opened && c->tried == tried;
}

static bool row_one_opened(void)
{
    return view()->row[0].cell[0].opened == 1;
}

#define CLOSED_AND_ONE                                                                                                 \
    "echo 'site a.test wait 0 1'\necho 'site a.test wait 0 2'\necho 'site a.test closed 0 3'\n"                        \
    "echo 'cell 1 a.test run 1 1'\n"
#define HOLD "exec sleep 3600\n"
#define ENDS_ITSELF "trap 'echo yes >\"$FAKE_CHECK_DIR/ended\"; exit 0' TERM\n"
#define SLOW_HOLD "while :; do sleep 0.3; done\n"

static const zone_t zone_transcript[] = {
    {"rutracker.org", {PUBLIC, NULL}}, {"youtube.com", {"142.251.152.4", NULL}}, {NULL, {NULL}}};

TEST the_transcript_ends_done_with_its_numbers(void)
{
    say("cat ../tunvless/tests/desync-check.out\n");
    g_fx.d[0].zone = zone_transcript;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_SC_IDLE, view()->state);
    ASSERT_EQ(0u, view()->id);
    ASSERT_EQ(FIRC_OK, start(&id, "rutracker.org", "youtube.com"));
    ASSERT(id != 0);
    ASSERT_EQ(id, view()->id);
    ASSERT_EQ(FIRC_SC_RUNNING, view()->state);
    ASSERT_EQ(10u, view()->total);
    ASSERT_EQ(0u, view()->done);
    ASSERT(run_until(5000, ended));
    const firc_stratcheck_view_t *v = view();
    ASSERT_EQ(FIRC_SC_DONE, v->state);
    ASSERT_EQ(2, v->n_sites);
    ASSERT_STR_EQ("rutracker.org", v->site[0].host);
    ASSERT(cell_is(&v->site[0].base[0], FIRC_SC_SITE_CLOSED, 0, 3));
    ASSERT(cell_is(&v->site[1].base[0], FIRC_SC_SITE_OPEN, 1, 3));
    ASSERT_EQ(2, v->n_rows);
    ASSERT_EQ(1, v->row[0].n);
    ASSERT_EQ(3, v->row[1].n);
    ASSERT(cell_is(&v->row[0].cell[0], FIRC_SC_CELL_END, 3, 3));
    ASSERT(cell_is(&v->row[1].cell[0], FIRC_SC_CELL_END, 0, 1));
    ASSERT(cell_is(&v->row[0].cell[1], FIRC_SC_CELL_WAIT, 0, 0));
    ASSERT_EQ(10u, v->done);
    ASSERT_EQ(10u, v->total);
    ASSERT_EQ(0u, v->left_s);
    char in[1024], want[1024];
    slurp("stdin", in, sizeof in);
    FILE *f = fopen("../tunvless/tests/desync-check.in", "re");
    ASSERT(f != NULL);
    want[fread(want, 1, sizeof want - 1, f)] = 0;
    fclose(f);
    ASSERT_STR_EQ(want, in);
    PASS();
}

TEST each_kind_keeps_its_own_baseline(void)
{
    static const firc_sc_strategy_t both[] = {{1, "--lua-desync=multisplit:pos=1", false, NULL},
                                              {2, "--filter-udp=443 --lua-desync=fake:blob=stun", true, NULL}};
    static const char *const sites[] = {"a.test", "b.test"};
    say("echo 'site a.test open 1 1'\necho 'qsite a.test wait 0 1'\necho 'qsite a.test wait 0 2'\n"
        "echo 'qsite a.test closed 0 3'\necho 'cell 2 a.test run 1 1'\necho 'qsite b.test silent 0 0'\nexit 1\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 2, both, 2, &id));
    ASSERT_EQ_FMT(16u, view()->total, "%u");
    ASSERT(run_until(5000, ended));
    const firc_stratcheck_view_t *v = view();
    ASSERT(v->plays[0] && v->plays[1]);
    ASSERT(!v->row[0].quic && v->row[1].quic);
    ASSERT(cell_is(&v->site[0].base[0], FIRC_SC_SITE_OPEN, 1, 1));
    ASSERT(cell_is(&v->site[0].base[1], FIRC_SC_SITE_CLOSED, 0, 3));
    ASSERT(cell_is(&v->site[1].base[0], FIRC_SC_SITE_WAIT, 0, 0));
    ASSERT(cell_is(&v->site[1].base[1], FIRC_SC_SITE_SILENT, 0, 0));
    ASSERT(cell_is(&v->row[1].cell[0], FIRC_SC_CELL_RUN, 1, 1));
    ASSERT_EQ_FMT(6u, v->done, "%u");
    ASSERT_EQ_FMT(12u, v->total, "%u");
    PASS();
}

TEST a_quic_check_waits_for_no_tls_baseline(void)
{
    static const firc_sc_strategy_t quic[] = {{2, "--filter-udp=443 --lua-desync=fake:blob=stun", true, NULL}};
    static const char *const sites[] = {"a.test"};
    say("echo 'qsite a.test closed 0 3'\necho 'cell 2 a.test end 0 1'\necho done\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 1, quic, 1, &id));
    ASSERT_EQ_FMT(4u, view()->total, "%u");
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT(!view()->plays[0]);
    ASSERT_EQ_FMT(2u, view()->total, "%u");
    PASS();
}

static const firc_sc_strategy_t of_both[] = {{1, "--lua-desync=multisplit:pos=1", false, NULL},
                                             {2, "--filter-udp=443 --lua-desync=fake:blob=stun", true, NULL}};

TEST a_check_of_both_kinds_has_time_for_both_baselines(void)
{
    static const char *const sites[] = {"a.test"};
    say(HOLD);
    g_longest_once = 0;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 1, of_both, 2, &id));
    ASSERT(run_until(5000, first_child));
    ASSERT_EQ_FMT(60000L, (long)g_longest_once, "%ld");
    PASS();
}

TEST a_site_without_an_address_has_none_in_both_kinds(void)
{
    static const char *const sites[] = {"none.test"};
    for (int dns = 0; dns < 2; dns++) {
        int want = dns ? FIRC_SC_SITE_NO_DNS : FIRC_SC_SITE_NO_ADDRESS;
        say(HOLD);
        g_fx.d[0].status = g_fx.d[1].status = dns ? 500 : 200;
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 1, of_both, 2, &id));
        ASSERT_EQ_FMT(8u, view()->total, "%u");
        ASSERT(run_until(5000, ended));
        ASSERT_EQ(want, view()->site[0].base[0].state);
        ASSERT_EQ(want, view()->site[0].base[1].state);
        ASSERT_EQ_FMT(0u, view()->total, "%u");
    }
    PASS();
}

TEST a_site_nothing_was_sent_to_is_unsent(void)
{
    static const char *const sites[] = {"a.test"};
    say("echo 'qsite a.test unsent 0 0'\necho done\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 1, of_both + 1, 1, &id));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_STR_EQ("unsent", firc_sc_site_names[view()->site[0].base[1].state]);
    PASS();
}

TEST totals_follow_the_lines(void)
{
    static const struct {
        const char *said;
        unsigned done, total;
    } t[] = {
        {"echo 'site a.test wait 0 1'\n", 1, 10},
        {"echo 'site a.test wait 0 1'\necho 'site a.test open 1 2'\n", 2, 7},
        {"echo 'site a.test wait 0 0'\necho 'site a.test wait 0 0'\necho 'site a.test silent 0 0'\n", 3, 8},
        {"echo 'site a.test wait 0 1'\necho 'site a.test wait 0 2'\necho 'site a.test closed 0 3'\n", 3, 10},
        {CLOSED_AND_ONE, 4, 12},
        {CLOSED_AND_ONE "echo 'cell 1 a.test run 1 1'\n", 5, 13},
        {CLOSED_AND_ONE "echo 'cell 3 a.test unsent 0 0'\necho 'cell 1 a.test run 2 2'\necho 'cell 1 a.test end 2 3'\n", 7,
         12},
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        char script[1024];
        snprintf(script, sizeof script, "%sexit 1\n", t[i].said);
        say(script);
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, start(&id, "a.test", "b.test"));
        ASSERT(run_until(5000, ended));
        ASSERT_EQ_FMT(t[i].done, view()->done, "%u");
        ASSERT_EQ_FMT(t[i].total, view()->total, "%u");
    }
    PASS();
}

TEST lines_that_do_not_fit_change_nothing(void)
{
    say("echo 'site c.test closed 0 3'\necho 'site a.test nosuch 0 3'\necho 'site a.test closed 4 3'\n"
        "echo 'site a.test closed 0 9'\necho 'site a.test closed 2 1'\necho 'site a.test closed 0 3 x'\n"
        "echo 'cell 2 a.test end 3 3'\necho 'cell 1 a.test wait 1 1'\necho 'cell 1 b.test end 3 3'\necho junk\n"
        "echo done\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT(cell_is(&view()->site[0].base[0], FIRC_SC_SITE_WAIT, 0, 0));
    ASSERT(cell_is(&view()->row[0].cell[0], FIRC_SC_CELL_WAIT, 0, 0));
    ASSERT(cell_is(&view()->row[1].cell[0], FIRC_SC_CELL_WAIT, 0, 0));
    PASS();
}

TEST time_left_follows_the_pace(void)
{
    say("sleep 1\n" CLOSED_AND_ONE HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT_EQ_FMT(13u, view()->left_s, "%u");
    ASSERT(run_until(5000, row_one_opened));
    unsigned left = view()->left_s;
    ASSERT(left >= 1 && left <= 3);
    PASS();
}

TEST second_start_is_refused_and_disturbs_nothing(void)
{
    say(CLOSED_AND_ONE HOLD);
    uint32_t id = 0, other = 99;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT_EQ(FIRC_ERR_STATE, start(&other, "b.test", NULL));
    ASSERT_EQ(99u, other);
    ASSERT(run_until(5000, row_one_opened));
    ASSERT_EQ(FIRC_ERR_STATE, start(&other, "b.test", NULL));
    ASSERT_EQ(id, view()->id);
    ASSERT_STR_EQ("a.test", view()->site[0].host);
    ASSERT_EQ(FIRC_SC_RUNNING, view()->state);
    PASS();
}

TEST stop_with_an_old_id_stops_nothing(void)
{
    say(CLOSED_AND_ONE HOLD);
    uint32_t old = 0, id = 0;
    ASSERT_EQ(FIRC_OK, start(&old, "a.test", NULL));
    firc_stratcheck_stop(g_fx.c, old);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(id != old);
    ASSERT(run_until(5000, row_one_opened));
    firc_stratcheck_stop(g_fx.c, old);
    firc_stratcheck_stop(g_fx.c, 0);
    run_until(200, NULL);
    ASSERT_EQ(FIRC_SC_RUNNING, view()->state);
    ASSERT_FALSE(gone(child(0)));
    PASS();
}

TEST stop_keeps_the_rows_and_reaps_the_child(void)
{
    say(CLOSED_AND_ONE HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT_EQ(FIRC_SC_STOPPED, view()->state);
    ASSERT(cell_is(&view()->site[0].base[0], FIRC_SC_SITE_CLOSED, 0, 3));
    ASSERT(cell_is(&view()->row[0].cell[0], FIRC_SC_CELL_RUN, 1, 1));
    ASSERT_EQ(4u, view()->done);
    ASSERT_EQ(0u, view()->left_s);
    ASSERT(run_until(1000, first_gone));
    ASSERT_EQ(FIRC_SC_STOPPED, view()->state);
    PASS();
}

TEST a_child_that_ignores_the_stop_is_killed(void)
{
    say("trap '' TERM\n" CLOSED_AND_ONE HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT_FALSE(run_until(2600, first_gone));
    ASSERT(run_until(2400, first_gone));
    PASS();
}

static bool second_child(void)
{
    return child(1) > 0;
}

static bool ended_itself(void)
{
    char p[128];
    path_of(p, "ended");
    return access(p, F_OK) == 0;
}

TEST a_new_check_lets_the_old_child_end_by_itself(void)
{
    say(ENDS_ITSELF CLOSED_AND_ONE SLOW_HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(2000, second_child));
    ASSERT(ended_itself());
    ASSERT(gone(child(0)));
    ASSERT(run_until(5000, row_one_opened));
    PASS();
}

TEST a_check_stopped_while_the_old_child_ends_starts_none(void)
{
    say("trap '' TERM\n" CLOSED_AND_ONE HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    run_until(500, NULL);
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT(run_until(3500, first_gone));
    ASSERT_FALSE(run_until(500, second_child));
    ASSERT_EQ(FIRC_SC_STOPPED, view()->state);
    firc_stratcheck_free(g_fx.c);
    g_fx.c = NULL;
    run_until(100, NULL);
    PASS();
}

TEST a_new_check_does_not_run_beside_the_old_child(void)
{
    say("trap '' TERM\n" CLOSED_AND_ONE HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT_EQ(0, view()->row[0].cell[0].opened);
    ASSERT_EQ(0u, view()->done);
    ASSERT_FALSE(run_until(1000, second_child));
    ASSERT_FALSE(gone(child(0)));
    ASSERT(run_until(4000, second_child));
    ASSERT(gone(child(0)));
    PASS();
}

static bool first_asked(void)
{
    return atomic_load(&g_fx.d[0].asked) > 0;
}

TEST stop_while_asking_for_addresses_starts_no_child(void)
{
    say(HOLD);
    atomic_store(&g_fx.d[0].delay_ms, 200);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", "b.test"));
    ASSERT(run_until(3000, first_asked));
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT_EQ(FIRC_SC_STOPPED, view()->state);
    run_until(800, NULL);
    ASSERT_EQ(FIRC_SC_STOPPED, view()->state);
    ASSERT(never_started());
    PASS();
}

TEST no_address_site_is_not_sent(void)
{
    say("echo 'site b.test closed 0 3'\necho done\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "none.test", "b.test"));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_EQ(FIRC_SC_SITE_NO_ADDRESS, view()->site[0].base[0].state);
    ASSERT_EQ(FIRC_SC_SITE_CLOSED, view()->site[1].base[0].state);
    char in[1024];
    slurp("stdin", in, sizeof in);
    ASSERT_EQ(NULL, strstr(in, "none.test"));
    ASSERT_EQ(in, strstr(in, "site b.test 142.251.152.4\nstrategy 1 "));
    ASSERT_EQ(0, atomic_load(&g_fx.d[1].asked));
    PASS();
}

TEST a_check_without_any_address_is_done_without_a_child(void)
{
    say(HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "none.test", "gone.test"));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_EQ(0u, view()->total);
    ASSERT_EQ(FIRC_SC_SITE_NO_ADDRESS, view()->site[1].base[0].state);
    ASSERT(never_started());
    PASS();
}

static firc_fakeip_t *pool_203_0(void)
{
    firc_fakeip_cfg_t c = {.v4 = {{{203, 0}, 4}, 16, 24}, .v6 = {{{0xfd, 0x12}, 16}, 48, 64}, .idle_secs = 3600,
                           .clamp_secs = 60};
    firc_fakeip_t *f = NULL;
    return firc_fakeip_new(&c, &f) == FIRC_OK ? f : NULL;
}

TEST an_address_no_site_has_is_no_address(void)
{
    static const char *const bad[] = {"10.1.2.3",      "172.16.0.1",   "172.31.255.255",  "192.168.1.1", "127.0.0.1",
                                      "169.254.1.1",   "198.18.0.9",   "198.19.255.1",    "0.0.0.0",     "0.1.2.3",
                                      "100.64.0.1",    "224.0.0.1",    "239.255.255.250", "240.0.0.1",
                                      "255.255.255.255", "203.0.0.7"};
    g_fx.pool = pool_203_0();
    ASSERT(g_fx.pool != NULL);
    g_fx.o.pool = g_fx.pool;
    say("exit 1\n");
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        zone_t z[] = {{"a.test", {bad[i], NULL}}, {NULL, {NULL}}};
        g_fx.d[0].zone = z;
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
        ASSERT(run_until(5000, ended));
        ASSERTm(bad[i], view()->site[0].base[0].state == FIRC_SC_SITE_NO_ADDRESS);
        ASSERT(never_started());
    }
    ASSERT_EQ(0, atomic_load(&g_fx.d[1].asked));
    PASS();
}

TEST the_first_public_address_is_taken(void)
{
    static const zone_t z[] = {{"a.test", {"10.0.0.1", "172.32.0.1", PUBLIC}}, {NULL, {NULL}}};
    g_fx.d[0].zone = z;
    say("echo done\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    char in[1024];
    slurp("stdin", in, sizeof in);
    ASSERT_EQ(in, strstr(in, "site a.test 172.32.0.1\n"));
    PASS();
}

TEST second_resolver_is_asked_after_the_first_fails(void)
{
    static const zone_t second[] = {{"a.test", {"9.9.9.9", NULL}}, {NULL, {NULL}}};
    static const struct {
        int status, rcode;
    } fail[] = {{500, 0}, {200, 2}, {200, 5}};
    g_fx.d[1].zone = second;
    say("echo done\n");
    for (size_t i = 0; i < 3; i++) {
        g_fx.d[0].status = fail[i].status;
        g_fx.d[0].rcode = fail[i].rcode;
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
        ASSERT(run_until(5000, ended));
        char in[1024];
        slurp("stdin", in, sizeof in);
        ASSERT_EQ(in, strstr(in, "site a.test 9.9.9.9\n"));
        ASSERT_EQ((int)i + 1, atomic_load(&g_fx.d[1].asked));
    }
    PASS();
}

TEST a_name_that_does_not_exist_is_not_asked_twice(void)
{
    say(HOLD);
    g_fx.d[0].rcode = 3;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "nosuch.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_SITE_NO_ADDRESS, view()->site[0].base[0].state);
    ASSERT_EQ(1, atomic_load(&g_fx.d[0].asked));
    ASSERT_EQ(0, atomic_load(&g_fx.d[1].asked));
    PASS();
}

TEST both_resolvers_failing_is_no_dns(void)
{
    say(HOLD);
    g_fx.d[0].status = 500;
    g_fx.d[1].status = 500;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_EQ(FIRC_SC_SITE_NO_DNS, view()->site[0].base[0].state);
    ASSERT_EQ(0u, view()->total);
    ASSERT_EQ(1, atomic_load(&g_fx.d[1].asked));
    PASS();
}

static int log_to_file(void)
{
    char p[128];
    path_of(p, "log");
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    firc_log_set_fd(fd);
    return fd;
}

static size_t logged(int fd, const char *what, char *buf, size_t cap)
{
    size_t n = 0;
    firc_log_set_fd(STDOUT_FILENO);
    close(fd);
    slurp("log", buf, cap);
    for (const char *at = buf; (at = strstr(at, what)) != NULL; at++) {
        n++;
    }
    return n;
}

static size_t warned(const char *a, const char *b, char *buf, size_t cap)
{
    uint32_t id = 0;
    int fd = log_to_file();
    bool ok = start(&id, a, b) == FIRC_OK && run_until(5000, ended);
    size_t n = logged(fd, "no resolver answered", buf, cap);
    return ok ? n : 99;
}

TEST each_check_without_dns_warns_once_with_the_reason(void)
{
    static const struct {
        int status, rcode;
        const char *why;
    } t[] = {{500, 0, "a.test: failed"}, {200, 2, "a.test: a bad answer"}};
    char log[2048];
    say("echo done\n");
    ASSERT_EQ(0u, warned("a.test", "none.test", log, sizeof log));
    for (size_t i = 0; i < 2; i++) {
        for (int k = 0; k < 2; k++) {
            g_fx.d[k].status = t[i].status;
            g_fx.d[k].rcode = t[i].rcode;
        }
        ASSERT_EQ(1u, warned("a.test", "a.test", log, sizeof log));
        ASSERTm(log, strstr(log, t[i].why) != NULL);
    }
    PASS();
}

TEST a_missing_name_from_the_second_resolver_is_no_address(void)
{
    say(HOLD);
    g_fx.d[0].status = 500;
    g_fx.d[1].rcode = 3;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "nosuch.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_SITE_NO_ADDRESS, view()->site[0].base[0].state);
    ASSERT_EQ(1, atomic_load(&g_fx.d[1].asked));
    PASS();
}

TEST second_resolver_is_asked_after_a_table_rebuild(void)
{
    say("echo done\n");
    g_fx.d[0].status = 500;
    atomic_store(&g_fx.d[0].delay_ms, 200);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(3000, first_asked));
    firc_doh_intern_begin(g_fx.doh);
    firc_doh_intern_end(g_fx.doh);
    for (int i = 0; i < 3; i++) {
        char url[32];
        snprintf(url, sizeof url, "https://d%d.test/", i);
        ASSERT(firc_doh_intern(g_fx.doh, url) != 0);
    }
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(1, atomic_load(&g_fx.d[1].asked));
    char in[1024];
    slurp("stdin", in, sizeof in);
    ASSERT_EQ(in, strstr(in, "site a.test " PUBLIC "\n"));
    PASS();
}

TEST a_full_url_table_counts_as_failed_resolvers(void)
{
    say(HOLD);
    for (int i = 0; i < FIRC_DOH_MAX_URLS; i++) {
        char url[32];
        snprintf(url, sizeof url, "https://d%d.test/", i);
        ASSERT(firc_doh_intern(g_fx.doh, url) != 0);
    }
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(id != 0);
    ASSERT(run_until(1000, ended));
    ASSERT_EQ(FIRC_SC_SITE_NO_DNS, view()->site[0].base[0].state);
    char log[1024];
    ASSERT_EQ(1u, warned("a.test", NULL, log, sizeof log));
    ASSERTm(log, strstr(log, "a.test: could not be asked") != NULL);
    PASS();
}

TEST child_death_is_failed_with_the_rows_kept(void)
{
    say(CLOSED_AND_ONE "exit 1\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_FAILED, view()->state);
    ASSERT(cell_is(&view()->row[0].cell[0], FIRC_SC_CELL_RUN, 1, 1));
    ASSERT(run_until(1000, first_gone));
    PASS();
}

TEST a_missing_binary_is_failed(void)
{
    g_fx.o.binary = "/nonexistent/tunvless";
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_FAILED, view()->state);
    ASSERT_EQ(FIRC_SC_SITE_WAIT, view()->site[0].base[0].state);
    PASS();
}

TEST deadline_is_timeout_with_the_rows_kept(void)
{
    say(CLOSED_AND_ONE HOLD);
    firc_stratcheck_set_deadlines_for_test(g_fx.c, 700, 700);
    uint32_t id = 0;
    int64_t t0 = now_ms();
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT(now_ms() - t0 >= 700);
    ASSERT_EQ(FIRC_SC_TIMEOUT, view()->state);
    ASSERT(cell_is(&view()->row[0].cell[0], FIRC_SC_CELL_RUN, 1, 1));
    ASSERT(run_until(1000, first_gone));
    PASS();
}

TEST the_deadline_grows_with_the_attempts_up_to_half_an_hour(void)
{
    ASSERT_EQ_FMT(45000L, (long)firc_stratcheck_deadline_ms(1, 2), "%ld");
    ASSERT_EQ_FMT(997500L, (long)firc_stratcheck_deadline_ms(1, 129), "%ld");
    ASSERT_EQ_FMT(45000L, (long)firc_stratcheck_deadline_ms(2, 2), "%ld");
    ASSERT_EQ_FMT(1800000L, (long)firc_stratcheck_deadline_ms(5, 129), "%ld");
    PASS();
}

static uint32_t uplink_now(void *ud, const char *tunnel)
{
    (void)tunnel;
    return *(const uint32_t *)ud;
}

TEST another_uplink_ends_the_check_with_the_rows_kept(void)
{
    uint32_t uplink = 0x50000, id = 0;
    g_fx.o.uplink = uplink_now;
    g_fx.o.ud = &uplink;
    say(CLOSED_AND_ONE HOLD);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    ASSERT_FALSE(run_until(1200, ended));
    uplink = 0x60000;
    ASSERT(run_until(1000, ended));
    ASSERT_EQ(FIRC_SC_UPLINK_CHANGED, view()->state);
    ASSERT(cell_is(&view()->row[0].cell[0], FIRC_SC_CELL_RUN, 1, 1));
    ASSERT(run_until(1000, first_gone));
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT_FALSE(run_until(1200, ended));
    uplink = 0;
    ASSERT(run_until(1000, ended));
    ASSERT_EQ(FIRC_SC_UPLINK_CHANGED, view()->state);
    PASS();
}

TEST another_uplink_while_asking_starts_no_child(void)
{
    uint32_t uplink = 0, id = 0;
    g_fx.o.uplink = uplink_now;
    g_fx.o.ud = &uplink;
    say(HOLD);
    atomic_store(&g_fx.d[0].delay_ms, 3000);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    uplink = 0x50000;
    ASSERT(run_until(1000, ended));
    ASSERT_EQ(FIRC_SC_UPLINK_CHANGED, view()->state);
    ASSERT(never_started());
    PASS();
}

TEST another_uplink_while_the_old_child_ends_starts_none(void)
{
    uint32_t uplink = 0x50000, id = 0;
    g_fx.o.uplink = uplink_now;
    g_fx.o.ud = &uplink;
    say("trap '' TERM\n" CLOSED_AND_ONE HOLD);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    run_until(200, NULL);
    uplink = 0x60000;
    ASSERT(run_until(1500, ended));
    ASSERT_EQ(FIRC_SC_UPLINK_CHANGED, view()->state);
    ASSERT_FALSE(gone(child(0)));
    ASSERT(run_until(4500, first_gone));
    ASSERT_FALSE(run_until(300, second_child));
    PASS();
}

TEST another_uplink_leaves_a_finished_check_alone(void)
{
    uint32_t uplink = 0x50000, id = 0;
    g_fx.o.uplink = uplink_now;
    g_fx.o.ud = &uplink;
    say("echo done\n");
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", "b.test"));
    ASSERT(run_until(5000, ended));
    uplink = 0x60000;
    run_until(1200, NULL);
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    PASS();
}

TEST a_check_gets_the_deadline_of_its_sites_and_strategies(void)
{
    const char *sites[] = {"a.test", "none.test", "b.test"};
    firc_sc_strategy_t ten[10];
    for (int i = 0; i < 10; i++) {
        ten[i] = (firc_sc_strategy_t){.n = i + 1, .text = "--lua-desync=multisplit:pos=1"};
    }
    say(HOLD);
    g_longest_once = 0;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 3, ten, 10, &id));
    ASSERT(run_until(5000, first_child));
    ASSERT_EQ_FMT(112500L, (long)g_longest_once, "%ld");
    PASS();
}

TEST a_second_check_takes_nothing_from_the_first(void)
{
    static const char *const tails[] = {"printf 'cell 1 a.te'\n", "head -c 3000 /dev/zero | tr '\\0' x\n"};
    for (size_t i = 0; i < 2; i++) {
        char script[256];
        snprintf(script, sizeof script, "echo done\n%s", tails[i]);
        say(script);
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
        ASSERT(run_until(5000, ended));
        ASSERT_EQ(FIRC_SC_DONE, view()->state);
        say("echo 'site a.test closed 0 3'\nexit 1\n");
        ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
        ASSERT(run_until(5000, ended));
        ASSERT_EQ(FIRC_SC_FAILED, view()->state);
        ASSERT(cell_is(&view()->site[0].base[0], FIRC_SC_SITE_CLOSED, 0, 3));
    }
    PASS();
}

TEST every_child_that_ignores_the_stop_is_killed(void)
{
    say("trap '' TERM\n" CLOSED_AND_ONE HOLD);
    for (int i = 0; i < 2; i++) {
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
        ASSERT(run_until(5000, row_one_opened));
        firc_stratcheck_stop(g_fx.c, id);
        ASSERT(run_until(5000, i == 0 ? first_gone : second_gone));
    }
    PASS();
}

TEST ids_after_a_restart_are_far_from_the_old_ones(void)
{
    say(HOLD);
    uint32_t id[2] = {0};
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(FIRC_OK, start(&id[i], "a.test", NULL));
        ASSERT(id[i] > 0);
        ASSERT(id[i] <= 0x40000000u);
        firc_stratcheck_free(g_fx.c);
        g_fx.c = firc_stratcheck_new(g_fx.loop, g_fx.doh);
    }
    ASSERT((id[0] > id[1] ? id[0] - id[1] : id[1] - id[0]) > 1000);
    PASS();
}

TEST a_playing_check_holds_no_texts(void)
{
    static char big[16385];
    memset(big, 'x', sizeof big - 1);
    firc_sc_strategy_t many[8];
    for (int i = 0; i < 8; i++) {
        many[i] = (firc_sc_strategy_t){.n = i + 1, .text = big};
    }
    say(CLOSED_AND_ONE HOLD);
    const char *sites[] = {"a.test"};
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 1, many, 8, &id));
    atomic_store(&g_big_frees, 0);
    ASSERT(run_until(5000, row_one_opened));
    ASSERT_EQ(FIRC_SC_RUNNING, view()->state);
    ASSERT_EQ(2, atomic_load(&g_big_frees));
    PASS();
}

TEST strategies_go_to_stdin_not_to_the_command_line(void)
{
    static char big[16385];
    memset(big, 'x', sizeof big - 1);
    memcpy(big + 100, "\nsite evil.test 1.2.3.4\nend\n", 28);
    firc_sc_strategy_t many[8];
    for (int i = 0; i < 8; i++) {
        many[i] = (firc_sc_strategy_t){.n = i + 1, .text = big};
    }
    say("echo done\n");
    const char *sites[] = {"a.test"};
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 1, many, 8, &id));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    static char in[200000], want[200000];
    size_t o = (size_t)snprintf(want, sizeof want, "site a.test " PUBLIC "\n");
    for (int i = 0; i < 8; i++) {
        o += (size_t)snprintf(want + o, sizeof want - o, "strategy %d 16384\n%s\n", i + 1, big);
    }
    snprintf(want + o, sizeof want - o, "end\n");
    slurp("stdin", in, sizeof in);
    ASSERT_EQ(0, strcmp(want, in));
    slurp("argv", in, sizeof in);
    ASSERT_STR_EQ("--desync-check\n--desync-blobs\n/files/here\n", in);
    PASS();
}

TEST a_built_in_strategy_goes_by_its_id(void)
{
    static const firc_sc_strategy_t mixed[] = {{.n = 1, .id = "silver:17"}, {.n = 2, .id = "quic:25", .quic = true}};
    say("echo 'site a.test closed 0 3'\necho 'qsite a.test closed 0 3'\necho 'cell 1 a.test end 0 1'\n"
        "echo 'cell 2 a.test end 3 3'\necho done\n");
    const char *sites[] = {"a.test"};
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(g_fx.c, &g_fx.o, sites, 1, mixed, 2, &id));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_STR_EQ("silver:17", view()->row[0].id);
    ASSERT_STR_EQ("quic:25", view()->row[1].id);
    ASSERT(cell_is(&view()->row[1].cell[0], FIRC_SC_CELL_END, 3, 3));
    char in[256];
    slurp("stdin", in, sizeof in);
    ASSERT_STR_EQ("site a.test " PUBLIC "\nbuiltin 1 silver:17\nbuiltin 2 quic:25\nend\n", in);
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT_STR_EQ("", view()->row[0].id);
    PASS();
}

TEST partial_lines_are_joined(void)
{
    say("printf 'site a.te'\nsleep 0.1\nprintf 'st closed 0 3\\ncell 1 a.test e'\nsleep 0.1\n"
        "printf 'nd 0 1\\ndon'\nsleep 0.1\nprintf 'e\\n'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT(cell_is(&view()->site[0].base[0], FIRC_SC_SITE_CLOSED, 0, 3));
    ASSERT(cell_is(&view()->row[0].cell[0], FIRC_SC_CELL_END, 0, 1));
    PASS();
}

TEST the_child_gets_only_fds_0_to_2(void)
{
    say("echo done\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    char fds[4096];
    slurp("fds", fds, sizeof fds);
    const char *in = strstr(fds, " 0 -> pipe:[");
    ASSERT(in != NULL);
    char pipe[32];
    snprintf(pipe, sizeof pipe, "%.*s", (int)strcspn(in + 6, "\n"), in + 6);
    ASSERT_EQ(in + 6, strstr(fds, pipe));
    ASSERT_EQ(NULL, strstr(in + 7, pipe));
    ASSERT_EQ(NULL, strstr(fds, "[eventpoll]"));
    PASS();
}

TEST shutdown_kills_the_child(void)
{
    say("trap '' TERM\n" CLOSED_AND_ONE HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    pid_t pid = child(0);
    int64_t t0 = now_ms();
    firc_stratcheck_free(g_fx.c);
    g_fx.c = NULL;
    ASSERT(gone(pid));
    int64_t took = now_ms() - t0;
    ASSERT(took >= 2900 && took < 4500);
    PASS();
}

TEST shutdown_lets_the_child_end_by_itself(void)
{
    say(ENDS_ITSELF CLOSED_AND_ONE SLOW_HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, row_one_opened));
    pid_t pid = child(0);
    firc_stratcheck_free(g_fx.c);
    g_fx.c = NULL;
    ASSERT(gone(pid));
    ASSERT(ended_itself());
    PASS();
}

TEST a_site_is_a_name_of_two_labels_or_more(void)
{
    static char longest[256], over[256];
    memset(longest, 'a', 253);
    longest[63] = longest[127] = longest[191] = '.';
    memset(over, 'a', 254);
    over[63] = over[127] = over[191] = '.';
    static const char *const good[] = {"youtube.com", "a.b", "xn--80ak6aa92e.com", "1.2.3.test", "a-b.c0m", longest};
    static const char *const bad[] = {"",       "localhost", "1.2.3.4",  "a.1",  "a..b",   ".a.b",  "a.b.",      "-a.b",
                                      "a-.b",   "a_b.test",  "a b.test", "::1",  "a.b:80", "a.b/c", "*.a.b",     "a.\xd1\x80\xd1\x84",
                                      "a.b\nx.y", over};
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) {
        ASSERTm(good[i], firc_stratcheck_host_ok(good[i]));
    }
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        ASSERTm(bad[i], !firc_stratcheck_host_ok(bad[i]));
    }
    PASS();
}

static firc_err_t find(uint32_t *id, const char *site, firc_sc_set_t set)
{
    return firc_stratcheck_find(g_fx.c, &g_fx.o, site, set, id);
}

static const firc_sc_finds_t *finds(void)
{
    return firc_stratcheck_finds(g_fx.c);
}

static bool keeps_all(firc_sc_state_t state)
{
    const firc_stratcheck_view_t *v = view();
    return v->state == state && v->done == 20 && v->total == 180 && v->found == 1 && finds()->n == 1 &&
           cell_is(&v->site[0].base[0], FIRC_SC_SITE_CLOSED, 0, 3);
}

static bool counted(void)
{
    return view()->total == 200;
}

static bool has_total(void)
{
    return view()->total > 0;
}

static bool twenty_ended(void)
{
    return view()->done == 20;
}

static bool one_find(void)
{
    return finds()->n == 1;
}

#define COUNTED "echo 'progress 0 0'\necho 'progress 0 200'\necho 'site a.test closed 0 3'\n"
#define FIND_MD5 "--lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multisplit:pos=2"
#define FIND_ONE COUNTED "echo 'found 1 7 new 2 3 120 " FIND_MD5 "'\necho 'progress 20 180'\n"

TEST a_search_sends_the_site_and_the_set(void)
{
    static const char *const sets[] = {"quick", "full", "quic"};
    for (int i = 0; i < 3; i++) {
        say("echo 'done none'\n");
        g_fx.o.strategies = "/own/here";
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, find(&id, "A.test", (firc_sc_set_t)i));
        ASSERT(run_until(5000, ended));
        char got[1024], want[128];
        slurp("stdin", got, sizeof got);
        snprintf(want, sizeof want, "site a.test " PUBLIC "\nfind %s\nend\n", sets[i]);
        ASSERT_STR_EQ(want, got);
        slurp("argv", got, sizeof got);
        ASSERT_STR_EQ("--desync-check\n--desync-blobs\n/files/here\n--desync-strategies\n/own/here\n", got);
        ASSERT_STR_EQ("a.test", finds()->site);
        ASSERT_EQ((firc_sc_set_t)i, finds()->set);
    }
    PASS();
}

TEST a_quic_search_reads_qsite_lines(void)
{
    say("echo 'site a.test open 1 1'\necho 'qsite a.test closed 0 3'\necho 'done none'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUIC));
    ASSERT(run_until(5000, ended));
    const firc_stratcheck_view_t *v = view();
    ASSERT(!v->plays[0] && v->plays[1]);
    ASSERT(cell_is(&v->site[0].base[1], FIRC_SC_SITE_CLOSED, 0, 3));
    ASSERT(cell_is(&v->site[0].base[0], FIRC_SC_SITE_WAIT, 0, 0));
    ASSERT_EQ(FIRC_SC_QUIC, finds()->set);
    PASS();
}

static char g_asked_tunnel[16];

static uint32_t note_tunnel(void *ud, const char *tunnel)
{
    (void)ud;
    snprintf(g_asked_tunnel, sizeof g_asked_tunnel, "%s", tunnel);
    return 7;
}

TEST the_uplink_is_asked_for_the_tunnel_of_the_run(void)
{
    g_asked_tunnel[0] = 0;
    g_fx.o.uplink = note_tunnel;
    snprintf(g_fx.o.tunnel, sizeof g_fx.o.tunnel, "dsy2");
    say(HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT_STR_EQ("dsy2", g_asked_tunnel);
    PASS();
}

TEST a_find_is_kept_with_its_parts(void)
{
    say(FIND_ONE HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, one_find));
    const firc_sc_find_t *f = &finds()->v[0];
    ASSERT_STR_EQ(FIND_MD5, f->text);
    ASSERT_EQ(7u, f->family);
    ASSERT_EQ(2u, f->opened);
    ASSERT_EQ(3u, f->tried);
    ASSERT_EQ(120u, f->ms);
    ASSERT_EQ(2, f->n_parts);
    ASSERT_STR_EQ("fake", f->parts[0].kind);
    ASSERT_STR_EQ("split", f->parts[1].kind);
    ASSERT_STR_EQ("2", f->parts[1].arg);
    struct dsy_user u;
    ASSERT_EQ(0, dsy_user_parse(FIND_MD5, &u));
    ASSERT_EQ(u.ident, f->ident);
    PASS();
}

TEST find_lines_that_do_not_fit_change_nothing(void)
{
    say(COUNTED "echo 'found 1 7 new 4 3 120 " FIND_MD5 "'\necho 'found 1 7 new 4 4 120 " FIND_MD5 "'\n"
        "echo 'found 1 7 new 3 3 120 --lua-desync=nosuch'\necho 'found 1 7 new 3 3 120'\n"
        "echo 'found 1 7 new 3 3 " FIND_MD5 "'\necho 'progress 5'\necho 'progress 9 8'\necho 'progress 5 190 x'\n"
        "echo 'cell 1 a.test end 3 3'\necho done\necho 'done nosuch'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(0, finds()->n);
    ASSERT_EQ(0u, view()->done);
    ASSERT_EQ(200u, view()->total);
    ASSERT_EQ(FIRC_SC_FAILED, view()->state);
    PASS();
}

TEST a_check_takes_no_line_of_a_search(void)
{
    say("echo 'progress 5 190'\necho 'found 1 7 new 3 3 120 " FIND_MD5 "'\necho 'done none'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "a.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(0, finds()->n);
    ASSERT_EQ(5u, view()->total);
    ASSERT_EQ(FIRC_SC_FAILED, view()->state);
    PASS();
}

TEST a_search_ends_with_its_word(void)
{
    static const struct {
        const char *said;
        firc_sc_end_t end;
        unsigned done, total;
    } t[] = {
        {FIND_ONE "echo 'progress 178 178'\necho 'done none'\n", FIRC_SC_END_NONE, 178, 178},
        {FIND_ONE "echo 'done enough'\n", FIRC_SC_END_ENOUGH, 20, 180},
        {FIND_ONE "echo 'done turned'\n", FIRC_SC_END_TURNED, 20, 180},
        {FIND_ONE "echo 'done silent'\n", FIRC_SC_END_SILENT, 20, 180},
        {FIND_ONE "echo 'done unsent'\n", FIRC_SC_END_UNSENT, 20, 180},
        {"echo 'progress 0 200'\necho 'site a.test open 1 1'\necho 'done none'\n", FIRC_SC_END_NONE, 0, 200},
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        say(t[i].said);
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
        ASSERT(run_until(5000, ended));
        ASSERT(view()->find);
        ASSERT_EQ(FIRC_SC_DONE, view()->state);
        ASSERT_EQ(t[i].end, view()->end);
        ASSERT_EQ_FMT(t[i].done, view()->done, "%u");
        ASSERT_EQ_FMT(t[i].total, view()->total, "%u");
        ASSERT_EQ(0u, view()->left_s);
    }
    PASS();
}

TEST a_search_for_a_site_without_an_address_ends_none(void)
{
    say(HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "none.test", FIRC_SC_FULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_EQ(FIRC_SC_END_NONE, view()->end);
    ASSERT_EQ(FIRC_SC_SITE_NO_ADDRESS, view()->site[0].base[0].state);
    ASSERT(never_started());
    PASS();
}

TEST find_and_check_exclude_each_other(void)
{
    say(COUNTED HOLD);
    uint32_t id = 0, other = 99;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT_EQ(FIRC_ERR_STATE, start(&other, "b.test", NULL));
    ASSERT_EQ(FIRC_ERR_STATE, find(&other, "b.test", FIRC_SC_FULL));
    ASSERT_EQ(id, view()->id);
    ASSERT_STR_EQ("a.test", finds()->site);
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT_EQ(FIRC_OK, start(&id, "b.test", NULL));
    ASSERT_FALSE(view()->find);
    ASSERT_EQ(FIRC_ERR_STATE, find(&other, "b.test", FIRC_SC_FULL));
    ASSERT_EQ(99u, other);
    ASSERT_STR_EQ("a.test", finds()->site);
    PASS();
}

TEST finds_stay_after_stop(void)
{
    say(FIND_ONE HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT_EQ(id, finds()->id);
    ASSERT_EQ(0u, view()->found);
    ASSERT(run_until(5000, twenty_ended));
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT(keeps_all(FIRC_SC_STOPPED));
    ASSERT(run_until(1000, first_gone));
    ASSERT_STR_EQ(FIND_MD5, finds()->v[0].text);
    ASSERT_EQ(id, finds()->id);
    PASS();
}

TEST a_death_of_the_child_keeps_the_finds(void)
{
    say(FIND_ONE "exit 1\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, ended));
    ASSERT(keeps_all(FIRC_SC_FAILED));
    PASS();
}

TEST finds_are_counted_as_played_before_the_next_count(void)
{
    say(COUNTED "echo 'found 1 7 new 3 3 120 " FIND_MD5 "'\necho 'found 2 8 new 3 3 120 --lua-desync=multisplit:pos=2'\nexit 1\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_FAILED, view()->state);
    ASSERT_EQ_FMT(2u, view()->found, "%u");
    ASSERT_EQ_FMT(2u, view()->done, "%u");
    ASSERT_EQ_FMT(200u, view()->total, "%u");
    PASS();
}

TEST finds_never_play_more_than_the_set_or_take_back_the_count(void)
{
    static const struct {
        const char *said;
        unsigned done, total;
    } t[] = {{"echo 'found 1 7 new 3 3 120 " FIND_MD5 "'\n", 0, 0}, {FIND_ONE, 20, 180},
             {"echo 'progress 5 9'\necho 'found 1 7 new 3 3 120 " FIND_MD5 "'\n", 5, 9}};
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        say(t[i].said);
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
        ASSERT(run_until(5000, ended));
        ASSERT_EQ(1, finds()->n);
        ASSERT_EQ_FMT(t[i].done, view()->done, "%u");
        ASSERT_EQ_FMT(t[i].total, view()->total, "%u");
    }
    PASS();
}

TEST a_child_that_never_pauses_holds_no_one_up(void)
{
    say(COUNTED "exec yes 'progress 1 200'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, has_total));
    int64_t t0 = now_ms();
    ASSERT_FALSE(run_until(300, ended));
    ASSERT(now_ms() - t0 < 1500);
    firc_stratcheck_stop(g_fx.c, id);
    ASSERT(run_until(1000, first_gone));
    PASS();
}

TEST long_last_words_of_a_dead_child_are_read_to_the_end(void)
{
    say("trap '' HUP\necho 'progress 0 9000'\ni=0\nwhile [ $i -lt 2800 ]; do i=$((i + 1)); echo \"progress $i 9000\"; done\n"
        "echo 'done none'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, first_child));
    nap_ms(700);
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_EQ_FMT(2800u, view()->done, "%u");
    PASS();
}

TEST a_find_that_comes_twice_is_kept_once(void)
{
    say(COUNTED "echo 'found 1 7 new 2 3 120 " FIND_MD5 "'\necho 'found 2 7 new 3 3 90 " FIND_MD5 "'\necho 'done none'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(1, finds()->n);
    ASSERT_EQ(120u, finds()->v[0].ms);
    PASS();
}

TEST no_find_comes_after_the_end(void)
{
    say("trap '' TERM\n" COUNTED "i=0\nwhile [ $i -lt 100 ]; do i=$((i + 1)); sleep 0.05; "
        "echo \"found $i 7 new 2 3 120 --lua-desync=multisplit:pos=$i\"; done\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, one_find));
    firc_stratcheck_stop(g_fx.c, id);
    run_until(400, NULL);
    ASSERT_EQ(1, finds()->n);
    PASS();
}

TEST deadline_keeps_the_finds(void)
{
    say(FIND_ONE HOLD);
    firc_stratcheck_set_deadlines_for_test(g_fx.c, 700, 700);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, ended));
    ASSERT(keeps_all(FIRC_SC_TIMEOUT));
    ASSERT(run_until(1000, first_gone));
    PASS();
}

TEST check_after_a_search_keeps_the_finds(void)
{
    say(FIND_ONE "echo 'done none'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_FULL));
    ASSERT(run_until(5000, ended));
    say(CLOSED_AND_ONE "echo done\n");
    ASSERT_EQ(FIRC_OK, start(&id, "b.test", NULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_EQ(1, finds()->n);
    ASSERT_EQ(id - 1, finds()->id);
    ASSERT_STR_EQ("a.test", finds()->site);
    ASSERT_EQ(FIRC_SC_FULL, finds()->set);
    PASS();
}

TEST a_new_search_drops_the_old_finds(void)
{
    say(FIND_ONE "echo 'done none'\n");
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_FULL));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(1, finds()->n);
    say(HOLD);
    ASSERT_EQ(FIRC_OK, find(&id, "b.test", FIRC_SC_QUICK));
    ASSERT_EQ(0, finds()->n);
    ASSERT_STR_EQ("b.test", finds()->site);
    ASSERT_EQ(0u, view()->total);
    PASS();
}

TEST finds_over_the_limit_are_dropped_with_one_warning(void)
{
    static const struct {
        const char *last;
        size_t warnings;
    } t[] = {{"300", 1}, {"256", 0}, {"300", 1}};
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        char script[512], log[2048];
        snprintf(script, sizeof script,
                 COUNTED "i=0\nwhile [ $i -lt %s ]; do i=$((i + 1)); "
                 "echo \"found $i $i new 3 3 1 --lua-desync=multisplit:pos=$i\"; done\n"
                 "echo 'found 1 1 new 3 3 1 --lua-desync=multisplit:pos=1'\necho 'done none'\n",
                 t[i].last);
        say(script);
        uint32_t id = 0;
        int fd = log_to_file();
        ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_FULL));
        ASSERT(run_until(5000, ended));
        ASSERT_EQ(t[i].warnings, logged(fd, "256", log, sizeof log));
        ASSERT_EQ(FIRC_STRATCHECK_FINDS, finds()->n);
        ASSERT_STR_EQ("--lua-desync=multisplit:pos=256", finds()->v[255].text);
    }
    PASS();
}

TEST the_deadline_of_a_search_grows_up_to_three_hours(void)
{
    ASSERT_EQ_FMT(600000L, (long)firc_stratcheck_find_deadline_ms(0), "%ld");
    ASSERT_EQ_FMT(1275000L, (long)firc_stratcheck_find_deadline_ms(270), "%ld");
    ASSERT_EQ_FMT(6850000L, (long)firc_stratcheck_find_deadline_ms(2500), "%ld");
    ASSERT_EQ_FMT(10800000L, (long)firc_stratcheck_find_deadline_ms(4080), "%ld");
    ASSERT_EQ_FMT(10800000L, (long)firc_stratcheck_find_deadline_ms(4294967295u), "%ld");
    PASS();
}

TEST another_uplink_ends_a_search_with_its_finds_kept(void)
{
    uint32_t uplink = 0x50000, id = 0;
    g_fx.o.uplink = uplink_now;
    g_fx.o.ud = &uplink;
    say(FIND_ONE HOLD);
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, twenty_ended));
    ASSERT_FALSE(run_until(1200, ended));
    uplink = 0x60000;
    ASSERT(run_until(1000, ended));
    ASSERT(keeps_all(FIRC_SC_UPLINK_CHANGED));
    ASSERT(view()->find);
    ASSERT_STR_EQ(FIND_MD5, finds()->v[0].text);
    ASSERT(run_until(1000, first_gone));
    PASS();
}

TEST a_search_no_resolver_answers_for_ends_no_dns(void)
{
    say(HOLD);
    g_fx.d[0].status = g_fx.d[1].status = 500;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT_EQ(FIRC_SC_END_NONE, view()->end);
    ASSERT_EQ(FIRC_SC_SITE_NO_DNS, view()->site[0].base[0].state);
    ASSERT(never_started());
    PASS();
}

TEST a_search_gets_the_deadline_of_its_set_once_it_is_counted(void)
{
    say("echo 'progress 0 0'\nsleep 0.5\necho 'progress 0 200'\n" HOLD);
    g_longest_once = 0;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, first_child));
    ASSERT_EQ_FMT(600000L, (long)g_longest_once, "%ld");
    ASSERT(run_until(5000, has_total));
    ASSERT_EQ_FMT(1100000L, (long)g_longest_once, "%ld");
    PASS();
}

TEST the_first_deadline_of_a_search_goes_once_the_set_is_counted(void)
{
    say(COUNTED HOLD);
    firc_stratcheck_set_deadlines_for_test(g_fx.c, 1500, 3500);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_FULL));
    ASSERT(run_until(1400, counted));
    int64_t t0 = now_ms();
    ASSERT_FALSE(run_until(2500, ended));
    ASSERT(run_until(5000, ended));
    ASSERT_EQ(FIRC_SC_TIMEOUT, view()->state);
    ASSERT(now_ms() - t0 >= 3300);
    PASS();
}

TEST no_time_is_left_past_the_deadline_of_a_search(void)
{
    say(COUNTED HOLD);
    firc_stratcheck_set_deadlines_for_test(g_fx.c, 700, 700);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_FULL));
    ASSERT(run_until(5000, counted));
    nap_ms(2800);
    ASSERT_EQ(FIRC_SC_RUNNING, view()->state);
    ASSERT_EQ_FMT(0u, view()->left_s, "%u");
    PASS();
}

TEST time_left_of_a_search_ends_at_its_deadline(void)
{
    static const struct {
        unsigned total, left;
    } t[] = {{2446, 6115}, {10000, 10800}};
    for (int i = 0; i < 2; i++) {
        char script[128];
        snprintf(script, sizeof script, "echo 'progress 0 %u'\n" HOLD, t[i].total);
        say(script);
        uint32_t id = 0;
        ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_FULL));
        ASSERT(run_until(5000, has_total));
        ASSERT_IN_RANGE(t[i].left, view()->left_s, 1);
        firc_stratcheck_stop(g_fx.c, id);
    }
    PASS();
}

static bool one_played(void)
{
    return view()->done == 1;
}

TEST a_slow_first_strategy_does_not_stretch_the_time_left(void)
{
    say("echo 'progress 0 100'\nsleep 0.5\necho 'progress 1 5'\n" HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT(run_until(5000, one_played));
    ASSERT_FALSE(run_until(4000, ended));
    ASSERT_EQ_FMT(10u, view()->left_s, "%u");
    PASS();
}

TEST time_left_of_a_search_follows_the_pace(void)
{
    say("echo 'progress 0 0'\nsleep 0.3\necho 'progress 0 200'\nsleep 2\necho 'progress 20 180'\n" HOLD);
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, find(&id, "a.test", FIRC_SC_QUICK));
    ASSERT_EQ(0u, view()->left_s);
    ASSERT(run_until(5000, counted));
    ASSERT_EQ_FMT(500u, view()->left_s, "%u");
    ASSERT(run_until(5000, twenty_ended));
    unsigned left = view()->left_s;
    ASSERT(left >= 16 && left <= 24);
    PASS();
}

static pid_t tunvless_of(pid_t parent)
{
    char cmd[128], buf[32] = "";
    snprintf(cmd, sizeof cmd, "ps -o pid=,comm= --ppid %d | awk '$2 == \"tunvless\" { print $1 }'", (int)parent);
    FILE *p = popen(cmd, "re");
    if (p == NULL) {
        return 0;
    }
    if (fgets(buf, sizeof buf, p) == NULL) {
        buf[0] = 0;
    }
    pclose(p);
    return (pid_t)atoi(buf);
}

static bool sh(const char *cmd)
{
    return system(cmd) == 0;
}

static bool real_net_up(void)
{
    char cmd[1024];
    teardown(NULL);
    if (unshare(CLONE_NEWNET | CLONE_NEWNS) != 0 ||
        !sh("mount --make-rprivate / && mount -t tmpfs none /run && ip link set lo up && ip netns add peer && "
            "ip link add vc type veth peer name vs netns peer && ip addr add 10.76.0.1/24 dev vc && ip link set vc up && "
            "ip netns exec peer sh -c 'ip addr add 10.76.0.2/24 dev vs; ip addr add " PUBLIC "/32 dev vs; "
            "ip addr add 104.21.32.40/32 dev vs; ip link set vs up; ip link set lo up' && "
            "ip route add default via 10.76.0.2 && "
            "iptables -A OUTPUT -p tcp --dport 443 -m mark ! --mark 0x70000 -j DROP")) {
        abort();
    }
    setup(NULL);
    snprintf(cmd, sizeof cmd,
             "cd %s && openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=x "
             ">/dev/null 2>&1",
             g_fx.dir);
    if (!sh(cmd)) {
        return false;
    }
    snprintf(cmd, sizeof cmd,
             "DSY_NAMES=rutracker.org=sni-dpi,quiet.test=silent-all ip netns exec peer python3 -I " PEER
             " 0.0.0.0 443 %s/c.pem %s/k.pem srv vs 10.76.0.1 >%s/peer.out 2>&1 & "
             "for i in $(seq 100); do grep -q READY %s/peer.out && exit 0; sleep 0.1; done; exit 1",
             g_fx.dir, g_fx.dir, g_fx.dir, g_fx.dir);
    return sh(cmd);
}

static void real_net_down(void)
{
    (void)sh("ip netns pids peer | xargs -r kill; ip netns del peer");
}

static const char *cannot_run_real(void)
{
    if (geteuid() != 0) {
        return "needs root, as in unshare -Urmn";
    }
    if (access(REAL, X_OK) != 0) {
        return "build ../tunvless first: out/tunvless";
    }
    return NULL;
}

TEST real_tunvless_opens_one_and_fails_one(void)
{
    const char *why = cannot_run_real();
    if (why != NULL) {
        SKIPm(why);
    }
    ASSERT(real_net_up());
    char cmd[256];
    snprintf(cmd, sizeof cmd, "iptables -A OUTPUT -p tcp --dport %u -m mark ! --mark 0x70000 -j DROP", g_fx.d[0].port);
    ASSERT(sh(cmd));
    g_fx.o.binary = REAL;
    g_fx.o.files = g_fx.dir;
    g_fx.o.mark = 0x70000;
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, start(&id, "rutracker.org", NULL));
    bool over = run_until(30000, ended);
    real_net_down();
    ASSERT(over);
    ASSERT_EQ(0, atomic_load(&g_fx.d[1].asked));
    ASSERT_EQ(FIRC_SC_DONE, view()->state);
    ASSERT(cell_is(&view()->site[0].base[0], FIRC_SC_SITE_CLOSED, 0, 3));
    ASSERT(cell_is(&view()->row[0].cell[0], FIRC_SC_CELL_END, 3, 3));
    ASSERT(cell_is(&view()->row[1].cell[0], FIRC_SC_CELL_END, 0, 1));
    ASSERT_EQ(7u, view()->done);
    ASSERT_EQ(7u, view()->total);
    PASS();
}

TEST real_tunvless_ends_when_its_parent_is_killed(void)
{
    const char *why = cannot_run_real();
    if (why != NULL) {
        SKIPm(why);
    }
    ASSERT(real_net_up());
    pid_t parent = fork();
    if (parent == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        firc_loop_t *loop = NULL;
        firc_doh_t *doh = NULL;
        if (firc_loop_create(&loop) != FIRC_OK || (doh = firc_doh_new(loop)) == NULL || firc_doh_start(doh) != FIRC_OK) {
            _exit(1);
        }
        g_fx.o.binary = REAL;
        g_fx.o.files = g_fx.dir;
        g_fx.o.mark = 0x70000;
        const char *site = "quiet.test";
        uint32_t id = 0;
        firc_stratcheck_t *c = firc_stratcheck_new(loop, doh);
        (void)firc_stratcheck_start(c, &g_fx.o, &site, 1, two, 2, &id);
        firc_loop_run(loop);
        _exit(0);
    }
    pid_t pid = 0;
    for (int i = 0; i < 100 && pid == 0; i++) {
        nap_ms(50);
        pid = tunvless_of(parent);
    }
    nap_ms(300);
    bool ran = pid > 0 && !gone(pid);
    kill(parent, SIGKILL);
    waitpid(parent, NULL, 0);
    int64_t t0 = now_ms();
    while (!gone(pid) && now_ms() - t0 < 5000) {
        nap_ms(20);
    }
    int64_t took = now_ms() - t0;
    real_net_down();
    ASSERT(ran);
    ASSERT(took < 2500);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_SETUP_CB(setup, NULL);
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(the_transcript_ends_done_with_its_numbers);
    RUN_TEST(each_kind_keeps_its_own_baseline);
    RUN_TEST(a_quic_check_waits_for_no_tls_baseline);
    RUN_TEST(a_check_of_both_kinds_has_time_for_both_baselines);
    RUN_TEST(a_site_without_an_address_has_none_in_both_kinds);
    RUN_TEST(a_site_nothing_was_sent_to_is_unsent);
    RUN_TEST(totals_follow_the_lines);
    RUN_TEST(lines_that_do_not_fit_change_nothing);
    RUN_TEST(time_left_follows_the_pace);
    RUN_TEST(second_start_is_refused_and_disturbs_nothing);
    RUN_TEST(stop_with_an_old_id_stops_nothing);
    RUN_TEST(stop_keeps_the_rows_and_reaps_the_child);
    RUN_TEST(a_child_that_ignores_the_stop_is_killed);
    RUN_TEST(a_new_check_does_not_run_beside_the_old_child);
    RUN_TEST(a_new_check_lets_the_old_child_end_by_itself);
    RUN_TEST(a_check_stopped_while_the_old_child_ends_starts_none);
    RUN_TEST(stop_while_asking_for_addresses_starts_no_child);
    RUN_TEST(no_address_site_is_not_sent);
    RUN_TEST(a_check_without_any_address_is_done_without_a_child);
    RUN_TEST(an_address_no_site_has_is_no_address);
    RUN_TEST(the_first_public_address_is_taken);
    RUN_TEST(second_resolver_is_asked_after_the_first_fails);
    RUN_TEST(a_name_that_does_not_exist_is_not_asked_twice);
    RUN_TEST(both_resolvers_failing_is_no_dns);
    RUN_TEST(each_check_without_dns_warns_once_with_the_reason);
    RUN_TEST(a_missing_name_from_the_second_resolver_is_no_address);
    RUN_TEST(second_resolver_is_asked_after_a_table_rebuild);
    RUN_TEST(a_full_url_table_counts_as_failed_resolvers);
    RUN_TEST(child_death_is_failed_with_the_rows_kept);
    RUN_TEST(a_missing_binary_is_failed);
    RUN_TEST(deadline_is_timeout_with_the_rows_kept);
    RUN_TEST(the_deadline_grows_with_the_attempts_up_to_half_an_hour);
    RUN_TEST(another_uplink_ends_the_check_with_the_rows_kept);
    RUN_TEST(another_uplink_while_asking_starts_no_child);
    RUN_TEST(another_uplink_while_the_old_child_ends_starts_none);
    RUN_TEST(another_uplink_leaves_a_finished_check_alone);
    RUN_TEST(a_check_gets_the_deadline_of_its_sites_and_strategies);
    RUN_TEST(a_second_check_takes_nothing_from_the_first);
    RUN_TEST(every_child_that_ignores_the_stop_is_killed);
    RUN_TEST(ids_after_a_restart_are_far_from_the_old_ones);
    RUN_TEST(a_playing_check_holds_no_texts);
    RUN_TEST(strategies_go_to_stdin_not_to_the_command_line);
    RUN_TEST(a_built_in_strategy_goes_by_its_id);
    RUN_TEST(partial_lines_are_joined);
    RUN_TEST(the_child_gets_only_fds_0_to_2);
    RUN_TEST(shutdown_kills_the_child);
    RUN_TEST(shutdown_lets_the_child_end_by_itself);
    RUN_TEST(a_site_is_a_name_of_two_labels_or_more);
    RUN_TEST(a_search_sends_the_site_and_the_set);
    RUN_TEST(a_quic_search_reads_qsite_lines);
    RUN_TEST(the_uplink_is_asked_for_the_tunnel_of_the_run);
    RUN_TEST(a_find_is_kept_with_its_parts);
    RUN_TEST(find_lines_that_do_not_fit_change_nothing);
    RUN_TEST(a_check_takes_no_line_of_a_search);
    RUN_TEST(a_search_ends_with_its_word);
    RUN_TEST(a_search_for_a_site_without_an_address_ends_none);
    RUN_TEST(find_and_check_exclude_each_other);
    RUN_TEST(finds_stay_after_stop);
    RUN_TEST(deadline_keeps_the_finds);
    RUN_TEST(a_death_of_the_child_keeps_the_finds);
    RUN_TEST(a_find_that_comes_twice_is_kept_once);
    RUN_TEST(no_find_comes_after_the_end);
    RUN_TEST(check_after_a_search_keeps_the_finds);
    RUN_TEST(a_new_search_drops_the_old_finds);
    RUN_TEST(finds_over_the_limit_are_dropped_with_one_warning);
    RUN_TEST(finds_are_counted_as_played_before_the_next_count);
    RUN_TEST(finds_never_play_more_than_the_set_or_take_back_the_count);
    RUN_TEST(a_child_that_never_pauses_holds_no_one_up);
    RUN_TEST(long_last_words_of_a_dead_child_are_read_to_the_end);
    RUN_TEST(the_first_deadline_of_a_search_goes_once_the_set_is_counted);
    RUN_TEST(no_time_is_left_past_the_deadline_of_a_search);
    RUN_TEST(the_deadline_of_a_search_grows_up_to_three_hours);
    RUN_TEST(time_left_of_a_search_follows_the_pace);
    RUN_TEST(a_slow_first_strategy_does_not_stretch_the_time_left);
    RUN_TEST(another_uplink_ends_a_search_with_its_finds_kept);
    RUN_TEST(a_search_no_resolver_answers_for_ends_no_dns);
    RUN_TEST(a_search_gets_the_deadline_of_its_set_once_it_is_counted);
    RUN_TEST(time_left_of_a_search_ends_at_its_deadline);
    RUN_TEST(real_tunvless_opens_one_and_fails_one);
    RUN_TEST(real_tunvless_ends_when_its_parent_is_killed);
    GREATEST_MAIN_END();
}
