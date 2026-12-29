#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier): pipe2() */
#include "greatest.h"
#include "tmpdirs.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "firc/events.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/paths.h"
#include "firc/tunaddr.h"
#include "firc/tunsup.h"

#define FAKE "tests/unit/fixtures/fake_tunvless.sh"
#define BIG_N 300
#define BIG_LEN 3000

static char g_dir[64];
static char g_argv[128];
static char g_stdin[128];
static char g_starts[128];
static char g_log[128];
static char g_fds[128];
static char g_path[1024];

typedef struct rec {
    firc_tunsup_t *s;
    firc_loop_t *loop;
    int backoffs[64];
    int n_backoffs;
    int want_backoffs;
    int want_starts;
    char starting[8][16];
    int n_starting;
    int ticks;
    int64_t stop_elapsed_ms;
    const firc_tunnels_t *next;
    const uint32_t *next_marks;
    firc_err_t apply_rc;
    char snap_starts[1024];
    firc_tun_state_t snap[4];
    size_t n_snap;
    const firc_tunnels_t *off;
    firc_tun_status_t seen[2];
    int n_off;
    int n_ev;
    uint64_t seq_before;
    uint64_t started_after;
    const firc_tunnels_t *next2;
    int down_pos[16];
    int n_down;
    int bw_pos[8];
    int n_bw;
    int n_bw_state;
    int check_pos[8];
    bool check_ok[8];
    int check_hs[8];
    int check_ttfb[8];
    char check_why[8][160];
    int n_check;
    int act_pos[8];
    size_t n_act;
    firc_err_t cmd_rc;
    firc_err_t cmd_rc2;
    bool in_turn;
    int map_count[8];
    int map_expect[8];
    bool map_drift[8];
    int n_map;
    char up_hist[16][64];
    int n_up_hist;
    const char *up_on;
    int n_ready;
    int n_nn;
    int n_nup;
    uint64_t seq_seen[2];
    int64_t at[2][8];
    int n_at[2];
    int want_k;
    int want_at;
    bool (*cond)(const struct rec *r);
} rec_t;

static rec_t *g_open;
static int g_log_fd = -1;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void env_setup(const char *mode)
{
    snprintf(g_dir, sizeof g_dir, "/tmp/firc_tunsup_XXXXXX");
    if (tmpdirs_make(g_dir) == NULL) {
        abort();
    }
    snprintf(g_argv, sizeof g_argv, "%s/argv", g_dir);
    snprintf(g_stdin, sizeof g_stdin, "%s/stdin", g_dir);
    snprintf(g_starts, sizeof g_starts, "%s/starts", g_dir);
    snprintf(g_log, sizeof g_log, "%s/log", g_dir);
    snprintf(g_fds, sizeof g_fds, "%s/fds", g_dir);
    setenv("FAKE_FDS_OUT", g_fds, 1);
    unsetenv("FAKE_STUBBORN_DEV");
    unsetenv("FAKE_RESET");
    setenv("FAKE_ARGV_OUT", g_argv, 1);
    setenv("FAKE_STDIN_OUT", g_stdin, 1);
    setenv("FAKE_STARTS_OUT", g_starts, 1);
    setenv("FAKE_MODE", mode, 1);
    unsetenv("FAKE_SLEEP");
    unsetenv("FAKE_REFUSE");
    unsetenv("FAKE_ACK_NEXT");
    unsetenv("FAKE_REFUSE_SILENT_LINE");
    unsetenv("FAKE_ACK_LINES");
    unsetenv("FAKE_REFUSE_AT");
    unsetenv("FAKE_NOACK");
    unsetenv("FAKE_EVENTS");
    unsetenv("FAKE_AFTER");
    unsetenv("FAKE_MAPCOUNT");
    unsetenv("FAKE_MISS");
    unsetenv("FAKE_CLOSED");
    unsetenv("FAKE_TCPPORT");
    unsetenv("FAKE_STDIN_DIR");
    unsetenv("FAKE_STDIN_APPEND");
    for (int i = 1; i <= 8; i++) {
        char name[16];
        snprintf(name, sizeof name, "FAKE_RUN_%d", i);
        unsetenv(name);
        snprintf(name, sizeof name, "FAKE_ASK_%d", i);
        unsetenv(name);
    }
}

static void env_teardown(void)
{
    if (g_dir[0] == 0) {
        return;
    }
    g_dir[0] = 0;
}

static bool journal_has(firc_log_level_t level, const char *source, const char *text)
{
    static firc_event_t ev[256];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 256, &next, &dropped);
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == level && strcmp(ev[i].u.log.source, source) == 0 &&
            strcmp(ev[i].u.log.text, text) == 0) {
            return true;
        }
    }
    return false;
}

static size_t read_file(const char *path, char *buf, size_t cap)
{
    buf[0] = 0;
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return 0;
    }
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = 0;
    fclose(f);
    return n;
}

static int count_starts(const char *text, const char *device)
{
    int n = 0;
    size_t dl = strlen(device);
    for (const char *p = text; *p != 0;) {
        if (strncmp(p, device, dl) == 0 && p[dl] == ' ') {
            n++;
        }
        const char *nl = strchr(p, '\n');
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
    return n;
}

static pid_t nth_pid(const char *text, const char *device, int nth)
{
    size_t dl = strlen(device);
    int seen = 0;
    for (const char *p = text; *p != 0;) {
        if (strncmp(p, device, dl) == 0 && p[dl] == ' ') {
            if (seen == nth) {
                return (pid_t)atoi(p + dl + 1);
            }
            seen++;
        }
        const char *nl = strchr(p, '\n');
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
    return -1;
}

static int signal_child(pid_t pid, int sig)
{
    if (pid <= 0) {
        errno = ESRCH;
        return -1;
    }
    return kill(pid, sig);
}

static bool gone(pid_t pid)
{
    return pid > 0 && signal_child(pid, 0) == -1 && errno == ESRCH;
}

static bool no_children(void)
{
    errno = 0;
    return waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD;
}

static firc_tun_src_t g_src[8192];
static size_t g_src_used;

static void tun_init(firc_tunnel_t *t, const char *id, int n, char **links, size_t n_links)
{
    if (g_src_used + n_links > sizeof g_src / sizeof *g_src) {
        g_src_used = 0;
    }
    firc_tun_src_t *src = &g_src[g_src_used];
    g_src_used += n_links;
    for (size_t i = 0; i < n_links; i++) {
        memset(&src[i], 0, sizeof src[i]);
        src[i].kind = FIRC_TUN_SRC_LINK;
        src[i].link = links[i];
    }
    memset(t, 0, sizeof *t);
    snprintf(t->id, sizeof t->id, "%s", id);
    snprintf(t->device, sizeof t->device, "tunvless%d", n);
    t->enable = true;
    t->uplink = FIRC_UPLINK_AUTO;
    t->src = src;
    t->n_src = n_links;
    t->active = 1;
    snprintf(t->by, sizeof t->by, "latency");
    t->interval_s = 30;
    t->silence_s = 10;
    t->timeout_s = 5;
}

static void on_event(const firc_tun_state_t *st, const firc_tev_t *ev, void *ud)
{
    rec_t *r = ud;
    if (st->status == FIRC_TUN_ST_UP && r->n_up_hist < 16) {
        char *h = r->up_hist[r->n_up_hist++];
        h[0] = 0;
        for (size_t i = 0; i < st->n_active && i < 8; i++) {
            snprintf(h + strlen(h), 64 - strlen(h), "%s%s", i > 0 ? "," : "", st->active[i]);
        }
    }
    if (ev != NULL) {
        r->n_ev++;
        r->n_ready += ev->kind == FIRC_TEV_READY ? 1 : 0;
        r->n_nn += ev->kind == FIRC_TEV_NO_NODE ? 1 : 0;
        r->n_nup += ev->kind == FIRC_TEV_NODE_UP ? 1 : 0;
        if (ev->kind == FIRC_TEV_NODE_DOWN && r->n_down < 16) {
            r->down_pos[r->n_down++] = ev->pos;
        }
        r->n_bw_state += ev->kind == FIRC_TEV_BW ? 1 : 0;
        if (ev->kind == FIRC_TEV_BW_NODE && r->n_bw < 8) {
            r->bw_pos[r->n_bw++] = ev->pos;
        }
        if (ev->kind == FIRC_TEV_CHECK && r->n_check < 8) {
            r->check_pos[r->n_check] = ev->pos;
            r->check_ok[r->n_check] = ev->check_ok;
            r->check_hs[r->n_check] = ev->hs_ms;
            r->check_ttfb[r->n_check] = ev->ttfb_ms;
            snprintf(r->check_why[r->n_check], sizeof r->check_why[0], "%s", ev->why);
            r->n_check++;
        }
        if (ev->kind == FIRC_TEV_MAP && r->n_map < 8) {
            r->map_count[r->n_map] = ev->count;
            r->map_expect[r->n_map] = ev->expect;
            r->map_drift[r->n_map] = ev->drift;
            r->n_map++;
        }
        if (ev->kind == FIRC_TEV_ACTIVE) {
            r->n_act = ev->n_active;
            for (size_t i = 0; i < ev->n_active && i < 8; i++) {
                r->act_pos[i] = ev->active_pos[i];
            }
        }
        return;
    }
    if (st->status == FIRC_TUN_ST_OFF) {
        r->n_off++;
    }
    if (st->status == FIRC_TUN_ST_BACKOFF && r->n_backoffs < 64) {
        r->backoffs[r->n_backoffs++] = st->backoff_s;
        if (st->backoff_s == 6 && getenv("FAKE_RESET") != NULL) {
            setenv("FAKE_MODE", "late", 1);
            setenv("FAKE_SLEEP", "1", 1);
        }
    }
    if (st->status == FIRC_TUN_ST_STARTING && r->n_starting < 8) {
        snprintf(r->starting[r->n_starting++], 16, "%s", st->device);
    }
}

static void stop_cb(firc_loop_t *loop, void *ud)
{
    (void)ud;
    firc_loop_stop(loop);
}

static void tick_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    ((rec_t *)ud)->ticks++;
}

static void apply_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->seq_before = firc_tunsup_start_seq(r->s);
    r->apply_rc = firc_tunsup_apply(r->s, r->next, r->next_marks, NULL);
}

static void apply2_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->apply_rc = firc_tunsup_apply(r->s, r->next2, NULL, NULL);
    r->started_after = firc_tunsup_started(r->s, "a");
}

static void snap_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    read_file(g_starts, r->snap_starts, sizeof r->snap_starts);
    r->n_snap = firc_tunsup_states(r->s, r->snap, 4);
}

static void stop_sup_cb(firc_loop_t *loop, void *ud)
{
    rec_t *r = ud;
    int64_t t0 = now_ms();
    firc_tunsup_stop(r->s, 1000);
    r->stop_elapsed_ms = now_ms() - t0;
    firc_loop_stop(loop);
}

static void rec_open(rec_t *r)
{
    memset(r, 0, sizeof *r);
    if (firc_loop_create(&r->loop) != FIRC_OK) {
        abort();
    }
    r->s = firc_tunsup_new(r->loop, FAKE, on_event, r);
    g_open = r;
}

static void run_ms(rec_t *r, uint64_t ms)
{
    int id = 0;
    firc_loop_add_timer(r->loop, ms, 0, stop_cb, NULL, &id);
    firc_loop_run(r->loop);
    firc_loop_del_timer(r->loop, id);
}

static void enough_backoffs_cb(firc_loop_t *loop, void *ud)
{
    if (((rec_t *)ud)->n_backoffs >= ((rec_t *)ud)->want_backoffs) {
        firc_loop_stop(loop);
    }
}

static void run_until_backoffs(rec_t *r, int n, uint64_t deadline_ms)
{
    r->want_backoffs = n;
    int id = 0;
    firc_loop_add_timer(r->loop, 10, 10, enough_backoffs_cb, r, &id);
    run_ms(r, deadline_ms);
    firc_loop_del_timer(r->loop, id);
}

static void enough_starts_cb(firc_loop_t *loop, void *ud)
{
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    if (count_starts(buf, "tunvless0") >= ((rec_t *)ud)->want_starts) {
        firc_loop_stop(loop);
    }
}

static void run_until_starts(rec_t *r, int n, uint64_t deadline_ms)
{
    r->want_starts = n;
    int id = 0;
    firc_loop_add_timer(r->loop, 10, 10, enough_starts_cb, r, &id);
    run_ms(r, deadline_ms);
    firc_loop_del_timer(r->loop, id);
}

static void rec_close(rec_t *r)
{
    if (r->s != NULL) {
        firc_tunsup_stop(r->s, 1000);
        firc_tunsup_free(r->s);
        r->s = NULL;
    }
    if (r->loop != NULL) {
        firc_loop_destroy(r->loop);
        r->loop = NULL;
    }
    if (g_open == r) {
        g_open = NULL;
    }
}

static void teardown(void *ud)
{
    (void)ud;
    alarm(0);
    firc_tun_addr_set_ifaddrs_for_test(NULL, 0);
    if (g_open != NULL) {
        char buf[2048];
        size_t n = read_file(g_starts, buf, sizeof buf);
        fprintf(stderr, "starts, %zu bytes:\n%s\n", n, buf);
        rec_close(g_open);
    }
    if (g_log_fd >= 0) {
        firc_log_set_fd(STDOUT_FILENO);
        close(g_log_fd);
        g_log_fd = -1;
    }
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    unsetenv("FIRC_STRATEGIES_DIR");
    unsetenv("FIRC_STRATEGY_FILES_DIR");
    env_teardown();
    tmpdirs_sweep();
}

static void log_to_file(void)
{
    g_log_fd = open(g_log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    firc_log_set_fd(g_log_fd);
}

static void log_done(void)
{
    firc_log_set_fd(STDOUT_FILENO);
    close(g_log_fd);
    g_log_fd = -1;
}

static int count_of(const char *hay, const char *needle)
{
    int n = 0;
    for (const char *p = strstr(hay, needle); p != NULL; p = strstr(p + 1, needle)) {
        n++;
    }
    return n;
}

static firc_tun_state_t state_of(const firc_tunsup_t *s, const char *id)
{
    firc_tun_state_t st[8];
    firc_tun_state_t none;
    memset(&none, 0, sizeof none);
    none.status = (firc_tun_status_t)-1;
    size_t n = firc_tunsup_states(s, st, 8);
    for (size_t i = 0; i < n && i < 8; i++) {
        if (strcmp(st[i].id, id) == 0) {
            return st[i];
        }
    }
    return none;
}

static char **big_links(void)
{
    char **l = calloc(BIG_N, sizeof *l);
    for (int i = 0; i < BIG_N; i++) {
        l[i] = malloc(BIG_LEN + 1);
        memcpy(l[i], "vless://", 8);
        memset(l[i] + 8, 'a' + i % 26, BIG_LEN - 8);
        l[i][BIG_LEN] = 0;
    }
    return l;
}

static void free_links(char **l)
{
    for (int i = 0; i < BIG_N; i++) {
        free(l[i]);
    }
    free(l);
}

TEST ok_child_up_links_on_stdin(void)
{
    /* catches: links not delivered on stdin, or the list not ended by an empty line */
    env_setup("ok");
    char *links[] = {"vless://u1@h1:443?type=tcp#one", "vless://u2@h2:443?type=tcp#two"};
    firc_tunnel_t t;
    tun_init(&t, "a", 3, links, 2);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT(r.s != NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 1000);
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("tunvless3", st.device);
    ASSERT_EQ(1, st.n_active);
    ASSERT_STR_EQ("A", st.active[0]);
    ASSERT(st.uplink_ok);
    char buf[256];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("vless://u1@h1:443?type=tcp#one\nvless://u2@h2:443?type=tcp#two\n\n", buf);
    ASSERT_EQ(0, r.n_off);
    firc_tunsup_stop(r.s, 1000);
    ASSERT_EQ(1, r.n_off);
    ASSERT_EQ(FIRC_TUN_ST_OFF, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: --failback sent when off, or missing when on */
TEST argv_failback_only_when_on(void)
{
    env_setup("ok");
    char *lk[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t ft;
    tun_init(&ft, "a", 3, lk, 1);
    ft.failback = true;
    firc_tunnels_t fset = {.t = &ft, .n = 1};
    uint32_t fm[] = {0x1a};
    static rec_t fr;
    rec_open(&fr);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(fr.s, &fset, fm, NULL));
    run_ms(&fr, 700);
    char fb[512];
    read_file(g_argv, fb, sizeof fb);
    ASSERT_STR_EQ("--control\n-d\ntunvless3\n-a\n203.0.113.4/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n--failback\n-t\n5\n-m\n0x1a\n",
                  fb);
    rec_close(&fr);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST argv_full_and_no_link(void)
{
    /* catches: a wrong flag, address or mark format, --fp missing, or a link on the command line */
    env_setup("ok");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 3, links, 1);
    t.active = 2;
    t.interval_s = 45;
    t.silence_s = 12;
    t.timeout_s = 7;
    t.insecure = true;
    snprintf(t.ca, sizeof t.ca, "/opt/etc/ca.pem");
    snprintf(t.fingerprint, sizeof t.fingerprint, "firefox");
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0x1a};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless3\n-a\n203.0.113.4/32\n-A\n2\n--by\nlatency\n--interval\n45\n"
                  "--silence\n12\n-t\n7\n-m\n0x1a\n--insecure\n--ca\n/opt/etc/ca.pem\n--fp\nfirefox\n",
                  buf);
    ASSERT(strstr(buf, "vless://") == NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST argv_with_every_option_set(void)
{
    env_setup("ok");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 3, links, 1);
    t.active = 2;
    t.insecure = true;
    t.kernel_tcp = true;
    snprintf(t.ca, sizeof t.ca, "/opt/etc/ca.pem");
    snprintf(t.fingerprint, sizeof t.fingerprint, "chrome");
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0x1a};
    static rec_t r;
    rec_open(&r);
    const firc_ip_t pool = {{198, 18, 0, 0}, 4};
    firc_tunsup_set_tcp_pool(r.s, &pool, 15);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless3\n-a\n203.0.113.4/32\n-A\n2\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n-t\n5\n-m\n0x1a\n--insecure\n--ca\n/opt/etc/ca.pem\n--fp\nchrome\n"
                  "--tcp-port\n3603\n--tcp-pool\n198.18.0.0/15\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST argv_minimal_without_options(void)
{
    /* catches: -m, --insecure, --ca or --fp passed when not set */
    env_setup("ok");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n-t\n5\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

typedef struct {
    rec_t *r;
    const char *url;
    const firc_tunnels_t *next;
} url_at_t;

static void url_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    url_at_t *u = ud;
    if (u->next != NULL) {
        u->r->apply_rc = firc_tunsup_apply(u->r->s, u->next, NULL, NULL);
    }
    firc_tunsup_set_check_url(u->r->s, u->url);
}

TEST a_nodes_tunnel_is_spawned_with_the_check_url(void)
{
    env_setup("ok");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_check_url(r.s, "http://check.test/gen_204");
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n-t\n5\n--check-url\nhttp://check.test/gen_204\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_tunnel_is_spawned_without_the_check_url_and_the_ipv6_pool(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_check_url(r.s, "http://check.test/gen_204");
    firc_tunsup_set_tcp_pool(r.s, &(const firc_ip_t){{198, 18, 0, 0}, 4}, 15);
    firc_tunsup_set_tcp_pool(r.s, &(const firc_ip_t){{0xfd, 0x37, 0x9a, 0x5c, 0xbe, 0x10}, 16}, 48);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n"
                  "--tcp-port\n3604\n--tcp-pool\n198.18.0.0/15\n--desync\n--desync-mem\n" FIRC_TUNNELS_CACHE_DIR "/d.desync\n"
                  "--desync-strategies\n" FIRC_STRATEGIES_DIR "\n--desync-blobs\n" FIRC_STRATEGY_FILES_DIR "\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_new_check_url_restarts_each_nodes_child_once(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t[2];
    tun_init(&t[0], "a", 0, links, 1);
    tun_init(&t[1], "d", 1, NULL, 0);
    t[1].desync = true;
    firc_tunnels_t set = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_check_url(r.s, "http://one.test/gen_204");
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    url_at_t u1 = {&r, "http://two.test/gen_204", NULL};
    url_at_t u2 = {&r, "http://two.test/gen_204", NULL};
    firc_loop_add_timer(r.loop, 500, 0, url_cb, &u1, NULL);
    firc_loop_add_timer(r.loop, 1200, 0, url_cb, &u2, NULL);
    firc_loop_add_timer(r.loop, 1900, 0, snap_cb, &r, NULL);
    run_ms(&r, 2000);
    ASSERT_EQ(2, count_starts(r.snap_starts, "tunvless0"));
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless1"));
    ASSERT(gone(nth_pid(r.snap_starts, "tunvless0", 0)));
    ASSERT_EQ(0, signal_child(nth_pid(r.snap_starts, "tunvless0", 1), 0));
    ASSERT_EQ(0, signal_child(nth_pid(r.snap_starts, "tunvless1", 0), 0));
    ASSERT(journal_has(FIRC_LOG_INFO, "tunvless0", "the check URL changed, restarting"));
    ASSERT_FALSE(journal_has(FIRC_LOG_INFO, "tunvless1", "the check URL changed, restarting"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_new_check_url_reaches_the_restarted_child(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    url_at_t u = {&r, "https://new.test/", NULL};
    firc_loop_add_timer(r.loop, 500, 0, url_cb, &u, NULL);
    firc_loop_add_timer(r.loop, 1300, 0, snap_cb, &r, NULL);
    run_ms(&r, 1400);
    ASSERT_EQ(2, count_starts(r.snap_starts, "tunvless0"));
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "--check-url\nhttps://new.test/\n") != NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_disabled_or_backing_off_tunnel_is_not_spawned_by_a_new_check_url(void)
{
    env_setup("crash");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t[2];
    tun_init(&t[0], "a", 0, links, 1);
    tun_init(&t[1], "b", 1, links, 1);
    t[1].enable = false;
    firc_tunnels_t set = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_backoffs(&r, 1, 2000);
    ASSERT_EQ(1, r.n_backoffs);
    url_at_t u = {&r, "http://two.test/gen_204", NULL};
    firc_loop_add_timer(r.loop, 10, 0, url_cb, &u, NULL);
    firc_loop_add_timer(r.loop, 600, 0, snap_cb, &r, NULL);
    run_ms(&r, 700);
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless0"));
    ASSERT_EQ(0, count_starts(r.snap_starts, "tunvless1"));
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, state_of(r.s, "a").status);
    ASSERT_EQ(FIRC_TUN_ST_OFF, state_of(r.s, "b").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_terminating_child_respawns_once_with_the_new_check_url(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 0, links, 1);
    tun_init(&t2, "a", 0, links, 1);
    t2.active = 2;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    url_at_t u = {&r, "http://two.test/gen_204", &set2};
    firc_loop_add_timer(r.loop, 500, 0, url_cb, &u, NULL);
    firc_loop_add_timer(r.loop, 1500, 0, snap_cb, &r, NULL);
    run_ms(&r, 1600);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(2, count_starts(r.snap_starts, "tunvless0"));
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "-A\n2\n") != NULL);
    ASSERT(strstr(buf, "--check-url\nhttp://two.test/gen_204\n") != NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_tunnel_is_spawned_with_its_memory_file(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n"
                  "--tcp-port\n3604\n--desync\n--desync-mem\n" FIRC_TUNNELS_CACHE_DIR "/d.desync\n"
                  "--desync-strategies\n" FIRC_STRATEGIES_DIR "\n--desync-blobs\n" FIRC_STRATEGY_FILES_DIR "\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST child_gets_the_files_directory(void)
{
    env_setup("desync");
    setenv("FIRC_STRATEGY_FILES_DIR", "/tmp/own-blobs", 1);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "\n--desync-blobs\n/tmp/own-blobs\n") != NULL);
    rec_close(&r);
    unsetenv("FIRC_STRATEGY_FILES_DIR");
    env_teardown();
    PASS();
}

TEST a_desync_tunnel_takes_no_node_settings(void)
{
    env_setup("desync");
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    t.active = 3;
    snprintf(t.by, sizeof t.by, "site");
    t.interval_s = 90;
    t.silence_s = 40;
    t.failback = true;
    t.timeout_s = 9;
    t.insecure = true;
    snprintf(t.ca, sizeof t.ca, "/tmp/ca.pem");
    snprintf(t.fingerprint, sizeof t.fingerprint, "firefox");
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[1024];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless4"));
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "-A\n") == NULL && strstr(buf, "--by") == NULL && strstr(buf, "--interval") == NULL &&
           strstr(buf, "--silence") == NULL && strstr(buf, "--failback") == NULL && strstr(buf, "\n-t\n") == NULL &&
           strstr(buf, "--insecure") == NULL && strstr(buf, "--ca") == NULL && strstr(buf, "--fp") == NULL);
    t.uplink = FIRC_UPLINK_IFACE;
    snprintf(t.uplink_ref, sizeof t.uplink_ref, "lo");
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless4"));
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "--ca") == NULL && strstr(buf, "--fp") == NULL && strstr(buf, "--insecure") == NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_tunnel_with_a_mark_carries_it(void)
{
    env_setup("desync");
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0x1a};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "-a\n203.0.113.5/32\n-m\n0x1a\n--tcp-port\n3604\n--desync\n") != NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_tunnel_with_no_mark_has_no_m_option(void)
{
    env_setup("desync");
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "\n-m\n") == NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_memory_path_too_long_is_not_spawned(void)
{
    env_setup("desync");
    static char longdir[5000];
    memset(longdir, 'a', sizeof longdir - 1);
    longdir[0] = '/';
    longdir[sizeof longdir - 1] = 0;
    setenv("FIRC_TUNNELS_CACHE_DIR", longdir, 1);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "d").status);
    ASSERT_EQ(-1, access(g_starts, F_OK));
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_nodes_tunnel_argv_has_no_desync_option(void)
{
    env_setup("ok");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 7, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "desync") == NULL);
    ASSERT(strstr(buf, "--tcp-port") == NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_child_is_up_on_ready_and_stays_up(void)
{
    env_setup("desync");
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 600);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    run_ms(&r, 1500);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_nodes_child_is_not_up_on_ready_alone(void)
{
    env_setup("closeafter");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 7, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 600);
    ASSERT(state_of(r.s, "a").status != FIRC_TUN_ST_UP);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_kernel_tcp_tunnel_is_spawned_with_its_port_and_pool(void)
{
    env_setup("ok");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 7, links, 1);
    t.kernel_tcp = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    const firc_ip_t pool = {{198, 18, 0, 0}, 4};
    const firc_ip_t pool6 = {{0xfd, 0x37, 0x9a, 0x5c, 0xbe, 0x10}, 16};
    firc_tunsup_set_tcp_pool(r.s, &pool6, 48);
    firc_tunsup_set_tcp_pool(r.s, &pool, 15);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless7\n-a\n203.0.113.8/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n-t\n5\n--tcp-port\n3607\n--tcp-pool\n198.18.0.0/15\n"
                  "--tcp-pool6\nfd37:9a5c:be10::/48\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_kernel_tcp_tunnel_without_a_pool_gets_only_its_port(void)
{
    /* catches: a --tcp-pool with an unset pool passed to the child */
    env_setup("ok");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    t.kernel_tcp = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n-t\n5\n--tcp-port\n3600\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST stderr_logged_by_level_without_links(void)
{
    /* catches: child stderr dropped, logged at the wrong level, or a link in the log */
    env_setup("ok");
    log_to_file();
    ASSERT(g_log_fd >= 0);
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    rec_close(&r);
    setenv("FAKE_MODE", "badconf", 1);
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    rec_close(&r);
    log_done();
    char buf[8192];
    read_file(g_log, buf, sizeof buf);
    ASSERT(strstr(buf, "INF tunvless0: up\n") != NULL);
    ASSERT(strstr(buf, "WRN tunvless0: bad option\n") != NULL);
    ASSERT(strstr(buf, "vless://") == NULL);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST crash_restarts_with_growing_backoff(void)
{
    /* catches: no restart after a crash, a backoff that does not double, or the exit journalled as fircd's */
    env_setup("crash");
    firc_event_reset_for_test();
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 4000);
    char buf[256];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, st.status);
    ASSERT_EQ(6, st.backoff_s);
    ASSERT_EQ(1, st.last_exit);
    ASSERT_EQ(2, r.n_backoffs);
    ASSERT_EQ(3, r.backoffs[0]);
    ASSERT_EQ(6, r.backoffs[1]);
    ASSERT(journal_has(FIRC_LOG_WARN, "tunvless0", "exited (1), restart in 3 s"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static int journal_count_from(firc_log_level_t level, const char *source, const char *prefix)
{
    static firc_event_t ev[512];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 512, &next, &dropped);
    int c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == level && strcmp(ev[i].u.log.source, source) == 0 &&
            strncmp(ev[i].u.log.text, prefix, strlen(prefix)) == 0) {
            c++;
        }
    }
    return c;
}

/* Catches: a crash-looping child warned at every restart, so one tunnel fills the warning ring. */
TEST twenty_restarts_leave_one_warning(void)
{
    env_setup("crash");
    firc_event_reset_for_test();
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 1);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    char buf[4096];
    for (int i = 0; i < 100; i++) {
        run_ms(&r, 50);
        read_file(g_starts, buf, sizeof buf);
        if (count_starts(buf, "tunvless0") >= 21) { break; }
    }
    ASSERT(count_starts(buf, "tunvless0") >= 21);
    rec_close(&r);
    ASSERT_EQ(1, journal_count_from(FIRC_LOG_WARN, "tunvless0", "exited (1), restart in "));
    ASSERT(journal_count_from(FIRC_LOG_DEBUG, "tunvless0", "exited (1), restart in ") >= 19);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST backoff_doubles_up_to_sixty(void)
{
    /* catches: a backoff that keeps doubling past 60 s or skips a step */
    env_setup("crash");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 10);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_backoffs(&r, 8, 10000);
    ASSERT(r.n_backoffs >= 8);
    const int want[] = {3, 6, 12, 24, 48, 60, 60, 60};
    for (int i = 0; i < 8; i++) {
        ASSERT_EQ(want[i], r.backoffs[i]);
    }
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST backoff_resets_after_stable_run(void)
{
    /* catches: the backoff not reset after a child that stayed up 60 s */
    env_setup("crash");
    setenv("FAKE_RESET", "1", 1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 10);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_backoffs(&r, 3, 10000);
    unsetenv("FAKE_RESET");
    ASSERT(r.n_backoffs >= 3);
    ASSERT_EQ(3, r.backoffs[0]);
    ASSERT_EQ(6, r.backoffs[1]);
    ASSERT_EQ(3, r.backoffs[2]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST badconf_not_restarted(void)
{
    /* Catches: a tight restart loop on a config error, or the stop it needs the operator for said below ERROR. */
    env_setup("badconf");
    firc_event_reset_for_test();
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 10);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 1000);
    char buf[256];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless0"));
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT_EQ(2, st.last_exit);
    ASSERT(journal_has(FIRC_LOG_ERROR, "tunvless0", "configuration refused, not restarted"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST flood_line_dropped_loop_responsive(void)
{
    /* catches: an oversize line blocking or crashing the supervisor */
    env_setup("flood");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_loop_add_timer(r.loop, 10, 10, tick_cb, &r, NULL);
    run_ms(&r, 1000);
    ASSERT(r.ticks >= 50);
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_EQ(1, st.n_active);
    ASSERT_STR_EQ("B", st.active[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_child_that_never_pauses_leaves_the_loop_free(void)
{
    env_setup("chatty");
    alarm(20);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_loop_add_timer(r.loop, 10, 10, tick_cb, &r, NULL);
    run_ms(&r, 1000);
    alarm(0);
    ASSERT(r.ticks >= 50);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST noread_child_never_blocks_loop(void)
{
    /* catches: a blocking write to a child that does not read its stdin */
    env_setup("noread");
    alarm(20);
    char **links = big_links();
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, BIG_N);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_loop_add_timer(r.loop, 10, 10, tick_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 1000, 0, stop_sup_cb, &r, NULL);
    firc_loop_run(r.loop);
    alarm(0);
    ASSERT(r.ticks >= 50);
    ASSERT(r.stop_elapsed_ms <= 1200);
    ASSERT(no_children());
    rec_close(&r);
    free_links(links);
    env_teardown();
    PASS();
}

TEST closed_stdin_counts_as_failed_start(void)
{
    /* catches: EPIPE on the node list ignored, leaving a child without nodes running */
    env_setup("closein");
    char **links = big_links();
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, BIG_N);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 1000);
    char buf[256];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless0"));
    ASSERT(gone(nth_pid(buf, "tunvless0", 0)));
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, st.status);
    ASSERT_EQ(3, st.backoff_s);
    rec_close(&r);
    free_links(links);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST stop_kills_child_ignoring_term(void)
{
    /* catches: stop never escalating to SIGKILL, or not waiting the grace first */
    env_setup("stubborn");
    alarm(20);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 500);
    int64_t t0 = now_ms();
    firc_tunsup_stop(r.s, 300);
    int64_t el = now_ms() - t0;
    alarm(0);
    ASSERT(el >= 300);
    ASSERT(el <= 550);
    ASSERT(no_children());
    rec_close(&r);
    env_teardown();
    PASS();
}

TEST apply_unchanged_keeps_child(void)
{
    /* catches: every apply restarting every tunnel */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    char *links2[] = {strdup("vless://u@h:443#x")};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 0, links, 1);
    tun_init(&t2, "a", 0, links2, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    r.next = &set2;
    firc_loop_add_timer(r.loop, 500, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 1000, 0, snap_cb, &r, NULL);
    run_ms(&r, 1100);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless0"));
    ASSERT_EQ(1, r.n_snap);
    ASSERT_EQ(FIRC_TUN_ST_UP, r.snap[0].status);
    rec_close(&r);
    free(links2[0]);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST apply_changed_restarts_only_that(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t[2], t2[2];
    tun_init(&t[0], "a", 0, links, 1);
    tun_init(&t[1], "b", 1, links, 1);
    tun_init(&t2[0], "a", 0, links, 1);
    tun_init(&t2[1], "b", 1, links, 1);
    t2[1].active = 2;
    firc_tunnels_t set = {.t = t, .n = 2};
    firc_tunnels_t set2 = {.t = t2, .n = 2};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    r.next = &set2;
    firc_loop_add_timer(r.loop, 500, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 1500, 0, snap_cb, &r, NULL);
    run_ms(&r, 1600);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless0"));
    ASSERT_EQ(2, count_starts(r.snap_starts, "tunvless1"));
    ASSERT(gone(nth_pid(r.snap_starts, "tunvless1", 0)));
    ASSERT_EQ(0, signal_child(nth_pid(r.snap_starts, "tunvless0", 0), 0));
    ASSERT_EQ(0, signal_child(nth_pid(r.snap_starts, "tunvless1", 1), 0));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "b").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST apply_disabled_and_absent_stopped(void)
{
    /* catches: a disabled or removed tunnel left running */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t[2], t2;
    tun_init(&t[0], "a", 0, links, 1);
    tun_init(&t[1], "b", 1, links, 1);
    tun_init(&t2, "a", 0, links, 1);
    t2.enable = false;
    firc_tunnels_t set = {.t = t, .n = 2};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    r.next = &set2;
    firc_loop_add_timer(r.loop, 500, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 1000, 0, snap_cb, &r, NULL);
    run_ms(&r, 1100);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT(gone(nth_pid(r.snap_starts, "tunvless0", 0)));
    ASSERT(gone(nth_pid(r.snap_starts, "tunvless1", 0)));
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless0"));
    ASSERT_EQ(1, r.n_snap);
    ASSERT_STR_EQ("a", r.snap[0].id);
    ASSERT_EQ(FIRC_TUN_ST_OFF, r.snap[0].status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void disable_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->seen[0] = state_of(r->s, "a").status;
    r->apply_rc = firc_tunsup_apply(r->s, r->off, NULL, NULL);
    r->seen[1] = state_of(r->s, "a").status;
}

static void enable_ok_cb(firc_loop_t *loop, void *ud)
{
    setenv("FAKE_MODE", "ok", 1);
    apply_cb(loop, ud);
}

TEST bad_config_waits_for_a_changed_apply(void)
{
    /* catches: a disabled tunnel spawned anyway, or a refused config never retried after a change */
    env_setup("badconf");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, off, on;
    tun_init(&t, "a", 0, links, 1);
    tun_init(&off, "a", 0, links, 1);
    off.enable = false;
    tun_init(&on, "a", 0, links, 1);
    on.active = 2;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set_off = {.t = &off, .n = 1};
    firc_tunnels_t set_on = {.t = &on, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    r.off = &set_off;
    r.next = &set_on;
    firc_loop_add_timer(r.loop, 400, 0, disable_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 700, 0, enable_ok_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 1400, 0, snap_cb, &r, NULL);
    run_ms(&r, 1500);
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, r.seen[0]);
    ASSERT_EQ(FIRC_TUN_ST_OFF, r.seen[1]);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(2, count_starts(r.snap_starts, "tunvless0"));
    ASSERT_EQ(1, r.n_snap);
    ASSERT_EQ(FIRC_TUN_ST_UP, r.snap[0].status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST uplink_tunnel_started_after_its_uplink(void)
{
    /* catches: a tunnel started before the tunnel it runs over */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t[3];
    tun_init(&t[0], "a", 0, links, 1);
    t[0].uplink = FIRC_UPLINK_TUNNEL;
    snprintf(t[0].uplink_ref, sizeof t[0].uplink_ref, "c");
    tun_init(&t[1], "b", 1, links, 1);
    t[1].uplink = FIRC_UPLINK_TUNNEL;
    snprintf(t[1].uplink_ref, sizeof t[1].uplink_ref, "a");
    tun_init(&t[2], "c", 2, links, 1);
    firc_tunnels_t set = {.t = t, .n = 3};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT_EQ(3, r.n_starting);
    ASSERT_STR_EQ("tunvless2", r.starting[0]);
    ASSERT_STR_EQ("tunvless0", r.starting[1]);
    ASSERT_STR_EQ("tunvless1", r.starting[2]);
    run_ms(&r, 300);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void *spawn_thread(void *ud)
{
    const char *script = ud;
    int out[2];
    if (pipe2(out, O_CLOEXEC) != 0) {
        return NULL;
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, out[1], STDOUT_FILENO);
    char *argv[] = {(char *)script, NULL};
    pid_t pid = 0;
    int rc = posix_spawn(&pid, script, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(out[1]);
    char buf[64];
    while (rc == 0 && read(out[0], buf, sizeof buf) > 0) {
    }
    close(out[0]);
    if (rc == 0) {
        waitpid(pid, NULL, 0);
    }
    return NULL;
}

#define FD_CAP 4096

static void open_fds(bool open[FD_CAP])
{
    memset(open, 0, FD_CAP * sizeof open[0]);
    DIR *d = opendir("/proc/self/fd");
    if (d == NULL) {
        return;
    }
    int self = dirfd(d);
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        int n = atoi(e->d_name);
        if (e->d_name[0] != '.' && n != self && n >= 0 && n < FD_CAP) {
            open[n] = true;
        }
    }
    closedir(d);
}

static int fresh_pipes(const bool before[FD_CAP], const bool now[FD_CAP])
{
    int n = 0;
    for (int fd = 3; fd < FD_CAP; fd++) {
        if (!now[fd] || before[fd]) {
            continue;
        }
        char link[64];
        char target[128];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        ssize_t len = readlink(link, target, sizeof target - 1);
        if (len > 0 && strncmp(target, "pipe:", 5) == 0) {
            n++;
        }
    }
    return n;
}

static int child_fds_not_inherited(const char *ls, const bool before[FD_CAP], int *seen)
{
    int bad = 0;
    *seen = 0;
    for (const char *p = ls; *p != 0;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl != NULL ? (size_t)(nl - p) : strlen(p);
        const char *arrow = strstr(p, " -> ");
        if (arrow != NULL && arrow < p + len) {
            const char *q = arrow;
            while (q > p && q[-1] != ' ') {
                q--;
            }
            int fd = atoi(q);
            (*seen)++;
            if (fd >= 3 && strncmp(arrow + 4, "/proc/", 6) != 0 && (fd >= FD_CAP || !before[fd])) {
                fprintf(stderr, "child fd not inherited by the test: %.*s\n", (int)len, p);
                bad++;
            }
        }
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
    return bad;
}

TEST child_inherits_no_helper_pipe(void)
{
    /* catches: an iptables helper's pipe ends leaking into a tunnel spawned meanwhile */
    env_setup("fds");
    static bool before[FD_CAP];
    static bool during[FD_CAP];
    open_fds(before);
    char save[192];
    snprintf(save, sizeof save, "%s/iptables-save", g_dir);
    FILE *f = fopen(save, "w");
    ASSERT(f != NULL);
    fputs("#!/bin/sh\nsleep 1\n", f);
    fclose(f);
    chmod(save, 0755);
    const char *old = getenv("PATH");
    snprintf(g_path, sizeof g_path, "%s", old != NULL ? old : "/usr/bin:/bin");
    char path[1280];
    snprintf(path, sizeof path, "%s:%s", g_dir, g_path);
    setenv("PATH", path, 1);
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, spawn_thread, save));
    struct timespec ts = {0, 300 * 1000000L};
    nanosleep(&ts, NULL);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    open_fds(during);
    ASSERT(fresh_pipes(before, during) > 0);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    pthread_join(th, NULL);
    setenv("PATH", g_path, 1);
    unlink(save);
    char buf[8192];
    read_file(g_fds, buf, sizeof buf);
    int seen = 0;
    ASSERT_EQ(0, child_fds_not_inherited(buf, before, &seen));
    ASSERT(seen >= 3);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST each_tag_is_relayed_at_its_level_without_it(void)
{
    /* catches: a tag relayed at the wrong level or left in the text, a sub-tag cut, a near-tag taken as one, or the device lost as the source */
    env_setup("warnsp");
    firc_event_reset_for_test();
    log_to_file();
    ASSERT(g_log_fd >= 0);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 500);
    rec_close(&r);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    log_done();
    char buf[8192];
    read_file(g_log, buf, sizeof buf);
    ASSERT(strstr(buf, "WRN tunvless0: tunnel: device tunvless0 was not created\n") != NULL);
    ASSERT(strstr(buf, "INF tunvless0: tunvless[warn]ing: not a warn tag\n") != NULL);
    ASSERT(strstr(buf, "ERR tunvless0: no usable node\n") != NULL);
    ASSERT(strstr(buf, "DBG tunvless0: tun: rx 40\n") != NULL);
    ASSERT(strstr(buf, "INF tunvless0: tunvless: by hand\n") != NULL);
    ASSERT(journal_has(FIRC_LOG_ERROR, "tunvless0", "no usable node"));
    ASSERT(journal_has(FIRC_LOG_WARN, "tunvless0", "tunnel: device tunvless0 was not created"));
    ASSERT(strstr(buf, "tunvless[error]") == NULL);
    ASSERT(strstr(buf, "tunvless[debug]") == NULL);
    ASSERT(strstr(buf, "tunvless[warn] ") == NULL);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST empty_dev_or_node_ignored_once_logged(void)
{
    /* catches: events with an empty dev or node delivered, or warned on every line */
    env_setup("emptyev");
    log_to_file();
    ASSERT(g_log_fd >= 0);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 500);
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_EQ(1, st.n_active);
    ASSERT_STR_EQ("A", st.active[0]);
    ASSERT_EQ(2, r.n_ev);
    rec_close(&r);
    log_done();
    char buf[8192];
    read_file(g_log, buf, sizeof buf);
    ASSERT_EQ(1, count_of(buf, "unreadable event"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST oversize_lines_warned_per_stream(void)
{
    /* catches: one shared flag hiding an oversize line on the other stream */
    env_setup("flood2");
    log_to_file();
    ASSERT(g_log_fd >= 0);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 500);
    rec_close(&r);
    log_done();
    char buf[8192];
    read_file(g_log, buf, sizeof buf);
    ASSERT_EQ(1, count_of(buf, "oversize stdout line"));
    ASSERT_EQ(1, count_of(buf, "oversize stderr line"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST device_swap_waits_for_the_old_holder(void)
{
    /* catches: a device claimed by a new child while another slot's old child still holds it */
    env_setup("ok");
    setenv("FAKE_STUBBORN_DEV", "tunvless1", 1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t[2], t2[2];
    tun_init(&t[0], "a", 0, links, 1);
    tun_init(&t[1], "b", 1, links, 1);
    tun_init(&t2[0], "a", 1, links, 1);
    tun_init(&t2[1], "b", 0, links, 1);
    firc_tunnels_t set = {.t = t, .n = 2};
    firc_tunnels_t set2 = {.t = t2, .n = 2};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 100);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    r.next = &set2;
    firc_loop_add_timer(r.loop, 400, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 750, 0, snap_cb, &r, NULL);
    run_ms(&r, 1800);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless1"));
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless0"));
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT_EQ(2, count_starts(buf, "tunvless1"));
    firc_tun_state_t a = state_of(r.s, "a");
    firc_tun_state_t b = state_of(r.s, "b");
    ASSERT_STR_EQ("tunvless1", a.device);
    ASSERT_STR_EQ("tunvless0", b.device);
    ASSERT_EQ(FIRC_TUN_ST_UP, a.status);
    ASSERT_EQ(FIRC_TUN_ST_UP, b.status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_swap_across_stems_waits_for_the_old_child(void)
{
    /* catches: device_busy comparing names, so opkgtun1 starts while tunvless1's child still holds address N 1 */
    env_setup("ok");
    setenv("FAKE_STUBBORN_DEV", "tunvless1", 1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 1, links, 1);
    tun_init(&t2, "b", 1, links, 1);
    snprintf(t2.device, sizeof t2.device, "opkgtun1");
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 100);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    r.next = &set2;
    firc_loop_add_timer(r.loop, 400, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 750, 0, snap_cb, &r, NULL);
    run_ms(&r, 1800);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless1"));
    ASSERT_EQ(0, count_starts(r.snap_starts, "opkgtun1"));
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "opkgtun1"));
    firc_tun_state_t b = state_of(r.s, "b");
    ASSERT_STR_EQ("opkgtun1", b.device);
    ASSERT_EQ(FIRC_TUN_ST_UP, b.status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void apply_again_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->apply_rc = firc_tunsup_apply(r->s, r->off, NULL, NULL);
}

TEST repeated_apply_keeps_the_kill_deadline(void)
{
    /* catches: every apply during a stop postponing the SIGKILL */
    env_setup("stubborn");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2, t3;
    tun_init(&t, "a", 0, links, 1);
    tun_init(&t2, "a", 0, links, 1);
    t2.active = 2;
    tun_init(&t3, "a", 0, links, 1);
    t3.active = 3;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    firc_tunnels_t set3 = {.t = &t3, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 100);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    r.next = &set2;
    r.off = &set3;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 650, 0, apply_again_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 950, 0, snap_cb, &r, NULL);
    run_ms(&r, 1000);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT(gone(nth_pid(r.snap_starts, "tunvless0", 0)));
    ASSERT_EQ(2, count_starts(r.snap_starts, "tunvless0"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

typedef struct {
    char id[8][16];
    char dev[8][16];
    pid_t pid[8];
    int n;
    int alive;
} reaps_t;

static reaps_t g_reaps;

static void on_reap_rec(const char *id, const char *device, pid_t pid, void *ud)
{
    (void)ud;
    if (g_reaps.n < 8) {
        snprintf(g_reaps.id[g_reaps.n], 16, "%s", id);
        snprintf(g_reaps.dev[g_reaps.n], 16, "%s", device);
        g_reaps.pid[g_reaps.n] = pid;
        g_reaps.n++;
    }
    if (signal_child(pid, 0) == 0) {
        g_reaps.alive++;
    }
}

/* catches: a reap hook that fires before the child is gone, skips retired or stopped children, or names the wrong one */
TEST reap_hook_names_each_child_once_reaped(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:1#a"};
    firc_tunnel_t t[2];
    tun_init(&t[0], "a", 0, links, 1);
    tun_init(&t[1], "b", 1, links, 1);
    firc_tunnels_t both = {.t = t, .n = 2};
    firc_tunnels_t only_b = {.t = &t[1], .n = 1};
    memset(&g_reaps, 0, sizeof g_reaps);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_on_reap(r.s, on_reap_rec, NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &both, NULL, NULL));
    r.next = &only_b;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    run_ms(&r, 1000);
    char buf[1024];
    read_file(g_starts, buf, sizeof buf);
    pid_t pa = nth_pid(buf, "tunvless0", 0);
    pid_t pb = nth_pid(buf, "tunvless1", 0);
    ASSERT(pa > 0 && pb > 0);
    ASSERT_EQ(1, g_reaps.n);
    ASSERT_STR_EQ("a", g_reaps.id[0]);
    ASSERT_STR_EQ("tunvless0", g_reaps.dev[0]);
    ASSERT_EQ(pa, g_reaps.pid[0]);
    ASSERT_FALSE(firc_tunsup_holds(r.s, "a", 0));
    ASSERT(firc_tunsup_holds(r.s, "b", 0));
    ASSERT_FALSE(firc_tunsup_holds(r.s, "b", 0x10000));
    firc_tunsup_stop(r.s, 1000);
    ASSERT_EQ(2, g_reaps.n);
    ASSERT_STR_EQ("b", g_reaps.id[1]);
    ASSERT_STR_EQ("tunvless1", g_reaps.dev[1]);
    ASSERT_EQ(pb, g_reaps.pid[1]);
    ASSERT_EQ(0, g_reaps.alive);
    rec_close(&r);
    PASS();
}

static firc_tunnel_t g_t1, g_t2;
static firc_tunnels_t g_set1 = {.t = &g_t1, .n = 1};
static firc_tunnels_t g_set2 = {.t = &g_t2, .n = 1};

static void two_lists(char **l1, size_t n1, char **l2, size_t n2)
{
    tun_init(&g_t1, "a", 0, l1, n1);
    tun_init(&g_t2, "a", 0, l2, n2);
}

static double cpu_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

TEST a_node_change_goes_down_the_open_stdin_without_a_restart(void)
{
    /* catches: a node-only change restarting the child, stdin closed after the first list, or the ack not stopping the clock */
    env_setup("nodes");
    char *l1[] = {"vless://u@h1:1#x"};
    char *l2[] = {"vless://u@h1:1#x", "vless://u@h2:1#y"};
    two_lists(l1, 1, l2, 2);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 1300, 0, snap_cb, &r, NULL);
    run_ms(&r, 1400);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless0"));
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("vless://u@h1:1#x\n\nnodes\nvless://u@h1:1#x\nvless://u@h2:1#y\n\n", buf);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    ASSERT(firc_tunsup_started(r.s, "a") <= r.seq_before);
    ASSERT(firc_tunsup_updated(r.s, "a") > r.seq_before);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_unanswered_node_list_restarts_the_child(void)
{
    /* catches: a child that never takes the new list left running on the old one, or the restart journalled as fircd's */
    env_setup("nodes");
    firc_event_reset_for_test();
    setenv("FAKE_NOACK", "1", 1);
    log_to_file();
    char *l1[] = {"vless://u@h1:1#x"};
    char *l2[] = {"vless://u@h2:1#y"};
    two_lists(l1, 1, l2, 1);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 700, 0, snap_cb, &r, NULL);
    run_ms(&r, 1400);
    ASSERT_EQ(1, count_starts(r.snap_starts, "tunvless0"));
    char buf[1024];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT(gone(nth_pid(buf, "tunvless0", 0)));
    ASSERT(firc_tunsup_started(r.s, "a") > r.seq_before);
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("vless://u@h2:1#y\n\n", buf);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless did not take the node list in 10 s, restarting\n"));
    ASSERT(journal_has(FIRC_LOG_WARN, "tunvless0", "tunvless did not take the node list in 10 s, restarting"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST the_ack_clock_starts_once_the_child_is_ready(void)
{
    /* catches: a list sent during a slow start restarting a child that would read it once up */
    env_setup("nodes");
    setenv("FAKE_SLEEP", "0.8", 1);
    char *l1[] = {"vless://u@h1:1#x"};
    char *l2[] = {"vless://u@h2:1#y"};
    two_lists(l1, 1, l2, 1);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 100, 0, apply_cb, &r, NULL);
    run_ms(&r, 1700);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless0"));
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("vless://u@h1:1#x\n\nnodes\nvless://u@h2:1#y\n\n", buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_child_that_closed_stdin_is_restarted_for_new_nodes(void)
{
    /* catches: a closed stdin spinning the loop, or a new list dropped on a child that cannot read it */
    env_setup("closeafter");
    char *l1[] = {"vless://u@h1:1#x"};
    char *l2[] = {"vless://u@h2:1#y"};
    two_lists(l1, 1, l2, 1);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 300);
    double c0 = cpu_s();
    run_ms(&r, 500);
    double spent = cpu_s() - c0;
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 10, 0, apply_cb, &r, NULL);
    run_ms(&r, 800);
    ASSERT(spent < 0.25);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT(gone(nth_pid(buf, "tunvless0", 0)));
    ASSERT(firc_tunsup_started(r.s, "a") > r.seq_before);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_full_pin_table_restarts_the_child_once(void)
{
    env_setup("pins");
    log_to_file();
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 1200);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT(gone(nth_pid(buf, "tunvless0", 0)));
    ASSERT_EQ(0, signal_child(nth_pid(buf, "tunvless0", 1), 0));
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: pin table full, restarting\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST check_events_before_ready_reach_the_list_positions(void)
{
    env_setup("early");
    setenv("FAKE_EVENTS",
           "{\"type\":\"check\",\"node\":\"y\",\"index\":1,\"ok\":true,\"handshake_ms\":11,\"first_byte_ms\":22}\n"
           "{\"type\":\"check\",\"node\":\"x\",\"index\":0,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,"
           "\"why\":\"refused\"}\n"
           "{\"type\":\"check\",\"node\":\"q\",\"index\":9,\"ok\":true}\n"
           "{\"type\":\"check\",\"node\":\"\",\"index\":0,\"ok\":true}",
           1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 3, l1, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(3, r.n_check);
    ASSERT_EQ(2, r.check_pos[0]);
    ASSERT(r.check_ok[0]);
    ASSERT_EQ(11, r.check_hs[0]);
    ASSERT_EQ(22, r.check_ttfb[0]);
    ASSERT_EQ(0, r.check_pos[1]);
    ASSERT_FALSE(r.check_ok[1]);
    ASSERT_EQ(-1, r.check_hs[1]);
    ASSERT_STR_EQ("refused", r.check_why[1]);
    ASSERT_EQ(-1, r.check_pos[2]);
    ASSERT_EQ(1, r.n_ready);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_bw_node_event_maps_its_index_to_the_sent_position(void)
{
    env_setup("early");
    setenv("FAKE_EVENTS",
           "{\"type\":\"bw_node\",\"index\":1,\"node\":\"y\",\"mbps\":9.5,\"bytes\":1,\"admitted\":true,\"why\":\"\",\"age\":0}\n"
           "{\"type\":\"bw_node\",\"index\":9,\"node\":\"q\",\"mbps\":9.5,\"bytes\":1,\"admitted\":true,\"why\":\"\",\"age\":0}",
           1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 3, l1, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(2, r.n_bw);
    ASSERT_EQ(2, r.bw_pos[0]);
    ASSERT_EQ(-1, r.bw_pos[1]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST bandwidth_events_of_a_terminating_child_are_dropped(void)
{
    env_setup("runs");
    setenv("FAKE_STUBBORN_DEV", "tunvless0", 1);
    setenv("FAKE_RUN_1",
           "{\"type\":\"ready\",\"dev\":\"tunvless0\"}\n"
           "{\"type\":\"bw\",\"running\":true,\"mode\":\"full\",\"spent\":1}\n"
           "{\"type\":\"bw_node\",\"index\":0,\"node\":\"x\",\"mbps\":1,\"bytes\":1,\"admitted\":true,\"why\":\"\",\"age\":0}\n"
           "sleep 1\n"
           "{\"type\":\"bw\",\"running\":true,\"mode\":\"full\",\"spent\":2}\n"
           "{\"type\":\"bw_node\",\"index\":0,\"node\":\"x\",\"mbps\":2,\"bytes\":1,\"admitted\":true,\"why\":\"\",\"age\":0}\n"
           "exit 0",
           1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(1, r.n_bw_state);
    ASSERT_EQ(1, r.n_bw);
    t.enable = false;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 1500);
    ASSERT_EQ(FIRC_TUN_ST_OFF, state_of(r.s, "a").status);
    ASSERT_EQ(1, r.n_bw_state);
    ASSERT_EQ(1, r.n_bw);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST indexes_name_positions_in_the_list_last_sent(void)
{
    /* catches: tunvless's node numbers read as list positions, repeats counted twice, or an unknown number guessed */
    env_setup("nodes");
    setenv("FAKE_EVENTS",
           "{\"type\":\"active\",\"nodes\":[\"x\"],\"index\":[0]}\n"
           "{\"type\":\"node_down\",\"node\":\"y\",\"index\":1,\"why\":\"t\"}",
           1);
    setenv("FAKE_AFTER",
           "{\"type\":\"node_down\",\"node\":\"x\",\"index\":0,\"why\":\"t\"}\n"
           "{\"type\":\"node_down\",\"node\":\"z\",\"index\":2,\"why\":\"t\"}\n"
           "{\"type\":\"node_down\",\"node\":\"q\",\"index\":9,\"why\":\"t\"}\n"
           "{\"type\":\"active\",\"nodes\":[\"z\",\"y\"],\"index\":[2,1]}",
           1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@h0:1#x", "vless://u@h1:1#y"};
    char *l2[] = {"vless://u@h2:1#z", "vless://u@h1:1#y", "vless://u@h0:1#x"};
    two_lists(l1, 3, l2, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 400, 0, apply_cb, &r, NULL);
    run_ms(&r, 900);
    ASSERT_EQ(4, r.n_down);
    ASSERT_EQ(2, r.down_pos[0]);
    ASSERT_EQ(2, r.down_pos[1]);
    ASSERT_EQ(0, r.down_pos[2]);
    ASSERT_EQ(-1, r.down_pos[3]);
    ASSERT_EQ(2, r.n_act);
    ASSERT_EQ(0, r.act_pos[0]);
    ASSERT_EQ(1, r.act_pos[1]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_empty_active_list_means_no_live_node(void)
{
    /* catches: the empty active list after the last node died read as malformed or as still up */
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"x\"],\"index\":[0]}\n{\"type\":\"active\",\"nodes\":[],\"index\":[]}",
           1);
    char *l1[] = {"vless://u@h0:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 600);
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, st.status);
    ASSERT_EQ(0, st.n_active);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT(strstr(log, "unreadable event") == NULL);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_node_table_past_its_cap_restarts_instead(void)
{
    /* catches: fircd's copy of tunvless's node numbers growing without bound over live updates */
    env_setup("nodes");
    enum { MANY = 4100 };
    static char text[MANY][32];
    static char *many[MANY];
    for (int i = 0; i < MANY; i++) {
        snprintf(text[i], sizeof text[i], "vless://u@h%d:1#n%d", i, i);
        many[i] = text[i];
    }
    char *l1[] = {"vless://u@h0:1#x"};
    two_lists(l1, 1, many, MANY);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    run_until_starts(&r, 2, 10000);
    run_ms(&r, 300);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT(firc_tunsup_started(r.s, "a") > r.seq_before);
    ASSERT(firc_tunsup_updated(r.s, "a") <= r.seq_before);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static int dead_nodes_run(int before, char **now, size_t n_now, char *log, size_t cap, char *starts, size_t scap)
{
    env_setup("nodes");
    log_to_file();
    static char text[400][48];
    static char *old[400];
    for (int i = 0; i < before; i++) {
        snprintf(text[i], sizeof text[i], "vless://u@h%d:1#n%d", i, i);
        old[i] = text[i];
    }
    two_lists(old, (size_t)before, now, n_now);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    int rc = firc_tunsup_apply(r.s, &g_set1, NULL, NULL);
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    run_ms(&r, 1500);
    int updated = firc_tunsup_updated(r.s, "a") > r.seq_before;
    read_file(g_starts, starts, scap);
    rec_close(&r);
    log_done();
    read_file(g_log, log, cap);
    int clean = no_children();
    env_teardown();
    return rc == FIRC_OK && clean ? updated : -1;
}

static char *g_fresh[] = {"vless://u@f0:1#f0"};

TEST removed_nodes_past_the_limit_restart_the_child(void)
{
    char log[8192], starts[512];
    ASSERT_EQ(0, dead_nodes_run(300, g_fresh, 1, log, sizeof log, starts, sizeof starts));
    ASSERT_EQ(2, count_starts(starts, "tunvless0"));
    ASSERT_EQ(1, count_of(log, "INF tunvless0: the node table holds 300 removed nodes, restarting to free them\n"));
    PASS();
}

TEST removed_nodes_under_the_limit_go_down_the_open_stdin(void)
{
    char log[8192], starts[512];
    ASSERT_EQ(1, dead_nodes_run(200, g_fresh, 1, log, sizeof log, starts, sizeof starts));
    ASSERT_EQ(1, count_starts(starts, "tunvless0"));
    ASSERT_EQ(0, count_of(log, "removed nodes"));
    PASS();
}

TEST removed_nodes_under_four_per_live_node_go_down_the_open_stdin(void)
{
    char log[8192], starts[512];
    static char ftext[100][48];
    static char *fresh[100];
    for (int i = 0; i < 100; i++) {
        snprintf(ftext[i], sizeof ftext[i], "vless://u@f%d:1#f%d", i, i);
        fresh[i] = ftext[i];
    }
    ASSERT_EQ(1, dead_nodes_run(300, fresh, 100, log, sizeof log, starts, sizeof starts));
    ASSERT_EQ(1, count_starts(starts, "tunvless0"));
    PASS();
}

TEST kept_and_repeated_links_are_not_counted_as_removed(void)
{
    char log[8192], starts[512];
    static char *now[] = {"vless://u@h0:1#n0", "vless://u@h1:1#n1", "vless://u@f0:1#f0", "vless://u@f0:1#f0"};
    ASSERT_EQ(1, dead_nodes_run(258, now, 4, log, sizeof log, starts, sizeof starts));
    ASSERT_EQ(1, count_starts(starts, "tunvless0"));
    PASS();
}

TEST the_index_map_starts_again_with_each_child(void)
{
    /* catches: a restarted child's node numbers read against the table of the child before it */
    env_setup("nodes");
    setenv("FAKE_NOACK", "1", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"node_down\",\"node\":\"y\",\"index\":0,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h1:1#y", "vless://u@h0:1#x"};
    two_lists(l1, 1, l2, 2);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    run_ms(&r, 1400);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT_EQ(2, r.n_down);
    ASSERT_EQ(0, r.down_pos[1]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_refused_line_keeps_later_indexes_exact(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_REFUSE", "bad", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"node_down\",\"node\":\"y\",\"index\":1,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@bad:1#bad", "vless://u@h1:1#y"};
    two_lists(l1, 3, l1, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(1, r.n_down);
    ASSERT_EQ(2, r.down_pos[0]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless refused node bad: unusable: fake\n"));
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT_EQ(0, count_of(log, "unreadable event"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_refused_line_without_a_name_is_told_by_number(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_REFUSE", "bad", 1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@bad2:1", "vless://u@bad3:1#"};
    two_lists(l1, 3, l1, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless refused line 2: unusable: fake\n"));
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless refused line 3: unusable: fake\n"));
    ASSERT_EQ(2, count_of(log, "tunvless refused"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_refused_name_is_decoded_and_cut(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_REFUSE", "bad", 1);
    static char link[400];
    char *p = link + snprintf(link, sizeof link, "vless://u@bad:1#a%%20b");
    for (int i = 0; i < 60; i++) {
        p += snprintf(p, (size_t)(link + sizeof link - p), "%%D1%%8F");
    }
    char *l1[] = {link, "vless://u@h0:1#x"};
    two_lists(l1, 2, l1, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    rec_close(&r);
    log_done();
    char log[4096], want[256] = "WRN tunvless0: tunvless refused node a b";
    for (int i = 0; i < 48; i++) {
        strcat(want, "\xd1\x8f");
    }
    strcat(want, ": unusable: fake\n");
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, want));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST the_first_list_ack_maps_events_before_ready(void)
{
    env_setup("early");
    setenv("FAKE_REFUSE", "bad", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"check\",\"node\":\"x\",\"index\":0,\"ok\":true}", 1);
    char *l1[] = {"vless://u@bad:1#bad", "vless://u@h0:1#x"};
    two_lists(l1, 2, l1, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(1, r.n_check);
    ASSERT_EQ(1, r.check_pos[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_numbering_disagreement_goes_by_name_once(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_ACK_NEXT", "99", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"node_down\",\"node\":\"x\",\"index\":0,\"why\":\"t\"}", 1);
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"x\",\"index\":0,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h1:1#y", "vless://u@h0:1#x"};
    char *l3[] = {"vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 1, l2, 2);
    static firc_tunnel_t t3;
    tun_init(&t3, "a", 0, l3, 2);
    static firc_tunnels_t set3 = {.t = &t3, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    r.next2 = &set3;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 600, 0, apply2_cb, &r, NULL);
    run_ms(&r, 900);
    ASSERT_EQ(3, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    ASSERT_EQ(-1, r.down_pos[1]);
    ASSERT_EQ(-1, r.down_pos[2]);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless0"));
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless numbered 99 nodes, fircd counted 1, node states go by name until it restarts\n"));
    ASSERT_EQ(1, count_of(log, "node states go by name"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_refusal_told_short_goes_by_name(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_REFUSE_SILENT_LINE", "3", 1);
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"y\",\"index\":1,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@h1:1#y"};
    char *l2[] = {"vless://u@h0:1#x", "vless://u@h1:1#y", "vless://u@h0:1#x"};
    two_lists(l1, 2, l2, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    run_ms(&r, 600);
    ASSERT_EQ(1, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless numbered 2 nodes, fircd counted 2, node states go by name until it restarts\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_ack_for_other_lines_goes_by_name(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_ACK_LINES", "7", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"node_down\",\"node\":\"x\",\"index\":0,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(1, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "node states go by name until it restarts\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_unasked_ack_and_refusal_change_nothing(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_EVENTS",
           "{\"type\":\"refused\",\"line\":1,\"code\":\"parse\",\"why\":\"w\"}\n"
           "{\"type\":\"nodes\",\"lines\":1,\"count\":0,\"refused\":1,\"next\":5}\n"
           "{\"type\":\"node_down\",\"node\":\"y\",\"index\":1,\"why\":\"t\"}",
           1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 2, l1, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(1, r.n_down);
    ASSERT_EQ(1, r.down_pos[0]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT_EQ(0, count_of(log, "tunvless refused"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_stray_refusal_is_not_counted_for_the_next_list(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_EVENTS", "{\"type\":\"refused\",\"line\":1,\"code\":\"parse\",\"why\":\"w\"}", 1);
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"y\",\"index\":1,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 1, l2, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    run_ms(&r, 600);
    ASSERT_EQ(1, r.n_down);
    ASSERT_EQ(1, r.down_pos[0]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT_EQ(0, count_of(log, "tunvless refused"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_refusal_past_the_list_goes_by_name(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_REFUSE", "bad", 1);
    setenv("FAKE_REFUSE_AT", "99", 1);
    setenv("FAKE_ACK_NEXT", "3", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"node_down\",\"node\":\"y\",\"index\":1,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@bad:1#bad", "vless://u@h1:1#y"};
    two_lists(l1, 3, l1, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(1, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "node states go by name until it restarts\n"));
    ASSERT_EQ(0, count_of(log, "tunvless refused"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_terminating_child_has_no_ack_clock(void)
{
    /* catches: a child already being restarted warned about and restarted again for an unanswered list */
    env_setup("nodes");
    setenv("FAKE_NOACK", "1", 1);
    setenv("FAKE_STUBBORN_DEV", "tunvless0", 1);
    log_to_file();
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h1:1#y"};
    two_lists(l1, 1, l2, 1);
    static firc_tunnel_t t3;
    tun_init(&t3, "a", 0, l2, 1);
    t3.active = 2;
    static firc_tunnels_t set3 = {.t = &t3, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    r.next2 = &set3;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 600, 0, apply2_cb, &r, NULL);
    run_ms(&r, 1100);
    ASSERT(r.started_after > r.seq_before);
    ASSERT_EQ(r.started_after, firc_tunsup_started(r.s, "a"));
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "did not take the node list"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void ready_cb(firc_loop_t *loop, void *ud)
{
    if (firc_tunsup_ready(((rec_t *)ud)->s, "a")) {
        firc_loop_stop(loop);
    }
}

static bool run_until_ready(rec_t *r, uint64_t deadline_ms)
{
    int id = 0;
    firc_loop_add_timer(r->loop, 10, 10, ready_cb, r, &id);
    run_ms(r, deadline_ms);
    firc_loop_del_timer(r->loop, id);
    return firc_tunsup_ready(r->s, "a");
}

static void pause_ms(int ms)
{
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static bool file_has_within(const char *path, const char *needle, size_t cap, int ms)
{
    char *buf = malloc(cap);
    bool has = false;
    for (int64_t end = now_ms() + ms; !has; pause_ms(10)) {
        read_file(path, buf, cap);
        has = strstr(buf, needle) != NULL;
        if (now_ms() >= end) {
            break;
        }
    }
    free(buf);
    return has;
}

static const char k_one_map[] = "map\n198.18.0.1 192.0.2.1\n\n";

static void command_now_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    size_t one = 1;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_MAP, k_one_map, sizeof k_one_map - 1, &one, 1);
    r->in_turn = file_has_within(g_stdin, k_one_map, 4096, 2000);
}

TEST a_command_to_an_idle_child_is_written_before_the_loop_turns(void)
{
    /* catches: the write left to the next EPOLLOUT, so a command reaches tunvless only after the loop turns */
    env_setup("ktcp");
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, command_now_cb, &r, NULL);
    run_ms(&r, 50);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT(r.in_turn);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

#define BIG_LINES 4096

static char g_big[BIG_LINES * 40];
static size_t g_big_len;
static const char k_after[] = "map\n198.18.255.1 -\n\n";

static size_t file_size(const char *path)
{
    struct stat sb;
    return stat(path, &sb) == 0 ? (size_t)sb.st_size : 0;
}

static void partial_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    size_t lines = BIG_LINES;
    size_t one = 1;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_MAP, g_big, g_big_len, &lines, 1);
    for (int64_t end = now_ms() + 5000; file_size(g_stdin) < 60000 && now_ms() < end;) {
        pause_ms(10);
    }
    r->in_turn = file_size(g_stdin) < g_big_len;
    r->cmd_rc2 = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_MAP, k_after, sizeof k_after - 1, &one, 1);
}

TEST a_partial_write_keeps_the_tail_in_order(void)
{
    /* catches: the unwritten tail of a command lost, or a later command written ahead of it */
    env_setup("ktcp");
    g_big_len = (size_t)snprintf(g_big, sizeof g_big, "map\n");
    for (unsigned i = 0; i < BIG_LINES; i++) {
        g_big_len += (size_t)snprintf(g_big + g_big_len, sizeof g_big - g_big_len, "198.18.%u.%u 203.0.113.%u\n",
                                      i / 256, i % 256, i % 200);
    }
    g_big_len += (size_t)snprintf(g_big + g_big_len, sizeof g_big - g_big_len, "\n");
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, partial_cb, &r, NULL);
    run_ms(&r, 50);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(FIRC_OK, r.cmd_rc2);
    ASSERTm("fixture: the pipe held only part of the big command", r.in_turn);
    static char want[sizeof g_big + 64];
    snprintf(want, sizeof want, "vless://u@h1:1#x\n\n%s%s", g_big, k_after);
    static char got[sizeof want];
    for (int64_t end = now_ms() + 8000; now_ms() < end;) {
        run_ms(&r, 50);
        read_file(g_stdin, got, sizeof got);
        if (strlen(got) >= strlen(want)) {
            break;
        }
    }
    ASSERT_STR_EQ(want, got);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static const char k_three[] = "map\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n198.18.0.3 -\n\n";

static void map_then_nodes_cb(firc_loop_t *loop, void *ud)
{
    rec_t *r = ud;
    size_t three = 3;
    size_t one = 1;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_MAP, k_three, sizeof k_three - 1, &three, 1);
    apply_cb(loop, ud);
    r->cmd_rc2 = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_MAP, k_one_map, sizeof k_one_map - 1, &one, 1);
}

TEST map_acks_do_not_consume_nodes_acks(void)
{
    /* catches: one ack queue for both kinds, so a map ack is matched against the node list, or map acks paired out of order */
    env_setup("ktcp");
    log_to_file();
    char *l1[] = {"vless://u@h1:1#x"};
    char *l2[] = {"vless://u@h1:1#x", "vless://u@h2:1#y"};
    two_lists(l1, 1, l2, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 10, 0, map_then_nodes_cb, &r, NULL);
    run_ms(&r, 800);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(FIRC_OK, r.cmd_rc2);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(2, r.n_map);
    ASSERT_EQ(3, r.map_count[0]);
    ASSERT_EQ(3, r.map_expect[0]);
    ASSERT_FALSE(r.map_drift[0]);
    ASSERT_EQ(1, r.map_count[1]);
    ASSERT_EQ(1, r.map_expect[1]);
    ASSERT_FALSE(r.map_drift[1]);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("vless://u@h1:1#x\n\nmap\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n198.18.0.3 -\n\n"
                  "nodes\nvless://u@h1:1#x\nvless://u@h2:1#y\n\nmap\n198.18.0.1 192.0.2.1\n\n",
                  buf);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void short_map_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    size_t three = 3;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_MAP, k_three, sizeof k_three - 1, &three, 1);
}

TEST a_short_map_ack_is_flagged_as_drift(void)
{
    /* catches: a map ack passed on without comparing its count with the lines sent, or one that leaves the ack clock running */
    env_setup("ktcp");
    setenv("FAKE_MAPCOUNT", "2", 1);
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, short_map_cb, &r, NULL);
    run_ms(&r, 1200);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(1, count_starts(starts, "tunvless0"));
    ASSERT_EQ(1, r.n_map);
    ASSERT_EQ(2, r.map_count[0]);
    ASSERT_EQ(3, r.map_expect[0]);
    ASSERT(r.map_drift[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void one_map_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    size_t one = 1;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_MAP, k_one_map, sizeof k_one_map - 1, &one, 1);
}

TEST an_unanswered_map_restarts_the_child_after_10_s(void)
{
    /* catches: a map command left out of the ack clock, the clock run shorter than 10 s, or its count left for the next child */
    env_setup("ktcp");
    setenv("FAKE_NOACK", "1", 1);
    log_to_file();
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, one_map_cb, &r, NULL);
    run_ms(&r, 350);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless0"));
    unsetenv("FAKE_NOACK");
    run_ms(&r, 900);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT(gone(nth_pid(buf, "tunvless0", 0)));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, short_map_cb, &r, NULL);
    run_ms(&r, 400);
    ASSERT_EQ(1, r.n_map);
    ASSERT_EQ(3, r.map_expect[0]);
    ASSERT_FALSE(r.map_drift[0]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless did not take the address map in 10 s, restarting\n"));
    ASSERT_EQ(0, count_of(log, "did not take the node list"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static const char k_one_pin[] = "pins\na.test tcp=golden:3\n\n";

static void one_pin_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    size_t one = 1;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_PINS, k_one_pin, sizeof k_one_pin - 1, &one, 1);
}

TEST an_unanswered_pin_table_restarts_the_child_after_10_s(void)
{
    env_setup("ktcp");
    setenv("FAKE_NOACK", "1", 1);
    log_to_file();
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, one_pin_cb, &r, NULL);
    run_ms(&r, 350);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless0"));
    unsetenv("FAKE_NOACK");
    run_ms(&r, 900);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, one_pin_cb, &r, NULL);
    run_ms(&r, 900);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless did not take the pin table in 10 s, restarting\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static const char k_inb_line[] = "127.0.0.1:1081 - - -\n";

static const char *g_inb_text;

static void inbounds_text_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, g_inb_text, strlen(g_inb_text), NULL, 0);
}

static void enough_downs_cb(firc_loop_t *loop, void *ud)
{
    if (((rec_t *)ud)->n_down >= ((rec_t *)ud)->want_k) {
        firc_loop_stop(loop);
    }
}

static void run_until_downs(rec_t *r, int n, uint64_t deadline_ms)
{
    r->want_k = n;
    int id = 0;
    firc_loop_add_timer(r->loop, 10, 10, enough_downs_cb, r, &id);
    run_ms(r, deadline_ms);
    firc_loop_del_timer(r->loop, id);
}

static void inbounds_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, k_inb_line, sizeof k_inb_line - 1, NULL, 0);
}

TEST inbounds_command_reaches_the_child(void)
{
    /* catches: the verb or the closing empty line left off, the text altered, or the command not written */
    env_setup("ktcp");
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, inbounds_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT(strstr(buf, "inbounds\n127.0.0.1:1081 - - -\n\n") != NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void inbounds_then_wake_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, k_inb_line, sizeof k_inb_line - 1, NULL, 0);
    r->cmd_rc2 = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_WAKE, "L1\nL2\n", 6, NULL, 0);
}

TEST wake_command_is_the_verb_the_links_and_the_empty_line(void)
{
    /* catches: wake sent unframed, framed as inbounds (counted in inb_sent), or its links indexed as inbound links */
    env_setup("ktcp");
    log_to_file();
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, inbounds_then_wake_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 200, 0, inbounds_cb, &r, NULL);
    run_ms(&r, 500);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(FIRC_OK, r.cmd_rc2);
    rec_close(&r);
    log_done();
    char buf[1024];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT(strstr(buf, "inbounds\n127.0.0.1:1081 - - -\n\nwake\nL1\nL2\n\ninbounds\n127.0.0.1:1081 - - -\n\n") != NULL);
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "inbound lines"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void inbounds_then_first_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, k_inb_line, sizeof k_inb_line - 1, NULL, 0);
    r->cmd_rc2 = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_FIRST, "L1\n", 3, NULL, 0);
}

TEST first_command_is_the_verb_the_link_and_the_empty_line(void)
{
    env_setup("ktcp");
    log_to_file();
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, inbounds_then_first_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 200, 0, inbounds_cb, &r, NULL);
    run_ms(&r, 500);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(FIRC_OK, r.cmd_rc2);
    rec_close(&r);
    log_done();
    char buf[1024];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT(strstr(buf, "inbounds\n127.0.0.1:1081 - - -\n\nfirst\nL1\n\ninbounds\n127.0.0.1:1081 - - -\n\n") != NULL);
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "inbound lines"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void inbounds_empty_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, "", 0, NULL, 0);
}

TEST an_empty_inbounds_command_is_the_verb_and_the_empty_line(void)
{
    /* catches: an empty list written as nothing, so tunvless keeps the old inbounds, and a count mismatch warned for it */
    env_setup("ktcp");
    log_to_file();
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, inbounds_empty_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT(strstr(buf, "inbounds\n\n") != NULL);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "inbound lines"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void restart_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc2 = firc_tunsup_restart(r->s, "a");
}

static firc_tun_ifaddr_t ifa4(const char *name, uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    firc_tun_ifaddr_t e;
    memset(&e, 0, sizeof e);
    snprintf(e.name, sizeof e.name, "%s", name);
    e.family = AF_INET;
    e.addr[0] = a;
    e.addr[1] = b;
    e.addr[2] = c;
    e.addr[3] = d;
    return e;
}

TEST an_address_held_elsewhere_stops_the_spawn(void)
{
    /* catches: a child spawned onto an address another interface holds, or the refusal said on every apply */
    env_setup("ok");
    log_to_file();
    firc_tun_ifaddr_t held[] = {ifa4("ezcfg0", 203, 0, 113, 4)};
    firc_tun_addr_set_ifaddrs_for_test(held, 1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 3, links, 1);
    tun_init(&t2, "a", 3, links, 1);
    t2.active = 2;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    run_ms(&r, 300);
    char buf[256];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(0, count_starts(buf, "tunvless3"));
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "a").status);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "ERR tunvless3: 203.0.113.4 is already on ezcfg0\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_restart_request_rechecks_bad_config(void)
{
    /* catches: a re-check on restart that nothing performs, or the refusal never said again after a start */
    env_setup("ok");
    log_to_file();
    firc_tun_ifaddr_t held[] = {ifa4("ezcfg0", 203, 0, 113, 4)};
    firc_tun_ifaddr_t freed[] = {ifa4("br0", 192, 168, 1, 1)};
    firc_tun_addr_set_ifaddrs_for_test(held, 1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 3, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 200);
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "a").status);
    firc_tun_addr_set_ifaddrs_for_test(freed, 1);
    firc_loop_add_timer(r.loop, 10, 0, restart_cb, &r, NULL);
    run_ms(&r, 700);
    ASSERT_EQ(FIRC_OK, r.cmd_rc2);
    char buf[256];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless3"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    firc_tun_addr_set_ifaddrs_for_test(held, 1);
    firc_loop_add_timer(r.loop, 10, 0, restart_cb, &r, NULL);
    run_ms(&r, 700);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless3"));
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "a").status);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(2, count_of(log, "ERR tunvless3: 203.0.113.4 is already on ezcfg0\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_v6_holder_is_named_by_its_v6(void)
{
    /* catches: an address held only in IPv6 named by the IPv4 the holder does not have */
    env_setup("ok");
    log_to_file();
    firc_tun_ifaddr_t held[1];
    memset(held, 0, sizeof held);
    snprintf(held[0].name, sizeof held[0].name, "br0");
    held[0].family = AF_INET6;
    static const uint8_t v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xcb, 0x00, 0x71, 0x04};
    memcpy(held[0].addr, v6, 16);
    firc_tun_addr_set_ifaddrs_for_test(held, 1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 3, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "a").status);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "ERR tunvless3: 2001:db8::cb00:7104 is already on br0\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_unreadable_address_list_warns_once_and_starts(void)
{
    /* catches: a skipped check said nowhere or on every spawn, or a tunnel kept down when the list cannot be read */
    env_setup("ok");
    log_to_file();
    firc_tun_addr_fail_ifaddrs_for_test(true);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 3, links, 1);
    tun_init(&t2, "a", 3, links, 1);
    t2.active = 2;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    run_ms(&r, 1200);
    char buf[256];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless3"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless3: cannot read the interface addresses, 203.0.113.4 not checked\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_refused_inbound_line_keeps_node_numbers(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_REFUSE", "h9", 1);
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"z\",\"index\":1,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h0:1#x", "vless://u@h2:1#z"};
    two_lists(l1, 1, l2, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    g_inb_text = "127.0.0.1:1081 - - vless://u@h9:1#e\n127.0.0.1:1082 - - vless://u@h2:1#z\n";
    firc_loop_add_timer(r.loop, 10, 0, inbounds_text_cb, &r, NULL);
    run_ms(&r, 200);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 10, 0, apply_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(2, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    ASSERT_EQ(1, r.down_pos[1]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless refused inbound line 1: unusable: fake\n"));
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_pool_inbound_numbers_nothing(void)
{
    env_setup("nodes");
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"y\",\"index\":1,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 1, l2, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    g_inb_text = "127.0.0.1:1081 - - *\n";
    firc_loop_add_timer(r.loop, 10, 0, inbounds_text_cb, &r, NULL);
    run_ms(&r, 200);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 10, 0, apply_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(2, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    ASSERT_EQ(1, r.down_pos[1]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_inbound_numbered_link_keeps_its_index_in_a_later_list(void)
{
    env_setup("nodes");
    setenv("FAKE_AFTER",
           "{\"type\":\"node_down\",\"node\":\"L\",\"index\":1,\"why\":\"t\"}\n"
           "{\"type\":\"node_down\",\"node\":\"z\",\"index\":2,\"why\":\"t\"}",
           1);
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h0:1#x", "vless://u@h5:1#L", "vless://u@h2:1#z"};
    two_lists(l1, 1, l2, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    g_inb_text = "127.0.0.1:1081 - - vless://u@h5:1#L\n";
    firc_loop_add_timer(r.loop, 10, 0, inbounds_text_cb, &r, NULL);
    run_ms(&r, 200);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 10, 0, apply_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(4, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    ASSERT_EQ(-1, r.down_pos[1]);
    ASSERT_EQ(1, r.down_pos[2]);
    ASSERT_EQ(2, r.down_pos[3]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_lost_inbounds_ack_pops_and_drifts(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_NOACK", "inbounds", 1);
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"y\",\"index\":1,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 1, l2, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    g_inb_text = "127.0.0.1:1081 - - -\n127.0.0.1:1082 - - vless://u@h1:1#y\n";
    firc_loop_add_timer(r.loop, 10, 0, inbounds_text_cb, &r, NULL);
    run_ms(&r, 200);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 10, 0, apply_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(2, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    ASSERT_EQ(-1, r.down_pos[1]);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless0"));
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "node states go by name until it restarts\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_link_refused_again_is_warned_once(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_REFUSE", "bad", 1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@bad1:1#bad1"};
    char *l2[] = {"vless://u@h0:1#x", "vless://u@bad1:1#bad1", "vless://u@bad2:1#bad2"};
    char *l3[] = {"vless://u@bad2:1#bad2", "vless://u@h0:1#x", "vless://u@bad1:1#bad1"};
    two_lists(l1, 2, l2, 3);
    static firc_tunnel_t t3;
    tun_init(&t3, "a", 0, l3, 3);
    static firc_tunnels_t set3 = {.t = &t3, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    r.next = &g_set2;
    r.next2 = &set3;
    firc_loop_add_timer(r.loop, 300, 0, apply_cb, &r, NULL);
    firc_loop_add_timer(r.loop, 600, 0, apply2_cb, &r, NULL);
    run_ms(&r, 900);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless refused node bad1: unusable: fake\n"));
    ASSERT_EQ(1, count_of(log, "WRN tunvless0: tunvless refused node bad2: unusable: fake\n"));
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST refusals_past_4096_go_by_name_once(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_REFUSE", "bad", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"node_down\",\"node\":\"y\",\"index\":0,\"why\":\"t\"}", 1);
    static char store[4098][32];
    static char *l1[4098];
    for (int i = 0; i < 4097; i++) {
        snprintf(store[i], sizeof store[i], "vless://u@bad%d:1#b%d", i, i);
        l1[i] = store[i];
    }
    l1[4097] = "vless://u@h0:1#y";
    two_lists(l1, 4098, l1, 4098);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_until_downs(&r, 1, 20000);
    ASSERT_EQ(1, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    rec_close(&r);
    log_done();
    size_t cap = 1 << 20;
    char *log = malloc(cap);
    ASSERT(log != NULL);
    read_file(g_log, log, cap);
    int drift = count_of(log, "WRN tunvless0: tunvless numbered 1 nodes, fircd counted 2, node states go by name until it restarts\n");
    int all = count_of(log, "node states go by name");
    int told = count_of(log, "tunvless refused node");
    free(log);
    ASSERT_EQ(1, drift);
    ASSERT_EQ(1, all);
    ASSERT_EQ(4096, told);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void restart_after_inbounds_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, g_inb_text, strlen(g_inb_text), NULL, 0);
}

TEST a_restarted_child_starts_with_no_pending_list(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_NOACK", "inbounds", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"node_down\",\"node\":\"x\",\"index\":0,\"why\":\"t\"}", 1);
    setenv("FAKE_AFTER", "{\"type\":\"pins_full\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 50);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    g_inb_text = "127.0.0.1:1081 - - vless://u@h9:1#L\n";
    firc_loop_add_timer(r.loop, 10, 0, restart_after_inbounds_cb, &r, NULL);
    run_until_downs(&r, 2, 3000);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    char sb[512];
    read_file(g_starts, sb, sizeof sb);
    ASSERT_EQ(2, count_starts(sb, "tunvless0"));
    ASSERT_EQ(2, r.n_down);
    ASSERT_EQ(0, r.down_pos[0]);
    ASSERT_EQ(0, r.down_pos[1]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void nodes_then_inbounds_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->apply_rc = firc_tunsup_apply(r->s, r->next, NULL, NULL);
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, g_inb_text, strlen(g_inb_text), NULL, 0);
}

TEST an_inbounds_command_behind_an_unsent_list_acks_in_order(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"L\",\"index\":400,\"why\":\"t\"}", 1);
    static char store[401][300];
    static char *l2[401];
    char pad[201];
    memset(pad, 'p', 200);
    pad[200] = 0;
    snprintf(store[0], sizeof store[0], "vless://u@h0:1#x");
    l2[0] = store[0];
    size_t bytes = 0;
    for (int i = 1; i < 400; i++) {
        snprintf(store[i], sizeof store[i], "vless://u@h%d:1?p=%s#n%d", i, pad, i);
        l2[i] = store[i];
        bytes += strlen(store[i]) + 1;
    }
    ASSERT(bytes > 65536);
    char *l1[] = {"vless://u@h0:1#x"};
    two_lists(l1, 1, l2, 400);
    snprintf(store[400], sizeof store[400], "vless://u@h9:1#L");
    l2[400] = store[400];
    static firc_tunnel_t t3;
    tun_init(&t3, "a", 0, l2, 401);
    static firc_tunnels_t set3 = {.t = &t3, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    g_inb_text = "127.0.0.1:1081 - - vless://u@h9:1#L\n";
    r.next = &g_set2;
    r.next2 = &set3;
    firc_loop_add_timer(r.loop, 10, 0, nodes_then_inbounds_cb, &r, NULL);
    run_until_downs(&r, 2, 10000);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    firc_loop_add_timer(r.loop, 10, 0, apply2_cb, &r, NULL);
    run_until_downs(&r, 3, 5000);
    ASSERT_EQ(3, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    ASSERT_EQ(-1, r.down_pos[1]);
    ASSERT_EQ(400, r.down_pos[2]);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless0"));
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static const char k_inb_extra[] =
    "127.0.0.1:1081 - - vless://u@h9:1#e\n127.0.0.1:1083 a%20b - vless://u@h0:1#x\n127.0.0.1:1082 - - -\n";

static void inbounds_extra_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, k_inb_extra, sizeof k_inb_extra - 1, NULL, 0);
}

TEST an_inbound_link_takes_a_node_number(void)
{
    /* catches: a link tunvless adds for an inbound left out of the index map, shifting every later node's position */
    env_setup("nodes");
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"z\",\"index\":2,\"why\":\"t\"}", 1);
    char *l1[] = {"vless://u@h0:1#x"};
    char *l2[] = {"vless://u@h0:1#x", "vless://u@h2:1#z"};
    two_lists(l1, 1, l2, 2);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, inbounds_extra_cb, &r, NULL);
    run_ms(&r, 200);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    r.next = &g_set2;
    firc_loop_add_timer(r.loop, 10, 0, apply_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(2, r.n_down);
    ASSERT_EQ(-1, r.down_pos[0]);
    ASSERT_EQ(1, r.down_pos[1]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static char *g_many;
static size_t g_many_len;

static void inbounds_many_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, g_many, g_many_len, NULL, 0);
}

TEST inbound_links_past_the_index_cap_keep_node_numbers(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_AFTER", "{\"type\":\"node_down\",\"node\":\"x\",\"index\":0,\"why\":\"t\"}", 1);
    g_many = malloc(4200 * 64);
    ASSERT(g_many != NULL);
    g_many_len = 0;
    for (int i = 0; i < 4200; i++) {
        g_many_len += (size_t)snprintf(g_many + g_many_len, 64, "127.0.0.1:1081 - - vless://u@h%d:1#n\n", i + 1);
    }
    char *l1[] = {"vless://u@h0:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, inbounds_many_cb, &r, NULL);
    run_until_downs(&r, 1, 20000);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(1, r.n_down);
    ASSERT_EQ(0, r.down_pos[0]);
    rec_close(&r);
    log_done();
    free(g_many);
    g_many = NULL;
    char log[8192];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "node states go by name"));
    ASSERT_EQ(0, count_of(log, "out of memory"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void inbounds_null_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, NULL, 0, NULL, 0);
}

TEST a_null_inbounds_text_is_the_empty_command(void)
{
    /* catches: a NULL text with no lines handed to memcpy instead of written as the empty command */
    env_setup("ktcp");
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, inbounds_null_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT(strstr(buf, "inbounds\n\n") != NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void inbounds_early_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_INBOUNDS, k_inb_line, sizeof k_inb_line - 1, NULL, 0);
}

TEST inbounds_before_ready_is_refused(void)
{
    /* catches: an inbounds command queued to a child still starting */
    env_setup("ktcp");
    setenv("FAKE_SLEEP", "0.6", 1);
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    firc_loop_add_timer(r.loop, 100, 0, inbounds_early_cb, &r, NULL);
    run_ms(&r, 200);
    ASSERT_EQ(FIRC_ERR_STATE, r.cmd_rc);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void early_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    size_t one = 1;
    r->in_turn = firc_tunsup_ready(r->s, "a");
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_MAP, k_one_map, sizeof k_one_map - 1, &one, 1);
    r->cmd_rc2 = firc_tunsup_command(r->s, "zz", FIRC_TUN_CMD_CLOSE, k_one_map, sizeof k_one_map - 1, NULL, 0);
}

TEST a_command_before_ready_is_refused(void)
{
    /* catches: a command queued to a child still starting, which reads nothing until its first list is up */
    env_setup("ktcp");
    setenv("FAKE_SLEEP", "0.6", 1);
    char *l1[] = {"vless://u@h1:1#x"};
    two_lists(l1, 1, l1, 1);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    firc_loop_add_timer(r.loop, 100, 0, early_cb, &r, NULL);
    run_ms(&r, 200);
    ASSERT_FALSE(r.in_turn);
    ASSERT_EQ(FIRC_ERR_STATE, r.cmd_rc);
    ASSERT_EQ(FIRC_ERR_STATE, r.cmd_rc2);
    ASSERT(run_until_ready(&r, 2000));
    run_ms(&r, 200);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("vless://u@h1:1#x\n\n", buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

typedef struct {
    firc_tun_gate_t answer;
    int calls;
    uint32_t gen;
    char id[16];
    char device[16];
    int n;
} gate_rec_t;

static gate_rec_t g_gate;

static firc_tun_gate_t gate_rec(const char *id, const char *device, int n, uint32_t gen, void *ud)
{
    (void)ud;
    g_gate.calls++;
    g_gate.gen = gen;
    g_gate.n = n;
    snprintf(g_gate.id, sizeof g_gate.id, "%s", id);
    snprintf(g_gate.device, sizeof g_gate.device, "%s", device);
    return g_gate.answer;
}

static void gate_up(rec_t *r)
{
    memset(&g_gate, 0, sizeof g_gate);
    g_gate.answer = FIRC_TUN_GATE_WAIT;
    firc_tunsup_set_gate(r->s, gate_rec, NULL);
}

static int starts_of(const char *dev)
{
    char buf[1024];
    read_file(g_starts, buf, sizeof buf);
    return count_starts(buf, dev);
}

TEST the_gate_holds_a_first_spawn(void)
{
    /* catches: firc_tunsup_apply spawning a new tunnel without asking the gate */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 3, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(0, starts_of("tunvless3"));
    ASSERT_EQ(1, g_gate.calls);
    ASSERT_STR_EQ("a", g_gate.id);
    ASSERT_STR_EQ("tunvless3", g_gate.device);
    ASSERT_EQ(3, g_gate.n);
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_STARTING, st.status);
    ASSERT_STR_EQ("waiting for the router", st.why);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST the_gate_holds_a_backoff_restart(void)
{
    /* catches: restart_cb spawning after a backoff without asking the gate */
    env_setup("crash");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 100);
    gate_up(&r);
    g_gate.answer = FIRC_TUN_GATE_GO;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_backoffs(&r, 1, 2000);
    ASSERT_EQ(1, starts_of("tunvless0"));
    g_gate.answer = FIRC_TUN_GATE_WAIT;
    run_ms(&r, 800);
    ASSERT_EQ(1, starts_of("tunvless0"));
    ASSERT_EQ(2, g_gate.calls);
    ASSERT_EQ(FIRC_TUN_ST_STARTING, state_of(r.s, "a").status);
    rec_close(&r);
    env_teardown();
    PASS();
}

TEST the_gate_holds_a_reconfigure_restart(void)
{
    /* catches: exit_one respawning a reconfigured tunnel without asking the gate */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 0, links, 1);
    tun_init(&t2, "a", 0, links, 1);
    t2.active = 2;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    g_gate.answer = FIRC_TUN_GATE_GO;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless0"));
    g_gate.answer = FIRC_TUN_GATE_WAIT;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    run_ms(&r, 600);
    ASSERT_EQ(1, starts_of("tunvless0"));
    ASSERT_EQ(2, g_gate.calls);
    ASSERT_EQ(FIRC_TUN_ST_STARTING, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST the_gate_holds_a_deferred_holder_s_successor(void)
{
    /* catches: handle_exit starting the slot that waited for the device's old child without asking the gate */
    env_setup("ok");
    setenv("FAKE_STUBBORN_DEV", "tunvless1", 1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t a, b;
    tun_init(&a, "a", 1, links, 1);
    tun_init(&b, "b", 1, links, 1);
    firc_tunnels_t set = {.t = &a, .n = 1};
    firc_tunnels_t set2 = {.t = &b, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 100);
    gate_up(&r);
    g_gate.answer = FIRC_TUN_GATE_GO;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless1"));
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    ASSERT_EQ(1, g_gate.calls);
    g_gate.answer = FIRC_TUN_GATE_WAIT;
    run_ms(&r, 1200);
    ASSERT_EQ(1, starts_of("tunvless1"));
    ASSERT_EQ(2, g_gate.calls);
    ASSERT_STR_EQ("b", g_gate.id);
    ASSERT_EQ(FIRC_TUN_ST_STARTING, state_of(r.s, "b").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST the_gate_holds_an_edit_of_a_tunnel_without_a_child(void)
{
    /* catches: reconfigure spawning a tunnel in backoff whose argv changed without asking the gate */
    env_setup("crash");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 0, links, 1);
    tun_init(&t2, "a", 0, links, 1);
    t2.active = 2;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    g_gate.answer = FIRC_TUN_GATE_GO;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_backoffs(&r, 1, 2000);
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, state_of(r.s, "a").status);
    g_gate.answer = FIRC_TUN_GATE_WAIT;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless0"));
    ASSERT_EQ(2, g_gate.calls);
    ASSERT_EQ(FIRC_TUN_ST_STARTING, state_of(r.s, "a").status);
    rec_close(&r);
    env_teardown();
    PASS();
}

TEST the_gate_holds_a_restart_request_without_a_child(void)
{
    /* catches: restart_child spawning a bad_config tunnel without asking the gate */
    env_setup("badconf");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    g_gate.answer = FIRC_TUN_GATE_GO;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "a").status);
    g_gate.answer = FIRC_TUN_GATE_WAIT;
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "a"));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless0"));
    ASSERT_EQ(2, g_gate.calls);
    ASSERT_EQ(FIRC_TUN_ST_STARTING, state_of(r.s, "a").status);
    rec_close(&r);
    env_teardown();
    PASS();
}

TEST an_open_after_a_disable_spawns_nothing(void)
{
    /* catches: a disable that leaves the slot waiting, so a late open starts a disabled tunnel */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, off;
    tun_init(&t, "a", 0, links, 1);
    tun_init(&off, "a", 0, links, 1);
    off.enable = false;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set_off = {.t = &off, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    uint32_t gen = g_gate.gen;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set_off, NULL, NULL));
    firc_tunsup_gate_open(r.s, "a", gen);
    run_ms(&r, 300);
    ASSERT_EQ(0, starts_of("tunvless0"));
    ASSERT_EQ(FIRC_TUN_ST_OFF, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_open_after_an_edit_spawns_nothing(void)
{
    /* catches: gate_open ignoring the generation, so the open of an edited tunnel's old wait starts it */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 0, links, 1);
    tun_init(&t2, "a", 0, links, 1);
    t2.active = 2;
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    uint32_t old = g_gate.gen;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    uint32_t now = g_gate.gen;
    ASSERT_EQ(2, g_gate.calls);
    ASSERT(now != old);
    firc_tunsup_gate_open(r.s, "a", old);
    run_ms(&r, 300);
    ASSERT_EQ(0, starts_of("tunvless0"));
    firc_tunsup_gate_open(r.s, "a", now);
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless0"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    ASSERT_STR_EQ("", state_of(r.s, "a").why);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_open_after_a_stop_spawns_nothing(void)
{
    /* catches: an open after the supervisor stopped starting a child nothing will reap */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    uint32_t gen = g_gate.gen;
    firc_tunsup_stop(r.s, 1000);
    firc_tunsup_gate_open(r.s, "a", gen);
    run_ms(&r, 300);
    ASSERT_EQ(0, starts_of("tunvless0"));
    ASSERT(no_children());
    rec_close(&r);
    env_teardown();
    PASS();
}

TEST an_open_after_a_restart_already_spawned_spawns_nothing(void)
{
    /* catches: a stale open starting a second child beside the one a restart already started */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    uint32_t gen = g_gate.gen;
    g_gate.answer = FIRC_TUN_GATE_GO;
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "a"));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless0"));
    ASSERT_STR_EQ("", state_of(r.s, "a").why);
    firc_tunsup_gate_open(r.s, "a", gen);
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless0"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_open_bypasses_the_gate_once(void)
{
    /* catches: an open that asks the gate again and so loops back into the wait */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT_EQ(1, g_gate.calls);
    firc_tunsup_gate_open(r.s, "a", g_gate.gen);
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless0"));
    ASSERT_EQ(1, g_gate.calls);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_open_for_a_retired_slot_spawns_nothing_in_its_successor(void)
{
    /* catches: a gate generation per slot, so a removed tunnel's stale open starts the slot that replaced it */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t, t2;
    tun_init(&t, "a", 3, links, 1);
    tun_init(&t2, "a", 5, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    firc_tunnels_t none = {.t = NULL, .n = 0};
    firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    uint32_t old = g_gate.gen;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &none, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    ASSERT_EQ(2, g_gate.calls);
    firc_tunsup_gate_open(r.s, "a", old);
    run_ms(&r, 300);
    ASSERT_EQ(0, starts_of("tunvless5"));
    firc_tunsup_gate_open(r.s, "a", g_gate.gen);
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless5"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_deferred_open_drops_the_router_wait(void)
{
    /* catches: an opened slot deferred behind another device holder still saying it waits for the router */
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t two[2];
    tun_init(&two[0], "b", 1, links, 1);
    tun_init(&two[1], "a", 1, links, 1);
    firc_tunnels_t only_b = {.t = &two[0], .n = 1};
    firc_tunnels_t both = {.t = two, .n = 2};
    static rec_t r;
    rec_open(&r);
    gate_up(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &only_b, NULL, NULL));
    uint32_t gen = g_gate.gen;
    ASSERT_STR_EQ("waiting for the router", state_of(r.s, "b").why);
    g_gate.answer = FIRC_TUN_GATE_GO;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &both, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_of("tunvless1"));
    firc_tunsup_gate_open(r.s, "b", gen);
    run_ms(&r, 200);
    ASSERT_EQ(1, starts_of("tunvless1"));
    firc_tun_state_t st = state_of(r.s, "b");
    ASSERT_EQ(FIRC_TUN_ST_STARTING, st.status);
    ASSERT_STR_EQ("", st.why);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

#define EV_NN "{\"type\":\"no_node\",\"retry\":5}"
#define EV_NN6 "{\"type\":\"no_node\",\"retry\":6}"
#define EV_NN60 "{\"type\":\"no_node\",\"retry\":60}"
#define EV_NN600 "{\"type\":\"no_node\",\"retry\":600}"
#define EV_RD "{\"type\":\"ready\",\"dev\":\"tunvless0\"}"
#define EV_A "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}"
#define EV_B "{\"type\":\"active\",\"nodes\":[\"B\"],\"index\":[1]}"
#define EV_C "{\"type\":\"active\",\"nodes\":[\"C\"],\"index\":[2]}"
#define EV_AB "{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"index\":[0,1]}"
#define EV_NONE "{\"type\":\"active\",\"nodes\":[],\"index\":[]}"

static char *g_abc[] = {"vless://u@h0:1#A", "vless://u@h1:1#B", "vless://u@h2:1#C"};
static firc_tunnel_t g_abc_t;
static firc_tunnels_t g_abc_set;

static firc_err_t links_open(rec_t *r, char **links, size_t n, int active, int second_ms)
{
    tun_init(&g_abc_t, "a", 0, links, n);
    g_abc_t.active = active;
    g_abc_set.t = &g_abc_t;
    g_abc_set.n = 1;
    rec_open(r);
    firc_tunsup_set_second_ms_for_test(r->s, second_ms);
    return firc_tunsup_apply(r->s, &g_abc_set, NULL, NULL);
}

static firc_err_t abc_open(rec_t *r, int active, int second_ms)
{
    return links_open(r, g_abc, 3, active, second_ms);
}

static int starts_now(void)
{
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    return count_starts(buf, "tunvless0");
}

static bool up_held(const rec_t *r, const char *list)
{
    for (int i = 0; i < r->n_up_hist; i++) {
        if (strcmp(r->up_hist[i], list) == 0) {
            return true;
        }
    }
    return false;
}

TEST a_starved_child_that_found_a_later_node_is_restarted_once(void)
{
    env_setup("runs");
    log_to_file();
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n" EV_C, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_starts(&r, 2, 3000);
    run_ms(&r, 400);
    ASSERT_EQ(2, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_EQ(1, st.n_active);
    ASSERT_STR_EQ("A", st.active[0]);
    ASSERT(up_held(&r, "A"));
    ASSERT_FALSE(up_held(&r, "C"));
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "INF tunvless0: nodes answer again, starting over from the first\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_failover_without_no_node_is_not_restarted(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_RD "\n" EV_A "\n" EV_NONE "\n" EV_B, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_ms(&r, 800);
    ASSERT_EQ(1, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_EQ(1, st.n_active);
    ASSERT_STR_EQ("B", st.active[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_starved_child_back_on_the_head_is_not_restarted(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_RD "\n" EV_A "\n" EV_NN "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_ms(&r, 800);
    ASSERT_EQ(1, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("A", st.active[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_starved_child_with_half_the_head_is_restarted(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n" EV_A, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_AB, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 2, 1000));
    run_until_starts(&r, 2, 3000);
    run_ms(&r, 400);
    ASSERT_EQ(2, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_EQ(2, st.n_active);
    ASSERT_STR_EQ("A", st.active[0]);
    ASSERT_STR_EQ("B", st.active[1]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_starved_child_on_the_second_node_is_restarted(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n" EV_B, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_starts(&r, 2, 3000);
    run_ms(&r, 400);
    ASSERT_EQ(2, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("A", st.active[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void until_up_cb(firc_loop_t *loop, void *ud)
{
    rec_t *r = ud;
    firc_tun_state_t st = state_of(r->s, "a");
    if (starts_now() >= r->want_starts && st.status == FIRC_TUN_ST_UP &&
        (r->up_on == NULL || (st.n_active > 0 && strcmp(st.active[0], r->up_on) == 0))) {
        firc_loop_stop(loop);
    }
}

static void run_until_up_on_start(rec_t *r, int n, uint64_t deadline_ms)
{
    r->want_starts = n;
    int id = 0;
    firc_loop_add_timer(r->loop, 5, 5, until_up_cb, r, &id);
    run_ms(r, deadline_ms);
    firc_loop_del_timer(r->loop, id);
}

TEST a_second_recovery_inside_the_floor_is_not_restarted(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n" EV_C, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 5));
    run_until_up_on_start(&r, 2, 3000);
    run_ms(&r, 100);
    ASSERT_EQ(2, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("C", st.active[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_recovery_after_the_floor_is_restarted_again(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n" EV_C, 1);
    setenv("FAKE_RUN_2", EV_NN "\n" EV_RD "\n" EV_C "\nsleep 2.3\n" EV_NN "\n" EV_B, 1);
    setenv("FAKE_RUN_3", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 2));
    run_until_up_on_start(&r, 3, 10000);
    run_ms(&r, 100);
    ASSERT_EQ(3, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("A", st.active[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_no_node_from_a_run_that_ended_does_not_restart_the_next(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\nexit 1", 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_B, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 50));
    run_until_starts(&r, 2, 3000);
    run_ms(&r, 500);
    ASSERT_EQ(2, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("B", st.active[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_recovery_swallowed_by_the_floor_clears_the_starving(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n" EV_C, 1);
    setenv("FAKE_RUN_2", EV_NN "\n" EV_RD "\n" EV_C "\nsleep 2.3\n" EV_NONE "\n" EV_B, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 2));
    r.up_on = "B";
    run_until_up_on_start(&r, 2, 10000);
    run_ms(&r, 100);
    ASSERT_EQ(2, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("B", st.active[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_tunnel_with_fewer_links_than_slots_is_not_restarted(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, links_open(&r, g_abc, 1, 2, 1000));
    run_until_up_on_start(&r, 1, 3000);
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_now());
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST duplicate_links_do_not_hide_the_head(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n" EV_AB, 1);
    static char *aab[] = {"vless://u@h0:1#A", "vless://u@h0:1#A", "vless://u@h1:1#B"};
    static rec_t r;
    ASSERT_EQ(FIRC_OK, links_open(&r, aab, 3, 2, 1000));
    run_until_up_on_start(&r, 1, 3000);
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_EQ(2, st.n_active);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_unnumbered_node_is_not_the_head(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN "\n" EV_RD "\n{\"type\":\"active\",\"nodes\":[\"A\"]}", 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_up_on_start(&r, 2, 3000);
    run_ms(&r, 300);
    ASSERT_EQ(2, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void until_starved_cb(firc_loop_t *loop, void *ud)
{
    rec_t *r = ud;
    if (starts_now() >= r->want_starts && state_of(r->s, "a").status == FIRC_TUN_ST_NO_NODE) {
        firc_loop_stop(loop);
    }
}

static void run_until_starved_on_start(rec_t *r, int n, uint64_t deadline_ms)
{
    r->want_starts = n;
    int id = 0;
    firc_loop_add_timer(r->loop, 5, 5, until_starved_cb, r, &id);
    run_ms(r, deadline_ms);
    firc_loop_del_timer(r->loop, id);
}

TEST a_refused_head_link_is_not_part_of_the_head(void)
{
    env_setup("nodes");
    setenv("FAKE_REFUSE", "bad", 1);
    setenv("FAKE_EVENTS", EV_NN "\n" EV_A, 1);
    static char *links[] = {"vless://u@h0:1#A", "vless://u@bad:1#bad"};
    static rec_t r;
    ASSERT_EQ(FIRC_OK, links_open(&r, links, 2, 2, 1000));
    run_until_up_on_start(&r, 1, 3000);
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_now());
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST refusals_of_an_older_list_still_exclude_by_hash(void)
{
    env_setup("nodes");
    setenv("FAKE_REFUSE", "bad", 1);
    setenv("FAKE_NOACK", "1", 1);
    setenv("FAKE_EVENTS", EV_NN, 1);
    setenv("FAKE_AFTER", EV_A, 1);
    static char *links[] = {"vless://u@bad:1#bad", "vless://u@h0:1#A"};
    static char *next[] = {"vless://u@h0:1#A", "vless://u@bad:1#bad", "vless://u@h1:1#B"};
    static firc_tunnel_t t2;
    tun_init(&t2, "a", 0, next, 3);
    static firc_tunnels_t set2 = {.t = &t2, .n = 1};
    static rec_t r;
    ASSERT_EQ(FIRC_OK, links_open(&r, links, 2, 1, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    r.next = &set2;
    firc_loop_add_timer(r.loop, 10, 0, apply_cb, &r, NULL);
    run_ms(&r, 600);
    ASSERT_EQ(FIRC_OK, r.apply_rc);
    ASSERT_EQ(1, starts_now());
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_inbounds_ack_keeps_the_node_refusals(void)
{
    env_setup("nodes");
    setenv("FAKE_REFUSE", "bad", 1);
    setenv("FAKE_EVENTS", EV_NN, 1);
    setenv("FAKE_AFTER", EV_A, 1);
    static char *links[] = {"vless://u@h0:1#A", "vless://u@bad:1#bad"};
    static rec_t r;
    ASSERT_EQ(FIRC_OK, links_open(&r, links, 2, 2, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    firc_loop_add_timer(r.loop, 10, 0, inbounds_cb, &r, NULL);
    run_ms(&r, 600);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(1, starts_now());
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_starved_child_is_restarted_on_demand(void)
{
    env_setup("runs");
    log_to_file();
    setenv("FAKE_RUN_1", EV_NN60, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    run_until_starts(&r, 2, 3000);
    run_ms(&r, 300);
    ASSERT_EQ(2, starts_now());
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "INF tunvless0: the network changed, starting over\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_child_with_a_node_is_not_restarted_on_demand(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_up_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_child_that_has_not_starved_is_not_restarted_on_demand(void)
{
    env_setup("runs");
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_starts(&r, 1, 3000);
    run_ms(&r, 100);
    ASSERT_EQ(1, starts_now());
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_starved_child_that_lost_its_node_again_is_restarted_on_demand(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_RD "\n" EV_A "\n" EV_NN60, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    run_until_starts(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_active_that_arrives_while_terminating_does_not_restart_again(void)
{
    env_setup("runs");
    log_to_file();
    setenv("FAKE_STUBBORN_DEV", "tunvless0", 1);
    setenv("FAKE_RUN_1",
           EV_NN60 "\nsleep 1\n" EV_RD "\n{\"type\":\"active\",\"nodes\":[\"B\",\"C\"],\"index\":[1,2]}\n" EV_NN60
                   "\n{\"type\":\"node_up\",\"node\":\"B\",\"index\":1}\n{\"type\":\"node_down\",\"node\":\"C\","
                   "\"why\":\"x\",\"index\":2}",
           1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 400));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    r.up_on = "A";
    run_until_up_on_start(&r, 2, 6000);
    ASSERT_EQ(2, starts_now());
    ASSERT_EQ(1, r.n_ready);
    ASSERT_EQ(1, r.n_nn);
    ASSERT_EQ(0, r.n_nup);
    ASSERT_EQ(0, r.n_down);
    ASSERT(r.n_up_hist > 0);
    for (int i = 0; i < r.n_up_hist; i++) {
        ASSERT_STR_EQ("A", r.up_hist[i]);
    }
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "INF tunvless0: the network changed, starting over\n"));
    ASSERT_EQ(0, count_of(log, "nodes answer again"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_starved_child_in_backoff_is_not_restarted_on_demand(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN60 "\nexit 1", 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_B, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 300));
    run_until_backoffs(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, state_of(r.s, "a").status);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_now());
    run_until_starts(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void run_to(rec_t *r, int64_t since, int64_t ms)
{
    int64_t left = since + ms - now_ms();
    if (left > 0) {
        run_ms(r, (uint64_t)left);
    }
}

TEST a_burst_of_network_changes_restarts_once_after_it_settles(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN60, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 750));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    firc_tunsup_net_changed(r.s);
    run_ms(&r, 300);
    firc_tunsup_net_changed(r.s);
    run_ms(&r, 300);
    firc_tunsup_net_changed(r.s);
    int64_t last = now_ms();
    run_ms(&r, 300);
    int quiet_starts = starts_now();
    if (now_ms() - last >= 1400) {
        SKIPm("the look after the burst came too late");
    }
    ASSERT_EQ(1, quiet_starts);
    run_until_starts(&r, 2, 4000);
    ASSERT_EQ(2, starts_now());
    ASSERT(now_ms() - last >= 1480);
    run_ms(&r, 600);
    ASSERT_EQ(2, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_child_about_to_look_again_is_left_alone(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 2000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    run_ms(&r, 200);
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN6, 1);
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 2000));
    run_until_starved_on_start(&r, 1, 3000);
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, st.status);
    size_t n = firc_tunsup_restart_starved(r.s);
    if (now_ms() - st.since_ms >= 1800) {
        SKIPm("the demand came too long after no_node");
    }
    ASSERT_EQ(1, n);
    run_until_starts(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static int stdin_nets(void)
{
    static char buf[1 << 18];
    if (file_size(g_stdin) >= sizeof buf) {
        return -1;
    }
    read_file(g_stdin, buf, sizeof buf);
    int n = 0;
    for (const char *p = buf; *p != 0;) {
        if (strncmp(p, "net\n", 4) == 0) {
            n++;
        }
        const char *nl = strchr(p, '\n');
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
    return n;
}

TEST a_network_change_sends_net_to_a_tunnel_that_holds_its_nodes(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 750));
    run_until_up_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    firc_tunsup_net_changed(r.s);
    run_ms(&r, 300);
    firc_tunsup_net_changed(r.s);
    run_ms(&r, 300);
    firc_tunsup_net_changed(r.s);
    run_ms(&r, 2300);
    ASSERT_EQ(1, stdin_nets());
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_starved_tunnel_restarted_by_the_pass_gets_no_net(void)
{
    env_setup("runs");
    setenv("FAKE_STDIN_APPEND", "1", 1);
    setenv("FAKE_STUBBORN_DEV", "tunvless0", 1);
    setenv("FAKE_RUN_1", EV_RD "\n" EV_NN60, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 750));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    firc_tunsup_net_changed(r.s);
    run_until_up_on_start(&r, 2, 9000);
    run_ms(&r, 500);
    ASSERT_EQ(2, starts_now());
    ASSERT_EQ(0, stdin_nets());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_tunnel_in_its_start_pass_gets_net_on_ready(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", "sleep 8\n" EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 750));
    run_until_starts(&r, 1, 3000);
    firc_tunsup_net_changed(r.s);
    run_ms(&r, 1900);
    ASSERT_FALSE(firc_tunsup_ready(r.s, "a"));
    ASSERT_EQ(0, stdin_nets());
    run_until_up_on_start(&r, 1, 12000);
    run_ms(&r, 500);
    ASSERT_EQ(1, stdin_nets());
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_net_owed_by_a_child_restarted_before_ready_is_dropped(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", "sleep 2.5\n" EV_RD "\n" EV_A, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 750));
    run_until_starts(&r, 1, 3000);
    firc_tunsup_net_changed(r.s);
    int64_t since = now_ms();
    run_ms(&r, 1900);
    ASSERT_FALSE(firc_tunsup_ready(r.s, "a"));
    if (now_ms() - since >= 2400) {
        SKIPm("the settle came too close to ready");
    }
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "a"));
    run_until_up_on_start(&r, 2, 5000);
    run_ms(&r, 500);
    ASSERT_EQ(2, starts_now());
    ASSERT_EQ(0, stdin_nets());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

#define TAIL_LINES 8192

static char g_tail[TAIL_LINES * 24];
static size_t g_tail_len;

static void tail_wake_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_WAKE, g_tail, g_tail_len, NULL, 0);
    firc_tunsup_net_changed(r->s);
}

TEST net_is_skipped_while_stdin_has_a_pending_tail(void)
{
    env_setup("runs");
    g_tail_len = 0;
    for (unsigned i = 0; i < TAIL_LINES; i++) {
        g_tail_len += (size_t)snprintf(g_tail + g_tail_len, sizeof g_tail - g_tail_len, "vless://u@h%u:1#t\n", i);
    }
    setenv("FAKE_RUN_1", EV_RD "\n" EV_A "\nsleep 2", 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 300));
    run_until_up_on_start(&r, 1, 3000);
    firc_loop_add_timer(r.loop, 10, 0, tail_wake_cb, &r, NULL);
    run_ms(&r, 900);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERTm("fixture: the wake was still pending at the settle", file_size(g_stdin) < g_tail_len);
    for (int64_t end = now_ms() + 6000; file_size(g_stdin) <= g_tail_len && now_ms() < end;) {
        run_ms(&r, 50);
    }
    run_ms(&r, 300);
    ASSERT(file_size(g_stdin) > g_tail_len);
    ASSERT_EQ(0, stdin_nets());
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_tunnel_gets_no_net(void)
{
    env_setup("desync");
    firc_tunnel_t t;
    tun_init(&t, "a", 0, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 300);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_tunsup_net_changed(r.s);
    run_ms(&r, 1200);
    ASSERT_EQ(0, stdin_nets());
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static int64_t start_gap(rec_t *r, int n, int64_t since, uint64_t deadline_ms)
{
    run_until_starts(r, n, deadline_ms);
    return now_ms() - since;
}

static const char *const g_ab_ids[2] = {"a", "b"};

static void watch_sync(rec_t *r)
{
    for (int k = 0; k < 2; k++) {
        r->seq_seen[k] = firc_tunsup_started(r->s, g_ab_ids[k]);
        r->n_at[k] = 0;
    }
}

static void seq_cb(firc_loop_t *loop, void *ud)
{
    rec_t *r = ud;
    int64_t now = now_ms();
    for (int k = 0; k < 2; k++) {
        uint64_t q = firc_tunsup_started(r->s, g_ab_ids[k]);
        if (q != r->seq_seen[k] && r->n_at[k] < 8) {
            r->at[k][r->n_at[k]++] = now;
        }
        r->seq_seen[k] = q;
    }
    if (r->want_k >= 0 && r->n_at[r->want_k] >= r->want_at) {
        firc_loop_stop(loop);
    }
}

static void watch_restarts(rec_t *r)
{
    watch_sync(r);
    r->want_k = -1;
    int id = 0;
    firc_loop_add_timer(r->loop, 2, 2, seq_cb, r, &id);
}

static int64_t run_until_restart(rec_t *r, int k, int n, uint64_t deadline_ms)
{
    r->want_k = k;
    r->want_at = n;
    if (r->n_at[k] < n) {
        run_ms(r, deadline_ms);
    }
    r->want_k = -1;
    return r->n_at[k] >= n ? r->at[k][n - 1] : -1;
}

static void cond_cb(firc_loop_t *loop, void *ud)
{
    rec_t *r = ud;
    if (r->cond(r)) {
        firc_loop_stop(loop);
    }
}

static void run_until_cond(rec_t *r, bool (*cond)(const rec_t *r), uint64_t deadline_ms)
{
    r->cond = cond;
    int id = 0;
    firc_loop_add_timer(r->loop, 5, 5, cond_cb, r, &id);
    if (!cond(r)) {
        run_ms(r, deadline_ms);
    }
    firc_loop_del_timer(r->loop, id);
}

TEST the_floor_doubles_while_the_tunnel_stays_starved(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 40));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t b = now_ms();
    watch_restarts(&r);
    run_until_starved_on_start(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    ASSERT(now_ms() - b < 25 * 40);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    int64_t at = run_until_restart(&r, 0, 1, 60 * 40);
    ASSERT(at > 0);
    ASSERT(at - b >= 29 * 40 && at - b <= 45 * 40);
    b = at;
    run_until_starved_on_start(&r, 3, 3000);
    run_to(&r, b, 31 * 40);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    at = run_until_restart(&r, 0, 2, 90 * 40);
    ASSERT(at > 0);
    ASSERT(at - b >= 59 * 40 && at - b <= 75 * 40);
    run_until_starts(&r, 4, 3000);
    ASSERT_EQ(4, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST the_floor_stops_at_three_hundred(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 4));
    static const int64_t gap[] = {0, 40, 70, 130, 250};
    int64_t b = 0;
    for (int k = 0; k < 5; k++) {
        run_until_starved_on_start(&r, k + 1, 3000);
        ASSERT_EQ(k + 1, starts_now());
        run_to(&r, b, gap[k] * 4);
        ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
        b = now_ms();
    }
    run_until_starved_on_start(&r, 6, 3000);
    ASSERT_EQ(6, starts_now());
    run_to(&r, b, 240 * 4);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    int64_t late = start_gap(&r, 7, b, 3000);
    ASSERT_EQ(7, starts_now());
    ASSERT(late >= 299 * 4 && late <= 400 * 4);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void until_starved_after_a_cb(firc_loop_t *loop, void *ud)
{
    rec_t *r = ud;
    if (starts_now() >= r->want_starts && up_held(r, "A") && state_of(r->s, "a").status == FIRC_TUN_ST_NO_NODE) {
        firc_loop_stop(loop);
    }
}

TEST after_a_node_the_floor_starts_from_thirty_again(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_3", EV_RD "\n" EV_A "\nsleep 2\n" EV_NN600, 1);
    setenv("FAKE_RUN_4", EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 50));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t b = now_ms();
    run_until_starved_on_start(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    run_to(&r, b, 31 * 50);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    b = now_ms();
    r.want_starts = 3;
    int id = 0;
    firc_loop_add_timer(r.loop, 5, 5, until_starved_after_a_cb, &r, &id);
    run_ms(&r, 6000);
    firc_loop_del_timer(r.loop, id);
    ASSERT_EQ(3, starts_now());
    ASSERT(up_held(&r, "A"));
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    ASSERT(now_ms() - b < 55 * 50);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    b = now_ms();
    run_until_starved_on_start(&r, 4, 3000);
    ASSERT_EQ(4, starts_now());
    run_to(&r, b, 15 * 50);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    int64_t gap = start_gap(&r, 5, b, 60 * 50);
    ASSERT_EQ(5, starts_now());
    ASSERT(gap >= 29 * 50 && gap <= 45 * 50);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_stopped_supervisor_drops_the_settle(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN60, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 100));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    firc_tunsup_net_changed(r.s);
    firc_tunsup_stop(r.s, 1000);
    firc_tunsup_free(r.s);
    r.s = NULL;
    run_ms(&r, 600);
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void until_both_cb(firc_loop_t *loop, void *ud)
{
    rec_t *r = ud;
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    if (count_starts(buf, "tunvless0") >= r->want_starts && count_starts(buf, "tunvless1") >= r->want_starts &&
        state_of(r->s, "a").status == FIRC_TUN_ST_NO_NODE && state_of(r->s, "b").status == FIRC_TUN_ST_NO_NODE) {
        firc_loop_stop(loop);
    }
}

static void run_until_both_starved(rec_t *r, int n, uint64_t deadline_ms)
{
    r->want_starts = n;
    int id = 0;
    firc_loop_add_timer(r->loop, 5, 5, until_both_cb, r, &id);
    run_ms(r, deadline_ms);
    firc_loop_del_timer(r->loop, id);
}

TEST two_starved_tunnels_are_both_restarted(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN60, 1);
    firc_tunnel_t t[2];
    tun_init(&t[0], "a", 0, g_abc, 3);
    tun_init(&t[1], "b", 1, g_abc, 3);
    firc_tunnels_t set = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_both_starved(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "b").status);
    ASSERT_EQ(2, firc_tunsup_restart_starved(r.s));
    run_until_both_starved(&r, 2, 3000);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless0"));
    ASSERT_EQ(2, count_starts(buf, "tunvless1"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_retired_starved_tunnel_is_not_restarted(void)
{
    env_setup("runs");
    log_to_file();
    setenv("FAKE_STUBBORN_DEV", "tunvless0", 1);
    setenv("FAKE_RUN_1", EV_NN60, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(r.s, "a").status);
    firc_tunnels_t none = {.t = NULL, .n = 0};
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &none, NULL, NULL));
    run_ms(&r, 100);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(0, signal_child(nth_pid(buf, "tunvless0", 0), 0));
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    run_ms(&r, 300);
    ASSERT_EQ(1, starts_now());
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "the network changed"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_node_held_for_a_moment_does_not_reset_the_floor(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_RD "\n" EV_A "\n" EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 50));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t b = now_ms();
    watch_restarts(&r);
    run_until_starved_on_start(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    ASSERT(up_held(&r, "A"));
    run_to(&r, b, 15 * 50);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    int64_t at = run_until_restart(&r, 0, 1, 60 * 50);
    ASSERT(at > 0);
    ASSERT(at - b >= 29 * 50 && at - b <= 45 * 50);
    b = at;
    run_until_starved_on_start(&r, 3, 3000);
    ASSERT(up_held(&r, "A"));
    run_to(&r, b, 31 * 50);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    at = run_until_restart(&r, 0, 2, 90 * 50);
    ASSERT(at > 0);
    ASSERT(at - b >= 59 * 50 && at - b <= 75 * 50);
    run_until_starts(&r, 4, 3000);
    ASSERT_EQ(4, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_change_refused_by_the_floor_is_served_when_it_ends(void)
{
    env_setup("runs");
    log_to_file();
    setenv("FAKE_RUN_1", EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 30));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t b = now_ms();
    watch_restarts(&r);
    run_until_starved_on_start(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    run_to(&r, b, 10 * 30);
    firc_tunsup_net_changed(r.s);
    run_to(&r, b, 20 * 30);
    ASSERT_EQ(0, r.n_at[0]);
    ASSERT_EQ(2, starts_now());
    int64_t at = run_until_restart(&r, 0, 1, 50 * 30);
    ASSERT(at > 0);
    ASSERT(at - b >= 29 * 30);
    ASSERT(at - b <= 55 * 30);
    run_to(&r, b, 100 * 30);
    ASSERT_EQ(1, r.n_at[0]);
    ASSERT_EQ(3, starts_now());
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(2, count_of(log, "INF tunvless0: the network changed, starting over\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static int b_starts(void)
{
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    return count_starts(buf, "tunvless1");
}

static bool a_up_twice(const rec_t *r)
{
    return starts_now() >= 2 && state_of(r->s, "a").status == FIRC_TUN_ST_UP;
}

static bool b_starved_once(const rec_t *r)
{
    return b_starts() >= 1 && state_of(r->s, "b").status == FIRC_TUN_ST_NO_NODE;
}

static bool b_up_once(const rec_t *r)
{
    return b_starts() >= 1 && state_of(r->s, "b").status == FIRC_TUN_ST_UP;
}

static bool b_starved(const rec_t *r)
{
    return state_of(r->s, "b").status == FIRC_TUN_ST_NO_NODE;
}

static bool both_starved_again(const rec_t *r)
{
    return b_starts() >= 2 && state_of(r->s, "a").status == FIRC_TUN_ST_NO_NODE &&
           state_of(r->s, "b").status == FIRC_TUN_ST_NO_NODE;
}

static firc_tunnel_t g_ab_t[2];

static firc_err_t ab_open(rec_t *r, int second_ms)
{
    tun_init(&g_ab_t[0], "a", 0, g_abc, 3);
    tun_init(&g_ab_t[1], "b", 1, g_abc, 3);
    firc_tunnels_t one = {.t = g_ab_t, .n = 1};
    rec_open(r);
    firc_tunsup_set_second_ms_for_test(r->s, second_ms);
    return firc_tunsup_apply(r->s, &one, NULL, NULL);
}

static firc_err_t ab_add_b(rec_t *r)
{
    firc_tunnels_t two = {.t = g_ab_t, .n = 2};
    return firc_tunsup_apply(r->s, &two, NULL, NULL);
}

TEST one_change_does_not_keep_two_dead_tunnels_restarting(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A "\nsleep 1\n" EV_NN600, 1);
    setenv("FAKE_RUN_3", EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, ab_open(&r, 80));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t t0 = now_ms();
    watch_restarts(&r);
    run_until_cond(&r, a_up_twice, 3000);
    ASSERT(a_up_twice(&r));
    ASSERT_EQ(FIRC_OK, ab_add_b(&r));
    run_until_cond(&r, b_starved_once, 3000);
    ASSERT(b_starved_once(&r));
    run_to(&r, t0, 6 * 80);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t t1 = now_ms();
    watch_sync(&r);
    run_until_cond(&r, both_starved_again, 3000);
    ASSERT(both_starved_again(&r));
    run_to(&r, t0, 16 * 80);
    ASSERT(now_ms() - t0 <= 24 * 80);
    firc_tunsup_net_changed(r.s);
    int64_t ra = run_until_restart(&r, 0, 1, 60 * 80);
    int64_t rb = run_until_restart(&r, 1, 1, 60 * 80);
    ASSERT(ra > 0 && rb > 0);
    ASSERT(ra - t0 >= 29 * 80 && ra - t0 <= 40 * 80);
    ASSERT(rb - t1 >= 29 * 80 && rb - t1 <= 40 * 80);
    run_to(&r, rb, 70 * 80);
    ASSERT_EQ(1, r.n_at[0]);
    ASSERT_EQ(1, r.n_at[1]);
    ASSERT_EQ(3, starts_now());
    ASSERT_EQ(3, b_starts());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_tunnel_that_starved_after_the_change_is_not_served_by_it(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", EV_NN600, 1);
    setenv("FAKE_RUN_3", EV_RD "\n" EV_A "\nsleep 0.6\n" EV_NN600, 1);
    setenv("FAKE_RUN_4", EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, ab_open(&r, 40));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t t0 = now_ms();
    run_until_starved_on_start(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    ASSERT_EQ(FIRC_OK, ab_add_b(&r));
    watch_restarts(&r);
    run_until_cond(&r, b_up_once, 3000);
    ASSERT(b_up_once(&r));
    run_to(&r, t0, 8 * 40);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "b").status);
    firc_tunsup_net_changed(r.s);
    run_until_cond(&r, b_starved, 3000);
    ASSERT(b_starved(&r));
    ASSERT(now_ms() - t0 <= 27 * 40);
    int64_t ra = run_until_restart(&r, 0, 1, 40 * 40);
    ASSERT(ra > 0);
    ASSERT(ra - t0 >= 29 * 40 && ra - t0 <= 45 * 40);
    run_ms(&r, 8 * 40);
    ASSERT_EQ(1, r.n_at[0]);
    ASSERT_EQ(0, r.n_at[1]);
    ASSERT_EQ(1, b_starts());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static bool nn_reached(const rec_t *r)
{
    return r->n_nn >= r->want_starts;
}

static void run_until_nn(rec_t *r, int n, uint64_t deadline_ms)
{
    r->want_starts = n;
    run_until_cond(r, nn_reached, deadline_ms);
}

static enum greatest_test_res floor_after_a_hold(const char *run2, const char *run3, size_t want)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", run2, 1);
    setenv("FAKE_RUN_3", run3, 1);
    setenv("FAKE_RUN_4", EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 20));
    run_until_nn(&r, 1, 3000);
    ASSERT_EQ(1, r.n_nn);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    run_until_nn(&r, 2, 4000);
    ASSERT_EQ(2, r.n_nn);
    ASSERT(up_held(&r, "A"));
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t b = now_ms();
    run_until_nn(&r, 3, 3000);
    ASSERT_EQ(3, r.n_nn);
    run_to(&r, b, 31 * 20);
    ASSERT_EQ(want, firc_tunsup_restart_starved(r.s));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_node_after_the_change_cancels_what_it_owed(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", EV_NN600 "\nsleep 0.6\n" EV_RD "\n" EV_A "\nsleep 0.2\n" EV_NN600, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 40));
    run_until_nn(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t t0 = now_ms();
    watch_restarts(&r);
    run_until_nn(&r, 2, 3000);
    ASSERT_EQ(2, r.n_nn);
    run_to(&r, t0, 8 * 40);
    firc_tunsup_net_changed(r.s);
    run_until_nn(&r, 3, 3000);
    ASSERT_EQ(3, r.n_nn);
    ASSERT(up_held(&r, "A"));
    ASSERT(now_ms() - t0 <= 27 * 40);
    run_to(&r, t0, 40 * 40);
    ASSERT_EQ(0, r.n_at[0]);
    ASSERT_EQ(2, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_hold_counts_from_the_first_node_of_the_run(void)
{
    CHECK_CALL(floor_after_a_hold(EV_RD "\n" EV_A "\nsleep 0.4\n" EV_AB "\nsleep 0.4\n" EV_NN600, EV_NN600, 1));
    PASS();
}

TEST a_short_hold_ended_by_an_exit_does_not_reset_the_floor(void)
{
    CHECK_CALL(floor_after_a_hold(EV_RD "\n" EV_A "\nsleep 0.1\nexit 1", "sleep 0.8\n" EV_NN600, 0));
    PASS();
}

TEST a_long_hold_ended_by_an_exit_resets_the_floor(void)
{
    CHECK_CALL(floor_after_a_hold(EV_RD "\n" EV_A "\nsleep 0.8\nexit 1", EV_NN600, 1));
    PASS();
}

TEST an_empty_active_ends_the_hold(void)
{
    CHECK_CALL(floor_after_a_hold(EV_RD "\n" EV_A "\nsleep 0.1\n" EV_NONE "\nsleep 0.8\n" EV_NN600, EV_NN600, 0));
    PASS();
}

TEST a_run_started_on_demand_still_expects_the_head(void)
{
    env_setup("runs");
    log_to_file();
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_C, 1);
    setenv("FAKE_RUN_3", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    r.up_on = "A";
    run_until_up_on_start(&r, 3, 6000);
    run_ms(&r, 300);
    ASSERT_EQ(3, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("A", st.active[0]);
    ASSERT_FALSE(up_held(&r, "C"));
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(1, count_of(log, "INF tunvless0: nodes answer again, starting over from the first\n"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_run_started_on_demand_that_takes_the_head_stays(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    r.up_on = "A";
    run_until_up_on_start(&r, 2, 3000);
    run_ms(&r, 300);
    ASSERT_EQ(2, starts_now());
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_run_started_on_demand_with_part_of_the_head_stays(void)
{
    env_setup("runs");
    log_to_file();
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", EV_RD "\n" EV_A "\nsleep 0.2\n" EV_AB, 1);
    setenv("FAKE_RUN_3", EV_RD "\n" EV_AB, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 2, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    r.up_on = "A";
    run_until_up_on_start(&r, 2, 3000);
    run_ms(&r, 800);
    ASSERT_EQ(2, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_EQ(2, st.n_active);
    ASSERT_STR_EQ("A", st.active[0]);
    ASSERT_STR_EQ("B", st.active[1]);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT_EQ(0, count_of(log, "nodes answer again"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_run_started_on_demand_that_starves_itself_needs_the_whole_head(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", EV_NN600 "\n" EV_RD "\n" EV_A, 1);
    setenv("FAKE_RUN_3", EV_RD "\n" EV_AB, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 2, 1000));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    run_until_starts(&r, 3, 3000);
    run_ms(&r, 800);
    ASSERT_EQ(3, starts_now());
    firc_tun_state_t st = state_of(r.s, "a");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_EQ(2, st.n_active);
    ASSERT_STR_EQ("B", st.active[1]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_run_started_on_demand_waits_for_its_own_no_node(void)
{
    env_setup("runs");
    setenv("FAKE_RUN_1", EV_NN600, 1);
    setenv("FAKE_RUN_2", EV_RD, 1);
    static rec_t r;
    ASSERT_EQ(FIRC_OK, abc_open(&r, 1, 40));
    run_until_starved_on_start(&r, 1, 3000);
    ASSERT_EQ(1, firc_tunsup_restart_starved(r.s));
    int64_t b = now_ms();
    run_until_starts(&r, 2, 3000);
    ASSERT_EQ(2, starts_now());
    run_to(&r, b, 31 * 40);
    ASSERT_EQ(0, firc_tunsup_restart_starved(r.s));
    run_ms(&r, 300);
    ASSERT_EQ(2, starts_now());
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

#define DSY_NOW 1000

static char g_dsy_ev[8192];

static void dsy_line(int i, int id, unsigned wins, unsigned losses, long at)
{
    size_t off = strlen(g_dsy_ev);
    char sid[16] = "none";
    if (id > 0) {
        snprintf(sid, sizeof sid, "golden:%d", id);
    }
    snprintf(g_dsy_ev + off, sizeof g_dsy_ev - off,
             "%s{\"type\":\"dsy\",\"key\":\"k%d.example\",\"id\":\"%s\",\"wins\":%u,\"losses\":%u,\"at\":%ld,"
             "\"keys\":99}",
             off > 0 ? "\n" : "", i, sid, wins, losses, at);
}

static void dsy_raw(const char *line)
{
    size_t off = strlen(g_dsy_ev);
    snprintf(g_dsy_ev + off, sizeof g_dsy_ev - off, "%s%s", off > 0 ? "\n" : "", line);
}

typedef struct {
    rec_t *r;
    const char *key;
    size_t n;
} dsy_wait_t;

static void dsy_cb(firc_loop_t *loop, void *ud)
{
    dsy_wait_t *w = ud;
    static firc_dsy_entry_t e[FIRC_TUN_DSY_KEEP];
    size_t n = firc_tunsup_desync_snapshot(w->r->s, "a", e, FIRC_TUN_DSY_KEEP, DSY_NOW);
    if (n == w->n && (w->key == NULL || (n > 0 && strcmp(e[0].key, w->key) == 0))) {
        firc_loop_stop(loop);
    }
}

static void run_until_dsy(rec_t *r, size_t n, const char *last_key, uint64_t deadline_ms)
{
    dsy_wait_t w = {r, last_key, n};
    int id = 0;
    firc_loop_add_timer(r->loop, 10, 10, dsy_cb, &w, &id);
    run_ms(r, deadline_ms);
    firc_loop_del_timer(r->loop, id);
}

static void desync_one(firc_tunnel_t *t, firc_tunnels_t *set)
{
    tun_init(t, "a", 4, NULL, 0);
    t->desync = true;
    set->t = t;
    set->n = 1;
}

TEST snapshot_keeps_last_32(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    for (int i = 0; i <= 32; i++) {
        dsy_line(i, i % 46, (unsigned)i, 1, 1000L + i);
    }
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 32, "k32.example", 3000);
    static firc_dsy_entry_t e[40];
    ASSERT_EQ(32, firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW));
    ASSERT_STR_EQ("k1.example", e[31].key);
    ASSERT_STR_EQ("golden:1", e[31].strategy);
    ASSERT_EQ(1u, e[31].wins);
    ASSERT_EQ(1001, e[31].at);
    ASSERT_STR_EQ("k32.example", e[0].key);
    ASSERT_STR_EQ("golden:32", e[0].strategy);
    ASSERT_EQ(32u, e[0].wins);
    ASSERT_EQ(1u, e[0].losses);
    ASSERT_EQ(1032, e[0].at);
    for (int i = 0; i < 32; i++) {
        char want[32];
        snprintf(want, sizeof want, "k%d.example", 32 - i);
        ASSERT_STR_EQ(want, e[i].key);
    }
    memset(e, 0, sizeof e);
    ASSERT_EQ(3, firc_tunsup_desync_snapshot(r.s, "a", e, 3, DSY_NOW));
    ASSERT_STR_EQ("k30.example", e[2].key);
    ASSERT_STR_EQ("", e[3].key);
    ASSERT_EQ(0, firc_tunsup_desync_count(r.s, "b"));
    ASSERT_EQ(0, firc_tunsup_desync_snapshot(r.s, "b", e, 40, DSY_NOW));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

typedef struct {
    firc_loop_t *loop;
    int calls;
    int stop_at;
    firc_err_t err[4];
    size_t n[4];
    firc_dsy_entry_t rows[4][4];
} asked_t;

typedef struct {
    asked_t *a;
    int i;
} asked_one_t;

static void on_asked(firc_err_t err, const firc_dsy_entry_t *rows, size_t n, void *ud)
{
    asked_one_t *o = ud;
    asked_t *a = o->a;
    a->calls++;
    a->err[o->i] = err;
    a->n[o->i] = n;
    for (size_t k = 0; k < n && k < 4; k++) {
        a->rows[o->i][k] = rows[k];
    }
    if (a->calls >= a->stop_at) {
        firc_loop_stop(a->loop);
    }
}

static void desync_up(rec_t *r, asked_t *a, int stop_at, const char *first_key)
{
    static firc_tunnel_t t;
    static firc_tunnels_t set;
    desync_one(&t, &set);
    rec_open(r);
    memset(a, 0, sizeof *a);
    a->loop = r->loop;
    a->stop_at = stop_at;
    firc_tunsup_apply(r->s, &set, NULL, NULL);
    run_until_dsy(r, 1, first_key, 3000);
}

#define EV_DSY_K "{\"type\":\"dsy\",\"key\":\"k.example\",\"id\":\"golden:3\",\"wins\":4,\"losses\":1,\"at\":100,\"keys\":1024}"
#define ROW(req, key) "{\"type\":\"dsyrow\",\"req\":" #req ",\"key\":\"" key "\",\"id\":\"golden:5\",\"wins\":2,\"losses\":1,\"at\":7}\n"
#define END(req, n) "{\"type\":\"dsyend\",\"req\":" #req ",\"count\":" #n "}"

TEST a_full_list_is_answered_beside_the_kept_rows(void)
{
    env_setup("desync");
    setenv("FAKE_EVENTS", EV_DSY_K, 1);
    setenv("FAKE_ASK_1", "rows 1024\n" END(1, 1024), 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 1, "k.example");
    asked_one_t o = {&a, 0};
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &o));
    ASSERT_EQ(0, a.calls);
    run_ms(&r, 5000);
    ASSERT_EQ(1, a.calls);
    ASSERT_EQ(FIRC_OK, a.err[0]);
    ASSERT_EQ(1024, a.n[0]);
    ASSERT_STR_EQ("n3.a-usual-length.example", a.rows[0][3].key);
    ASSERT_STR_EQ("golden:7", a.rows[0][3].strategy);
    ASSERT_EQ(3u, a.rows[0][3].wins);
    ASSERT_EQ(1u, a.rows[0][3].losses);
    ASSERT_EQ(1700000000, a.rows[0][3].at);
    ASSERT_EQ(FIRC_DSY_VIA_DESYNC, a.rows[0][3].via);
    static firc_dsy_entry_t e[40];
    ASSERT_EQ(1, firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW));
    ASSERT_STR_EQ("k.example", e[0].key);
    ASSERT_EQ(1024, firc_tunsup_desync_count(r.s, "a"));
    char in[512];
    read_file(g_stdin, in, sizeof in);
    ASSERT(strstr(in, "\nlist 1\n") != NULL);
    rec_close(&r);
    ASSERT_EQ(1, a.calls);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST two_lists_at_once_are_told_apart(void)
{
    env_setup("desync");
    setenv("FAKE_EVENTS", EV_DSY_K, 1);
    setenv("FAKE_ASK_1", ROW(1, "a1.example"), 1);
    setenv("FAKE_ASK_2", ROW(2, "b1.example") ROW(1, "a2.example") ROW(9, "c1.example") ROW(2, "b2.example") END(2, 2) "\n"
           ROW(1, "a3.example") ROW(2, "b3.example") END(1, 3), 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 2, "k.example");
    asked_one_t one = {&a, 0}, two = {&a, 1};
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &one));
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &two));
    run_ms(&r, 5000);
    ASSERT_EQ(2, a.calls);
    ASSERT_EQ(FIRC_OK, a.err[0]);
    ASSERT_EQ(FIRC_OK, a.err[1]);
    ASSERT_EQ(3, a.n[0]);
    ASSERT_STR_EQ("a1.example", a.rows[0][0].key);
    ASSERT_STR_EQ("a2.example", a.rows[0][1].key);
    ASSERT_STR_EQ("a3.example", a.rows[0][2].key);
    ASSERT_EQ(2, a.n[1]);
    ASSERT_STR_EQ("b1.example", a.rows[1][0].key);
    ASSERT_STR_EQ("b2.example", a.rows[1][1].key);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_list_longer_than_the_memory_is_cut(void)
{
    env_setup("desync");
    setenv("FAKE_EVENTS", EV_DSY_K, 1);
    setenv("FAKE_ASK_1", "rows 1030\n" END(1, 1030), 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 1, "k.example");
    asked_one_t o = {&a, 0};
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &o));
    run_ms(&r, 5000);
    ASSERT_EQ(1, a.calls);
    ASSERT_EQ(FIRC_TUN_DSY_MAX, a.n[0]);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_silent_child_times_the_list_out(void)
{
    env_setup("desync");
    setenv("FAKE_EVENTS", EV_DSY_K, 1);
    setenv("FAKE_ASK_1", ROW(1, "a1.example"), 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 1, "k.example");
    firc_tunsup_set_second_ms_for_test(r.s, 100);
    asked_one_t o = {&a, 0};
    int64_t t0 = now_ms();
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &o));
    run_ms(&r, 5000);
    int64_t took = now_ms() - t0;
    ASSERT_EQ(1, a.calls);
    ASSERT_EQ(FIRC_ERR_TIMEOUT, a.err[0]);
    ASSERT(took >= 290 && took < 3000);
    rec_close(&r);
    ASSERT_EQ(1, a.calls);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

typedef struct {
    firc_loop_t *loop;
    int calls;
    firc_err_t err;
    size_t n;
    firc_tun_flow_t rows[4];
} flowed_t;

static void on_flows(firc_err_t err, firc_tun_flow_t *rows, size_t n, void *ud)
{
    flowed_t *f = ud;
    f->calls++;
    f->err = err;
    f->n = n;
    for (size_t k = 0; k < n && k < 4; k++) {
        f->rows[k] = rows[k];
    }
    free(rows);
    firc_loop_stop(f->loop);
}

#define FLOW(req, rest) "flow " #req " tcp 192.168.1.10 50001 198.18.0.5 443 " rest "\n"

TEST a_flow_list_names_each_flow_s_node_by_its_list_position(void)
{
    env_setup("nodes");
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"x\"],\"index\":[0]}", 1);
    setenv("FAKE_ASK_1", FLOW(1, "node 1") FLOW(2, "node 0") FLOW(1, "node 7")
           "flow 1 udp fd00::2 4433 2001:db8::7 443 node 0\n"
           "{\"type\":\"flowend\",\"req\":1,\"count\":3}", 1);
    char *l1[] = {"vless://u@h0:1#x", "vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 3, l1, 3);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &g_set1, NULL, NULL));
    run_ms(&r, 400);
    static flowed_t f;
    memset(&f, 0, sizeof f);
    f.loop = r.loop;
    ASSERT_EQ(FIRC_OK, firc_tunsup_flows_ask(r.s, "a", 300, on_flows, &f));
    run_ms(&r, 2000);
    ASSERT_EQ(1, f.calls);
    ASSERT_EQ(FIRC_OK, f.err);
    ASSERT_EQ(3, f.n);
    ASSERT_EQ(2, f.rows[0].pos);
    ASSERT(!f.rows[0].udp);
    ASSERT_EQ(4, f.rows[0].src.len);
    ASSERT_EQ(10, f.rows[0].src.b[3]);
    ASSERT_EQ(50001, f.rows[0].sport);
    ASSERT_EQ(5, f.rows[0].dst.b[3]);
    ASSERT_EQ(443, f.rows[0].dport);
    ASSERT_EQ(-1, f.rows[1].pos);
    ASSERT(f.rows[2].udp);
    ASSERT_EQ(16, f.rows[2].src.len);
    ASSERT_EQ(4433, f.rows[2].sport);
    ASSERT_EQ(0, f.rows[2].pos);
    char in[512];
    read_file(g_stdin, in, sizeof in);
    ASSERT(strstr(in, "\nflows 1\n") != NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_flow_list_carries_strategies_and_the_fallback(void)
{
    env_setup("desync");
    setenv("FAKE_EVENTS", EV_DSY_K, 1);
    setenv("FAKE_ASK_1", FLOW(1, "strategy golden:7") FLOW(1, "fallback") "{\"type\":\"flowend\",\"req\":1,\"count\":2}", 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 1, "k.example");
    static flowed_t f;
    memset(&f, 0, sizeof f);
    f.loop = r.loop;
    ASSERT_EQ(FIRC_OK, firc_tunsup_flows_ask(r.s, "a", 300, on_flows, &f));
    run_ms(&r, 2000);
    ASSERT_EQ(1, f.calls);
    ASSERT_EQ(FIRC_OK, f.err);
    ASSERT_EQ(2, f.n);
    ASSERT_STR_EQ("golden:7", f.rows[0].strategy);
    ASSERT(!f.rows[0].fallback);
    ASSERT_EQ(-1, f.rows[0].pos);
    ASSERT(f.rows[1].fallback);
    ASSERT_STR_EQ("", f.rows[1].strategy);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void flows_up(rec_t *r)
{
    char *l1[] = {"vless://u@h0:1#x", "vless://u@h0:1#x", "vless://u@h1:1#y"};
    two_lists(l1, 3, l1, 3);
    rec_open(r);
    firc_tunsup_apply(r->s, &g_set1, NULL, NULL);
    run_ms(r, 400);
}

TEST a_flow_list_finds_each_node_once_and_keeps_at_most_4096_flows(void)
{
    env_setup("nodes");
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"x\"],\"index\":[0]}", 1);
    setenv("FAKE_ASK_1", "flows 4100 1\n{\"type\":\"flowend\",\"req\":1,\"count\":4100}", 1);
    static rec_t r;
    flows_up(&r);
    static flowed_t f;
    memset(&f, 0, sizeof f);
    f.loop = r.loop;
    size_t walks = firc_tunsup_node_walks_for_test();
    ASSERT_EQ(FIRC_OK, firc_tunsup_flows_ask(r.s, "a", 3000, on_flows, &f));
    run_ms(&r, 5000);
    ASSERT_EQ(1, f.calls);
    ASSERT_EQ(FIRC_OK, f.err);
    ASSERT_EQ_FMT((size_t)4096, f.n, "%zu");
    ASSERT_EQ(2, f.rows[0].pos);
    ASSERT_EQ(2, f.rows[3].pos);
    ASSERT_EQ_FMT((size_t)1, firc_tunsup_node_walks_for_test() - walks, "%zu");
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_flow_list_ends_on_its_own_end_line_only(void)
{
    env_setup("nodes");
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"x\"],\"index\":[0]}", 1);
    setenv("FAKE_ASK_1", "{\"type\":\"dsyend\",\"req\":1,\"count\":0}\n" FLOW(1, "node 1")
           "{\"type\":\"flowend\",\"req\":1,\"count\":1}", 1);
    static rec_t r;
    flows_up(&r);
    static flowed_t f;
    memset(&f, 0, sizeof f);
    f.loop = r.loop;
    ASSERT_EQ(FIRC_OK, firc_tunsup_flows_ask(r.s, "a", 300, on_flows, &f));
    run_ms(&r, 2000);
    ASSERT_EQ(1, f.calls);
    ASSERT_EQ(FIRC_OK, f.err);
    ASSERT_EQ_FMT((size_t)1, f.n, "%zu");
    ASSERT_EQ(2, f.rows[0].pos);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_flow_list_not_ended_in_time_gives_up_at_its_deadline(void)
{
    env_setup("desync");
    setenv("FAKE_EVENTS", EV_DSY_K, 1);
    setenv("FAKE_ASK_1", FLOW(1, "strategy golden:7"), 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 1, "k.example");
    static flowed_t f;
    memset(&f, 0, sizeof f);
    f.loop = r.loop;
    int64_t t0 = now_ms();
    ASSERT_EQ(FIRC_OK, firc_tunsup_flows_ask(r.s, "a", 300, on_flows, &f));
    run_ms(&r, 5000);
    int64_t took = now_ms() - t0;
    ASSERT_EQ(1, f.calls);
    ASSERT_EQ(FIRC_ERR_TIMEOUT, f.err);
    ASSERT_EQ_FMT((size_t)1, f.n, "%zu");
    ASSERT_STR_EQ("golden:7", f.rows[0].strategy);
    ASSERT(took >= 290 && took < 1500);
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_flows_ask(r.s, "nope", 300, on_flows, &f));
    rec_close(&r);
    ASSERT_EQ(1, f.calls);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_child_that_dies_midway_releases_every_ask(void)
{
    env_setup("desync");
    setenv("FAKE_EVENTS", EV_DSY_K, 1);
    setenv("FAKE_ASK_2", ROW(2, "b1.example") "die", 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 2, "k.example");
    asked_one_t one = {&a, 0}, two = {&a, 1};
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", "k.example", false, on_asked, &one));
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &two));
    int64_t t0 = now_ms();
    run_ms(&r, 5000);
    ASSERT(now_ms() - t0 < 2500);
    ASSERT_EQ(2, a.calls);
    ASSERT_EQ(FIRC_ERR_IO, a.err[0]);
    ASSERT_EQ(FIRC_ERR_IO, a.err[1]);
    rec_close(&r);
    ASSERT_EQ(2, a.calls);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_stopped_tunnel_releases_its_ask(void)
{
    env_setup("desync");
    setenv("FAKE_EVENTS", EV_DSY_K, 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 1, "k.example");
    asked_one_t o = {&a, 0};
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &o));
    rec_close(&r);
    ASSERT_EQ(1, a.calls);
    ASSERT_EQ(FIRC_ERR_IO, a.err[0]);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_forget_takes_the_row_and_the_total(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":\"quic:5\",\"wins\":1,\"losses\":0,\"at\":90,\"proto\":\"quic\",\"keys\":1}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    setenv("FAKE_ASK_1", "{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":\"golden:5\",\"wins\":1,\"losses\":0,\"at\":90,\"keys\":2}\n"
           "{\"type\":\"dsy\",\"gone\":true,\"key\":\"q.example\",\"proto\":\"quic\",\"keys\":1}\n" END(1, 1), 1);
    setenv("FAKE_ASK_2", "{\"type\":\"dsy\",\"gone\":true,\"key\":\"other.example\",\"keys\":1}\n" END(2, 0), 1);
    static rec_t r;
    static asked_t a;
    desync_up(&r, &a, 2, "q.example");
    asked_one_t one = {&a, 0}, two = {&a, 1};
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", "q.example", true, on_asked, &one));
    ASSERT_EQ(FIRC_OK, firc_tunsup_desync_ask(r.s, "a", "other.example", false, on_asked, &two));
    run_ms(&r, 5000);
    ASSERT_EQ(2, a.calls);
    ASSERT_EQ(FIRC_OK, a.err[0]);
    ASSERT_EQ(FIRC_ERR_NOENT, a.err[1]);
    firc_dsy_entry_t e[4];
    ASSERT_EQ(1, firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW));
    ASSERT_STR_EQ("q.example", e[0].key);
    ASSERT_FALSE(e[0].quic);
    ASSERT_EQ(1, firc_tunsup_desync_count(r.s, "a"));
    char in[512];
    read_file(g_stdin, in, sizeof in);
    ASSERT(strstr(in, "\nforget 1 quic q.example\nforget 2 tcp other.example\n") != NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_ask_needs_a_running_desync_child(void)
{
    env_setup("ok");
    static rec_t r;
    static asked_t a;
    asked_one_t o = {&a, 0};
    memset(&a, 0, sizeof a);
    rec_open(&r);
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &o));
    firc_tunnel_t t;
    firc_tunnels_t set = {.t = &t, .n = 1};
    tun_init(&t, "a", 0, NULL, 0);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 500);
    ASSERT(firc_tunsup_ready(r.s, "a"));
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_desync_ask(r.s, "a", NULL, false, on_asked, &o));
    rec_close(&r);
    ASSERT_EQ(0, a.calls);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST snapshot_update_moves_the_key_to_the_end(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_line(0, 1, 1, 0, 100);
    dsy_line(1, 2, 1, 0, 100);
    dsy_line(0, 9, 50, 3, 2000);
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t0;
    firc_tunnels_t set0;
    desync_one(&t0, &set0);
    static rec_t r0;
    rec_open(&r0);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r0.s, &set0, NULL, NULL));
    run_until_dsy(&r0, 2, "k0.example", 3000);
    firc_dsy_entry_t two[4];
    ASSERT_EQ(2, firc_tunsup_desync_snapshot(r0.s, "a", two, 4, DSY_NOW));
    ASSERT_STR_EQ("k1.example", two[1].key);
    ASSERT_STR_EQ("k0.example", two[0].key);
    ASSERT_STR_EQ("golden:9", two[0].strategy);
    ASSERT_EQ(50u, two[0].wins);
    ASSERT_EQ(3u, two[0].losses);
    ASSERT_EQ(2000, two[0].at);
    rec_close(&r0);
    ASSERT(no_children());
    env_teardown();

    env_setup("desync");
    g_dsy_ev[0] = 0;
    for (int i = 0; i < 32; i++) {
        dsy_line(i, 1, 1, 0, 100);
    }
    dsy_line(0, 9, 50, 3, 2000);
    dsy_line(32, 2, 1, 0, 300);
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 32, "k32.example", 3000);
    static firc_dsy_entry_t e[40];
    ASSERT_EQ(32, firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW));
    int k0 = 0;
    for (int i = 0; i < 32; i++) {
        ASSERT(strcmp(e[i].key, "k1.example") != 0);
        k0 += strcmp(e[i].key, "k0.example") == 0;
    }
    ASSERT_EQ(1, k0);
    ASSERT_STR_EQ("k2.example", e[31].key);
    ASSERT_STR_EQ("k0.example", e[1].key);
    ASSERT_STR_EQ("golden:9", e[1].strategy);
    ASSERT_EQ(50u, e[1].wins);
    ASSERT_EQ(3u, e[1].losses);
    ASSERT_EQ(2000, e[1].at);
    ASSERT_STR_EQ("k32.example", e[0].key);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST dsy_table_keeps_tcp_and_quic_rows(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"k0.example\",\"id\":\"golden:3\",\"wins\":4,\"losses\":1,\"at\":100,\"keys\":2}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"k0.example\",\"id\":\"quic:5\",\"wins\":1,\"losses\":0,\"at\":200,\"proto\":\"quic\",\"keys\":2}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"k1.example\",\"id\":\"golden:2\",\"wins\":1,\"losses\":0,\"at\":250,\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"k0.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":300,\"proto\":\"quic\",\"closed\":true,\"keys\":3}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 3, "k0.example", 3000);
    firc_dsy_entry_t e[4];
    ASSERT_EQ(3, firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW));
    ASSERT_STR_EQ("k0.example", e[0].key);
    ASSERT(e[0].quic);
    ASSERT(e[0].closed);
    ASSERT_STR_EQ("none", e[0].strategy);
    ASSERT_EQ(0u, e[0].wins);
    ASSERT_EQ(25u, e[0].losses);
    ASSERT_EQ(300, e[0].at);
    ASSERT_STR_EQ("k1.example", e[1].key);
    ASSERT_FALSE(e[1].quic);
    ASSERT_STR_EQ("k0.example", e[2].key);
    ASSERT_FALSE(e[2].quic);
    ASSERT_FALSE(e[2].closed);
    ASSERT_STR_EQ("golden:3", e[2].strategy);
    ASSERT_EQ(4u, e[2].wins);
    ASSERT_EQ(1u, e[2].losses);
    ASSERT_EQ(100, e[2].at);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_fallback_row_is_never_none(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"d.example\",\"id\":\"none\",\"wins\":3,\"losses\":0,\"at\":50,\"via\":\"desync\",\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"b.example\",\"id\":\"none\",\"wins\":2,\"losses\":0,\"at\":100,\"via\":\"fallback\",\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":200,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"c.example\",\"id\":\"golden:5\",\"wins\":1,\"losses\":0,\"at\":300,\"keys\":4}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t0;
    firc_tunnels_t set0;
    desync_one(&t0, &set0);
    static rec_t r0;
    rec_open(&r0);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r0.s, &set0, NULL, NULL));
    run_until_dsy(&r0, 4, "c.example", 3000);
    firc_dsy_entry_t four[4];
    ASSERT_EQ(4, firc_tunsup_desync_snapshot(r0.s, "a", four, 4, DSY_NOW));
    ASSERT_STR_EQ("c.example", four[0].key);
    ASSERT_STR_EQ("b.example", four[1].key);
    ASSERT_STR_EQ("a.example", four[2].key);
    ASSERT_STR_EQ("d.example", four[3].key);
    rec_close(&r0);
    ASSERT(no_children());
    env_teardown();

    env_setup("desync");
    g_dsy_ev[0] = 0;
    for (int i = 0; i < 32; i++) {
        dsy_line(i, 1, 1, 0, 100);
    }
    dsy_raw("{\"type\":\"dsy\",\"key\":\"none.example\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":150,\"keys\":99}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"fb.example\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":200,\"via\":\"fallback\",\"keys\":99}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 32, "fb.example", 3000);
    static firc_dsy_entry_t e[40];
    ASSERT_EQ(32, firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW));
    ASSERT_STR_EQ("fb.example", e[0].key);
    ASSERT_EQ(FIRC_DSY_VIA_FALLBACK, e[0].via);
    for (int i = 0; i < 32; i++) {
        ASSERT(strcmp(e[i].key, "none.example") != 0);
        ASSERT(strcmp(e[i].key, "k0.example") != 0);
    }
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST snapshot_keeps_via_and_retry_at(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"w.example\",\"id\":\"golden:2\",\"wins\":1,\"losses\":0,\"at\":100,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"x.example\",\"id\":\"golden:3\",\"wins\":2,\"losses\":0,\"at\":200,\"via\":\"desync\",\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"y.example\",\"id\":\"none\",\"wins\":0,\"losses\":0,\"at\":300,\"via\":\"fallback\",\"learning\":true,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"z.example\",\"id\":\"quic:4\",\"wins\":0,\"losses\":46,\"at\":400,\"proto\":\"quic\",\"closed\":true,"
            "\"via\":\"fallback\",\"retryAt\":1800001234,\"keys\":4}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 4, "z.example", 3000);
    firc_dsy_entry_t e[4];
    ASSERT_EQ(4, firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW));
    ASSERT_STR_EQ("z.example", e[0].key);
    ASSERT_EQ(FIRC_DSY_VIA_FALLBACK, e[0].via);
    ASSERT_FALSE(e[0].learning);
    ASSERT_EQ(1800001234LL, e[0].retry_at);
    ASSERT(e[0].closed);
    ASSERT_STR_EQ("y.example", e[1].key);
    ASSERT_EQ(FIRC_DSY_VIA_FALLBACK, e[1].via);
    ASSERT(e[1].learning);
    ASSERT_EQ(0, e[1].retry_at);
    ASSERT_STR_EQ("x.example", e[2].key);
    ASSERT_EQ(FIRC_DSY_VIA_DESYNC, e[2].via);
    ASSERT_FALSE(e[2].learning);
    ASSERT_STR_EQ("w.example", e[3].key);
    ASSERT_EQ(FIRC_DSY_VIA_NONE, e[3].via);
    ASSERT_FALSE(e[3].learning);
    ASSERT_EQ(0, e[3].retry_at);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST forgotten_rows_give_their_places_to_new_names(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    char line[256];
    for (int i = 0; i < 31; i++) {
        snprintf(line, sizeof line,
                 "{\"type\":\"dsy\",\"key\":\"old%d.example\",\"id\":\"golden:3\",\"wins\":1,\"losses\":0,\"at\":300,\"seen\":300,\"keys\":33}", i);
        dsy_raw(line);
    }
    dsy_raw("{\"type\":\"dsy\",\"key\":\"edge.example\",\"id\":\"golden:3\",\"wins\":1,\"losses\":0,\"at\":300,\"seen\":301,\"keys\":33}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"plain.example\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":86701,\"seen\":86701,\"keys\":33}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"won.example\",\"id\":\"golden:4\",\"wins\":1,\"losses\":0,\"at\":86701,\"seen\":86701,\"keys\":33}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 3, "won.example", 3000);
    static firc_dsy_entry_t e[40];
    ASSERT_EQ(3, firc_tunsup_desync_snapshot(r.s, "a", e, 40, 86701));
    ASSERT_STR_EQ("won.example", e[0].key);
    ASSERT_STR_EQ("edge.example", e[1].key);
    ASSERT_STR_EQ("plain.example", e[2].key);
    ASSERT_FALSE(firc_tunsup_desync_full(r.s, "a"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST snapshot_drops_rows_the_engine_forgot(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"lost.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":300,\"seen\":300,\"proto\":\"quic\",\"closed\":true,\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"won.example\",\"id\":\"golden:3\",\"wins\":4,\"losses\":0,\"at\":200,\"seen\":300,\"via\":\"desync\",\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"plain.example\",\"id\":\"none\",\"wins\":4,\"losses\":0,\"at\":300,\"seen\":300,\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"fb.example\",\"id\":\"golden:4\",\"wins\":3,\"losses\":1,\"at\":300,\"seen\":301,\"via\":\"fallback\",\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"refused.example\",\"id\":\"quic:4\",\"wins\":3,\"losses\":1,\"at\":300,\"seen\":301,\"proto\":\"quic\",\"closed\":true,\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"unseen.example\",\"id\":\"golden:5\",\"wins\":0,\"losses\":3,\"at\":300,\"keys\":3}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 6, "unseen.example", 3000);
    firc_dsy_entry_t e[8];
    ASSERT_EQ(6, firc_tunsup_desync_snapshot(r.s, "a", e, 8, 300 + 86400));
    ASSERT_STR_EQ("unseen.example", e[0].key);
    ASSERT_STR_EQ("refused.example", e[1].key);
    ASSERT_STR_EQ("fb.example", e[2].key);
    ASSERT_STR_EQ("won.example", e[3].key);
    ASSERT_STR_EQ("lost.example", e[4].key);
    ASSERT_STR_EQ("plain.example", e[5].key);
    ASSERT_EQ(3, firc_tunsup_desync_snapshot(r.s, "a", e, 8, 300 + 86401));
    ASSERT_STR_EQ("unseen.example", e[0].key);
    ASSERT_STR_EQ("refused.example", e[1].key);
    ASSERT(e[1].closed);
    ASSERT_STR_EQ("fb.example", e[2].key);
    ASSERT_EQ(3u, e[2].wins);
    ASSERT_EQ(300, e[2].at);
    ASSERT_EQ(301, e[2].seen);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void dsy_run(rec_t *r, size_t n, const char *last_key)
{
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    static firc_tunnel_t t;
    static firc_tunnels_t set;
    desync_one(&t, &set);
    rec_open(r);
    firc_tunsup_apply(r->s, &set, NULL, NULL);
    run_until_dsy(r, n, last_key, 3000);
}

static bool dsy_has(const firc_dsy_entry_t *e, size_t n, const char *key)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(e[i].key, key) == 0) {
            return true;
        }
    }
    return false;
}

TEST snapshot_lists_failing_id0_rows_by_age(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"d.example\",\"id\":\"golden:5\",\"wins\":1,\"losses\":0,\"at\":1,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"none\",\"wins\":3,\"losses\":0,\"at\":2,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"b.example\",\"id\":\"none\",\"wins\":0,\"losses\":2,\"at\":3,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"c.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":4,\"proto\":\"quic\","
            "\"closed\":true,\"keys\":4}");
    static rec_t r;
    dsy_run(&r, 4, "c.example");
    firc_dsy_entry_t e[8];
    ASSERT_EQ(4, firc_tunsup_desync_snapshot(r.s, "a", e, 8, DSY_NOW));
    ASSERT_STR_EQ("c.example", e[0].key);
    ASSERT_STR_EQ("b.example", e[1].key);
    ASSERT_STR_EQ("d.example", e[2].key);
    ASSERT_STR_EQ("a.example", e[3].key);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST full_table_evicts_a_none_row_before_a_failing_one(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"f.example\",\"id\":\"none\",\"wins\":0,\"losses\":2,\"at\":1,\"keys\":40}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"n.example\",\"id\":\"none\",\"wins\":3,\"losses\":0,\"at\":2,\"keys\":40}");
    for (int i = 2; i < 32; i++) {
        dsy_line(i, 1, 1, 0, 10 + i);
    }
    dsy_line(40, 2, 1, 0, 100);
    static rec_t r;
    dsy_run(&r, 32, "k40.example");
    static firc_dsy_entry_t e[40];
    size_t n = firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW);
    ASSERT_EQ(32, n);
    ASSERT_STR_EQ("k40.example", e[0].key);
    ASSERT(dsy_has(e, n, "f.example"));
    ASSERT_FALSE(dsy_has(e, n, "n.example"));
    ASSERT(dsy_has(e, n, "k2.example"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST full_table_keeps_a_closed_quic_row(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    for (int i = 0; i < 32; i++) {
        dsy_line(i, 1, 1, 0, 10 + i);
    }
    dsy_raw("{\"type\":\"dsy\",\"key\":\"c.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":50,\"proto\":\"quic\","
            "\"closed\":true,\"keys\":40}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"n.example\",\"id\":\"none\",\"wins\":3,\"losses\":0,\"at\":51,\"keys\":40}");
    dsy_line(40, 2, 1, 0, 100);
    static rec_t r;
    dsy_run(&r, 32, "k40.example");
    static firc_dsy_entry_t e[40];
    size_t n = firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW);
    ASSERT_EQ(32, n);
    ASSERT_STR_EQ("k40.example", e[0].key);
    ASSERT_STR_EQ("c.example", e[1].key);
    ASSERT(e[1].quic && e[1].closed);
    ASSERT_FALSE(dsy_has(e, n, "n.example"));
    ASSERT_FALSE(dsy_has(e, n, "k0.example"));
    ASSERT_FALSE(dsy_has(e, n, "k1.example"));
    ASSERT(dsy_has(e, n, "k2.example"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST full_table_keeps_a_failing_nonzero_id_row(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    for (int i = 0; i < 32; i++) {
        dsy_line(i, 1, 1, 0, 10 + i);
    }
    dsy_raw("{\"type\":\"dsy\",\"key\":\"f.example\",\"id\":\"golden:7\",\"wins\":0,\"losses\":3,\"at\":50,\"keys\":40}");
    static rec_t r;
    dsy_run(&r, 32, "f.example");
    static firc_dsy_entry_t e[40];
    size_t n = firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW);
    ASSERT_EQ(32, n);
    ASSERT_STR_EQ("f.example", e[0].key);
    ASSERT_STR_EQ("golden:7", e[0].strategy);
    ASSERT_EQ(0u, e[0].wins);
    ASSERT_EQ(3u, e[0].losses);
    ASSERT_FALSE(dsy_has(e, n, "k0.example"));
    ASSERT(dsy_has(e, n, "k1.example"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

#define REAL_TUNVLESS "../tunvless/out/tunvless"
#define REAL_DSYMEMPRE "../tunvless/out/tests/dsymempre"

TEST real_tunvless_runs_a_desync_slot(void)
{
    if (geteuid() != 0) {
        SKIPm("needs root, as in unshare -Urmn");
    }
    if (access(REAL_TUNVLESS, X_OK) != 0 || access(REAL_DSYMEMPRE, X_OK) != 0) {
        SKIPm("build ../tunvless first: out/tunvless and out/tests/dsymempre");
    }
    env_setup("desync");
    char cache[96], cmd[320];
    snprintf(cache, sizeof cache, "%s/cache", g_dir);
    ASSERT_EQ(0, mkdir(cache, 0700));
    setenv("FIRC_TUNNELS_CACHE_DIR", cache, 1);
    char strat[96];
    snprintf(strat, sizeof strat, "%s/strategies", g_dir);
    ASSERT_EQ(0, mkdir(strat, 0755));
    setenv("FIRC_STRATEGIES_DIR", strat, 1);
    snprintf(cmd, sizeof cmd, "echo --lua-desync=multisplit:pos=7 >%s/mine", strat);
    ASSERT_EQ(0, system(cmd));
    snprintf(cmd, sizeof cmd, "DSY_STRATEGIES=%s " REAL_DSYMEMPRE " %s/a.desync dsd.test 66:f 7", strat, cache);
    ASSERT_EQ(0, system(cmd));
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    memset(&r, 0, sizeof r);
    ASSERT_EQ(FIRC_OK, firc_loop_create(&r.loop));
    r.s = firc_tunsup_new(r.loop, REAL_TUNVLESS, on_event, &r);
    g_open = &r;
    uint32_t marks[] = {0};
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_until_dsy(&r, 1, "dsd.test", 5000);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    firc_dsy_entry_t e[4];
    ASSERT_EQ(1, firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW));
    ASSERT_STR_EQ("dsd.test", e[0].key);
    ASSERT_STR_EQ("golden:7", e[0].strategy);
    ASSERT_EQ(1u, e[0].wins);
    ASSERT_EQ(0u, e[0].losses);
    ASSERT_EQ(1, firc_tunsup_desync_count(r.s, "a"));
    size_t n_own = 0;
    for (int i = 0; i < 50 && firc_tunsup_own(r.s, "a", &n_own) == NULL; i++) {
        run_ms(&r, 20);
    }
    ASSERT_EQ(1, n_own);
    const firc_dsy_own_t *own = firc_tunsup_own(r.s, "a", &n_own);
    ASSERT_STR_EQ("user:mine", own->id);
    ASSERT_EQ(1u, own->tried);
    ASSERT_EQ(0u, own->won);
    ASSERT_EQ(FIRC_OK, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_EPOCH, "eth9", 4, NULL, 0));
    for (int i = 0; i < 50 && firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW) != 0; i++) {
        run_ms(&r, 100);
    }
    ASSERT_EQ(0, firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW));
    ASSERT_EQ(0, firc_tunsup_desync_count(r.s, "a"));
    for (int i = 0; i < 50 && ((own = firc_tunsup_own(r.s, "a", &n_own)) == NULL || own->tried != 0); i++) {
        run_ms(&r, 100);
    }
    ASSERT_EQ(1, n_own);
    ASSERT_STR_EQ("user:mine", own->id);
    ASSERT_EQ(0u, own->tried);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    rec_close(&r);
    ASSERT(no_children());
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_teardown();
    PASS();
}

TEST desync_count_is_the_childs_key_count(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":1,\"keys\":40}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"b.example\",\"id\":\"golden:2\",\"wins\":1,\"losses\":0,\"at\":2,\"keys\":41}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 2, "b.example", 3000);
    ASSERT_EQ(41, firc_tunsup_desync_count(r.s, "a"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();

    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":1,\"keys\":40}");
    dsy_raw("{\"type\":\"dsy\",\"reset\":true,\"keys\":3}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    desync_one(&t, &set);
    static rec_t r2;
    rec_open(&r2);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r2.s, &set, NULL, NULL));
    run_ms(&r2, 1000);
    ASSERT_EQ(3, firc_tunsup_desync_count(r2.s, "a"));
    rec_close(&r2);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST full_table_evicts_a_none_row_first(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    for (int i = 0; i < 32; i++) {
        dsy_line(i, i == 5 || i == 7 ? 0 : 3, 1, 0, 100L + i);
    }
    dsy_line(32, 4, 1, 0, 200);
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 32, "k32.example", 3000);
    static firc_dsy_entry_t e[40];
    ASSERT_EQ(32, firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW));
    for (int i = 0; i < 32; i++) {
        ASSERT(strcmp(e[i].key, "k5.example") != 0);
    }
    ASSERT_STR_EQ("k32.example", e[0].key);
    ASSERT_STR_EQ("k31.example", e[1].key);
    ASSERT_STR_EQ("k0.example", e[30].key);
    ASSERT_STR_EQ("k7.example", e[31].key);
    ASSERT_STR_EQ("none", e[31].strategy);
    memset(e, 0, sizeof e);
    ASSERT_EQ(2, firc_tunsup_desync_snapshot(r.s, "a", e, 2, DSY_NOW));
    ASSERT_STR_EQ("k31.example", e[1].key);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST full_table_of_named_rows_drops_a_new_none_row(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    for (int i = 0; i < 32; i++) {
        dsy_line(i, 3, 1, 0, 100L + i);
    }
    dsy_line(32, 0, 1, 0, 200);
    dsy_line(1, 3, 2, 0, 201);
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 32, "k1.example", 3000);
    static firc_dsy_entry_t e[40];
    ASSERT_EQ(32, firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW));
    for (int i = 0; i < 32; i++) {
        ASSERT(strcmp(e[i].key, "k32.example") != 0);
        ASSERT(strcmp(e[i].strategy, "none") != 0);
    }
    ASSERT_STR_EQ("k1.example", e[0].key);
    ASSERT_EQ(2u, e[0].wins);
    ASSERT_STR_EQ("k31.example", e[1].key);
    ASSERT_STR_EQ("k0.example", e[31].key);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST reset_and_exit_drop_table(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_line(1, 1, 1, 0, 10);
    dsy_line(2, 2, 1, 0, 20);
    dsy_raw("{\"type\":\"dsy\",\"reset\":true,\"keys\":0}");
    dsy_line(3, 3, 4, 5, 30);
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 1, "k3.example", 3000);
    firc_dsy_entry_t e[4];
    ASSERT_EQ(1, firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW));
    ASSERT_STR_EQ("k3.example", e[0].key);
    ASSERT_EQ(4u, e[0].wins);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();

    env_setup("runs");
    setenv("FAKE_RUN_1",
           "{\"type\":\"ready\",\"dev\":\"tunvless4\"}\n"
           "{\"type\":\"dsy\",\"key\":\"x.example\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":1,\"keys\":1}\n"
           "sleep 0.5\nexit 1",
           1);
    setenv("FAKE_RUN_2", "sleep 30", 1);
    desync_one(&t, &set);
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 1000);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 1, "x.example", 3000);
    ASSERT_EQ(1, firc_tunsup_desync_count(r.s, "a"));
    run_until_backoffs(&r, 1, 3000);
    ASSERT_EQ(1, r.n_backoffs);
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, state_of(r.s, "a").status);
    ASSERT_EQ(0, firc_tunsup_desync_count(r.s, "a"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void dsyown_line(const char *id, unsigned tried, unsigned won, const char *names)
{
    char line[600];
    snprintf(line, sizeof line, "{\"type\":\"dsyown\",\"id\":\"%s\",\"tried\":%u,\"won\":%u,\"names\":[%s]}", id, tried, won,
             names);
    dsy_raw(line);
}

TEST own_stats_keep_the_last_line_of_each_strategy(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsyown_line("user:mine", 3, 1, "\"youtube.com\"");
    dsyown_line("user:other", 0, 0, "");
    dsyown_line("user:mine", 5, 2, "\"discord.com\",\"youtube.com\"");
    dsyown_line("user:mine", 9, 10, "\"bad.com\"");
    dsyown_line("golden:1", 9, 9, "\"bad.com\"");
    dsy_line(1, 1, 1, 0, 10);
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 1, "k1.example", 3000);
    size_t n = 9;
    const firc_dsy_own_t *own = firc_tunsup_own(r.s, "a", &n);
    ASSERT_EQ(2, n);
    ASSERT_STR_EQ("user:mine", own[0].id);
    ASSERT_EQ(5u, own[0].tried);
    ASSERT_EQ(2u, own[0].won);
    ASSERT_EQ(2, own[0].n_names);
    ASSERT_STR_EQ("discord.com", own[0].names[0]);
    ASSERT_STR_EQ("youtube.com", own[0].names[1]);
    ASSERT_STR_EQ("user:other", own[1].id);
    ASSERT_EQ(0u, own[1].tried);
    ASSERT_EQ(0, own[1].n_names);
    n = 9;
    ASSERT(firc_tunsup_own(r.s, "b", &n) == NULL);
    ASSERT_EQ(0, n);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST own_stats_hold_64_strategies(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    for (int i = 0; i < 65; i++) {
        char id[16];
        snprintf(id, sizeof id, "user:s%d", i);
        dsyown_line(id, (unsigned)i, 0, "");
    }
    dsyown_line("user:s63", 77, 0, "");
    dsy_line(1, 1, 1, 0, 10);
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 1, "k1.example", 3000);
    size_t n = 0;
    const firc_dsy_own_t *own = firc_tunsup_own(r.s, "a", &n);
    ASSERT_EQ(64, n);
    ASSERT_STR_EQ("user:s63", own[63].id);
    ASSERT_EQ(77u, own[63].tried);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST stats_go_when_the_child_goes(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsyown_line("user:mine", 3, 1, "\"youtube.com\"");
    dsyown_line("user:other", 1, 0, "");
    dsy_raw("{\"type\":\"dsy\",\"reset\":true,\"keys\":0}");
    dsyown_line("user:other", 2, 0, "");
    dsy_line(3, 3, 4, 5, 30);
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 1, "k3.example", 3000);
    size_t n = 0;
    const firc_dsy_own_t *own = firc_tunsup_own(r.s, "a", &n);
    ASSERT_EQ(1, n);
    ASSERT_STR_EQ("user:other", own[0].id);
    ASSERT_EQ(2u, own[0].tried);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();

    env_setup("runs");
    setenv("FAKE_RUN_1",
           "{\"type\":\"ready\",\"dev\":\"tunvless4\"}\n"
           "{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":1,\"won\":1,\"names\":[\"x.example\"]}\n"
           "{\"type\":\"dsy\",\"key\":\"x.example\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":1,\"keys\":1}\n"
           "sleep 0.5\nexit 1",
           1);
    setenv("FAKE_RUN_2", "sleep 30", 1);
    desync_one(&t, &set);
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 1000);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 1, "x.example", 3000);
    ASSERT(firc_tunsup_own(r.s, "a", &n) != NULL);
    ASSERT_EQ(1, n);
    run_until_backoffs(&r, 1, 3000);
    ASSERT_EQ(1, r.n_backoffs);
    firc_tunsup_own(r.s, "a", &n);
    ASSERT_EQ(0, n);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void clear_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_CLEAR, NULL, 0, NULL, 0);
    r->cmd_rc2 = firc_tunsup_command(r->s, "nope", FIRC_TUN_CMD_CLEAR, NULL, 0, NULL, 0);
}

TEST clear_command_written_when_live(void)
{
    env_setup("desync");
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_CLEAR, NULL, 0, NULL, 0));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, clear_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(FIRC_ERR_STATE, r.cmd_rc2);
    rec_close(&r);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("\nclear\n", buf);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void order_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_ORDER, NULL, 0, NULL, 0);
    r->cmd_rc2 = firc_tunsup_command(r->s, "nope", FIRC_TUN_CMD_ORDER, NULL, 0, NULL, 0);
}

TEST order_command_written_when_live(void)
{
    env_setup("desync");
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_ORDER, NULL, 0, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, order_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(FIRC_ERR_STATE, r.cmd_rc2);
    rec_close(&r);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("\norder\n", buf);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_order_before_ready_reaches_the_child_on_ready(void)
{
    env_setup("desync");
    setenv("FAKE_SLEEP", "1", 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_FALSE(firc_tunsup_ready(r.s, "a"));
    ASSERT_EQ(FIRC_OK, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_ORDER, NULL, 0, NULL, 0));
    ASSERT(run_until_ready(&r, 3000));
    run_ms(&r, 300);
    rec_close(&r);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("\norder\n", buf);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST an_order_owed_by_a_child_restarted_before_ready_is_dropped(void)
{
    env_setup("desync");
    setenv("FAKE_SLEEP", "1", 1);
    setenv("FAKE_STDIN_APPEND", "1", 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_FALSE(firc_tunsup_ready(r.s, "a"));
    ASSERT_EQ(FIRC_OK, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_ORDER, NULL, 0, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "a"));
    run_ms(&r, 300);
    ASSERT(run_until_ready(&r, 4000));
    run_ms(&r, 300);
    rec_close(&r);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_EQ(NULL, strstr(buf, "order"));
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void epoch_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    static const char *const bad[] = {"", "aaaaaaaaaaaaaaaa", "a b", "a/b", "a\x01", "a\x7f", "a\x80", "a\n", "a\r"};
    r->cmd_rc2 = FIRC_OK;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        firc_err_t e = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_EPOCH, bad[i], strlen(bad[i]), NULL, 0);
        if (e != FIRC_ERR_INVAL) {
            r->cmd_rc2 = e == FIRC_OK ? FIRC_ERR_SYS : e;
        }
    }
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_EPOCH, "ppp0", 4, NULL, 0);
    firc_err_t e = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_EPOCH, "aaaaaaaaaaaaaa~!", 15, NULL, 0);
    if (r->cmd_rc == FIRC_OK) {
        r->cmd_rc = e;
    }
}

TEST epoch_command_framed_and_bad_tokens_refused(void)
{
    env_setup("desync");
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_EPOCH, "ppp0", 4, NULL, 0));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, epoch_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_OK, r.cmd_rc);
    ASSERT_EQ(FIRC_OK, r.cmd_rc2);
    rec_close(&r);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ("\nepoch ppp0\nepoch aaaaaaaaaaaaaa~\n", buf);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void off_desync_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    rec_t *r = ud;
    r->cmd_rc = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_CLEAR, NULL, 0, NULL, 0);
    r->cmd_rc2 = firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_EPOCH, "ppp0", 4, NULL, 0);
    if (firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_EPOCH, "a/b", 3, NULL, 0) != FIRC_ERR_STATE ||
        firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_ORDER, NULL, 0, NULL, 0) != FIRC_ERR_STATE) {
        r->cmd_rc2 = FIRC_ERR_INVAL;
    }
}

TEST desync_commands_refused_on_a_nodes_slot(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h1:1#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 4, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    firc_loop_add_timer(r.loop, 10, 0, off_desync_cb, &r, NULL);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_ERR_STATE, r.cmd_rc);
    ASSERT_EQ(FIRC_ERR_STATE, r.cmd_rc2);
    rec_close(&r);
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT(strstr(buf, "clear") == NULL);
    ASSERT(strstr(buf, "epoch") == NULL);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_tunnel_with_a_fallback_carries_its_mark(void)
{
    env_setup("desync");
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    uint32_t dfb[] = {0x20000};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, dfb));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n--tcp-port\n3604\n--desync\n--desync-mem\n"
                  FIRC_TUNNELS_CACHE_DIR "/d.desync\n--desync-strategies\n" FIRC_STRATEGIES_DIR "\n"
                  "--desync-blobs\n" FIRC_STRATEGY_FILES_DIR "\n--desync-fallback-mark\n0x20000\n",
                  buf);
    ASSERT(firc_tunsup_holds_dfb(r.s, "d", 0x20000));
    ASSERT_FALSE(firc_tunsup_holds_dfb(r.s, "d", 0x30000));
    ASSERT_FALSE(firc_tunsup_holds(r.s, "d", 0x20000));
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, dfb));
    run_ms(&r, 300);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless4"));
    dfb[0] = 0x30000;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, dfb));
    run_ms(&r, 1200);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(2, count_starts(buf, "tunvless4"));
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "--desync-fallback-mark\n0x30000\n") != NULL);
    ASSERT(firc_tunsup_holds_dfb(r.s, "d", 0x30000));
    dfb[0] = 0;
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, dfb));
    run_ms(&r, 1200);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(3, count_starts(buf, "tunvless4"));
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "--desync-fallback-mark") == NULL);
    ASSERT_FALSE(firc_tunsup_holds_dfb(r.s, "d", 0x30000));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST fallback_command_framed_and_refused_without_fallback(void)
{
    env_setup("desync");
    setenv("FAKE_STDIN_DIR", g_dir, 1);
    char *links[] = {"vless://u@h1:1#x"};
    firc_tunnel_t t[3];
    tun_init(&t[0], "a", 4, NULL, 0);
    t[0].desync = true;
    tun_init(&t[1], "b", 5, NULL, 0);
    t[1].desync = true;
    tun_init(&t[2], "c", 6, links, 1);
    firc_tunnels_t set = {.t = t, .n = 3};
    uint32_t marks[] = {0, 0, 0};
    uint32_t dfb[] = {0x20000, 0, 0x40000};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, dfb));
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_FALLBACK, "up", 2, NULL, 0));
    for (int i = 0; i < 100 && !(firc_tunsup_ready(r.s, "a") && firc_tunsup_ready(r.s, "b") &&
                                 firc_tunsup_ready(r.s, "c")); i++) {
        run_ms(&r, 20);
    }
    ASSERT(firc_tunsup_ready(r.s, "a") && firc_tunsup_ready(r.s, "b") && firc_tunsup_ready(r.s, "c"));
    ASSERT_EQ(FIRC_OK, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_FALLBACK, "up", 2, NULL, 0));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_FALLBACK, "sideways", 8, NULL, 0));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_FALLBACK, "", 0, NULL, 0));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_FALLBACK, "upx", 3, NULL, 0));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_FALLBACK, "u", 1, NULL, 0));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_FALLBACK, NULL, 0, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_FALLBACK, "down", 4, NULL, 0));
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_command(r.s, "b", FIRC_TUN_CMD_FALLBACK, "up", 2, NULL, 0));
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_command(r.s, "c", FIRC_TUN_CMD_FALLBACK, "up", 2, NULL, 0));
    run_ms(&r, 300);
    rec_close(&r);
    char path[160], buf[512];
    snprintf(path, sizeof path, "%s/tunvless4", g_dir);
    read_file(path, buf, sizeof buf);
    ASSERT_STR_EQ("\nfallback up\nfallback down\n", buf);
    snprintf(path, sizeof path, "%s/tunvless5", g_dir);
    read_file(path, buf, sizeof buf);
    ASSERT_STR_EQ("\n", buf);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST dsy_events_on_a_nodes_slot_keep_no_table(void)
{
    env_setup("nodes");
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"A\"]}\n"
                          "{\"type\":\"dsy\",\"key\":\"x.example\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":1,\"keys\":1}\n"
                          "{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":1,\"won\":0,\"names\":[]}\n"
                          "{\"type\":\"node_up\",\"node\":\"A\"}", 1);
    char *links[] = {"vless://u@h1:1#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 4, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 800);
    ASSERT_EQ(1, r.n_nup);
    ASSERT_EQ(0, firc_tunsup_desync_count(r.s, "a"));
    size_t n_own = 9;
    firc_tunsup_own(r.s, "a", &n_own);
    ASSERT_EQ(0, n_own);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static void settled(void *ud)
{
    ((rec_t *)ud)->ticks++;
}

static void burst_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_tunsup_net_changed(((rec_t *)ud)->s);
}

TEST settle_hook_runs_once_after_a_burst(void)
{
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 100);
    firc_tunsup_set_on_settle(r.s, settled, &r);
    firc_tunsup_net_changed(r.s);
    firc_loop_add_timer(r.loop, 100, 0, burst_cb, &r, NULL);
    run_ms(&r, 250);
    ASSERT_EQ(0, r.ticks);
    run_ms(&r, 200);
    ASSERT_EQ(1, r.ticks);
    run_ms(&r, 300);
    ASSERT_EQ(1, r.ticks);
    rec_close(&r);
    PASS();
}

static const char *const k_svc_one[] = {"https://one.test/", "https://two.test/gen"};

TEST tunsup_svc_block_after_nodes(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    ASSERT_EQ(FIRC_OK, firc_tunsup_set_svc(r.s, "a", k_svc_one, 2));
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "a"));
    run_until_starts(&r, 2, 3000);
    ASSERT(run_until_ready(&r, 2000));
    static const char want[] = "vless://u@h:443#x\n\nsvc 300\nhttps://one.test/\nhttps://two.test/gen\n\n";
    ASSERT(file_has_within(g_stdin, want, 4096, 2000));
    char buf[512];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ(want, buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST tunsup_svc_runtime_update(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT(run_until_ready(&r, 2000));
    ASSERT_EQ(FIRC_OK, firc_tunsup_set_svc(r.s, "a", k_svc_one, 1));
    ASSERT_EQ(FIRC_OK, firc_tunsup_set_svc(r.s, "a", k_svc_one, 2));
    ASSERT_EQ(FIRC_OK, firc_tunsup_set_svc(r.s, "a", k_svc_one, 2));
    firc_tunsup_set_svc_interval(r.s, 600);
    firc_tunsup_set_svc_interval(r.s, 600);
    firc_tunsup_set_svc_interval(r.s, 100000);
    firc_tunsup_set_svc_interval(r.s, 10);
    ASSERT_EQ(FIRC_OK, firc_tunsup_set_svc(r.s, "a", NULL, 0));
    firc_tunsup_set_svc_interval(r.s, 900);
    static const char want[] = "vless://u@h:443#x\n\n"
                               "svc 300\nhttps://one.test/\n\n"
                               "svc 300\nhttps://one.test/\nhttps://two.test/gen\n\n"
                               "svc 600\nhttps://one.test/\nhttps://two.test/gen\n\n"
                               "svc 86400\nhttps://one.test/\nhttps://two.test/gen\n\n"
                               "svc 300\nhttps://one.test/\nhttps://two.test/gen\n\n"
                               "svc 300\n\n";
    ASSERT(file_has_within(g_stdin, want, 4096, 2000));
    run_ms(&r, 300);
    char buf[1024];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT_STR_EQ(want, buf);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(1, count_starts(starts, "tunvless0"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST tunsup_svc_refuses_a_desync_tunnel_and_bad_sets(void)
{
    env_setup("desync");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t[2];
    tun_init(&t[0], "d", 1, NULL, 0);
    t[0].desync = true;
    tun_init(&t[1], "a", 0, links, 1);
    firc_tunnels_t set = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsup_set_svc(r.s, "d", k_svc_one, 2));
    ASSERT_EQ(FIRC_ERR_NOENT, firc_tunsup_set_svc(r.s, "zz", k_svc_one, 2));
    const char *nl[] = {"https://a.test/\nsvc 1"};
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsup_set_svc(r.s, "a", nl, 1));
    const char *empty[] = {""};
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsup_set_svc(r.s, "a", empty, 1));
    const char *many[FIRC_TUN_SVC_MAX + 1];
    for (size_t i = 0; i <= FIRC_TUN_SVC_MAX; i++) {
        many[i] = "https://a.test/";
    }
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsup_set_svc(r.s, "a", many, FIRC_TUN_SVC_MAX + 1));
    firc_tunsup_set_svc_interval(r.s, 600);
    run_ms(&r, 300);
    char buf[1024];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT(strstr(buf, "svc ") == NULL);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST tunsup_latency_multi_url_and_idle_argv(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t[2];
    tun_init(&t[0], "a", 0, links, 1);
    strcpy(t[0].select, "latency");
    t[0].failback = false;
    t[0].selected_check_interval_s = 15;
    t[0].tolerance_ms = 80;
    t[0].idle_timeout_set = true;
    t[0].idle_timeout_s = 600;
    t[0].check_urls[0] = strdup("https://one.test/");
    t[0].check_urls[1] = strdup("http://two.test/204");
    t[0].n_check_urls = 2;
    strcpy(t[0].check_status, "200-299");
    firc_tunnels_t set1 = {.t = t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_check_url(r.s, "http://global.test/");
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set1, NULL, NULL));
    run_ms(&r, 700);
    char buf[1024];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n--select\nlatency\n--selected-check-interval\n15\n"
                  "--tolerance\n80\n--idle-timeout\n600\n-t\n5\n--check-url\nhttps://one.test/\n"
                  "--check-url\nhttp://two.test/204\n--check-status\n200-299\n",
                  buf);
    tun_init(&t[1], "b", 1, links, 1);
    firc_tunnels_t set2 = {.t = t, .n = 2};
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    run_ms(&r, 700);
    read_file(g_argv, buf, sizeof buf);
    ASSERT(strstr(buf, "--check-url\nhttp://global.test/\n") != NULL);
    free(t[0].check_urls[0]);
    free(t[0].check_urls[1]);
    t[0].check_urls[0] = NULL;
    t[0].check_urls[1] = NULL;
    t[0].n_check_urls = 0;
    firc_tunsup_set_check_url(r.s, "http://global2.test/");
    run_ms(&r, 700);
    char sbuf2[512] = {0};
    read_file(g_starts, sbuf2, sizeof sbuf2);
    ASSERT_EQ(1, count_starts(sbuf2, "tunvless0"));
    ASSERT_EQ(2, count_starts(sbuf2, "tunvless1"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST tunsup_order_idle_zero_and_latency_defaults_argv(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    strcpy(t.select, "order");
    t.idle_timeout_set = true;
    t.idle_timeout_s = 0;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n--idle-timeout\n0\n-t\n5\n",
                  buf);
    rec_close(&r);

    tun_init(&t, "a", 0, links, 1);
    strcpy(t.select, "latency");
    t.tolerance_ms = 50;
    t.selected_check_interval_s = 0;
    t.idle_timeout_set = false;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n--select\nlatency\n-t\n5\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static firc_tun_bw_t bw_defaults(const char *url)
{
    return (firc_tun_bw_t){.url = strdup(url), .strategy = "throughput", .speed_tolerance = 20, .interval_s = 21600,
                           .timeout_s = 10, .sample_mib = 8, .budget_mib = 256, .confirmations = 2,
                           .selected_interval_s = 600};
}

TEST tunsup_bw_and_interrupt_argv_and_events(void)
{
    env_setup("nodes");
    log_to_file();
    setenv("FAKE_EVENTS",
           "{\"type\":\"active\",\"nodes\":[\"x\"]}\n"
           "{\"type\":\"bw\",\"running\":true,\"mode\":\"full\",\"spent\":0}\n"
           "{\"type\":\"bw_node\",\"index\":0,\"node\":\"x\",\"mbps\":120.5,\"bytes\":4194304,\"admitted\":true,\"why\":\"\",\"age\":0}",
           1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    strcpy(t.select, "latency");
    t.tolerance_ms = 50;
    strcpy(t.interrupt, "degraded");
    t.bw.url = strdup("http://cdn.test/probe.bin");
    strcpy(t.bw.strategy, "qualify");
    t.bw.min_mbps = 75;
    t.bw.min_set = true;
    t.bw.speed_tolerance = 15;
    t.bw.interval_s = 3600;
    t.bw.timeout_s = 12;
    t.bw.sample_mib = 16;
    t.bw.budget_mib = 512;
    t.bw.confirmations = 3;
    t.bw.adaptive = true;
    t.bw.selected_interval_s = 300;
    t.bw.sel_iv_set = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    char buf[1024];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n--select\nlatency\n--interrupt\ndegraded\n"
                  "--bw-url\nhttp://cdn.test/probe.bin\n--bw-strategy\nqualify\n"
                  "--bw-min-mbps\n75\n--bw-speed-tolerance\n15\n--bw-interval\n3600\n"
                  "--bw-timeout\n12\n--bw-sample-mib\n16\n--bw-budget-mib\n512\n--bw-confirmations\n3\n"
                  "--bw-selected-interval\n300\n--bw-adaptive\n"
                  "--bw-mem\n" FIRC_TUNNELS_CACHE_DIR "/a.bw\n--bw-uplink\nauto\n-t\n5\n",
                  buf);
    free(t.bw.url);
    t.bw.url = NULL;
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT(strstr(log, "unreadable event") == NULL);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_bandwidth_tunnel_gets_every_value_its_memory_and_its_uplink(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    strcpy(t.select, "latency");
    t.tolerance_ms = 50;
    strcpy(t.interrupt, "dead");
    t.uplink = FIRC_UPLINK_IFACE;
    strcpy(t.uplink_ref, "wg0");
    t.bw = bw_defaults("https://cdn.test/p.bin");
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    char buf[1024];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n--select\nlatency\n--bw-url\nhttps://cdn.test/p.bin\n"
                  "--bw-strategy\nthroughput\n--bw-min-mbps\n0\n--bw-speed-tolerance\n20\n"
                  "--bw-interval\n21600\n--bw-timeout\n10\n--bw-sample-mib\n8\n--bw-budget-mib\n256\n"
                  "--bw-confirmations\n2\n--bw-selected-interval\n600\n"
                  "--bw-mem\n" FIRC_TUNNELS_CACHE_DIR "/a.bw\n--bw-uplink\niface:wg0\n-t\n5\n",
                  buf);
    free(t.bw.url);
    t.bw.url = NULL;
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_bandwidth_memory_path_that_does_not_fit_starts_nothing(void)
{
    env_setup("ok");
    static char dir[PATH_MAX + 1];
    memset(dir, 'x', PATH_MAX);
    dir[0] = '/';
    setenv("FIRC_TUNNELS_CACHE_DIR", dir, 1);
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    t.bw = bw_defaults("https://cdn.test/p.bin");
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "a").status);
    char buf[64];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_STR_EQ("", buf);
    free(t.bw.url);
    rec_close(&r);
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_teardown();
    PASS();
}

TEST the_longest_argv_fits(void)
{
    env_setup("ok");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t t;
    tun_init(&t, "a", 0, links, 1);
    strcpy(t.select, "latency");
    t.selected_check_interval_s = 15;
    t.tolerance_ms = 80;
    t.failback = true;
    t.idle_timeout_set = true;
    strcpy(t.interrupt, "degraded");
    t.bw = bw_defaults("https://cdn.test/p.bin");
    t.bw.adaptive = true;
    t.insecure = true;
    strcpy(t.ca, "/opt/ca.pem");
    strcpy(t.fingerprint, "firefox");
    t.kernel_tcp = true;
    char *urls[FIRC_TUN_MAX_CHECK_URLS];
    for (size_t i = 0; i < FIRC_TUN_MAX_CHECK_URLS; i++) {
        urls[i] = "http://check.test/";
        t.check_urls[i] = urls[i];
    }
    t.n_check_urls = FIRC_TUN_MAX_CHECK_URLS;
    strcpy(t.check_status, "200-299");
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t mark = 0x10000;
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_tcp_pool(r.s, &(const firc_ip_t){{198, 18, 0, 0}, 4}, 15);
    firc_tunsup_set_tcp_pool(r.s, &(const firc_ip_t){{0xfd, 0x37, 0x9a, 0x5c, 0xbe, 0x10}, 16}, 48);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, &mark, NULL));
    run_ms(&r, 700);
    char buf[4096];
    read_file(g_argv, buf, sizeof buf);
    size_t n = 0;
    for (const char *p = buf; *p != 0; p++) {
        n += *p == '\n';
    }
    ASSERT_EQ_FMT((size_t)82, n, "%zu");
    ASSERT(strstr(buf, "--check-status\n200-299\n") != NULL);
    free(t.bw.url);
    t.bw.url = NULL;
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_restart_spawns_after_the_old_child_is_reaped(void)
{
    env_setup("stubborn");
    char *links[] = {"vless://u@h:443#x"};
    firc_tunnel_t was, now;
    tun_init(&was, "a", 0, links, 1);
    tun_init(&now, "a", 1, links, 1);
    firc_tunnels_t set = {.t = &was, .n = 1};
    firc_tunnels_t none = {0};
    firc_tunnels_t again = {.t = &now, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_second_ms_for_test(r.s, 200);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &none, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &again, NULL, NULL));
    run_ms(&r, 500);
    char buf[512];
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(0, count_starts(buf, "tunvless1"));
    run_ms(&r, 1200);
    read_file(g_starts, buf, sizeof buf);
    ASSERT_EQ(1, count_starts(buf, "tunvless1"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST a_desync_tunnel_drops_bandwidth_events_quietly(void)
{
    static rec_t r;
    env_setup("desync");
    log_to_file();
    setenv("FAKE_EVENTS",
           "{\"type\":\"bw\",\"running\":true,\"mode\":\"full\",\"spent\":0}\n"
           "{\"type\":\"bw_node\",\"index\":0,\"node\":\"x\",\"mbps\":12.0,\"bytes\":1048576,\"admitted\":false,\"why\":\"\",\"age\":0}",
           1);
    firc_tunnel_t d;
    memset(&d, 0, sizeof d);
    strcpy(d.id, "d");
    strcpy(d.device, "tunvless0");
    d.enable = true;
    d.desync = true;
    firc_tunnels_t dset = {.t = &d, .n = 1};
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &dset, NULL, NULL));
    run_ms(&r, 700);
    ASSERT_EQ(1, r.n_ready);
    ASSERT_EQ(0, r.n_bw_state);
    ASSERT_EQ(0, r.n_bw);
    rec_close(&r);
    log_done();
    char log[4096];
    read_file(g_log, log, sizeof log);
    ASSERT(strstr(log, "unreadable event") == NULL);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(ok_child_up_links_on_stdin);
    RUN_TEST(reap_hook_names_each_child_once_reaped);
    RUN_TEST(argv_failback_only_when_on);
    RUN_TEST(argv_full_and_no_link);
    RUN_TEST(argv_with_every_option_set);
    RUN_TEST(a_nodes_tunnel_is_spawned_with_the_check_url);
    RUN_TEST(a_desync_tunnel_is_spawned_without_the_check_url_and_the_ipv6_pool);
    RUN_TEST(a_new_check_url_restarts_each_nodes_child_once);
    RUN_TEST(a_new_check_url_reaches_the_restarted_child);
    RUN_TEST(a_disabled_or_backing_off_tunnel_is_not_spawned_by_a_new_check_url);
    RUN_TEST(a_terminating_child_respawns_once_with_the_new_check_url);
    RUN_TEST(argv_minimal_without_options);
    RUN_TEST(a_desync_tunnel_is_spawned_with_its_memory_file);
    RUN_TEST(child_gets_the_files_directory);
    RUN_TEST(a_desync_tunnel_takes_no_node_settings);
    RUN_TEST(a_desync_tunnel_with_a_mark_carries_it);
    RUN_TEST(a_desync_tunnel_with_no_mark_has_no_m_option);
    RUN_TEST(a_desync_memory_path_too_long_is_not_spawned);
    RUN_TEST(a_nodes_tunnel_argv_has_no_desync_option);
    RUN_TEST(a_desync_child_is_up_on_ready_and_stays_up);
    RUN_TEST(snapshot_keeps_last_32);
    RUN_TEST(a_full_list_is_answered_beside_the_kept_rows);
    RUN_TEST(two_lists_at_once_are_told_apart);
    RUN_TEST(a_list_longer_than_the_memory_is_cut);
    RUN_TEST(a_silent_child_times_the_list_out);
    RUN_TEST(a_flow_list_names_each_flow_s_node_by_its_list_position);
    RUN_TEST(a_desync_flow_list_carries_strategies_and_the_fallback);
    RUN_TEST(a_flow_list_not_ended_in_time_gives_up_at_its_deadline);
    RUN_TEST(a_flow_list_finds_each_node_once_and_keeps_at_most_4096_flows);
    RUN_TEST(a_flow_list_ends_on_its_own_end_line_only);
    RUN_TEST(a_child_that_dies_midway_releases_every_ask);
    RUN_TEST(a_stopped_tunnel_releases_its_ask);
    RUN_TEST(a_forget_takes_the_row_and_the_total);
    RUN_TEST(an_ask_needs_a_running_desync_child);
    RUN_TEST(snapshot_update_moves_the_key_to_the_end);
    RUN_TEST(dsy_table_keeps_tcp_and_quic_rows);
    RUN_TEST(snapshot_lists_failing_id0_rows_by_age);
    RUN_TEST(full_table_evicts_a_none_row_before_a_failing_one);
    RUN_TEST(full_table_keeps_a_closed_quic_row);
    RUN_TEST(snapshot_drops_rows_the_engine_forgot);
    RUN_TEST(forgotten_rows_give_their_places_to_new_names);
    RUN_TEST(a_fallback_row_is_never_none);
    RUN_TEST(snapshot_keeps_via_and_retry_at);
    RUN_TEST(full_table_keeps_a_failing_nonzero_id_row);
    RUN_TEST(reset_and_exit_drop_table);
    RUN_TEST(own_stats_keep_the_last_line_of_each_strategy);
    RUN_TEST(own_stats_hold_64_strategies);
    RUN_TEST(stats_go_when_the_child_goes);
    RUN_TEST(real_tunvless_runs_a_desync_slot);
    RUN_TEST(desync_count_is_the_childs_key_count);
    RUN_TEST(full_table_evicts_a_none_row_first);
    RUN_TEST(full_table_of_named_rows_drops_a_new_none_row);
    RUN_TEST(clear_command_written_when_live);
    RUN_TEST(order_command_written_when_live);
    RUN_TEST(an_order_before_ready_reaches_the_child_on_ready);
    RUN_TEST(an_order_owed_by_a_child_restarted_before_ready_is_dropped);
    RUN_TEST(epoch_command_framed_and_bad_tokens_refused);
    RUN_TEST(a_desync_tunnel_with_a_fallback_carries_its_mark);
    RUN_TEST(fallback_command_framed_and_refused_without_fallback);
    RUN_TEST(desync_commands_refused_on_a_nodes_slot);
    RUN_TEST(dsy_events_on_a_nodes_slot_keep_no_table);
    RUN_TEST(settle_hook_runs_once_after_a_burst);
    RUN_TEST(a_nodes_child_is_not_up_on_ready_alone);
    RUN_TEST(a_kernel_tcp_tunnel_is_spawned_with_its_port_and_pool);
    RUN_TEST(a_kernel_tcp_tunnel_without_a_pool_gets_only_its_port);
    RUN_TEST(stderr_logged_by_level_without_links);
    RUN_TEST(crash_restarts_with_growing_backoff);
    RUN_TEST(backoff_doubles_up_to_sixty);
    RUN_TEST(twenty_restarts_leave_one_warning);
    RUN_TEST(backoff_resets_after_stable_run);
    RUN_TEST(badconf_not_restarted);
    RUN_TEST(flood_line_dropped_loop_responsive);
    RUN_TEST(a_child_that_never_pauses_leaves_the_loop_free);
    RUN_TEST(noread_child_never_blocks_loop);
    RUN_TEST(closed_stdin_counts_as_failed_start);
    RUN_TEST(stop_kills_child_ignoring_term);
    RUN_TEST(apply_unchanged_keeps_child);
    RUN_TEST(apply_changed_restarts_only_that);
    RUN_TEST(apply_disabled_and_absent_stopped);
    RUN_TEST(bad_config_waits_for_a_changed_apply);
    RUN_TEST(uplink_tunnel_started_after_its_uplink);
    RUN_TEST(child_inherits_no_helper_pipe);
    RUN_TEST(each_tag_is_relayed_at_its_level_without_it);
    RUN_TEST(empty_dev_or_node_ignored_once_logged);
    RUN_TEST(oversize_lines_warned_per_stream);
    RUN_TEST(device_swap_waits_for_the_old_holder);
    RUN_TEST(a_swap_across_stems_waits_for_the_old_child);
    RUN_TEST(repeated_apply_keeps_the_kill_deadline);
    RUN_TEST(a_node_change_goes_down_the_open_stdin_without_a_restart);
    RUN_TEST(an_unanswered_node_list_restarts_the_child);
    RUN_TEST(the_ack_clock_starts_once_the_child_is_ready);
    RUN_TEST(a_child_that_closed_stdin_is_restarted_for_new_nodes);
    RUN_TEST(a_full_pin_table_restarts_the_child_once);
    RUN_TEST(check_events_before_ready_reach_the_list_positions);
    RUN_TEST(a_bw_node_event_maps_its_index_to_the_sent_position);
    RUN_TEST(bandwidth_events_of_a_terminating_child_are_dropped);
    RUN_TEST(indexes_name_positions_in_the_list_last_sent);
    RUN_TEST(an_empty_active_list_means_no_live_node);
    RUN_TEST(a_node_table_past_its_cap_restarts_instead);
    RUN_TEST(removed_nodes_past_the_limit_restart_the_child);
    RUN_TEST(removed_nodes_under_the_limit_go_down_the_open_stdin);
    RUN_TEST(removed_nodes_under_four_per_live_node_go_down_the_open_stdin);
    RUN_TEST(kept_and_repeated_links_are_not_counted_as_removed);
    RUN_TEST(the_index_map_starts_again_with_each_child);
    RUN_TEST(a_refused_line_keeps_later_indexes_exact);
    RUN_TEST(a_refused_line_without_a_name_is_told_by_number);
    RUN_TEST(a_refused_name_is_decoded_and_cut);
    RUN_TEST(the_first_list_ack_maps_events_before_ready);
    RUN_TEST(a_numbering_disagreement_goes_by_name_once);
    RUN_TEST(a_refusal_told_short_goes_by_name);
    RUN_TEST(an_ack_for_other_lines_goes_by_name);
    RUN_TEST(an_unasked_ack_and_refusal_change_nothing);
    RUN_TEST(a_stray_refusal_is_not_counted_for_the_next_list);
    RUN_TEST(a_refusal_past_the_list_goes_by_name);
    RUN_TEST(a_terminating_child_has_no_ack_clock);
    RUN_TEST(a_command_to_an_idle_child_is_written_before_the_loop_turns);
    RUN_TEST(a_partial_write_keeps_the_tail_in_order);
    RUN_TEST(map_acks_do_not_consume_nodes_acks);
    RUN_TEST(a_short_map_ack_is_flagged_as_drift);
    RUN_TEST(an_unanswered_map_restarts_the_child_after_10_s);
    RUN_TEST(an_unanswered_pin_table_restarts_the_child_after_10_s);
    RUN_TEST(a_command_before_ready_is_refused);
    RUN_TEST(inbounds_command_reaches_the_child);
    RUN_TEST(wake_command_is_the_verb_the_links_and_the_empty_line);
    RUN_TEST(first_command_is_the_verb_the_link_and_the_empty_line);
    RUN_TEST(an_empty_inbounds_command_is_the_verb_and_the_empty_line);
    RUN_TEST(inbounds_before_ready_is_refused);
    RUN_TEST(a_null_inbounds_text_is_the_empty_command);
    RUN_TEST(an_inbound_link_takes_a_node_number);
    RUN_TEST(a_refused_inbound_line_keeps_node_numbers);
    RUN_TEST(a_pool_inbound_numbers_nothing);
    RUN_TEST(an_inbound_numbered_link_keeps_its_index_in_a_later_list);
    RUN_TEST(a_lost_inbounds_ack_pops_and_drifts);
    RUN_TEST(inbound_links_past_the_index_cap_keep_node_numbers);
    RUN_TEST(a_link_refused_again_is_warned_once);
    RUN_TEST(refusals_past_4096_go_by_name_once);
    RUN_TEST(a_restarted_child_starts_with_no_pending_list);
    RUN_TEST(an_inbounds_command_behind_an_unsent_list_acks_in_order);
    RUN_TEST(a_starved_child_that_found_a_later_node_is_restarted_once);
    RUN_TEST(a_failover_without_no_node_is_not_restarted);
    RUN_TEST(a_starved_child_back_on_the_head_is_not_restarted);
    RUN_TEST(a_starved_child_with_half_the_head_is_restarted);
    RUN_TEST(a_starved_child_on_the_second_node_is_restarted);
    RUN_TEST(a_second_recovery_inside_the_floor_is_not_restarted);
    RUN_TEST(a_recovery_after_the_floor_is_restarted_again);
    RUN_TEST(a_no_node_from_a_run_that_ended_does_not_restart_the_next);
    RUN_TEST(a_recovery_swallowed_by_the_floor_clears_the_starving);
    RUN_TEST(a_tunnel_with_fewer_links_than_slots_is_not_restarted);
    RUN_TEST(duplicate_links_do_not_hide_the_head);
    RUN_TEST(an_unnumbered_node_is_not_the_head);
    RUN_TEST(a_refused_head_link_is_not_part_of_the_head);
    RUN_TEST(refusals_of_an_older_list_still_exclude_by_hash);
    RUN_TEST(an_inbounds_ack_keeps_the_node_refusals);
    RUN_TEST(a_starved_child_is_restarted_on_demand);
    RUN_TEST(a_child_with_a_node_is_not_restarted_on_demand);
    RUN_TEST(a_child_that_has_not_starved_is_not_restarted_on_demand);
    RUN_TEST(a_starved_child_that_lost_its_node_again_is_restarted_on_demand);
    RUN_TEST(an_active_that_arrives_while_terminating_does_not_restart_again);
    RUN_TEST(a_starved_child_in_backoff_is_not_restarted_on_demand);
    RUN_TEST(a_burst_of_network_changes_restarts_once_after_it_settles);
    RUN_TEST(a_network_change_sends_net_to_a_tunnel_that_holds_its_nodes);
    RUN_TEST(a_starved_tunnel_restarted_by_the_pass_gets_no_net);
    RUN_TEST(a_tunnel_in_its_start_pass_gets_net_on_ready);
    RUN_TEST(a_net_owed_by_a_child_restarted_before_ready_is_dropped);
    RUN_TEST(net_is_skipped_while_stdin_has_a_pending_tail);
    RUN_TEST(a_desync_tunnel_gets_no_net);
    RUN_TEST(a_child_about_to_look_again_is_left_alone);
    RUN_TEST(the_floor_doubles_while_the_tunnel_stays_starved);
    RUN_TEST(the_floor_stops_at_three_hundred);
    RUN_TEST(after_a_node_the_floor_starts_from_thirty_again);
    RUN_TEST(a_stopped_supervisor_drops_the_settle);
    RUN_TEST(two_starved_tunnels_are_both_restarted);
    RUN_TEST(a_retired_starved_tunnel_is_not_restarted);
    RUN_TEST(a_node_held_for_a_moment_does_not_reset_the_floor);
    RUN_TEST(a_change_refused_by_the_floor_is_served_when_it_ends);
    RUN_TEST(one_change_does_not_keep_two_dead_tunnels_restarting);
    RUN_TEST(a_tunnel_that_starved_after_the_change_is_not_served_by_it);
    RUN_TEST(a_node_after_the_change_cancels_what_it_owed);
    RUN_TEST(a_hold_counts_from_the_first_node_of_the_run);
    RUN_TEST(a_short_hold_ended_by_an_exit_does_not_reset_the_floor);
    RUN_TEST(a_long_hold_ended_by_an_exit_resets_the_floor);
    RUN_TEST(an_empty_active_ends_the_hold);
    RUN_TEST(a_run_started_on_demand_still_expects_the_head);
    RUN_TEST(a_run_started_on_demand_that_takes_the_head_stays);
    RUN_TEST(a_run_started_on_demand_with_part_of_the_head_stays);
    RUN_TEST(a_run_started_on_demand_that_starves_itself_needs_the_whole_head);
    RUN_TEST(a_run_started_on_demand_waits_for_its_own_no_node);
    RUN_TEST(an_address_held_elsewhere_stops_the_spawn);
    RUN_TEST(a_restart_request_rechecks_bad_config);
    RUN_TEST(a_v6_holder_is_named_by_its_v6);
    RUN_TEST(an_unreadable_address_list_warns_once_and_starts);
    RUN_TEST(the_gate_holds_a_first_spawn);
    RUN_TEST(the_gate_holds_a_backoff_restart);
    RUN_TEST(the_gate_holds_a_reconfigure_restart);
    RUN_TEST(the_gate_holds_a_deferred_holder_s_successor);
    RUN_TEST(the_gate_holds_an_edit_of_a_tunnel_without_a_child);
    RUN_TEST(the_gate_holds_a_restart_request_without_a_child);
    RUN_TEST(an_open_after_a_disable_spawns_nothing);
    RUN_TEST(an_open_after_an_edit_spawns_nothing);
    RUN_TEST(an_open_after_a_stop_spawns_nothing);
    RUN_TEST(an_open_after_a_restart_already_spawned_spawns_nothing);
    RUN_TEST(an_open_bypasses_the_gate_once);
    RUN_TEST(an_open_for_a_retired_slot_spawns_nothing_in_its_successor);
    RUN_TEST(a_deferred_open_drops_the_router_wait);
    RUN_TEST(tunsup_svc_block_after_nodes);
    RUN_TEST(tunsup_svc_runtime_update);
    RUN_TEST(tunsup_svc_refuses_a_desync_tunnel_and_bad_sets);
    RUN_TEST(tunsup_latency_multi_url_and_idle_argv);
    RUN_TEST(tunsup_order_idle_zero_and_latency_defaults_argv);
    RUN_TEST(tunsup_bw_and_interrupt_argv_and_events);
    RUN_TEST(a_bandwidth_tunnel_gets_every_value_its_memory_and_its_uplink);
    RUN_TEST(a_bandwidth_memory_path_that_does_not_fit_starts_nothing);
    RUN_TEST(the_longest_argv_fits);
    RUN_TEST(a_restart_spawns_after_the_old_child_is_reaped);
    RUN_TEST(a_desync_tunnel_drops_bandwidth_events_quietly);
    GREATEST_MAIN_END();
}
