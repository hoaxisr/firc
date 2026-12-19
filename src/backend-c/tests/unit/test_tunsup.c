#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier): pipe2() */
#include "greatest.h"
#include "tmpdirs.h"
#include "strategy_test_util.h"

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
#include "firc/strategy_compat.h"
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
    unsetenv("FAKE_D2_FAIL");
    unsetenv("FAKE_D2_FAIL_RUN");
    unsetenv("FAKE_D2_FAIL_MIN_RUN");
    unsetenv("FAKE_D2_KIND");
    unsetenv("FAKE_D2_WHY");
    unsetenv("FAKE_D2_FD_OUT");
    unsetenv("FAKE_D2_HOLD_PREPARED");
    unsetenv("FAKE_D2_GONE_PID_FILE");
    unsetenv("FAKE_D2_START_RESULT");
    unsetenv("FIRC_DESYNC_POLICY");
    unsetenv("FAKE_POLICY_EVENTS");
    unsetenv("FAKE_POLICY_STATE");
    unsetenv("FAKE_POLICY_GEN");
    unsetenv("FAKE_POLICY_SAVE_ERROR");
    unsetenv("FAKE_POLICY_CLEAR_MODE");
    unsetenv("FAKE_POLICY_CLEAR_ERROR");
    unsetenv("FAKE_POLICY_CLEAR_DELAY");
    for (int i = 1; i <= 8; i++) {
        char name[16];
        snprintf(name, sizeof name, "FAKE_RUN_%d", i);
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

static bool gone(pid_t pid)
{
    return pid > 0 && kill(pid, 0) == -1 && errno == ESRCH;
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
        rec_close(g_open);
    }
    if (g_log_fd >= 0) {
        firc_log_set_fd(STDOUT_FILENO);
        close(g_log_fd);
        g_log_fd = -1;
    }
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    unsetenv("FIRC_DESYNC_POLICY");
    unsetenv("FAKE_POLICY_CLEAR_MODE");
    unsetenv("FAKE_POLICY_CLEAR_ERROR");
    unsetenv("FAKE_POLICY_CLEAR_DELAY");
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
    /* catches: an option dropped or reordered when all are set, or an argv array one slot short under sanitize */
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
    const uint8_t pool[4] = {198, 18, 0, 0};
    firc_tunsup_set_tcp_pool(r.s, pool, 15);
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

TEST a_desync_tunnel_is_spawned_without_the_check_url(void)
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
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n"
                  "--tcp-port\n3604\n--desync\n--desync-mem\n" FIRC_TUNNELS_CACHE_DIR "/d.desync\n",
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
    ASSERT_EQ(0, kill(nth_pid(r.snap_starts, "tunvless0", 1), 0));
    ASSERT_EQ(0, kill(nth_pid(r.snap_starts, "tunvless1", 0), 0));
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
                  "--tcp-port\n3604\n--desync\n--desync-mem\n" FIRC_TUNNELS_CACHE_DIR "/d.desync\n",
                  buf);
    rec_close(&r);
    ASSERT(no_children());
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
    /* catches: --tcp-port or --tcp-pool missing, a wrong port, or a wrong pool text */
    env_setup("ok");
    char *links[] = {"vless://secret@h1:443#one"};
    firc_tunnel_t t;
    tun_init(&t, "a", 7, links, 1);
    t.kernel_tcp = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t marks[] = {0};
    static rec_t r;
    rec_open(&r);
    const uint8_t pool[4] = {198, 18, 0, 0};
    firc_tunsup_set_tcp_pool(r.s, pool, 15);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, marks, NULL));
    run_ms(&r, 700);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless7\n-a\n203.0.113.8/32\n-A\n1\n--by\nlatency\n--interval\n30\n"
                  "--silence\n10\n-t\n5\n--tcp-port\n3607\n--tcp-pool\n198.18.0.0/15\n",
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
    /* catches: a changed tunnel left running, or its neighbour restarted with it */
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
    ASSERT_EQ(0, kill(nth_pid(r.snap_starts, "tunvless0", 0), 0));
    ASSERT_EQ(0, kill(nth_pid(r.snap_starts, "tunvless1", 1), 0));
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
    if (kill(pid, 0) == 0) {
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
    /* catches: pins_full ignored, or logged and acted on more than once */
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
    ASSERT_EQ(0, kill(nth_pid(buf, "tunvless0", 1), 0));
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
    ASSERT_EQ(0, kill(nth_pid(buf, "tunvless0", 0), 0));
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
    snprintf(g_dsy_ev + off, sizeof g_dsy_ev - off,
             "%s{\"type\":\"dsy\",\"key\":\"k%d.example\",\"id\":%d,\"wins\":%u,\"losses\":%u,\"at\":%ld,"
             "\"keys\":99}",
             off > 0 ? "\n" : "", i, id, wins, losses, at);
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
    ASSERT_EQ(1, e[31].id);
    ASSERT_EQ(1u, e[31].wins);
    ASSERT_EQ(1001, e[31].at);
    ASSERT_STR_EQ("k32.example", e[0].key);
    ASSERT_EQ(32, e[0].id);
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
    ASSERT_EQ(9, two[0].id);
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
    ASSERT_EQ(9, e[1].id);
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"k0.example\",\"id\":3,\"wins\":4,\"losses\":1,\"at\":100,\"keys\":2}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"k0.example\",\"id\":5,\"wins\":1,\"losses\":0,\"at\":200,\"proto\":\"quic\",\"keys\":2}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"k1.example\",\"id\":2,\"wins\":1,\"losses\":0,\"at\":250,\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"k0.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":300,\"proto\":\"quic\",\"closed\":true,\"keys\":3}");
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
    ASSERT_EQ(0, e[0].id);
    ASSERT_EQ(0u, e[0].wins);
    ASSERT_EQ(25u, e[0].losses);
    ASSERT_EQ(300, e[0].at);
    ASSERT_STR_EQ("k1.example", e[1].key);
    ASSERT_FALSE(e[1].quic);
    ASSERT_STR_EQ("k0.example", e[2].key);
    ASSERT_FALSE(e[2].quic);
    ASSERT_FALSE(e[2].closed);
    ASSERT_EQ(3, e[2].id);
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"d.example\",\"id\":0,\"wins\":3,\"losses\":0,\"at\":50,\"via\":\"desync\",\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"b.example\",\"id\":0,\"wins\":2,\"losses\":0,\"at\":100,\"via\":\"fallback\",\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":0,\"wins\":1,\"losses\":0,\"at\":200,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"c.example\",\"id\":5,\"wins\":1,\"losses\":0,\"at\":300,\"keys\":4}");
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"none.example\",\"id\":0,\"wins\":1,\"losses\":0,\"at\":150,\"keys\":99}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"fb.example\",\"id\":0,\"wins\":1,\"losses\":0,\"at\":200,\"via\":\"fallback\",\"keys\":99}");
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"w.example\",\"id\":2,\"wins\":1,\"losses\":0,\"at\":100,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"x.example\",\"id\":3,\"wins\":2,\"losses\":0,\"at\":200,\"via\":\"desync\",\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"y.example\",\"id\":0,\"wins\":0,\"losses\":0,\"at\":300,\"via\":\"fallback\",\"learning\":true,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"z.example\",\"id\":4,\"wins\":0,\"losses\":46,\"at\":400,\"proto\":\"quic\",\"closed\":true,"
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

TEST snapshot_opens_a_closed_row_a_day_old(void)
{
    env_setup("desync");
    g_dsy_ev[0] = 0;
    dsy_raw("{\"type\":\"dsy\",\"key\":\"old.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":300,\"proto\":\"quic\",\"closed\":true,\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"boot.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":0,\"proto\":\"quic\",\"closed\":true,\"keys\":3}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"late.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":200000,\"proto\":\"quic\",\"closed\":true,\"keys\":3}");
    setenv("FAKE_EVENTS", g_dsy_ev, 1);
    firc_tunnel_t t;
    firc_tunnels_t set;
    desync_one(&t, &set);
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_until_dsy(&r, 3, "late.example", 3000);
    firc_dsy_entry_t e[4];
    ASSERT_EQ(3, firc_tunsup_desync_snapshot(r.s, "a", e, 4, 300 + 86400));
    ASSERT_STR_EQ("old.example", e[2].key);
    ASSERT(e[2].closed);
    ASSERT_EQ(3, firc_tunsup_desync_snapshot(r.s, "a", e, 4, 300 + 86401));
    ASSERT_STR_EQ("late.example", e[0].key);
    ASSERT(e[0].closed);
    ASSERT_STR_EQ("boot.example", e[1].key);
    ASSERT(e[1].closed);
    ASSERT_STR_EQ("old.example", e[2].key);
    ASSERT_FALSE(e[2].closed);
    ASSERT(e[2].quic);
    ASSERT_EQ(300, e[2].at);
    ASSERT_EQ(25u, e[2].losses);
    firc_dsy_entry_t again[4];
    ASSERT_EQ(3, firc_tunsup_desync_snapshot(r.s, "a", again, 4, 300 + 86400));
    ASSERT(again[2].closed);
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"d.example\",\"id\":5,\"wins\":1,\"losses\":0,\"at\":1,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":0,\"wins\":3,\"losses\":0,\"at\":2,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"b.example\",\"id\":0,\"wins\":0,\"losses\":2,\"at\":3,\"keys\":4}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"c.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":4,\"proto\":\"quic\","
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"f.example\",\"id\":0,\"wins\":0,\"losses\":2,\"at\":1,\"keys\":40}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"n.example\",\"id\":0,\"wins\":3,\"losses\":0,\"at\":2,\"keys\":40}");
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"c.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":50,\"proto\":\"quic\","
            "\"closed\":true,\"keys\":40}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"n.example\",\"id\":0,\"wins\":3,\"losses\":0,\"at\":51,\"keys\":40}");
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"f.example\",\"id\":7,\"wins\":0,\"losses\":3,\"at\":50,\"keys\":40}");
    static rec_t r;
    dsy_run(&r, 32, "f.example");
    static firc_dsy_entry_t e[40];
    size_t n = firc_tunsup_desync_snapshot(r.s, "a", e, 40, DSY_NOW);
    ASSERT_EQ(32, n);
    ASSERT_STR_EQ("f.example", e[0].key);
    ASSERT_EQ(7, e[0].id);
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
    char cache[96], cmd[256];
    snprintf(cache, sizeof cache, "%s/cache", g_dir);
    ASSERT_EQ(0, mkdir(cache, 0700));
    setenv("FIRC_TUNNELS_CACHE_DIR", cache, 1);
    snprintf(cmd, sizeof cmd, REAL_DSYMEMPRE " %s/a.desync dsd.test 7", cache);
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
    ASSERT_EQ(7, e[0].id);
    ASSERT_EQ(1u, e[0].wins);
    ASSERT_EQ(0u, e[0].losses);
    ASSERT_EQ(1, firc_tunsup_desync_count(r.s, "a"));
    ASSERT_EQ(FIRC_OK, firc_tunsup_command(r.s, "a", FIRC_TUN_CMD_EPOCH, "eth9", 4, NULL, 0));
    for (int i = 0; i < 50 && firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW) != 0; i++) {
        run_ms(&r, 100);
    }
    ASSERT_EQ(0, firc_tunsup_desync_snapshot(r.s, "a", e, 4, DSY_NOW));
    ASSERT_EQ(0, firc_tunsup_desync_count(r.s, "a"));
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":1,\"wins\":1,\"losses\":0,\"at\":1,\"keys\":40}");
    dsy_raw("{\"type\":\"dsy\",\"key\":\"b.example\",\"id\":2,\"wins\":1,\"losses\":0,\"at\":2,\"keys\":41}");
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
    dsy_raw("{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":1,\"wins\":1,\"losses\":0,\"at\":1,\"keys\":40}");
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
    ASSERT_EQ(0, e[31].id);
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
        ASSERT(e[i].id != 0);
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
           "{\"type\":\"dsy\",\"key\":\"x.example\",\"id\":1,\"wins\":1,\"losses\":0,\"at\":1,\"keys\":1}\n"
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
    if (firc_tunsup_command(r->s, "a", FIRC_TUN_CMD_EPOCH, "a/b", 3, NULL, 0) != FIRC_ERR_STATE) {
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
                  FIRC_TUNNELS_CACHE_DIR "/d.desync\n--desync-fallback-mark\n0x20000\n",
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
                          "{\"type\":\"dsy\",\"key\":\"x.example\",\"id\":1,\"wins\":1,\"losses\":0,\"at\":1,\"keys\":1}\n"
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

static bool argv_has_within(const char *needle, int ms)
{
    int64_t end = now_ms() + ms;
    char buf[1024];
    while (now_ms() < end) {
        read_file(g_argv, buf, sizeof buf);
        if (strstr(buf, needle) != NULL) {
            return true;
        }
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
    }
    return false;
}

static int starts_count_wait(const char *dev, int want, int ms)
{
    int64_t end = now_ms() + ms;
    char buf[1024];
    int n = 0;
    while (now_ms() < end) {
        read_file(g_starts, buf, sizeof buf);
        n = count_starts(buf, dev);
        if (n >= want) {
            return n;
        }
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
    }
    return n;
}

static void set_manual(firc_tunnel_t *t, const char *id)
{
    t->desync = true;
    t->strategy_mode = FIRC_STRATEGY_MANUAL;
    snprintf(t->strategy, sizeof t->strategy, "%s", id);
}

static const char *mode_id(const firc_snapshot_t *snap, uint32_t proto, uint8_t slot)
{
    const firc_snapshot_entry_t *e = strat_test_d1(snap, proto, slot);
    return e != NULL ? e->id : NULL;
}

/* catches: a snapshot attached to the supervisor changing the auto desync argv */
TEST auto_desync_argv_unchanged_with_snapshot(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategies(r.s, snap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 300);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n--tcp-port\n3604\n--desync\n--desync-mem\n"
                  FIRC_TUNNELS_CACHE_DIR "/d.desync\n",
                  buf);
    ASSERT(strstr(buf, "--desync-pin") == NULL);
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_AUTO, ap.mode);
    ASSERT_STR_EQ("", ap.strategy);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: a manual D1 slot missing from argv, a wrong protocol/range, or --desync-mem leaking in */
TEST manual_d1_argv_every_slot_has_no_memory_file(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    for (int q = 0; q < 2; q++) {
        uint32_t proto = q ? FIRC_PROTO_QUIC : FIRC_PROTO_TCP;
        uint8_t max_slot = q ? 24 : 45;
        for (uint8_t slot = 0; slot <= max_slot; slot++) {
            const char *id = mode_id(snap, proto, slot);
            ASSERT(id != NULL);
            firc_tunnel_t t;
            tun_init(&t, "d", 4, NULL, 0);
            set_manual(&t, id);
            firc_tunnels_t set = {.t = &t, .n = 1};
            static rec_t r;
            rec_open(&r);
            firc_tunsup_set_strategies(r.s, snap);
            ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
            char want[40];
            snprintf(want, sizeof want, "--desync-pin\n%s:%u\n", q ? "quic" : "tcp", (unsigned)slot);
            ASSERTm(want, argv_has_within(want, 2000));
            char buf[1024];
            read_file(g_argv, buf, sizeof buf);
            char exact[256];
            snprintf(exact, sizeof exact,
                     "--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n--tcp-port\n3604\n--desync\n--desync-pin\n%s:%u\n",
                     q ? "quic" : "tcp", (unsigned)slot);
            ASSERT_STR_EQm(exact, exact, buf);
            ASSERT(strstr(buf, "--desync-mem") == NULL);
            rec_close(&r);
        }
    }
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: fallback mark dropped for a manual tunnel, or the memory file path still consulted */
TEST manual_d1_argv_with_fallback_mark_has_no_memory_file(void)
{
    env_setup("desync");
    char cache[160];
    snprintf(cache, sizeof cache, "%s/cache", g_dir);
    mkdir(cache, 0700);
    setenv("FIRC_TUNNELS_CACHE_DIR", cache, 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    const char *id = mode_id(snap, FIRC_PROTO_TCP, 7);
    ASSERT(id != NULL);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    set_manual(&t, id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t dfb[] = {0x2a};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategies(r.s, snap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, dfb));
    run_ms(&r, 300);
    char buf[512];
    read_file(g_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n--tcp-port\n3604\n--desync\n--desync-pin\ntcp:7\n"
                  "--desync-fallback-mark\n0x2a\n",
                  buf);
    ASSERT(strstr(buf, "--desync-mem") == NULL);
    char mem[192];
    snprintf(mem, sizeof mem, "%s/d.desync", cache);
    ASSERT_EQ(-1, access(mem, F_OK));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: a bad manual config starting a child, touching a neighbour, or a wrong why */
TEST manual_missing_catalog_rejected_before_spawn_and_neighbour_runs(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    log_to_file();
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"A\"]}", 1);
    firc_tunnel_t t[2];
    tun_init(&t[0], "d", 4, NULL, 0);
    set_manual(&t[0], "d1:0000000000000000000000000000000000000000000000000000000000000000");
    char *links[] = {"vless://u@h:443#a"};
    tun_init(&t[1], "a", 5, links, 1);
    firc_tunnels_t set = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    firc_tun_state_t bad = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, bad.status);
    ASSERT_STR_EQ("strategy catalog is not available", bad.why);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && !ap.has_child && !ap.live && !ap.run_cfg_known && ap.rejected);
    ASSERT(firc_tunsup_applied(r.s, "zz", &ap) == false);
    ASSERT(!ap.known);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(0, count_starts(starts, "tunvless4"));
    ASSERT_EQ(1, count_starts(starts, "tunvless5"));
    log_done();
    char logbuf[4096];
    read_file(g_log, logbuf, sizeof logbuf);
    ASSERT(strstr(logbuf, "ERR tunvless4: strategy refused, not started: strategy catalog is not available\n") != NULL);
    ASSERT_EQ(1, count_of(logbuf, "strategy refused, not started: strategy catalog is not available"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static bool manual_rejected_with(const firc_snapshot_t *snap, const char *id, const char *want_why)
{
    env_setup("desync");
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    set_manual(&t, id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategies(r.s, snap);
    int ok = firc_tunsup_apply(r.s, &set, NULL, NULL) == FIRC_OK;
    firc_tun_state_t st = state_of(r.s, "d");
    firc_tun_applied_t ap;
    (void)firc_tunsup_applied(r.s, "d", &ap);
    char starts[256];
    read_file(g_starts, starts, sizeof starts);
    ok = ok && st.status == FIRC_TUN_ST_BAD_CONFIG && strcmp(st.why, want_why) == 0 && !firc_tunsup_has_child(r.s, "d") &&
         ap.known && !ap.has_child && !ap.run_cfg_known && ap.rejected && strstr(starts, "tunvless4") == NULL;
    if (!ok) {
        fprintf(stderr, "manual reject: status=%d why=\"%s\"\\n", (int)st.status, st.why);
    }
    rec_close(&r);
    ok = ok && no_children();
    env_teardown();
    return ok;
}

/* catches: lenient static validation, raw D2 not statically compatible in PR-5, or a missing snapshot host */
TEST manual_catalog_reasons_are_exact(void)
{
    firc_strategy_snapshot_host_t *d1 = strat_test_host(NULL);
    ASSERT(d1 != NULL);
    const firc_snapshot_t *d1_snap = strat_test_snap(d1);
    const char *tcp1 = mode_id(d1_snap, FIRC_PROTO_TCP, 1);
    ASSERT(tcp1 != NULL);

    firc_snapshot_t invalid_fake;
    firc_snapshot_entry_t *invalid_entries = strat_test_clone_entries(d1_snap, &invalid_fake);
    ASSERT(invalid_entries != NULL);
    const firc_snapshot_entry_t *real = strat_test_d1(d1_snap, FIRC_PROTO_TCP, 1);
    firc_snapshot_entry_t *mut = &invalid_entries[real - d1_snap->entries];
    mut->compatible = false;
    snprintf(mut->unavailable_reason, sizeof mut->unavailable_reason, "%s", "static requirement missing");
    ASSERT(manual_rejected_with(d1_snap, "d1:0000000000000000000000000000000000000000000000000000000000000000",
                                "no strategy with this id"));
    ASSERT(manual_rejected_with(&invalid_fake, tcp1, "static requirement missing"));
    free(invalid_entries);

    /* PR-5: both raw-required and flow-only D2 entries pass static strategy
       validation, but manual D2 launch requires the retained host snapshot
       bytes; snapshot-only attachment is refused structurally before spawn
       instead of silently launching without a snapshot FD. */
    const char *d2_docs[2] = {STRAT_TEST_D2_RAW_DOC, STRAT_TEST_D2_DOC};
    for (size_t i = 0; i < 2; i++) {
        firc_strategy_snapshot_host_t *both = strat_test_host(d2_docs[i]);
        ASSERT(both != NULL);
        const firc_snapshot_t *snap = strat_test_snap(both);
        const firc_snapshot_entry_t *d2 = strat_test_d2(snap);
        ASSERT(d2 != NULL);
        ASSERT(d2->valid && d2->compatible);
        ASSERT_STR_EQ("", d2->unavailable_reason);
        env_setup("desync");
        firc_tunnel_t t;
        tun_init(&t, "d", 4, NULL, 0);
        set_manual(&t, d2->id);
        firc_tunnels_t set = {.t = &t, .n = 1};
        static rec_t r;
        rec_open(&r);
        firc_tunsup_set_strategies(r.s, snap);
        ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
        run_ms(&r, 200);
        firc_tun_state_t st = state_of(r.s, "d");
        ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
        ASSERT(strstr(st.why, "snapshot_unavailable") != NULL);
        ASSERT(strstr(st.why, "snapshot host serialized bytes are not available") != NULL);
        ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
        char starts[256];
        read_file(g_starts, starts, sizeof starts);
        ASSERT(strstr(starts, "tunvless4") == NULL);
        rec_close(&r);
        ASSERT(no_children());
        env_teardown();
        firc_strategy_snapshot_host_free(both);
    }
    firc_strategy_snapshot_host_free(d1);
    PASS();
}

/* catches: a stale why/flag after fixing the config, or no retry after a refusal */
TEST manual_refusal_recovers_after_a_valid_config_and_clears_why(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    set_manual(&t, "d1:0000000000000000000000000000000000000000000000000000000000000000");
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategies(r.s, snap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "d").status);
    ASSERT_STR_EQ("no strategy with this id", state_of(r.s, "d").why);

    const char *id = mode_id(snap, FIRC_PROTO_TCP, 1);
    ASSERT(id != NULL);
    set_manual(&t, id);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_STARTING, st.status);
    ASSERT_STR_EQ("", st.why);
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && !ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id, ap.strategy);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.live && ap.has_child && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id, ap.strategy);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(1, count_starts(starts, "tunvless4"));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: applied accessor reporting the desired cfg during a terminating overlap or after a reap */
TEST applied_accessor_keeps_the_old_child_until_reaped(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("noread");
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    const char *id7 = mode_id(snap, FIRC_PROTO_TCP, 7);
    const char *id45 = mode_id(snap, FIRC_PROTO_TCP, 45);
    ASSERT(id7 != NULL && id45 != NULL);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    set_manual(&t, id7);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategies(r.s, snap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && !ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id7, ap.strategy);
    ASSERT_EQ(FIRC_TUN_ST_STARTING, state_of(r.s, "d").status);
    ASSERT_EQ(1, starts_count_wait("tunvless4", 1, 1000));

    /* Reconfigure to another strategy while the old child is still alive: the applied view must stay old. */
    set_manual(&t, id45);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && !ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id7, ap.strategy);

    run_ms(&r, 400);
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && !ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id45, ap.strategy);
    ASSERT_EQ(2, starts_count_wait("tunvless4", 2, 1000));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: the applied state lost across exit/backoff or rewritten without a new spawn */
TEST applied_accessor_tracks_ready_exit_backoff_and_rejected_config(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    const char *id7 = mode_id(snap, FIRC_PROTO_TCP, 7);
    ASSERT(id7 != NULL);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    set_manual(&t, id7);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategies(r.s, snap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    ASSERT_EQ(FIRC_TUN_ST_STARTING, state_of(r.s, "d").status);
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id7, ap.strategy);

    /* A config edit that cannot resolve must not overwrite the tracked run config, and rejects cleanly. */
    set_manual(&t, "d1:0000000000000000000000000000000000000000000000000000000000000000");
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT_STR_EQ("no strategy with this id", st.why);
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && !ap.has_child && !ap.live && ap.run_cfg_known && ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id7, ap.strategy);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: fallback control needing a learner/memory for a manual pinned D1 tunnel */
TEST manual_d1_fallback_control_works_without_memory(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    const char *id7 = mode_id(snap, FIRC_PROTO_TCP, 7);
    ASSERT(id7 != NULL);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    set_manual(&t, id7);
    firc_tunnels_t set = {.t = &t, .n = 1};
    uint32_t dfb[] = {0x2a};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategies(r.s, snap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, dfb));
    run_ms(&r, 300);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    ASSERT_EQ(FIRC_OK, firc_tunsup_command(r.s, "d", FIRC_TUN_CMD_FALLBACK, "up", 2, NULL, 0));
    run_ms(&r, 100);
    ASSERT_EQ(FIRC_OK, firc_tunsup_command(r.s, "d", FIRC_TUN_CMD_FALLBACK, "down", 4, NULL, 0));
    run_ms(&r, 100);
    char buf[1024];
    read_file(g_stdin, buf, sizeof buf);
    ASSERT(strstr(buf, "fallback up\n") != NULL);
    ASSERT(strstr(buf, "fallback down\n") != NULL);
    ASSERT(strstr(buf, "clear\n") == NULL);
    ASSERT(strstr(buf, "epoch") == NULL);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: crash/exit losing the last spawned config while entering backoff */
TEST applied_accessor_survives_exit_into_backoff(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("crash");
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    const char *id7 = mode_id(snap, FIRC_PROTO_TCP, 7);
    ASSERT(id7 != NULL);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    set_manual(&t, id7);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategies(r.s, snap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 500);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, st.status);
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && !ap.has_child && !ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id7, ap.strategy);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* ---- B-4 manual Desync2 supervisor integration tests -------------------- */

static void write_text_full(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        abort();
    }
    size_t n = strlen(text);
    if (fwrite(text, 1, n, f) != n || fclose(f) != 0) {
        abort();
    }
}

static char *read_bin_file(const char *path, size_t *out_len)
{
    *out_len = 0;
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0) {
        fclose(f);
        return NULL;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    char *buf = malloc((size_t)n + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    if (got != (size_t)n) {
        free(buf);
        return NULL;
    }
    buf[got] = 0;
    *out_len = got;
    return buf;
}

static int count_lines(const char *text)
{
    int n = 0;
    for (const char *p = text; *p != 0; p++) {
        if (*p == '\n') {
            n++;
        }
    }
    return n;
}

static char *make_flow_doc(const char *name, int pos)
{
    char tmp[512];
    int n = snprintf(tmp, sizeof tmp,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"%s\"},\"assets\":{},"
                     "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                     "\"stages\":[{\"kind\":\"split\",\"pos\":\"%d\"}]}]}}",
                     name, pos);
    if (n <= 0 || (size_t)n >= sizeof tmp) {
        return NULL;
    }
    char *out = malloc((size_t)n + 1);
    if (out != NULL) {
        memcpy(out, tmp, (size_t)n + 1);
    }
    return out;
}

static const char *host_d2_id(const firc_strategy_snapshot_host_t *host, char *out, size_t cap)
{
    const firc_snapshot_t *snap = strat_test_snap(host);
    const firc_snapshot_entry_t *d2 = strat_test_d2(snap);
    if (d2 == NULL || cap == 0) {
        return NULL;
    }
    snprintf(out, cap, "%s", d2->id);
    return out;
}

/* Max-metadata flow-only split doc.  Unique split positions give unique IDs
 * and descriptions let tests tune the snapshot reservation between the
 * min and max registry sizes. */
static char *make_maxmeta_flow_doc(size_t desc_len, int pos)
{
    size_t cap = 512u + 128u + desc_len + (size_t)16u * 40u + 1024u;
    char *d = malloc(cap);
    if (d == NULL) {
        return NULL;
    }
    char *p = d;
    int n = snprintf(p, cap, "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                             "\"metadata\":{\"name\":\"");
    if (n <= 0 || (size_t)n >= cap) {
        free(d);
        return NULL;
    }
    p += n;
    for (int i = 0; i < 128; i++) {
        *p++ = 'n';
    }
    n = snprintf(p, cap - (size_t)(p - d), "\",\"description\":\"");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) {
        free(d);
        return NULL;
    }
    p += n;
    for (size_t i = 0; i < desc_len; i++) {
        *p++ = 'd';
    }
    n = snprintf(p, cap - (size_t)(p - d), "\",\"tags\":[");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) {
        free(d);
        return NULL;
    }
    p += n;
    for (int t = 0; t < 16; t++) {
        char tag[33];
        snprintf(tag, sizeof tag, "tag%02d_abcdefghijklmnopqrstuvwxy%c", t, 'a' + (t % 26));
        if (t != 0) {
            *p++ = ',';
        }
        *p++ = '"';
        memcpy(p, tag, 32);
        p += 32;
        *p++ = '"';
    }
    n = snprintf(p, cap - (size_t)(p - d),
                 "]},\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
                 "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"%d\"}]}]}}",
                 pos);
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) {
        free(d);
        return NULL;
    }
    p += n;
    *p = 0;
    return d;
}

static firc_strategy_snapshot_host_t *host_from_docs(const char *const *docs, size_t n)
{
    char *dir = strat_test_make_dir();
    if (dir == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < n; i++) {
        char file[32];
        snprintf(file, sizeof file, "%02zu.json", i);
        if (!strat_test_write(dir, file, docs[i])) {
            free(dir);
            return NULL;
        }
    }
    firc_strategy_snapshot_host_t *host = firc_strategy_snapshot_host_load(dir);
    free(dir);
    return host;
}

static uint64_t host_estimate(const firc_strategy_snapshot_host_t *host)
{
    const uint8_t *bytes = NULL;
    size_t len = 0;
    if (!firc_strategy_snapshot_host_bytes(host, &bytes, &len)) {
        return 0;
    }
    firc_snapshot_reserve_t reserve;
    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    if (firc_strategy_snapshot_estimate(bytes, len, &reserve, &err) != FIRC_OK) {
        return 0;
    }
    return reserve.resident_bytes;
}

static void d2_tun(firc_tunnel_t *t, const char *id, int n, const char *d2id)
{
    tun_init(t, id, n, NULL, 0);
    set_manual(t, d2id);
}

TEST d2_manual_launch_argv_fd_handshake_and_ledger(void)
{
    /* catches: wrong manual D2 args, missing FD 198, node/service input before d2start,
       reservation/gate/temp not booked, or refs not released at shutdown */
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    char fd_out[160];
    snprintf(fd_out, sizeof fd_out, "%s/snapfd", g_dir);
    setenv("FAKE_D2_FD_OUT", fd_out, 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    const uint8_t *bytes = NULL;
    size_t blen = 0;
    ASSERT(firc_strategy_snapshot_host_bytes(host, &bytes, &blen));
    firc_snapshot_reserve_t reserve;
    firc_strategy_error_t serr;
    firc_strategy_error_clear(&serr);
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(bytes, blen, &reserve, &serr));

    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT(firc_tunsup_ready(r.s, "d"));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(d2id, ap.strategy);

    char argv[1024];
    read_file(g_argv, argv, sizeof argv);
    char want[1024];
    snprintf(want, sizeof want,
             "--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n--tcp-port\n3604\n--desync\n"
             "--desync2-id\n%s\n--desync2-snapshot-fd\n198\n--desync2-reserve\n%zu\n"
             "--desync2-await-start\n",
             d2id, reserve.resident_bytes);
    ASSERT_STR_EQ(want, argv);
    ASSERT(strstr(argv, "--desync-mem") == NULL);
    ASSERT(strstr(argv, "--desync-pin") == NULL);

    char stdin_buf[256];
    read_file(g_stdin, stdin_buf, sizeof stdin_buf);
    ASSERT_STR_EQ("d2start\n", stdin_buf);

    size_t got_len = 0;
    char *got = read_bin_file(fd_out, &got_len);
    ASSERT(got != NULL);
    ASSERT_EQ(blen, got_len);
    ASSERT_EQ(0, memcmp(bytes, got, blen));
    free(got);

    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(reserve.resident_bytes, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u, cs.live_refs);
    ASSERT_EQ(1u, cs.acquires);

    firc_tunsup_stop(r.s, 1000);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_d1_auto_and_pinned_do_not_use_b4_resources(void)
{
    env_setup("desync");
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    const char *d1id = mode_id(snap, FIRC_PROTO_TCP, 2);
    ASSERT(d1id != NULL);
    char *links[] = {"vless://u@h:443#a"};
    firc_tunnel_t t[2];
    tun_init(&t[0], "a", 0, links, 1);
    t[0].desync = true; /* auto D1 */
    tun_init(&t[1], "m", 1, NULL, 0);
    set_manual(&t[1], d1id);
    firc_tunnels_t set = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "m").status);
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(0u, cs.live_generations);
    ASSERT_EQ(0u, cs.live_refs);
    char argv[1024];
    read_file(g_argv, argv, sizeof argv);
    ASSERT(strstr(argv, "--desync2-") == NULL);
    ASSERT(strstr(argv, "--desync2-snapshot-fd") == NULL);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_bad_config_structured_kind_why_and_exit2(void)
{
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    firc_tunnel_t t;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;

    /* Structured event before prepared/ready: kind stored, why surfaced, no TUN/ready. */
    env_setup("desync");
    setenv("FAKE_D2_FAIL", "bad_config", 1);
    setenv("FAKE_D2_KIND", "doc_limit", 1);
    setenv("FAKE_D2_WHY", "strategy document too large", 1);
    d2_tun(&t, "d", 4, d2id);
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT_STR_EQ("strategy document too large", st.why);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && !ap.has_child && !ap.live && ap.rejected);
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();

    /* Exit code 2 without a structured event maps to a generic bad_config why. */
    env_setup("desync");
    setenv("FAKE_D2_FAIL", "exit2", 1);
    d2_tun(&t, "d", 4, d2id);
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT_STR_EQ("configuration refused (exit 2)", st.why);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();

    /* Prepared arrives, supervisor sends d2start, then child reports structured failure. */
    env_setup("desync");
    setenv("FAKE_D2_FAIL", "after_prepared_bad_config", 1);
    setenv("FAKE_D2_KIND", "set_limit", 1);
    setenv("FAKE_D2_WHY", "tun open refused", 1);
    d2_tun(&t, "d", 4, d2id);
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT_STR_EQ("tun open refused", st.why);
    char stdin_buf[128];
    read_file(g_stdin, stdin_buf, sizeof stdin_buf);
    ASSERT_STR_EQ("d2start\n", stdin_buf);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();
    firc_strategy_snapshot_host_free(host);
    PASS();
}

TEST d2_gate_wait_busy_timeout_and_temp_budget(void)
{
    /* catches: parallel second D2 launch, unbounded gate wait, temp budget counted
       into resident total, or gate/temp not released on timeout/reap */
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FAKE_D2_FAIL", "hang_before_prepared", 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    const uint8_t *bytes = NULL;
    size_t blen = 0;
    ASSERT(firc_strategy_snapshot_host_bytes(host, &bytes, &blen));
    firc_snapshot_reserve_t reserve;
    firc_strategy_error_t serr;
    firc_strategy_error_clear(&serr);
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(bytes, blen, &reserve, &serr));
    firc_tunnel_t t[2];
    d2_tun(&t[0], "a", 4, d2id);
    d2_tun(&t[1], "b", 5, d2id);
    firc_tunnels_t set = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_d2_gate_wait_ms_for_test(r.s, 150);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(reserve.resident_bytes, led.total_reserved_bytes);
    ASSERT(led.gate_held);
    ASSERT(led.temp_active);
    ASSERT_EQ(blen, led.temp_transport_bytes);
    ASSERT_EQ(reserve.resident_bytes, led.temp_workspace_bytes);
    ASSERT_EQ(blen + reserve.resident_bytes, led.temp_total_bytes);
    ASSERT(firc_tunsup_has_child(r.s, "a"));
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "b"));
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    firc_tun_state_t sb = state_of(r.s, "b");
    ASSERT_EQ(FIRC_TUN_ST_STARTING, sb.status);
    ASSERT(strstr(sb.why, "Desync2 launch gate") != NULL);

    run_ms(&r, 300);
    sb = state_of(r.s, "b");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, sb.status);
    ASSERT(strstr(sb.why, "busy/wait_timeout") != NULL);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "b"));
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(1, count_starts(starts, "tunvless4"));
    ASSERT_EQ(0, count_starts(starts, "tunvless5"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(reserve.resident_bytes, led.total_reserved_bytes);
    ASSERT(led.gate_held);
    ASSERT(led.temp_active);

    /* Immediate busy (wait_ms == 0) is a structured refusal before spawn. */
    firc_tunnel_t add_t[3];
    add_t[0] = t[0];
    add_t[1] = t[1];
    d2_tun(&add_t[2], "c", 6, d2id);
    firc_tunnels_t add = {.t = add_t, .n = 3};
    firc_tunsup_set_d2_gate_wait_ms_for_test(r.s, 0);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &add, NULL, NULL));
    firc_tun_state_t sc = state_of(r.s, "c");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, sc.status);
    ASSERT(strstr(sc.why, "busy/gate_busy") != NULL);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "c"));
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(0, count_starts(starts, "tunvless6"));

    firc_tunsup_stop(r.s, 1000);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_timeout_keeps_reservation_until_confirmed_reap_and_releases_gate(void)
{
    /* catches: releasing reservation on timeout/kill before waitpid reap, or leaking
       the gate/temp budget on a killed before-ready child */
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FAKE_D2_FAIL", "hang_before_prepared", 1);
    setenv("FAKE_STUBBORN_DEV", "tunvless4", 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    uint64_t res = host_estimate(host);
    ASSERT(res > 0);
    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_second_ms_for_test(r.s, 100);
    firc_tunsup_set_d2_launch_timeout_ms_for_test(r.s, 100);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(res, led.total_reserved_bytes);
    ASSERT(led.gate_held);
    ASSERT(led.temp_active);

    /* Before the launch timeout the reservation and gate/temp are held. */
    run_ms(&r, 80);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(res, led.total_reserved_bytes);
    ASSERT(led.gate_held);
    ASSERT(led.temp_active);

    /* Timeout sends SIGTERM first; the stubborn child has not reaped yet, so nothing
       is released merely because the timeout/kill request happened. */
    run_ms(&r, 150);
    ASSERT(firc_tunsup_has_child(r.s, "d"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(res, led.total_reserved_bytes);
    ASSERT(led.gate_held);
    ASSERT(led.temp_active);

    /* After the grace period SIGKILL reaps it; only then release happens. */
    run_ms(&r, 700);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT_STR_EQ("Desync2 launch timed out before ready", st.why);

    /* Gate is free now: a fresh tunnel on the same host launches normally. */
    unsetenv("FAKE_STUBBORN_DEV");
    unsetenv("FAKE_D2_FAIL");
    firc_tunnel_t t2;
    d2_tun(&t2, "e", 5, d2id);
    firc_tunnel_t both[2];
    both[0] = t;
    both[1] = t2;
    firc_tunnels_t set2 = {.t = both, .n = 2};
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set2, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "e").status);
    ASSERT(firc_tunsup_ready(r.s, "e"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(res, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);

    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static enum greatest_test_res run_d2_overlap_old_serves_until_prepared_and_applied_state_delays(
    char *doc_a, char *doc_b)
{
    /* catches: killing old before new decode/probe, confirming new early, exposing
       new applied strategy before old reaped, or d2start sent before old reap */
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    char hold[160], oldpid_path[160], result_path[160];
    snprintf(hold, sizeof hold, "%s/hold", g_dir);
    snprintf(oldpid_path, sizeof oldpid_path, "%s/oldpid", g_dir);
    snprintf(result_path, sizeof result_path, "%s/start_result", g_dir);
    const char *docs_a[1] = {doc_a};
    const char *docs_b[1] = {doc_b};
    firc_strategy_snapshot_host_t *host_a = host_from_docs(docs_a, 1);
    firc_strategy_snapshot_host_t *host_b = host_from_docs(docs_b, 1);
    ASSERT(host_a != NULL && host_b != NULL);
    char id_a[FIRC_STRATEGY_ID_BUF], id_b[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host_a, id_a, sizeof id_a) != NULL);
    ASSERT(host_d2_id(host_b, id_b, sizeof id_b) != NULL);
    uint64_t res_a = host_estimate(host_a);
    uint64_t res_b = host_estimate(host_b);
    ASSERT(res_a > 0 && res_b > 0);

    firc_tunnel_t t;
    d2_tun(&t, "d", 4, id_a);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host_a);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    pid_t old_pid = nth_pid(starts, "tunvless4", 0);
    ASSERT(old_pid > 0 && kill(old_pid, 0) == 0);
    char pid_text[32];
    snprintf(pid_text, sizeof pid_text, "%d\n", (int)old_pid);
    write_text_full(oldpid_path, pid_text);
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(res_a, led.total_reserved_bytes);

    /* Reconfigure to a different runtime snapshot/strategy while old serves: the new
       child blocks before prepared, so old stays primary and applied stays old. */
    setenv("FAKE_D2_HOLD_PREPARED", hold, 1);
    setenv("FAKE_D2_GONE_PID_FILE", oldpid_path, 1);
    setenv("FAKE_D2_START_RESULT", result_path, 1);
    firc_tunsup_set_strategy_host(r.s, host_b);
    snprintf(t.strategy, sizeof t.strategy, "%s", id_b);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 150);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(2u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(res_a + res_b, led.total_reserved_bytes);
    ASSERT(led.gate_held);
    ASSERT(led.temp_active);
    ASSERT_EQ(0, kill(old_pid, 0));
    ASSERT(firc_tunsup_ready(r.s, "d"));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id_a, ap.strategy);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(2, count_starts(starts, "tunvless4"));

    /* Let new decode/probe complete (prepared): old is stopped/reaped before d2start. */
    write_text_full(hold, "go\n");
    run_ms(&r, 700);
    ASSERT(gone(old_pid));
    ASSERT(firc_tunsup_ready(r.s, "d"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id_b, ap.strategy);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(res_b, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(2, count_starts(starts, "tunvless4"));
    pid_t new_pid = nth_pid(starts, "tunvless4", 1);
    ASSERT(new_pid > 0 && kill(new_pid, 0) == 0);
    char result[64];
    read_file(result_path, result, sizeof result);
    ASSERT(strstr(result, "alive") == NULL);
    ASSERT(strstr(result, "gone") != NULL);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u, cs.live_refs);

    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host_a);
    firc_strategy_snapshot_host_free(host_b);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_overlap_old_serves_until_prepared_and_applied_state_delays(void)
{
    char *doc_a = make_flow_doc("Overlap A", 1);
    char *doc_b = make_flow_doc("Overlap B", 2);
    if (doc_a == NULL || doc_b == NULL) {
        free(doc_a);
        free(doc_b);
        doc_a = NULL;
        doc_b = NULL;
    }
    ASSERT(doc_a != NULL && doc_b != NULL);
    enum greatest_test_res res = run_d2_overlap_old_serves_until_prepared_and_applied_state_delays(
        doc_a, doc_b);
    free(doc_a);
    free(doc_b);
    return res;
}

TEST d2_overlap_pre_prepared_failure_keeps_old_untouched(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FAKE_D2_FAIL", "bad_config", 1);
    setenv("FAKE_D2_FAIL_RUN", "2", 1);
    setenv("FAKE_D2_KIND", "set_limit", 1);
    setenv("FAKE_D2_WHY", "second child decode failed", 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    uint64_t res = host_estimate(host);
    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    pid_t old_pid = nth_pid(starts, "tunvless4", 0);
    ASSERT(old_pid > 0 && kill(old_pid, 0) == 0);

    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "d"));
    run_ms(&r, 400);
    ASSERT_EQ(0, kill(old_pid, 0));
    ASSERT(firc_tunsup_ready(r.s, "d"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(d2id, ap.strategy);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(2, count_starts(starts, "tunvless4"));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(res, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u, cs.live_refs);

    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_overlap_post_prepared_failure_rolls_back_old(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    char oldpid_path[160], result_path[160];
    snprintf(oldpid_path, sizeof oldpid_path, "%s/oldpid", g_dir);
    snprintf(result_path, sizeof result_path, "%s/start_result", g_dir);
    setenv("FAKE_D2_GONE_PID_FILE", oldpid_path, 1);
    setenv("FAKE_D2_START_RESULT", result_path, 1);
    setenv("FAKE_D2_FAIL", "after_prepared_bad_config", 1);
    setenv("FAKE_D2_FAIL_RUN", "2", 1);
    setenv("FAKE_D2_KIND", "other", 1);
    setenv("FAKE_D2_WHY", "tun open failed after handoff", 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    uint64_t res = host_estimate(host);
    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    pid_t old_pid = nth_pid(starts, "tunvless4", 0);
    ASSERT(old_pid > 0);
    char pid_text[32];
    snprintf(pid_text, sizeof pid_text, "%d\n", (int)old_pid);
    write_text_full(oldpid_path, pid_text);

    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "d"));
    run_ms(&r, 900);
    ASSERT(gone(old_pid));
    ASSERT(firc_tunsup_ready(r.s, "d"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(d2id, ap.strategy);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(3, count_starts(starts, "tunvless4"));
    pid_t rollback_pid = nth_pid(starts, "tunvless4", 2);
    ASSERT(rollback_pid > 0 && kill(rollback_pid, 0) == 0);
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(res, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u, cs.live_refs);
    char result[128];
    read_file(result_path, result, sizeof result);
    ASSERT(strstr(result, "alive") == NULL);
    ASSERT(strstr(result, "gone") != NULL);

    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static enum greatest_test_res run_d2_overlap_rollback_uses_immutable_last_good_across_host_change(
    char *doc_a, char *doc_b)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FAKE_D2_FAIL", "after_prepared_bad_config", 1);
    setenv("FAKE_D2_FAIL_RUN", "2", 1);
    setenv("FAKE_D2_KIND", "other", 1);
    setenv("FAKE_D2_WHY", "new snapshot failed after handoff", 1);
    const char *docs_a[1] = {doc_a};
    const char *docs_b[1] = {doc_b};
    firc_strategy_snapshot_host_t *host_a = host_from_docs(docs_a, 1);
    firc_strategy_snapshot_host_t *host_b = host_from_docs(docs_b, 1);
    ASSERT(host_a != NULL && host_b != NULL);
    char id_a[FIRC_STRATEGY_ID_BUF], id_b[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host_a, id_a, sizeof id_a) != NULL);
    ASSERT(host_d2_id(host_b, id_b, sizeof id_b) != NULL);
    uint64_t res_a = host_estimate(host_a);
    ASSERT(res_a > 0);

    firc_tunnel_t t;
    d2_tun(&t, "d", 4, id_a);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host_a);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    pid_t old_pid = nth_pid(starts, "tunvless4", 0);
    ASSERT(old_pid > 0);

    /* Runtime snapshot changes to B while old A serves; new B fails after the
       handoff stop. Rollback must use A's immutable last-good bytes/ID even
       though the current host snapshot no longer contains ID A. */
    firc_tunsup_set_strategy_host(r.s, host_b);
    snprintf(t.strategy, sizeof t.strategy, "%s", id_b);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 1000);
    ASSERT(gone(old_pid));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    ASSERT(firc_tunsup_ready(r.s, "d"));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(id_a, ap.strategy);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(3, count_starts(starts, "tunvless4"));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(res_a, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u, cs.live_refs);

    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host_a);
    firc_strategy_snapshot_host_free(host_b);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_overlap_rollback_uses_immutable_last_good_across_host_change(void)
{
    char *doc_a = make_flow_doc("Swap A", 1);
    char *doc_b = make_flow_doc("Swap B", 2);
    if (doc_a == NULL || doc_b == NULL) {
        free(doc_a);
        free(doc_b);
        doc_a = NULL;
        doc_b = NULL;
    }
    ASSERT(doc_a != NULL && doc_b != NULL);
    enum greatest_test_res res =
        run_d2_overlap_rollback_uses_immutable_last_good_across_host_change(doc_a, doc_b);
    free(doc_a);
    free(doc_b);
    return res;
}

TEST d2_rollback_failure_stops_without_loop(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FAKE_D2_FAIL", "after_prepared_bad_config", 1);
    setenv("FAKE_D2_FAIL_MIN_RUN", "2", 1);
    setenv("FAKE_D2_KIND", "other", 1);
    setenv("FAKE_D2_WHY", "child bad after prepared", 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);

    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "d"));
    run_ms(&r, 1200);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT(strstr(st.why, "rollback failed:") != NULL);
    ASSERT(strstr(st.why, "child bad after prepared") != NULL);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(3, count_starts(starts, "tunvless4"));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(1u, cs.live_refs);
    ASSERT_FALSE(firc_tunsup_b4_cache_clean_for_test(r.s));
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, state_of(r.s, "d").status);
    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static firc_err_t failing_export_hook(const firc_tunsnap_handle_t *handle, const char *fallback_dir,
                                      firc_tunsnap_fd_result_t *out, firc_strategy_error_t *err, void *ud)
{
    (void)handle;
    (void)fallback_dir;
    (void)ud;
    if (out != NULL) {
        memset(out, 0, sizeof *out);
        out->fd = -1;
    }
    firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-fd", "injected export failure");
    return FIRC_ERR_IO;
}

static firc_err_t export_fd198_hook(const firc_tunsnap_handle_t *handle, const char *fallback_dir,
                                    firc_tunsnap_fd_result_t *out, firc_strategy_error_t *err, void *ud)
{
    (void)fallback_dir;
    (void)err;
    (void)ud;
    const uint8_t *bytes = firc_tunsnap_handle_bytes(handle, NULL);
    size_t len = firc_tunsnap_handle_len(handle);
    if (bytes == NULL || len == 0) {
        return FIRC_ERR_INVAL;
    }
    char path[] = "/tmp/firc_b4_fd198_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        return FIRC_ERR_IO;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, bytes + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(path);
            return FIRC_ERR_IO;
        }
        off += (size_t)w;
    }
    if (lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        unlink(path);
        return FIRC_ERR_IO;
    }
    if (fd != FIRC_TUNSNAP_CHILD_FD) {
        if (dup2(fd, FIRC_TUNSNAP_CHILD_FD) < 0) {
            close(fd);
            unlink(path);
            return FIRC_ERR_IO;
        }
        close(fd);
        fd = FIRC_TUNSNAP_CHILD_FD;
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        close(fd);
        unlink(path);
        return FIRC_ERR_IO;
    }
    unlink(path);
    if (out != NULL) {
        memset(out, 0, sizeof *out);
        out->fd = fd;
        out->bytes = len;
        out->handle_generation = firc_tunsnap_handle_generation(handle);
    }
    return FIRC_OK;
}

TEST d2_export_failure_fresh_and_overlap_cleanup(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    uint64_t res = host_estimate(host);
    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;

    /* Fresh launch: export failure releases gate/temp/reservation immediately, BAD_CONFIG. */
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_export_fd_for_test(r.s, failing_export_hook, NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT(strstr(st.why, "SET_LIMIT/snapshot_fd") != NULL);
    ASSERT(strstr(st.why, "injected export failure") != NULL);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    char starts[128];
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(0, count_starts(starts, "tunvless4"));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();

    /* Overlap restart: export failure leaves the old tunnel and its reservation untouched. */
    env_setup("desync");
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    read_file(g_starts, starts, sizeof starts);
    pid_t old_pid = nth_pid(starts, "tunvless4", 0);
    ASSERT(old_pid > 0);
    firc_tunsup_set_export_fd_for_test(r.s, failing_export_hook, NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "d"));
    run_ms(&r, 200);
    ASSERT_EQ(0, kill(old_pid, 0));
    ASSERT(firc_tunsup_ready(r.s, "d"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    ASSERT(strstr(state_of(r.s, "d").why, "SET_LIMIT/snapshot_fd") != NULL);
    ASSERT(strstr(state_of(r.s, "d").why, "injected export failure") != NULL);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(1, count_starts(starts, "tunvless4"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ(res, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u, cs.live_refs);
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(d2id, ap.strategy);

    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_fd198_source_fd_guard_passes_snapshot_to_child(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    char fd_out[160];
    snprintf(fd_out, sizeof fd_out, "%s/snapfd198", g_dir);
    setenv("FAKE_D2_FD_OUT", fd_out, 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    const uint8_t *bytes = NULL;
    size_t blen = 0;
    ASSERT(firc_strategy_snapshot_host_bytes(host, &bytes, &blen));
    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_export_fd_for_test(r.s, export_fd198_hook, NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    size_t got_len = 0;
    char *got = read_bin_file(fd_out, &got_len);
    ASSERT(got != NULL);
    ASSERT_EQ(blen, got_len);
    ASSERT_EQ(0, memcmp(bytes, got, blen));
    free(got);
    errno = 0;
    ASSERT_EQ(-1, fcntl(FIRC_TUNSNAP_CHILD_FD, F_GETFD));
    ASSERT_EQ(EBADF, errno);
    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_spawn_failure_releases_reservation_immediately(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    memset(&r, 0, sizeof r);
    ASSERT_EQ(FIRC_OK, firc_loop_create(&r.loop));
    r.s = firc_tunsup_new(r.loop, "/nonexistent/firc-no-such-binary", on_event, &r);
    ASSERT(r.s != NULL);
    g_open = &r;
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_spawn_fail_for_test(r.s, ENOENT);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT(strstr(st.why, "cannot start") != NULL);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && !ap.has_child && ap.rejected);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_crash_after_ready_releases_reservation_on_reap_and_keeps_last_good(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("crash");
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    char d2id[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host, d2id, sizeof d2id) != NULL);
    firc_tunnel_t t;
    d2_tun(&t, "d", 4, d2id);
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 600);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, st.status);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.ready_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(1u, cs.live_refs);
    ASSERT_FALSE(firc_tunsup_b4_cache_clean_for_test(r.s));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && !ap.has_child && !ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, ap.mode);
    ASSERT_STR_EQ(d2id, ap.strategy);
    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

static enum greatest_test_res run_d2_cache_content_dedupe_generations_and_limits(
    char *doc_a, char *doc_b, char *doc_c)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    const char *docs_a[1] = {doc_a};
    const char *docs_b[1] = {doc_b};
    const char *docs_c[1] = {doc_c};
    firc_strategy_snapshot_host_t *host_a = host_from_docs(docs_a, 1);
    firc_strategy_snapshot_host_t *host_b = host_from_docs(docs_b, 1);
    firc_strategy_snapshot_host_t *host_c = host_from_docs(docs_c, 1);
    ASSERT(host_a != NULL && host_b != NULL && host_c != NULL);
    char id_a[FIRC_STRATEGY_ID_BUF], id_b[FIRC_STRATEGY_ID_BUF], id_c[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host_a, id_a, sizeof id_a) != NULL);
    ASSERT(host_d2_id(host_b, id_b, sizeof id_b) != NULL);
    ASSERT(host_d2_id(host_c, id_c, sizeof id_c) != NULL);
    uint64_t res_a = host_estimate(host_a);
    uint64_t res_b = host_estimate(host_b);
    ASSERT(res_a > 0 && res_b > 0);

    firc_tunnel_t t[4];
    d2_tun(&t[0], "a", 4, id_a);
    d2_tun(&t[1], "b", 5, id_a);
    firc_tunnels_t set_ab = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host_a);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set_ab, NULL, NULL));
    run_ms(&r, 700);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "b").status);
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(2u, led.reserved_records);
    ASSERT_EQ(2u, led.ready_records);
    ASSERT_EQ(2u * res_a, led.total_reserved_bytes);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(4u, cs.live_refs);
    ASSERT_EQ(1u, cs.dedupes);

    /* Second distinct snapshot bytes use the second allowed generation while gen1 refs live. */
    d2_tun(&t[2], "c", 6, id_b);
    firc_tunsup_set_strategy_host(r.s, host_b);
    firc_tunnels_t set_abc = {.t = t, .n = 3};
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set_abc, NULL, NULL));
    run_ms(&r, 700);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "c").status);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "a").status);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "b").status);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(3u, led.reserved_records);
    ASSERT_EQ(3u, led.ready_records);
    ASSERT_EQ(2u * res_a + res_b, led.total_reserved_bytes);
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(2u, cs.live_generations);
    ASSERT_EQ(6u, cs.live_refs);

    /* Third distinct generation is refused before spawn and leaves running tunnels alone. */
    d2_tun(&t[3], "d", 7, id_c);
    firc_tunsup_set_strategy_host(r.s, host_c);
    firc_tunnels_t set_abcd = {.t = t, .n = 4};
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set_abcd, NULL, NULL));
    run_ms(&r, 300);
    firc_tun_state_t sd = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, sd.status);
    ASSERT(strstr(sd.why, "SET_LIMIT") != NULL);
    ASSERT(strstr(sd.why, "snapshot cache") != NULL);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    ASSERT(firc_tunsup_ready(r.s, "a"));
    ASSERT(firc_tunsup_ready(r.s, "b"));
    ASSERT(firc_tunsup_ready(r.s, "c"));
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(0, count_starts(starts, "tunvless7"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(3u, led.reserved_records);
    ASSERT_EQ(3u, led.ready_records);
    ASSERT_EQ(2u * res_a + res_b, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(2u, cs.live_generations);
    ASSERT_EQ(6u, cs.live_refs);

    firc_tunsup_stop(r.s, 1000);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host_a);
    firc_strategy_snapshot_host_free(host_b);
    firc_strategy_snapshot_host_free(host_c);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_cache_content_dedupe_generations_and_limits(void)
{
    char *doc_a = make_flow_doc("Cache A", 1);
    char *doc_b = make_flow_doc("Cache B", 2);
    char *doc_c = make_flow_doc("Cache C", 3);
    if (doc_a == NULL || doc_b == NULL || doc_c == NULL) {
        free(doc_a);
        free(doc_b);
        free(doc_c);
        doc_a = NULL;
        doc_b = NULL;
        doc_c = NULL;
    }
    ASSERT(doc_a != NULL && doc_b != NULL && doc_c != NULL);
    enum greatest_test_res res =
        run_d2_cache_content_dedupe_generations_and_limits(doc_a, doc_b, doc_c);
    free(doc_a);
    free(doc_b);
    free(doc_c);
    return res;
}

static bool apply_waves(rec_t *r, firc_tunnel_t *tuns, size_t total, size_t batch)
{
    size_t end = 0;
    while (end < total) {
        size_t next = end + batch;
        if (next > total) {
            next = total;
        }
        firc_tunnels_t set = {.t = tuns, .n = next};
        if (firc_tunsup_apply(r->s, &set, NULL, NULL) != FIRC_OK) {
            return false;
        }
        run_ms(r, 500);
        end = next;
    }
    return true;
}

static enum greatest_test_res run_d2_budget_overlap_stop_first_and_refusal_before_old_stop(
    char *small_doc)
{
    /* Full 4 MiB ledger test with real snapshots built from 32 max-metadata
       flow-only strategies and enough tunnels to cross 4 MiB:
       - a full ledger makes restart overlap impossible, so stop/reap-first is
         used and a post-prepared new failure rolls old back from last-good;
       - with a full ledger of others + a small old tunnel, restart to the large
         snapshot is refused before old is stopped or its reservation released. */
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    const char *small_list[1] = {small_doc};
    firc_strategy_snapshot_host_t *host_small = host_from_docs(small_list, 1);
    ASSERT(host_small != NULL);
    ASSERT_EQ(72u, firc_strategy_snapshot_host_count(host_small));
    uint64_t r_small = host_estimate(host_small);
    ASSERT(r_small > 0);

    firc_strategy_snapshot_host_t *host_big = NULL;
    char *big_docs[32];
    memset(big_docs, 0, sizeof big_docs);
    uint64_t r_big = 0;
    uint64_t k_big = 0;
    uint64_t rem = 0;
    size_t chosen_desc = 0;
    for (size_t desc = 1024;; desc = desc >= 16 ? desc - 16 : 0) {
        for (size_t i = 0; i < 32; i++) {
            free(big_docs[i]);
            big_docs[i] = make_maxmeta_flow_doc(desc, (int)i + 2);
            ASSERT(big_docs[i] != NULL);
        }
        const char *big_list[32];
        for (size_t i = 0; i < 32; i++) {
            big_list[i] = big_docs[i];
        }
        firc_strategy_snapshot_host_t *cand = host_from_docs(big_list, 32);
        ASSERT(cand != NULL);
        if (firc_strategy_snapshot_host_count(cand) == 103u) {
            uint64_t r = host_estimate(cand);
            if (r > 0) {
                uint64_t k = (uint64_t)FIRC_ADMIT_REGISTRY_BUDGET / r;
                uint64_t rmd = (uint64_t)FIRC_ADMIT_REGISTRY_BUDGET - k * r;
                if (k >= 2 && k <= 60 && rmd >= r_small) {
                    host_big = cand;
                    r_big = r;
                    k_big = k;
                    rem = rmd;
                    chosen_desc = desc;
                    break;
                }
            }
        }
        firc_strategy_snapshot_host_free(cand);
        if (desc == 0) {
            break;
        }
    }
    ASSERT(host_big != NULL);
    char dbg[160];
    snprintf(dbg, sizeof dbg, "small=%llu big=%llu k=%llu rem=%llu desc=%zu",
             (unsigned long long)r_small, (unsigned long long)r_big, (unsigned long long)k_big,
             (unsigned long long)rem, chosen_desc);
    ASSERTm(dbg, k_big * r_big <= (uint64_t)FIRC_ADMIT_REGISTRY_BUDGET);
    ASSERTm(dbg, (k_big + 1u) * r_big > (uint64_t)FIRC_ADMIT_REGISTRY_BUDGET);
    ASSERTm(dbg, rem >= r_small && rem < r_big);
    char id_small[FIRC_STRATEGY_ID_BUF], id_big[FIRC_STRATEGY_ID_BUF];
    ASSERT(host_d2_id(host_small, id_small, sizeof id_small) != NULL);
    ASSERT(host_d2_id(host_big, id_big, sizeof id_big) != NULL);

    firc_tunnel_t tuns[64];
    char idbuf[64][16];
    for (size_t i = 0; i < 60; i++) {
        snprintf(idbuf[i], sizeof idbuf[i], "t%zu", i);
    }
    static rec_t r;
    char starts[8192];

    /* Part A: fill the ledger with k_big large tunnels; restart one -> overlap
       does not fit, stop/reap-first is chosen. New fails after prepared, old is
       rolled back from last-good with a fresh separate reservation. */
    env_setup("desync");
    for (size_t i = 0; i < (size_t)k_big; i++) {
        d2_tun(&tuns[i], idbuf[i], (int)i, id_big);
    }
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host_big);
    ASSERT(apply_waves(&r, tuns, (size_t)k_big, 7));
    for (size_t i = 0; i < (size_t)k_big; i++) {
        ASSERTm(idbuf[i], firc_tunsup_ready(r.s, idbuf[i]));
    }
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(k_big, (uint64_t)led.reserved_records);
    ASSERT_EQ(k_big, (uint64_t)led.ready_records);
    ASSERT_EQ(k_big * r_big, (uint64_t)led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u * k_big, (uint64_t)cs.live_refs);
    read_file(g_starts, starts, sizeof starts);
    pid_t old_pid = nth_pid(starts, "tunvless0", 0);
    ASSERT(old_pid > 0 && kill(old_pid, 0) == 0);
    int before_starts = count_lines(starts);
    ASSERT_EQ((int)k_big, before_starts);

    char fail_run[16];
    snprintf(fail_run, sizeof fail_run, "%d", before_starts + 1);
    setenv("FAKE_D2_FAIL", "after_prepared_bad_config", 1);
    setenv("FAKE_D2_FAIL_RUN", fail_run, 1);
    setenv("FAKE_D2_KIND", "other", 1);
    setenv("FAKE_D2_WHY", "stop-first new child failed", 1);
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "t0"));
    run_ms(&r, 1500);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "t0").status);
    ASSERT(gone(old_pid));
    ASSERT(firc_tunsup_ready(r.s, "t0"));
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(3, count_starts(starts, "tunvless0"));
    ASSERT_EQ(1, count_starts(starts, "tunvless1"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(k_big, (uint64_t)led.reserved_records);
    ASSERT_EQ(k_big, (uint64_t)led.ready_records);
    ASSERT_EQ(k_big * r_big, (uint64_t)led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u * k_big, (uint64_t)cs.live_refs);
    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();

    /* Part B: k_big large others + small old fill the ledger; restarting old to
       the large snapshot fails max(old,new) pre-check and is refused before old
       is stopped, while every running tunnel stays UP. */
    env_setup("desync");
    d2_tun(&tuns[0], "old", 0, id_small);
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host_small);
    firc_tunnels_t one = {.t = &tuns[0], .n = 1};
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &one, NULL, NULL));
    run_ms(&r, 500);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "old").status);
    read_file(g_starts, starts, sizeof starts);
    pid_t old_small_pid = nth_pid(starts, "tunvless0", 0);
    ASSERT(old_small_pid > 0 && kill(old_small_pid, 0) == 0);
    for (size_t i = 0; i < (size_t)k_big; i++) {
        d2_tun(&tuns[i + 1], idbuf[i], (int)i + 1, id_big);
    }
    firc_tunsup_set_strategy_host(r.s, host_big);
    ASSERT(apply_waves(&r, tuns, (size_t)k_big + 1u, 7));
    for (size_t i = 0; i < (size_t)k_big + 1u; i++) {
        ASSERTm(tuns[i].id, firc_tunsup_ready(r.s, tuns[i].id));
    }
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(k_big + 1u, (uint64_t)led.reserved_records);
    ASSERT_EQ(k_big + 1u, (uint64_t)led.ready_records);
    ASSERT_EQ(r_small + k_big * r_big, (uint64_t)led.total_reserved_bytes);
    ASSERT((uint64_t)led.total_reserved_bytes <= FIRC_ADMIT_REGISTRY_BUDGET);
    ASSERT((uint64_t)led.total_reserved_bytes + r_big > FIRC_ADMIT_REGISTRY_BUDGET);

    snprintf(tuns[0].strategy, sizeof tuns[0].strategy, "%s", id_big);
    read_file(g_starts, starts, sizeof starts);
    int starts_before = count_lines(starts);
    firc_tunnels_t all = {.t = tuns, .n = (size_t)k_big + 1u};
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &all, NULL, NULL));
    run_ms(&r, 150);
    firc_tun_state_t sold = state_of(r.s, "old");
    ASSERT(strstr(sold.why, "SET_LIMIT/budget") != NULL);
    ASSERT(strstr(sold.why, "restart refused before stopping old") != NULL);
    ASSERT_EQ(0, kill(old_small_pid, 0));
    ASSERT(firc_tunsup_ready(r.s, "old"));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "old", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && !ap.rejected);
    ASSERT_STR_EQ(id_small, ap.strategy);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(starts_before, count_lines(starts));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(k_big + 1u, (uint64_t)led.reserved_records);
    ASSERT_EQ(k_big + 1u, (uint64_t)led.ready_records);
    ASSERT_EQ(r_small + k_big * r_big, (uint64_t)led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    for (size_t i = 0; i < (size_t)k_big + 1u; i++) {
        ASSERT(firc_tunsup_ready(r.s, tuns[i].id));
    }
    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host_small);
    firc_strategy_snapshot_host_free(host_big);
    for (size_t i = 0; i < 32; i++) {
        free(big_docs[i]);
    }
    ASSERT(no_children());
    env_teardown();
    PASS();
}

TEST d2_budget_overlap_stop_first_and_refusal_before_old_stop(void)
{
    char *small_doc = make_flow_doc("Budget Small", 1);
    if (small_doc == NULL) {
        free(small_doc);
        small_doc = NULL;
    }
    ASSERT(small_doc != NULL);
    enum greatest_test_res res =
        run_d2_budget_overlap_stop_first_and_refusal_before_old_stop(small_doc);
    free(small_doc);
    return res;
}

#define PT_D1_ID "d1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define PT_D2_ID "d2:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

typedef struct {
    int calls;
    bool ok;
    bool durability_unknown;
    char error[FIRC_POLICY_TEXT_MAX + 1];
    char id[16];
} clear_cap_t;

static void clear_cap_cb(const char *id, const firc_policy_op_result_t *res, void *ud)
{
    clear_cap_t *c = ud;
    c->calls++;
    c->ok = res->ok;
    c->durability_unknown = res->durability_unknown;
    snprintf(c->error, sizeof c->error, "%s", res->error);
    snprintf(c->id, sizeof c->id, "%s", id != NULL ? id : "");
}

/* catches: legacy auto argv/resource use changing when the switch is off, or policy auto
   missing --desync-mem/--desync-policy/FD198/reserve/await-start, adding --desync2-id/--desync-pin,
   skipping the d2start handshake, or not booking the snapshot ledger/cache */
TEST policy_auto_launch_argv_fd_handshake_and_ledger(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    char fd_out[160];
    snprintf(fd_out, sizeof fd_out, "%s/snapfd", g_dir);
    setenv("FAKE_D2_FD_OUT", fd_out, 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const uint8_t *bytes = NULL;
    size_t blen = 0;
    ASSERT(firc_strategy_snapshot_host_bytes(host, &bytes, &blen));
    uint64_t res = host_estimate(host);
    ASSERT(res > 0);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true; /* auto mode */
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    ASSERT(firc_tunsup_ready(r.s, "d"));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_AUTO, ap.mode);
    ASSERT_STR_EQ("", ap.strategy);

    char argv[1024];
    read_file(g_argv, argv, sizeof argv);
    char want[1024];
    snprintf(want, sizeof want,
             "--control\n-d\ntunvless4\n-a\n203.0.113.5/32\n--tcp-port\n3604\n--desync\n--desync-mem\n"
             FIRC_TUNNELS_CACHE_DIR "/d.desync\n--desync-policy\n" FIRC_TUNNELS_CACHE_DIR "/d.policy\n"
             "--desync2-snapshot-fd\n198\n--desync2-reserve\n%zu\n--desync2-await-start\n",
             (size_t)res);
    ASSERT_STR_EQ(want, argv);
    ASSERT(strstr(argv, "--desync2-id") == NULL);
    ASSERT(strstr(argv, "--desync-pin") == NULL);

    char stdin_buf[128];
    read_file(g_stdin, stdin_buf, sizeof stdin_buf);
    ASSERT_STR_EQ("d2start\n", stdin_buf);

    size_t got_len = 0;
    char *got = read_bin_file(fd_out, &got_len);
    ASSERT(got != NULL);
    ASSERT_EQ(blen, got_len);
    ASSERT_EQ(0, memcmp(bytes, got, blen));
    free(got);

    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ((size_t)res, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u, cs.live_refs);
    ASSERT_EQ(1u, cs.acquires);

    firc_tunsup_stop(r.s, 1000);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: policy auto without snapshot host starting a child instead of structured bad_config,
   or policy events/rows not stored, D2 id:0 conflated with D1 no-op, legacy identity broken */
TEST policy_auto_bad_config_and_policy_state_events(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_D2_FAIL", "bad_config", 1);
    setenv("FAKE_D2_KIND", "doc_limit", 1);
    setenv("FAKE_D2_WHY", "policy file is corrupt", 1);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_strategy_snapshot_host_t *host0 = strat_test_host(NULL);
    ASSERT(host0 != NULL);
    firc_tunsup_set_strategy_host(r.s, host0);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT_STR_EQ("policy file is corrupt", st.why);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host0);
    ASSERT(no_children());
    env_teardown();

    /* No catalog host: policy-mode Auto refuses atomically before spawn (never a fake/legacy launch). */
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    rec_open(&r);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 200);
    st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, st.status);
    ASSERT(strstr(st.why, "snapshot_unavailable") != NULL);
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "d"));
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    ASSERT(no_children());
    env_teardown();

    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_POLICY_EVENTS",
           "{\"type\":\"policy\",\"state\":\"error\",\"path\":\"/cache/d.policy\",\"durableGen\":7,"
           "\"lastSaveError\":\"POLICY_IO_FAILED: disk full\"}", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"dsy\",\"key\":\"same.example\",\"id\":0,\"legacySlot\":0,\"engine\":\"desync1\","
           "\"strategyId\":\"" PT_D1_ID "\",\"strategyName\":\"None (TCP)\",\"wins\":3,\"losses\":0,\"at\":100,"
           "\"keys\":2}\n"
           "{\"type\":\"dsy\",\"key\":\"same.example\",\"engine\":\"desync2\",\"strategyId\":\"" PT_D2_ID "\","
           "\"strategyName\":\"Split TLS record\",\"wins\":2,\"losses\":1,\"at\":101,\"proto\":\"tcp\","
           "\"closed\":false,\"keys\":2}\n"
           "{\"type\":\"dsy\",\"key\":\"legacy.example\",\"id\":5,\"wins\":1,\"losses\":0,\"at\":102,\"keys\":2}\n"
           "{\"type\":\"dsy\",\"key\":\"legacy.example\",\"id\":9,\"wins\":4,\"losses\":0,\"at\":103,\"keys\":2}",
           1);
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("error", st.policy_state);
    ASSERT_STR_EQ("POLICY_IO_FAILED: disk full", st.policy_error);
    ASSERT(st.has_policy_durable_gen);
    ASSERT_EQ(7u, (unsigned)st.policy_durable_gen);
    ASSERT_EQ(2u, firc_tunsup_desync_count(r.s, "d"));
    firc_dsy_entry_t e[8];
    ASSERT_EQ(3u, firc_tunsup_desync_snapshot(r.s, "d", e, 8, DSY_NOW));
    const firc_dsy_entry_t *d2 = NULL;
    const firc_dsy_entry_t *noop = NULL;
    const firc_dsy_entry_t *legacy = NULL;
    for (size_t i = 0; i < 3; i++) {
        if (e[i].engine == FIRC_DSY_ENGINE_D2) {
            d2 = &e[i];
        } else if (strcmp(e[i].key, "same.example") == 0) {
            noop = &e[i];
        } else if (strcmp(e[i].key, "legacy.example") == 0) {
            legacy = &e[i];
        }
    }
    ASSERT(noop != NULL && d2 != NULL && legacy != NULL);
    ASSERT_EQ(FIRC_DSY_ENGINE_D1, noop->engine);
    ASSERT(noop->has_legacy_slot && noop->legacy_slot == 0 && noop->id == 0);
    ASSERT_STR_EQ(PT_D1_ID, noop->strategy_id);
    ASSERT_STR_EQ("None (TCP)", noop->strategy_name);
    ASSERT_EQ(FIRC_DSY_ENGINE_D2, d2->engine);
    ASSERT_FALSE(d2->has_legacy_slot);
    ASSERT_STR_EQ(PT_D2_ID, d2->strategy_id);
    ASSERT_STR_EQ("Split TLS record", d2->strategy_name);
    ASSERT_FALSE(d2->quic);
    ASSERT_FALSE(d2->closed);
    ASSERT_EQ(2u, d2->wins);
    ASSERT_EQ(1u, d2->losses);
    /* old-format D1 rows still replace by key/proto: only id 9 remains */
    ASSERT_EQ(9, legacy->id);
    ASSERT_EQ(9, legacy->legacy_slot);
    ASSERT(legacy->has_legacy_slot);
    ASSERT_EQ(4u, legacy->wins);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: a second policy-mode Auto launch decoding the snapshot concurrently instead of
   taking the shared single-flight gate / returning structured busy before spawn */
TEST policy_auto_gate_busy_refuses_second_before_spawn(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_D2_FAIL", "hang_before_prepared", 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    uint64_t res = host_estimate(host);
    ASSERT(res > 0);
    firc_tunnel_t t[2];
    tun_init(&t[0], "a", 4, NULL, 0);
    t[0].desync = true;
    tun_init(&t[1], "b", 5, NULL, 0);
    t[1].desync = true;
    firc_tunnels_t set = {.t = t, .n = 2};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_d2_gate_wait_ms_for_test(r.s, 0);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ((size_t)res, led.total_reserved_bytes);
    ASSERT(led.gate_held);
    ASSERT(led.temp_active);
    ASSERT(firc_tunsup_has_child(r.s, "a"));
    ASSERT_FALSE(firc_tunsup_has_child(r.s, "b"));
    firc_tun_state_t sb = state_of(r.s, "b");
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, sb.status);
    ASSERT(strstr(sb.why, "busy/gate_busy") != NULL);
    run_ms(&r, 50);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(1, count_starts(starts, "tunvless4"));
    ASSERT_EQ(0, count_starts(starts, "tunvless5"));
    firc_tunsup_stop(r.s, 1000);
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(0u, led.reserved_records);
    ASSERT_EQ(0u, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: policy auto restart failure not rolling back to the immutable policy last-good
   snapshot (empty strategy id), leaking the failed launch reservation or applied state */
TEST policy_auto_overlap_failure_rolls_back_last_good(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_D2_FAIL", "after_prepared_bad_config", 1);
    setenv("FAKE_D2_FAIL_RUN", "2", 1);
    setenv("FAKE_D2_KIND", "other", 1);
    setenv("FAKE_D2_WHY", "new policy snapshot failed after handoff", 1);
    char *doc_a = make_flow_doc("Policy Swap A", 1);
    char *doc_b = make_flow_doc("Policy Swap B", 2);
    if (doc_a == NULL || doc_b == NULL) {
        free(doc_a);
        free(doc_b);
        ASSERT(doc_a != NULL && doc_b != NULL);
    }
    const char *docs_a[1] = {doc_a};
    const char *docs_b[1] = {doc_b};
    firc_strategy_snapshot_host_t *host_a = host_from_docs(docs_a, 1);
    firc_strategy_snapshot_host_t *host_b = host_from_docs(docs_b, 1);
    if (host_a == NULL || host_b == NULL) {
        free(doc_a);
        free(doc_b);
        firc_strategy_snapshot_host_free(host_a);
        firc_strategy_snapshot_host_free(host_b);
        ASSERT(host_a != NULL && host_b != NULL);
    }
    uint64_t res_a = host_estimate(host_a);
    ASSERT(res_a > 0);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host_a);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    pid_t old_pid = nth_pid(starts, "tunvless4", 0);
    ASSERT(old_pid > 0);

    firc_tunsup_set_strategy_host(r.s, host_b);
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "d"));
    run_ms(&r, 1200);
    ASSERT(gone(old_pid));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    ASSERT(firc_tunsup_ready(r.s, "d"));
    firc_tun_applied_t ap;
    ASSERT(firc_tunsup_applied(r.s, "d", &ap));
    ASSERT(ap.known && ap.has_child && ap.live && ap.run_cfg_known && !ap.rejected);
    ASSERT_EQ(FIRC_STRATEGY_AUTO, ap.mode);
    ASSERT_STR_EQ("", ap.strategy);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(3, count_starts(starts, "tunvless4"));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(1u, led.reserved_records);
    ASSERT_EQ(1u, led.ready_records);
    ASSERT_EQ((size_t)res_a, led.total_reserved_bytes);
    ASSERT_FALSE(led.gate_held);
    ASSERT_FALSE(led.temp_active);
    firc_tunsnap_cache_stats_t cs;
    firc_tunsup_b4_cache_stats_for_test(r.s, &cs);
    ASSERT_EQ(1u, cs.live_generations);
    ASSERT_EQ(2u, cs.live_refs);
    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host_a);
    firc_strategy_snapshot_host_free(host_b);
    free(doc_a);
    free(doc_b);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: overlap promotion dropping the promoted policy Auto child's startup policy state */
TEST policy_auto_overlap_promotion_keeps_policy_state(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_POLICY_STATE", "active", 1);
    setenv("FAKE_POLICY_GEN", "9", 1);
    setenv("FAKE_POLICY_PATH", "/cache/d.policy", 1);
    char hold[160];
    snprintf(hold, sizeof hold, "%s/hold", g_dir);
    char *doc_a = make_flow_doc("Policy Keep A", 1);
    char *doc_b = make_flow_doc("Policy Keep B", 3);
    if (doc_a == NULL || doc_b == NULL) {
        free(doc_a);
        free(doc_b);
        ASSERT(doc_a != NULL && doc_b != NULL);
    }
    const char *docs_a[1] = {doc_a};
    const char *docs_b[1] = {doc_b};
    firc_strategy_snapshot_host_t *host_a = host_from_docs(docs_a, 1);
    firc_strategy_snapshot_host_t *host_b = host_from_docs(docs_b, 1);
    if (host_a == NULL || host_b == NULL) {
        free(doc_a);
        free(doc_b);
        firc_strategy_snapshot_host_free(host_a);
        firc_strategy_snapshot_host_free(host_b);
        ASSERT(host_a != NULL && host_b != NULL);
    }
    ASSERT(host_estimate(host_a) > 0 && host_estimate(host_b) > 0);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host_a);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT_STR_EQ("active", st.policy_state);
    ASSERT_STR_EQ("", st.policy_error);
    ASSERT(st.has_policy_durable_gen);
    ASSERT_EQ(9u, (unsigned)st.policy_durable_gen);
    char starts[512];
    read_file(g_starts, starts, sizeof starts);
    pid_t old_pid = nth_pid(starts, "tunvless4", 0);
    ASSERT(old_pid > 0 && kill(old_pid, 0) == 0);

    /* Hold the overlap child before prepared; the old child keeps serving with its
       policy fields until the new child's startup policy event is promoted. */
    setenv("FAKE_D2_HOLD_PREPARED", hold, 1);
    firc_tunsup_set_strategy_host(r.s, host_b);
    ASSERT_EQ(FIRC_OK, firc_tunsup_restart(r.s, "d"));
    run_ms(&r, 150);
    ASSERT_EQ(0, kill(old_pid, 0));
    firc_admit_ledger_t led;
    firc_tunsup_b4_ledger_for_test(r.s, &led);
    ASSERT_EQ(2u, led.reserved_records);
    write_text_full(hold, "go\n");
    run_ms(&r, 1200);
    ASSERT(gone(old_pid));
    st = state_of(r.s, "d");
    ASSERT_EQ(FIRC_TUN_ST_UP, st.status);
    ASSERT(firc_tunsup_ready(r.s, "d"));
    ASSERT_STR_EQ("active", st.policy_state);
    ASSERT_STR_EQ("", st.policy_error);
    ASSERT(st.has_policy_durable_gen);
    ASSERT_EQ(9u, (unsigned)st.policy_durable_gen);
    firc_tun_policy_status_t ps;
    memset(&ps, 0, sizeof ps);
    ASSERT(firc_tunsup_policy_status(r.s, "d", &ps));
    ASSERT_STR_EQ("active", ps.policy_state);
    ASSERT(ps.has_policy_durable_gen && ps.policy_durable_gen == 9u);
    read_file(g_starts, starts, sizeof starts);
    ASSERT_EQ(2, count_starts(starts, "tunvless4"));

    firc_tunsup_stop(r.s, 1000);
    ASSERT(firc_tunsup_b4_cache_clean_for_test(r.s));
    rec_close(&r);
    firc_strategy_snapshot_host_free(host_a);
    firc_strategy_snapshot_host_free(host_b);
    free(doc_a);
    free(doc_b);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: clear <seq> missing/duplicated, rows not cleared on confirmed ok, or stale callbacks double-firing */
TEST policy_auto_clear_seq_ack_and_rows_reset(void)
{
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"dsy\",\"key\":\"a.example\",\"engine\":\"desync2\",\"strategyId\":\"" PT_D2_ID "\","
           "\"strategyName\":\"Split TLS record\",\"wins\":2,\"losses\":0,\"at\":100,\"keys\":1}",
           1);
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    ASSERT_EQ(1u, firc_tunsup_desync_count(r.s, "d"));
    firc_dsy_entry_t e[4];
    ASSERT_EQ(1u, firc_tunsup_desync_snapshot(r.s, "d", e, 4, DSY_NOW));
    clear_cap_t cap;
    memset(&cap, 0, sizeof cap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_policy_clear(r.s, "d", clear_cap_cb, &cap));
    run_ms(&r, 150);
    ASSERT_EQ(1, cap.calls);
    ASSERT(cap.ok);
    ASSERT_FALSE(cap.durability_unknown);
    ASSERT_STR_EQ("d", cap.id);
    ASSERT_EQ(0u, firc_tunsup_desync_count(r.s, "d"));
    ASSERT_EQ(0u, firc_tunsup_desync_snapshot(r.s, "d", e, 4, DSY_NOW));
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_STR_EQ("active", st.policy_state);
    ASSERT_STR_EQ("", st.policy_error);

    /* second clear uses a strictly increasing seq */
    memset(&cap, 0, sizeof cap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_policy_clear(r.s, "d", clear_cap_cb, &cap));
    run_ms(&r, 150);
    ASSERT_EQ(1, cap.calls);
    ASSERT(cap.ok);
    char stdin_buf[256];
    read_file(g_stdin, stdin_buf, sizeof stdin_buf);
    ASSERT(strstr(stdin_buf, "d2start\nclear 1\nclear 2\n") != NULL);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();
    PASS();
}

/* catches: misclassifying errorKind io_failed/durability_unknown/other/missing, losing the server
   error text, or claiming success on a failed clear */
TEST policy_auto_clear_error_kinds_and_legacy_prefix_fallback(void)
{
    static const struct {
        const char *mode;
        const char *error;
        bool dur;
        const char *want_error;
    } cases[] = {
        {"io_failed", "POLICY_IO_FAILED: disk full (old file is intact)", false,
         "POLICY_IO_FAILED: disk full (old file is intact)"},
        {"durability_unknown", "POLICY_IO_DURABILITY_UNKNOWN: dir fsync failed", true,
         "POLICY_IO_DURABILITY_UNKNOWN: dir fsync failed"},
        {"other", "POLICY_IO_FAILED: other failure", false, "POLICY_IO_FAILED: other failure"},
        {"nokind", "POLICY_IO_DURABILITY_UNKNOWN: legacy child no kind", true,
         "POLICY_IO_DURABILITY_UNKNOWN: legacy child no kind"},
        {"nokind", "POLICY_IO_FAILED: legacy child no kind", false, "POLICY_IO_FAILED: legacy child no kind"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        unsetenv("FIRC_TUNNELS_CACHE_DIR");
        env_setup("desync");
        setenv("FIRC_DESYNC_POLICY", "1", 1);
        setenv("FAKE_POLICY_CLEAR_MODE", cases[i].mode, 1);
        setenv("FAKE_POLICY_CLEAR_ERROR", cases[i].error, 1);
        firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
        ASSERT(host != NULL);
        firc_tunnel_t t;
        tun_init(&t, "d", 4, NULL, 0);
        t.desync = true;
        firc_tunnels_t set = {.t = &t, .n = 1};
        static rec_t r;
        rec_open(&r);
        firc_tunsup_set_strategy_host(r.s, host);
        ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
        run_ms(&r, 400);
        ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
        clear_cap_t cap;
        memset(&cap, 0, sizeof cap);
        ASSERT_EQ(FIRC_OK, firc_tunsup_policy_clear(r.s, "d", clear_cap_cb, &cap));
        run_ms(&r, 150);
        ASSERT_EQ(1, cap.calls);
        ASSERT_FALSE(cap.ok);
        ASSERT_EQ(cases[i].dur, cap.durability_unknown);
        ASSERT_STR_EQ(cases[i].want_error, cap.error);
        firc_tun_state_t st = state_of(r.s, "d");
        ASSERT_STR_EQ("error", st.policy_state);
        ASSERT_STR_EQ(cases[i].want_error, st.policy_error);
        rec_close(&r);
        firc_strategy_snapshot_host_free(host);
        ASSERT(no_children());
        env_teardown();
    }
    PASS();
}

/* catches: concurrent clears, mismatched seq completing the wrong request, timeout/child exit
   returning success or durabilityUnknown=false, or double completion */
TEST policy_auto_clear_busy_timeout_wrongseq_and_child_exit(void)
{
    /* busy + timeout; no ack arrives */
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_POLICY_CLEAR_MODE", "silent", 1);
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    firc_tunnel_t t;
    tun_init(&t, "d", 4, NULL, 0);
    t.desync = true;
    firc_tunnels_t set = {.t = &t, .n = 1};
    static rec_t r;
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_clear_timeout_ms_for_test(r.s, 120);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(r.s, "d").status);
    clear_cap_t cap;
    memset(&cap, 0, sizeof cap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_policy_clear(r.s, "d", clear_cap_cb, &cap));
    clear_cap_t cap2;
    memset(&cap2, 0, sizeof cap2);
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_tunsup_policy_clear(r.s, "d", clear_cap_cb, &cap2));
    run_ms(&r, 80);
    ASSERT_EQ(0, cap.calls);
    run_ms(&r, 150);
    ASSERT_EQ(1, cap.calls);
    ASSERT_EQ(0, cap2.calls);
    ASSERT_FALSE(cap.ok);
    ASSERT(cap.durability_unknown);
    ASSERT(strstr(cap.error, "POLICY_IO_DURABILITY_UNKNOWN") != NULL);
    ASSERT(strstr(cap.error, "timed out") != NULL);
    firc_tun_state_t st = state_of(r.s, "d");
    ASSERT_STR_EQ("error", st.policy_state);
    ASSERT_STR_EQ(cap.error, st.policy_error);
    /* after timeout a new clear is accepted again */
    firc_tunsup_policy_clear_cancel(r.s, "d");
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();

    /* wrong seq is ignored; pending times out rather than completing on a stale op */
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_POLICY_CLEAR_MODE", "wrongseq", 1);
    host = strat_test_host(NULL);
    ASSERT(host != NULL);
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_clear_timeout_ms_for_test(r.s, 120);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    memset(&cap, 0, sizeof cap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_policy_clear(r.s, "d", clear_cap_cb, &cap));
    run_ms(&r, 250);
    ASSERT_EQ(1, cap.calls);
    ASSERT_FALSE(cap.ok);
    ASSERT(cap.durability_unknown);
    ASSERT(strstr(cap.error, "timed out") != NULL);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
    ASSERT(no_children());
    env_teardown();

    /* child exiting after the clear was queued completes once with durabilityUnknown=true */
    env_setup("desync");
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_POLICY_CLEAR_MODE", "exit", 1);
    host = strat_test_host(NULL);
    ASSERT(host != NULL);
    rec_open(&r);
    firc_tunsup_set_strategy_host(r.s, host);
    firc_tunsup_set_clear_timeout_ms_for_test(r.s, 2000);
    ASSERT_EQ(FIRC_OK, firc_tunsup_apply(r.s, &set, NULL, NULL));
    run_ms(&r, 400);
    memset(&cap, 0, sizeof cap);
    ASSERT_EQ(FIRC_OK, firc_tunsup_policy_clear(r.s, "d", clear_cap_cb, &cap));
    run_ms(&r, 250);
    ASSERT_EQ(1, cap.calls);
    ASSERT_FALSE(cap.ok);
    ASSERT(cap.durability_unknown);
    ASSERT(strstr(cap.error, "exited before confirming") != NULL);
    rec_close(&r);
    firc_strategy_snapshot_host_free(host);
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
    RUN_TEST(a_desync_tunnel_is_spawned_without_the_check_url);
    RUN_TEST(a_new_check_url_restarts_each_nodes_child_once);
    RUN_TEST(a_new_check_url_reaches_the_restarted_child);
    RUN_TEST(a_disabled_or_backing_off_tunnel_is_not_spawned_by_a_new_check_url);
    RUN_TEST(a_terminating_child_respawns_once_with_the_new_check_url);
    RUN_TEST(argv_minimal_without_options);
    RUN_TEST(a_desync_tunnel_is_spawned_with_its_memory_file);
    RUN_TEST(a_desync_tunnel_takes_no_node_settings);
    RUN_TEST(a_desync_tunnel_with_a_mark_carries_it);
    RUN_TEST(a_desync_tunnel_with_no_mark_has_no_m_option);
    RUN_TEST(a_desync_memory_path_too_long_is_not_spawned);
    RUN_TEST(a_nodes_tunnel_argv_has_no_desync_option);
    RUN_TEST(a_desync_child_is_up_on_ready_and_stays_up);
    RUN_TEST(snapshot_keeps_last_32);
    RUN_TEST(snapshot_update_moves_the_key_to_the_end);
    RUN_TEST(dsy_table_keeps_tcp_and_quic_rows);
    RUN_TEST(snapshot_lists_failing_id0_rows_by_age);
    RUN_TEST(full_table_evicts_a_none_row_before_a_failing_one);
    RUN_TEST(full_table_keeps_a_closed_quic_row);
    RUN_TEST(snapshot_opens_a_closed_row_a_day_old);
    RUN_TEST(a_fallback_row_is_never_none);
    RUN_TEST(snapshot_keeps_via_and_retry_at);
    RUN_TEST(full_table_keeps_a_failing_nonzero_id_row);
    RUN_TEST(reset_and_exit_drop_table);
    RUN_TEST(real_tunvless_runs_a_desync_slot);
    RUN_TEST(desync_count_is_the_childs_key_count);
    RUN_TEST(full_table_evicts_a_none_row_first);
    RUN_TEST(full_table_of_named_rows_drops_a_new_none_row);
    RUN_TEST(clear_command_written_when_live);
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
    RUN_TEST(a_command_before_ready_is_refused);
    RUN_TEST(inbounds_command_reaches_the_child);
    RUN_TEST(wake_command_is_the_verb_the_links_and_the_empty_line);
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
    RUN_TEST(auto_desync_argv_unchanged_with_snapshot);
    RUN_TEST(manual_d1_argv_every_slot_has_no_memory_file);
    RUN_TEST(manual_d1_argv_with_fallback_mark_has_no_memory_file);
    RUN_TEST(manual_missing_catalog_rejected_before_spawn_and_neighbour_runs);
    RUN_TEST(manual_catalog_reasons_are_exact);
    RUN_TEST(manual_refusal_recovers_after_a_valid_config_and_clears_why);
    RUN_TEST(applied_accessor_keeps_the_old_child_until_reaped);
    RUN_TEST(applied_accessor_tracks_ready_exit_backoff_and_rejected_config);
    RUN_TEST(manual_d1_fallback_control_works_without_memory);
    RUN_TEST(applied_accessor_survives_exit_into_backoff);
    RUN_TEST(d2_manual_launch_argv_fd_handshake_and_ledger);
    RUN_TEST(d2_d1_auto_and_pinned_do_not_use_b4_resources);
    RUN_TEST(d2_bad_config_structured_kind_why_and_exit2);
    RUN_TEST(d2_gate_wait_busy_timeout_and_temp_budget);
    RUN_TEST(d2_timeout_keeps_reservation_until_confirmed_reap_and_releases_gate);
    RUN_TEST(d2_overlap_old_serves_until_prepared_and_applied_state_delays);
    RUN_TEST(d2_overlap_pre_prepared_failure_keeps_old_untouched);
    RUN_TEST(d2_overlap_post_prepared_failure_rolls_back_old);
    RUN_TEST(d2_overlap_rollback_uses_immutable_last_good_across_host_change);
    RUN_TEST(d2_rollback_failure_stops_without_loop);
    RUN_TEST(d2_export_failure_fresh_and_overlap_cleanup);
    RUN_TEST(d2_fd198_source_fd_guard_passes_snapshot_to_child);
    RUN_TEST(d2_spawn_failure_releases_reservation_immediately);
    RUN_TEST(d2_crash_after_ready_releases_reservation_on_reap_and_keeps_last_good);
    RUN_TEST(d2_cache_content_dedupe_generations_and_limits);
    RUN_TEST(d2_budget_overlap_stop_first_and_refusal_before_old_stop);
    RUN_TEST(policy_auto_launch_argv_fd_handshake_and_ledger);
    RUN_TEST(policy_auto_bad_config_and_policy_state_events);
    RUN_TEST(policy_auto_gate_busy_refuses_second_before_spawn);
    RUN_TEST(policy_auto_overlap_failure_rolls_back_last_good);
    RUN_TEST(policy_auto_overlap_promotion_keeps_policy_state);
    RUN_TEST(policy_auto_clear_seq_ack_and_rows_reset);
    RUN_TEST(policy_auto_clear_error_kinds_and_legacy_prefix_fallback);
    RUN_TEST(policy_auto_clear_busy_timeout_wrongseq_and_child_exit);
    GREATEST_MAIN_END();
}
