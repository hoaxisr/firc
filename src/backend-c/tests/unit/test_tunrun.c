#include "greatest.h"
#include "tmpdirs.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "fake_rtnl.h"
#include "test_group_lists_util.h"
#include "firc/app.h"
#include "firc/events.h"
#include "firc/httpd.h"
#include "firc/sub_fetch.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/mark.h"
#include "firc/paths.h"
#include "firc/rtnl.h"
#include "firc/tunaddr.h"
#include "firc/tunnet.h"
#include "firc/tunrun.h"
#include "firc/tunsubs.h"
#include "firc/tunwatch.h"
#include "../../../tunvless/tests/sub-pq-samples.h"

#define FAKE "tests/unit/fixtures/fake_tunvless.sh"
#define START 4200u

typedef struct {
    fake_rtnl_t *kernel;
    firc_rtnl_t *rtnl;
    firc_loop_t *loop;
    firc_tunrun_t *run;
    char dir[64];
    char starts[128];
    char argv[128];
} fx_t;

static fx_t *g_fx;
static bool g_link_wan[2];
static firc_tunrun_wan_fn g_wan_fn;
static int g_wan_calls;
static const char *const g_link[] = {"lo", "firc-noip0"};
static firc_tunsubs_t *g_subs;
static pid_t g_watch_pid;
static uint32_t g_watch_mark;
static int g_dels_while_alive;

typedef struct {
    const char *id;
    int n;
    firc_uplink_kind_t uplink;
    const char *ref;
    bool off;
} spec_t;

static void tunnels_of(firc_tunnels_t *out, const spec_t *s, size_t n)
{
    out->n = n;
    out->t = calloc(n + 1, sizeof *out->t);
    for (size_t i = 0; i < n; i++) {
        firc_tunnel_t *t = &out->t[i];
        snprintf(t->id, sizeof t->id, "%s", s[i].id);
        snprintf(t->device, sizeof t->device, "tunvless%d", s[i].n);
        t->enable = !s[i].off;
        t->uplink = s[i].uplink;
        snprintf(t->uplink_ref, sizeof t->uplink_ref, "%s", s[i].ref != NULL ? s[i].ref : "");
        t->src = calloc(1, sizeof *t->src);
        t->src[0].kind = FIRC_TUN_SRC_LINK;
        snprintf(t->src[0].id, sizeof t->src[0].id, "%08zx", i);
        t->src[0].link = strdup("vless://11111111-2222-3333-4444-555555555555@h.example:1?security=none#a");
        t->n_src = 1;
        t->active = 1;
        snprintf(t->by, sizeof t->by, "connection");
        t->interval_s = 60;
        t->silence_s = 20;
        t->timeout_s = 8;
    }
}

static bool wan_from_globals(const char *const *link, size_t n, bool *wan, void *ud)
{
    (void)link;
    (*(int *)ud)++;
    for (size_t i = 0; i < n && i < 2; i++) { wan[i] = g_link_wan[i]; }
    return true;
}

extern char **environ;

static void unset_fake_devs(void)
{
    char names[64][64];
    size_t n = 0;
    for (char **e = environ; *e != NULL && n < 64; e++) {
        size_t len = strcspn(*e, "=");
        if (strncmp(*e, "FAKE_DEV_", 9) == 0 && len < sizeof names[0]) {
            memcpy(names[n], *e, len);
            names[n++][len] = 0;
        }
    }
    for (size_t i = 0; i < n; i++) {
        unsetenv(names[i]);
    }
}

static bool fx_up(fx_t *f, unsigned link_flags)
{
    memset(f, 0, sizeof *f);
    snprintf(f->dir, sizeof f->dir, "/tmp/firc_tunrun_XXXXXX");
    if (tmpdirs_make(f->dir) == NULL) {
        return false;
    }
    snprintf(f->starts, sizeof f->starts, "%s/starts", f->dir);
    snprintf(f->argv, sizeof f->argv, "%s/argv", f->dir);
    setenv("FAKE_STARTS_OUT", f->starts, 1);
    setenv("FAKE_ARGV_OUT", f->argv, 1);
    setenv("FAKE_MODE", "ok", 1);
    unsetenv("FAKE_STUBBORN_DEV");
    unsetenv("FAKE_EVENTS");
    unsetenv("FAKE_AFTER");
    unsetenv("FAKE_STDIN_OUT");
    unsetenv("FAKE_STDIN_DIR");
    unsetenv("FAKE_SLEEP");
    unsetenv("FAKE_TCPPORT");
    unsetenv("FAKE_TCPPORT6");
    unsetenv("FAKE_MAPCOUNT");
    unsetenv("FAKE_PINCOUNT");
    unsetenv("FAKE_MISS");
    unsetenv("FAKE_NOACK");
    unsetenv("FAKE_CLOSED");
    unsetenv("FAKE_PID_DIR");
    unsetenv("FAKE_STDIN_APPEND");
    unset_fake_devs();
    f->kernel = fake_rtnl_start(&f->rtnl);
    if (f->kernel == NULL || firc_loop_create(&f->loop) != FIRC_OK) {
        return false;
    }
    fake_rtnl_set_link_flags(f->kernel, link_flags);
    const firc_tunrun_lan_t lan = {g_link, 2, g_wan_fn != NULL ? g_wan_fn : wan_from_globals, &g_wan_calls};
    f->run = firc_tunrun_new(f->loop, f->rtnl, START, FAKE, &lan);
    g_wan_fn = NULL;
    g_fx = f;
    return f->run != NULL;
}

static void fx_down(fx_t *f)
{
    memset(g_link_wan, 0, sizeof g_link_wan);
    if (g_subs != NULL) {
        firc_tunrun_set_subs(f->run, NULL);
        firc_tunsubs_free(g_subs);
        g_subs = NULL;
    }
    if (f->run != NULL) {
        firc_tunrun_free(f->run);
        f->run = NULL;
    }
    if (f->loop != NULL) {
        firc_loop_destroy(f->loop);
        f->loop = NULL;
    }
    if (f->rtnl != NULL) {
        firc_rtnl_close(f->rtnl);
        f->rtnl = NULL;
    }
    if (f->kernel != NULL) {
        fake_rtnl_stop(f->kernel);
        f->kernel = NULL;
    }
    if (f->dir[0] != 0) {
        f->dir[0] = 0;
    }
    g_fx = NULL;
}

static void kx_reset(void);
static void fr_close(void);

static size_t slurp(const char *path, char *buf, size_t cap);

static void teardown(void *ud)
{
    (void)ud;
    kx_reset();
    fr_close();
    firc_tun_addr_set_ifaddrs_for_test(NULL, 0);
    firc_rtnl_set_nametoindex_for_test(NULL);
    firc_tunrun_set_indextoname_for_test(NULL);
    firc_tunrun_set_realloc_for_test(NULL);
    firc_tunsup_set_realloc_for_test(NULL);
    firc_tunrun_set_calloc_for_test(NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    g_watch_pid = 0;
    unsetenv("FAKE_STUBBORN_DEV");
    if (g_fx != NULL) {
        char buf[2048];
        size_t n = slurp(g_fx->starts, buf, sizeof buf);
        fprintf(stderr, "starts, %zu bytes:\n%s\n", n, buf);
        fx_down(g_fx);
    }
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    tmpdirs_sweep();
}

static void apply(fx_t *f, const spec_t *s, size_t n)
{
    firc_tunnels_t t;
    tunnels_of(&t, s, n);
    (void)firc_tunrun_apply(f->run, &t);
    firc_tunnels_free(&t);
}

static size_t slurp(const char *path, char *buf, size_t cap)
{
    buf[0] = 0;
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return 0;
    }
    size_t n = fread(buf, 1, cap - 1, fp);
    buf[n] = 0;
    fclose(fp);
    return n;
}

static int starts_of(fx_t *f, const char *dev)
{
    char buf[2048];
    slurp(f->starts, buf, sizeof buf);
    int n = 0;
    size_t dl = strlen(dev);
    for (const char *p = buf; *p != 0;) {
        if (strncmp(p, dev, dl) == 0 && p[dl] == ' ') {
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

static pid_t last_pid(fx_t *f, const char *dev)
{
    char buf[2048];
    slurp(f->starts, buf, sizeof buf);
    pid_t pid = 0;
    size_t dl = strlen(dev);
    for (const char *p = buf; *p != 0;) {
        if (strncmp(p, dev, dl) == 0 && p[dl] == ' ') {
            pid = (pid_t)atoi(p + dl + 1);
        }
        const char *nl = strchr(p, '\n');
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
    return pid;
}

typedef struct {
    fx_t *f;
    const char *dev;
    int want;
    int64_t deadline;
} wait_t;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void poll_cb(firc_loop_t *loop, void *ud)
{
    wait_t *w = ud;
    if (starts_of(w->f, w->dev) >= w->want || now_ms() >= w->deadline) {
        firc_loop_stop(loop);
    }
}

static int run_until_starts(fx_t *f, const char *dev, int want, int ms)
{
    wait_t w = {f, dev, want, now_ms() + ms};
    int timer = 0;
    firc_loop_add_timer(f->loop, 20, 20, poll_cb, &w, &timer);
    firc_loop_run(f->loop);
    firc_loop_del_timer(f->loop, timer);
    return starts_of(f, dev);
}

static int signal_child(pid_t pid, int sig)
{
    if (pid <= 0) {
        errno = ESRCH;
        return -1;
    }
    return kill(pid, sig);
}

static void on_record(const fake_rtnl_msg_t *m, void *ud)
{
    (void)ud;
    bool alive = g_watch_pid > 0 && signal_child(g_watch_pid, 0) == 0;
    if (m->type == RTM_DELRULE && (g_watch_mark == 0 || m->mark == g_watch_mark) && alive) {
        g_dels_while_alive++;
    }
}

static void watch(fx_t *f, pid_t pid, uint32_t mark)
{
    g_watch_pid = pid;
    g_watch_mark = mark;
    g_dels_while_alive = 0;
    fake_rtnl_on_record(f->kernel, on_record, NULL);
}

typedef struct {
    fx_t *f;
    size_t want;
    int64_t deadline;
} dels_t;

static size_t count(fx_t *f, uint16_t type, uint8_t rtm_type, uint32_t priority, int family);

static void dels_cb(firc_loop_t *loop, void *ud)
{
    dels_t *w = ud;
    if (count(w->f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET) >= w->want || now_ms() >= w->deadline) {
        firc_loop_stop(loop);
    }
}

static size_t run_until_dels(fx_t *f, size_t want, int ms)
{
    dels_t w = {f, want, now_ms() + ms};
    int timer = 0;
    firc_loop_add_timer(f->loop, 20, 20, dels_cb, &w, &timer);
    firc_loop_run(f->loop);
    firc_loop_del_timer(f->loop, timer);
    return count(f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET);
}

static int wait_starts(fx_t *f, const char *dev, int want, int ms)
{
    int64_t deadline = now_ms() + ms;
    while (starts_of(f, dev) < want && now_ms() < deadline) {
        struct timespec ts = {0, 20 * 1000000L};
        nanosleep(&ts, NULL);
    }
    return starts_of(f, dev);
}

static size_t count(fx_t *f, uint16_t type, uint8_t rtm_type, uint32_t priority, int family)
{
    static fake_rtnl_msg_t m[1024];
    size_t n = fake_rtnl_messages(f->kernel, m, 1024), c = 0;
    for (size_t i = 0; i < n && i < 1024; i++) {
        if (m[i].type == type && (rtm_type == 0 || m[i].rtm_type == rtm_type) &&
            (priority == 0 || m[i].priority == priority) && (family == 0 || m[i].family == family)) {
            c++;
        }
    }
    return c;
}

static uint32_t last_rule_mark(fx_t *f)
{
    fake_rtnl_msg_t m[64];
    size_t n = fake_rtnl_messages(f->kernel, m, 64);
    uint32_t mark = 0;
    for (size_t i = 0; i < n && i < 64; i++) {
        if (m[i].type == RTM_NEWRULE) {
            mark = m[i].mark;
        }
    }
    return mark;
}

static bool argv_has(fx_t *f, const char *arg)
{
    char buf[1024];
    slurp(f->argv, buf, sizeof buf);
    size_t al = strlen(arg);
    for (const char *p = buf; *p != 0;) {
        const char *nl = strchr(p, '\n');
        size_t l = nl != NULL ? (size_t)(nl - p) : strlen(p);
        if (l == al && strncmp(p, arg, al) == 0) {
            return true;
        }
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
    return false;
}

/* catches: a tunnel uplink resolved to the tunnel id rather than that tunnel's device */
TEST uplink_device_names_the_device_packets_leave_by(void)
{
    firc_tunnel_t t[2];
    memset(t, 0, sizeof t);
    strcpy(t[0].id, "a");
    strcpy(t[0].device, "tunvless3");
    strcpy(t[1].id, "b");
    strcpy(t[1].device, "tunvless5");
    firc_tunnels_t all = {.t = t, .n = 2};
    t[1].uplink = FIRC_UPLINK_TUNNEL;
    strcpy(t[1].uplink_ref, "a");
    ASSERT_STR_EQ("tunvless3", firc_tunnet_uplink_device(&t[1], &all));
    strcpy(t[1].uplink_ref, "zz");
    ASSERT_EQ(NULL, firc_tunnet_uplink_device(&t[1], &all));
    t[1].uplink = FIRC_UPLINK_IFACE;
    strcpy(t[1].uplink_ref, "ppp0");
    ASSERT_STR_EQ("ppp0", firc_tunnet_uplink_device(&t[1], &all));
    t[1].uplink = FIRC_UPLINK_AUTO;
    ASSERT_EQ(NULL, firc_tunnet_uplink_device(&t[1], &all));
    PASS();
}

/* catches: journal lines that drift from the agreed wording or lose a node name */
TEST journal_lines_read_as_agreed(void)
{
    firc_tev_t ev;
    char buf[240];
    firc_log_level_t lv = FIRC_LOG_DEBUG;

    memset(&ev, 0, sizeof ev);
    ev.kind = FIRC_TEV_ACTIVE;
    strcpy(ev.active[0], "NL-1");
    strcpy(ev.active[1], "my-vps");
    ev.n_active = 2;
    ASSERT(firc_tun_journal_line(&ev, buf, sizeof buf, &lv));
    ASSERT_STR_EQ("active NL-1, my-vps", buf);
    ASSERT_EQ(FIRC_LOG_INFO, lv);

    memset(&ev, 0, sizeof ev);
    ev.kind = FIRC_TEV_NODE_DOWN;
    strcpy(ev.node, "NL-3");
    strcpy(ev.why, "timeout");
    ASSERT(firc_tun_journal_line(&ev, buf, sizeof buf, &lv));
    ASSERT_STR_EQ("NL-3 does not answer (timeout)", buf);
    ASSERT_EQ(FIRC_LOG_WARN, lv);
    ev.why[0] = 0;
    ASSERT(firc_tun_journal_line(&ev, buf, sizeof buf, &lv));
    ASSERT_STR_EQ("NL-3 does not answer", buf);

    memset(&ev, 0, sizeof ev);
    ev.kind = FIRC_TEV_NODE_UP;
    strcpy(ev.node, "NL-3");
    ASSERT(firc_tun_journal_line(&ev, buf, sizeof buf, &lv));
    ASSERT_STR_EQ("NL-3 answers again", buf);
    ASSERT_EQ(FIRC_LOG_INFO, lv);

    memset(&ev, 0, sizeof ev);
    ev.kind = FIRC_TEV_NO_NODE;
    ev.retry_s = 60;
    ASSERT(firc_tun_journal_line(&ev, buf, sizeof buf, &lv));
    ASSERT_STR_EQ("no node answers, retry in 60 s", buf);
    ASSERT_EQ(FIRC_LOG_WARN, lv);
    ev.retry_s = 0;
    ASSERT(firc_tun_journal_line(&ev, buf, sizeof buf, &lv));
    ASSERT_STR_EQ("no node answers", buf);
    PASS();
}

/* catches: an empty "active" line, or a line for every start and ready */
TEST quiet_events_write_no_line(void)
{
    char buf[240];
    firc_log_level_t lv = FIRC_LOG_DEBUG;
    firc_tev_t ev;
    memset(&ev, 0, sizeof ev);
    ev.kind = FIRC_TEV_READY;
    ASSERT_FALSE(firc_tun_journal_line(&ev, buf, sizeof buf, &lv));
    ev.kind = FIRC_TEV_ACTIVE;
    ASSERT_FALSE(firc_tun_journal_line(&ev, buf, sizeof buf, &lv));
    PASS();
}

static int journal_count(const char *source, const char *text);

TEST a_failed_uplink_is_not_started_until_a_reload_writes_it(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP));
    firc_event_reset_for_test();
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}, {"b", 1, FIRC_UPLINK_AUTO, NULL, false}};
    fake_rtnl_fail_next_of(f.kernel, RTM_NEWRULE, EPERM);
    apply(&f, s, 2);
    ASSERT_EQ(1, wait_starts(&f, "tunvless1", 1, 2000));
    ASSERT_EQ(0, starts_of(&f, "tunvless0"));
    ASSERT_EQ(1, journal_count("tunvless0", "not started, its uplink could not be set up (system error)"));
    apply(&f, s, 2);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    ASSERT(argv_has(&f, "-m"));
    ASSERT_EQ(1, starts_of(&f, "tunvless1"));
    fx_down(&f);
    PASS();
}

TEST a_failed_uplink_gives_its_mark_field_back(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    fake_rtnl_fail_next_of(f.kernel, RTM_NEWRULE, EPERM);
    apply(&f, s, 1);
    uint32_t field = 0;
    ASSERT_EQ(FIRC_OK, firc_rtnl_alloc_mark_field_for(f.rtnl, "grp", &field));
    ASSERT_EQ_FMT(1u, field, "%u");
    fx_down(&f);
    PASS();
}

static int uplink_ok_of(fx_t *f, const char *id)
{
    firc_tun_state_t st[8];
    size_t n = firc_tunrun_states(f->run, st, 8);
    for (size_t i = 0; i < n && i < 8; i++) {
        if (strcmp(st[i].id, id) == 0) {
            return st[i].uplink_ok ? 1 : 0;
        }
    }
    return -1;
}

TEST uplink_ok_follows_the_uplink_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}, {"b", 1, FIRC_UPLINK_AUTO, NULL, false}};
    apply(&f, s, 2);
    ASSERT_EQ(0, uplink_ok_of(&f, "a"));
    ASSERT_EQ(1, uplink_ok_of(&f, "b"));
    fake_rtnl_set_link_flags(f.kernel, IFF_UP | IFF_POINTOPOINT);
    firc_tunrun_refresh_uplinks(f.run, "lo");
    ASSERT_EQ(1, uplink_ok_of(&f, "a"));
    fake_rtnl_set_link_flags(f.kernel, 0);
    apply(&f, s, 2);
    ASSERT_EQ(0, uplink_ok_of(&f, "a"));
    ASSERT_EQ(1, uplink_ok_of(&f, "b"));
    fx_down(&f);
    PASS();
}

TEST a_failed_default_route_takes_the_rule_back(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    fake_rtnl_fail_after_of(f.kernel, RTM_NEWROUTE, EPERM, 2);
    apply(&f, s, 1);
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET6), "%zu");
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET6), "%zu");
    ASSERT_EQ(0, wait_starts(&f, "tunvless0", 1, 300));
    fx_down(&f);
    PASS();
}

TEST a_removed_tunnel_gives_back_its_rule_and_field_once_reaped(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t two[] = {{"x", 0, FIRC_UPLINK_IFACE, "lo", false}, {"a", 1, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, two, 2);
    ASSERT_EQ(1, wait_starts(&f, "tunvless1", 1, 2000));
    ASSERT_EQ_FMT(0x20000u, last_rule_mark(&f), "%#x");
    watch(&f, last_pid(&f, "tunvless1"), 0x20000u);
    apply(&f, NULL, 0);
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, 0), "%zu");
    ASSERT_EQ_FMT((size_t)2, run_until_dels(&f, 2, 3000), "%zu");
    ASSERT_EQ(0, g_dels_while_alive);
    const spec_t one[] = {{"a", 1, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, one, 1);
    ASSERT_EQ_FMT(0x10000u, last_rule_mark(&f), "%#x");
    fx_down(&f);
    PASS();
}

typedef struct {
    const char *owner;
    uint32_t field;
} owner_q_t;

static void owner_cb(void *ud, const firc_rtnl_field_t *v, size_t n)
{
    owner_q_t *q = ud;
    q->field = 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(v[i].owner, q->owner) == 0) {
            q->field = v[i].field;
        }
    }
}

static uint32_t field_of(fx_t *f, const char *owner)
{
    owner_q_t q = {owner, 0};
    firc_rtnl_fields_now(f->rtnl, owner_cb, &q);
    return q.field;
}

TEST a_restart_gives_a_tunnel_the_field_it_had(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    ASSERT_EQ(FIRC_OK, firc_rtnl_seed_mark_field(f.rtnl, "tun:a", 3));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, s, 1);
    ASSERT_EQ_FMT(0x30000u, last_rule_mark(&f), "%#x");
    ASSERT_EQ_FMT(3u, field_of(&f, "tun:a"), "%u");
    fx_down(&f);
    PASS();
}

TEST an_orphan_dfb_field_is_forgotten_at_apply(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    ASSERT_EQ(FIRC_OK, firc_rtnl_seed_mark_field(f.rtnl, "dfb:x", 1));
    ASSERT_EQ(FIRC_OK, firc_rtnl_seed_mark_field(f.rtnl, "tun:x", 2));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, s, 1);
    ASSERT_EQ_FMT(0u, field_of(&f, "dfb:x"), "%u");
    ASSERT_EQ_FMT(0u, field_of(&f, "tun:x"), "%u");
    fx_down(&f);
    PASS();
}

TEST an_apply_frees_seeded_fields_no_tunnel_holds(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    ASSERT_EQ(FIRC_OK, firc_rtnl_seed_mark_field(f.rtnl, "tun:gone", 1));
    ASSERT_EQ(FIRC_OK, firc_rtnl_seed_mark_field(f.rtnl, "tun:b", 2));
    ASSERT_EQ(FIRC_OK, firc_rtnl_seed_mark_field(f.rtnl, "tun:c", 5));
    ASSERT_EQ(FIRC_OK, firc_rtnl_seed_mark_field(f.rtnl, "0000000a", 4));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false},
                        {"b", 1, FIRC_UPLINK_AUTO, NULL, false},
                        {"c", 2, FIRC_UPLINK_IFACE, "lo", true}};
    apply(&f, s, 3);
    ASSERT_EQ_FMT(0x30000u, last_rule_mark(&f), "%#x");
    ASSERT_EQ_FMT(0u, field_of(&f, "tun:gone"), "%u");
    ASSERT_EQ_FMT(0u, field_of(&f, "tun:b"), "%u");
    ASSERT_EQ_FMT(0u, field_of(&f, "tun:c"), "%u");
    ASSERT_EQ_FMT(4u, field_of(&f, "0000000a"), "%u");
    ASSERT_EQ_FMT(3u, field_of(&f, "tun:a"), "%u");
    uint32_t field = 0;
    ASSERT_EQ(FIRC_OK, firc_rtnl_alloc_mark_field_for(f.rtnl, "grp", &field));
    ASSERT_EQ_FMT(1u, field, "%u");
    fx_down(&f);
    PASS();
}

TEST a_removed_tunnel_keeps_its_field_in_the_map_until_reaped(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t one[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, one, 1);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    ASSERT_EQ_FMT(1u, field_of(&f, "tun:a"), "%u");
    watch(&f, last_pid(&f, "tunvless0"), 0x10000u);
    apply(&f, NULL, 0);
    apply(&f, NULL, 0);
    ASSERT_EQ_FMT(1u, field_of(&f, "tun:a"), "%u");
    ASSERT_EQ_FMT((size_t)1, run_until_dels(&f, 1, 3000), "%zu");
    ASSERT_EQ(0, g_dels_while_alive);
    ASSERT_EQ_FMT(0u, field_of(&f, "tun:a"), "%u");
    fx_down(&f);
    PASS();
}

TEST a_tunnel_back_before_the_reap_keeps_its_uplink(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t one[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, one, 1);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    apply(&f, NULL, 0);
    apply(&f, one, 1);
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELRULE, 0, 0, 0), "%zu");
    ASSERT(argv_has(&f, "-m"));
    fx_down(&f);
    PASS();
}

typedef struct {
    fx_t *f;
    pid_t first;
    size_t dels_before_kill;
    bool killed;
    int64_t deadline;
} holders_t;

static void holders_cb(firc_loop_t *loop, void *ud)
{
    holders_t *h = ud;
    if (!h->killed) {
        h->killed = true;
        h->dels_before_kill = count(h->f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET);
        signal_child(h->first, SIGKILL);
    }
    if ((h->killed && count(h->f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET) > 0) || now_ms() >= h->deadline) {
        firc_loop_stop(loop);
    }
}

static void run_holders(fx_t *f, holders_t *h)
{
    h->f = f;
    h->deadline = now_ms() + 4000;
    int timer = 0;
    firc_loop_add_timer(f->loop, 20, 20, holders_cb, h, &timer);
    firc_loop_run(f->loop);
    firc_loop_del_timer(f->loop, timer);
}

TEST removed_twice_keeps_the_rule_while_the_first_child_lives(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    setenv("FAKE_STUBBORN_DEV", "tunvless0", 1);
    const spec_t x[] = {{"x", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, x, 1);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    pid_t p1 = last_pid(&f, "tunvless0");
    uint32_t mark = last_rule_mark(&f);
    watch(&f, p1, mark);
    apply(&f, NULL, 0);
    apply(&f, x, 1);
    apply(&f, NULL, 0);
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, 0), "%zu");
    ASSERT_EQ(0, signal_child(p1, 0));
    holders_t h = {.first = p1};
    run_holders(&f, &h);
    ASSERT_EQ_FMT((size_t)0, h.dels_before_kill, "%zu");
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_EQ(0, g_dels_while_alive);
    fx_down(&f);
    PASS();
}

TEST moving_an_uplink_keeps_the_rule_and_moves_the_default(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t lo[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, lo, 1);
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWROUTE, RTN_UNICAST, 0, AF_INET), "%zu");
    const spec_t gone[] = {{"a", 0, FIRC_UPLINK_IFACE, "firc-nope0", false}};
    apply(&f, gone, 1);
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELRULE, 0, 0, 0), "%zu");
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_DELROUTE, RTN_UNICAST, 0, AF_INET), "%zu");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELROUTE, RTN_BLACKHOLE, 0, 0), "%zu");
    fx_down(&f);
    PASS();
}

TEST a_disabled_tunnel_gets_no_uplink_until_enabled(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t off[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", true}};
    apply(&f, off, 1);
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_NEWRULE, 0, 0, 0), "%zu");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_NEWROUTE, 0, 0, 0), "%zu");
    const spec_t on[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, on, 1);
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    ASSERT(argv_has(&f, "-m"));
    fx_down(&f);
    PASS();
}

TEST switching_to_auto_drops_the_rule_and_the_mark(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t iface[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, iface, 1);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    ASSERT(argv_has(&f, "-m"));
    const spec_t aut[] = {{"a", 0, FIRC_UPLINK_AUTO, NULL, false}};
    apply(&f, aut, 1);
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, 0), "%zu");
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT_FALSE(argv_has(&f, "-m"));
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    fx_down(&f);
    PASS();
}

TEST an_unchanged_reload_keeps_rule_and_process(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, s, 1);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    pid_t pid = last_pid(&f, "tunvless0");
    apply(&f, s, 1);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 700));
    ASSERT(pid > 0 && signal_child(pid, 0) == 0);
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELRULE, 0, 0, 0), "%zu");
    fx_down(&f);
    PASS();
}

#define U "11111111-2222-3333-4444-555555555555"
#define TWO_LINKS                                                                        \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"                         \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#a\"\n" \
    "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#b\"\n"

static void apply_yaml(fx_t *f, const char *doc)
{
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    if (firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) != FIRC_OK) {
        fprintf(stderr, "config: %s: %s\n", e.where, e.why);
        return;
    }
    (void)firc_tunrun_apply(f->run, &t);
    firc_tunnels_free(&t);
}

typedef struct {
    const char *path;
    char *buf;
    size_t cap;
    bool done;
    int64_t deadline;
} file_wait_t;

static void file_cb(firc_loop_t *loop, void *ud)
{
    file_wait_t *w = ud;
    size_t n = slurp(w->path, w->buf, w->cap);
    w->done = n >= 2 && w->buf[n - 1] == '\n' && w->buf[n - 2] == '\n';
    if (w->done || now_ms() >= w->deadline) {
        firc_loop_stop(loop);
    }
}

static bool run_until_file(fx_t *f, const char *path, char *buf, size_t cap, int ms)
{
    file_wait_t w = {path, buf, cap, false, now_ms() + ms};
    int timer = 0;
    firc_loop_add_timer(f->loop, 20, 20, file_cb, &w, &timer);
    firc_loop_run(f->loop);
    firc_loop_del_timer(f->loop, timer);
    return w.done;
}

TEST only_the_effective_links_reach_tunvless(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    char in[256];
    snprintf(in, sizeof in, "%s/stdin", f.dir);
    setenv("FAKE_STDIN_OUT", in, 1);
    apply_yaml(&f, TWO_LINKS "    exclude: [\"0000000b:b\"]\n");
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    char buf[1024];
    bool done = run_until_file(&f, in, buf, sizeof buf, 2000);
    unsetenv("FAKE_STDIN_OUT");
    unlink(in);
    ASSERT(done);
    ASSERT_STR_EQ("vless://" U "@a.example:443?type=tcp&security=none#a\n\n", buf);
    fx_down(&f);
    PASS();
}

TEST a_filter_edit_keeps_tunvless_running(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    apply_yaml(&f, TWO_LINKS);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    apply_yaml(&f, TWO_LINKS "    filter: \"zzz\"\n    order: [\"0000000a:a\"]\n");
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 700));
    fx_down(&f);
    PASS();
}

TEST a_changed_sent_list_reaches_tunvless_without_a_restart(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    char in[256];
    snprintf(in, sizeof in, "%s/stdin", f.dir);
    setenv("FAKE_STDIN_OUT", in, 1);
    apply_yaml(&f, TWO_LINKS);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    uint64_t before = firc_tunrun_start_seq(f.run);
    apply_yaml(&f, TWO_LINKS "    exclude: [\"0000000a:a\"]\n");
    int starts = run_until_starts(&f, "tunvless0", 2, 1000);
    char buf[1024];
    slurp(in, buf, sizeof buf);
    unsetenv("FAKE_STDIN_OUT");
    unlink(in);
    ASSERT_EQ(1, starts);
    ASSERT(strstr(buf, "\n\nnodes\nvless://" U "@b.example:443?type=tcp&security=none#b\n\n") != NULL);
    ASSERT(firc_tunrun_updated(f.run, "a") > before);
    ASSERT(firc_tunrun_started(f.run, "a") <= before);
    fx_down(&f);
    PASS();
}

static void run_ms(fx_t *f, int ms);

#define FOUR_LINKS                                                                               \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"                                   \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#a\"\n"         \
    "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#b\"\n"         \
    "      - id: 0000000c\n        link: \"vless://" U "@c.example:443?security=none#c\"\n"         \
    "      - id: 0000000d\n        link: \"vless://" U "@d.example:443?security=none#d\"\n"
#define LINK_OF(h) "vless://" U "@" h ".example:443?type=tcp&security=none#" h "\n"

/* catches: a list past tunvless's stdin limit sent whole (refused, or cut by tunvless out of step with fircd), or the cut journalled as fircd's */
TEST a_list_past_the_stdin_limit_is_cut_from_the_end(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    firc_event_reset_for_test();
    char in[256], logp[256];
    snprintf(in, sizeof in, "%s/stdin", f.dir);
    snprintf(logp, sizeof logp, "%s/log", f.dir);
    setenv("FAKE_STDIN_OUT", in, 1);
    int lfd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT(lfd >= 0);
    firc_log_set_fd(lfd);
    firc_tunrun_set_list_max_for_test(f.run, 200);
    apply_yaml(&f, FOUR_LINKS "    exclude: [\"0000000a:a\"]\n");
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    const firc_tun_nodes_t *rows = firc_tunrun_nodes(f.run, "a");
    ASSERT(rows != NULL && rows->n == 4);
    ASSERT_STR_EQ("", rows->v[2].skip_reason);
    ASSERT_STR_EQ("over tunvless's 4 MiB node list", rows->v[3].skip_reason);
    apply_yaml(&f, FOUR_LINKS);
    run_ms(&f, 400);
    firc_log_set_fd(STDOUT_FILENO);
    close(lfd);
    char buf[2048];
    slurp(in, buf, sizeof buf);
    char log[4096];
    slurp(logp, log, sizeof log);
    unsetenv("FAKE_STDIN_OUT");
    unlink(in);
    unlink(logp);
    ASSERT_STR_EQ(LINK_OF("b") LINK_OF("c") "\nnodes\n" LINK_OF("a") LINK_OF("b") "\n", buf);
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    ASSERT(strstr(log, "WRN tunvless0: node list over 200 bytes, 2 nodes kept, 1 left out\n") != NULL);
    ASSERT(strstr(log, "WRN tunvless0: node list over 200 bytes, 2 nodes kept, 2 left out\n") != NULL);
    ASSERT_EQ(1, journal_count("tunvless0", "node list over 200 bytes, 2 nodes kept, 1 left out"));
    fx_down(&f);
    PASS();
}

#define PQ_PBK "K4ALTVxNnrDTywBj_Stb5bomQ21QlSWOlGGT44n9Nng"

/* catches: fircd cutting the node list at 1 MiB while tunvless takes 4 MiB */
TEST a_list_of_large_links_over_1_mib_is_sent_whole(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    char in[256];
    snprintf(in, sizeof in, "%s/stdin", f.dir);
    setenv("FAKE_STDIN_OUT", in, 1);
    size_t cap = 150 * 8192 + 256;
    char *doc = malloc(cap);
    ASSERT(doc != NULL);
    size_t o = (size_t)snprintf(doc, cap, "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n");
    for (int i = 0; i < 150; i++) {
        o += (size_t)snprintf(doc + o, cap - o,
                              "      - id: %08x\n        link: \"vless://" U "@m.example:443?type=xhttp&security=reality&pbk="
                              PQ_PBK "&sid=01&sni=m.example&path=%%2Fxp&pqv=%s&encryption=%s&extra=%%7B%%22downloadSettings"
                              "%%22%%3A%%7B%%22address%%22%%3A%%22d.example%%22%%2C%%22port%%22%%3A443%%2C%%22network%%22%%3A"
                              "%%22xhttp%%22%%2C%%22security%%22%%3A%%22reality%%22%%2C%%22realitySettings%%22%%3A%%7B"
                              "%%22serverName%%22%%3A%%22rs.example%%22%%2C%%22fingerprint%%22%%3A%%22chrome%%22%%2C"
                              "%%22publicKey%%22%%3A%%22" PQ_PBK "%%22%%2C%%22shortId%%22%%3A%%22ab%%22%%2C"
                              "%%22mldsa65Verify%%22%%3A%%22%s%%22%%7D%%7D%%7D#pq%d\"\n",
                              (unsigned)i + 1, PQV_KEY, ENC_MLKEM, PQV_KEY, i);
    }
    apply_yaml(&f, doc);
    free(doc);
    int starts = wait_starts(&f, "tunvless0", 1, 20000);
    const firc_tun_nodes_t *rows = firc_tunrun_nodes(f.run, "a");
    size_t sent = 0;
    for (size_t i = 0; rows != NULL && i < rows->n; i++) {
        sent += rows->v[i].skip_reason[0] == 0;
    }
    unsetenv("FAKE_STDIN_OUT");
    unlink(in);
    ASSERT_EQ(1, starts);
    ASSERT(o > ((size_t)1 << 20));
    ASSERT(rows != NULL && rows->n == 150);
    ASSERT_EQ_FMT((size_t)150, sent, "%zu");
    fx_down(&f);
    PASS();
}

TEST link_up_rewrites_the_default_of_its_own_uplink(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, s, 1);
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_NEWROUTE, RTN_UNICAST, 0, 0), "%zu");
    fake_rtnl_set_link_flags(f.kernel, IFF_UP | IFF_POINTOPOINT);
    firc_tunrun_refresh_uplinks(f.run, "firc-nope0");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_NEWROUTE, RTN_UNICAST, 0, 0), "%zu");
    firc_tunrun_refresh_uplinks(f.run, "lo");
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWROUTE, RTN_UNICAST, 0, AF_INET), "%zu");
    fx_down(&f);
    PASS();
}

TEST a_reread_of_everything_rewrites_every_uplink(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}, {"b", 1, FIRC_UPLINK_IFACE, "lo", false},
                        {"c", 2, FIRC_UPLINK_AUTO, NULL, false}};
    apply(&f, s, 3);
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_NEWROUTE, RTN_UNICAST, 0, 0), "%zu");
    fake_rtnl_set_link_flags(f.kernel, IFF_UP | IFF_POINTOPOINT);
    firc_tunrun_refresh_uplinks(f.run, NULL);
    ASSERT_EQ_FMT((size_t)2, count(&f, RTM_NEWROUTE, RTN_UNICAST, 0, AF_INET), "%zu");
    ASSERT_EQ(1, uplink_ok_of(&f, "a"));
    ASSERT_EQ(1, uplink_ok_of(&f, "b"));
    fx_down(&f);
    PASS();
}

TEST stop_ends_children_then_removes_uplinks(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}};
    apply(&f, s, 1);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    pid_t pid = last_pid(&f, "tunvless0");
    ASSERT(pid > 0);
    watch(&f, pid, 0);
    firc_tunrun_stop(f.run, 1000);
    ASSERT(signal_child(pid, 0) == -1 && errno == ESRCH);
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_EQ(0, g_dels_while_alive);
    fx_down(&f);
    PASS();
}

#define SUB_PORT 18141
#define SUB_BODY "vless://" U "@a.example:443?security=none#A\nvless://" U "@b.example:443?security=none#B\n"
#define SUB_TUN                                                                               \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n      - id: 0000000a\n"           \
    "        subscription: { name: P, url: \"http://127.0.0.1:18141/sub?k=1\", interval: 0s }\n"

typedef struct {
    firc_loop_t *loop;
    firc_httpd_t *srv;
    pthread_t thread;
    int delay_ms;
} sub_srv_t;

static void h_slow_sub(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    int ms = ((sub_srv_t *)ud)->delay_ms;
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)SUB_BODY, strlen(SUB_BODY));
}

static pthread_mutex_t g_body_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_x_body[512];
static char g_y_body[512];

static void h_body(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    char body[512];
    pthread_mutex_lock(&g_body_mu);
    snprintf(body, sizeof body, "%s", (const char *)ud);
    pthread_mutex_unlock(&g_body_mu);
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)body, strlen(body));
}

static void set_x_body(const char *body)
{
    pthread_mutex_lock(&g_body_mu);
    snprintf(g_x_body, sizeof g_x_body, "%s", body);
    pthread_mutex_unlock(&g_body_mu);
}

static void *sub_srv_thread(void *ud)
{
    firc_loop_run(((sub_srv_t *)ud)->loop);
    return NULL;
}

static bool sub_srv_start(sub_srv_t *s, int delay_ms)
{
    memset(s, 0, sizeof *s);
    s->delay_ms = delay_ms;
    if (firc_loop_create(&s->loop) != FIRC_OK || firc_httpd_create(s->loop, &s->srv) != FIRC_OK) {
        return false;
    }
    firc_httpd_route(s->srv, "GET", "/sub", h_slow_sub, s);
    firc_httpd_route(s->srv, "GET", "/x", h_body, g_x_body);
    firc_httpd_route(s->srv, "GET", "/y", h_body, g_y_body);
    if (firc_httpd_listen_tcp(s->srv, "127.0.0.1", SUB_PORT) != FIRC_OK) {
        return false;
    }
    return pthread_create(&s->thread, NULL, sub_srv_thread, s) == 0;
}

static void sub_srv_stop(sub_srv_t *s)
{
    firc_loop_stop(s->loop);
    pthread_join(s->thread, NULL);
    firc_httpd_destroy(s->srv);
    firc_loop_destroy(s->loop);
}

static int journal_count(const char *source, const char *text)
{
    firc_event_t ev[64];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 64, &next, &dropped);
    int c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && strcmp(ev[i].u.log.source, source) == 0 &&
            strcmp(ev[i].u.log.text, text) == 0) {
            c++;
        }
    }
    return c;
}

static int journal_from(const char *source, const char *text)
{
    static firc_event_t ev[64];
    uint64_t since = 0, dropped = 0;
    int c = 0;
    for (;;) {
        uint64_t next = since;
        size_t n = firc_event_read(since, ev, 64, &next, &dropped);
        for (size_t i = 0; i < n; i++) {
            if (ev[i].kind == FIRC_EVENT_LOG && (source == NULL || strcmp(ev[i].u.log.source, source) == 0) &&
                strstr(ev[i].u.log.text, text) != NULL) {
                c++;
            }
        }
        if (n == 0 || next == since) {
            return c;
        }
        since = next;
    }
}

static int journal_all(const char *text)
{
    return journal_from(NULL, text);
}

/* catches: a body landing after a save built from the config it was fetched for, or a tunnel started with no nodes */
TEST a_save_during_a_refresh_takes_the_new_config(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 500));
    firc_event_reset_for_test();
    char cache[96];
    snprintf(cache, sizeof cache, "%s/cache", f.dir);
    g_subs = firc_tunsubs_new(f.loop, cache, firc_tunrun_bodies_changed, f.run);
    ASSERT(g_subs != NULL);
    firc_tunrun_set_subs(f.run, g_subs);
    char in[256];
    snprintf(in, sizeof in, "%s/stdin", f.dir);
    setenv("FAKE_STDIN_OUT", in, 1);
    apply_yaml(&f, SUB_TUN "    exclude: [\"0000000a:B\"]\n");
    ASSERT_EQ(0, run_until_starts(&f, "tunvless0", 1, 150));
    apply_yaml(&f, SUB_TUN "    exclude: [\"0000000a:A\"]\n");
    ASSERT_EQ(1, journal_count("tunvless0", "no nodes to use yet"));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 3000));
    char buf[1024];
    bool done = run_until_file(&f, in, buf, sizeof buf, 2000);
    int starts = run_until_starts(&f, "tunvless0", 2, 700);
    unsetenv("FAKE_STDIN_OUT");
    unlink(in);
    sub_srv_stop(&srv);
    ASSERT(done);
    ASSERT_STR_EQ("vless://" U "@b.example:443?type=tcp&security=none#B\n\n", buf);
    ASSERT_EQ(1, starts);
    fx_down(&f);
    PASS();
}

#define XY_TUN(id, n, path, extra)                                                                   \
    "  - id: " id "\n    device: tunvless" n "\n    sources:\n      - id: 0000000" n "\n"                \
    "        subscription: { name: P, url: \"http://127.0.0.1:18141/" path "?k=1\", interval: 0s }\n" extra

static void subs_up(fx_t *f)
{
    char cache[96];
    snprintf(cache, sizeof cache, "%s/cache", f->dir);
    g_subs = firc_tunsubs_new(f->loop, cache, firc_tunrun_bodies_changed, f->run);
    firc_tunrun_set_subs(f->run, g_subs);
}

/* catches: a body change restarting a tunnel, or updating one whose sent list stays the same */
TEST a_body_change_updates_only_the_tunnel_using_it(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    static sub_srv_t srv;
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@b.example:443?security=none#B\n");
    pthread_mutex_lock(&g_body_mu);
    snprintf(g_y_body, sizeof g_y_body, "%s", "vless://" U "@y.example:443?security=none#Y\n");
    pthread_mutex_unlock(&g_body_mu);
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    ASSERT(g_subs != NULL);
    apply_yaml(&f, "tunnels:\n" XY_TUN("a", "0", "x", "") XY_TUN("b", "1", "y", "")
                       XY_TUN("c", "2", "x", "    filter: \"^(A|B)$\"\n"));
    int s0 = run_until_starts(&f, "tunvless0", 1, 3000);
    int s1 = run_until_starts(&f, "tunvless1", 1, 3000);
    int s2 = run_until_starts(&f, "tunvless2", 2, 600);
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@b.example:443?security=none#B\n"
               "vless://" U "@c.example:443?security=none#C\n");
    uint64_t before = firc_tunrun_start_seq(f.run);
    firc_err_t rc = firc_tunsubs_refresh(g_subs, "a");
    int r0 = run_until_starts(&f, "tunvless0", 2, 1500);
    int r2 = run_until_starts(&f, "tunvless2", 2, 300);
    int r1 = starts_of(&f, "tunvless1");
    sub_srv_stop(&srv);
    ASSERT_EQ(1, s0);
    ASSERT_EQ(1, s1);
    ASSERT_EQ(1, s2);
    ASSERT_EQ(FIRC_OK, rc);
    ASSERT_EQ(1, r0);
    ASSERT_EQ(1, r2);
    ASSERT_EQ(1, r1);
    ASSERT(firc_tunrun_updated(f.run, "a") > before);
    ASSERT(firc_tunrun_updated(f.run, "b") <= before);
    ASSERT(firc_tunrun_updated(f.run, "c") <= before);
    fx_down(&f);
    PASS();
}

/* catches: an apply that leaves the cache file of a subscription no tunnel names any more */
TEST an_apply_sweeps_unused_cache_files(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    subs_up(&f);
    ASSERT(g_subs != NULL);
    char stale[128];
    snprintf(stale, sizeof stale, "%s/cache/0123456789abcdef", f.dir);
    FILE *fp = fopen(stale, "we");
    ASSERT(fp != NULL);
    fputs("x\n", fp);
    fclose(fp);
    apply_yaml(&f, TWO_LINKS);
    ASSERT_EQ(-1, access(stale, F_OK));
    fx_down(&f);
    PASS();
}

#define WAIT_TUN                                                                                 \
    "  - id: w\n    device: tunvless3\n    sources:\n      - id: 0000000c\n"                      \
    "        subscription: { name: P, url: \"http://127.0.0.1:1/none\", interval: 0s }\n"

/* catches: a waiting, disabled or uplink-less tunnel missing from the states, or the states out of config order */
TEST every_configured_tunnel_has_a_state(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fake_rtnl_fail_next_of(f.kernel, RTM_NEWRULE, EPERM);
    apply_yaml(&f, "tunnels:\n  - id: u\n    device: tunvless2\n    uplink: \"iface:lo\"\n    sources:\n"
                   "      - link: \"vless://" U "@a.example:443?security=none#A\"\n"
                   "  - id: off\n    device: tunvless1\n    enable: false\n"
                   "  - id: a\n    device: tunvless0\n    sources:\n"
                   "      - link: \"vless://" U "@a.example:443?security=none#A\"\n" WAIT_TUN);
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    firc_tun_state_t st[8];
    size_t n = firc_tunrun_states(f.run, st, 8);
    ASSERT_EQ_FMT((size_t)4, n, "%zu");
    ASSERT_STR_EQ("u", st[0].id);
    ASSERT_STR_EQ("tunvless2", st[0].device);
    ASSERT_EQ(FIRC_TUN_ST_UPLINK_DOWN, st[0].status);
    ASSERT_FALSE(st[0].uplink_ok);
    ASSERT_STR_EQ("off", st[1].id);
    ASSERT_EQ(FIRC_TUN_ST_OFF, st[1].status);
    ASSERT_STR_EQ("a", st[2].id);
    ASSERT(st[2].status == FIRC_TUN_ST_STARTING || st[2].status == FIRC_TUN_ST_UP);
    ASSERT_STR_EQ("w", st[3].id);
    ASSERT_STR_EQ("tunvless3", st[3].device);
    ASSERT_EQ(FIRC_TUN_ST_WAITING, st[3].status);
    ASSERT(st[3].since_ms > 0 && st[3].since_ms <= now_ms());
    fx_down(&f);
    PASS();
}

/* catches: a restart ignored for an unchanged tunnel, or accepted for an unknown or disabled one */
TEST a_restart_starts_an_unchanged_child_again(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    apply_yaml(&f, TWO_LINKS "  - id: off\n    device: tunvless1\n    enable: false\n");
    ASSERT_EQ(1, wait_starts(&f, "tunvless0", 1, 2000));
    pid_t pid = last_pid(&f, "tunvless0");
    ASSERT_EQ(FIRC_ERR_NOENT, firc_tunrun_restart(f.run, "zz"));
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunrun_restart(f.run, "off"));
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT(last_pid(&f, "tunvless0") != pid);
    ASSERT_EQ(0, starts_of(&f, "tunvless1"));
    fx_down(&f);
    PASS();
}

/* catches: a tunnel left running counted as restarted, or a started one missed */
TEST the_start_counter_names_what_an_apply_started(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_AUTO, NULL, false}, {"b", 1, FIRC_UPLINK_AUTO, NULL, false}};
    apply(&f, s, 2);
    ASSERT_EQ(1, wait_starts(&f, "tunvless1", 1, 2000));
    uint64_t before = firc_tunrun_start_seq(f.run);
    ASSERT(firc_tunrun_started(f.run, "a") > 0 && firc_tunrun_started(f.run, "a") <= before);
    const spec_t s2[] = {{"a", 0, FIRC_UPLINK_AUTO, NULL, false}, {"b", 2, FIRC_UPLINK_AUTO, NULL, false},
                         {"c", 3, FIRC_UPLINK_AUTO, NULL, true}};
    apply(&f, s2, 3);
    ASSERT(firc_tunrun_started(f.run, "a") <= before);
    ASSERT(firc_tunrun_started(f.run, "b") > before);
    ASSERT_EQ(0, firc_tunrun_started(f.run, "c"));
    ASSERT_EQ(0, firc_tunrun_started(f.run, "zz"));
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT(firc_tunrun_started(f.run, "a") > firc_tunrun_started(f.run, "b"));
    fx_down(&f);
    PASS();
}

static void run_ms(fx_t *f, int ms)
{
    int64_t end = now_ms() + ms;
    wait_t w = {f, "never", 1, end};
    int timer = 0;
    firc_loop_add_timer(f->loop, 20, 20, poll_cb, &w, &timer);
    firc_loop_run(f->loop);
    firc_loop_del_timer(f->loop, timer);
}

#define AB_LINKS                                                                         \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"                         \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#A\"\n" \
    "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#B\"\n"

/* catches: a node_down not remembered per tunnel, remembered across a restart of the child, or journalled as fircd's */
TEST node_down_lasts_until_the_child_restarts(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    firc_event_reset_for_test();
    setenv("FAKE_MODE", "down", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    ASSERT_EQ(1, journal_count("tunvless0", "active A"));
    ASSERT_EQ(1, journal_count("tunvless0", "B does not answer (x)"));
    int64_t since = 0;
    ASSERT(firc_tunrun_node_down(f.run, "a", "0000000b:B", &since));
    ASSERT(since > 0 && since <= now_ms());
    ASSERT_FALSE(firc_tunrun_node_down(f.run, "a", "0000000a:A", &since));
    ASSERT_FALSE(firc_tunrun_node_down(f.run, "zz", "0000000b:B", &since));
    ASSERT(firc_tunrun_node_active(f.run, "a", "0000000a:A"));
    setenv("FAKE_MODE", "ok", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    run_ms(&f, 300);
    ASSERT_FALSE(firc_tunrun_node_down(f.run, "a", "0000000b:B", &since));
    fx_down(&f);
    PASS();
}

#define SAME_NAME                                                                        \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"                         \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#n\"\n" \
    "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#n\"\n"

/* catches: two nodes with one name sharing a state although tunvless numbered them apart */
TEST node_states_follow_the_index_not_the_name(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"active\",\"nodes\":[\"n\"],\"index\":[0]}\n"
           "{\"type\":\"node_down\",\"node\":\"n\",\"index\":1,\"why\":\"t\"}",
           1);
    apply_yaml(&f, SAME_NAME);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    int64_t since = 0;
    ASSERT(firc_tunrun_node_active(f.run, "a", "0000000a:n"));
    ASSERT_FALSE(firc_tunrun_node_active(f.run, "a", "0000000b:n"));
    ASSERT(firc_tunrun_node_down(f.run, "a", "0000000b:n", &since));
    ASSERT_FALSE(firc_tunrun_node_down(f.run, "a", "0000000a:n", &since));
    fx_down(&f);
    PASS();
}

/* catches: a node number that points at a node of another name (numbering out of step) trusted over the name */
TEST an_index_naming_another_node_falls_back_to_the_name(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"node_down\",\"node\":\"B\",\"index\":0,\"why\":\"t\"}", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    int64_t since = 0;
    ASSERT(firc_tunrun_node_down(f.run, "a", "0000000b:B", &since));
    ASSERT_FALSE(firc_tunrun_node_down(f.run, "a", "0000000a:A", &since));
    fx_down(&f);
    PASS();
}

/* catches: a node that left the list coming back still marked down from before */
TEST a_node_that_leaves_the_list_forgets_its_down(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "down", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    int64_t since = 0;
    ASSERT(firc_tunrun_node_down(f.run, "a", "0000000b:B", &since));
    apply_yaml(&f, AB_LINKS "    exclude: [\"0000000b:B\"]\n");
    run_ms(&f, 200);
    apply_yaml(&f, AB_LINKS);
    run_ms(&f, 200);
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    ASSERT_FALSE(firc_tunrun_node_down(f.run, "a", "0000000b:B", &since));
    fx_down(&f);
    PASS();
}

#define CHK_A_OK "{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":true,\"handshake_ms\":12,\"first_byte_ms\":34}"
#define CHK_B_OK "{\"type\":\"check\",\"node\":\"B\",\"index\":1,\"ok\":true,\"handshake_ms\":12,\"first_byte_ms\":34}"
#define CHK_B_FAIL \
    "{\"type\":\"check\",\"node\":\"B\",\"index\":1,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,\"why\":\"refused\","  \
    "\"code\":\"check_url\",\"arg\":\"403\"}"

TEST a_check_is_kept_per_node_key_with_its_verdict(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    firc_event_reset_for_test();
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}\n" CHK_A_OK "\n" CHK_B_FAIL, 1);
    int64_t before = now_ms();
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT(c.ok);
    ASSERT_EQ(12, c.hs_ms);
    ASSERT_EQ(34, c.ttfb_ms);
    ASSERT_STR_EQ("", c.why);
    ASSERT(c.at_ms >= before && c.at_ms <= now_ms());
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000b:B", &c));
    ASSERT_FALSE(c.ok);
    ASSERT_EQ(-1, c.hs_ms);
    ASSERT_EQ(-1, c.ttfb_ms);
    ASSERT_STR_EQ("refused", c.why);
    ASSERT_STR_EQ("check_url", c.code);
    ASSERT_STR_EQ("403", c.arg);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "zz", "0000000a:A", &c));
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000c:C", &c));
    ASSERT_EQ(0, journal_count("tunvless0", "refused"));
    fx_down(&f);
    PASS();
}

TEST a_later_check_replaces_the_earlier_one(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS",
           CHK_A_OK "\n{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":false,\"handshake_ms\":-1,"
                    "\"first_byte_ms\":-1,\"why\":\"timed out\"}",
           1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT_FALSE(c.ok);
    ASSERT_EQ(-1, c.hs_ms);
    ASSERT_STR_EQ("timed out", c.why);
    fx_down(&f);
    PASS();
}

TEST a_passing_check_after_a_failed_one_keeps_no_code(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":false,\"why\":\"x\",\"code\":\"dns\","
           "\"arg\":\"q\"}\n{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":true,\"handshake_ms\":3,"
           "\"code\":\"tls\",\"arg\":\"z\"}",
           1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT(c.ok);
    ASSERT_STR_EQ("", c.code);
    ASSERT_STR_EQ("", c.arg);
    fx_down(&f);
    PASS();
}

TEST a_check_follows_the_index_then_the_name(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"check\",\"node\":\"n\",\"index\":1,\"ok\":true,\"handshake_ms\":5}", 1);
    apply_yaml(&f, SAME_NAME);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000b:n", &c));
    ASSERT_EQ(5, c.hs_ms);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000a:n", &c));
    fx_down(&f);
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"check\",\"node\":\"B\",\"index\":0,\"ok\":true,\"handshake_ms\":6}\n"
           "{\"type\":\"check\",\"node\":\"q\",\"index\":9,\"ok\":true,\"handshake_ms\":7}",
           1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000b:B", &c));
    ASSERT_EQ(6, c.hs_ms);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    fx_down(&f);
    PASS();
}

TEST a_check_by_name_is_kept_only_when_one_row_has_that_name(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"check\",\"node\":\"n\",\"ok\":true,\"handshake_ms\":8}", 1);
    apply_yaml(&f, SAME_NAME);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000a:n", &c));
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000b:n", &c));
    fx_down(&f);
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"check\",\"node\":\"B\",\"ok\":true,\"handshake_ms\":9}", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000b:B", &c));
    ASSERT_EQ(9, c.hs_ms);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    fx_down(&f);
    PASS();
}

#define HK_LINKS                                                                            \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"                            \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#HK-2\"\n" \
    "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#HK\"\n"

TEST a_check_index_needs_the_whole_name(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"check\",\"node\":\"HK\",\"index\":0,\"ok\":true,\"handshake_ms\":4}", 1);
    apply_yaml(&f, HK_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000a:HK-2", &c));
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000b:HK", &c));
    ASSERT_EQ(4, c.hs_ms);
    fx_down(&f);
    PASS();
}

static void long_check_case(fx_t *f, size_t event_len, int hs)
{
    char name[101];
    memset(name, 'x', 100);
    name[100] = 0;
    char yaml[1024];
    snprintf(yaml, sizeof yaml,
             "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
             "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#%s\"\n"
             "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#B\"\n",
             name);
    char ev[512];
    snprintf(ev, sizeof ev, "{\"type\":\"check\",\"node\":\"%.*s\",\"index\":0,\"ok\":true,\"handshake_ms\":%d}",
             (int)event_len, name, hs);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", ev, 1);
    apply_yaml(f, yaml);
}

TEST a_check_name_cut_at_the_control_limit_still_matches_its_index(void)
{
    static fx_t f;
    char key[128];
    memset(key, 'x', sizeof key);
    memcpy(key, "0000000a:", 9);
    key[109] = 0;
    firc_tun_check_t c;
    ASSERT(fx_up(&f, 0));
    long_check_case(&f, 97, 6);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    ASSERT(firc_tunrun_node_check(f.run, "a", key, &c));
    ASSERT_EQ(6, c.hs_ms);
    fx_down(&f);
    ASSERT(fx_up(&f, 0));
    long_check_case(&f, 96, 7);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", key, &c));
    fx_down(&f);
    PASS();
}

#define BW_A "{\"type\":\"bw_node\",\"index\":0,\"node\":\"A\",\"mbps\":12.5,\"bytes\":1,\"admitted\":true,\"why\":\"\",\"age\":0}"
#define BW_B "{\"type\":\"bw_node\",\"index\":1,\"node\":\"B\",\"mbps\":87.5,\"bytes\":1,\"admitted\":true,\"why\":\"\",\"age\":864000}"

TEST a_node_row_keeps_its_speed_beside_its_check(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", BW_B "\n" CHK_A_OK, 1);
    int64_t before = now_ms();
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_speed_t s;
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000b:B", &s));
    ASSERT_EQ(875, (int)(s.mbps * 10));
    ASSERT(s.admitted);
    ASSERT(s.at_ms >= before - 864000000 && s.at_ms <= now_ms() - 864000000);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000b:B", &c));
    ASSERT_FALSE(firc_tunrun_node_speed(f.run, "a", "0000000a:A", &s));
    ASSERT_FALSE(firc_tunrun_node_speed(f.run, "zz", "0000000b:B", &s));
    fx_down(&f);
    PASS();
}

TEST a_speed_of_a_node_gone_from_the_table_is_pruned(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", BW_B, 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_speed_t s;
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000b:B", &s));
    apply_yaml(&f, AB_LINKS "    exclude: [\"0000000b:B\"]\n");
    run_ms(&f, 200);
    ASSERT_FALSE(firc_tunrun_node_speed(f.run, "a", "0000000b:B", &s));
    fx_down(&f);
    PASS();
}

#define AB_LINKS_B_MOVED                                                                    \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"                            \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#A\"\n" \
    "      - id: 0000000b\n        link: \"vless://" U "@z.example:443?security=none#B\"\n"

TEST a_check_and_a_speed_are_forgotten_when_the_server_behind_their_key_changes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", BW_A "\n" BW_B "\n" CHK_A_OK "\n" CHK_B_FAIL, 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_speed_t s;
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000b:B", &c));
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000a:A", &s));
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000b:B", &s));
    apply_yaml(&f, AB_LINKS_B_MOVED);
    run_ms(&f, 300);
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    ASSERT_FALSE(firc_tunrun_node_speed(f.run, "a", "0000000b:B", &s));
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000b:B", &c));
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000a:A", &s));
    ASSERT_EQ(125, (int)(s.mbps * 10));
    fx_down(&f);
    PASS();
}

TEST a_failed_measurement_keeps_its_reason_until_the_next_one(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"bw_node\",\"index\":0,\"node\":\"A\",\"mbps\":0,\"bytes\":0,\"admitted\":false,"
           "\"why\":\"HTTP status 404\",\"code\":\"bw_status\",\"arg\":\"404\",\"age\":0}\n"
           "{\"type\":\"bw_node\",\"index\":1,\"node\":\"B\",\"mbps\":0,\"bytes\":0,\"admitted\":false,"
           "\"why\":\"HTTP status 503\",\"code\":\"bw_status\",\"arg\":\"503\",\"age\":0}\n" BW_B,
           1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_speed_t s;
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000a:A", &s));
    ASSERT_STR_EQ("HTTP status 404", s.why);
    ASSERT_STR_EQ("bw_status", s.code);
    ASSERT_STR_EQ("404", s.arg);
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000b:B", &s));
    ASSERT_STR_EQ("", s.why);
    ASSERT_STR_EQ("", s.code);
    ASSERT_STR_EQ("", s.arg);
    fx_down(&f);
    PASS();
}

TEST a_long_reason_of_a_measurement_is_cut_between_letters(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    char ev[512];
    char why[160] = "x";
    for (int i = 0; i < 70; i++) {
        strcat(why, "\xd1\x8f");
    }
    snprintf(ev, sizeof ev,
             "{\"type\":\"bw_node\",\"index\":0,\"node\":\"A\",\"mbps\":0,\"bytes\":0,\"admitted\":false,"
             "\"why\":\"%s\",\"age\":0}",
             why);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", ev, 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_speed_t s;
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000a:A", &s));
    why[127] = 0;
    ASSERT_EQ((size_t)127, sizeof s.why - 1);
    ASSERT_STR_EQ(why, s.why);
    fx_down(&f);
    PASS();
}

TEST a_new_child_starts_without_the_speeds_and_the_spending_of_the_last(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"bw\",\"running\":true,\"mode\":\"full\",\"spent\":5}\n" BW_B "\n" CHK_A_OK, 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_speed_t s;
    firc_tun_check_t c;
    firc_tun_bw_state_t b;
    ASSERT(firc_tunrun_node_speed(f.run, "a", "0000000b:B", &s));
    ASSERT(firc_tunrun_bandwidth(f.run, "a", 0, &b));
    setenv("FAKE_MODE", "ok", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    run_ms(&f, 300);
    ASSERT_FALSE(firc_tunrun_node_speed(f.run, "a", "0000000b:B", &s));
    ASSERT_FALSE(firc_tunrun_bandwidth(f.run, "a", 0, &b));
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    fx_down(&f);
    PASS();
}

TEST the_spending_of_an_idle_check_ends_with_its_utc_day(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"bw\",\"running\":false,\"mode\":\"\",\"spent\":39845888}", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_bw_state_t b;
    ASSERT(firc_tunrun_bandwidth(f.run, "a", 0, &b));
    ASSERT_EQ((uint64_t)39845888, b.spent);
    ASSERT_FALSE(b.running);
    int64_t next = (b.day + 1) * 86400;
    ASSERT(firc_tunrun_bandwidth(f.run, "a", next - 1, &b));
    ASSERT_EQ((uint64_t)39845888, b.spent);
    ASSERT(firc_tunrun_bandwidth(f.run, "a", next, &b));
    ASSERT_EQ((uint64_t)0, b.spent);
    fx_down(&f);
    PASS();
}

TEST a_check_from_a_terminating_child_is_dropped_and_off_stays_cleared(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "runs", 1);
    setenv("FAKE_STUBBORN_DEV", "tunvless0", 1);
    setenv("FAKE_RUN_1",
           "{\"type\":\"ready\",\"dev\":\"tunvless0\"}\n{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}\n"
           "{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":true,\"handshake_ms\":11}\nsleep 1\n"
           "{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":true,\"handshake_ms\":99}",
           1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT_EQ(11, c.hs_ms);
    apply_yaml(&f, AB_LINKS "    enable: false\n");
    run_ms(&f, 1500);
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT_EQ(11, c.hs_ms);
    run_ms(&f, 5000);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    fx_down(&f);
    PASS();
}

TEST a_check_before_ready_is_kept(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "early", 1);
    setenv("FAKE_EVENTS", CHK_B_FAIL, 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000b:B", &c));
    ASSERT_STR_EQ("refused", c.why);
    fx_down(&f);
    PASS();
}

TEST a_check_outlives_a_restart_and_ends_with_the_tunnel_or_the_row(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", CHK_A_OK "\n" CHK_B_FAIL, 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    setenv("FAKE_MODE", "ok", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT_EQ(34, c.ttfb_ms);
    apply_yaml(&f, AB_LINKS "    exclude: [\"0000000b:B\"]\n");
    run_ms(&f, 200);
    apply_yaml(&f, AB_LINKS);
    run_ms(&f, 200);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000b:B", &c));
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    apply_yaml(&f, AB_LINKS "    enable: false\n");
    run_ms(&f, 300);
    ASSERT_FALSE(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    fx_down(&f);
    PASS();
}

TEST a_check_reason_is_cut_whole_characters_within_96_bytes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    char ev[512];
    char why[128] = "";
    for (int i = 0; i < 50; i++) {
        strcat(why, "\xd1\x8f");
    }
    snprintf(ev, sizeof ev, "{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":false,\"why\":\"%s\"}", why);
    setenv("FAKE_EVENTS", ev, 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 300);
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_check(f.run, "a", "0000000a:A", &c));
    ASSERT_EQ_FMT((size_t)94, strlen(c.why), "%zu");
    ASSERT_EQ(0, memcmp(c.why, why, 94));
    fx_down(&f);
    PASS();
}

/* catches: node rows kept with their links, or not kept for the API at all */
TEST the_built_rows_are_kept_without_links(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    apply_yaml(&f, TWO_LINKS "    exclude: [\"0000000b:b\"]\n");
    const firc_tun_nodes_t *rows = firc_tunrun_nodes(f.run, "a");
    ASSERT(rows != NULL);
    ASSERT_EQ_FMT((size_t)2, rows->n, "%zu");
    ASSERT_STR_EQ("0000000a:a", rows->v[0].key);
    ASSERT_FALSE(rows->v[0].excluded);
    ASSERT_STR_EQ("0000000b:b", rows->v[1].key);
    ASSERT(rows->v[1].excluded);
    ASSERT_EQ(NULL, rows->v[0].link);
    ASSERT_EQ(NULL, rows->v[1].link);
    ASSERT_EQ(NULL, firc_tunrun_nodes(f.run, "zz"));
    fx_down(&f);
    PASS();
}

/* catches: a mark reported held with no child running on it, or an auto tunnel given a mark */
TEST mark_of_reports_the_uplink_mark_and_whether_a_child_holds_it(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_IFACE, "lo", false}, {"b", 1, FIRC_UPLINK_AUTO, NULL, false}};
    uint32_t mark = 1;
    bool held = true;
    ASSERT_FALSE(firc_tunrun_mark_of(f.run, "a", &mark, &held));
    apply(&f, s, 2);
    ASSERT(firc_tunrun_mark_of(f.run, "a", &mark, &held));
    ASSERT_EQ_FMT(last_rule_mark(&f), mark, "%u");
    ASSERT(mark != 0);
    ASSERT(held);
    ASSERT(firc_tunrun_mark_of(f.run, "b", &mark, &held));
    ASSERT_EQ_FMT(0u, mark, "%u");
    ASSERT_FALSE(held);
    fx_down(&f);
    PASS();
}

typedef struct {
    fx_t *f;
    const char *id;
    firc_tun_status_t want;
    int64_t deadline;
} status_wait_t;

static firc_tun_status_t status_of(fx_t *f, const char *id)
{
    firc_tun_state_t st[8];
    size_t n = firc_tunrun_states(f->run, st, 8);
    for (size_t i = 0; i < n && i < 8; i++) {
        if (strcmp(st[i].id, id) == 0) {
            return st[i].status;
        }
    }
    return FIRC_TUN_ST_OFF;
}

static void status_cb(firc_loop_t *loop, void *ud)
{
    status_wait_t *w = ud;
    if (status_of(w->f, w->id) == w->want || now_ms() >= w->deadline) {
        firc_loop_stop(loop);
    }
}

static firc_tun_status_t run_until_status(fx_t *f, const char *id, firc_tun_status_t want, int ms)
{
    status_wait_t w = {f, id, want, now_ms() + ms};
    int timer = 0;
    firc_loop_add_timer(f->loop, 20, 20, status_cb, &w, &timer);
    firc_loop_run(f->loop);
    firc_loop_del_timer(f->loop, timer);
    return status_of(f, id);
}

/* catches: a tunnel with no node, a child in backoff or still starting, an off or waiting tunnel read as carrying,
   an up one read as down, or a device no tunnel names read as down */
TEST device_down_is_every_status_but_up(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "noread", 1);
    apply_yaml(&f, AB_LINKS "  - id: off\n    device: tunvless1\n    enable: false\n" WAIT_TUN);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    ASSERT_EQ(FIRC_TUN_ST_STARTING, status_of(&f, "a"));
    ASSERTm("starting carries nothing yet", firc_tunrun_device_down(f.run, "tunvless0"));
    ASSERTm("off", firc_tunrun_device_down(f.run, "tunvless1"));
    ASSERTm("waiting", firc_tunrun_device_down(f.run, "tunvless3"));
    ASSERT_FALSEm("no tunnel names it", firc_tunrun_device_down(f.run, "tunvless7"));
    ASSERT_FALSEm("not a tunnel", firc_tunrun_device_down(f.run, "lo"));
    ASSERT_FALSEm("no device", firc_tunrun_device_down(f.run, NULL));

    setenv("FAKE_MODE", "ok", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    ASSERT_FALSEm("up carries", firc_tunrun_device_down(f.run, "tunvless0"));

    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":5}", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    ASSERTm("no node", firc_tunrun_device_down(f.run, "tunvless0"));

    setenv("FAKE_MODE", "crash", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, run_until_status(&f, "a", FIRC_TUN_ST_BACKOFF, 3000));
    ASSERTm("backoff", firc_tunrun_device_down(f.run, "tunvless0"));
    fx_down(&f);
    PASS();
}

TEST device_starting_is_a_start_or_a_wait_with_its_since(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "noread", 1);
    apply_yaml(&f, AB_LINKS "  - id: off\n    device: tunvless1\n    enable: false\n" WAIT_TUN);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    ASSERT_EQ(FIRC_TUN_ST_STARTING, status_of(&f, "a"));
    firc_tun_state_t st[FIRC_TUN_MAX];
    size_t n = firc_tunrun_states(f.run, st, FIRC_TUN_MAX);
    int64_t want_a = 0, want_wait = 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(st[i].device, "tunvless0") == 0) { want_a = st[i].since_ms; }
        if (strcmp(st[i].device, "tunvless3") == 0) { want_wait = st[i].since_ms; }
    }
    int64_t since = -1;
    ASSERT(firc_tunrun_device_starting(f.run, "tunvless0", &since));
    ASSERT(want_a != 0 && want_a == since);
    since = -1;
    ASSERTm("waiting for its first nodes", firc_tunrun_device_starting(f.run, "tunvless3", &since));
    ASSERT(want_wait != 0 && want_wait == since);
    ASSERT_FALSEm("off", firc_tunrun_device_starting(f.run, "tunvless1", &since));
    ASSERT_FALSEm("no tunnel names it", firc_tunrun_device_starting(f.run, "tunvless7", &since));
    ASSERT_FALSEm("no device", firc_tunrun_device_starting(f.run, NULL, &since));

    setenv("FAKE_MODE", "ok", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    ASSERT_FALSEm("up", firc_tunrun_device_starting(f.run, "tunvless0", &since));

    setenv("FAKE_MODE", "crash", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, run_until_status(&f, "a", FIRC_TUN_ST_BACKOFF, 3000));
    ASSERT_FALSEm("backoff", firc_tunrun_device_starting(f.run, "tunvless0", &since));
    fx_down(&f);
    PASS();
}

static int64_t g_watch_now;
static int64_t watch_now(void) { return g_watch_now; }

static int journal_level_count(firc_log_level_t level, const char *source, const char *text)
{
    firc_event_t ev[64];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 64, &next, &dropped);
    int c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == level && strcmp(ev[i].u.log.source, source) == 0 &&
            strcmp(ev[i].u.log.text, text) == 0) {
            c++;
        }
    }
    return c;
}

/* Catches: a tunnel with no working node never said at ERROR, said for an off tunnel, said under another source, or its recovery not said. */
TEST five_minutes_without_a_node_is_an_error_for_the_device(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    firc_event_reset_for_test();
    g_watch_now = 1000;
    (void)firc_tunrun_set_watch_for_test(f.run, watch_now, 20);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":5}", 1);
    apply_yaml(&f, AB_LINKS "  - id: off\n    device: tunvless1\n    enable: false\n");
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    run_ms(&f, 100);
    g_watch_now += FIRC_TUNWATCH_AFTER_MS;
    run_ms(&f, 100);
    ASSERT_EQ(1, journal_level_count(FIRC_LOG_ERROR, "tunvless0", "no node has worked for 5 min; groups on it fail closed"));
    ASSERT_EQ(0, journal_level_count(FIRC_LOG_ERROR, "tunvless1", "no node has worked for 5 min; groups on it fail closed"));
    setenv("FAKE_MODE", "ok", 1);
    unsetenv("FAKE_EVENTS");
    g_watch_now += 60 * 1000;
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 100);
    ASSERT_EQ(1, journal_level_count(FIRC_LOG_INFO, "tunvless0", "recovered: a node works again after 6 min without one"));
    fx_down(&f);
    PASS();
}

static int journal_prefix_count(firc_log_level_t level, const char *source, const char *prefix)
{
    firc_event_t ev[256];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 256, &next, &dropped);
    int c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == level && strcmp(ev[i].u.log.source, source) == 0 &&
            strncmp(ev[i].u.log.text, prefix, strlen(prefix)) == 0) {
            c++;
        }
    }
    return c;
}

/* Catches: a tunnel with no node answering warned at every retry, so one outage fills the warning ring, or the first answer after it not said. */
TEST twenty_no_node_retries_leave_one_warning(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    firc_event_reset_for_test();
    static char evs[2048];
    evs[0] = 0;
    for (int i = 0; i < 20; i++) { strcat(evs, i ? "\n{\"type\":\"no_node\",\"retry\":5}" : "{\"type\":\"no_node\",\"retry\":5}"); }
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", evs, 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    run_ms(&f, 300);
    int warned = journal_level_count(FIRC_LOG_WARN, "tunvless0", "no node answers, retry in 5 s");
    int quiet = journal_level_count(FIRC_LOG_DEBUG, "tunvless0", "no node answers, retry in 5 s");
    setenv("FAKE_MODE", "ok", 1);
    unsetenv("FAKE_EVENTS");
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 100);
    fx_down(&f);
    ASSERT_EQ(1, warned);
    ASSERT_EQ(19, quiet);
    ASSERT_EQ(1, journal_prefix_count(FIRC_LOG_INFO, "tunvless0", "nodes: recovered after 20 failures over "));
    PASS();
}

/* Catches: the watch run only from its timer, so a tunnel's alarm and recovery wait up to a period instead of following the child's events. */
TEST the_watch_follows_the_childs_events(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    firc_event_reset_for_test();
    g_watch_now = 1000;
    (void)firc_tunrun_set_watch_for_test(f.run, watch_now, 3600000);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":5}", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    g_watch_now += FIRC_TUNWATCH_AFTER_MS;
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    run_ms(&f, 100);
    ASSERT_EQ(1, journal_level_count(FIRC_LOG_ERROR, "tunvless0", "no node has worked for 5 min; groups on it fail closed"));
    setenv("FAKE_MODE", "ok", 1);
    unsetenv("FAKE_EVENTS");
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 100);
    ASSERT_EQ(1, journal_level_count(FIRC_LOG_INFO, "tunvless0", "recovered: a node works again after 5 min without one"));
    fx_down(&f);
    PASS();
}

/* Catches: the watch timer left on the loop after a stop, to run on a freed tunrun. */
TEST a_stop_takes_the_watch_timer_off_the_loop(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    int id = firc_tunrun_set_watch_for_test(f.run, watch_now, 20);
    ASSERT(id > 0);
    firc_tunrun_stop(f.run, 0);
    ASSERT_EQ(FIRC_ERR_NOENT, firc_loop_del_timer(f.loop, id));
    fx_down(&f);
    PASS();
}

TEST a_removed_tunnel_is_not_down_while_its_child_ends(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "noread", 1);
    setenv("FAKE_STUBBORN_DEV", "tunvless0", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    pid_t pid = last_pid(&f, "tunvless0");
    ASSERTm("fixture: starting reads down", firc_tunrun_device_down(f.run, "tunvless0"));
    apply(&f, NULL, 0);
    run_ms(&f, 200);
    ASSERT_EQm("fixture: the child is still in its grace", 0, signal_child(pid, 0));
    ASSERT_FALSE(firc_tunrun_device_down(f.run, "tunvless0"));
    fx_down(&f);
    PASS();
}

typedef struct {
    uint16_t ports[FIRC_KTCP_DEVICES];
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP];
    bool desync[FIRC_KTCP_DEVICES];
    bool v6[FIRC_KTCP_DEVICES];
    int n_ports;
    const firc_ktcp_image_t *cur;
    firc_ktcp_image_t im[3];
    firc_ktcp_image_t real;
    int closed[FIRC_KTCP_DEVICES];
    int ready[FIRC_KTCP_DEVICES];
    firc_pin_table_t pins[FIRC_KTCP_DEVICES];
} kx_t;

static kx_t g_kx;

static void kx_reset(void)
{
    for (int i = 0; i < 3; i++) {
        firc_ktcp_image_free(&g_kx.im[i]);
    }
    firc_ktcp_image_free(&g_kx.real);
    memset(&g_kx, 0, sizeof g_kx);
}

static void kx_ports(const uint16_t ports[FIRC_KTCP_DEVICES], const char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP],
                     const bool desync[FIRC_KTCP_DEVICES], const bool v6[FIRC_KTCP_DEVICES], void *ud)
{
    (void)ud;
    memcpy(g_kx.v6, v6, sizeof g_kx.v6);
    memcpy(g_kx.desync, desync, sizeof g_kx.desync);
    memcpy(g_kx.ports, ports, sizeof g_kx.ports);
    memcpy(g_kx.names, names, sizeof g_kx.names);
    g_kx.n_ports++;
}

static const firc_ktcp_image_t *kx_image(void *ud)
{
    (void)ud;
    return g_kx.cur != NULL ? g_kx.cur : &g_kx.im[0];
}

static bool kx_real_of(uint8_t dev, const firc_ip_t *fake, firc_ip_t *real, void *ud)
{
    (void)ud;
    for (size_t i = 0; i < g_kx.real.n; i++) {
        if (g_kx.real.v[i].dev == dev && g_kx.real.v[i].fake_len == fake->len &&
            memcmp(g_kx.real.v[i].fake, fake->b, fake->len) == 0) {
            memset(real, 0, sizeof(*real));
            memcpy(real->b, g_kx.real.v[i].real, 16);
            real->len = g_kx.real.v[i].real_len;
            return true;
        }
    }
    return false;
}

static void kx_closed(uint8_t dev, void *ud)
{
    (void)ud;
    if (dev < FIRC_KTCP_DEVICES) {
        g_kx.closed[dev]++;
    }
}

static void kx_ready(uint8_t dev, void *ud)
{
    (void)ud;
    if (dev < FIRC_KTCP_DEVICES) {
        g_kx.ready[dev]++;
    }
}

static const firc_pin_table_t *kx_pins(uint8_t dev, void *ud)
{
    (void)ud;
    return dev < FIRC_KTCP_DEVICES ? &g_kx.pins[dev] : NULL;
}

static void kx_attach(fx_t *f)
{
    firc_tunrun_ktcp_t k = {kx_ports, kx_image, kx_real_of, NULL, kx_closed, kx_ready, kx_pins};
    firc_tunrun_set_ktcp(f->run, &k);
}

static void pair(firc_ktcp_image_t *im, uint8_t dev, const char *fake, const char *real)
{
    firc_ip_t a = {{0}, 4}, b = {{0}, 4};
    inet_pton(AF_INET, fake, a.b);
    inet_pton(AF_INET, real, b.b);
    (void)firc_ktcp_image_add(im, dev, &a, &b);
    firc_ktcp_image_sort(im);
}

static void pair6(firc_ktcp_image_t *im, uint8_t dev, const char *fake, const char *real)
{
    firc_ip_t a = {{0}, strchr(fake, ':') != NULL ? 16 : 4}, b = {{0}, 16};
    inet_pton(a.len == 16 ? AF_INET6 : AF_INET, fake, a.b);
    inet_pton(AF_INET6, real, b.b);
    (void)firc_ktcp_image_add(im, dev, &a, &b);
    firc_ktcp_image_sort(im);
}

static void ktcp_env(fx_t *f)
{
    setenv("FAKE_MODE", "ktcp", 1);
    setenv("FAKE_STDIN_DIR", f->dir, 1);
}

#define KT_TUN(id, n, extra)                                                                 \
    "  - id: " id "\n    device: tunvless" n "\n" extra "    sources:\n"                       \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#A\"\n"
#define KT_ON "    advanced: { kernelTcp: true }\n"
#define KT_FIRST "vless://" U "@a.example:443?type=tcp&security=none#A\n\n"

typedef bool (*cond_fn)(fx_t *f, const void *arg);

typedef struct {
    fx_t *f;
    cond_fn fn;
    const void *arg;
    int64_t deadline;
    bool met;
} cond_wait_t;

static void cond_cb(firc_loop_t *loop, void *ud)
{
    cond_wait_t *w = ud;
    w->met = w->fn(w->f, w->arg);
    if (w->met || now_ms() >= w->deadline) {
        firc_loop_stop(loop);
    }
}

static bool run_until(fx_t *f, cond_fn fn, const void *arg, int ms)
{
    cond_wait_t w = {f, fn, arg, now_ms() + ms, false};
    int timer = 0;
    firc_loop_add_timer(f->loop, 20, 20, cond_cb, &w, &timer);
    firc_loop_run(f->loop);
    firc_loop_del_timer(f->loop, timer);
    return w.met;
}

static char g_in[16384];

static const char *stdin_of(fx_t *f, const char *dev)
{
    char path[128];
    snprintf(path, sizeof path, "%s/%s", f->dir, dev);
    slurp(path, g_in, sizeof g_in);
    return g_in;
}

typedef struct {
    const char *dev;
    const char *text;
} dev_text_t;

static bool ends_with(fx_t *f, const void *arg)
{
    const dev_text_t *d = arg;
    const char *in = stdin_of(f, d->dev);
    size_t a = strlen(in);
    size_t b = strlen(d->text);
    return a >= b && strcmp(in + a - b, d->text) == 0;
}

static bool run_until_tail(fx_t *f, const char *dev, const char *text, int ms)
{
    dev_text_t d = {dev, text};
    return run_until(f, ends_with, &d, ms);
}

static bool contains(fx_t *f, const void *arg)
{
    const dev_text_t *d = arg;
    return strstr(stdin_of(f, d->dev), d->text) != NULL;
}

static int occurrences(const char *hay, const char *needle)
{
    int n = 0;
    for (const char *p = strstr(hay, needle); p != NULL; p = strstr(p + 1, needle)) {
        n++;
    }
    return n;
}

static uint16_t tcp_port_of(fx_t *f, const char *id)
{
    firc_tun_state_t st[8];
    size_t n = firc_tunrun_states(f->run, st, 8);
    for (size_t i = 0; i < n && i < 8; i++) {
        if (strcmp(st[i].id, id) == 0) {
            return st[i].tcp_port;
        }
    }
    return 0xffff;
}

static bool port_is(fx_t *f, const void *arg)
{
    (void)f;
    const uint16_t *want = arg;
    return g_kx.ports[want[0]] == want[1];
}

static bool run_until_port(fx_t *f, uint16_t dev, uint16_t port, int ms)
{
    uint16_t want[2] = {dev, port};
    return run_until(f, port_is, want, ms);
}

#define DS_TUN(id, n, extra) "  - id: " id "\n    device: tunvless" n "\n    desync: true\n" extra

TEST is_desync_device_reads_the_configured_tunnels(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ASSERT_FALSE(firc_tunrun_is_desync_device(f.run, "tunvless1"));
    apply_yaml(&f, AB_LINKS "  - id: d\n    device: tunvless1\n    desync: true\n    enable: false\n");
    ASSERT(firc_tunrun_is_desync_device(f.run, "tunvless1"));
    ASSERT_FALSE(firc_tunrun_is_desync_device(f.run, "tunvless0"));
    ASSERT_FALSE(firc_tunrun_is_desync_device(f.run, "tunvless2"));
    ASSERT_FALSE(firc_tunrun_is_desync_device(f.run, NULL));
    ASSERT_FALSE(firc_tunrun_is_desync_device(NULL, "tunvless1"));
    fx_down(&f);
    PASS();
}

static bool one_own_is_told(fx_t *f, const void *arg)
{
    (void)arg;
    firc_tunrun_own_t own[FIRC_TUN_MAX];
    return firc_tunrun_desync_own(f->run, own) == 1 && own[0].n == 1;
}

TEST own_strategies_are_told_of_desync_tunnels_with_a_child_only(void)
{
    static fx_t f;
    firc_tunrun_own_t own[FIRC_TUN_MAX];
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":3,\"won\":1,\"names\":[\"youtube.com\"]}", 1);
    ASSERT_EQ_FMT((size_t)0, firc_tunrun_desync_own(f.run, own), "%zu");
    apply_yaml(&f, "tunnels:\n" DS_TUN("off", "1", "    enable: false\n") KT_TUN("a", "2", "") DS_TUN("d", "0", ""));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless2", 1, 3000));
    ASSERT(run_until(&f, one_own_is_told, NULL, 3000));
    ASSERT_EQ_FMT((size_t)1, firc_tunrun_desync_own(f.run, own), "%zu");
    ASSERT_STR_EQ("user:mine", own[0].v[0].id);
    ASSERT_EQ_FMT(3u, (unsigned)own[0].v[0].tried, "%u");
    unsetenv("FAKE_EVENTS");
    fx_down(&f);
    PASS();
}

TEST desync_spawns_without_sources(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "desync", 1);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 3000));
    run_ms(&f, 200);
    ASSERT_EQ(FIRC_TUN_ST_UP, status_of(&f, "d"));
    fx_down(&f);
    PASS();
}

TEST desync_kernel_tcp_off_publishes_port_and_flag(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "desync", 1);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "2", "    advanced: { kernelTcp: false }\n"));
    ASSERT(run_until_port(&f, 2, 3602, 3000));
    ASSERT_EQ(3602, tcp_port_of(&f, "d"));
    ASSERT(g_kx.desync[2]);
    fx_down(&f);
    PASS();
}

TEST a_nodes_tunnel_publishes_no_desync_flag(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "1", KT_ON));
    ASSERT(run_until_port(&f, 1, 3601, 3000));
    ASSERT_FALSE(g_kx.desync[1]);
    fx_down(&f);
    PASS();
}

TEST desync_flag_is_published_before_the_child_is_ready(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "desync", 1);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "2", ""));
    ASSERT(g_kx.desync[2]);
    ASSERT_EQ(0, g_kx.ports[2]);
    fx_down(&f);
    PASS();
}

TEST desync_ready_is_up_and_the_device_not_down(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "desync", 1);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "2", ""));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "d", FIRC_TUN_ST_UP, 3000));
    ASSERT(!firc_tunrun_device_down(f.run, "tunvless2"));
    fx_down(&f);
    PASS();
}

TEST desync_mapall_sent_at_ready(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    kx_attach(&f);
    pair(&g_kx.im[0], 0, "198.18.0.2", "192.0.2.2");
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n\n", 3000));
    ASSERT_STR_EQ("\npinall\n\nmapall\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n\n", stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

static firc_pin_row_t g_seven[1] = {{(char *)"cut7.test", "user:seven", ""}};

TEST desync_ready_sends_pinall_before_mapall(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    kx_attach(&f);
    g_kx.pins[0] = (firc_pin_table_t){g_seven, 1, 0};
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n198.18.0.1 192.0.2.1\n\n", 3000));
    ASSERT_STR_EQ("\npinall\ncut7.test tcp=user:seven\n\nmapall\n198.18.0.1 192.0.2.1\n\n", stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

static firc_ktcp_cmds_t pins_cmd(char *text, size_t *counts, size_t claimed)
{
    counts[0] = claimed;
    return (firc_ktcp_cmds_t){text, strlen(text), counts, 1};
}

static bool stdin_is(fx_t *f, const void *arg)
{
    const dev_text_t *d = arg;
    return strcmp(stdin_of(f, d->dev), d->text) == 0;
}

#define SEVEN_READY "\npinall\ncut7.test tcp=user:seven\n\nmapall\n198.18.0.1 192.0.2.1\n\n"

TEST add_then_delete_during_a_restart_coalesces(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_STDIN_APPEND", "1", 1);
    kx_attach(&f);
    g_kx.pins[0] = (firc_pin_table_t){g_seven, 1, 0};
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", "") "  - id: off\n    device: tunvless1\n    desync: true\n"
                   "    enable: false\n" KT_TUN("a", "2", "") DS_TUN("e", "3", ""));
    ASSERT(run_until(&f, stdin_is, &(dev_text_t){"tunvless0", SEVEN_READY}, 3000));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless2", 1, 3000));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless3", 1, 3000));
    ASSERT_EQ(0, signal_child(last_pid(&f, "tunvless3"), SIGKILL));
    run_ms(&f, 300);
    pid_t first = last_pid(&f, "tunvless0");
    ASSERT_EQ(1, firc_tunrun_restart_desync(f.run));
    ASSERT_EQ(1, firc_tunrun_restart_desync(f.run));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT(last_pid(&f, "tunvless0") != first);
    ASSERT(run_until(&f, stdin_is, &(dev_text_t){"tunvless0", SEVEN_READY SEVEN_READY}, 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "d", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 300);
    ASSERT_EQ(2, starts_of(&f, "tunvless0"));
    ASSERT_EQ(0, starts_of(&f, "tunvless1"));
    ASSERT_EQ(1, starts_of(&f, "tunvless2"));
    ASSERT_STR_EQ(SEVEN_READY SEVEN_READY, stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

static bool stdin_ends_with(fx_t *f, const void *arg)
{
    const dev_text_t *d = arg;
    const char *in = stdin_of(f, d->dev);
    size_t n = strlen(in), k = strlen(d->text);
    return n >= k && strcmp(in + n - k, d->text) == 0;
}

TEST an_order_is_told_to_every_running_desync_tunnel(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_STDIN_DIR", f.dir, 1);
    setenv("FAKE_STDIN_APPEND", "1", 1);
    firc_tunrun_desync_order(f.run);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", "") "  - id: off\n    device: tunvless1\n    desync: true\n"
                   "    enable: false\n" DS_TUN("e", "2", ""));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "d", FIRC_TUN_ST_UP, 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "e", FIRC_TUN_ST_UP, 3000));
    firc_tunrun_desync_order(f.run);
    ASSERT(run_until(&f, stdin_ends_with, &(dev_text_t){"tunvless0", "\norder\n"}, 3000));
    ASSERT(run_until(&f, stdin_ends_with, &(dev_text_t){"tunvless2", "\norder\n"}, 3000));
    ASSERT_EQ(0, starts_of(&f, "tunvless1"));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

TEST a_desync_child_without_a_port_still_gets_its_pins(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_TCPPORT", "0", 1);
    kx_attach(&f);
    g_kx.pins[0] = (firc_pin_table_t){g_seven, 1, 0};
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "pinall\ncut7.test tcp=user:seven\n\n", 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "d", FIRC_TUN_ST_UP, 3000));
    ASSERT_EQ(0, g_kx.ports[0]);
    char text[] = "pins\ncut7.test -\n\n";
    size_t counts[1];
    firc_ktcp_cmds_t c = pins_cmd(text, counts, 1);
    firc_tunrun_pins_pushed(f.run, 0, &c);
    firc_tunrun_pins_pushed(f.run, 1, &c);
    ASSERT(run_until_tail(&f, "tunvless0", "pins\ncut7.test -\n\n", 3000));
    ASSERT_STR_EQ("\npinall\ncut7.test tcp=user:seven\n\npins\ncut7.test -\n\n", stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

TEST a_short_pins_ack_resends_pinall_once_and_leaves_the_map_alone(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_PINCOUNT", "0", 1);
    kx_attach(&f);
    g_kx.pins[0] = (firc_pin_table_t){g_seven, 1, 0};
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    static const char warn[] = "tunvless took 0 of 1 pin lines, its pin table is no longer resent";
    int before = journal_from("tunvless0", warn);
    int before_map = journal_from("tunvless0", "map lines, its map is no longer resent");
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    dev_text_t two = {"tunvless0", "mapall\n198.18.0.1 192.0.2.1\n\npinall\ncut7.test tcp=user:seven\n\n"};
    ASSERT(run_until(&f, contains, &two, 3000));
    run_ms(&f, 400);
    char text[] = "pins\ncut7.test -\n\n";
    size_t counts[1];
    firc_ktcp_cmds_t c = pins_cmd(text, counts, 1);
    firc_tunrun_pins_pushed(f.run, 0, &c);
    ASSERT(run_until_tail(&f, "tunvless0", "pins\ncut7.test -\n\n", 3000));
    run_ms(&f, 400);
    const char *in = stdin_of(&f, "tunvless0");
    ASSERT_EQ(2, occurrences(in, "pinall\n"));
    ASSERT_EQ(1, occurrences(in, "mapall\n"));
    ASSERT_EQ(before + 1, journal_from("tunvless0", warn));
    ASSERT_EQ(before_map, journal_from("tunvless0", "map lines, its map is no longer resent"));
    fx_down(&f);
    PASS();
}

static int g_realloc_fails;

static void *failing_realloc(void *p, size_t n)
{
    if (g_realloc_fails != 0) {
        g_realloc_fails -= g_realloc_fails > 0 ? 1 : 0;
        return NULL;
    }
    return realloc(p, n);
}

TEST a_pin_delta_that_cannot_be_sent_is_followed_by_pinall(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    kx_attach(&f);
    g_kx.pins[0] = (firc_pin_table_t){g_seven, 1, 0};
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until(&f, contains, &(dev_text_t){"tunvless0", "pinall\ncut7.test tcp=user:seven\n\n"}, 3000));
    run_ms(&f, 300);
    firc_tunsup_set_realloc_for_test(failing_realloc);
    char text[] = "pins\nlost.test -\n\n";
    size_t counts[1];
    firc_ktcp_cmds_t c = pins_cmd(text, counts, 1);
    g_realloc_fails = 1;
    firc_tunrun_pins_pushed(f.run, 0, &c);
    run_ms(&f, 500);
    ASSERT_EQ(2, occurrences(stdin_of(&f, "tunvless0"), "pinall\n"));
    ASSERT_EQ(0, occurrences(stdin_of(&f, "tunvless0"), "lost.test"));
    g_realloc_fails = -1;
    firc_tunrun_pins_pushed(f.run, 0, &c);
    run_ms(&f, 300);
    g_realloc_fails = 0;
    char next[] = "pins\nnext.test -\n\n";
    firc_ktcp_cmds_t c2 = pins_cmd(next, counts, 1);
    firc_tunrun_pins_pushed(f.run, 0, &c2);
    run_ms(&f, 500);
    const char *in = stdin_of(&f, "tunvless0");
    ASSERT_EQ(3, occurrences(in, "pinall\n"));
    ASSERT_EQ(0, occurrences(in, "lost.test"));
    ASSERT_EQ(0, occurrences(in, "next.test"));
    firc_tunrun_pins_pushed(f.run, 0, &c2);
    ASSERT(run_until_tail(&f, "tunvless0", "pins\nnext.test -\n\n", 3000));
    firc_tunsup_set_realloc_for_test(NULL);
    fx_down(&f);
    PASS();
}

TEST a_short_map_ack_leaves_the_pin_counter_at_zero(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_MAPCOUNT", "0", 1);
    kx_attach(&f);
    g_kx.pins[0] = (firc_pin_table_t){g_seven, 1, 0};
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    dev_text_t two = {"tunvless0", "mapall\n198.18.0.1 192.0.2.1\n\nmapall\n"};
    ASSERT(run_until(&f, contains, &two, 3000));
    run_ms(&f, 400);
    ASSERT_EQ(1, occurrences(stdin_of(&f, "tunvless0"), "pinall\n"));
    char text[] = "pins\ncut7.test -\n\n";
    size_t counts[1];
    firc_ktcp_cmds_t c = pins_cmd(text, counts, 2);
    firc_tunrun_pins_pushed(f.run, 0, &c);
    dev_text_t again = {"tunvless0", "pins\ncut7.test -\n\npinall\ncut7.test tcp=user:seven\n\n"};
    ASSERT(run_until(&f, contains, &again, 3000));
    run_ms(&f, 200);
    const char *in = stdin_of(&f, "tunvless0");
    ASSERT_EQ(2, occurrences(in, "pinall\n"));
    ASSERT_EQ(2, occurrences(in, "mapall\n"));
    fx_down(&f);
    PASS();
}

TEST a_pinlost_report_reaches_the_journal_until_the_next_ready(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"pinlost\",\"id\":\"user:gone\",\"proto\":\"tcp\"}", 1);
    kx_attach(&f);
    static const char line[] = "strategy user:gone is not loaded, rules pinned to it fail closed";
    int before = journal_from("tunvless0", line);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 3000));
    run_ms(&f, 300);
    ASSERT_EQ(before + 1, journal_from("tunvless0", line));
    ASSERT(firc_tunrun_pin_lost(f.run, "tunvless0", "user:gone", false));
    ASSERT_FALSE(firc_tunrun_pin_lost(f.run, "tunvless0", "user:gone", true));
    ASSERT_FALSE(firc_tunrun_pin_lost(f.run, "tunvless0", "user:other", false));
    ASSERT_FALSE(firc_tunrun_pin_lost(f.run, "tunvless1", "user:gone", false));
    unsetenv("FAKE_EVENTS");
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "d"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 3000));
    run_ms(&f, 300);
    ASSERT_FALSE(firc_tunrun_pin_lost(f.run, "tunvless0", "user:gone", false));
    fx_down(&f);
    PASS();
}

TEST a_pinlost_report_ends_with_its_tunnel(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"pinlost\",\"id\":\"user:gone\",\"proto\":\"tcp\"}", 1);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 3000));
    run_ms(&f, 300);
    ASSERT(firc_tunrun_pin_lost(f.run, "tunvless0", "user:gone", false));
    unsetenv("FAKE_EVENTS");
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", "    enable: false\n"));
    run_ms(&f, 300);
    ASSERT_FALSE(firc_tunrun_pin_lost(f.run, "tunvless0", "user:gone", false));
    fx_down(&f);
    PASS();
}

TEST a_pinlost_report_is_not_handed_to_the_next_tunnel_on_its_device(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"pinlost\",\"id\":\"user:gone\",\"proto\":\"tcp\"}", 1);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 3000));
    run_ms(&f, 300);
    ASSERT(firc_tunrun_pin_lost(f.run, "tunvless0", "user:gone", false));
    unsetenv("FAKE_EVENTS");
    setenv("FAKE_MODE", "ok", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("e", "0", KT_ON));
    run_ms(&f, 300);
    ASSERT_FALSE(firc_tunrun_pin_lost(f.run, "tunvless0", "user:gone", false));
    fx_down(&f);
    PASS();
}

TEST an_apply_sweeps_desync_files(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    subs_up(&f);
    setenv("FAKE_MODE", "desync", 1);
    char keep[128], gone[128];
    snprintf(keep, sizeof keep, "%s/cache/d.desync", f.dir);
    snprintf(gone, sizeof gone, "%s/cache/x.desync", f.dir);
    FILE *fp = fopen(keep, "we");
    ASSERT(fp != NULL);
    fclose(fp);
    fp = fopen(gone, "we");
    ASSERT(fp != NULL);
    fclose(fp);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT_EQ(0, access(keep, F_OK));
    ASSERT_EQ(-1, access(gone, F_OK));
    fx_down(&f);
    PASS();
}

TEST a_removed_desync_tunnels_last_save_is_swept(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    subs_up(&f);
    setenv("FAKE_MODE", "desyncsave", 1);
    char mem[128], mark[128];
    snprintf(mem, sizeof mem, "%s/cache/d.desync", f.dir);
    snprintf(mark, sizeof mark, "%s/term-saved", f.dir);
    setenv("FAKE_TERM_TOUCH", mem, 1);
    setenv("FAKE_TERM_MARK", mark, 1);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "d", FIRC_TUN_ST_UP, 3000));
    apply_yaml(&f, "tunnels: []\n");
    run_ms(&f, 1500);
    ASSERT_EQ(0, access(mark, F_OK));
    ASSERT_EQ(-1, access(mem, F_OK));
    unlink(mark);
    unsetenv("FAKE_TERM_TOUCH");
    unsetenv("FAKE_TERM_MARK");
    fx_down(&f);
    PASS();
}

TEST a_removed_tunnel_loses_its_bw_file_after_reap(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    subs_up(&f);
    setenv("FAKE_MODE", "desyncsave", 1);
    char mem[128], mark[128];
    snprintf(mem, sizeof mem, "%s/cache/a.bw", f.dir);
    snprintf(mark, sizeof mark, "%s/term-saved", f.dir);
    setenv("FAKE_TERM_TOUCH", mem, 1);
    setenv("FAKE_TERM_MARK", mark, 1);
    static const char *const next[] = {"tunnels: []\n", "tunnels:\n" DS_TUN("a", "0", "")};
    for (size_t i = 0; i < 2; i++) {
        apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", ""));
        ASSERT_EQ((int)i + 1, run_until_starts(&f, "tunvless0", (int)i + 1, 3000));
        run_ms(&f, 300);
        apply_yaml(&f, next[i]);
        run_ms(&f, 1500);
        ASSERT_EQ(0, access(mark, F_OK));
        ASSERT_EQ(-1, access(mem, F_OK));
        unlink(mark);
        apply_yaml(&f, "tunnels: []\n");
        run_ms(&f, 500);
        unlink(mark);
    }
    unsetenv("FAKE_TERM_TOUCH");
    unsetenv("FAKE_TERM_MARK");
    fx_down(&f);
    PASS();
}

TEST desync_with_a_down_uplink_is_not_started(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fake_rtnl_fail_next_of(f.kernel, RTM_NEWRULE, EPERM);
    setenv("FAKE_MODE", "desync", 1);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", "    uplink: \"iface:lo\"\n"));
    run_ms(&f, 500);
    ASSERT_EQ(0, starts_of(&f, "tunvless0"));
    ASSERT_EQ(FIRC_TUN_ST_UPLINK_DOWN, status_of(&f, "d"));
    ASSERT(firc_tunrun_device_down(f.run, "tunvless0"));
    fx_down(&f);
    PASS();
}

TEST desync_with_an_up_uplink_runs_with_its_mark(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    setenv("FAKE_MODE", "desync", 1);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", "    uplink: \"iface:lo\"\n"));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 3000));
    ASSERT(argv_has(&f, "-m"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "d", FIRC_TUN_ST_UP, 3000));
    fx_down(&f);
    PASS();
}

TEST desync_with_auto_uplink_runs_without_a_mark(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "desync", 1);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 3000));
    ASSERT(!argv_has(&f, "-m"));
    ASSERT(argv_has(&f, "--desync"));
    fx_down(&f);
    PASS();
}

static char *ds_indextoname(unsigned index, char *name)
{
    const char *n = index == 5 ? "ppp0" : index == 7 ? "eth3" : index == 9 ? "tunvless0" : NULL;
    if (n == NULL) {
        return NULL;
    }
    snprintf(name, 16, "%s", n);
    return name;
}

static void ds_default(fx_t *f, uint32_t oif)
{
    static const uint8_t any[4] = {0};
    fake_rtnl_add_route(f->kernel, AF_INET, RT_TABLE_MAIN, RTN_UNICAST, RTPROT_BOOT, any, 0, 0);
    fake_rtnl_route_via(f->kernel, oif, NULL, 0);
}

static void ds_env(fx_t *f)
{
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_STDIN_DIR", f->dir, 1);
    firc_tunrun_set_indextoname_for_test(ds_indextoname);
}

TEST epoch_token_sent_at_ready_and_settle(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ds_env(&f);
    ds_default(&f, 5);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "epoch ppp0\n", 3000));
    fake_rtnl_clear_routes(f.kernel);
    ds_default(&f, 7);
    firc_tunrun_net_event(f.run, "eth3");
    run_ms(&f, 1000);
    ASSERT_EQ(0, occurrences(stdin_of(&f, "tunvless0"), "epoch eth3\n"));
    ASSERT(run_until_tail(&f, "tunvless0", "epoch eth3\n", 3000));
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nepoch ppp0\nepoch eth3\n", stdin_of(&f, "tunvless0"));
    fx_down(&f);

    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    ds_env(&f);
    ds_default(&f, 5);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", "    uplink: \"iface:lo\"\n"));
    ASSERT(run_until_tail(&f, "tunvless0", "epoch lo\n", 3000));
    firc_tunrun_net_event(f.run, "ppp0");
    run_ms(&f, 2600);
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nepoch lo\nepoch lo\n", stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

TEST reconnect_same_wan_same_token(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ds_env(&f);
    ds_default(&f, 5);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "epoch ppp0\n", 3000));
    fake_rtnl_clear_routes(f.kernel);
    firc_tunrun_net_event(f.run, "ppp0");
    run_ms(&f, 300);
    ds_default(&f, 5);
    firc_tunrun_net_event(f.run, "ppp0");
    run_ms(&f, 2600);
    const char *in = stdin_of(&f, "tunvless0");
    ASSERT_EQ(2, occurrences(in, "epoch "));
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nepoch ppp0\nepoch ppp0\n", in);
    fx_down(&f);
    PASS();
}

TEST epoch_token_skips_own_firc_and_non_unicast_defaults(void)
{
    static fx_t f;
    static const uint8_t any[4] = {0};
    ASSERT(fx_up(&f, 0));
    ds_env(&f);
    fake_rtnl_add_route(f.kernel, AF_INET, RT_TABLE_MAIN, RTN_UNICAST, FIRC_RTPROT, any, 0, 1);
    fake_rtnl_route_via(f.kernel, 7, NULL, 0);
    fake_rtnl_add_route(f.kernel, AF_INET, RT_TABLE_MAIN, RTN_LOCAL, RTPROT_BOOT, any, 0, 2);
    fake_rtnl_route_via(f.kernel, 7, NULL, 0);
    fake_rtnl_add_route(f.kernel, AF_INET, RT_TABLE_MAIN, RTN_UNICAST, RTPROT_BOOT, any, 0, 3);
    fake_rtnl_route_via(f.kernel, 9, NULL, 0);
    fake_rtnl_add_route(f.kernel, AF_INET, RT_TABLE_MAIN, RTN_UNICAST, RTPROT_BOOT, any, 0, 4);
    fake_rtnl_route_via(f.kernel, 5, NULL, 0);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "epoch ppp0\n", 3000));
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nepoch ppp0\n", stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

TEST epoch_and_settle_are_logged_at_debug(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    firc_event_reset_for_test();
    ds_env(&f);
    ds_default(&f, 5);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "epoch ppp0\n", 3000));
    ASSERT_EQ(1, journal_level_count(FIRC_LOG_DEBUG, "tunvless0", "desync epoch sent: tunnel d, route token ppp0"));
    ASSERT_EQ(0, journal_level_count(FIRC_LOG_DEBUG, "", "network change settled"));
    firc_tunrun_net_event(f.run, "ppp0");
    run_ms(&f, 2600);
    ASSERT_EQ(1, journal_level_count(FIRC_LOG_DEBUG, "", "network change settled"));
    ASSERT_EQ(2, journal_level_count(FIRC_LOG_DEBUG, "tunvless0", "desync epoch sent: tunnel d, route token ppp0"));
    fx_down(&f);
    PASS();
}

TEST epoch_not_sent_without_a_default_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ds_env(&f);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "d", FIRC_TUN_ST_UP, 3000));
    firc_tunrun_net_event(f.run, "ppp0");
    run_ms(&f, 2600);
    ASSERT_STR_EQ("\npinall\n\nmapall\n\n", stdin_of(&f, "tunvless0"));
    ds_default(&f, 6);
    firc_tunrun_net_event(f.run, "ppp0");
    run_ms(&f, 2600);
    ASSERT_STR_EQ("\npinall\n\nmapall\n\n", stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: no map pushed on ready, a plain map that leaves stale entries of a previous child, or another device's pairs */
TEST ready_with_a_port_publishes_it_and_sends_mapall(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    kx_attach(&f);
    pair(&g_kx.im[0], 0, "198.18.0.2", "192.0.2.2");
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    pair(&g_kx.im[0], 1, "198.18.1.1", "192.0.2.9");
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT(run_until_tail(&f, "tunvless0", "\n\nmapall\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n\n", 3000));
    ASSERT_STR_EQ(KT_FIRST "mapall\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n\n", stdin_of(&f, "tunvless0"));
    ASSERT_EQ(3600, g_kx.ports[0]);
    ASSERT_EQ(3600, tcp_port_of(&f, "a"));
    fx_down(&f);
    PASS();
}

/* catches: /state showing a listening port while the kernel lacks REDIRECT or addrtype, so nothing is ever redirected to it */
TEST a_kernel_without_redirect_reports_no_port(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    kx_attach(&f);
    firc_tunrun_set_ktcp_usable(f.run, false);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 3000));
    ASSERT_EQ(3600, g_kx.ports[0]);
    ASSERT_EQ(0, tcp_port_of(&f, "a"));
    firc_tunrun_set_ktcp_usable(f.run, true);
    ASSERT_EQ(3600, tcp_port_of(&f, "a"));
    fx_down(&f);
    PASS();
}

/* catches: a READY naming a port other than the tunnel's trusted, which would send its TCP to someone else's socket, or said to be a taken port */
TEST a_ready_naming_another_port_publishes_nothing(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_TCPPORT", "3655", 1);
    kx_attach(&f);
    static const char foreign[] = "tunvless reported port 3655, not 3600; TCP stays on the TUN";
    int taken0 = journal_all("port 3600 is taken"), foreign0 = journal_from("tunvless0", foreign);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 300);
    ASSERT_EQ(0, g_kx.ports[0]);
    ASSERT_EQ(0, g_kx.ports[55]);
    ASSERT_EQ(0, tcp_port_of(&f, "a"));
    ASSERT_STR_EQ(KT_FIRST, stdin_of(&f, "tunvless0"));
    ASSERT_EQ(taken0, journal_all("port 3600 is taken"));
    ASSERT_EQ(foreign0 + 1, journal_from("tunvless0", foreign));
    fx_down(&f);
    PASS();
}

TEST the_port_survives_an_exit_and_backoff(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT(run_until_port(&f, 0, 3600, 3000));
    int calls = g_kx.n_ports;
    setenv("FAKE_MODE", "late", 1);
    setenv("FAKE_SLEEP", "5", 1);
    signal_child(last_pid(&f, "tunvless0"), SIGKILL);
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, run_until_status(&f, "a", FIRC_TUN_ST_BACKOFF, 2000));
    ASSERT_EQ(3600, tcp_port_of(&f, "a"));
    ASSERT_EQ(3600, g_kx.ports[0]);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 2000));
    run_ms(&f, 200);
    ASSERT_EQ(FIRC_TUN_ST_STARTING, status_of(&f, "a"));
    ASSERT_EQ(3600, tcp_port_of(&f, "a"));
    ASSERT_EQ(3600, g_kx.ports[0]);
    ASSERT_EQ(calls, g_kx.n_ports);
    fx_down(&f);
    PASS();
}

/* catches: a port kept after tunvless could not bind it, so the rule hands the group's TCP to whoever holds it */
TEST a_zero_port_is_journalled_and_clears_the_port(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT(run_until_port(&f, 0, 3600, 3000));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 2000));
    static const char line[] = "port 3600 is taken, TCP stays on the TUN";
    int before = journal_from("tunvless0", line);
    setenv("FAKE_TCPPORT", "0", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT(run_until_port(&f, 0, 0, 3000));
    ASSERT_EQ(0, tcp_port_of(&f, "a"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    pair(&g_kx.im[1], 0, "198.18.0.1", "192.0.2.1");
    firc_tunrun_map_pushed(f.run, &g_kx.im[0], &g_kx.im[1]);
    run_ms(&f, 300);
    ASSERT_EQ(before + 1, journal_from("tunvless0", line));
    ASSERT_EQ(0, journal_all("vless://"));
    ASSERT_EQ(0, journal_all(U));
    ASSERT_STR_EQ(KT_FIRST, stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: a port kept for a tunnel removed, disabled or switched to the TUN, or one dropped by an unchanged apply */
TEST disable_remove_or_kernel_tcp_off_clears_the_port(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    kx_attach(&f);
    static const char on[] = "tunnels:\n" KT_TUN("a", "0", KT_ON);
    static const char line[] = "port 3600 is taken, TCP stays on the TUN";
    int before = journal_all(line);
    apply_yaml(&f, on);
    ASSERT(run_until_port(&f, 0, 3600, 3000));
    int calls = g_kx.n_ports;
    apply_yaml(&f, on);
    run_ms(&f, 300);
    ASSERT_EQ(3600, g_kx.ports[0]);
    ASSERT_EQ(calls, g_kx.n_ports);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", ""));
    ASSERTm("kernelTcp off", g_kx.ports[0] == 0 && tcp_port_of(&f, "a") == 0);
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 200);
    ASSERT_EQ(0, g_kx.ports[0]);
    apply_yaml(&f, on);
    ASSERT(run_until_port(&f, 0, 3600, 3000));
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON "    enable: false\n"));
    ASSERTm("disabled", g_kx.ports[0] == 0 && tcp_port_of(&f, "a") == 0);
    apply_yaml(&f, on);
    ASSERT(run_until_port(&f, 0, 3600, 3000));
    apply(&f, NULL, 0);
    ASSERTm("removed", g_kx.ports[0] == 0);
    ASSERT_EQ(before, journal_all(line));
    fx_down(&f);
    PASS();
}

/* catches: a delta sent to a child still starting, to a tunnel without a port, or with another device's lines */
TEST deltas_go_only_to_ready_children_with_a_port(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_SLEEP", "0.8", 1);
    kx_attach(&f);
    firc_ktcp_image_t *im1 = &g_kx.im[0];
    firc_ktcp_image_t *im2 = &g_kx.im[1];
    firc_ktcp_image_t *im3 = &g_kx.im[2];
    pair(im2, 0, "198.18.0.1", "192.0.2.1");
    pair(im2, 0, "198.18.0.2", "192.0.2.2");
    pair(im2, 1, "198.18.1.1", "192.0.2.11");
    pair(im2, 2, "198.18.2.1", "192.0.2.21");
    pair(im3, 0, "198.18.0.2", "192.0.2.22");
    pair(im3, 0, "198.18.0.3", "192.0.2.3");
    pair(im3, 1, "198.18.1.2", "192.0.2.12");
    pair(im3, 2, "198.18.2.1", "192.0.2.31");
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON) KT_TUN("b", "1", "") KT_TUN("c", "2", KT_ON));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless1", 1, 2000));
    run_ms(&f, 100);
    firc_tunrun_map_pushed(f.run, im1, im2);
    g_kx.cur = im2;
    ASSERT(run_until_tail(&f, "tunvless0", "\nmapall\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n\n", 3000));
    ASSERT(run_until_tail(&f, "tunvless2", "\nmapall\n198.18.2.1 192.0.2.21\n\n", 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "b", FIRC_TUN_ST_UP, 3000));
    firc_tunrun_map_pushed(f.run, im2, im3);
    g_kx.cur = im3;
    ASSERT(run_until_tail(&f, "tunvless0", "\nmap\n198.18.0.1 -\n198.18.0.2 192.0.2.22\n198.18.0.3 192.0.2.3\n\n", 2000));
    run_ms(&f, 200);
    ASSERT_STR_EQ(KT_FIRST "mapall\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n\n"
                           "map\n198.18.0.1 -\n198.18.0.2 192.0.2.22\n198.18.0.3 192.0.2.3\n\n",
                  stdin_of(&f, "tunvless0"));
    ASSERT_STR_EQ(KT_FIRST, stdin_of(&f, "tunvless1"));
    ASSERT_STR_EQ(KT_FIRST "mapall\n198.18.2.1 192.0.2.21\n\nmap\n198.18.2.1 192.0.2.31\n\n", stdin_of(&f, "tunvless2"));
    fx_down(&f);
    PASS();
}

/* catches: an endless mapall loop at a short count, no resend, the warning repeated, or no resend for the next child */
TEST a_map_count_drift_resends_mapall_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MAPCOUNT", "1", 1);
    kx_attach(&f);
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    pair(&g_kx.im[0], 0, "198.18.0.2", "192.0.2.2");
    pair(&g_kx.im[0], 0, "198.18.0.3", "192.0.2.3");
    pair(&g_kx.im[1], 0, "198.18.0.1", "192.0.2.1");
    static const char line[] = "map lines, its map is no longer resent";
    static const char first[] = "tunvless took 1 of 3 map lines, its map is no longer resent";
    int before = journal_from("tunvless0", line);
    int before_first = journal_from("tunvless0", first);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    dev_text_t two = {"tunvless0", "mapall\n198.18.0.1 192.0.2.1\n198.18.0.2 192.0.2.2\n198.18.0.3 192.0.2.3\n\nmapall\n"};
    ASSERT(run_until(&f, contains, &two, 3000));
    run_ms(&f, 400);
    firc_tunrun_map_pushed(f.run, &g_kx.im[0], &g_kx.im[1]);
    g_kx.cur = &g_kx.im[1];
    ASSERT(run_until_tail(&f, "tunvless0", "\nmap\n198.18.0.2 -\n198.18.0.3 -\n\n", 2000));
    run_ms(&f, 400);
    ASSERT_EQ(2, occurrences(stdin_of(&f, "tunvless0"), "mapall\n"));
    ASSERT_EQ(before + 1, journal_from("tunvless0", line));
    ASSERT_EQ(before_first + 1, journal_from("tunvless0", first));
    g_kx.cur = &g_kx.im[0];
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT(run_until(&f, contains, &two, 3000));
    run_ms(&f, 400);
    ASSERT_EQ(2, occurrences(stdin_of(&f, "tunvless0"), "mapall\n"));
    ASSERT_EQ(before + 2, journal_from("tunvless0", line));
    ASSERT_EQ(0, journal_all("vless://"));
    ASSERT_EQ(0, journal_all(U));
    fx_down(&f);
    PASS();
}

static void miss_setup(fx_t *f)
{
    ktcp_env(f);
    setenv("FAKE_MISS", "{\"type\":\"miss\",\"fake\":\"198.18.1.7\"}", 1);
    kx_attach(f);
}

/* catches: a miss left unanswered, answered with more than its line, or looked up on another device */
TEST a_miss_is_answered_with_one_line(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    miss_setup(&f);
    pair(&g_kx.real, 0, "198.18.1.7", "192.0.2.66");
    pair(&g_kx.real, 1, "198.18.1.7", "192.0.2.77");
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "1", KT_ON));
    ASSERT(run_until_tail(&f, "tunvless1", "\nmap\n198.18.1.7 192.0.2.77\n\n", 3000));
    run_ms(&f, 200);
    ASSERT_STR_EQ(KT_FIRST "mapall\n\nmap\n198.18.1.7 192.0.2.77\n\n", stdin_of(&f, "tunvless1"));
    fx_down(&f);
    PASS();
}

/* catches: a miss whose real is a v6 address answered with a dash or dotted bytes */
TEST a_miss_is_answered_with_a_v6_real(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    miss_setup(&f);
    pair6(&g_kx.real, 1, "198.18.1.7", "2a02:e00:ffec:4b8::1");
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "1", KT_ON));
    ASSERT(run_until_tail(&f, "tunvless1", "\nmap\n198.18.1.7 2a02:e00:ffec:4b8::1\n\n", 3000));
    run_ms(&f, 200);
    ASSERT_STR_EQ(KT_FIRST "mapall\n\nmap\n198.18.1.7 2a02:e00:ffec:4b8::1\n\n", stdin_of(&f, "tunvless1"));
    fx_down(&f);
    PASS();
}

/* catches: a miss answered with any pool pair rather than one routed into the asking device */
TEST a_miss_for_another_device_s_group_gets_a_dash(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    miss_setup(&f);
    pair(&g_kx.real, 0, "198.18.1.7", "192.0.2.66");
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "1", KT_ON));
    ASSERT(run_until_tail(&f, "tunvless1", "\nmap\n198.18.1.7 -\n\n", 3000));
    run_ms(&f, 200);
    ASSERT_STR_EQ(KT_FIRST "mapall\n\nmap\n198.18.1.7 -\n\n", stdin_of(&f, "tunvless1"));
    fx_down(&f);
    PASS();
}

/* catches: a miss answered for a tunnel without a port, which redirects nothing */
TEST a_miss_from_a_child_without_a_port_is_ignored(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    miss_setup(&f);
    setenv("FAKE_TCPPORT", "0", 1);
    pair(&g_kx.real, 2, "198.18.1.7", "192.0.2.88");
    pair(&g_kx.real, 3, "198.18.1.7", "192.0.2.89");
    apply_yaml(&f, "tunnels:\n" KT_TUN("b", "2", "") KT_TUN("c", "3", KT_ON));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "b", FIRC_TUN_ST_UP, 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "c", FIRC_TUN_ST_UP, 3000));
    apply_yaml(&f, "tunnels:\n" KT_TUN("b", "2", "")
                   "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#B\"\n"
                   KT_TUN("c", "3", KT_ON)
                   "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#B\"\n");
    dev_text_t b_nodes = {"tunvless2", "\nnodes\n"};
    dev_text_t c_nodes = {"tunvless3", "\nnodes\n"};
    ASSERT(run_until(&f, contains, &b_nodes, 2000));
    ASSERT(run_until(&f, contains, &c_nodes, 2000));
    run_ms(&f, 400);
    ASSERT_EQ(1, starts_of(&f, "tunvless2"));
    ASSERT_EQ(1, starts_of(&f, "tunvless3"));
    ASSERT(strstr(stdin_of(&f, "tunvless2"), "\nmap\n") == NULL);
    ASSERT(strstr(stdin_of(&f, "tunvless3"), "\nmap\n") == NULL);
    fx_down(&f);
    PASS();
}

/* catches: close queued to a child still starting, sent to one whose port was not bound, a wrong sent count, its ack not logged or not handed on, or a new child not reported */
TEST close_goes_to_the_live_child_only(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    static const char acked[] = "tunvless closed 1 connections";
    int before = journal_from("tunvless0", acked);
    ktcp_env(&f);
    setenv("FAKE_SLEEP", "0.6", 1);
    kx_attach(&f);
    firc_nf_prefix_t p = {.family = 4, .cidr = 24, .addr = {198, 18, 0, 0}};
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    run_ms(&f, 100);
    ASSERT_EQ(0, firc_tunrun_close(f.run, 0, &p, 1));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 3000));
    ASSERT_EQ(1, firc_tunrun_close(f.run, 0, &p, 1));
    ASSERT_EQ(0, firc_tunrun_close(f.run, 5, &p, 1));
    ASSERT(run_until_tail(&f, "tunvless0", "close\n198.18.0.0/24\n\n", 2000));
    run_ms(&f, 200);
    ASSERT_STR_EQ(KT_FIRST "mapall\n\nclose\n198.18.0.0/24\n\n", stdin_of(&f, "tunvless0"));
    ASSERT_EQ(before + 1, journal_from("tunvless0", acked));
    ASSERT_EQ(1, g_kx.closed[0]);
    ASSERT_EQ(0, g_kx.closed[5]);
    ASSERT_EQ(1, g_kx.ready[0]);
    unsetenv("FAKE_SLEEP");
    setenv("FAKE_TCPPORT", "0", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    ASSERT_EQ(0, firc_tunrun_close(f.run, 0, &p, 1));
    run_ms(&f, 300);
    ASSERT_STR_EQ(KT_FIRST, stdin_of(&f, "tunvless0"));
    ASSERT_EQ(2, g_kx.ready[0]);
    fx_down(&f);
    PASS();
}

/* catches: bytes replacing instead of adding, lost across a child restart, or kept per tunnel id so a restart's new slot starts at zero */
TEST bytes_accumulate_across_events_and_a_child_restart(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"bytes\",\"rx\":1000,\"tx\":20}", 1);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    uint64_t rx = 0, tx = 0;
    for (int i = 0; i < 300 && rx < 1000; i++) {
        run_ms(&f, 10);
        (void)firc_tunrun_ktcp_bytes(f.run, "tunvless0", &rx, &tx);
    }
    ASSERT_EQ(1000u, (unsigned)rx);
    ASSERT_EQ(20u, (unsigned)tx);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    for (int i = 0; i < 300 && rx < 2000; i++) {
        run_ms(&f, 10);
        (void)firc_tunrun_ktcp_bytes(f.run, "tunvless0", &rx, &tx);
    }
    ASSERT_EQ(2000u, (unsigned)rx);
    ASSERT_EQ(40u, (unsigned)tx);
    ASSERT_EQ(0, journal_from("tunvless0", "bytes"));
    unsetenv("FAKE_AFTER");
    fx_down(&f);
    PASS();
}

/* catches: counters keyed by the digits of a name, so another program's opkgtun3 reads tunnel 3's, or names not published */
TEST byte_counters_follow_the_tunnel_not_the_name(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"bytes\",\"rx\":1000,\"tx\":20}", 1);
    kx_attach(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "3", KT_ON));
    uint64_t rx = 0, tx = 0;
    for (int i = 0; i < 300 && rx < 1000; i++) {
        run_ms(&f, 10);
        (void)firc_tunrun_ktcp_bytes(f.run, "tunvless3", &rx, &tx);
    }
    ASSERT_EQ(1000u, (unsigned)rx);
    ASSERT_EQ(20u, (unsigned)tx);
    ASSERT_FALSE(firc_tunrun_ktcp_bytes(f.run, "opkgtun3", &rx, &tx));
    ASSERT_EQ(0u, (unsigned)rx);
    ASSERT_STR_EQ("tunvless3", g_kx.names[3]);
    ASSERT_STR_EQ("", g_kx.names[0]);
    unsetenv("FAKE_AFTER");
    fx_down(&f);
    PASS();
}

static bool state_port_is(fx_t *f, const void *arg)
{
    return tcp_port_of(f, "a") == *(const uint16_t *)arg;
}

/* catches: hooks attached after a child reported its port left without that port until the next change */
TEST attaching_the_hooks_publishes_the_ports_held(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    static const uint16_t want = 3600;
    ASSERT(run_until(&f, state_port_is, &want, 3000));
    ASSERT_EQ(0, g_kx.n_ports);
    kx_attach(&f);
    ASSERT_EQ(1, g_kx.n_ports);
    ASSERT_EQ(3600, g_kx.ports[0]);
    fx_down(&f);
    PASS();
}

static void pool6_on(fx_t *f)
{
    static const firc_ip_t base = {{0xfd, 0x37, 0x9a, 0x5c, 0xbe, 0x10}, 16};
    firc_tunrun_set_tcp_pool(f->run, &base, 48);
}

static const firc_nf_prefix_t k_both[2] = {
    {.family = 4, .cidr = 24, .addr = {198, 18, 0, 0}},
    {.family = 6, .cidr = 120, .addr = {0xfd, 0x37, 0x9a, 0x5c, 0xbe, 0x10}},
};

TEST a_child_with_an_ipv6_port_is_fed_both_families(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    setenv("FAKE_MISS", "{\"type\":\"miss\",\"fake\":\"fd37:9a5c:be10::107\"}", 1);
    kx_attach(&f);
    pool6_on(&f);
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    pair6(&g_kx.im[0], 0, "fd37:9a5c:be10::1", "2001:db8::1");
    pair(&g_kx.im[1], 0, "198.18.0.1", "192.0.2.1");
    pair6(&g_kx.im[1], 0, "fd37:9a5c:be10::2", "2001:db8::2");
    pair6(&g_kx.real, 0, "fd37:9a5c:be10::107", "2001:db8::77");
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
#define BOTH_FED KT_FIRST "mapall\n198.18.0.1 192.0.2.1\nfd37:9a5c:be10::1 2001:db8::1\n\n"                       \
                          "map\nfd37:9a5c:be10::107 2001:db8::77\n\n"
    ASSERT(run_until_tail(&f, "tunvless0", BOTH_FED, 3000));
    ASSERT_EQ(3600, g_kx.ports[0]);
    ASSERT(g_kx.v6[0]);
    ASSERT_FALSE(g_kx.v6[1]);
    firc_tunrun_map_pushed(f.run, &g_kx.im[0], &g_kx.im[1]);
    ASSERT_EQ(1, firc_tunrun_close(f.run, 0, k_both, 2));
    ASSERT(run_until_tail(&f, "tunvless0", BOTH_FED "map\nfd37:9a5c:be10::1 -\nfd37:9a5c:be10::2 2001:db8::2\n\n"
                                                    "close\n198.18.0.0/24\nfd37:9a5c:be10::/120\n\n", 2000));
#undef BOTH_FED
    unsetenv("FAKE_MISS");
    fx_down(&f);
    PASS();
}

TEST a_child_whose_ipv6_port_is_zero_is_fed_ipv4_only(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    kx_attach(&f);
    pool6_on(&f);
    pair(&g_kx.im[0], 0, "198.18.0.1", "192.0.2.1");
    pair6(&g_kx.im[0], 0, "fd37:9a5c:be10::1", "2001:db8::1");
    pair(&g_kx.im[1], 0, "198.18.0.2", "192.0.2.2");
    pair6(&g_kx.im[1], 0, "fd37:9a5c:be10::2", "2001:db8::2");
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT(run_until_port(&f, 0, 3600, 3000));
    ASSERT(g_kx.v6[0]);
    setenv("FAKE_TCPPORT6", "0", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT(run_until_tail(&f, "tunvless0", KT_FIRST "mapall\n198.18.0.1 192.0.2.1\n\n", 3000));
    ASSERT_EQ(3600, g_kx.ports[0]);
    ASSERT_FALSE(g_kx.v6[0]);
    firc_tunrun_map_pushed(f.run, &g_kx.im[0], &g_kx.im[1]);
    ASSERT_EQ(0, firc_tunrun_close(f.run, 0, &k_both[1], 1));
    ASSERT_EQ(1, firc_tunrun_close(f.run, 0, k_both, 2));
    ASSERT(run_until_tail(&f, "tunvless0", KT_FIRST "mapall\n198.18.0.1 192.0.2.1\n\n"
                                                    "map\n198.18.0.1 -\n198.18.0.2 192.0.2.2\n\n"
                                                    "close\n198.18.0.0/24\n\n", 2000));
    fx_down(&f);
    PASS();
}

TEST a_tunnel_that_loses_its_port_loses_ipv6_with_it(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    kx_attach(&f);
    pool6_on(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT(run_until_port(&f, 0, 3600, 3000));
    ASSERT(g_kx.v6[0]);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", ""));
    ASSERT_EQ(0, g_kx.ports[0]);
    ASSERT_FALSE(g_kx.v6[0]);
    setenv("FAKE_TCPPORT", "0", 1);
    setenv("FAKE_TCPPORT6", "3600", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "a", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 200);
    ASSERT_EQ(0, g_kx.ports[0]);
    ASSERT_FALSE(g_kx.v6[0]);
    fx_down(&f);
    PASS();
}

TEST the_pool_set_on_the_runner_reaches_the_child(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ktcp_env(&f);
    static const firc_ip_t base = {{198, 18, 0, 0}, 4};
    firc_tunrun_set_tcp_pool(f.run, &base, 15);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", KT_ON));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    ASSERT(argv_has(&f, "--tcp-pool"));
    ASSERT(argv_has(&f, "198.18.0.0/15"));
    fx_down(&f);
    PASS();
}

#define IB_HEAD "    inbounds:\n"
#define IB_ITEM(port, listen, node, more) "      - { port: " port ", listen: " listen ", node: \"" node "\"" more " }\n"
#define LINK_A "vless://" U "@a.example:443?type=tcp&security=none#A"
#define IB_A IB_HEAD IB_ITEM("1081", "lo", "0000000a:A", "")
#define IB_SENT_A "inbounds\n127.0.0.1:1081 - - " LINK_A "\n\n"

static void ib_env(fx_t *f)
{
    setenv("FAKE_STDIN_DIR", f->dir, 1);
    firc_event_reset_for_test();
}

static firc_tun_ib_state_t g_ib;

static const firc_tun_ib_state_t *ib_of(fx_t *f, uint16_t port)
{
    static firc_tun_state_t st[8];
    size_t n = firc_tunrun_states(f->run, st, 8);
    for (size_t i = 0; i < n && i < 8; i++) {
        for (size_t k = 0; strcmp(st[i].id, "a") == 0 && k < st[i].n_ib; k++) {
            if (st[i].ib[k].port == port) {
                g_ib = st[i].ib[k];
                return &g_ib;
            }
        }
    }
    return NULL;
}

static const char *ib_state(fx_t *f, uint16_t port)
{
    const firc_tun_ib_state_t *s = ib_of(f, port);
    return s != NULL ? s->state : "(none)";
}

static int journal_at(firc_log_level_t level, const char *source, const char *text)
{
    static firc_event_t ev[64];
    uint64_t since = 0, dropped = 0;
    int c = 0;
    for (;;) {
        uint64_t next = since;
        size_t n = firc_event_read(since, ev, 64, &next, &dropped);
        for (size_t i = 0; i < n; i++) {
            if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == level && strcmp(ev[i].u.log.source, source) == 0 &&
                strcmp(ev[i].u.log.text, text) == 0) {
                c++;
            }
        }
        if (n == 0 || next == since) {
            return c;
        }
        since = next;
    }
}

static void unlink_stdin(fx_t *f, const char *dev)
{
    char path[128];
    snprintf(path, sizeof path, "%s/%s", f->dir, dev);
    unlink(path);
}

/* catches: inbounds never sent after ready, sent before the node list, or written with another address or field order */
TEST inbounds_go_out_after_ready(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A, stdin_of(&f, "tunvless0"));
    ASSERT_STR_EQ("starting", ib_state(&f, 1081));
    ASSERT_EQ(0, journal_all("inbounds not sent"));
    fx_down(&f);
    PASS();
}

TEST a_whole_group_inbound_sends_a_star(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_HEAD IB_ITEM("1081", "lo", "*", "")));
    ASSERT(run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1081 - - *\n\n", 3000));
    firc_tunrun_refresh_inbounds(f.run);
    ASSERT_STR_EQ("starting", ib_state(&f, 1081));
    ASSERT_EQ(0, journal_at(FIRC_LOG_WARN, "tunvless0", "inbound :1081: node * is gone"));
    fx_down(&f);
    PASS();
}

/* catches: the inbounds a child got kept as sent across its restart, so the new child never gets them */
TEST a_restarted_child_gets_them_again(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    unlink_stdin(&f, "tunvless0");
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A, stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: every save, refresh or re-read resending inbounds that did not change, which makes tunvless rebind */
TEST an_unchanged_save_sends_nothing(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    firc_tunrun_refresh_inbounds(f.run);
    firc_tunrun_bodies_changed(f.run);
    run_ms(&f, 300);
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A, stdin_of(&f, "tunvless0"));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: a changed port never sent, or sent again on the next refresh with nothing changed */
TEST a_changed_port_sends_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_HEAD IB_ITEM("1082", "lo", "0000000a:A", "")));
    ASSERT(run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1082 - - " LINK_A "\n\n", 2000));
    firc_tunrun_refresh_inbounds(f.run);
    run_ms(&f, 200);
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A "inbounds\n127.0.0.1:1082 - - " LINK_A "\n\n", stdin_of(&f, "tunvless0"));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

#define KT_TUN_Z(extra)                                                                       \
    "  - id: a\n    device: tunvless0\n" extra "    sources:\n"                                \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#Z\"\n"

/* catches: a gone node sent with a stale link or left out, its warning repeated per refresh or missing, or no line when it is back */
TEST a_renamed_node_sends_a_dash(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    apply_yaml(&f, "tunnels:\n" KT_TUN_Z(IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1081 - - -\n\n", 2000));
    firc_tunrun_refresh_inbounds(f.run);
    firc_tunrun_refresh_inbounds(f.run);
    ASSERT_STR_EQ("no-node", ib_state(&f, 1081));
    ASSERT_EQ(1, journal_at(FIRC_LOG_WARN, "tunvless0", "inbound :1081: node 0000000a:A is gone"));
    ASSERT_EQ(0, journal_at(FIRC_LOG_INFO, "tunvless0", "inbound :1081: node 0000000a:A is back"));
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 2000));
    ASSERT_EQ(1, journal_at(FIRC_LOG_INFO, "tunvless0", "inbound :1081: node 0000000a:A is back"));
    ASSERT_EQ(1, journal_at(FIRC_LOG_WARN, "tunvless0", "inbound :1081: node 0000000a:A is gone"));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: the node looked up among the sent rows only, so an excluded node's port refuses */
TEST an_excluded_node_still_binds(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, TWO_LINKS "    exclude: [\"0000000a:a\"]\n" IB_HEAD IB_ITEM("1081", "lo", "0000000a:a", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1081 - - vless://" U "@a.example:443?type=tcp&security=none#a\n\n", 3000));
    ASSERT_STR_EQ(LINK_OF("b") "\ninbounds\n127.0.0.1:1081 - - " LINK_OF("a") "\n", stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: the node looked up after the filter, so a port bound to a filtered-out subscription node refuses */
TEST a_filtered_out_node_still_binds(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    static sub_srv_t srv;
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@b.example:443?security=none#B\n");
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    ASSERT(g_subs != NULL);
    apply_yaml(&f, "tunnels:\n" XY_TUN("a", "0", "x", "    filter: \"^B$\"\n" IB_HEAD IB_ITEM("1081", "lo", "00000000:A", "")));
    bool sent = run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1081 - - " LINK_A "\n\n", 3000);
    sub_srv_stop(&srv);
    ASSERT(sent);
    ASSERT_STR_EQ("vless://" U "@b.example:443?type=tcp&security=none#B\n\n" "inbounds\n127.0.0.1:1081 - - " LINK_A "\n\n",
                  stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: a listen outside the running app.link sent to tunvless, or its state and warning missing */
TEST a_listen_outside_app_link_sends_no_line(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A IB_ITEM("1082", "br9", "0000000a:A", "")));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    firc_tunrun_refresh_inbounds(f.run);
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A, stdin_of(&f, "tunvless0"));
    ASSERT_STR_EQ("not-lan", ib_state(&f, 1082));
    ASSERT_EQ(1, journal_at(FIRC_LOG_WARN, "tunvless0", "inbound :1082: br9 is not a LAN interface of app.link"));
    fx_down(&f);
    PASS();
}

/* catches: an app.link entry the firmware calls a WAN listened on */
TEST a_wan_listen_sends_no_line(void)
{
    static fx_t f;
    g_link_wan[0] = true;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", KT_FIRST, 3000));
    firc_tunrun_refresh_inbounds(f.run);
    run_ms(&f, 300);
    ASSERT_STR_EQ(KT_FIRST, stdin_of(&f, "tunvless0"));
    ASSERT_STR_EQ("not-lan", ib_state(&f, 1081));
    ASSERT_EQ(1, journal_at(FIRC_LOG_WARN, "tunvless0", "inbound :1081: lo is not a LAN interface of app.link"));
    fx_down(&f);
    PASS();
}

static bool first_link_is_wan(const char *const *link, size_t n, bool *wan, void *ud)
{
    (*(int *)ud)++;
    if (n > 0 && strcmp(link[0], "lo") == 0) { wan[0] = true; }
    return true;
}

/* catches: the WAN roles read at start (a blocking RCI round), read again per inbound, or their answer ignored */
TEST the_wan_roles_are_read_once_when_an_inbound_is_first_judged(void)
{
    static fx_t f;
    g_wan_calls = 0;
    g_wan_fn = first_link_is_wan;
    ASSERT(fx_up(&f, 0));
    int at_start = g_wan_calls;
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", KT_FIRST, 3000));
    firc_tunrun_refresh_inbounds(f.run);
    firc_tunrun_refresh_inbounds(f.run);
    run_ms(&f, 300);
    ASSERT_EQm("not at start", 0, at_start);
    ASSERT_EQm("once", 1, g_wan_calls);
    ASSERT_STR_EQ("not-lan", ib_state(&f, 1081));
    fx_down(&f);
    PASS();
}

/* catches: the WAN roles read for a tunnel with no inbound (the start blocking again on any tunnel) */
TEST no_inbound_reads_no_wan_roles(void)
{
    static fx_t f;
    g_wan_calls = 0;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", KT_FIRST, 3000));
    firc_tunrun_refresh_inbounds(f.run);
    run_ms(&f, 300);
    ASSERT_EQ(0, g_wan_calls);
    fx_down(&f);
    PASS();
}

/* catches: an empty command sent where no line ever was, or a listen moved into app.link journalled as a node back */
TEST a_listen_moved_into_app_link_sends_its_line_quietly(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_HEAD IB_ITEM("1081", "br9", "0000000a:A", "")));
    ASSERT(run_until_tail(&f, "tunvless0", KT_FIRST, 3000));
    run_ms(&f, 300);
    ASSERT_STR_EQ(KT_FIRST, stdin_of(&f, "tunvless0"));
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", KT_FIRST IB_SENT_A, 2000));
    ASSERT_EQ(0, journal_all("is back"));
    fx_down(&f);
    PASS();
}

static bool ib_state_is(fx_t *f, const void *arg);

/* catches: an event for a port with no line in the last command changing an inbound fircd itself decided on */
TEST an_event_for_a_port_without_a_line_is_ignored(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER",
           "{\"type\":\"inbound\",\"port\":1082,\"state\":\"up\",\"why\":\"\"}\n"
           "{\"type\":\"ibytes\",\"port\":1082,\"rx\":9,\"tx\":9}\n"
           "{\"type\":\"inbound\",\"port\":1081,\"state\":\"up\",\"why\":\"\"}",
           1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A IB_ITEM("1082", "br9", "0000000a:A", "")));
    static const char *const up[] = {"1081", "up"};
    bool was_up = run_until(&f, ib_state_is, up, 3000);
    unsetenv("FAKE_AFTER");
    ASSERT(was_up);
    ASSERT_STR_EQ("not-lan", ib_state(&f, 1082));
    ASSERT_EQ(0u, (unsigned)ib_of(&f, 1082)->rx);
    fx_down(&f);
    PASS();
}

#define IB_THREE IB_A IB_ITEM("1082", "lo", "0000000a:A", "") IB_ITEM("1083", "lo", "0000000a:A", "")

/* catches: the sources parsed once per inbound on the loop thread instead of once per refresh */
TEST one_refresh_parses_once_for_three_inbounds(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_THREE));
    ASSERT(run_until_tail(&f, "tunvless0", "127.0.0.1:1083 - - " LINK_A "\n\n", 3000));
    size_t before = firc_tun_nodes_parses_for_test();
    firc_tunrun_refresh_inbounds(f.run);
    ASSERT_EQ_FMT((size_t)1, firc_tun_nodes_parses_for_test() - before, "%zu");
    fx_down(&f);
    PASS();
}

/* catches: an apply parsing again for the inbounds from the start of the child it spawns, besides its own refresh */
TEST an_apply_parses_once_for_the_list_and_once_for_inbounds(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    size_t before = firc_tun_nodes_parses_for_test();
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_THREE));
    ASSERT_EQ_FMT((size_t)2, firc_tun_nodes_parses_for_test() - before, "%zu");
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 3000));
    fx_down(&f);
    PASS();
}

/* catches: a failed lookup read as a gone node, sending a dash line and a gone warning */
TEST a_failed_lookup_keeps_what_was_sent(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"inbound\",\"port\":1081,\"state\":\"up\",\"why\":\"\"}", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    static const char *const up[] = {"1081", "up"};
    bool was_up = run_until(&f, ib_state_is, up, 3000);
    unsetenv("FAKE_AFTER");
    ASSERT(was_up);
    firc_tun_nodes_set_fail_for_test(true);
    firc_tunrun_refresh_inbounds(f.run);
    firc_tun_nodes_set_fail_for_test(false);
    run_ms(&f, 200);
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A, stdin_of(&f, "tunvless0"));
    ASSERT_STR_EQ("up", ib_state(&f, 1081));
    ASSERT_EQ(0, journal_all("is gone"));
    fx_down(&f);
    PASS();
}

/* catches: an inbound edit counted as a node change, sending nodes or restarting tunvless, or a password journalled */
TEST an_inbound_change_sends_no_nodes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    uint64_t before = firc_tunrun_start_seq(f.run);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_HEAD IB_ITEM("1081", "lo", "0000000a:A", ", user: alice, password: s3cret")));
    ASSERT(run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1081 alice s3cret " LINK_A "\n\n", 2000));
    ASSERT(strstr(stdin_of(&f, "tunvless0"), "nodes\n") == NULL);
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    ASSERT(firc_tunrun_updated(f.run, "a") <= before);
    ASSERT_EQ(0, journal_all("s3cret"));
    fx_down(&f);
    PASS();
}

/* catches: an interface without an IPv4 sent with an empty or zero address instead of left out */
TEST an_interface_without_ipv4_is_no_address(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A IB_ITEM("1082", "firc-noip0", "0000000a:A", "")));
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A, 3000));
    firc_tunrun_refresh_inbounds(f.run);
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A, stdin_of(&f, "tunvless0"));
    ASSERT_STR_EQ("no-address", ib_state(&f, 1082));
    ASSERT_EQ(1, journal_at(FIRC_LOG_WARN, "tunvless0", "inbound :1082: firc-noip0 has no IPv4 address"));
    fx_down(&f);
    PASS();
}

static bool ib_state_is(fx_t *f, const void *arg)
{
    const char *const *w = arg;
    return strcmp(ib_state(f, (uint16_t)atoi(w[0])), w[1]) == 0;
}

/* catches: a busy port left out of the journal, journalled at another level or as fircd's, or its state not kept */
TEST busy_event_is_an_error_line(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER",
           "{\"type\":\"inbound\",\"port\":1081,\"state\":\"busy\",\"why\":\"address in use\"}\n"
           "{\"type\":\"inbound\",\"port\":1081,\"state\":\"busy\",\"why\":\"address in use\"}",
           1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    static const char *const want[] = {"1081", "busy"};
    bool busy = run_until(&f, ib_state_is, want, 3000);
    run_ms(&f, 100);
    unsetenv("FAKE_AFTER");
    ASSERT(busy);
    ASSERT_STR_EQ("address in use", ib_of(&f, 1081)->why);
    ASSERT_EQ(1, journal_at(FIRC_LOG_ERROR, "tunvless0", "inbound :1081 on lo: port is busy"));
    fx_down(&f);
    PASS();
}

/* catches: a port that lost the bind race left busy until restart because an unchanged refresh sends nothing */
TEST a_busy_inbound_is_sent_again_on_an_unchanged_refresh(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"inbound\",\"port\":1081,\"state\":\"busy\",\"why\":\"address in use\"}", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    static const char *const want[] = {"1081", "busy"};
    bool busy = run_until(&f, ib_state_is, want, 3000);
    unsetenv("FAKE_AFTER");
    ASSERT(busy);
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A, stdin_of(&f, "tunvless0"));
    firc_tunrun_refresh_inbounds(f.run);
    ASSERT(run_until_tail(&f, "tunvless0", IB_SENT_A IB_SENT_A, 2000));
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A IB_SENT_A, stdin_of(&f, "tunvless0"));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: every unattended retry of a still-busy port journalling the error again */
TEST a_still_busy_inbound_is_journalled_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"inbound\",\"port\":1081,\"state\":\"busy\",\"why\":\"address in use\"}", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    static const char *const want[] = {"1081", "busy"};
    bool busy = run_until(&f, ib_state_is, want, 3000);
    unsetenv("FAKE_AFTER");
    ASSERT(busy);
    for (int r = 0; r < 3; r++) {
        firc_tunrun_refresh_inbounds(f.run);
        ASSERT_STR_EQ("busy", ib_of(&f, 1081)->state);
        run_ms(&f, 100);
    }
    ASSERT_STR_EQ(KT_FIRST IB_SENT_A IB_SENT_A IB_SENT_A IB_SENT_A, stdin_of(&f, "tunvless0"));
    ASSERT_STR_EQ("busy", ib_of(&f, 1081)->state);
    ASSERT_EQ(1, journal_at(FIRC_LOG_ERROR, "tunvless0", "inbound :1081 on lo: port is busy"));
    fx_down(&f);
    PASS();
}

/* catches: a changed inbound that is busy again kept silent as if it were only a retry */
TEST a_changed_busy_inbound_is_journalled_again(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"inbound\",\"port\":1081,\"state\":\"busy\",\"why\":\"address in use\"}", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    static const char *const want[] = {"1081", "busy"};
    bool busy = run_until(&f, ib_state_is, want, 3000);
    unsetenv("FAKE_AFTER");
    ASSERT(busy);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_HEAD IB_ITEM("1081", "lo", "0000000a:A", ", user: bob, password: pw")));
    ASSERT(run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1081 bob pw " LINK_A "\n\n", 2000));
    ASSERT(run_until(&f, ib_state_is, want, 2000));
    run_ms(&f, 100);
    ASSERT_EQ(2, journal_at(FIRC_LOG_ERROR, "tunvless0", "inbound :1081 on lo: port is busy"));
    fx_down(&f);
    PASS();
}

/* catches: a busy port that a retry freed kept busy */
TEST a_busy_inbound_comes_up_on_a_retry(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"inbound\",\"port\":1081,\"state\":\"busy\",\"why\":\"address in use\"}", 1);
    setenv("FAKE_IB_AGAIN", "{\"type\":\"inbound\",\"port\":1081,\"state\":\"up\",\"why\":\"\"}", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    static const char *const busy_w[] = {"1081", "busy"};
    bool busy = run_until(&f, ib_state_is, busy_w, 3000);
    unsetenv("FAKE_AFTER");
    unsetenv("FAKE_IB_AGAIN");
    ASSERT(busy);
    firc_tunrun_refresh_inbounds(f.run);
    static const char *const up_w[] = {"1081", "up"};
    ASSERT(run_until(&f, ib_state_is, up_w, 2000));
    ASSERT_STR_EQ("", ib_of(&f, 1081)->why);
    fx_down(&f);
    PASS();
}

static bool ib_rx_is(fx_t *f, const void *arg)
{
    const firc_tun_ib_state_t *s = ib_of(f, 1081);
    return s != NULL && s->rx == *(const uint64_t *)arg;
}

/* catches: bytes replacing instead of adding, added to the wrong port, or an up event ignored */
TEST ibytes_sum_per_port(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER",
           "{\"type\":\"ibytes\",\"port\":1081,\"rx\":100,\"tx\":5}\n"
           "{\"type\":\"ibytes\",\"port\":1082,\"rx\":7,\"tx\":1}\n"
           "{\"type\":\"ibytes\",\"port\":1081,\"rx\":50,\"tx\":3}\n"
           "{\"type\":\"inbound\",\"port\":1081,\"state\":\"up\",\"why\":\"\"}",
           1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A IB_ITEM("1082", "lo", "0000000a:A", "")));
    static const uint64_t want = 150;
    bool summed = run_until(&f, ib_rx_is, &want, 3000);
    run_ms(&f, 100);
    unsetenv("FAKE_AFTER");
    ASSERT(summed);
    ASSERT_EQ(150u, (unsigned)ib_of(&f, 1081)->rx);
    ASSERT_EQ(8u, (unsigned)ib_of(&f, 1081)->tx);
    ASSERT_EQ(7u, (unsigned)ib_of(&f, 1082)->rx);
    ASSERT_EQ(1u, (unsigned)ib_of(&f, 1082)->tx);
    ASSERT_STR_EQ("up", ib_state(&f, 1081));
    ASSERT_STR_EQ("starting", ib_state(&f, 1082));
    fx_down(&f);
    PASS();
}

/* catches: a space, a percent sign or a lone dash in user or password sent raw, which splits or empties the field */
TEST user_with_space_is_percent_encoded(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_HEAD IB_ITEM("1081", "lo", "0000000a:A", ", user: \"s t\", password: \"p%w\"")
                                               IB_ITEM("1082", "lo", "0000000a:A", ", user: \"-\", password: \"-\"")));
    ASSERT(run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1081 s%20t p%25w " LINK_A "\n127.0.0.1:1082 %2D %2D " LINK_A "\n\n", 3000));
    fx_down(&f);
    PASS();
}

TEST a_child_that_died_shows_its_inbounds_starting(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"inbound\",\"port\":1081,\"state\":\"up\",\"why\":\"\"}", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    static const char *const up[] = {"1081", "up"};
    bool was_up = run_until(&f, ib_state_is, up, 3000);
    unsetenv("FAKE_AFTER");
    ASSERT(was_up);
    pid_t pid = last_pid(&f, "tunvless0");
    ASSERT(pid > 0 && signal_child(pid, SIGKILL) == 0);
    static const char *const starting[] = {"1081", "starting"};
    ASSERT(run_until(&f, ib_state_is, starting, 2000));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

/* catches: an inbound's bytes and state left at its old index when a save puts another inbound before it */
TEST inbound_state_follows_its_port_across_a_save(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    setenv("FAKE_AFTER", "{\"type\":\"ibytes\",\"port\":1081,\"rx\":100,\"tx\":5}", 1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    static const uint64_t want = 100;
    bool counted = run_until(&f, ib_rx_is, &want, 3000);
    unsetenv("FAKE_AFTER");
    ASSERT(counted);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_HEAD IB_ITEM("1080", "lo", "0000000a:A", "") IB_ITEM("1081", "lo", "0000000a:A", "")));
    ASSERT_EQ(100u, (unsigned)ib_of(&f, 1081)->rx);
    ASSERT_EQ(0u, (unsigned)ib_of(&f, 1080)->rx);
    fx_down(&f);
    PASS();
}

/* catches: a port rebound to another gone node kept silent because the old node was already reported gone */
TEST a_gone_port_rebound_to_another_gone_node_warns_again(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN_Z(IB_A));
    ASSERT(run_until_tail(&f, "tunvless0", "inbounds\n127.0.0.1:1081 - - -\n\n", 3000));
    apply_yaml(&f, "tunnels:\n" KT_TUN_Z(IB_HEAD IB_ITEM("1081", "lo", "0000000a:Y", "")));
    ASSERT_EQ(1, journal_at(FIRC_LOG_WARN, "tunvless0", "inbound :1081: node 0000000a:A is gone"));
    ASSERT_EQ(1, journal_at(FIRC_LOG_WARN, "tunvless0", "inbound :1081: node 0000000a:Y is gone"));
    fx_down(&f);
    PASS();
}

/* catches: a disabled tunnel's inbounds reported as starting or with a stale state */
TEST a_disabled_tunnel_s_inbounds_are_off(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    ib_env(&f);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", "    enable: false\n" IB_A));
    firc_tunrun_refresh_inbounds(f.run);
    ASSERT_STR_EQ("off", ib_state(&f, 1081));
    fx_down(&f);
    PASS();
}

static void apply_file(fx_t *f, const char *path, const char *doc)
{
    FILE *fp = fopen(path, "we");
    if (fp == NULL) {
        return;
    }
    fputs(doc, fp);
    fclose(fp);
    chmod(path, 0600);
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    if (firc_tunnels_load_file(&t, path, &e) != FIRC_OK) {
        fprintf(stderr, "config: %s: %s\n", e.where, e.why);
        return;
    }
    (void)firc_tunrun_apply(f->run, &t);
    firc_tunnels_free(&t);
}

static bool order_has(fx_t *f, const void *arg)
{
    const firc_tunnels_t *cur = firc_tunrun_config(f->run);
    return cur->n >= 1 && cur->t[0].n_order == *(const size_t *)arg && cur->t[0].n_exclude == 0;
}

/* catches: a refresh that leaves a renamed node's key in order or exclude, keeps it in the file, writes the file when nothing went, is not 0600, refuses its own earlier write, or prunes a disabled tunnel by another uplink's body */
TEST a_refresh_drops_keys_its_body_no_longer_gives_and_writes_the_file(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    static sub_srv_t srv;
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@b.example:443?security=none#B\n"
               "vless://" U "@c.example:443?security=none#C\n");
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    ASSERT(g_subs != NULL);
    char path[128];
    snprintf(path, sizeof path, "%s/tunnels.yaml", f.dir);
    firc_tunrun_set_path(f.run, path);
    firc_event_reset_for_test();
    static const char doc[] = "tunnels:\n" XY_TUN("a", "0", "x", "    order: [\"00000000:B\", \"00000000:A\", \"00000000:C\"]\n"
                                                                   "    exclude: [\"00000000:B\"]\n")
        XY_TUN("b", "1", "x", "    enable: false\n    uplink: \"iface:lo\"\n    order: [\"00000001:B\"]\n");
    apply_file(&f, path, doc);
    int s0 = run_until_starts(&f, "tunvless0", 1, 3000);
    char first[2048];
    slurp(path, first, sizeof first);
    int before_write = strcmp(first, doc);
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@c.example:443?security=none#C\n");
    firc_err_t rc = firc_tunsubs_refresh(g_subs, "a");
    size_t two = 2;
    bool pruned = run_until(&f, order_has, &two, 3000);
    char mid[2048];
    slurp(path, mid, sizeof mid);
    set_x_body("vless://" U "@a.example:443?security=none#A\n");
    firc_err_t rc2 = firc_tunsubs_refresh(g_subs, "a");
    size_t one = 1;
    bool pruned2 = run_until(&f, order_has, &one, 3000);
    sub_srv_stop(&srv);
    char buf[2048];
    slurp(path, buf, sizeof buf);
    struct stat st;
    int sr = stat(path, &st);
    unlink(path);
    ASSERT_EQ(1, s0);
    ASSERT_EQ(0, before_write);
    ASSERT_EQ(FIRC_OK, rc);
    ASSERT(pruned);
    ASSERT(strstr(mid, "00000000:B") == NULL && strstr(mid, "00000000:C") != NULL);
    ASSERT_EQ(FIRC_OK, rc2);
    ASSERT(pruned2);
    ASSERT_STR_EQ("00000000:A", firc_tunrun_config(f.run)->t[0].order[0]);
    ASSERT_EQ_FMT((size_t)1, firc_tunrun_config(f.run)->t[1].n_order, "%zu");
    ASSERT_EQ(0, sr);
    ASSERT_EQ(0600u, (unsigned)(st.st_mode & 0777));
    ASSERT(strstr(buf, "00000000:A") != NULL);
    ASSERT(strstr(buf, "00000000:B") == NULL);
    ASSERT(strstr(buf, "00000000:C") == NULL);
    ASSERT(strstr(buf, "exclude") == NULL);
    ASSERT_EQ(1, journal_all("tunnel a: dropped 2 keys no source gives any more"));
    fx_down(&f);
    PASS();
}

/* catches: the refresh path writing over a hand edit made since the file was loaded, or saying nothing about it */
TEST a_refresh_leaves_a_hand_edited_file_alone(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    static sub_srv_t srv;
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@b.example:443?security=none#B\n");
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    ASSERT(g_subs != NULL);
    char path[128];
    snprintf(path, sizeof path, "%s/tunnels.yaml", f.dir);
    firc_tunrun_set_path(f.run, path);
    static const char doc[] = "tunnels:\n" XY_TUN("a", "0", "x", "    order: [\"00000000:B\", \"00000000:A\"]\n");
    apply_file(&f, path, doc);
    int s0 = run_until_starts(&f, "tunvless0", 1, 3000);
    static const char edited[] = "# by hand\ntunnels:\n" XY_TUN("a", "0", "x", "    order: [\"00000000:B\", \"00000000:A\"]\n");
    FILE *fp = fopen(path, "we");
    ASSERT(fp != NULL);
    fputs(edited, fp);
    fclose(fp);
    firc_event_reset_for_test();
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@c.example:443?security=none#C\n");
    firc_err_t rc = firc_tunsubs_refresh(g_subs, "a");
    size_t one = 1;
    bool pruned = run_until(&f, order_has, &one, 3000);
    sub_srv_stop(&srv);
    char buf[2048];
    slurp(path, buf, sizeof buf);
    unlink(path);
    ASSERT_EQ(1, s0);
    ASSERT_EQ(FIRC_OK, rc);
    ASSERT(pruned);
    ASSERT_STR_EQ(edited, buf);
    ASSERT_EQ(1, journal_all("tunnels.yaml changed on disk since it was loaded; stale node keys not removed, reload to apply"));
    fx_down(&f);
    PASS();
}

/* catches: dropping keys restarting or updating a tunnel whose sent list stays the same */
TEST pruning_alone_does_not_restart_the_tunnel(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    static sub_srv_t srv;
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@h.example:443?security=none#H\n");
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    ASSERT(g_subs != NULL);
    apply_yaml(&f, "tunnels:\n" XY_TUN("a", "0", "x", "    filter: \"^A$\"\n    order: [\"00000000:A\"]\n"
                                                      "    exclude: [\"00000000:H\"]\n"));
    int s0 = run_until_starts(&f, "tunvless0", 1, 3000);
    uint64_t before = firc_tunrun_start_seq(f.run);
    set_x_body("vless://" U "@a.example:443?security=none#A\nvless://" U "@h.example:443?security=none#H2\n");
    firc_err_t rc = firc_tunsubs_refresh(g_subs, "a");
    size_t one = 1;
    bool pruned = run_until(&f, order_has, &one, 3000);
    run_ms(&f, 300);
    sub_srv_stop(&srv);
    ASSERT_EQ(1, s0);
    ASSERT_EQ(FIRC_OK, rc);
    ASSERT(pruned);
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    ASSERT(firc_tunrun_started(f.run, "a") <= before);
    ASSERT(firc_tunrun_updated(f.run, "a") <= before);
    fx_down(&f);
    PASS();
}

TEST an_event_on_another_interface_restarts_a_starved_tunnel(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":60}", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    firc_tunrun_net_event(f.run, "eth0");
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 1000));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 6000));
    fx_down(&f);
    PASS();
}

TEST an_event_with_no_name_is_a_network_change(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":60}", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    firc_tunrun_net_event(f.run, NULL);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 1000));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 6000));
    fx_down(&f);
    PASS();
}

TEST an_event_on_a_tunnel_s_own_device_is_not_a_network_change(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":60}", 1);
    apply_yaml(&f, AB_LINKS);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    firc_tunrun_net_event(f.run, "tunvless0");
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 6000));
    fx_down(&f);
    PASS();
}

TEST an_event_on_another_tunnel_s_device_is_not_a_network_change(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":60}", 1);
    apply_yaml(&f, AB_LINKS "  - id: b\n    device: tunvless1\n    sources:\n"
                            "      - id: 0000000c\n        link: \"vless://" U "@c.example:443?security=none#C\"\n");
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "b", FIRC_TUN_ST_NO_NODE, 3000));
    ASSERT_EQ(1, starts_of(&f, "tunvless0"));
    ASSERT_EQ(1, starts_of(&f, "tunvless1"));
    firc_tunrun_net_event(f.run, "tunvless1");
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 6000));
    ASSERT_EQ(1, starts_of(&f, "tunvless1"));
    fx_down(&f);
    PASS();
}

#define FB_V(id, n, src) "  - id: " id "\n    device: tunvless" n "\n    sources:\n      - id: " src "\n        link: \"vless://" U "@" id ".example:443?security=none#A\"\n"
#define FB_VOFF(id, n, src) "  - id: " id "\n    device: tunvless" n "\n    enable: false\n    sources:\n      - id: " src "\n        link: \"vless://" U "@" id ".example:443?security=none#A\"\n"
#define FB_D(fb) DS_TUN("d", "0", "    desyncFallback: \"" fb "\"\n")
#define FB_READY0 "{\"type\":\"ready\",\"dev\":\"tunvless0\",\"tcpPort\":3600}"
#define FB_UP(n) "{\"type\":\"ready\",\"dev\":\"tunvless" n "\"}\n{\"type\":\"active\",\"nodes\":[\"A\"]}"
#define FB_NO_NODE "{\"type\":\"no_node\",\"retry\":60}"

static unsigned fb_index(const char *name)
{
    static const struct {
        const char *name;
        unsigned index;
    } k[] = {{"lo", 1}, {"ppp0", 5}, {"eth3", 7}, {"tunvless1", 21}, {"tunvless2", 22}};
    for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
        if (strcmp(k[i].name, name) == 0) {
            return k[i].index;
        }
    }
    return 0;
}

static void fb_env(fx_t *f)
{
    setenv("FAKE_MODE", "runs", 1);
    setenv("FAKE_STDIN_DIR", f->dir, 1);
    setenv("FAKE_PID_DIR", f->dir, 1);
    setenv("FAKE_DEV_tunvless0", FB_READY0, 1);
    setenv("FAKE_DEV_tunvless1", FB_UP("1"), 1);
    setenv("FAKE_DEV_tunvless2", FB_UP("2"), 1);
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    firc_rtnl_set_nametoindex_for_test(fb_index);
    firc_tunrun_set_indextoname_for_test(ds_indextoname);
}

static pid_t pid_of(fx_t *f, const char *dev)
{
    char path[128], buf[32];
    snprintf(path, sizeof path, "%s/%s.pid", f->dir, dev);
    slurp(path, buf, sizeof buf);
    return (pid_t)atoi(buf);
}

static bool pid_moved(fx_t *f, const void *arg)
{
    pid_t now = pid_of(f, "tunvless0");
    return now > 0 && now != *(const pid_t *)arg;
}

static bool dsy_seen(fx_t *f, const void *arg)
{
    (void)arg;
    return firc_tunrun_desync_count(f->run, "d") == 1;
}

static size_t dfb_routes(fx_t *f, uint16_t type, uint32_t oif)
{
    static fake_rtnl_msg_t m[256];
    size_t n = fake_rtnl_messages(f->kernel, m, 256), c = 0;
    for (size_t i = 0; i < n && i < 256; i++) {
        if (m[i].type == type && m[i].family == AF_INET && m[i].table == START && m[i].rtm_type == RTN_UNICAST &&
            m[i].oif == oif) {
            c++;
        }
    }
    return c;
}

static bool bytes_rx_is(fx_t *f, const void *arg)
{
    uint64_t rx = 0, tx = 0;
    return firc_tunrun_ktcp_bytes(f->run, "tunvless1", &rx, &tx) && rx == *(const uint64_t *)arg;
}

TEST no_fallback_no_dfb_field_same_argv(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 3000));
    firc_tunrun_refresh_uplinks(f.run, NULL);
    firc_tunrun_net_event(f.run, "ppp0");
    run_ms(&f, 2600);
    ASSERT_STR_EQ("\npinall\n\nmapall\n\n", stdin_of(&f, "tunvless0"));
    char buf[1024];
    slurp(f.argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n-d\ntunvless0\n-a\n203.0.113.1/32\n--tcp-port\n3600\n--desync\n--desync-mem\n"
                  FIRC_TUNNELS_CACHE_DIR "/d.desync\n--desync-strategies\n" FIRC_STRATEGIES_DIR "\n"
                  "--desync-blobs\n" FIRC_STRATEGY_FILES_DIR "\n",
                  buf);
    ASSERT_EQ_FMT(0u, field_of(&f, "dfb:d"), "%u");
    ASSERT_EQ_FMT((size_t)0, fake_rtnl_count(f.kernel, RTM_NEWRULE, 0), "%zu");
    ASSERT_EQ_FMT((size_t)0, fake_rtnl_count(f.kernel, RTM_NEWROUTE, 0), "%zu");
    ASSERT_FALSE(firc_tunrun_fallback_up(f.run, "d"));
    fx_down(&f);
    PASS();
}

TEST same_config_reapplied_keeps_the_pid(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    apply_yaml(&f, "tunnels:\n" FB_D("iface:eth3"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    pid_t pid = pid_of(&f, "tunvless0");
    ASSERT(pid > 0);
    apply_yaml(&f, "tunnels:\n" FB_D("iface:eth3"));
    run_ms(&f, 500);
    ASSERT_EQ(pid, pid_of(&f, "tunvless0"));
    ASSERT(argv_has(&f, "--desync-fallback-mark"));
    ASSERT(argv_has(&f, "0x10000"));
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET), "%zu");
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nfallback up\n", stdin_of(&f, "tunvless0"));
    ASSERT(firc_tunrun_fallback_up(f.run, "d"));
    fx_down(&f);
    PASS();
}

TEST desync_fallback_set_or_unset_restarts_the_child(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until_tail(&f, "tunvless0", "mapall\n\n", 3000));
    ASSERT_FALSE(argv_has(&f, "--desync-fallback-mark"));
    pid_t first = pid_of(&f, "tunvless0");
    apply_yaml(&f, "tunnels:\n" FB_D("iface:eth3"));
    ASSERT(run_until(&f, pid_moved, &first, 3000));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    ASSERT(argv_has(&f, "--desync-fallback-mark"));
    ASSERT(argv_has(&f, "0x10000"));
    ASSERT_EQ_FMT(1u, field_of(&f, "dfb:d"), "%u");
    pid_t second = pid_of(&f, "tunvless0");
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    ASSERT(run_until(&f, pid_moved, &second, 3000));
    const dev_text_t plain = {"tunvless0", "\npinall\n\nmapall\n\n"};
    ASSERT(run_until(&f, stdin_is, &plain, 3000));
    ASSERT_FALSE(argv_has(&f, "--desync-fallback-mark"));
    ASSERT_EQ_FMT((size_t)1, run_until_dels(&f, 1, 3000), "%zu");
    ASSERT_EQ_FMT(0u, field_of(&f, "dfb:d"), "%u");
    fx_down(&f);
    PASS();
}

TEST target_change_moves_the_default_without_restart(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_V("w", "2", "0000000b"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "v", FIRC_TUN_ST_UP, 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "w", FIRC_TUN_ST_UP, 3000));
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_V("w", "2", "0000000b") FB_D("v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 21) >= 1);
    ASSERT_EQ_FMT((size_t)0, dfb_routes(&f, RTM_NEWROUTE, 22), "%zu");
    pid_t pd = pid_of(&f, "tunvless0"), pv = pid_of(&f, "tunvless1"), pw = pid_of(&f, "tunvless2");
    ASSERT(pd > 0 && pv > 0 && pw > 0);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_V("w", "2", "0000000b") FB_D("w"));
    const dev_text_t moved = {"tunvless0", "\npinall\n\nmapall\n\nfallback up\nfallback down\nfallback up\n"};
    ASSERT(run_until(&f, stdin_is, &moved, 3000));
    run_ms(&f, 500);
    ASSERT_EQ(pd, pid_of(&f, "tunvless0"));
    ASSERT_EQ(pv, pid_of(&f, "tunvless1"));
    ASSERT_EQ(pw, pid_of(&f, "tunvless2"));
    ASSERT_EQ_FMT((size_t)1, dfb_routes(&f, RTM_DELROUTE, 21), "%zu");
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 22) >= 1);
    ASSERT_EQ(2, occurrences(stdin_of(&f, "tunvless0"), "fallback up\n"));
    ASSERT_EQ(1, occurrences(stdin_of(&f, "tunvless0"), "fallback down\n"));
    ASSERT(firc_tunrun_fallback_up(f.run, "d"));
    fx_down(&f);
    PASS();
}

TEST a_retarget_with_both_targets_up_sends_down_then_up(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_V("w", "2", "0000000b"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "v", FIRC_TUN_ST_UP, 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "w", FIRC_TUN_ST_UP, 3000));
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_V("w", "2", "0000000b") FB_D("v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    pid_t pd = pid_of(&f, "tunvless0");
    ASSERT(pd > 0);
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nfallback up\n", stdin_of(&f, "tunvless0"));
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_V("w", "2", "0000000b") FB_D("w"));
    const dev_text_t edge = {"tunvless0", "\npinall\n\nmapall\n\nfallback up\nfallback down\nfallback up\n"};
    ASSERT(run_until(&f, stdin_is, &edge, 3000));
    run_ms(&f, 500);
    ASSERT_STR_EQ(edge.text, stdin_of(&f, "tunvless0"));
    ASSERT_EQ(pd, pid_of(&f, "tunvless0"));
    ASSERT(firc_tunrun_fallback_up(f.run, "d"));
    fx_down(&f);
    PASS();
}

TEST dfb_field_kept_across_restart(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    ASSERT_EQ(FIRC_OK, firc_rtnl_seed_mark_field(f.rtnl, "dfb:d", 3));
    apply_yaml(&f, "tunnels:\n" FB_D("iface:eth3"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    ASSERT(argv_has(&f, "0x30000"));
    ASSERT_EQ_FMT(3u, field_of(&f, "dfb:d"), "%u");
    pid_t first = pid_of(&f, "tunvless0");
    firc_tunrun_stop(f.run, 2000);
    firc_tunrun_free(f.run);
    const firc_tunrun_lan_t lan = {g_link, 2, wan_from_globals, &g_wan_calls};
    f.run = firc_tunrun_new(f.loop, f.rtnl, START, FAKE, &lan);
    ASSERT(f.run != NULL);
    apply_yaml(&f, "tunnels:\n" FB_D("iface:eth3"));
    ASSERT(run_until(&f, pid_moved, &first, 3000));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    ASSERT(argv_has(&f, "0x30000"));
    ASSERT_EQ_FMT(3u, field_of(&f, "dfb:d"), "%u");
    fx_down(&f);
    PASS();
}

TEST dfb_field_swept_when_tunnel_gone(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    apply_yaml(&f, "tunnels:\n" FB_D("iface:eth3"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    ASSERT_EQ_FMT(1u, field_of(&f, "dfb:d"), "%u");
    watch(&f, pid_of(&f, "tunvless0"), 0x10000u);
    apply_yaml(&f, "tunnels: []\n");
    ASSERT_EQ_FMT(1u, field_of(&f, "dfb:d"), "%u");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, 0), "%zu");
    ASSERT_EQ_FMT((size_t)1, run_until_dels(&f, 1, 3000), "%zu");
    ASSERT_EQ(0, g_dels_while_alive);
    ASSERT_EQ_FMT(0u, field_of(&f, "dfb:d"), "%u");
    ASSERT_EQ_FMT((size_t)1, dfb_routes(&f, RTM_DELROUTE, 7), "%zu");
    fx_down(&f);
    PASS();
}

TEST fallback_verb_at_target_ready_and_reap(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    setenv("FAKE_DEV_tunvless1", "sleep 0.5\n" FB_UP("1"), 1);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_D("v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nfallback down\nfallback up\n", stdin_of(&f, "tunvless0"));
    ASSERT(firc_tunrun_fallback_up(f.run, "d"));
    pid_t target = pid_of(&f, "tunvless1");
    ASSERT(target > 0);
    signal_child(target, SIGKILL);
    ASSERT(run_until_tail(&f, "tunvless0", "fallback down\n", 3000));
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nfallback down\nfallback up\nfallback down\n", stdin_of(&f, "tunvless0"));
    ASSERT_FALSE(firc_tunrun_fallback_up(f.run, "d"));
    pid_t first = pid_of(&f, "tunvless0");
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "d"));
    ASSERT(run_until(&f, pid_moved, &first, 3000));
    const dev_text_t again = {"tunvless0", "\npinall\n\nmapall\n\nfallback down\n"};
    ASSERT(run_until(&f, stdin_is, &again, 3000));
    fx_down(&f);
    PASS();
}

TEST fallback_down_on_no_node_and_disabled(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    setenv("FAKE_DEV_tunvless1", "sleep 0.5\n" FB_UP("1") "\nsleep 0.5\n" FB_NO_NODE, 1);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_D("v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\nfallback down\n", 4000));
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, status_of(&f, "v"));
    pid_t pd = pid_of(&f, "tunvless0");
    ASSERT(pd > 0);
    setenv("FAKE_DEV_tunvless1", FB_UP("1"), 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback down\nfallback up\n", 4000));
    apply_yaml(&f, "tunnels:\n" FB_VOFF("v", "1", "0000000a") FB_D("v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\nfallback down\n", 3000));
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nfallback down\nfallback up\nfallback down\nfallback up\nfallback down\n",
                  stdin_of(&f, "tunvless0"));
    ASSERT_EQ(pd, pid_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

TEST iface_fallback_follows_link_and_route_token(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    firc_event_reset_for_test();
    fb_env(&f);
    ds_default(&f, 5);
    apply_yaml(&f, "tunnels:\n" FB_D("iface:eth3"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nepoch ppp0\nfallback up\n", stdin_of(&f, "tunvless0"));
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 7) >= 1);
    fake_rtnl_set_link_flags(f.kernel, 0);
    firc_tunrun_link(f.run, "eth3", false);
    ASSERT(run_until_tail(&f, "tunvless0", "fallback down\n", 3000));
    ASSERT_EQ_FMT((size_t)1, dfb_routes(&f, RTM_DELROUTE, 7), "%zu");
    fake_rtnl_set_link_flags(f.kernel, IFF_UP | IFF_POINTOPOINT);
    firc_tunrun_refresh_uplinks(f.run, "eth3");
    ASSERT(run_until_tail(&f, "tunvless0", "fallback down\nfallback up\n", 3000));
    fake_rtnl_clear_routes(f.kernel);
    ds_default(&f, 7);
    firc_tunrun_net_event(f.run, "ppp0");
    ASSERT(run_until_tail(&f, "tunvless0", "epoch eth3\nfallback down\n", 4000));
    ASSERT_EQ_FMT((size_t)2, dfb_routes(&f, RTM_DELROUTE, 7), "%zu");
    ASSERT_EQ(1, journal_from("tunvless0", "desync fallback eth3 is the route of d, counted as down"));
    firc_tunrun_refresh_uplinks(f.run, NULL);
    run_ms(&f, 200);
    ASSERT_EQ(1, journal_from("tunvless0", "desync fallback eth3 is the route of d, counted as down"));
    fake_rtnl_clear_routes(f.kernel);
    ds_default(&f, 5);
    firc_tunrun_net_event(f.run, "ppp0");
    ASSERT(run_until_tail(&f, "tunvless0", "epoch ppp0\nfallback up\n", 4000));
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nepoch ppp0\nfallback up\nfallback down\nfallback up\nepoch eth3\nfallback down\n"
                  "epoch ppp0\nfallback up\n",
                  stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

TEST a_recreated_target_is_up_again_with_its_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    setenv("FAKE_DEV_tunvless1", "sleep 0.5\n" FB_UP("1"), 1);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_D("v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    size_t written = dfb_routes(&f, RTM_NEWROUTE, 21);
    ASSERT(written >= 1);
    setenv("FAKE_DEV_tunvless1", FB_UP("1"), 1);
    fake_rtnl_set_link_flags(f.kernel, 0);
    pid_t target = pid_of(&f, "tunvless1");
    ASSERT(target > 0);
    signal_child(target, SIGKILL);
    ASSERT(run_until_tail(&f, "tunvless0", "fallback down\n", 3000));
    ASSERT_EQ_FMT((size_t)1, dfb_routes(&f, RTM_DELROUTE, 21), "%zu");
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "v"));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "v", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 200);
    ASSERT_STR_EQ("\npinall\n\nmapall\n\nfallback down\nfallback up\nfallback down\n", stdin_of(&f, "tunvless0"));
    ASSERT_EQ_FMT(written, dfb_routes(&f, RTM_NEWROUTE, 21), "%zu");
    ASSERT_FALSE(firc_tunrun_fallback_up(f.run, "d"));
    fake_rtnl_set_link_flags(f.kernel, IFF_UP | IFF_POINTOPOINT);
    firc_tunrun_refresh_uplinks(f.run, "tunvless1");
    ASSERT(run_until_tail(&f, "tunvless0", "fallback down\nfallback up\n", 3000));
    ASSERT_EQ_FMT(written + 1, dfb_routes(&f, RTM_NEWROUTE, 21), "%zu");
    ASSERT(firc_tunrun_fallback_up(f.run, "d"));
    fx_down(&f);
    PASS();
}

TEST another_tunnels_active_writes_no_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    setenv("FAKE_DEV_tunvless2", "sleep 1\n" FB_UP("2"), 1);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_V("w", "2", "0000000b") FB_D("v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    size_t written = dfb_routes(&f, RTM_NEWROUTE, 21);
    ASSERT(written >= 1);
    ASSERT(status_of(&f, "w") != FIRC_TUN_ST_UP);
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "w", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 100);
    ASSERT_EQ_FMT(written, dfb_routes(&f, RTM_NEWROUTE, 21), "%zu");
    ASSERT_EQ(1, occurrences(stdin_of(&f, "tunvless0"), "fallback up\n"));
    fx_down(&f);
    PASS();
}

TEST disabling_the_desync_tunnel_releases_its_dfb_after_the_reap(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    apply_yaml(&f, "tunnels:\n" FB_D("iface:eth3"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    ASSERT_EQ_FMT(1u, field_of(&f, "dfb:d"), "%u");
    watch(&f, pid_of(&f, "tunvless0"), 0x10000u);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", "    enable: false\n    desyncFallback: \"iface:eth3\"\n"));
    ASSERT_EQ_FMT(1u, field_of(&f, "dfb:d"), "%u");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, 0), "%zu");
    ASSERT_EQ_FMT((size_t)1, run_until_dels(&f, 1, 3000), "%zu");
    ASSERT_EQ(0, g_dels_while_alive);
    ASSERT_EQ_FMT(0u, field_of(&f, "dfb:d"), "%u");
    ASSERT_FALSE(firc_tunrun_fallback_up(f.run, "d"));
    fx_down(&f);
    PASS();
}

TEST dfb_sync_ignores_other_events(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    fb_env(&f);
    setenv("FAKE_DEV_tunvless1",
           FB_UP("1") "\nsleep 1\n"
                      "{\"type\":\"ibytes\",\"port\":1081,\"rx\":1,\"tx\":2}\n"
                      "{\"type\":\"inbound\",\"port\":1081,\"state\":\"up\"}\n"
                      "{\"type\":\"node_down\",\"node\":\"A\",\"why\":\"x\"}\n"
                      "{\"type\":\"node_up\",\"node\":\"A\"}\n"
                      "{\"type\":\"bytes\",\"rx\":7,\"tx\":9}",
           1);
    setenv("FAKE_DEV_tunvless0", FB_READY0 "\nsleep 1\n"
                                 "{\"type\":\"dsy\",\"key\":\"x.example\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":1,\"keys\":1}",
           1);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") FB_D("v"));
    ASSERT(run_until_tail(&f, "tunvless0", "fallback up\n", 3000));
    size_t written = dfb_routes(&f, RTM_NEWROUTE, 21);
    char before[sizeof g_in];
    snprintf(before, sizeof before, "%s", stdin_of(&f, "tunvless0"));
    uint64_t rx = 7;
    ASSERT(run_until(&f, bytes_rx_is, &rx, 3000));
    ASSERT(run_until(&f, dsy_seen, NULL, 3000));
    run_ms(&f, 100);
    ASSERT_EQ_FMT(written, dfb_routes(&f, RTM_NEWROUTE, 21), "%zu");
    ASSERT_STR_EQ(before, stdin_of(&f, "tunvless0"));
    fx_down(&f);
    PASS();
}

typedef struct {
    int n;
    char url[8][64];
    int ok[8];
    char dev[16];
} svc_seen_t;

static svc_seen_t g_svc_seen;

static void svc_seen(void *ud, const char *device, const char *url, int ok)
{
    svc_seen_t *s = ud;
    if (s->n < 8) {
        snprintf(s->url[s->n], sizeof s->url[s->n], "%s", url);
        s->ok[s->n] = ok;
        snprintf(s->dev, sizeof s->dev, "%s", device);
    }
    s->n++;
}

static bool svc_seen_at_least(fx_t *f, const void *arg)
{
    (void)f;
    return g_svc_seen.n >= *(const int *)arg;
}

static bool svc_state_is(fx_t *f, const void *arg)
{
    const int *want = arg;
    return firc_tunrun_svc_state(f->run, "tunvless0", "https://a.test/") == *want;
}

#define SVC_A "{\"type\":\"svc\",\"url\":\"https://a.test/\",\"ok\":true}"
#define SVC_B_BAD "{\"type\":\"svc\",\"url\":\"https://b.test/\",\"ok\":false}"
#define SVC_B_OK "{\"type\":\"svc\",\"url\":\"https://b.test/\",\"ok\":true}"

TEST tunrun_svc_state_kept_across_set_change(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    memset(&g_svc_seen, 0, sizeof g_svc_seen);
    firc_tunrun_on_svc(f.run, svc_seen, &g_svc_seen);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"A\"]}\n" SVC_A "\n" SVC_B_BAD, 1);
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_AUTO, NULL, false}};
    apply(&f, s, 1);
    const char *ab[] = {"https://a.test/", "https://b.test/"};
    firc_tunrun_set_svc(f.run, "tunvless0", ab, 2);
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "https://a.test/"));
    int two = 2;
    ASSERT(run_until(&f, svc_seen_at_least, &two, 3000));
    ASSERT_EQ(2, g_svc_seen.n);
    ASSERT_STR_EQ("tunvless0", g_svc_seen.dev);
    ASSERT_STR_EQ("https://a.test/", g_svc_seen.url[0]);
    ASSERT_EQ(1, g_svc_seen.ok[0]);
    ASSERT_STR_EQ("https://b.test/", g_svc_seen.url[1]);
    ASSERT_EQ(0, g_svc_seen.ok[1]);
    ASSERT_EQ(1, firc_tunrun_svc_state(f.run, "tunvless0", "https://a.test/"));
    ASSERT_EQ(0, firc_tunrun_svc_state(f.run, "tunvless0", "https://b.test/"));
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "https://c.test/"));
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless9", "https://a.test/"));
    const char *bc[] = {"https://b.test/", "https://c.test/"};
    firc_tunrun_set_svc(f.run, "tunvless0", bc, 2);
    ASSERT_EQ(0, firc_tunrun_svc_state(f.run, "tunvless0", "https://b.test/"));
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "https://c.test/"));
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "https://a.test/"));
    const char *abc[] = {"https://a.test/", "https://b.test/", "https://c.test/"};
    firc_tunrun_set_svc(f.run, "tunvless0", abc, 3);
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "https://a.test/"));
    ASSERT_EQ(0, firc_tunrun_svc_state(f.run, "tunvless0", "https://b.test/"));
    fx_down(&f);
    PASS();
}

TEST tunrun_svc_state_survives_a_child_restart(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"A\"]}\n" SVC_A, 1);
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_AUTO, NULL, false}};
    apply(&f, s, 1);
    const char *a[] = {"https://a.test/"};
    firc_tunrun_set_svc(f.run, "tunvless0", a, 1);
    int one = 1;
    ASSERT(run_until(&f, svc_state_is, &one, 3000));
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"A\"]}", 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 3000));
    run_ms(&f, 300);
    ASSERT_EQ(FIRC_TUN_ST_UP, status_of(&f, "a"));
    ASSERT_EQ(1, firc_tunrun_svc_state(f.run, "tunvless0", "https://a.test/"));
    fx_down(&f);
    PASS();
}

TEST tunrun_svc_event_for_removed_url_ignored(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    memset(&g_svc_seen, 0, sizeof g_svc_seen);
    firc_tunrun_on_svc(f.run, svc_seen, &g_svc_seen);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_SLEEP", "0.3", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"active\",\"nodes\":[\"A\"]}\n" SVC_A "\n{\"type\":\"svc\",\"url\":\"notaurl\",\"ok\":true}\n"
           SVC_B_OK,
           1);
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_AUTO, NULL, false}};
    apply(&f, s, 1);
    const char *a[] = {"https://a.test/"};
    firc_tunrun_set_svc(f.run, "tunvless0", a, 1);
    const char *b[] = {"https://b.test/", "notaurl"};
    firc_tunrun_set_svc(f.run, "tunvless0", b, 2);
    int one = 1;
    ASSERT(run_until(&f, svc_seen_at_least, &one, 3000));
    run_ms(&f, 200);
    ASSERT_EQ(1, g_svc_seen.n);
    ASSERT_STR_EQ("https://b.test/", g_svc_seen.url[0]);
    ASSERT_EQ(1, firc_tunrun_svc_state(f.run, "tunvless0", "https://b.test/"));
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "notaurl"));
    const char *ab[] = {"https://a.test/", "https://b.test/"};
    firc_tunrun_set_svc(f.run, "tunvless0", ab, 2);
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "https://a.test/"));
    unsetenv("FAKE_SLEEP");
    fx_down(&f);
    PASS();
}

TEST tunrun_svc_desync_is_not_checked(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    setenv("FAKE_MODE", "desync", 1);
    char dir[128];
    snprintf(dir, sizeof dir, "%s", f.dir);
    setenv("FAKE_STDIN_DIR", dir, 1);
    setenv("FAKE_EVENTS", SVC_A, 1);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "0", ""));
    const char *a[] = {"https://a.test/"};
    firc_tunrun_set_svc(f.run, "tunvless0", a, 1);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 3000));
    run_ms(&f, 300);
    ASSERT_EQ(-2, firc_tunrun_svc_state(f.run, "tunvless0", "https://a.test/"));
    ASSERT(strstr(stdin_of(&f, "tunvless0"), "svc ") == NULL);
    unsetenv("FAKE_STDIN_DIR");
    fx_down(&f);
    PASS();
}

static const char *g_src_urls[20];
static size_t g_src_n;
static int g_src_calls;

static size_t svc_src(void *ud, const char *device, const char **out, size_t cap)
{
    (void)ud;
    g_src_calls++;
    if (strcmp(device, "tunvless0") != 0) {
        return 0;
    }
    size_t n = g_src_n < cap ? g_src_n : cap;
    for (size_t i = 0; i < n; i++) {
        out[i] = g_src_urls[i];
    }
    return n;
}

static bool stdin_has(fx_t *f, const void *arg)
{
    const dev_text_t *w = arg;
    return strstr(stdin_of(f, w->dev), w->text) != NULL;
}

TEST tunrun_svc_source_feeds_every_apply_and_refresh(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    firc_event_reset_for_test();
    char dir[128];
    snprintf(dir, sizeof dir, "%s", f.dir);
    setenv("FAKE_STDIN_DIR", dir, 1);
    g_src_urls[0] = "https://a.test/";
    g_src_n = 1;
    g_src_calls = 0;
    firc_tunrun_set_svc_source(f.run, svc_src, NULL);
    firc_tunrun_set_svc_interval(f.run, 600);
    const spec_t s[] = {{"a", 0, FIRC_UPLINK_AUTO, NULL, false}, {"b", 1, FIRC_UPLINK_AUTO, NULL, false}};
    apply(&f, s, 2);
    ASSERT(g_src_calls >= 2);
    const dev_text_t first = {"tunvless0", "\n\nsvc 600\nhttps://a.test/\n\n"};
    ASSERT(run_until(&f, stdin_has, &first, 3000));
    static char many[17][32];
    for (size_t i = 0; i < 17; i++) {
        snprintf(many[i], sizeof many[i], "https://h%zu.test/", i);
        g_src_urls[i] = many[i];
    }
    g_src_n = 17;
    firc_tunrun_svc_refresh(f.run);
    firc_tunrun_svc_refresh(f.run);
    const dev_text_t cut = {"tunvless0", "https://h14.test/\nhttps://h15.test/\n\n"};
    ASSERT(run_until(&f, stdin_has, &cut, 3000));
    ASSERT(strstr(stdin_of(&f, "tunvless0"), "h16") == NULL);
    ASSERT(strstr(stdin_of(&f, "tunvless1"), "svc ") == NULL);
    ASSERT_EQ(1, journal_count("tunvless0", "more than 16 service URLs; only the first 16 are checked"));
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "https://h15.test/"));
    ASSERT_EQ(-1, firc_tunrun_svc_state(f.run, "tunvless0", "https://h16.test/"));
    unsetenv("FAKE_STDIN_DIR");
    fx_down(&f);
    PASS();
}

TEST tunrun_svc_reaches_a_tunnel_spawned_by_a_body(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    static sub_srv_t srv;
    set_x_body("vless://" U "@a.example:443?security=none#A\n");
    ASSERT(sub_srv_start(&srv, 500));
    subs_up(&f);
    ASSERT(g_subs != NULL);
    char dir[128];
    snprintf(dir, sizeof dir, "%s", f.dir);
    setenv("FAKE_STDIN_DIR", dir, 1);
    g_src_urls[0] = "https://a.test/";
    g_src_n = 1;
    firc_tunrun_set_svc_source(f.run, svc_src, NULL);
    apply_yaml(&f, "tunnels:\n" XY_TUN("a", "0", "x", ""));
    ASSERT_EQ(0, starts_of(&f, "tunvless0"));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 3000));
    const dev_text_t want = {"tunvless0", "\n\nsvc 300\nhttps://a.test/\n\n"};
    bool got = run_until(&f, stdin_has, &want, 3000);
    sub_srv_stop(&srv);
    unsetenv("FAKE_STDIN_DIR");
    ASSERT(got);
    fx_down(&f);
    PASS();
}

#define VIA_SUB(id, n, path, via)                                                                     \
    "  - id: " id "\n    device: tunvless" n "\n    sources:\n      - id: 0000000" n "\n"                 \
    "        subscription: { name: P, url: \"http://127.0.0.1:18141/" path "?k=" n "\", interval: 0s, "  \
    "fetchVia: \"" via "\" }\n"
#define VIA_PLAIN(id, n, path)                                                                        \
    "  - id: " id "\n    device: tunvless" n "\n    sources:\n      - id: 0000000" n "\n"                 \
    "        subscription: { name: P, url: \"http://127.0.0.1:18141/" path "?k=" n "\", interval: 0s }\n"

static pthread_mutex_t g_mark_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_via_marks[16];
static int g_n_via_marks;

static int record_mark(int fd, int level, int name, const void *val, socklen_t len)
{
    (void)fd;
    (void)name;
    if (level == SOL_SOCKET && len == sizeof(uint32_t)) {
        pthread_mutex_lock(&g_mark_mu);
        if (g_n_via_marks < 16) {
            memcpy(&g_via_marks[g_n_via_marks++], val, sizeof(uint32_t));
        }
        pthread_mutex_unlock(&g_mark_mu);
    }
    return 0;
}

static void via_env_held(fx_t *f)
{
    fb_env(f);
    pthread_mutex_lock(&g_mark_mu);
    g_n_via_marks = 0;
    pthread_mutex_unlock(&g_mark_mu);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
}

static void via_env(fx_t *f)
{
    via_env_held(f);
    firc_tunrun_set_via_hold_cap_for_test(f->run, 0);
}

static int via_marks(uint32_t *first)
{
    pthread_mutex_lock(&g_mark_mu);
    int n = g_n_via_marks;
    *first = n > 0 ? g_via_marks[0] : 0;
    pthread_mutex_unlock(&g_mark_mu);
    return n;
}

static bool marked(fx_t *f, const void *arg)
{
    (void)f;
    uint32_t first = 0;
    return via_marks(&first) >= *(const int *)arg;
}

static size_t oif_routes(fx_t *f, uint16_t type, uint32_t oif)
{
    static fake_rtnl_msg_t m[256];
    size_t n = fake_rtnl_messages(f->kernel, m, 256), c = 0;
    for (size_t i = 0; i < n && i < 256; i++) {
        if (m[i].type == type && m[i].family == AF_INET && m[i].rtm_type == RTN_UNICAST && m[i].oif == oif) {
            c++;
        }
    }
    return c;
}

static size_t via_rules(fx_t *f, uint16_t type)
{
    return count(f, type, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET);
}

static const char *sub_error(fx_t *f, const char *id)
{
    static firc_tun_sub_state_t st;
    const firc_tunnels_t *c = firc_tunrun_config(f->run);
    for (size_t i = 0; i < c->n; i++) {
        if (strcmp(c->t[i].id, id) == 0 &&
            firc_tunsubs_state(g_subs, c->t[i].src[0].sub.url, 0, firc_tun_sub_sig(&c->t[i].src[0].sub), &st) == 1) {
            return st.error;
        }
    }
    return "(no state)";
}

static bool sub_error_is(fx_t *f, const void *arg)
{
    const dev_text_t *d = arg;
    return strcmp(sub_error(f, d->dev), d->text) == 0;
}

static bool rules_deleted(fx_t *f, const void *arg)
{
    return via_rules(f, RTM_DELRULE) >= *(const size_t *)arg;
}

static bool routes_deleted(fx_t *f, const void *arg)
{
    return dfb_routes(f, RTM_DELROUTE, 7) >= *(const size_t *)arg;
}

static bool busy_route(fx_t *f, const void *arg)
{
    (void)f;
    return firc_tunsubs_route_busy(g_subs, *(const uint32_t *)arg);
}

static bool results_taken(fx_t *f, const void *arg)
{
    (void)f;
    size_t posted = 0, pending = 0;
    firc_tunsubs_results_for_test(g_subs, &posted, &pending);
    return posted == *(const size_t *)arg && pending == 0;
}

static bool x_posted_sub_running(uint32_t mark, int ms)
{
    int64_t deadline = now_ms() + ms;
    for (;;) {
        size_t posted = 0, pending = 0;
        firc_tunsubs_results_for_test(g_subs, &posted, &pending);
        if (posted == 1 && firc_tunsubs_route_busy(g_subs, mark)) {
            return true;
        }
        if (now_ms() >= deadline) {
            return false;
        }
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
    }
}

TEST two_sources_through_one_tunnel_share_one_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") VIA_SUB("a", "2", "x", "v") VIA_SUB("b", "3", "x", "v")
                       VIA_SUB("c", "4", "x", "iface:eth3") "    enable: false\n");
    ASSERT_EQ_FMT((size_t)1, via_rules(&f, RTM_NEWRULE), "%zu");
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET6), "%zu");
    ASSERT_EQ_FMT((size_t)1, fake_rtnl_count(f.kernel, RTM_NEWROUTE, RTN_BLACKHOLE), "%zu");
    ASSERT_EQ_FMT(0x10000u, last_rule_mark(&f), "%#x");
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") VIA_SUB("a", "2", "x", "v") VIA_SUB("b", "3", "x", "v"));
    ASSERT_EQ_FMT((size_t)1, via_rules(&f, RTM_NEWRULE), "%zu");
    ASSERT_EQ_FMT((size_t)0, via_rules(&f, RTM_DELRULE), "%zu");
    fx_down(&f);
    PASS();
}

TEST a_via_route_follows_its_tunnel_up_and_no_node(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    setenv("FAKE_DEV_tunvless1", "sleep 0.5\n" FB_UP("1") "\nsleep 0.5\n" FB_NO_NODE, 1);
    set_x_body(SUB_BODY);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") VIA_SUB("a", "2", "x", "v"));
    const char *early = sub_error(&f, "a");
    size_t early_routes = dfb_routes(&f, RTM_NEWROUTE, 21);
    int one = 1;
    bool fetched = run_until(&f, marked, &one, 3000);
    uint32_t first = 0;
    int n_marks = via_marks(&first);
    size_t up_routes = dfb_routes(&f, RTM_NEWROUTE, 21);
    bool no_node = run_until_status(&f, "v", FIRC_TUN_ST_NO_NODE, 3000) == FIRC_TUN_ST_NO_NODE;
    size_t gone = dfb_routes(&f, RTM_DELROUTE, 21);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(g_subs, "a"));
    const dev_text_t down = {"a", "tunnel v is not up"};
    bool said = run_until(&f, sub_error_is, &down, 3000);
    sub_srv_stop(&srv);
    ASSERT_STR_EQ("tunnel v is not up", early);
    ASSERT_EQ_FMT((size_t)0, early_routes, "%zu");
    ASSERT(fetched);
    ASSERT_EQ(1, n_marks);
    ASSERT_EQ_FMT(0x40010000u, first, "%#x");
    ASSERT(up_routes >= 1);
    ASSERT(no_node);
    ASSERT_EQ_FMT((size_t)1, gone, "%zu");
    ASSERT(said);
    fx_down(&f);
    PASS();
}

TEST router_fetch_does_not_allocate_a_policy_rule(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "wan"));
    ASSERT_EQ_FMT((size_t)1, firc_tunrun_config(f.run)->n, "%zu");
    ASSERT_EQ_FMT((size_t)0, via_rules(&f, RTM_NEWRULE), "%zu");
    fx_down(&f);
    PASS();
}

TEST an_iface_via_route_follows_its_link(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    set_x_body(SUB_BODY);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 7) >= 1);
    int one = 1;
    bool fetched = run_until(&f, marked, &one, 3000);
    run_ms(&f, 100);
    fake_rtnl_set_link_flags(f.kernel, 0);
    firc_tunrun_link(f.run, "eth3", false);
    size_t gone = dfb_routes(&f, RTM_DELROUTE, 7);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(g_subs, "a"));
    const dev_text_t down = {"a", "interface eth3 is down"};
    bool said = run_until(&f, sub_error_is, &down, 3000);
    size_t before = dfb_routes(&f, RTM_NEWROUTE, 7);
    fake_rtnl_set_link_flags(f.kernel, IFF_UP | IFF_POINTOPOINT);
    firc_tunrun_refresh_uplinks(f.run, "eth3");
    size_t back = dfb_routes(&f, RTM_NEWROUTE, 7);
    int two = 2;
    bool again = run_until(&f, marked, &two, 3000);
    sub_srv_stop(&srv);
    ASSERT(fetched);
    ASSERT_EQ_FMT((size_t)1, gone, "%zu");
    ASSERT(said);
    ASSERT_EQ_FMT(before + 1, back, "%zu");
    ASSERT(again);
    fx_down(&f);
    PASS();
}

TEST targets_that_cannot_carry_say_why(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" FB_VOFF("v", "1", "0000000a") VIA_SUB("a", "2", "x", "v")
                       VIA_SUB("b", "3", "x", "iface:eth5"));
    run_ms(&f, 200);
    ASSERT_STR_EQ("tunnel v is not up", sub_error(&f, "a"));
    ASSERT_STR_EQ("interface eth5 is not on the router", sub_error(&f, "b"));
    ASSERT_EQ_FMT((size_t)0, fake_rtnl_count(f.kernel, RTM_NEWROUTE, RTN_UNICAST), "%zu");
    ASSERT_EQ_FMT((size_t)2, via_rules(&f, RTM_NEWRULE), "%zu");
    uint32_t first = 0;
    ASSERT_EQ(0, via_marks(&first));
    fx_down(&f);
    PASS();
}

typedef struct {
    int calls;
    size_t n;
    firc_tun_route_t v[4];
    size_t rules_at_call;
    size_t routes_at_call;
    int empty_calls;
    fx_t *f;
} via_heard_t;

static via_heard_t g_heard;

static void via_heard(void *ud, const firc_tun_route_t *v, size_t n)
{
    via_heard_t *h = ud;
    h->calls++;
    h->n = n;
    for (size_t i = 0; i < n && i < 4; i++) {
        h->v[i] = v[i];
    }
    if (h->f != NULL && n == 0 && h->empty_calls++ == 0) {
        h->rules_at_call = via_rules(h->f, RTM_DELRULE);
        h->routes_at_call = dfb_routes(h->f, RTM_DELROUTE, 7);
    }
}

static const firc_tun_route_t *heard_of(const char *target)
{
    for (size_t i = 0; i < g_heard.n && i < 4; i++) {
        if (strcmp(g_heard.v[i].target, target) == 0) {
            return &g_heard.v[i];
        }
    }
    return NULL;
}

typedef struct {
    const char *target;
    bool up;
    bool v6;
} heard_want_t;

static bool heard_is(fx_t *f, const void *arg)
{
    (void)f;
    const heard_want_t *w = arg;
    const firc_tun_route_t *r = heard_of(w->target);
    return r != NULL && r->up == w->up && r->v6 == w->v6;
}

TEST the_via_listener_hears_each_targets_mark_and_v6(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    memset(&g_heard, 0, sizeof g_heard);
    fake_rtnl_add_addr(f.kernel, AF_INET6, 21, RT_SCOPE_UNIVERSE, 0);
    fake_rtnl_add_addr(f.kernel, AF_INET6, 22, RT_SCOPE_UNIVERSE, 0);
    char release[sizeof f.dir + 16];
    snprintf(release, sizeof release, "%s/release", f.dir);
    char script[512];
    snprintf(script, sizeof script, "%s\nhold %s\n%s", FB_UP("2"), release, FB_NO_NODE);
    setenv("FAKE_DEV_tunvless2", script, 1);
    subs_up(&f);
    firc_tunrun_set_via_listener(f.run, via_heard, &g_heard);
    apply_yaml(&f, "tunnels:\n" DS_TUN("d", "1", "") FB_V("v", "2", "0000000a") VIA_SUB("a", "3", "x", "v")
                       VIA_SUB("b", "4", "x", "d") VIA_SUB("c", "5", "x", "iface:eth3"));
    const heard_want_t v_up = {"v", true, true};
    bool up = run_until(&f, heard_is, &v_up, 3000);
    const firc_tun_route_t *d = heard_of("d");
    const firc_tun_route_t *c = heard_of("iface:eth3");
    const firc_tun_route_t *v = heard_of("v");
    firc_tun_route_t dd = d != NULL ? *d : (firc_tun_route_t){0};
    firc_tun_route_t cc = c != NULL ? *c : (firc_tun_route_t){0};
    firc_tun_route_t vv = v != NULL ? *v : (firc_tun_route_t){0};
    FILE *rel = fopen(release, "w");
    if (rel != NULL) {
        fclose(rel);
    }
    const heard_want_t v_down = {"v", false, false};
    bool down = run_until(&f, heard_is, &v_down, 3000);
    size_t n = g_heard.n;
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT(up);
    ASSERT_EQ_FMT((size_t)3, n, "%zu");
    ASSERT(vv.mark != 0);
    ASSERT(cc.mark != 0);
    ASSERT(dd.mark != 0);
    ASSERT(vv.mark != cc.mark && vv.mark != dd.mark && cc.mark != dd.mark);
    ASSERT(cc.up);
    ASSERT_FALSE(cc.v6);
    ASSERT_FALSEm("a desync target carries no v6", dd.v6);
    ASSERT(down);
    fx_down(&f);
    PASS();
}

#define LOCAL_UNSAVED "the local connection mark is not written yet"

typedef struct {
    bool v4, v6;
} local_t;

static local_t g_local;

static void local_heard(void *ud, bool *v4, bool *v6)
{
    const local_t *l = ud;
    *v4 = l->v4;
    *v6 = l->v6;
}

static firc_tun_route_t heard_copy(const char *target)
{
    const firc_tun_route_t *r = heard_of(target);
    return r != NULL ? *r : (firc_tun_route_t){0};
}

static void local_up(fx_t *f, bool v4, bool v6)
{
    via_env(f);
    memset(&g_heard, 0, sizeof g_heard);
    g_local = (local_t){v4, v6};
    firc_tunrun_set_local_saved(f->run, local_heard, &g_local);
    subs_up(f);
    firc_tunrun_set_via_listener(f->run, via_heard, &g_heard);
}

TEST a_via_route_is_not_up_for_fetches_until_the_ipv4_local_mark_is_saved(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    local_up(&f, false, false);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    run_ms(&f, 200);
    firc_tun_route_t before = heard_copy("iface:eth3");
    uint32_t first = 0;
    int early = via_marks(&first);
    char early_error[128];
    snprintf(early_error, sizeof early_error, "%s", sub_error(&f, "a"));
    g_local.v4 = true;
    firc_tunrun_guard_for_test(f.run);
    firc_tun_route_t after = heard_copy("iface:eth3");
    const int one = 1;
    bool fetched = run_until(&f, marked, &one, 5000);
    (void)via_marks(&first);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    ASSERT_FALSE(before.up);
    ASSERT_EQ_FMT(0x10000u, before.mark, "%#x");
    ASSERT_STR_EQ(LOCAL_UNSAVED, before.why);
    ASSERT_STR_EQ(LOCAL_UNSAVED, early_error);
    ASSERT_EQ(0, early);
    ASSERT(after.up);
    ASSERT_STR_EQ("", after.why);
    ASSERT(fetched);
    ASSERT_EQ_FMT(0x10000u | FIRC_MARK_HANDLED, first, "%#x");
    PASS();
}

TEST a_via_route_carrying_ipv6_also_waits_for_the_ipv6_local_mark(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    local_up(&f, true, false);
    fake_rtnl_add_addr(f.kernel, AF_INET6, 7, RT_SCOPE_UNIVERSE, 0);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    firc_tun_route_t before = heard_copy("iface:eth3");
    g_local.v6 = true;
    firc_tunrun_guard_for_test(f.run);
    firc_tun_route_t after = heard_copy("iface:eth3");
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    ASSERT_FALSE(before.up);
    ASSERT_FALSE(before.v6);
    ASSERT_STR_EQ(LOCAL_UNSAVED, before.why);
    ASSERT(after.up);
    ASSERT(after.v6);
    ASSERT_STR_EQ("", after.why);
    PASS();
}

TEST a_via_route_goes_down_when_the_local_mark_is_lost_and_is_said_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    local_up(&f, true, true);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    firc_tun_route_t saved = heard_copy("iface:eth3");
    firc_tunrun_guard_for_test(f.run);
    firc_tunrun_guard_for_test(f.run);
    int quiet = g_heard.calls;
    g_local.v4 = false;
    firc_tunrun_guard_for_test(f.run);
    int told = g_heard.calls;
    firc_tun_route_t lost = heard_copy("iface:eth3");
    firc_tunrun_guard_for_test(f.run);
    int again = g_heard.calls;
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    ASSERT(saved.up);
    ASSERT_EQ(quiet + 1, told);
    ASSERT_FALSE(lost.up);
    ASSERT_STR_EQ(LOCAL_UNSAVED, lost.why);
    ASSERT_EQ(told, again);
    PASS();
}

TEST detaching_the_local_mark_hook_does_not_bring_an_unsaved_route_up(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    local_up(&f, false, false);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    firc_tunrun_set_local_saved(f.run, NULL, NULL);
    firc_tunrun_guard_for_test(f.run);
    firc_tunrun_refresh_uplinks(f.run, "eth3");
    firc_tun_route_t detached = heard_copy("iface:eth3");
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    ASSERT_EQ_FMT(0x10000u, detached.mark, "%#x");
    ASSERT_FALSE(detached.up);
    ASSERT_STR_EQ(LOCAL_UNSAVED, detached.why);
    PASS();
}

TEST a_route_that_is_down_keeps_its_own_reason_while_the_local_mark_is_unsaved(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    local_up(&f, false, false);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    firc_tun_route_t down = heard_copy("iface:eth3");
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    ASSERT_FALSE(down.up);
    ASSERT_STR_EQ("interface eth3 is down", down.why);
    PASS();
}

TEST the_via_listener_hears_a_dropped_target_before_its_route_goes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    memset(&g_heard, 0, sizeof g_heard);
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    g_heard.f = &f;
    firc_tunrun_set_via_listener(f.run, via_heard, &g_heard);
    size_t before = via_rules(&f, RTM_DELRULE);
    size_t routes = dfb_routes(&f, RTM_DELROUTE, 7);
    int calls = g_heard.calls;
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    size_t rules_at = g_heard.rules_at_call;
    size_t routes_at = g_heard.routes_at_call;
    int heard = g_heard.calls - calls;
    int empty = g_heard.empty_calls;
    size_t n = g_heard.n;
    const size_t want = routes + 1;
    bool gone = run_until(&f, routes_deleted, &want, 3000);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    g_heard.f = NULL;
    ASSERT(heard >= 1);
    ASSERT(empty >= 1);
    ASSERT_EQ_FMT((size_t)0, n, "%zu");
    ASSERT_EQ_FMT(before, rules_at, "%zu");
    ASSERT_EQ_FMT(routes, routes_at, "%zu");
    ASSERT(gone);
    fx_down(&f);
    PASS();
}

TEST an_attached_via_listener_hears_the_current_routes_at_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    memset(&g_heard, 0, sizeof g_heard);
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    firc_tunrun_set_via_listener(f.run, via_heard, &g_heard);
    int calls = g_heard.calls;
    firc_tun_route_t got = g_heard.n == 1 ? g_heard.v[0] : (firc_tun_route_t){0};
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT_EQ(1, calls);
    ASSERT_STR_EQ("iface:eth3", got.target);
    ASSERT_EQ_FMT(last_rule_mark(&f), got.mark, "%#x");
    ASSERT(got.up);
    fx_down(&f);
    PASS();
}

TEST a_failed_via_setup_reaches_the_listener_with_mark_0(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    memset(&g_heard, 0, sizeof g_heard);
    subs_up(&f);
    firc_tunrun_set_via_listener(f.run, via_heard, &g_heard);
    fake_rtnl_fail_next_of(f.kernel, RTM_NEWRULE, EPERM);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    firc_tun_route_t got = g_heard.n == 1 ? g_heard.v[0] : (firc_tun_route_t){.mark = 1};
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT_STR_EQ("iface:eth3", got.target);
    ASSERT_EQ_FMT(0u, got.mark, "%#x");
    ASSERT_FALSE(got.up);
    fx_down(&f);
    PASS();
}

TEST a_route_that_cannot_be_set_up_says_why_and_never_fetches(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    firc_event_reset_for_test();
    subs_up(&f);
    fake_rtnl_fail_next_of(f.kernel, RTM_NEWRULE, EPERM);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    run_ms(&f, 200);
    const char *why = sub_error(&f, "a");
    ASSERTm(why, strncmp(why, "the route through iface:eth3 could not be set up (", 50) == 0);
    ASSERT_EQ_FMT((size_t)0, fake_rtnl_count(f.kernel, RTM_NEWROUTE, RTN_BLACKHOLE) -
                                 fake_rtnl_count(f.kernel, RTM_DELROUTE, RTN_BLACKHOLE), "%zu");
    ASSERT_EQ(1, journal_all("fetch route through iface:eth3 not set up"));
    uint32_t first = 0;
    ASSERT_EQ(0, via_marks(&first));
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET6), "%zu");
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 7) >= 1);
    fx_down(&f);
    PASS();
}

TEST a_route_that_cannot_be_written_says_so(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    via_env(&f);
    firc_event_reset_for_test();
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    ASSERT_STR_EQ("interface eth3 is down", sub_error(&f, "a"));
    fake_rtnl_set_link_flags(f.kernel, IFF_UP | IFF_POINTOPOINT);
    fake_rtnl_fail_times(f.kernel, RTM_NEWROUTE, EPERM, 2);
    firc_tunrun_link(f.run, "eth3", true);
    ASSERT_STR_EQ("the route through iface:eth3 could not be written", sub_error(&f, "a"));
    firc_tunrun_refresh_uplinks(f.run, "eth3");
    ASSERT_STR_EQ("the route through iface:eth3 could not be written", sub_error(&f, "a"));
    ASSERT_EQ(1, journal_all("fetch route through iface:eth3 not rewritten"));
    uint32_t first = 0;
    ASSERT_EQ(0, via_marks(&first));
    firc_tunrun_refresh_uplinks(f.run, "eth3");
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 7) >= 1);
    int one = 1;
    ASSERT(run_until(&f, marked, &one, 3000));
    fx_down(&f);
    PASS();
}

TEST an_unused_route_keeps_its_default_until_released_after_its_fetch(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 600));
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    const uint32_t mark = 0x10000;
    bool busy = run_until(&f, busy_route, &mark, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    size_t kept_rules = via_rules(&f, RTM_DELRULE);
    size_t kept_holes = fake_rtnl_count(f.kernel, RTM_DELROUTE, RTN_BLACKHOLE);
    size_t default_kept = dfb_routes(&f, RTM_DELROUTE, 7);
    const size_t one = 1;
    bool released = run_until(&f, rules_deleted, &one, 3000);
    bool still_busy = firc_tunsubs_route_busy(g_subs, mark);
    size_t holes = fake_rtnl_count(f.kernel, RTM_DELROUTE, RTN_BLACKHOLE);
    size_t default_gone = dfb_routes(&f, RTM_DELROUTE, 7);
    run_ms(&f, 800);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    size_t made = via_rules(&f, RTM_NEWRULE);
    const size_t three = 3;
    bool seeded_taken = run_until(&f, results_taken, &three, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    size_t at_once = via_rules(&f, RTM_DELRULE);
    sub_srv_stop(&srv);
    ASSERT(busy);
    ASSERT(seeded_taken);
    ASSERT_EQ_FMT((size_t)0, kept_rules, "%zu");
    ASSERT_EQ_FMT((size_t)0, kept_holes, "%zu");
    ASSERT_EQ_FMT((size_t)0, default_kept, "%zu");
    ASSERT(released);
    ASSERT_EQ_FMT((size_t)1, default_gone, "%zu");
    ASSERT_FALSE(still_busy);
    ASSERT_EQ_FMT((size_t)1, holes, "%zu");
    ASSERT_EQ_FMT((size_t)2, made, "%zu");
    ASSERT_EQ_FMT((size_t)2, at_once, "%zu");
    fx_down(&f);
    PASS();
}

TEST another_fetchs_result_keeps_a_busy_retired_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 600));
    set_x_body(SUB_BODY);
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3") VIA_SUB("b", "3", "sub", "iface:eth3"));
    const uint32_t mark = 0x10000;
    bool busy = x_posted_sub_running(mark, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x") VIA_PLAIN("b", "3", "sub"));
    const size_t first = 1;
    bool x_taken = run_until(&f, results_taken, &first, 3000);
    size_t early = via_rules(&f, RTM_DELRULE);
    const size_t one = 1;
    bool released = run_until(&f, rules_deleted, &one, 3000);
    sub_srv_stop(&srv);
    ASSERT(busy);
    ASSERT(x_taken);
    ASSERT_EQ_FMT((size_t)0, early, "%zu");
    ASSERT(released);
    fx_down(&f);
    PASS();
}

static bool g_routes_said[16];
static int g_n_routes_said;

static void routes_said(bool present, void *ud)
{
    (void)ud;
    if (g_n_routes_said < 16) {
        g_routes_said[g_n_routes_said] = present;
    }
    g_n_routes_said++;
}

static bool said_n(fx_t *f, const void *arg)
{
    (void)f;
    return g_n_routes_said >= *(const int *)arg;
}

TEST fetch_routes_are_said_while_a_route_or_its_drain_is_held(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 600));
    subs_up(&f);
    g_n_routes_said = 0;
    firc_tunrun_set_fetch_routes(f.run, routes_said, NULL);
    int attached = g_n_routes_said;
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    int on_route = g_n_routes_said;
    bool first = g_routes_said[1];
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3") VIA_SUB("b", "3", "sub", "iface:eth3"));
    int same = g_n_routes_said;
    const uint32_t mark = 0x10000;
    bool busy = run_until(&f, busy_route, &mark, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    int draining = g_n_routes_said;
    const int three = 3;
    bool gone = run_until(&f, said_n, &three, 3000);
    size_t rules_gone = via_rules(&f, RTM_DELRULE);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    int again = g_n_routes_said;
    firc_tunrun_set_fetch_routes(f.run, routes_said, NULL);
    int reattached = g_n_routes_said;
    firc_tunrun_stop(f.run, 1000);
    int stopped = g_n_routes_said;
    sub_srv_stop(&srv);
    ASSERT_EQ(1, attached);
    ASSERT_FALSE(g_routes_said[0]);
    ASSERT_EQ(2, on_route);
    ASSERT(first);
    ASSERT_EQ(2, same);
    ASSERT(busy);
    ASSERT_EQ(2, draining);
    ASSERT(gone);
    ASSERT_FALSE(g_routes_said[2]);
    ASSERT_EQ_FMT((size_t)1, rules_gone, "%zu");
    ASSERT_EQ(4, again);
    ASSERT(g_routes_said[3]);
    ASSERT_EQ(5, reattached);
    ASSERT(g_routes_said[4]);
    ASSERT_EQ(6, stopped);
    ASSERT_FALSE(g_routes_said[5]);
    fx_down(&f);
    ASSERT_EQ(6, g_n_routes_said);
    PASS();
}

typedef struct {
    int calls;
    uint32_t mark[4];
    firc_tunrun_forgot_t *done[4];
    size_t rules_at[4];
    int all_calls;
    uint32_t all[8];
    size_t n_all;
    size_t all_rules_at;
    fx_t *f;
} forget_heard_t;

static forget_heard_t g_forget;

static void forget_heard(void *ud, uint32_t mark, firc_tunrun_forgot_t *done)
{
    forget_heard_t *h = ud;
    if (h->calls < 4) {
        h->mark[h->calls] = mark;
        h->done[h->calls] = done;
        h->rules_at[h->calls] = via_rules(h->f, RTM_DELRULE);
    } else {
        firc_tunrun_forgot(done);
    }
    h->calls++;
}

static void forget_all_heard(void *ud, const uint32_t *marks, size_t n)
{
    forget_heard_t *h = ud;
    h->all_calls++;
    h->n_all = n;
    for (size_t i = 0; i < n && i < 8; i++) {
        h->all[i] = marks[i];
    }
    h->all_rules_at = via_rules(h->f, RTM_DELRULE);
}

static void forget_up(fx_t *f)
{
    memset(&g_forget, 0, sizeof g_forget);
    g_forget.f = f;
    const firc_tunrun_via_forget_t hooks = {forget_heard, forget_all_heard, &g_forget};
    firc_tunrun_set_via_forget(f->run, &hooks);
}

static void forgot_at(int i)
{
    firc_tunrun_forgot(g_forget.done[i]);
    g_forget.done[i] = NULL;
}

static void forget_down(fx_t *f)
{
    fx_down(f);
    for (int i = 0; i < 4; i++) {
        forgot_at(i);
    }
}

static void noop_post(firc_loop_t *loop, void *ud)
{
    (void)loop;
    (void)ud;
}

static void *forgot_thread(void *ud)
{
    firc_tunrun_forgot(ud);
    return NULL;
}

static bool noop_posts_full(fx_t *f)
{
    for (int i = 0; i < 4096; i++) {
        if (firc_loop_post(f->loop, noop_post, NULL) != FIRC_OK) {
            return true;
        }
    }
    return false;
}

static fake_rtnl_msg_t g_gone_msgs[1024];

static uint32_t last_rule_gone(fx_t *f)
{
    size_t n = fake_rtnl_messages(f->kernel, g_gone_msgs, 1024);
    uint32_t mark = 0;
    for (size_t i = 0; i < n && i < 1024; i++) {
        if (g_gone_msgs[i].type == RTM_DELRULE && g_gone_msgs[i].priority == FIRC_RULE_PRIORITY_TUNNEL &&
            g_gone_msgs[i].family == AF_INET) {
            mark = g_gone_msgs[i].mark;
        }
    }
    return mark;
}

TEST a_retired_via_route_stays_until_its_own_dns_connections_are_closed(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    subs_up(&f);
    forget_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3") VIA_SUB("b", "3", "x", "iface:ppp0"));
    int before = g_forget.calls;
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x") VIA_PLAIN("b", "3", "x"));
    run_ms(&f, 200);
    size_t held = via_rules(&f, RTM_DELRULE);
    size_t blackholed = fake_rtnl_count(f.kernel, RTM_NEWROUTE, RTN_BLACKHOLE);
    int calls = g_forget.calls;
    uint32_t m0 = g_forget.mark[0], m1 = g_forget.mark[1];
    forgot_at(0);
    run_ms(&f, 100);
    size_t one = via_rules(&f, RTM_DELRULE);
    uint32_t first = last_rule_gone(&f);
    forgot_at(1);
    run_ms(&f, 100);
    size_t both = via_rules(&f, RTM_DELRULE);
    uint32_t second = last_rule_gone(&f);
    forget_down(&f);
    ASSERT_EQ(0, before);
    ASSERT_EQ(2, calls);
    ASSERT(m0 != 0 && m1 != 0 && m0 != m1);
    ASSERT_EQ_FMT(m0, first, "%#x");
    ASSERT_EQ_FMT(m1, second, "%#x");
    ASSERT_EQ_FMT((size_t)0, held, "%zu");
    ASSERT(blackholed >= 2);
    ASSERT_EQ_FMT((size_t)1, one, "%zu");
    ASSERT_EQ_FMT((size_t)2, both, "%zu");
    PASS();
}

TEST a_forget_heard_while_the_loop_queue_is_full_is_taken_on_the_next_tick(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    subs_up(&f);
    forget_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    run_ms(&f, 100);
    bool full = noop_posts_full(&f);
    forgot_at(0);
    size_t queued = via_rules(&f, RTM_DELRULE);
    firc_tunrun_guard_for_test(f.run);
    size_t ticked = via_rules(&f, RTM_DELRULE);
    run_ms(&f, 100);
    size_t after = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT(full);
    ASSERT_EQ_FMT((size_t)0, queued, "%zu");
    ASSERT_EQ_FMT((size_t)1, ticked, "%zu");
    ASSERT_EQ_FMT((size_t)1, after, "%zu");
    PASS();
}

TEST a_forget_heard_from_another_thread_releases_its_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    subs_up(&f);
    forget_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, forgot_thread, g_forget.done[0]));
    g_forget.done[0] = NULL;
    pthread_join(th, NULL);
    run_ms(&f, 50);
    size_t released = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT_EQ_FMT((size_t)1, released, "%zu");
    PASS();
}

static fake_rtnl_msg_t g_rule_msgs[1024];

static bool last_rule_of(fx_t *f, uint32_t *mark, uint32_t *table)
{
    size_t n = fake_rtnl_messages(f->kernel, g_rule_msgs, 1024);
    bool found = false;
    for (size_t i = 0; i < n && i < 1024; i++) {
        if (g_rule_msgs[i].type == RTM_NEWRULE && g_rule_msgs[i].priority == FIRC_RULE_PRIORITY_TUNNEL) {
            *mark = g_rule_msgs[i].mark;
            *table = g_rule_msgs[i].table;
            found = true;
        }
    }
    return found;
}

static void rules_vanish(fx_t *f, uint32_t mark, uint32_t table)
{
    (void)firc_rtnl_rule_del(f->rtnl, AF_INET, mark, FIRC_MARK_GROUP_MASK, table, FIRC_RULE_PRIORITY_TUNNEL);
    (void)firc_rtnl_rule_del(f->rtnl, AF_INET6, mark, FIRC_MARK_GROUP_MASK, table, FIRC_RULE_PRIORITY_TUNNEL);
}

TEST a_mark_taken_again_after_its_rules_vanished_keeps_each_forget_apart(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    subs_up(&f);
    forget_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    uint32_t m1 = 0, t1 = 0;
    ASSERT(last_rule_of(&f, &m1, &t1));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    rules_vanish(&f, m1, t1);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x") VIA_SUB("b", "3", "x", "iface:ppp0"));
    uint32_t m2 = 0, t2 = 0;
    ASSERT(last_rule_of(&f, &m2, &t2));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x") VIA_PLAIN("b", "3", "x"));
    int calls = g_forget.calls;
    size_t before = via_rules(&f, RTM_DELRULE);
    forgot_at(0);
    run_ms(&f, 100);
    size_t first = via_rules(&f, RTM_DELRULE);
    forgot_at(1);
    run_ms(&f, 100);
    size_t second = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT_EQ_FMT(m1, m2, "%#x");
    ASSERT_EQ(2, calls);
    ASSERT_EQ_FMT(before + 1, first, "%zu");
    ASSERT_EQ_FMT(before + 2, second, "%zu");
    PASS();
}static int64_t g_hold_clock;

static int64_t hold_clock(void) { return g_hold_clock; }

typedef struct {
    bool known;
    bool open;
    bool unsaved4, unsaved6;
    bool by_field;
    uint32_t n[FIRC_MARK_MAX_GROUPS + 1];
    int calls;
} flows_t;

static flows_t g_flows;

static bool flows_heard(void *ud, firc_tunrun_flows_t *out)
{
    flows_t *fl = ud;
    fl->calls++;
    for (unsigned i = 1; i <= FIRC_MARK_MAX_GROUPS; i++) {
        out->n[i] = fl->by_field ? fl->n[i] : fl->open ? 1 : 0;
    }
    out->saved4 = !fl->unsaved4;
    out->saved6 = !fl->unsaved6;
    return fl->known;
}

static unsigned mark_field(uint32_t mark)
{
    return (mark & FIRC_MARK_GROUP_MASK) >> FIRC_MARK_GROUP_SHIFT;
}

static int said(const char *log, const char *line)
{
    int c = 0;
    for (const char *p = strstr(log, line); p != NULL; p = strstr(p + 1, line)) {
        c++;
    }
    return c;
}

static void hold_clock_up(fx_t *f)
{
    g_hold_clock = 1000000;
    firc_tunrun_set_watch_for_test(f->run, hold_clock, 3600000);
}

static void hold_up(fx_t *f)
{
    via_env_held(f);
    hold_clock_up(f);
    g_flows = (flows_t){.known = true, .open = true};
    firc_tunrun_set_via_flows(f->run, flows_heard, &g_flows);
    subs_up(f);
    forget_up(f);
}

static void tick_at(fx_t *f, int64_t ms)
{
    g_hold_clock += ms;
    firc_tunrun_guard_for_test(f->run);
}

static bool route_idle(fx_t *f, const void *arg)
{
    (void)f;
    return !firc_tunsubs_route_busy(g_subs, *(const uint32_t *)arg);
}

static void forgot_busy(fx_t *f, int i)
{
    forgot_at(i);
    firc_tunrun_guard_for_test(f->run);
}

static void forgot_taken(fx_t *f, int i)
{
    uint32_t mark = g_forget.mark[i];
    if (!run_until(f, route_idle, &mark, 10000)) {
        fprintf(stderr, "the fetch on mark %#x never ended\n", mark);
    }
    forgot_busy(f, i);
}

static bool first_fetch_settled(fx_t *f, const void *arg)
{
    (void)f;
    size_t posted = 0, pending = 0;
    firc_tunsubs_results_for_test(g_subs, &posted, &pending);
    return posted >= 1 && pending == 0 && !firc_tunsubs_route_busy(g_subs, *(const uint32_t *)arg);
}

static size_t holes_gone(fx_t *f)
{
    return fake_rtnl_count(f->kernel, RTM_DELROUTE, RTN_BLACKHOLE);
}

TEST a_held_via_route_goes_once_conntrack_has_no_flow_of_its_mark(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    uint32_t m = 0, tb = 0;
    ASSERT(last_rule_of(&f, &m, &tb));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    tick_at(&f, 594999);
    size_t open = via_rules(&f, RTM_DELRULE);
    size_t holes_open = holes_gone(&f);
    int asked = g_flows.calls;
    g_flows.open = false;
    tick_at(&f, 5000);
    size_t empty = via_rules(&f, RTM_DELRULE);
    size_t holes_empty = holes_gone(&f);
    uint32_t gone = last_rule_gone(&f);
    forget_down(&f);
    ASSERT_EQ_FMT((size_t)0, open, "%zu");
    ASSERT_EQ_FMT((size_t)0, holes_open, "%zu");
    ASSERT(asked >= 1);
    ASSERT(m != 0);
    ASSERT_EQ_FMT((size_t)1, empty, "%zu");
    ASSERT_EQ_FMT((size_t)1, holes_empty, "%zu");
    ASSERT_EQ_FMT(m, gone, "%#x");
    PASS();
}

TEST several_held_via_routes_cost_one_count_and_go_by_their_own_field(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3") VIA_SUB("b", "3", "x", "iface:ppp0"));
    uint32_t m2 = 0, t2 = 0;
    ASSERT(last_rule_of(&f, &m2, &t2));
    const uint32_t m1 = 0x10000;
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x") VIA_PLAIN("b", "3", "x"));
    forgot_taken(&f, 0);
    forgot_taken(&f, 1);
    g_flows.by_field = true;
    g_flows.n[mark_field(m1)] = 3;
    g_flows.n[mark_field(m2)] = 0;
    int before = g_flows.calls;
    tick_at(&f, 5000);
    int one_check = g_flows.calls - before;
    size_t first = via_rules(&f, RTM_DELRULE);
    uint32_t first_gone = last_rule_gone(&f);
    g_flows.n[mark_field(m1)] = 0;
    tick_at(&f, 5000);
    size_t both = via_rules(&f, RTM_DELRULE);
    uint32_t second_gone = last_rule_gone(&f);
    forget_down(&f);
    ASSERT_EQ_FMT(0x20000u, m2, "%#x");
    ASSERT_EQ(1, one_check);
    ASSERT_EQ_FMT((size_t)1, first, "%zu");
    ASSERT_EQ_FMT(m2, first_gone, "%#x");
    ASSERT_EQ_FMT((size_t)2, both, "%zu");
    ASSERT_EQ_FMT(m1, second_gone, "%#x");
    PASS();
}

TEST held_via_routes_are_counted_every_five_seconds(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    int at_hold = g_flows.calls;
    g_flows.open = false;
    for (int i = 0; i < 4; i++) {
        tick_at(&f, 1000);
    }
    tick_at(&f, 999);
    int early = g_flows.calls;
    size_t early_gone = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 1);
    int due = g_flows.calls;
    size_t due_gone = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT_EQ(1, at_hold);
    ASSERT_EQ(1, early);
    ASSERT_EQ_FMT((size_t)0, early_gone, "%zu");
    ASSERT_EQ(2, due);
    ASSERT_EQ_FMT((size_t)1, due_gone, "%zu");
    PASS();
}

TEST no_held_via_route_means_conntrack_is_not_asked(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    tick_at(&f, 5000);
    int live = g_flows.calls;
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    tick_at(&f, 5000);
    int unforgotten = g_flows.calls;
    forget_down(&f);
    ASSERT_EQ(0, live);
    ASSERT_EQ(0, unforgotten);
    PASS();
}

TEST a_held_via_route_is_not_taken_for_empty_while_ipv4_marks_are_not_saved(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    g_flows.open = false;
    g_flows.unsaved4 = true;
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    tick_at(&f, 5000);
    tick_at(&f, 5000);
    int asked = g_flows.calls;
    size_t unsaved = via_rules(&f, RTM_DELRULE);
    g_flows.unsaved4 = false;
    tick_at(&f, 5000);
    size_t saved = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT_EQ(3, asked);
    ASSERT_EQ_FMT((size_t)0, unsaved, "%zu");
    ASSERT_EQ_FMT((size_t)1, saved, "%zu");
    PASS();
}

TEST a_held_via_route_with_unsaved_marks_goes_at_ten_minutes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    g_flows.open = false;
    g_flows.unsaved4 = true;
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    tick_at(&f, 599999);
    size_t before = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 1);
    size_t after = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)1, after, "%zu");
    PASS();
}

TEST a_held_via_route_that_carried_ipv6_waits_for_ipv6_marks_to_be_saved(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    g_flows.open = false;
    g_flows.unsaved6 = true;
    fake_rtnl_add_addr(f.kernel, AF_INET6, 7, RT_SCOPE_UNIVERSE, 0);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    fake_rtnl_set_link_flags(f.kernel, 0);
    firc_tunrun_link(f.run, "eth3", false);
    forgot_taken(&f, 0);
    tick_at(&f, 5000);
    size_t unsaved = via_rules(&f, RTM_DELRULE);
    g_flows.unsaved6 = false;
    tick_at(&f, 5000);
    size_t saved = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT_EQ_FMT((size_t)0, unsaved, "%zu");
    ASSERT_EQ_FMT((size_t)1, saved, "%zu");
    PASS();
}

TEST a_held_via_route_without_ipv6_does_not_wait_for_ipv6_marks(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    g_flows.open = false;
    g_flows.unsaved6 = true;
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    tick_at(&f, 5000);
    size_t gone = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT_EQ_FMT((size_t)1, gone, "%zu");
    PASS();
}

TEST uncounted_held_routes_are_said_once_per_change(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    char logp[256];
    snprintf(logp, sizeof logp, "%s/log", f.dir);
    int lfd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT(lfd >= 0);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    g_flows.known = false;
    firc_log_set_fd(lfd);
    forgot_taken(&f, 0);
    tick_at(&f, 5000);
    tick_at(&f, 5000);
    g_flows.known = true;
    g_flows.unsaved4 = true;
    tick_at(&f, 5000);
    tick_at(&f, 5000);
    g_flows.unsaved4 = false;
    tick_at(&f, 5000);
    tick_at(&f, 5000);
    g_flows.known = false;
    tick_at(&f, 5000);
    int asked = g_flows.calls;
    firc_log_set_fd(STDOUT_FILENO);
    close(lfd);
    static char log[8192];
    slurp(logp, log, sizeof log);
    unlink(logp);
    forget_down(&f);
    ASSERT_EQ(8, asked);
    ASSERT_EQ(2, said(log, "INF tunnels: conntrack could not count the connections of a retired fetch route; it is "
                           "held up to 600 s\n"));
    ASSERT_EQ(1, said(log, "INF tunnels: the local connection mark is not written, so the connections of a retired "
                           "fetch route cannot be counted; it is held up to 600 s\n"));
    ASSERT_EQ(1, said(log, "INF tunnels: the connections of a retired fetch route are counted again\n"));
    PASS();
}

TEST a_held_via_route_goes_at_ten_minutes_with_a_warning(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    char logp[256];
    snprintf(logp, sizeof logp, "%s/log", f.dir);
    int lfd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT(lfd >= 0);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    firc_log_set_fd(lfd);
    tick_at(&f, 599999);
    size_t before = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 1);
    size_t after = via_rules(&f, RTM_DELRULE);
    firc_log_set_fd(STDOUT_FILENO);
    close(lfd);
    char log[4096];
    slurp(logp, log, sizeof log);
    unlink(logp);
    forget_down(&f);
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)1, after, "%zu");
    ASSERT(strstr(log, "WRN tunnels: fetch route through iface:eth3 released after 600 s with its connections not "
                       "known closed\n") != NULL);
    PASS();
}

TEST a_held_via_route_whose_flows_cannot_be_read_goes_at_ten_minutes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    g_flows = (flows_t){.known = false, .open = false};
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    tick_at(&f, 599999);
    size_t before = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 1);
    size_t after = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT(g_flows.calls >= 1);
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)1, after, "%zu");
    PASS();
}

TEST a_via_route_held_with_no_dns_or_conntrack_hook_goes_at_ten_minutes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env_held(&f);
    hold_clock_up(&f);
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    const uint32_t mark = 0x10000;
    bool settled = run_until(&f, first_fetch_settled, &mark, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3") "    enable: false\n");
    tick_at(&f, 599999);
    size_t before = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 1);
    size_t after = via_rules(&f, RTM_DELRULE);
    fx_down(&f);
    ASSERT(settled);
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)1, after, "%zu");
    PASS();
}

TEST a_via_route_is_held_from_its_forget_not_from_its_retire(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    const uint32_t mark = 0x10000;
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    bool settled = run_until(&f, first_fetch_settled, &mark, 3000);
    g_flows.open = false;
    tick_at(&f, 700000);
    size_t unforgotten = via_rules(&f, RTM_DELRULE);
    g_flows.open = true;
    forgot_taken(&f, 0);
    tick_at(&f, 599999);
    size_t before = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 1);
    size_t after = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT(settled);
    ASSERT_EQ_FMT((size_t)0, unforgotten, "%zu");
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)1, after, "%zu");
    PASS();
}

TEST a_via_route_is_held_from_the_end_of_a_fetch_that_outlasts_its_forget(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 600));
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    const uint32_t mark = 0x10000;
    bool busy = run_until(&f, busy_route, &mark, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    forgot_busy(&f, 0);
    bool still_busy = firc_tunsubs_route_busy(g_subs, mark);
    g_hold_clock += 100000;
    const size_t one = 1;
    bool fetched = run_until(&f, results_taken, &one, 3000) && !firc_tunsubs_route_busy(g_subs, mark);
    tick_at(&f, 599999);
    size_t before = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 1);
    size_t after = via_rules(&f, RTM_DELRULE);
    sub_srv_stop(&srv);
    forget_down(&f);
    ASSERT(busy);
    ASSERT(still_busy);
    ASSERT(fetched);
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)1, after, "%zu");
    PASS();
}

TEST a_held_via_route_says_the_fetch_routes_went_when_it_goes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    g_n_routes_said = 0;
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    firc_tunrun_set_fetch_routes(f.run, routes_said, NULL);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    int held = g_n_routes_said;
    g_flows.open = false;
    tick_at(&f, 5000);
    int said = g_n_routes_said;
    bool last = said > 0 && said <= 16 ? g_routes_said[said - 1] : true;
    firc_tunrun_set_fetch_routes(f.run, NULL, NULL);
    forget_down(&f);
    ASSERT_EQ(1, held);
    ASSERT_EQ(2, said);
    ASSERT_FALSE(last);
    PASS();
}

TEST a_held_via_route_goes_out_its_target_while_up_then_blackholes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    size_t written = dfb_routes(&f, RTM_NEWROUTE, 7);
    size_t gone = dfb_routes(&f, RTM_DELROUTE, 7);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    size_t at_retire = dfb_routes(&f, RTM_DELROUTE, 7);
    forgot_taken(&f, 0);
    firc_tunrun_refresh_uplinks(f.run, "eth3");
    size_t held = dfb_routes(&f, RTM_DELROUTE, 7);
    fake_rtnl_set_link_flags(f.kernel, 0);
    firc_tunrun_link(f.run, "eth3", false);
    size_t down = dfb_routes(&f, RTM_DELROUTE, 7);
    size_t rules = via_rules(&f, RTM_DELRULE);
    size_t holes = holes_gone(&f);
    forget_down(&f);
    ASSERT(written >= 1);
    ASSERT_EQ_FMT(gone, at_retire, "%zu");
    ASSERT_EQ_FMT(gone, held, "%zu");
    ASSERT_EQ_FMT(gone + 1, down, "%zu");
    ASSERT_EQ_FMT((size_t)0, rules, "%zu");
    ASSERT_EQ_FMT((size_t)0, holes, "%zu");
    PASS();
}

static bool tunnel_routed(fx_t *f, const void *arg)
{
    return dfb_routes(f, RTM_NEWROUTE, 21) >= *(const size_t *)arg;
}

TEST a_held_route_through_a_tunnel_blackholes_when_the_tunnel_is_not_up(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    setenv("FAKE_DEV_tunvless1", FB_UP("1") "\nsleep 1.5\n" FB_NO_NODE, 1);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") VIA_SUB("a", "2", "x", "v"));
    const size_t one = 1;
    bool routed = run_until(&f, tunnel_routed, &one, 3000);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    size_t held = dfb_routes(&f, RTM_DELROUTE, 21);
    bool no_node = run_until_status(&f, "v", FIRC_TUN_ST_NO_NODE, 4000) == FIRC_TUN_ST_NO_NODE;
    size_t down = dfb_routes(&f, RTM_DELROUTE, 21);
    size_t rules = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT(routed);
    ASSERT_EQ_FMT((size_t)0, held, "%zu");
    ASSERT(no_node);
    ASSERT_EQ_FMT((size_t)1, down, "%zu");
    ASSERT_EQ_FMT((size_t)0, rules, "%zu");
    PASS();
}

TEST a_held_route_through_a_removed_tunnel_blackholes_at_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") VIA_SUB("a", "2", "x", "v"));
    const size_t one = 1;
    bool routed = run_until(&f, tunnel_routed, &one, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    size_t at_retire = dfb_routes(&f, RTM_DELROUTE, 21);
    size_t rules = via_rules(&f, RTM_DELRULE);
    size_t holes = holes_gone(&f);
    forget_down(&f);
    ASSERT(routed);
    ASSERT_EQ_FMT((size_t)1, at_retire, "%zu");
    ASSERT_EQ_FMT((size_t)0, rules, "%zu");
    ASSERT_EQ_FMT((size_t)0, holes, "%zu");
    PASS();
}

TEST a_held_via_routes_mark_is_never_given_to_a_new_target(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    uint32_t m1 = 0, t1 = 0;
    ASSERT(last_rule_of(&f, &m1, &t1));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x") VIA_SUB("b", "3", "x", "iface:ppp0"));
    uint32_t m2 = 0, t2 = 0;
    ASSERT(last_rule_of(&f, &m2, &t2));
    size_t gone = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT(m2 != m1);
    ASSERT(t2 != t1);
    ASSERT_EQ_FMT((size_t)0, gone, "%zu");
    PASS();
}

TEST a_target_coming_back_while_held_takes_its_held_route_again(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    memset(&g_heard, 0, sizeof g_heard);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    uint32_t m1 = 0, t1 = 0;
    ASSERT(last_rule_of(&f, &m1, &t1));
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:ppp0"));
    forgot_taken(&f, 0);
    size_t made = via_rules(&f, RTM_NEWRULE);
    g_heard.f = &f;
    firc_tunrun_set_via_listener(f.run, via_heard, &g_heard);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    size_t made_back = via_rules(&f, RTM_NEWRULE);
    uint32_t back_mark = g_heard.n == 1 ? g_heard.v[0].mark : 0;
    bool back_up = g_heard.n == 1 && g_heard.v[0].up;
    size_t routed = dfb_routes(&f, RTM_NEWROUTE, 7);
    size_t unrouted = dfb_routes(&f, RTM_DELROUTE, 7);
    fake_rtnl_set_link_flags(f.kernel, 0);
    firc_tunrun_link(f.run, "eth3", false);
    size_t down = dfb_routes(&f, RTM_DELROUTE, 7);
    bool heard_down = g_heard.n == 1 && !g_heard.v[0].up && g_heard.v[0].mark == m1;
    tick_at(&f, 600000);
    size_t gone = via_rules(&f, RTM_DELRULE);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    g_heard.f = NULL;
    forget_down(&f);
    ASSERT_EQ_FMT(made, made_back, "%zu");
    ASSERT_EQ_FMT(m1, back_mark, "%#x");
    ASSERT(back_up);
    ASSERT(routed >= 2);
    ASSERT_EQ_FMT(unrouted + 1, down, "%zu");
    ASSERT(heard_down);
    ASSERT_EQ_FMT((size_t)0, gone, "%zu");
    PASS();
}

TEST a_target_refused_a_field_is_set_up_when_a_held_route_goes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    for (unsigned g = 1; g < FIRC_MARK_MAX_GROUPS; g++) {
        char owner[16];
        snprintf(owner, sizeof owner, "g:%u", g);
        uint32_t field = 0;
        ASSERT_EQ(FIRC_OK, firc_rtnl_alloc_mark_field_for(f.rtnl, owner, &field));
    }
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    uint32_t m1 = 0, t1 = 0;
    ASSERT(last_rule_of(&f, &m1, &t1));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x") VIA_SUB("b", "3", "x", "iface:ppp0"));
    forgot_taken(&f, 0);
    size_t refused = via_rules(&f, RTM_NEWRULE);
    g_flows.open = false;
    tick_at(&f, 5000);
    size_t gone = via_rules(&f, RTM_DELRULE);
    uint32_t m2 = 0, t2 = 0;
    bool made = last_rule_of(&f, &m2, &t2);
    size_t now = via_rules(&f, RTM_NEWRULE);
    forget_down(&f);
    ASSERT_EQ_FMT(0xff0000u, m1, "%#x");
    ASSERT_EQ_FMT((size_t)1, refused, "%zu");
    ASSERT_EQ_FMT((size_t)1, gone, "%zu");
    ASSERT(made);
    ASSERT_EQ_FMT((size_t)2, now, "%zu");
    ASSERT_EQ_FMT(m1, m2, "%#x");
    PASS();
}

TEST stop_removes_a_held_via_route_at_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    forgot_taken(&f, 0);
    size_t held = via_rules(&f, RTM_DELRULE);
    firc_tunrun_stop(f.run, 0);
    size_t gone = via_rules(&f, RTM_DELRULE);
    size_t routes = dfb_routes(&f, RTM_DELROUTE, 7);
    int all_calls = g_forget.all_calls;
    forget_down(&f);
    ASSERT_EQ_FMT((size_t)0, held, "%zu");
    ASSERT_EQ_FMT((size_t)1, gone, "%zu");
    ASSERT_EQ_FMT((size_t)1, routes, "%zu");
    ASSERT_EQ(0, all_calls);
    PASS();
}



TEST at_stop_a_mark_both_drained_and_live_is_forgotten_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    subs_up(&f);
    forget_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    uint32_t m1 = 0, t1 = 0;
    ASSERT(last_rule_of(&f, &m1, &t1));
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    rules_vanish(&f, m1, t1);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x") VIA_SUB("b", "3", "x", "iface:ppp0"));
    uint32_t m2 = 0, t2 = 0;
    ASSERT(last_rule_of(&f, &m2, &t2));
    firc_tunrun_stop(f.run, 1000);
    int all_calls = g_forget.all_calls;
    size_t n_all = g_forget.n_all;
    uint32_t a0 = g_forget.all[0];
    forget_down(&f);
    ASSERT_EQ_FMT(m1, m2, "%#x");
    ASSERT_EQ(1, all_calls);
    ASSERT_EQ_FMT((size_t)1, n_all, "%zu");
    ASSERT_EQ_FMT(m1, a0, "%#x");
    PASS();
}

TEST a_busy_retired_route_waits_for_its_fetch_and_its_dns(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 300));
    subs_up(&f);
    forget_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    const uint32_t mark = 0x10000;
    bool busy = run_until(&f, busy_route, &mark, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    forgot_at(0);
    run_ms(&f, 50);
    bool still_busy = firc_tunsubs_route_busy(g_subs, mark);
    size_t while_busy = via_rules(&f, RTM_DELRULE);
    const size_t one = 1;
    bool released = run_until(&f, rules_deleted, &one, 3000);
    sub_srv_stop(&srv);
    forget_down(&f);
    ASSERT(busy);
    ASSERT(still_busy);
    ASSERT_EQ_FMT((size_t)0, while_busy, "%zu");
    ASSERT(released);
    PASS();
}

typedef struct {
    uint32_t mark;
    size_t posted;
} settled_t;

static bool fetch_settled(fx_t *f, const void *arg)
{
    (void)f;
    const settled_t *w = arg;
    size_t posted = 0, pending = 0;
    firc_tunsubs_results_for_test(g_subs, &posted, &pending);
    return posted > w->posted && pending == 0 && !firc_tunsubs_route_busy(g_subs, w->mark);
}

TEST a_fetch_done_alone_never_releases_a_route_whose_dns_is_open(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 300));
    subs_up(&f);
    forget_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    settled_t w = {.mark = 0x10000};
    bool busy = run_until(&f, busy_route, &w.mark, 3000);
    size_t pending = 0;
    firc_tunsubs_results_for_test(g_subs, &w.posted, &pending);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    bool settled = run_until(&f, fetch_settled, &w, 3000);
    size_t held = via_rules(&f, RTM_DELRULE);
    forgot_at(0);
    const size_t one = 1;
    bool released = run_until(&f, rules_deleted, &one, 3000);
    sub_srv_stop(&srv);
    forget_down(&f);
    ASSERT(busy);
    ASSERT(settled);
    ASSERT_EQ_FMT((size_t)0, held, "%zu");
    ASSERT(released);
    PASS();
}

TEST at_stop_the_dns_of_every_fetch_route_closes_once_before_the_routes_go(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    subs_up(&f);
    forget_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3") VIA_SUB("b", "3", "x", "iface:ppp0"));
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3") VIA_PLAIN("b", "3", "x"));
    int retired = g_forget.calls;
    uint32_t held = g_forget.mark[0];
    firc_tunrun_stop(f.run, 1000);
    int all_calls = g_forget.all_calls;
    size_t n_all = g_forget.n_all;
    uint32_t a0 = g_forget.all[0], a1 = g_forget.all[1];
    size_t rules_at = g_forget.all_rules_at;
    size_t gone = via_rules(&f, RTM_DELRULE);
    int calls = g_forget.calls;
    forget_down(&f);
    ASSERT_EQ(1, retired);
    ASSERT_EQ(1, calls);
    ASSERT_EQ(1, all_calls);
    ASSERT_EQ_FMT((size_t)2, n_all, "%zu");
    ASSERT(a0 != 0 && a1 != 0 && a0 != a1);
    ASSERT(a0 == held || a1 == held);
    ASSERT_EQ_FMT((size_t)0, rules_at, "%zu");
    ASSERT_EQ_FMT((size_t)2, gone, "%zu");
    PASS();
}

TEST a_route_that_cannot_be_set_up_is_no_fetch_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    subs_up(&f);
    g_n_routes_said = 0;
    firc_tunrun_set_fetch_routes(f.run, routes_said, NULL);
    fake_rtnl_fail_next_of(f.kernel, RTM_NEWRULE, EPERM);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    int failed = g_n_routes_said;
    firc_tunrun_set_fetch_routes(f.run, NULL, NULL);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    int detached = g_n_routes_said;
    ASSERT_EQ(1, failed);
    ASSERT_FALSE(g_routes_said[0]);
    ASSERT_EQ(1, detached);
    fx_down(&f);
    PASS();
}

static void *no_realloc(void *p, size_t n)
{
    (void)p;
    (void)n;
    return NULL;
}

TEST a_busy_route_with_no_room_to_drain_stays_until_stop(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    firc_event_reset_for_test();
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 600));
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    const uint32_t mark = 0x10000;
    bool busy = run_until(&f, busy_route, &mark, 3000);
    firc_tunrun_set_realloc_for_test(no_realloc);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    firc_tunrun_set_realloc_for_test(NULL);
    size_t kept_rules = via_rules(&f, RTM_DELRULE);
    size_t kept_routes = dfb_routes(&f, RTM_DELROUTE, 7);
    int warned = journal_all("the fetch routes are not updated");
    run_ms(&f, 800);
    firc_tunrun_stop(f.run, 1000);
    sub_srv_stop(&srv);
    ASSERT(busy);
    ASSERT_EQ_FMT((size_t)0, kept_rules, "%zu");
    ASSERT_EQ_FMT((size_t)0, kept_routes, "%zu");
    ASSERT_EQ(1, warned);
    ASSERT_EQ_FMT((size_t)1, via_rules(&f, RTM_DELRULE), "%zu");
    ASSERT_EQ_FMT((size_t)1, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET6), "%zu");
    ASSERT_EQ_FMT((size_t)1, fake_rtnl_count(f.kernel, RTM_DELROUTE, RTN_BLACKHOLE), "%zu");
    fx_down(&f);
    PASS();
}

TEST a_drain_takes_the_room_an_earlier_one_left(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 300));
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    const uint32_t mark = 0x10000;
    bool busy = run_until(&f, busy_route, &mark, 3000);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    const size_t one = 1;
    bool released = run_until(&f, rules_deleted, &one, 3000);
    run_ms(&f, 400);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "sub", "iface:eth3"));
    const uint32_t mark_again = last_rule_mark(&f);
    firc_err_t asked = firc_tunsubs_refresh(g_subs, "a");
    bool busy_again = run_until(&f, busy_route, &mark_again, 3000);
    firc_tunrun_set_realloc_for_test(no_realloc);
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "sub"));
    firc_tunrun_set_realloc_for_test(NULL);
    size_t at_once = via_rules(&f, RTM_DELRULE);
    const size_t two = 2;
    bool released_again = run_until(&f, rules_deleted, &two, 3000);
    sub_srv_stop(&srv);
    ASSERT(busy);
    ASSERT(released);
    ASSERT_EQ(FIRC_OK, asked);
    ASSERT(busy_again);
    ASSERT_EQ_FMT((size_t)1, at_once, "%zu");
    ASSERT(released_again);
    fx_down(&f);
    PASS();
}

TEST a_new_subs_gets_the_fetch_routes_at_once(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    set_x_body(SUB_BODY);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 0));
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    size_t routed = dfb_routes(&f, RTM_NEWROUTE, 7);
    subs_up(&f);
    const uint32_t marks[1] = {0};
    firc_tunsubs_want(g_subs, firc_tunrun_config(f.run), marks);
    int one = 1;
    bool fetched = run_until(&f, marked, &one, 3000);
    sub_srv_stop(&srv);
    uint32_t first = 0;
    ASSERT(routed >= 1);
    ASSERT(fetched);
    ASSERT_EQ(1, via_marks(&first));
    ASSERT_EQ_FMT(0x40010000u, first, "%#x");
    ASSERT_STR_EQ("", sub_error(&f, "a"));
    fx_down(&f);
    PASS();
}

static size_t gw_routes(fx_t *f, const uint8_t gw[4])
{
    static fake_rtnl_msg_t m[256];
    size_t n = fake_rtnl_messages(f->kernel, m, 256), c = 0;
    for (size_t i = 0; i < n && i < 256; i++) {
        if (m[i].type == RTM_NEWROUTE && m[i].family == AF_INET && m[i].table == START &&
            m[i].rtm_type == RTN_UNICAST && m[i].oif == 7 && m[i].gw_len == 4 && memcmp(m[i].gw, gw, 4) == 0) {
            c++;
        }
    }
    return c;
}

TEST a_moved_gateway_rewrites_a_via_route_on_the_same_device(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP));
    via_env(&f);
    const uint8_t gw_a[4] = {10, 0, 0, 1}, gw_b[4] = {10, 0, 0, 2};
    fake_rtnl_set_gateway(f.kernel, 7, gw_a, 4);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    ASSERT(gw_routes(&f, gw_a) >= 1);
    ASSERT_EQ_FMT((size_t)0, gw_routes(&f, gw_b), "%zu");
    fake_rtnl_set_gateway(f.kernel, 7, gw_b, 4);
    firc_tunrun_refresh_uplinks(f.run, "eth3");
    ASSERT_EQ_FMT((size_t)1, gw_routes(&f, gw_b), "%zu");
    fx_down(&f);
    PASS();
}

TEST an_ethernet_fetch_route_waits_for_its_gateway(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP));
    via_env(&f);
    set_x_body(SUB_BODY);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    run_ms(&f, 300);
    size_t early = dfb_routes(&f, RTM_NEWROUTE, 7);
    static char early_why[96];
    snprintf(early_why, sizeof early_why, "%s", sub_error(&f, "a"));
    uint32_t first = 0;
    int early_marks = via_marks(&first);
    const uint8_t gw[4] = {10, 0, 0, 1};
    fake_rtnl_set_gateway(f.kernel, 7, gw, 4);
    firc_tunrun_refresh_uplinks(f.run, "eth3");
    size_t routed = gw_routes(&f, gw);
    size_t any = dfb_routes(&f, RTM_NEWROUTE, 7);
    int one = 1;
    bool fetched = run_until(&f, marked, &one, 3000);
    run_ms(&f, 300);
    int marks = via_marks(&first);
    sub_srv_stop(&srv);
    ASSERT_EQ_FMT((size_t)0, early, "%zu");
    ASSERT_STR_EQ("interface eth3 has no gateway yet", early_why);
    ASSERT_EQ(0, early_marks);
    ASSERT_EQ_FMT((size_t)1, routed, "%zu");
    ASSERT_EQ_FMT((size_t)1, any, "%zu");
    ASSERT(fetched);
    ASSERT_EQ(1, marks);
    ASSERT_STR_EQ("", sub_error(&f, "a"));
    fx_down(&f);
    PASS();
}

TEST an_ethernet_with_an_on_link_default_carries_a_fetch(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP));
    via_env(&f);
    set_x_body(SUB_BODY);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 0));
    const uint8_t any[4] = {0};
    fake_rtnl_add_route(f.kernel, AF_INET, RT_TABLE_MAIN, RTN_UNICAST, RTPROT_BOOT, any, 0, 0);
    fake_rtnl_route_via(f.kernel, 7, NULL, 0);
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    int one = 1;
    bool fetched = run_until(&f, marked, &one, 3000);
    sub_srv_stop(&srv);
    ASSERT(fetched);
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 7) >= 1);
    ASSERT_STR_EQ("", sub_error(&f, "a"));
    fx_down(&f);
    PASS();
}

static bool mark_used(uint32_t mark)
{
    pthread_mutex_lock(&g_mark_mu);
    bool used = false;
    for (int i = 0; i < g_n_via_marks; i++) {
        used = used || g_via_marks[i] == mark;
    }
    pthread_mutex_unlock(&g_mark_mu);
    return used;
}

static uint32_t g_hold_mark;
static int g_held;

static void hold_on_delrule(const fake_rtnl_msg_t *m, void *ud)
{
    (void)ud;
    if (m->type != RTM_DELRULE || m->family != AF_INET || m->mark != g_hold_mark || g_held != 0) {
        return;
    }
    int64_t deadline = now_ms() + 3000;
    size_t posted = 0, pending = 0;
    firc_tunsubs_results_for_test(g_subs, &posted, &pending);
    while (posted < 2 && now_ms() < deadline) {
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
        firc_tunsubs_results_for_test(g_subs, &posted, &pending);
    }
    g_held = posted >= 2 ? 1 : -1;
}

TEST a_retired_route_leaves_the_fetches_before_its_rule_goes(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 600));
    set_x_body(SUB_BODY);
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("b", "3", "sub", "iface:ppp0") VIA_SUB("a", "2", "x", "iface:eth3"));
    const uint32_t first = 0x10000;
    bool busy = run_until(&f, busy_route, &first, 3000);
    size_t posted = 0, pending = 0;
    firc_tunsubs_results_for_test(g_subs, &posted, &pending);
    g_hold_mark = 0x20000;
    g_held = 0;
    fake_rtnl_on_record(f.kernel, hold_on_delrule, NULL);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("b", "3", "sub", "iface:ppp0") VIA_PLAIN("a", "2", "x"));
    fake_rtnl_on_record(f.kernel, NULL, NULL);
    run_ms(&f, 100);
    sub_srv_stop(&srv);
    ASSERT(busy);
    ASSERT_EQ_FMT((size_t)0, posted, "%zu");
    ASSERT_EQ(1, g_held);
    ASSERT(mark_used(0x40010000));
    ASSERT_FALSE(mark_used(0x40020000));
    fx_down(&f);
    PASS();
}

TEST stop_removes_every_via_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:ppp0") VIA_SUB("b", "3", "x", "iface:eth3"));
    ASSERT_EQ_FMT((size_t)2, via_rules(&f, RTM_NEWRULE), "%zu");
    firc_tunrun_stop(f.run, 1000);
    ASSERT_EQ_FMT((size_t)2, via_rules(&f, RTM_DELRULE), "%zu");
    ASSERT_EQ_FMT((size_t)2, count(&f, RTM_DELRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET6), "%zu");
    ASSERT_EQ_FMT((size_t)2, fake_rtnl_count(f.kernel, RTM_DELROUTE, RTN_BLACKHOLE), "%zu");
    ASSERT_EQ_FMT((size_t)1, oif_routes(&f, RTM_DELROUTE, 5), "%zu");
    ASSERT_EQ_FMT((size_t)1, oif_routes(&f, RTM_DELROUTE, 7), "%zu");
    fx_down(&f);
    PASS();
}

TEST the_first_apply_fetches_through_a_ready_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    firc_event_reset_for_test();
    set_x_body(SUB_BODY);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 0));
    subs_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    int one = 1;
    bool fetched = run_until(&f, marked, &one, 3000);
    run_ms(&f, 200);
    sub_srv_stop(&srv);
    uint32_t first = 0;
    ASSERT(fetched);
    ASSERT_EQ(1, via_marks(&first));
    ASSERT_EQ_FMT(0x40010000u, first, "%#x");
    ASSERT_EQ(0, journal_all("fetch failed"));
    ASSERT_STR_EQ("", sub_error(&f, "a"));
    fx_down(&f);
    PASS();
}

TEST a_settled_network_change_rewrites_a_via_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 7) >= 1);
    fake_rtnl_set_link_flags(f.kernel, 0);
    run_ms(&f, 100);
    size_t quiet = dfb_routes(&f, RTM_DELROUTE, 7);
    firc_tunrun_net_event(f.run, "ppp0");
    const size_t one = 1;
    ASSERT(run_until(&f, routes_deleted, &one, 4000));
    ASSERT_EQ_FMT((size_t)0, quiet, "%zu");
    fx_down(&f);
    PASS();
}

TEST a_body_change_rewrites_a_via_route_whose_link_went(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    ASSERT(dfb_routes(&f, RTM_NEWROUTE, 7) >= 1);
    fake_rtnl_set_link_flags(f.kernel, 0);
    run_ms(&f, 100);
    ASSERT_EQ_FMT((size_t)0, dfb_routes(&f, RTM_DELROUTE, 7), "%zu");
    firc_tunrun_bodies_changed(f.run);
    ASSERT_EQ_FMT((size_t)1, dfb_routes(&f, RTM_DELROUTE, 7), "%zu");
    fx_down(&f);
    PASS();
}

TEST a_tunnel_whose_uplink_failed_gets_no_fetch_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    fake_rtnl_fail_next_of(f.kernel, RTM_NEWRULE, EPERM);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3") "    uplink: iface:ppp0\n");
    ASSERT_EQ_FMT((size_t)0, count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET6), "%zu");
    ASSERT_EQ_FMT((size_t)0, dfb_routes(&f, RTM_NEWROUTE, 7), "%zu");
    fx_down(&f);
    PASS();
}

TEST another_tunnels_event_writes_no_via_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    setenv("FAKE_DEV_tunvless1", "sleep 0.3\n" FB_UP("1"), 1);
    apply_yaml(&f, "tunnels:\n" FB_V("w", "1", "0000000a") VIA_SUB("a", "2", "x", "iface:eth3"));
    size_t before = dfb_routes(&f, RTM_NEWROUTE, 7);
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "w", FIRC_TUN_ST_UP, 3000));
    run_ms(&f, 200);
    ASSERT(before >= 1);
    ASSERT_EQ_FMT(before, dfb_routes(&f, RTM_NEWROUTE, 7), "%zu");
    fx_down(&f);
    PASS();
}

TEST a_draining_fetch_route_is_never_taken_for_an_uplink(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    via_env(&f);
    static sub_srv_t srv;
    ASSERT(sub_srv_start(&srv, 600));
    subs_up(&f);
    setenv("FAKE_DEV_tunvless1", FB_UP("1"), 1);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") VIA_SUB("a", "2", "sub", "v"));
    const uint32_t mark = 0x10000;
    bool busy = run_until(&f, busy_route, &mark, 3000);
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") VIA_PLAIN("a", "2", "sub"));
    apply_yaml(&f, "tunnels:\n" FB_V("v", "1", "0000000a") "    uplink: iface:eth3\n" VIA_PLAIN("a", "2", "sub"));
    size_t rules = via_rules(&f, RTM_NEWRULE);
    uint32_t field = field_of(&f, "tun:v");
    const size_t one = 1;
    bool released = run_until(&f, rules_deleted, &one, 3000);
    sub_srv_stop(&srv);
    ASSERT(busy);
    ASSERT_EQ_FMT((size_t)2, rules, "%zu");
    ASSERT_EQ_FMT(2u, field, "%u");
    ASSERT(released);
    fx_down(&f);
    PASS();
}

static void list_targets(fx_t *f, const char *a, const char *b)
{
    char t[2][22];
    memset(t, 0, sizeof t);
    size_t n = 0;
    if (a != NULL) {
        snprintf(t[n++], sizeof t[0], "%s", a);
    }
    if (b != NULL) {
        snprintf(t[n++], sizeof t[0], "%s", b);
    }
    firc_tunrun_set_list_targets(f->run, (const char (*)[22])t, n);
}

static void list_up(fx_t *f)
{
    via_env(f);
    memset(&g_heard, 0, sizeof g_heard);
    subs_up(f);
    firc_tunrun_set_via_listener(f->run, via_heard, &g_heard);
}

typedef struct {
    uint32_t busy;
    uint32_t asked;
    int calls;
} list_busy_t;

static list_busy_t g_list_busy;

static bool list_busy(void *ud, uint32_t mark)
{
    list_busy_t *b = ud;
    b->calls++;
    b->asked = mark;
    return b->busy != 0 && b->busy == mark;
}

TEST a_list_target_gets_a_route_with_no_subscription(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels: []\n");
    size_t before = via_rules(&f, RTM_NEWRULE);
    size_t routes_before = fake_rtnl_count(f.kernel, RTM_NEWROUTE, RTN_UNICAST);
    list_targets(&f, "iface:eth3", NULL);
    size_t after = via_rules(&f, RTM_NEWRULE);
    size_t after6 = count(&f, RTM_NEWRULE, 0, FIRC_RULE_PRIORITY_TUNNEL, AF_INET6);
    size_t holes = fake_rtnl_count(f.kernel, RTM_NEWROUTE, RTN_BLACKHOLE);
    size_t unreachable = fake_rtnl_count(f.kernel, RTM_NEWROUTE, RTN_UNREACHABLE);
    size_t defaults = fake_rtnl_count(f.kernel, RTM_NEWROUTE, RTN_UNICAST);
    size_t eth3 = dfb_routes(&f, RTM_NEWROUTE, 7);
    firc_tun_route_t r = heard_copy("iface:eth3");
    size_t n = g_heard.n;
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)0, routes_before, "%zu");
    ASSERT_EQ_FMT((size_t)1, after, "%zu");
    ASSERT_EQ_FMT((size_t)1, after6, "%zu");
    ASSERT_EQ_FMT((size_t)1, holes, "%zu");
    ASSERT_EQ_FMT((size_t)1, unreachable, "%zu");
    ASSERT_EQ_FMT((size_t)1, defaults, "%zu");
    ASSERT_EQ_FMT((size_t)1, eth3, "%zu");
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_EQ_FMT(0x10000u, r.mark, "%#x");
    fx_down(&f);
    PASS();
}

TEST a_list_target_gets_a_route_when_tunnels_yaml_did_not_load(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    char cache[160];
    snprintf(cache, sizeof cache, "%s/cache", f.dir);
    (void)mkdir(cache, 0700);
    char kept[200];
    snprintf(kept, sizeof kept, "%s/0123456789abcdef", cache);
    FILE *fp = fopen(kept, "w");
    ASSERT(fp != NULL);
    fputs("body", fp);
    fclose(fp);
    list_targets(&f, "iface:eth3", NULL);
    size_t before = via_rules(&f, RTM_NEWRULE);
    firc_err_t err = firc_tunrun_start(f.run, NULL);
    size_t rules = via_rules(&f, RTM_NEWRULE);
    firc_tun_route_t r = heard_copy("iface:eth3");
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT(err != FIRC_OK);
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)1, rules, "%zu");
    ASSERT_EQ_FMT(0x10000u, r.mark, "%#x");
    ASSERT_EQ(0, access(kept, F_OK));
    fx_down(&f);
    PASS();
}

TEST a_target_shared_by_a_list_and_a_subscription_is_one_route(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels:\n" VIA_SUB("a", "2", "x", "iface:eth3"));
    list_targets(&f, "iface:eth3", NULL);
    size_t made = via_rules(&f, RTM_NEWRULE);
    size_t heard_both = g_heard.n;
    uint32_t mark = heard_copy("iface:eth3").mark;
    apply_yaml(&f, "tunnels:\n" VIA_PLAIN("a", "2", "x"));
    size_t kept = via_rules(&f, RTM_DELRULE);
    size_t heard_list = g_heard.n;
    uint32_t still = heard_copy("iface:eth3").mark;
    list_targets(&f, NULL, NULL);
    const size_t one = 1;
    bool drained = run_until(&f, rules_deleted, &one, 3000);
    size_t heard_none = g_heard.n;
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT_EQ_FMT((size_t)1, made, "%zu");
    ASSERT_EQ_FMT((size_t)1, heard_both, "%zu");
    ASSERT(mark != 0);
    ASSERT_EQ_FMT((size_t)0, kept, "%zu");
    ASSERT_EQ_FMT((size_t)1, heard_list, "%zu");
    ASSERT_EQ_FMT(mark, still, "%#x");
    ASSERT(drained);
    ASSERT_EQ_FMT((size_t)0, heard_none, "%zu");
    fx_down(&f);
    PASS();
}

TEST a_list_target_on_a_disabled_tunnel_is_a_route_not_up(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels:\n" FB_VOFF("v", "1", "0000000a"));
    list_targets(&f, "v", NULL);
    firc_tun_route_t r = heard_copy("v");
    size_t rules = via_rules(&f, RTM_NEWRULE);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT_EQ_FMT((size_t)1, rules, "%zu");
    ASSERT(r.mark != 0);
    ASSERT_FALSE(r.up);
    ASSERT_STR_EQ("tunnel v is not up", r.why);
    fx_down(&f);
    PASS();
}

TEST a_list_target_naming_no_tunnel_is_a_route_not_up(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels:\n" FB_VOFF("v", "1", "0000000a"));
    list_targets(&f, "tunnelX", "v");
    firc_tun_route_t x = heard_copy("tunnelX");
    firc_tun_route_t v = heard_copy("v");
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT(x.mark != 0);
    ASSERT_FALSE(x.up);
    ASSERT_STR_EQ("tunnel tunnelX is not on the router", x.why);
    ASSERT_STR_EQ("tunnel v is not up", v.why);
    fx_down(&f);
    PASS();
}

TEST a_drain_held_by_a_list_job_is_not_released(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    memset(&g_list_busy, 0, sizeof g_list_busy);
    firc_tunrun_set_via_busy(f.run, list_busy, &g_list_busy);
    apply_yaml(&f, "tunnels: []\n");
    list_targets(&f, "iface:eth3", NULL);
    uint32_t mark = heard_copy("iface:eth3").mark;
    g_list_busy.busy = mark;
    list_targets(&f, NULL, NULL);
    run_ms(&f, 100);
    firc_tunrun_guard_for_test(f.run);
    size_t busy = via_rules(&f, RTM_DELRULE);
    uint32_t asked = g_list_busy.asked;
    firc_tunrun_via_idle(f.run);
    size_t busy_idle = via_rules(&f, RTM_DELRULE);
    g_list_busy.busy = 0;
    firc_tunrun_guard_for_test(f.run);
    run_ms(&f, 100);
    size_t no_idle = via_rules(&f, RTM_DELRULE);
    firc_tunrun_via_idle(f.run);
    size_t idle = via_rules(&f, RTM_DELRULE);
    uint32_t gone = last_rule_gone(&f);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT(mark != 0);
    ASSERT_EQ_FMT(mark, asked, "%#x");
    ASSERT_EQ_FMT((size_t)0, busy, "%zu");
    ASSERT_EQ_FMT((size_t)0, busy_idle, "%zu");
    ASSERT_EQ_FMT((size_t)0, no_idle, "%zu");
    ASSERT_EQ_FMT((size_t)1, idle, "%zu");
    ASSERT_EQ_FMT(mark, gone, "%#x");
    fx_down(&f);
    PASS();
}

TEST a_held_drain_is_not_released_past_the_cap_while_a_list_job_holds_it(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    memset(&g_list_busy, 0, sizeof g_list_busy);
    firc_tunrun_set_via_busy(f.run, list_busy, &g_list_busy);
    apply_yaml(&f, "tunnels: []\n");
    list_targets(&f, "iface:eth3", NULL);
    uint32_t m = 0, tb = 0;
    ASSERT(last_rule_of(&f, &m, &tb));
    list_targets(&f, NULL, NULL);
    forgot_busy(&f, 0);
    g_list_busy.busy = m;
    tick_at(&f, 600001);
    size_t capped_busy = via_rules(&f, RTM_DELRULE);
    g_list_busy.busy = 0;
    firc_tunrun_via_idle(f.run);
    tick_at(&f, 5000);
    size_t freed = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 594999);
    size_t short_of_cap = via_rules(&f, RTM_DELRULE);
    tick_at(&f, 1);
    size_t capped = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT(m != 0);
    ASSERT_EQ_FMT((size_t)0, capped_busy, "%zu");
    ASSERT_EQ_FMT((size_t)0, freed, "%zu");
    ASSERT_EQ_FMT((size_t)0, short_of_cap, "%zu");
    ASSERT_EQ_FMT((size_t)1, capped, "%zu");
    PASS();
}

TEST a_held_drain_freed_by_a_list_job_goes_once_its_flows_end(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    hold_up(&f);
    memset(&g_list_busy, 0, sizeof g_list_busy);
    firc_tunrun_set_via_busy(f.run, list_busy, &g_list_busy);
    apply_yaml(&f, "tunnels: []\n");
    list_targets(&f, "iface:eth3", NULL);
    uint32_t m = 0, tb = 0;
    ASSERT(last_rule_of(&f, &m, &tb));
    list_targets(&f, NULL, NULL);
    forgot_busy(&f, 0);
    g_list_busy.busy = m;
    tick_at(&f, 600001);
    g_list_busy.busy = 0;
    firc_tunrun_via_idle(f.run);
    tick_at(&f, 5000);
    size_t open = via_rules(&f, RTM_DELRULE);
    g_flows.open = false;
    tick_at(&f, 5000);
    size_t closed = via_rules(&f, RTM_DELRULE);
    forget_down(&f);
    ASSERT_EQ_FMT((size_t)0, open, "%zu");
    ASSERT_EQ_FMT((size_t)1, closed, "%zu");
    PASS();
}

TEST a_list_target_set_whose_apply_failed_is_applied_when_set_again(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels: []\n");
    list_targets(&f, "iface:eth3", NULL);
    firc_tunrun_set_realloc_for_test(no_realloc);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    firc_tunrun_set_realloc_for_test(NULL);
    size_t failed = via_rules(&f, RTM_NEWRULE);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    size_t again = via_rules(&f, RTM_NEWRULE);
    size_t n = g_heard.n;
    size_t written = fake_rtnl_messages(f.kernel, NULL, 0);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    size_t settled = fake_rtnl_messages(f.kernel, NULL, 0);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT_EQ_FMT((size_t)1, failed, "%zu");
    ASSERT_EQ_FMT((size_t)2, again, "%zu");
    ASSERT_EQ_FMT((size_t)2, n, "%zu");
    ASSERT_EQ_FMT(written, settled, "%zu");
    fx_down(&f);
    PASS();
}

TEST a_list_target_set_whose_apply_failed_is_applied_by_the_guard(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels: []\n");
    list_targets(&f, "iface:eth3", NULL);
    firc_tunrun_set_realloc_for_test(no_realloc);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    firc_tunrun_set_realloc_for_test(NULL);
    size_t failed = via_rules(&f, RTM_NEWRULE);
    firc_tunrun_guard_for_test(f.run);
    size_t guarded = via_rules(&f, RTM_NEWRULE);
    size_t n = g_heard.n;
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT_EQ_FMT((size_t)1, failed, "%zu");
    ASSERT_EQ_FMT((size_t)2, guarded, "%zu");
    ASSERT_EQ_FMT((size_t)2, n, "%zu");
    fx_down(&f);
    PASS();
}

static void *no_alloc(size_t n, size_t size)
{
    (void)n;
    (void)size;
    return NULL;
}

typedef struct {
    int calls;
    int owed;
} list_again_t;

static list_again_t g_list_again;

static void list_again(void *ud, bool owed)
{
    list_again_t *a = ud;
    a->calls++;
    if (owed) {
        a->owed++;
    }
}

TEST a_lasting_shortage_says_so_once_per_episode(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels: []\n");
    char logp[256];
    snprintf(logp, sizeof logp, "%s/log", f.dir);
    int lfd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT(lfd >= 0);
    list_targets(&f, "iface:eth3", NULL);
    firc_log_set_fd(lfd);
    firc_tunrun_set_realloc_for_test(no_realloc);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    for (int i = 0; i < 5; i++) {
        firc_tunrun_guard_for_test(f.run);
    }
    firc_tunrun_set_realloc_for_test(NULL);
    firc_tunrun_guard_for_test(f.run);
    size_t healed = via_rules(&f, RTM_NEWRULE);
    firc_tunrun_set_realloc_for_test(no_realloc);
    list_targets(&f, "iface:eth3", NULL);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    firc_tunrun_guard_for_test(f.run);
    firc_tunrun_set_realloc_for_test(NULL);
    firc_log_set_fd(STDOUT_FILENO);
    close(lfd);
    static char log[8192];
    slurp(logp, log, sizeof log);
    unlink(logp);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    ASSERT_EQ_FMT((size_t)2, healed, "%zu");
    ASSERT_EQ(2, said(log, "WRN tunnels: out of memory, the fetch routes are not updated\n"));
    PASS();
}

TEST a_list_target_set_that_could_not_be_kept_is_asked_again(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels: []\n");
    memset(&g_list_again, 0, sizeof g_list_again);
    firc_tunrun_set_list_again(f.run, list_again, &g_list_again);
    list_targets(&f, "iface:eth3", NULL);
    firc_tunrun_guard_for_test(f.run);
    int idle_owed = g_list_again.owed;
    firc_tunrun_set_calloc_for_test(no_alloc);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    firc_tunrun_set_calloc_for_test(NULL);
    firc_tunrun_guard_for_test(f.run);
    int owed = g_list_again.owed;
    list_targets(&f, "iface:eth3", "iface:ppp0");
    size_t rules = via_rules(&f, RTM_NEWRULE);
    firc_tunrun_guard_for_test(f.run);
    int settled = g_list_again.owed;
    firc_tunrun_set_list_again(f.run, NULL, NULL);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    ASSERT_EQ(0, idle_owed);
    ASSERT_EQ(1, owed);
    ASSERT_EQ_FMT((size_t)2, rules, "%zu");
    ASSERT_EQ(1, settled);
    PASS();
}

TEST an_app_following_the_runner_gets_its_list_targets_asked_again(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels: []\n");
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);
    ASSERT(app != NULL);
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{9, 9, 9, 9}};
    ASSERT_EQ(FIRC_OK, firc_strset(&g->name, "g"));
    ASSERT_EQ(FIRC_OK, firc_strset(&g->iface, "eth0"));
    firc_group_list_t *l = test_group_add_list_at(g, "https://x.example/l");
    ASSERT(l != NULL);
    snprintf(l->fetch_via, sizeof l->fetch_via, "%s", "iface:eth3");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));
    firc_tunrun_set_calloc_for_test(no_alloc);
    firc_app_follow_tunrun(app, f.run);
    firc_tunrun_set_calloc_for_test(NULL);
    size_t short_of_memory = via_rules(&f, RTM_NEWRULE);
    firc_tunrun_guard_for_test(f.run);
    size_t asked_again = via_rules(&f, RTM_NEWRULE);
    firc_app_set_list_targets_listener(app, NULL, NULL);
    firc_tunrun_set_list_again(f.run, NULL, NULL);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    firc_app_destroy(app);
    firc_config_clear(&cfg);
    ASSERT_EQ_FMT((size_t)0, short_of_memory, "%zu");
    ASSERT_EQ_FMT((size_t)1, asked_again, "%zu");
    PASS();
}

TEST a_list_target_copy_shortage_says_so_once_per_episode(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels: []\n");
    char logp[256];
    snprintf(logp, sizeof logp, "%s/log", f.dir);
    int lfd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT(lfd >= 0);
    firc_log_set_fd(lfd);
    firc_tunrun_set_calloc_for_test(no_alloc);
    list_targets(&f, "iface:eth3", NULL);
    list_targets(&f, "iface:eth3", NULL);
    list_targets(&f, "iface:eth3", NULL);
    firc_tunrun_set_calloc_for_test(NULL);
    list_targets(&f, "iface:eth3", NULL);
    size_t healed = via_rules(&f, RTM_NEWRULE);
    firc_tunrun_set_calloc_for_test(no_alloc);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    list_targets(&f, "iface:eth3", "iface:ppp0");
    firc_tunrun_set_calloc_for_test(NULL);
    firc_log_set_fd(STDOUT_FILENO);
    close(lfd);
    static char log[8192];
    slurp(logp, log, sizeof log);
    unlink(logp);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    fx_down(&f);
    ASSERT_EQ_FMT((size_t)1, healed, "%zu");
    ASSERT_EQ(2, said(log, "WRN tunnels: out of memory, the fetch routes of the lists are not updated\n"));
    PASS();
}

TEST list_targets_set_before_start_get_routes_at_start(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    list_targets(&f, "iface:eth3", "iface:ppp0");
    size_t before = via_rules(&f, RTM_NEWRULE);
    apply_yaml(&f, "tunnels: []\n");
    size_t after = via_rules(&f, RTM_NEWRULE);
    size_t n = g_heard.n;
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT_EQ_FMT((size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)2, after, "%zu");
    ASSERT_EQ_FMT((size_t)2, n, "%zu");
    fx_down(&f);
    PASS();
}

TEST setting_the_same_list_targets_again_writes_nothing(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    list_up(&f);
    apply_yaml(&f, "tunnels: []\n");
    list_targets(&f, "iface:eth3", "v");
    size_t before = fake_rtnl_messages(f.kernel, NULL, 0);
    int heard = g_heard.calls;
    list_targets(&f, "iface:eth3", "v");
    size_t after = fake_rtnl_messages(f.kernel, NULL, 0);
    int heard_again = g_heard.calls;
    list_targets(&f, "iface:eth3", NULL);
    size_t changed = fake_rtnl_messages(f.kernel, NULL, 0);
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT(before > 0);
    ASSERT_EQ_FMT(before, after, "%zu");
    ASSERT_EQ(heard, heard_again);
    ASSERT(changed > after);
    fx_down(&f);
    PASS();
}

TEST the_snapshot_carries_the_why_to_the_app(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_POINTOPOINT));
    local_up(&f, true, true);
    apply_yaml(&f, "tunnels: []\n");
    list_targets(&f, "iface:eth3", "iface:eth5");
    firc_tun_route_t up = heard_copy("iface:eth3");
    firc_tun_route_t gone = heard_copy("iface:eth5");
    firc_tunrun_set_via_listener(f.run, NULL, NULL);
    ASSERT(up.up);
    ASSERT_STR_EQ("", up.why);
    ASSERT_FALSE(gone.up);
    ASSERT_STR_EQ("interface eth5 is not on the router", gone.why);
    fx_down(&f);
    PASS();
}

SUITE(tunrun)
{
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(uplink_device_names_the_device_packets_leave_by);
    RUN_TEST(journal_lines_read_as_agreed);
    RUN_TEST(quiet_events_write_no_line);
    RUN_TEST(a_failed_uplink_is_not_started_until_a_reload_writes_it);
    RUN_TEST(a_failed_default_route_takes_the_rule_back);
    RUN_TEST(a_failed_uplink_gives_its_mark_field_back);
    RUN_TEST(uplink_ok_follows_the_uplink_route);
    RUN_TEST(a_removed_tunnel_gives_back_its_rule_and_field_once_reaped);
    RUN_TEST(a_restart_gives_a_tunnel_the_field_it_had);
    RUN_TEST(an_apply_frees_seeded_fields_no_tunnel_holds);
    RUN_TEST(an_orphan_dfb_field_is_forgotten_at_apply);
    RUN_TEST(a_removed_tunnel_keeps_its_field_in_the_map_until_reaped);
    RUN_TEST(a_tunnel_back_before_the_reap_keeps_its_uplink);
    RUN_TEST(removed_twice_keeps_the_rule_while_the_first_child_lives);
    RUN_TEST(moving_an_uplink_keeps_the_rule_and_moves_the_default);
    RUN_TEST(a_disabled_tunnel_gets_no_uplink_until_enabled);
    RUN_TEST(switching_to_auto_drops_the_rule_and_the_mark);
    RUN_TEST(an_unchanged_reload_keeps_rule_and_process);
    RUN_TEST(link_up_rewrites_the_default_of_its_own_uplink);
    RUN_TEST(a_reread_of_everything_rewrites_every_uplink);
    RUN_TEST(stop_ends_children_then_removes_uplinks);
    RUN_TEST(only_the_effective_links_reach_tunvless);
    RUN_TEST(a_filter_edit_keeps_tunvless_running);
    RUN_TEST(a_changed_sent_list_reaches_tunvless_without_a_restart);
    RUN_TEST(a_list_past_the_stdin_limit_is_cut_from_the_end);
    RUN_TEST(a_list_of_large_links_over_1_mib_is_sent_whole);
    RUN_TEST(a_save_during_a_refresh_takes_the_new_config);
    RUN_TEST(a_body_change_updates_only_the_tunnel_using_it);
    RUN_TEST(an_apply_sweeps_unused_cache_files);
    RUN_TEST(desync_spawns_without_sources);
    RUN_TEST(tunrun_svc_state_kept_across_set_change);
    RUN_TEST(tunrun_svc_state_survives_a_child_restart);
    RUN_TEST(tunrun_svc_event_for_removed_url_ignored);
    RUN_TEST(tunrun_svc_desync_is_not_checked);
    RUN_TEST(tunrun_svc_source_feeds_every_apply_and_refresh);
    RUN_TEST(tunrun_svc_reaches_a_tunnel_spawned_by_a_body);
    RUN_TEST(desync_kernel_tcp_off_publishes_port_and_flag);
    RUN_TEST(a_nodes_tunnel_publishes_no_desync_flag);
    RUN_TEST(desync_flag_is_published_before_the_child_is_ready);
    RUN_TEST(desync_ready_is_up_and_the_device_not_down);
    RUN_TEST(desync_mapall_sent_at_ready);
    RUN_TEST(desync_ready_sends_pinall_before_mapall);
    RUN_TEST(a_desync_child_without_a_port_still_gets_its_pins);
    RUN_TEST(add_then_delete_during_a_restart_coalesces);
    RUN_TEST(an_order_is_told_to_every_running_desync_tunnel);
    RUN_TEST(a_short_pins_ack_resends_pinall_once_and_leaves_the_map_alone);
    RUN_TEST(a_short_map_ack_leaves_the_pin_counter_at_zero);
    RUN_TEST(a_pin_delta_that_cannot_be_sent_is_followed_by_pinall);
    RUN_TEST(a_pinlost_report_reaches_the_journal_until_the_next_ready);
    RUN_TEST(a_pinlost_report_ends_with_its_tunnel);
    RUN_TEST(a_pinlost_report_is_not_handed_to_the_next_tunnel_on_its_device);
    RUN_TEST(a_removed_desync_tunnels_last_save_is_swept);
    RUN_TEST(a_removed_tunnel_loses_its_bw_file_after_reap);
    RUN_TEST(desync_with_a_down_uplink_is_not_started);
    RUN_TEST(desync_with_an_up_uplink_runs_with_its_mark);
    RUN_TEST(desync_with_auto_uplink_runs_without_a_mark);
    RUN_TEST(an_apply_sweeps_desync_files);
    RUN_TEST(epoch_token_sent_at_ready_and_settle);
    RUN_TEST(reconnect_same_wan_same_token);
    RUN_TEST(epoch_not_sent_without_a_default_route);
    RUN_TEST(epoch_and_settle_are_logged_at_debug);
    RUN_TEST(epoch_token_skips_own_firc_and_non_unicast_defaults);
    RUN_TEST(no_fallback_no_dfb_field_same_argv);
    RUN_TEST(same_config_reapplied_keeps_the_pid);
    RUN_TEST(desync_fallback_set_or_unset_restarts_the_child);
    RUN_TEST(target_change_moves_the_default_without_restart);
    RUN_TEST(a_retarget_with_both_targets_up_sends_down_then_up);
    RUN_TEST(dfb_field_kept_across_restart);
    RUN_TEST(dfb_field_swept_when_tunnel_gone);
    RUN_TEST(fallback_verb_at_target_ready_and_reap);
    RUN_TEST(fallback_down_on_no_node_and_disabled);
    RUN_TEST(iface_fallback_follows_link_and_route_token);
    RUN_TEST(two_sources_through_one_tunnel_share_one_route);
    RUN_TEST(a_via_route_follows_its_tunnel_up_and_no_node);
    RUN_TEST(router_fetch_does_not_allocate_a_policy_rule);
    RUN_TEST(an_iface_via_route_follows_its_link);
    RUN_TEST(targets_that_cannot_carry_say_why);
    RUN_TEST(a_route_that_cannot_be_set_up_says_why_and_never_fetches);
    RUN_TEST(the_via_listener_hears_each_targets_mark_and_v6);
    RUN_TEST(a_via_route_is_not_up_for_fetches_until_the_ipv4_local_mark_is_saved);
    RUN_TEST(a_via_route_carrying_ipv6_also_waits_for_the_ipv6_local_mark);
    RUN_TEST(a_via_route_goes_down_when_the_local_mark_is_lost_and_is_said_once);
    RUN_TEST(a_route_that_is_down_keeps_its_own_reason_while_the_local_mark_is_unsaved);
    RUN_TEST(detaching_the_local_mark_hook_does_not_bring_an_unsaved_route_up);
    RUN_TEST(the_via_listener_hears_a_dropped_target_before_its_route_goes);
    RUN_TEST(an_attached_via_listener_hears_the_current_routes_at_once);
    RUN_TEST(a_failed_via_setup_reaches_the_listener_with_mark_0);
    RUN_TEST(a_route_that_cannot_be_written_says_so);
    RUN_TEST(an_unused_route_keeps_its_default_until_released_after_its_fetch);
    RUN_TEST(another_fetchs_result_keeps_a_busy_retired_route);
    RUN_TEST(fetch_routes_are_said_while_a_route_or_its_drain_is_held);
    RUN_TEST(a_retired_via_route_stays_until_its_own_dns_connections_are_closed);
    RUN_TEST(a_forget_heard_while_the_loop_queue_is_full_is_taken_on_the_next_tick);
    RUN_TEST(a_forget_heard_from_another_thread_releases_its_route);
    RUN_TEST(a_mark_taken_again_after_its_rules_vanished_keeps_each_forget_apart);
    RUN_TEST(a_held_via_route_goes_once_conntrack_has_no_flow_of_its_mark);
    RUN_TEST(a_held_via_route_goes_at_ten_minutes_with_a_warning);
    RUN_TEST(several_held_via_routes_cost_one_count_and_go_by_their_own_field);
    RUN_TEST(held_via_routes_are_counted_every_five_seconds);
    RUN_TEST(no_held_via_route_means_conntrack_is_not_asked);
    RUN_TEST(a_held_via_route_is_not_taken_for_empty_while_ipv4_marks_are_not_saved);
    RUN_TEST(a_held_via_route_with_unsaved_marks_goes_at_ten_minutes);
    RUN_TEST(a_held_via_route_that_carried_ipv6_waits_for_ipv6_marks_to_be_saved);
    RUN_TEST(a_held_via_route_without_ipv6_does_not_wait_for_ipv6_marks);
    RUN_TEST(uncounted_held_routes_are_said_once_per_change);
    RUN_TEST(a_held_via_route_whose_flows_cannot_be_read_goes_at_ten_minutes);
    RUN_TEST(a_via_route_held_with_no_dns_or_conntrack_hook_goes_at_ten_minutes);
    RUN_TEST(a_via_route_is_held_from_its_forget_not_from_its_retire);
    RUN_TEST(a_via_route_is_held_from_the_end_of_a_fetch_that_outlasts_its_forget);
    RUN_TEST(a_held_via_route_says_the_fetch_routes_went_when_it_goes);
    RUN_TEST(a_held_via_route_goes_out_its_target_while_up_then_blackholes);
    RUN_TEST(a_held_route_through_a_tunnel_blackholes_when_the_tunnel_is_not_up);
    RUN_TEST(a_held_route_through_a_removed_tunnel_blackholes_at_once);
    RUN_TEST(a_held_via_routes_mark_is_never_given_to_a_new_target);
    RUN_TEST(a_target_coming_back_while_held_takes_its_held_route_again);
    RUN_TEST(a_target_refused_a_field_is_set_up_when_a_held_route_goes);
    RUN_TEST(stop_removes_a_held_via_route_at_once);
    RUN_TEST(a_list_target_gets_a_route_with_no_subscription);
    RUN_TEST(a_list_target_gets_a_route_when_tunnels_yaml_did_not_load);
    RUN_TEST(a_target_shared_by_a_list_and_a_subscription_is_one_route);
    RUN_TEST(a_list_target_on_a_disabled_tunnel_is_a_route_not_up);
    RUN_TEST(a_list_target_naming_no_tunnel_is_a_route_not_up);
    RUN_TEST(a_drain_held_by_a_list_job_is_not_released);
    RUN_TEST(a_held_drain_is_not_released_past_the_cap_while_a_list_job_holds_it);
    RUN_TEST(a_held_drain_freed_by_a_list_job_goes_once_its_flows_end);
    RUN_TEST(a_list_target_set_whose_apply_failed_is_applied_when_set_again);
    RUN_TEST(a_list_target_set_whose_apply_failed_is_applied_by_the_guard);
    RUN_TEST(a_lasting_shortage_says_so_once_per_episode);
    RUN_TEST(a_list_target_set_that_could_not_be_kept_is_asked_again);
    RUN_TEST(a_list_target_copy_shortage_says_so_once_per_episode);
    RUN_TEST(an_app_following_the_runner_gets_its_list_targets_asked_again);
    RUN_TEST(list_targets_set_before_start_get_routes_at_start);
    RUN_TEST(setting_the_same_list_targets_again_writes_nothing);
    RUN_TEST(the_snapshot_carries_the_why_to_the_app);
    RUN_TEST(at_stop_a_mark_both_drained_and_live_is_forgotten_once);
    RUN_TEST(a_busy_retired_route_waits_for_its_fetch_and_its_dns);
    RUN_TEST(a_fetch_done_alone_never_releases_a_route_whose_dns_is_open);
    RUN_TEST(at_stop_the_dns_of_every_fetch_route_closes_once_before_the_routes_go);
    RUN_TEST(a_route_that_cannot_be_set_up_is_no_fetch_route);
    RUN_TEST(a_busy_route_with_no_room_to_drain_stays_until_stop);
    RUN_TEST(a_drain_takes_the_room_an_earlier_one_left);
    RUN_TEST(a_new_subs_gets_the_fetch_routes_at_once);
    RUN_TEST(a_moved_gateway_rewrites_a_via_route_on_the_same_device);
    RUN_TEST(an_ethernet_fetch_route_waits_for_its_gateway);
    RUN_TEST(an_ethernet_with_an_on_link_default_carries_a_fetch);
    RUN_TEST(a_retired_route_leaves_the_fetches_before_its_rule_goes);
    RUN_TEST(stop_removes_every_via_route);
    RUN_TEST(the_first_apply_fetches_through_a_ready_route);
    RUN_TEST(a_settled_network_change_rewrites_a_via_route);
    RUN_TEST(a_body_change_rewrites_a_via_route_whose_link_went);
    RUN_TEST(a_tunnel_whose_uplink_failed_gets_no_fetch_route);
    RUN_TEST(another_tunnels_event_writes_no_via_route);
    RUN_TEST(a_draining_fetch_route_is_never_taken_for_an_uplink);
    RUN_TEST(a_recreated_target_is_up_again_with_its_route);
    RUN_TEST(dfb_sync_ignores_other_events);
    RUN_TEST(another_tunnels_active_writes_no_route);
    RUN_TEST(disabling_the_desync_tunnel_releases_its_dfb_after_the_reap);
    RUN_TEST(every_configured_tunnel_has_a_state);
    RUN_TEST(a_restart_starts_an_unchanged_child_again);
    RUN_TEST(the_start_counter_names_what_an_apply_started);
    RUN_TEST(node_down_lasts_until_the_child_restarts);
    RUN_TEST(a_check_is_kept_per_node_key_with_its_verdict);
    RUN_TEST(a_later_check_replaces_the_earlier_one);
    RUN_TEST(a_passing_check_after_a_failed_one_keeps_no_code);
    RUN_TEST(a_check_follows_the_index_then_the_name);
    RUN_TEST(a_check_by_name_is_kept_only_when_one_row_has_that_name);
    RUN_TEST(a_check_index_needs_the_whole_name);
    RUN_TEST(a_check_name_cut_at_the_control_limit_still_matches_its_index);
    RUN_TEST(a_check_from_a_terminating_child_is_dropped_and_off_stays_cleared);
    RUN_TEST(a_node_row_keeps_its_speed_beside_its_check);
    RUN_TEST(a_speed_of_a_node_gone_from_the_table_is_pruned);
    RUN_TEST(a_check_and_a_speed_are_forgotten_when_the_server_behind_their_key_changes);
    RUN_TEST(a_failed_measurement_keeps_its_reason_until_the_next_one);
    RUN_TEST(a_long_reason_of_a_measurement_is_cut_between_letters);
    RUN_TEST(a_new_child_starts_without_the_speeds_and_the_spending_of_the_last);
    RUN_TEST(the_spending_of_an_idle_check_ends_with_its_utc_day);
    RUN_TEST(a_check_before_ready_is_kept);
    RUN_TEST(a_check_outlives_a_restart_and_ends_with_the_tunnel_or_the_row);
    RUN_TEST(a_check_reason_is_cut_whole_characters_within_96_bytes);
    RUN_TEST(node_states_follow_the_index_not_the_name);
    RUN_TEST(an_index_naming_another_node_falls_back_to_the_name);
    RUN_TEST(a_node_that_leaves_the_list_forgets_its_down);
    RUN_TEST(the_built_rows_are_kept_without_links);
    RUN_TEST(mark_of_reports_the_uplink_mark_and_whether_a_child_holds_it);
    RUN_TEST(device_down_is_every_status_but_up);
    RUN_TEST(is_desync_device_reads_the_configured_tunnels);
    RUN_TEST(own_strategies_are_told_of_desync_tunnels_with_a_child_only);
    RUN_TEST(device_starting_is_a_start_or_a_wait_with_its_since);
    RUN_TEST(five_minutes_without_a_node_is_an_error_for_the_device);
    RUN_TEST(twenty_no_node_retries_leave_one_warning);
    RUN_TEST(the_watch_follows_the_childs_events);
    RUN_TEST(a_stop_takes_the_watch_timer_off_the_loop);
    RUN_TEST(a_removed_tunnel_is_not_down_while_its_child_ends);
    RUN_TEST(ready_with_a_port_publishes_it_and_sends_mapall);
    RUN_TEST(a_kernel_without_redirect_reports_no_port);
    RUN_TEST(a_ready_naming_another_port_publishes_nothing);
    RUN_TEST(the_port_survives_an_exit_and_backoff);
    RUN_TEST(a_zero_port_is_journalled_and_clears_the_port);
    RUN_TEST(disable_remove_or_kernel_tcp_off_clears_the_port);
    RUN_TEST(deltas_go_only_to_ready_children_with_a_port);
    RUN_TEST(a_map_count_drift_resends_mapall_once);
    RUN_TEST(a_miss_is_answered_with_one_line);
    RUN_TEST(a_miss_is_answered_with_a_v6_real);
    RUN_TEST(a_miss_for_another_device_s_group_gets_a_dash);
    RUN_TEST(a_miss_from_a_child_without_a_port_is_ignored);
    RUN_TEST(close_goes_to_the_live_child_only);
    RUN_TEST(bytes_accumulate_across_events_and_a_child_restart);
    RUN_TEST(byte_counters_follow_the_tunnel_not_the_name);
    RUN_TEST(attaching_the_hooks_publishes_the_ports_held);
    RUN_TEST(the_pool_set_on_the_runner_reaches_the_child);
    RUN_TEST(a_child_with_an_ipv6_port_is_fed_both_families);
    RUN_TEST(a_child_whose_ipv6_port_is_zero_is_fed_ipv4_only);
    RUN_TEST(a_tunnel_that_loses_its_port_loses_ipv6_with_it);
    RUN_TEST(inbounds_go_out_after_ready);
    RUN_TEST(a_whole_group_inbound_sends_a_star);
    RUN_TEST(a_restarted_child_gets_them_again);
    RUN_TEST(an_unchanged_save_sends_nothing);
    RUN_TEST(a_changed_port_sends_once);
    RUN_TEST(a_renamed_node_sends_a_dash);
    RUN_TEST(an_excluded_node_still_binds);
    RUN_TEST(a_filtered_out_node_still_binds);
    RUN_TEST(a_listen_outside_app_link_sends_no_line);
    RUN_TEST(a_wan_listen_sends_no_line);
    RUN_TEST(the_wan_roles_are_read_once_when_an_inbound_is_first_judged);
    RUN_TEST(no_inbound_reads_no_wan_roles);
    RUN_TEST(a_listen_moved_into_app_link_sends_its_line_quietly);
    RUN_TEST(an_event_for_a_port_without_a_line_is_ignored);
    RUN_TEST(one_refresh_parses_once_for_three_inbounds);
    RUN_TEST(an_apply_parses_once_for_the_list_and_once_for_inbounds);
    RUN_TEST(a_failed_lookup_keeps_what_was_sent);
    RUN_TEST(an_inbound_change_sends_no_nodes);
    RUN_TEST(an_interface_without_ipv4_is_no_address);
    RUN_TEST(busy_event_is_an_error_line);
    RUN_TEST(a_busy_inbound_is_sent_again_on_an_unchanged_refresh);
    RUN_TEST(a_still_busy_inbound_is_journalled_once);
    RUN_TEST(a_busy_inbound_comes_up_on_a_retry);
    RUN_TEST(a_changed_busy_inbound_is_journalled_again);
    RUN_TEST(ibytes_sum_per_port);
    RUN_TEST(user_with_space_is_percent_encoded);
    RUN_TEST(a_disabled_tunnel_s_inbounds_are_off);
    RUN_TEST(a_child_that_died_shows_its_inbounds_starting);
    RUN_TEST(inbound_state_follows_its_port_across_a_save);
    RUN_TEST(a_gone_port_rebound_to_another_gone_node_warns_again);
    RUN_TEST(a_refresh_drops_keys_its_body_no_longer_gives_and_writes_the_file);
    RUN_TEST(a_refresh_leaves_a_hand_edited_file_alone);
    RUN_TEST(pruning_alone_does_not_restart_the_tunnel);
    RUN_TEST(an_event_on_another_interface_restarts_a_starved_tunnel);
    RUN_TEST(an_event_with_no_name_is_a_network_change);
    RUN_TEST(an_event_on_a_tunnel_s_own_device_is_not_a_network_change);
    RUN_TEST(an_event_on_another_tunnel_s_device_is_not_a_network_change);
}

typedef enum { FR_MANUAL, FR_READY, FR_PRESENT_ONLY, FR_REFUSE_REMOVAL } fr_mode_t;

typedef struct {
    bool open;
    int p[2];
    fr_mode_t mode;
    firc_opkgtun_want_t last[32];
    size_t n_last;
    int wants;
    int sweeps;
    int passes;
    uint32_t sweep_removes;
    firc_opkgtun_seen_t seen[32];
    size_t n_seen;
    uint32_t swept;
    char log[8192];
    pid_t watch;
    int absent_while_alive;
    bool pol;
    bool route_line;
    bool unsaved;
    bool stuck;
    bool no_read;
    uint32_t adds;
    uint32_t reads;
    int64_t route_at;
    int64_t trip_at;
} fr_t;

static fr_t g_fr;

static void fr_signal(void)
{
    char b = 1;
    ssize_t w = write(g_fr.p[1], &b, 1);
    (void)w;
}

static void fr_seen_of(const firc_opkgtun_want_t *w, firc_opkgtun_seen_t *s)
{
    memset(s, 0, sizeof *s);
    snprintf(s->name, sizeof s->name, "%s", w->name);
    s->removing = !w->present;
    s->rechecked = w->recheck;
    s->state = FIRC_OPKG_PENDING;
    if (g_fr.mode == FR_READY || (w->present && g_fr.mode != FR_MANUAL)) {
        s->state = FIRC_OPKG_READY;
    } else if (!w->present && g_fr.mode == FR_REFUSE_REMOVAL) {
        s->state = FIRC_OPKG_FAILED;
        snprintf(s->error, sizeof s->error, "RCI refused");
    }
    if (g_fr.pol && w->present) {
        if (w->policies && w->route && !g_fr.route_line) {
            g_fr.route_line = true;
            g_fr.adds++;
            g_fr.route_at = now_ms();
        } else if (!w->route && !w->keep && g_fr.route_line && !g_fr.stuck) {
            g_fr.route_line = false;
        }
    }
    if (g_fr.pol && w->present && !g_fr.no_read) {
        if (g_fr.reads == 0 && g_fr.unsaved && g_fr.route_line) {
            g_fr.adds++;
        }
        g_fr.reads++;
        s->policies = w->policies ? FIRC_OPKG_POL_ON : FIRC_OPKG_POL_OFF;
        s->route = g_fr.route_line;
        s->route_reads = g_fr.reads;
        s->route_adds = g_fr.adds;
        s->saved = !g_fr.unsaved;
    }
}

static void fr_route_now(void)
{
    for (size_t i = 0; i < g_fr.n_seen; i++) {
        if (strcmp(g_fr.seen[i].name, "OpkgTun3") == 0) {
            g_fr.seen[i].route = g_fr.route_line;
            g_fr.seen[i].route_reads = g_fr.reads;
            g_fr.seen[i].route_adds = g_fr.adds;
        }
    }
}

static void fr_want(const firc_opkgtun_want_t *w, size_t n, void *ud)
{
    (void)ud;
    g_fr.wants++;
    g_fr.n_last = n;
    memcpy(g_fr.last, w, n * sizeof *w);
    size_t off = strlen(g_fr.log);
    off += (size_t)snprintf(g_fr.log + off, sizeof g_fr.log - off, "W");
    for (size_t i = 0; i < n; i++) {
        off += (size_t)snprintf(g_fr.log + off, sizeof g_fr.log - off, " %c%s/%u", w[i].present ? '+' : '-',
                                w[i].name, (unsigned)w[i].recheck);
        if (!w[i].present && g_fr.watch > 0 && signal_child(g_fr.watch, 0) == 0) {
            g_fr.absent_while_alive++;
        }
    }
    snprintf(g_fr.log + off, sizeof g_fr.log - off, ";");
    if (g_fr.mode == FR_MANUAL) {
        return;
    }
    g_fr.n_seen = n;
    for (size_t i = 0; i < n; i++) {
        fr_seen_of(&w[i], &g_fr.seen[i]);
    }
    fr_signal();
}

static size_t fr_seen(firc_opkgtun_seen_t *out, size_t cap, uint32_t *swept, void *ud)
{
    (void)ud;
    char buf[64];
    while (read(g_fr.p[0], buf, sizeof buf) > 0) {
    }
    size_t n = g_fr.n_seen < cap ? g_fr.n_seen : cap;
    memcpy(out, g_fr.seen, n * sizeof *out);
    *swept = g_fr.swept;
    g_fr.swept = 0;
    return n;
}

static void fr_sweep(void *ud)
{
    (void)ud;
    g_fr.sweeps++;
}

static void fr_pass(void *ud)
{
    (void)ud;
    g_fr.passes++;
}

static void fr_trip(const char *name, void *ud)
{
    (void)ud;
    size_t off = strlen(g_fr.log);
    snprintf(g_fr.log + off, sizeof g_fr.log - off, "T %s;", name);
    g_fr.trip_at = now_ms();
    if (!g_fr.stuck) {
        g_fr.route_line = false;
    }
    g_fr.reads++;
    fr_route_now();
    fr_signal();
}

static void fr_route_read(bool line)
{
    g_fr.route_line = line;
    g_fr.reads++;
    fr_route_now();
    fr_signal();
}

static void fr_attach(fx_t *f, fr_mode_t mode)
{
    memset(&g_fr, 0, sizeof g_fr);
    if (pipe(g_fr.p) != 0) {
        abort();
    }
    fcntl(g_fr.p[0], F_SETFL, O_NONBLOCK);
    g_fr.open = true;
    g_fr.mode = mode;
    const firc_tunrun_router_t r = {fr_want, fr_seen, fr_sweep, fr_pass, g_fr.p[0], NULL, fr_trip};
    firc_tunrun_set_router(f->run, &r);
}

static void fr_close(void)
{
    if (g_fr.open) {
        close(g_fr.p[0]);
        close(g_fr.p[1]);
        g_fr.open = false;
    }
}

static void fr_answer(const char *name, firc_opkg_state_t state, bool removing, uint32_t rechecked, const char *error,
                      bool saved)
{
    firc_opkgtun_seen_t *s = NULL;
    for (size_t i = 0; i < g_fr.n_seen && s == NULL; i++) {
        if (strcmp(g_fr.seen[i].name, name) == 0) {
            s = &g_fr.seen[i];
        }
    }
    if (s == NULL) {
        s = &g_fr.seen[g_fr.n_seen++];
    }
    memset(s, 0, sizeof *s);
    snprintf(s->name, sizeof s->name, "%s", name);
    s->state = state;
    s->removing = removing;
    s->rechecked = rechecked;
    s->saved = saved;
    snprintf(s->error, sizeof s->error, "%s", error);
    fr_signal();
}

static const firc_opkgtun_want_t *fr_last(const char *name)
{
    for (size_t i = 0; i < g_fr.n_last; i++) {
        if (strcmp(g_fr.last[i].name, name) == 0) {
            return &g_fr.last[i];
        }
    }
    return NULL;
}

static firc_tun_state_t state_of(fx_t *f, const char *id)
{
    firc_tun_state_t st[8];
    firc_tun_state_t none;
    memset(&none, 0, sizeof none);
    size_t n = firc_tunrun_states(f->run, st, 8);
    for (size_t i = 0; i < n && i < 8; i++) {
        if (strcmp(st[i].id, id) == 0) {
            return st[i];
        }
    }
    return none;
}

typedef struct {
    const char *id;
    const char *dev;
    bool off;
} ospec_t;

static void otunnels(firc_tunnels_t *out, const ospec_t *o, size_t n)
{
    spec_t sp[4];
    for (size_t i = 0; i < n && i < 4; i++) {
        sp[i] = (spec_t){o[i].id, 0, FIRC_UPLINK_AUTO, NULL, o[i].off};
    }
    tunnels_of(out, sp, n);
    for (size_t i = 0; i < n; i++) {
        snprintf(out->t[i].device, sizeof out->t[i].device, "%s", o[i].dev);
    }
}

static void oapply(fx_t *f, const ospec_t *o, size_t n)
{
    firc_tunnels_t t;
    otunnels(&t, o, n);
    (void)firc_tunrun_apply(f->run, &t);
    firc_tunnels_free(&t);
}

static const ospec_t k_t1_opkg3[] = {{"t1", "opkgtun3", false}};
static const ospec_t k_t1_tun3[] = {{"t1", "tunvless3", false}};

TEST no_spawn_before_ready(void)
{
    /* catches: an opkgtun tunnel spawned before its record is ready, or opened by a seen from an older check */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 300);
    ASSERT_EQ(0, starts_of(&f, "opkgtun3"));
    const firc_opkgtun_want_t *w = fr_last("OpkgTun3");
    ASSERT(w != NULL && w->present);
    ASSERT_EQ(1u, w->recheck);
    ASSERT_STR_EQ("opkgtun3", w->device);
    ASSERT_EQ(3, w->n);
    ASSERT_STR_EQ("firc:t1", w->mark);
    ASSERT_STR_EQ("firc:t1", w->desc);
    ASSERT_EQ(FIRC_TUN_ST_ROUTER, state_of(&f, "t1").status);
    ASSERT_STR_EQ("waiting for the router", state_of(&f, "t1").why);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 0, "", false);
    run_ms(&f, 300);
    ASSERT_EQ(0, starts_of(&f, "opkgtun3"));
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 1, "", false);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "t1", FIRC_TUN_ST_UP, 2000));
    fx_down(&f);
    PASS();
}

TEST a_failed_record_keeps_the_tunnel_down(void)
{
    /* catches: a failed record that lets the tunnel start, or hides NDM's reason behind a generic one */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 200);
    fr_answer("OpkgTun3", FIRC_OPKG_FAILED, false, 1, "index 17 is too large", false);
    run_ms(&f, 400);
    ASSERT_EQ(0, starts_of(&f, "opkgtun3"));
    firc_tun_state_t st = state_of(&f, "t1");
    ASSERT_EQ(FIRC_TUN_ST_ROUTER, st.status);
    ASSERT_STR_EQ("index 17 is too large", st.why);
    ASSERT(firc_tunrun_device_down(f.run, "opkgtun3"));
    fx_down(&f);
    PASS();
}

TEST a_disabled_tunnel_keeps_its_record(void)
{
    /* catches: a disable taken as a removal, which would delete the record the user only switched off */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    const ospec_t off[] = {{"t1", "opkgtun3", true}};
    oapply(&f, off, 1);
    run_ms(&f, 500);
    ASSERT(strstr(g_fr.log, "-OpkgTun3") == NULL);
    const firc_opkgtun_want_t *w = fr_last("OpkgTun3");
    ASSERT(w != NULL && w->present);
    ASSERT_EQ(FIRC_TUN_ST_OFF, state_of(&f, "t1").status);
    fx_down(&f);
    PASS();
}

TEST release_waits_for_the_reap(void)
{
    /* catches: a removal sent while tunvless still holds the device, which leaves NDM a broken device */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    g_fr.watch = last_pid(&f, "opkgtun3");
    ASSERT(g_fr.watch > 0);
    apply(&f, NULL, 0);
    const firc_opkgtun_want_t *w = fr_last("OpkgTun3");
    ASSERT(w != NULL && w->present);
    run_ms(&f, 800);
    w = fr_last("OpkgTun3");
    ASSERT(w == NULL || !w->present);
    ASSERT(strstr(g_fr.log, "-OpkgTun3") != NULL);
    ASSERT_EQ(0, g_fr.absent_while_alive);
    ASSERT_EQ(0u, g_fr.n_last);
    fx_down(&f);
    PASS();
}

TEST a_swap_to_tunvless_waits_for_the_removal(void)
{
    /* catches: tunvless3 started while OpkgTun3, which holds its address, is still being removed */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_PRESENT_ONLY);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    oapply(&f, k_t1_tun3, 1);
    run_ms(&f, 800);
    ASSERT(strstr(g_fr.log, "-OpkgTun3") != NULL);
    ASSERT_EQ(0, starts_of(&f, "tunvless3"));
    firc_tun_state_t st = state_of(&f, "t1");
    ASSERT_EQ(FIRC_TUN_ST_STARTING, st.status);
    ASSERT_STR_EQ("waiting for OpkgTun3 to be removed", st.why);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, true, 0, "", false);
    ASSERT_EQ(1, run_until_starts(&f, "tunvless3", 1, 2000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "t1", FIRC_TUN_ST_UP, 2000));
    run_ms(&f, 100);
    ASSERT_EQ(0u, g_fr.n_last);
    fx_down(&f);
    PASS();
}

TEST no_release_while_another_tunnel_names_it(void)
{
    /* catches: a record removed because its first tunnel left it, while the next tunnel already names it */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    const ospec_t moved[] = {{"t1", "tunvless5", false}, {"t2", "opkgtun3", false}};
    oapply(&f, moved, 2);
    ASSERT_EQ(2, run_until_starts(&f, "opkgtun3", 2, 3000));
    ASSERT(strstr(g_fr.log, "-OpkgTun3") == NULL);
    const firc_opkgtun_want_t *w = fr_last("OpkgTun3");
    ASSERT(w != NULL && w->present);
    ASSERT_STR_EQ("firc:t2", w->mark);
    fx_down(&f);
    PASS();
}

TEST each_spawn_runs_a_full_present_sequence(void)
{
    /* catches: a spawn that trusts the record seen at the last start instead of checking it again */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    ASSERT_EQ(1u, fr_last("OpkgTun3")->recheck);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "t1"));
    ASSERT_EQ(2, run_until_starts(&f, "opkgtun3", 2, 3000));
    ASSERT_EQ(2u, fr_last("OpkgTun3")->recheck);
    ASSERT(strstr(g_fr.log, "+OpkgTun3/1;") != NULL);
    ASSERT(strstr(g_fr.log, "+OpkgTun3/2;") != NULL);
    fx_down(&f);
    PASS();
}

TEST a_link_down_of_a_ready_device_asks_for_a_converge(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    run_ms(&f, 100);
    int before = g_fr.wants;
    firc_tunrun_link(f.run, "tunvless3", false);
    firc_tunrun_link(f.run, "opkgtun4", false);
    ASSERT_EQ(before, g_fr.wants);
    firc_tunrun_link(f.run, "opkgtun3", false);
    ASSERT_EQ(before + 1, g_fr.wants);
    ASSERT_EQ(2u, fr_last("OpkgTun3")->recheck);
    g_fr.mode = FR_MANUAL;
    firc_tunrun_link(f.run, "opkgtun3", false);
    ASSERT_EQ(3u, fr_last("OpkgTun3")->recheck);
    g_fr.n_seen = 0;
    fr_answer("OpkgTun3", FIRC_OPKG_PENDING, false, 3, "", true);
    run_ms(&f, 100);
    firc_tunrun_link(f.run, "opkgtun3", false);
    ASSERT_EQ(4u, fr_last("OpkgTun3")->recheck);
    fr_answer("OpkgTun3", FIRC_OPKG_FAILED, false, 4, "refused", true);
    run_ms(&f, 100);
    firc_tunrun_link(f.run, "opkgtun3", false);
    ASSERT_EQ(5u, fr_last("OpkgTun3")->recheck);
    fr_answer("OpkgTun3", FIRC_OPKG_FOREIGN, false, 5, "", true);
    run_ms(&f, 100);
    firc_tunrun_link(f.run, "opkgtun3", false);
    ASSERT_EQ(5u, fr_last("OpkgTun3")->recheck);
    ASSERT_EQ(1, starts_of(&f, "opkgtun3"));
    fx_down(&f);
    PASS();
}

static const char k_opkg3_doc[] = "tunnels:\n  - id: t1\n    device: opkgtun3\n    sources:\n      - id: 0000000a\n"
                                  "        link: \"vless://" U "@a.example:443?security=none#A\"\n";

static void fr_toggle(bool up, uint32_t turned)
{
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, fr_last("OpkgTun3")->recheck, "", true);
    for (size_t i = 0; i < g_fr.n_seen; i++) {
        if (strcmp(g_fr.seen[i].name, "OpkgTun3") == 0) {
            g_fr.seen[i].toggled = true;
            g_fr.seen[i].router_up = up;
            g_fr.seen[i].turned = turned;
        }
    }
}

TEST a_toggle_in_the_router_switches_the_tunnel_and_writes_the_file(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    char path[128];
    snprintf(path, sizeof path, "%s/tunnels.yaml", f.dir);
    firc_tunrun_set_path(f.run, path);
    fr_attach(&f, FR_READY);
    apply_file(&f, path, k_opkg3_doc);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    ASSERT(fr_last("OpkgTun3")->up);
    firc_event_reset_for_test();
    uint32_t turn = fr_last("OpkgTun3")->turn;
    fr_toggle(false, turn + 1);
    run_ms(&f, 200);
    ASSERT(firc_tunrun_config(f.run)->t[0].enable);
    fr_toggle(false, turn);
    ASSERT_EQ(FIRC_TUN_ST_OFF, run_until_status(&f, "t1", FIRC_TUN_ST_OFF, 2000));
    ASSERT_FALSE(firc_tunrun_config(f.run)->t[0].enable);
    ASSERT_FALSE(fr_last("OpkgTun3")->up);
    ASSERT(fr_last("OpkgTun3")->present);
    ASSERT_EQ(turn + 1, fr_last("OpkgTun3")->turn);
    char buf[2048];
    slurp(path, buf, sizeof buf);
    ASSERT(strstr(buf, "enable: false") != NULL);
    ASSERT_EQ(1, journal_at(FIRC_LOG_INFO, "opkgtun3", "switched off in the router"));
    fr_toggle(true, turn + 1);
    ASSERT_EQ(2, run_until_starts(&f, "opkgtun3", 2, 3000));
    ASSERT(firc_tunrun_config(f.run)->t[0].enable);
    ASSERT(fr_last("OpkgTun3")->up);
    ASSERT_EQ(turn + 2, fr_last("OpkgTun3")->turn);
    slurp(path, buf, sizeof buf);
    ASSERT(strstr(buf, "enable: false") == NULL);
    unlink(path);
    fx_down(&f);
    PASS();
}

TEST a_toggle_in_the_router_is_put_back_over_a_hand_edited_file(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    char path[128];
    snprintf(path, sizeof path, "%s/tunnels.yaml", f.dir);
    firc_tunrun_set_path(f.run, path);
    fr_attach(&f, FR_READY);
    apply_file(&f, path, k_opkg3_doc);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    FILE *fp = fopen(path, "ae");
    ASSERT(fp != NULL);
    fputs("# by hand\n", fp);
    fclose(fp);
    char edited[2048];
    slurp(path, edited, sizeof edited);
    firc_event_reset_for_test();
    uint32_t turn = fr_last("OpkgTun3")->turn;
    uint32_t recheck = fr_last("OpkgTun3")->recheck;
    fr_toggle(false, turn);
    run_ms(&f, 300);
    ASSERT(firc_tunrun_config(f.run)->t[0].enable);
    ASSERT(fr_last("OpkgTun3")->up);
    ASSERT_EQ(turn + 1, fr_last("OpkgTun3")->turn);
    ASSERT_EQ(recheck + 1, fr_last("OpkgTun3")->recheck);
    ASSERT_EQ(1, starts_of(&f, "opkgtun3"));
    char buf[2048];
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(edited, buf);
    ASSERT_EQ(1, journal_at(FIRC_LOG_WARN, "opkgtun3",
                            "switched off in the router, but tunnels.yaml changed on disk since it was loaded; "
                            "switched back on"));
    unlink(path);
    fx_down(&f);
    PASS();
}

TEST a_switch_in_firc_is_one_turn_and_other_edits_are_none(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    oapply(&f, k_t1_opkg3, 1);
    uint32_t turn = fr_last("OpkgTun3")->turn;
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(turn, fr_last("OpkgTun3")->turn);
    const ospec_t off[] = {{"t1", "opkgtun3", true}};
    oapply(&f, off, 1);
    ASSERT_EQ(turn + 1, fr_last("OpkgTun3")->turn);
    ASSERT_FALSE(fr_last("OpkgTun3")->up);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(turn + 2, fr_last("OpkgTun3")->turn);
    ASSERT(fr_last("OpkgTun3")->up);
    fx_down(&f);
    PASS();
}

TEST only_a_link_against_the_switch_is_checked(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    const ospec_t off[] = {{"t1", "opkgtun3", true}};
    oapply(&f, off, 1);
    run_ms(&f, 100);
    uint32_t r = fr_last("OpkgTun3")->recheck;
    firc_tunrun_link(f.run, "opkgtun3", false);
    ASSERT_EQ(r, fr_last("OpkgTun3")->recheck);
    firc_tunrun_link(f.run, "opkgtun3", true);
    ASSERT_EQ(r + 1, fr_last("OpkgTun3")->recheck);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    run_ms(&f, 100);
    r = fr_last("OpkgTun3")->recheck;
    firc_tunrun_link(f.run, "opkgtun3", true);
    ASSERT_EQ(r, fr_last("OpkgTun3")->recheck);
    firc_tunrun_link(f.run, "opkgtun3", false);
    ASSERT_EQ(r + 1, fr_last("OpkgTun3")->recheck);
    firc_tunrun_link(f.run, NULL, false);
    ASSERT_EQ(r + 2, fr_last("OpkgTun3")->recheck);
    fx_down(&f);
    PASS();
}

TEST the_starting_window_covers_pending(void)
{
    /* catches: a tunnel waiting for its record reported down at once, or a failed record kept in the window */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 100);
    int64_t since = -1;
    ASSERT(firc_tunrun_device_starting(f.run, "opkgtun3", &since));
    ASSERT_EQ(state_of(&f, "t1").since_ms, since);
    ASSERT(since > 0);
    fr_answer("OpkgTun3", FIRC_OPKG_FAILED, false, 1, "RCI refused", false);
    run_ms(&f, 100);
    ASSERT_FALSE(firc_tunrun_device_starting(f.run, "opkgtun3", &since));
    fx_down(&f);
    PASS();
}

TEST a_start_with_our_old_record_brings_up_the_tunvless_tunnel(void)
{
    /* catches: a permanent bad_config when the sweep removes our old OpkgTun3 that held tunvless3's address */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    firc_tun_ifaddr_t held = {.name = "opkgtun3", .family = AF_INET, .addr = {203, 0, 113, 4}};
    firc_tun_addr_set_ifaddrs_for_test(&held, 1);
    firc_tunnels_t want;
    otunnels(&want, k_t1_tun3, 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_start(f.run, &want));
    firc_tunnels_free(&want);
    ASSERT_EQ(1, g_fr.sweeps);
    run_ms(&f, 300);
    ASSERT_EQ(FIRC_TUN_ST_BAD_CONFIG, status_of(&f, "t1"));
    ASSERT_EQ(0, starts_of(&f, "tunvless3"));
    firc_tun_ifaddr_t none = {.name = "lo", .family = AF_INET, .addr = {127, 0, 0, 1}};
    firc_tun_addr_set_ifaddrs_for_test(&none, 1);
    g_fr.swept = 1u << 3;
    fr_signal();
    ASSERT_EQ(1, run_until_starts(&f, "tunvless3", 1, 2000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "t1", FIRC_TUN_ST_UP, 2000));
    run_ms(&f, 300);
    ASSERT_EQ(1, starts_of(&f, "tunvless3"));
    ASSERT(g_fr.passes >= 1);
    fx_down(&f);
    PASS();
}

TEST wants_are_recorded_before_the_apply(void)
{
    /* catches: wants recorded after firc_tunsup_apply, so the re-entrant spawn of tunvless3 misses the removal */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    setenv("FAKE_MODE", "crash", 1);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(FIRC_TUN_ST_BACKOFF, run_until_status(&f, "t1", FIRC_TUN_ST_BACKOFF, 3000));
    g_fr.mode = FR_MANUAL;
    setenv("FAKE_MODE", "ok", 1);
    oapply(&f, k_t1_tun3, 1);
    ASSERT(strstr(g_fr.log, "-OpkgTun3") != NULL);
    ASSERT_EQ(0, starts_of(&f, "tunvless3"));
    ASSERT_EQ(FIRC_TUN_ST_STARTING, state_of(&f, "t1").status);
    ASSERT_STR_EQ("waiting for OpkgTun3 to be removed", state_of(&f, "t1").why);
    fx_down(&f);
    PASS();
}

TEST a_failing_removal_says_why_the_tunnel_waits(void)
{
    /* catches: a refused removal that holds tunvless3 down without saying why */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_REFUSE_REMOVAL);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    oapply(&f, k_t1_tun3, 1);
    run_ms(&f, 800);
    ASSERT_EQ(0, starts_of(&f, "tunvless3"));
    firc_tun_state_t st = state_of(&f, "t1");
    ASSERT_EQ(FIRC_TUN_ST_STARTING, st.status);
    ASSERT_STR_EQ("waiting for OpkgTun3 to be removed: RCI refused", st.why);
    fx_down(&f);
    PASS();
}

TEST a_created_record_asks_for_a_pass(void)
{
    /* catches: no committer pass after NDM rewrote its tables for a create or a removal, or one per republished state */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 100);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 1, "", false);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    ASSERT_EQ(1, g_fr.passes);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 1, "", true);
    run_ms(&f, 200);
    ASSERT_EQ(1, g_fr.passes);
    apply(&f, NULL, 0);
    run_ms(&f, 500);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, true, 0, "", false);
    run_ms(&f, 200);
    ASSERT_EQ(2, g_fr.passes);
    fx_down(&f);
    PASS();
}

TEST a_failed_load_sweeps_nothing(void)
{
    /* catches: a sweep after a tunnels.yaml that did not load, which would delete every record of ours */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    ASSERT(firc_tunrun_start(f.run, NULL) != FIRC_OK);
    ASSERT_EQ(0, g_fr.sweeps);
    firc_tunnels_t want;
    otunnels(&want, k_t1_tun3, 1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_start(f.run, &want));
    firc_tunnels_free(&want);
    ASSERT_EQ(1, g_fr.sweeps);
    fx_down(&f);
    PASS();
}

TEST a_failed_apply_sweeps_nothing(void)
{
    /* catches: a sweep after an apply that failed, which keeps no tunnel's record */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    firc_tunnels_t want;
    otunnels(&want, k_t1_tun3, 1);
    snprintf(want.t[0].device, sizeof want.t[0].device, "tunvlessx");
    ASSERT(firc_tunrun_start(f.run, &want) != FIRC_OK);
    firc_tunnels_free(&want);
    ASSERT_EQ(0, g_fr.sweeps);
    fx_down(&f);
    PASS();
}

TEST an_absent_file_loads_empty(void)
{
    /* catches: an absent tunnels.yaml taken as a failed load, which would leave our old records in the router */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    char path[128];
    snprintf(path, sizeof path, "%s/none.yaml", f.dir);
    firc_tunnels_t want = {0};
    firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&want, path, &e));
    ASSERT_EQ(0u, want.n);
    ASSERT_EQ(FIRC_OK, firc_tunrun_start(f.run, &want));
    firc_tunnels_free(&want);
    ASSERT_EQ(1, g_fr.sweeps);
    ASSERT_EQ(0u, g_fr.n_last);
    fx_down(&f);
    PASS();
}

TEST an_up_only_restore_asks_for_a_pass(void)
{
    /* catches: a record brought up again on a recheck, or made ready twice before the loop read it, with no pass */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 100);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 1, "", true);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun3", 1, 2000));
    ASSERT_EQ(1, g_fr.passes);
    firc_tunrun_link(f.run, "opkgtun3", false);
    ASSERT_EQ(2u, fr_last("OpkgTun3")->recheck);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 2, "", true);
    run_ms(&f, 200);
    ASSERT_EQ(2, g_fr.passes);
    firc_tunrun_link(f.run, "opkgtun3", false);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 3, "", false);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 3, "", true);
    run_ms(&f, 200);
    ASSERT_EQ(3, g_fr.passes);
    fx_down(&f);
    PASS();
}

TEST a_stale_wait_does_not_open_a_tunnel_moved_to_another_record(void)
{
    /* catches: OpkgTun3's removal opening t1 after t1 was deleted and re-added on opkgtun5 before OpkgTun5 is ready */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 100);
    apply(&f, NULL, 0);
    run_ms(&f, 100);
    ASSERT(strstr(g_fr.log, "-OpkgTun3") != NULL);
    const ospec_t five[] = {{"t1", "opkgtun5", false}};
    oapply(&f, five, 1);
    run_ms(&f, 100);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, true, 0, "", false);
    run_ms(&f, 400);
    ASSERT_EQ(0, starts_of(&f, "opkgtun5"));
    ASSERT_EQ(FIRC_TUN_ST_ROUTER, state_of(&f, "t1").status);
    fr_answer("OpkgTun5", FIRC_OPKG_READY, false, 1, "", false);
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun5", 1, 2000));
    fx_down(&f);
    PASS();
}

TEST a_sweep_removal_of_a_named_record_is_not_a_completed_removal(void)
{
    /* catches: a swept bit for a record a new want named during the sweep, opening its tunnel and forgetting the record */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 100);
    g_fr.swept = 1u << 3;
    fr_signal();
    run_ms(&f, 400);
    ASSERT_EQ(0, starts_of(&f, "opkgtun3"));
    apply(&f, NULL, 0);
    ASSERT(strstr(g_fr.log, "-OpkgTun3") != NULL);
    fx_down(&f);
    PASS();
}

TEST a_renamed_record_answers_no_earlier_state(void)
{
    /* catches: a record swept and named again answering the state of its previous cycle */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 100);
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, 1, "", true);
    run_ms(&f, 200);
    firc_opkgtun_seen_t s;
    ASSERT(firc_tunrun_router_of(f.run, "t1", &s));
    ASSERT_EQ(FIRC_OPKG_READY, s.state);
    apply(&f, NULL, 0);
    run_ms(&f, 100);
    g_fr.swept = 1u << 3;
    fr_signal();
    run_ms(&f, 200);
    oapply(&f, k_t1_opkg3, 1);
    ASSERT(firc_tunrun_router_of(f.run, "t1", &s));
    ASSERT_EQ(FIRC_OPKG_PENDING, s.state);
    fx_down(&f);
    PASS();
}

#define AB_OPKG0                                                                         \
    "tunnels:\n  - id: a\n    device: opkgtun0\n    sources:\n"                          \
    "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#A\"\n" \
    "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#B\"\n"

static void starve(fx_t *f, const char *yaml)
{
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":60}", 1);
    apply_yaml(f, yaml);
    (void)run_until_status(f, "a", FIRC_TUN_ST_NO_NODE, 3000);
}

TEST an_event_on_an_opkg_tunnel_s_own_device_is_not_a_network_change(void)
{
    /* catches: a configured opkgtun device left out of the filter, so a restart's own link events restart it again */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    starve(&f, AB_OPKG0);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(&f, "a").status);
    ASSERT_EQ(1, starts_of(&f, "opkgtun0"));
    firc_tunrun_net_event(f.run, "opkgtun0");
    ASSERT_EQ(1, run_until_starts(&f, "opkgtun0", 2, 6000));
    fx_down(&f);
    PASS();
}

TEST an_event_on_a_foreign_opkgtun_is_a_network_change(void)
{
    /* catches: any opkgtun<N> name taken as firc's own, so another program's OpkgTun10 coming up is ignored */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_READY);
    starve(&f, AB_OPKG0);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(&f, "a").status);
    ASSERT_EQ(1, starts_of(&f, "opkgtun0"));
    firc_tunrun_net_event(f.run, "opkgtun10");
    ASSERT_EQ(2, run_until_starts(&f, "opkgtun0", 2, 6000));
    fx_down(&f);
    PASS();
}

TEST an_event_on_an_opkgtun_being_removed_is_not_a_network_change(void)
{
    /* catches: the teardown of a record firc removes, or one its sweep removed, taken as a network change */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    oapply(&f, k_t1_opkg3, 1);
    run_ms(&f, 100);
    starve(&f, AB_LINKS);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, state_of(&f, "a").status);
    ASSERT(strstr(g_fr.log, "-OpkgTun3") != NULL);
    firc_tunrun_net_event(f.run, "opkgtun3");
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 4000));
    fr_answer("OpkgTun3", FIRC_OPKG_READY, true, 0, "", true);
    run_ms(&f, 100);
    firc_tunrun_net_event(f.run, "opkgtun3");
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 4000));
    g_fr.swept = 1u << 5;
    fr_signal();
    run_ms(&f, 100);
    firc_tunrun_net_event(f.run, "opkgtun5");
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 2, 4000));
    firc_tunrun_net_event(f.run, "opkgtun6");
    ASSERT_EQ(2, run_until_starts(&f, "tunvless0", 2, 6000));
    fx_down(&f);
    PASS();
}

TEST a_nudged_opkg_tunnel_waits_for_its_record_again(void)
{
    /* catches: a network restart of an opkg tunnel that skips the record's recheck, or one that never comes back */
    static fx_t f;
    ASSERT(fx_up(&f, 0));
    fr_attach(&f, FR_MANUAL);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":60}", 1);
    apply_yaml(&f, AB_OPKG0);
    run_ms(&f, 100);
    ASSERT_EQ(1u, fr_last("OpkgTun0")->recheck);
    fr_answer("OpkgTun0", FIRC_OPKG_READY, false, 1, "", true);
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "a", FIRC_TUN_ST_NO_NODE, 3000));
    ASSERT_EQ(1, starts_of(&f, "opkgtun0"));
    firc_tunrun_net_event(f.run, "eth0");
    run_ms(&f, 4000);
    ASSERT_EQ(1, starts_of(&f, "opkgtun0"));
    ASSERT_EQ(2u, fr_last("OpkgTun0")->recheck);
    ASSERT_EQ(FIRC_TUN_ST_ROUTER, state_of(&f, "a").status);
    fr_answer("OpkgTun0", FIRC_OPKG_READY, false, 2, "", true);
    ASSERT_EQ(2, run_until_starts(&f, "opkgtun0", 2, 2000));
    fx_down(&f);
    PASS();
}

#define WAN_IF 5u
#define LIVE_FROM (-4000)
#define TUN_IF 9u

static unsigned pol_index(const char *name)
{
    if (strcmp(name, "opkgtun3") == 0) {
        return TUN_IF;
    }
    return strcmp(name, "ppp0") == 0 ? WAN_IF : 0;
}

static void main_default(fx_t *f, uint32_t oif)
{
    static const uint8_t any[4] = {0};
    fake_rtnl_add_route(f->kernel, AF_INET, RT_TABLE_MAIN, RTN_UNICAST, RTPROT_BOOT, any, 0, 0);
    fake_rtnl_route_via(f->kernel, oif, NULL, 0);
}

static void tick(fx_t *f, int64_t at)
{
    g_watch_now = at;
    firc_tunrun_guard_for_test(f->run);
    run_ms(f, 60);
}

static void carrier(fx_t *f, int64_t at, bool on)
{
    g_watch_now = at;
    fake_rtnl_set_link_flags(f->kernel, on ? IFF_UP | IFF_LOWER_UP : IFF_UP);
    tick(f, at);
}

static int levels(firc_log_level_t level, const char *text)
{
    static firc_event_t ev[64];
    uint64_t since = 0, dropped = 0;
    int c = 0;
    for (;;) {
        uint64_t next = since;
        size_t n = firc_event_read(since, ev, 64, &next, &dropped);
        for (size_t i = 0; i < n; i++) {
            if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == level && strstr(ev[i].u.log.text, text) != NULL) {
                c++;
            }
        }
        if (n == 0 || next == since) {
            return c;
        }
        since = next;
    }
}

static void papply(fx_t *f, bool policies, bool enable)
{
    const ospec_t o[] = {{"t1", "opkgtun3", !enable}};
    firc_tunnels_t t;
    otunnels(&t, o, 1);
    t.t[0].router_policies = policies;
    (void)firc_tunrun_apply(f->run, &t);
    firc_tunnels_free(&t);
}

static bool pol_prepare(fx_t *f, unsigned flags)
{
    if (!fx_up(f, flags)) {
        return false;
    }
    firc_event_reset_for_test();
    firc_rtnl_set_nametoindex_for_test(pol_index);
    g_watch_now = LIVE_FROM;
    (void)firc_tunrun_set_watch_for_test(f->run, watch_now, 3600000);
    fr_attach(f, FR_READY);
    g_fr.pol = true;
    return true;
}

static bool pol_up(fx_t *f, unsigned flags)
{
    if (!pol_prepare(f, flags)) {
        return false;
    }
    papply(f, true, true);
    if (run_until_status(f, "t1", FIRC_TUN_ST_UP, 3000) != FIRC_TUN_ST_UP) {
        return false;
    }
    tick(f, LIVE_FROM);
    return true;
}

static bool route_wanted(void)
{
    const firc_opkgtun_want_t *w = fr_last("OpkgTun3");
    return w != NULL && w->route;
}

static uint32_t checked(void)
{
    const firc_opkgtun_want_t *w = fr_last("OpkgTun3");
    return w != NULL ? w->checked : 99;
}

static int trips(void)
{
    int c = 0;
    for (const char *p = strstr(g_fr.log, "T OpkgTun3;"); p != NULL; p = strstr(p + 1, "T OpkgTun3;")) {
        c++;
    }
    return c;
}

static firc_opkgtun_seen_t router_of_t1(fx_t *f)
{
    firc_opkgtun_seen_t r;
    memset(&r, 0, sizeof r);
    (void)firc_tunrun_router_of(f->run, "t1", &r);
    return r;
}

static void health_apply(fx_t *f, bool enabled, int delay)
{
    char doc[768];
    snprintf(doc, sizeof doc,
             "tunnels:\n  - id: t1\n    device: opkgtun3\n    routerPolicies: true\n"
             "    opkgHealth: %s\n    opkgHealthDelay: %ds\n    sources:\n"
             "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#A\"\n"
             "      - id: 0000000b\n        link: \"vless://" U "@b.example:443?security=none#B\"\n",
             enabled ? "true" : "false", delay);
    apply_yaml(f, doc);
}

static bool release_node(fx_t *f, const char *name, firc_tun_status_t status)
{
    char path[sizeof f->dir + 16];
    snprintf(path, sizeof path, "%s/%s", f->dir, name);
    FILE *fp = fopen(path, "w");
    return fp != NULL && fclose(fp) == 0 && run_until_status(f, "t1", status, 3000) == status;
}

static bool health_begin(fx_t *f, int delay, bool defer_read)
{
    if (!pol_prepare(f, IFF_UP | IFF_LOWER_UP)) {
        return false;
    }
    g_fr.no_read = defer_read;
    char script[768];
    snprintf(script, sizeof script,
             "{\"type\":\"ready\",\"dev\":\"opkgtun3\"}\n" CHK_A_OK "\n"
             "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}\nhold %s/loss\n"
             "{\"type\":\"active\",\"nodes\":[],\"index\":[]}\nhold %s/next\n" CHK_B_OK "\n"
             "{\"type\":\"active\",\"nodes\":[\"B\"],\"index\":[1]}\nhold %s/loss2\n"
             "{\"type\":\"active\",\"nodes\":[],\"index\":[]}",
             f->dir, f->dir, f->dir);
    setenv("FAKE_MODE", "runs", 1);
    setenv("FAKE_DEV_opkgtun3", script, 1);
    main_default(f, WAN_IF);
    health_apply(f, true, delay);
    return run_until_status(f, "t1", FIRC_TUN_ST_UP, 3000) == FIRC_TUN_ST_UP;
}

static bool health_start(fx_t *f, int delay)
{
    if (!health_begin(f, delay, false)) {
        return false;
    }
    tick(f, LIVE_FROM);
    tick(f, 1000);
    return route_wanted() && g_fr.route_line;
}

static bool health_loss(fx_t *f, int delay)
{
    if (!health_start(f, delay)) {
        return false;
    }
    tick(f, 2000);
    tick(f, 7000);
    return route_wanted() && g_fr.route_line && checked() == g_fr.adds &&
           release_node(f, "loss", FIRC_TUN_ST_NO_NODE);
}

TEST opkg_health_does_not_hold_an_unchecked_route_without_carrier(void)
{
    static fx_t f;
    ASSERT(health_start(&f, 3600));
    ASSERT(checked() != g_fr.adds);
    ASSERT(release_node(&f, "loss", FIRC_TUN_ST_NO_NODE));
    tick(&f, 2000);
    ASSERT(g_fr.route_line);
    carrier(&f, 3000, false);
    ASSERT_FALSE(g_fr.route_line);
    ASSERT_FALSE(fr_last("OpkgTun3")->temporary_route);
    fx_down(&f);
    PASS();
}

TEST opkg_health_restarts_the_recovery_timer_for_a_new_process(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 0));
    ASSERT(release_node(&f, "next", FIRC_TUN_ST_UP));
    tick(&f, 8000);
    tick(&f, 12000);
    ASSERT_FALSE(g_fr.route_line);
    setenv("FAKE_DEV_opkgtun3",
           "{\"type\":\"ready\",\"dev\":\"opkgtun3\"}\n" CHK_A_OK
           "\n{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}",
           1);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "t1"));
    ASSERT_EQ(2, run_until_starts(&f, "opkgtun3", 2, 3000));
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "t1", FIRC_TUN_ST_UP, 3000));
    tick(&f, 13000);
    ASSERT_FALSE(g_fr.route_line);
    tick(&f, 18000);
    ASSERT(g_fr.route_line);
    fx_down(&f);
    PASS();
}

static bool health_unproven(fx_t *f, const char *check)
{
    char script[768];
    snprintf(script, sizeof script,
             "{\"type\":\"ready\",\"dev\":\"opkgtun3\"}\n"
             "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}\nhold %s/check\n%s",
             f->dir, check);
    setenv("FAKE_MODE", "runs", 1);
    setenv("FAKE_DEV_opkgtun3", script, 1);
    int had = starts_of(f, "opkgtun3");
    if (had == 0) {
        health_apply(f, true, 30);
    } else if (firc_tunrun_restart(f->run, "t1") != FIRC_OK) {
        return false;
    }
    return run_until_starts(f, "opkgtun3", had + 1, 3000) == had + 1 &&
           run_until_status(f, "t1", FIRC_TUN_ST_UP, 3000) == FIRC_TUN_ST_UP;
}

TEST opkg_health_brings_the_route_back_only_after_a_good_check(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 0));
    ASSERT_FALSE(g_fr.route_line);
    ASSERT(health_unproven(&f, CHK_A_OK));
    tick(&f, 8000);
    tick(&f, 20000);
    ASSERT_FALSE(g_fr.route_line);
    ASSERT(release_node(&f, "check", FIRC_TUN_ST_UP));
    run_ms(&f, 60);
    tick(&f, 21000);
    ASSERT_FALSE(g_fr.route_line);
    tick(&f, 26000);
    ASSERT(g_fr.route_line);
    fx_down(&f);
    PASS();
}

TEST opkg_health_does_not_take_a_hand_check_for_a_proof(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 0));
    ASSERT(health_unproven(&f, "{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":true,\"handshake_ms\":12,"
                               "\"first_byte_ms\":34,\"hand\":true}"));
    ASSERT(release_node(&f, "check", FIRC_TUN_ST_UP));
    run_ms(&f, 60);
    tick(&f, 8000);
    tick(&f, 20000);
    ASSERT_FALSE(g_fr.route_line);
    fx_down(&f);
    PASS();
}

TEST opkg_health_counts_an_unproven_node_as_an_outage_going_on(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 30));
    ASSERT(health_unproven(&f, CHK_A_OK));
    tick(&f, 36000);
    ASSERT(g_fr.route_line);
    tick(&f, 37000);
    ASSERT_FALSE(g_fr.route_line);
    fx_down(&f);
    PASS();
}

TEST opkg_health_adds_no_route_before_the_first_good_check(void)
{
    static fx_t f;
    ASSERT(pol_prepare(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    ASSERT(health_unproven(&f, CHK_A_OK));
    tick(&f, LIVE_FROM);
    tick(&f, LIVE_FROM + 20000);
    ASSERT_FALSE(g_fr.route_line);
    ASSERT_EQ(0u, g_fr.adds);
    ASSERT(release_node(&f, "check", FIRC_TUN_ST_UP));
    run_ms(&f, 60);
    tick(&f, LIVE_FROM + 21000);
    tick(&f, LIVE_FROM + 26000);
    ASSERT(g_fr.route_line);
    fx_down(&f);
    PASS();
}

TEST opkg_health_says_when_the_route_leaves_and_returns(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 0));
    ASSERT_EQ(1, journal_count("opkgtun3", "router policies: no node works, the default route through OpkgTun3 is withdrawn"));
    ASSERT(release_node(&f, "next", FIRC_TUN_ST_UP));
    tick(&f, 8000);
    ASSERT_EQ(0, journal_count("opkgtun3", "router policies: a node works again, the default route through OpkgTun3 is back"));
    tick(&f, 13000);
    ASSERT_EQ(1, journal_count("opkgtun3", "router policies: a node works again, the default route through OpkgTun3 is back"));
    fx_down(&f);
    PASS();
}

TEST opkg_health_keeps_the_route_during_a_node_change(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 30));
    ASSERT(g_fr.route_line);
    tick(&f, 9000);
    ASSERT(g_fr.route_line);
    ASSERT(release_node(&f, "next", FIRC_TUN_ST_UP));
    tick(&f, 40000);
    ASSERT(g_fr.route_line);
    ASSERT_EQ(1u, g_fr.adds);
    ASSERT_EQ(1, starts_of(&f, "opkgtun3"));
    fx_down(&f);
    PASS();
}

TEST opkg_health_keeps_the_next_delay_after_a_late_first_route_read(void)
{
    static fx_t f;
    ASSERT(health_begin(&f, 30, true));
    tick(&f, 0);
    ASSERT(release_node(&f, "loss", FIRC_TUN_ST_NO_NODE));
    tick(&f, 30000);
    ASSERT(fr_last("OpkgTun3")->temporary_route);
    ASSERT(release_node(&f, "next", FIRC_TUN_ST_UP));
    tick(&f, 31000);
    ASSERT_EQ(0u, router_of_t1(&f).route_reads);
    g_watch_now = 36000;
    g_fr.no_read = false;
    fr_route_read(false);
    run_ms(&f, 60);
    tick(&f, 37000);
    tick(&f, 42000);
    ASSERT(g_fr.route_line);
    ASSERT_EQ(g_fr.adds, checked());
    ASSERT(release_node(&f, "loss2", FIRC_TUN_ST_NO_NODE));
    tick(&f, 43000);
    ASSERT(g_fr.route_line);
    tick(&f, 72000);
    ASSERT_FALSE(g_fr.route_line);
    fx_down(&f);
    PASS();
}

TEST opkg_health_delays_only_the_route_and_waits_for_recovery(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 7));
    uint32_t turn = fr_last("OpkgTun3")->turn;
    tick(&f, 13999);
    ASSERT(g_fr.route_line);
    g_fr.stuck = true;
    tick(&f, 14000);
    ASSERT_FALSE(route_wanted());
    ASSERT(fr_last("OpkgTun3")->temporary_route);
    ASSERT(fr_last("OpkgTun3")->up);
    ASSERT(release_node(&f, "next", FIRC_TUN_ST_UP));
    tick(&f, 15000);
    ASSERT_FALSE(route_wanted());
    g_fr.stuck = false;
    fr_route_read(false);
    tick(&f, 19999);
    ASSERT_FALSE(g_fr.route_line);
    tick(&f, 20000);
    ASSERT(g_fr.route_line);
    ASSERT_EQ(turn, fr_last("OpkgTun3")->turn);
    ASSERT_EQ(0, trips());
    fx_down(&f);
    PASS();
}

TEST opkg_health_zero_withdraws_immediately(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 0));
    ASSERT_FALSE(g_fr.route_line);
    ASSERT(fr_last("OpkgTun3")->up);
    ASSERT(fr_last("OpkgTun3")->temporary_route);
    fx_down(&f);
    PASS();
}

TEST opkg_health_can_change_during_an_outage(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 30));
    health_apply(&f, false, 30);
    tick(&f, 40000);
    ASSERT(g_fr.route_line);
    health_apply(&f, true, 0);
    ASSERT_FALSE(g_fr.route_line);
    ASSERT_EQ(1, starts_of(&f, "opkgtun3"));
    papply(&f, false, true);
    ASSERT_FALSE(fr_last("OpkgTun3")->temporary_route);
    ASSERT(fr_last("OpkgTun3")->up);
    fx_down(&f);
    PASS();
}

TEST opkg_health_does_not_delay_the_main_default_guard(void)
{
    static fx_t f;
    ASSERT(health_loss(&f, 3600));
    main_default(&f, TUN_IF);
    tick(&f, 8000);
    ASSERT_EQ(1, trips());
    ASSERT_FALSE(g_fr.route_line);
    ASSERT_FALSE(fr_last("OpkgTun3")->temporary_route);
    fx_down(&f);
    PASS();
}

TEST opkg_health_waits_for_nodes_without_a_child(void)
{
    static fx_t f;
    ASSERT(pol_prepare(&f, IFF_UP | IFF_LOWER_UP));
    g_fr.route_line = true;
    main_default(&f, WAN_IF);
    apply_yaml(&f, "tunnels:\n  - id: t1\n    device: opkgtun3\n    routerPolicies: true\n    opkgHealth: true\n"
                   "    sources:\n      - id: 0000000a\n"
                   "        subscription: { name: P, url: \"http://sub.test/list\" }\n");
    ASSERT_EQ(FIRC_TUN_ST_WAITING, state_of(&f, "t1").status);
    tick(&f, LIVE_FROM + 29000);
    ASSERT(g_fr.route_line);
    tick(&f, LIVE_FROM + 30000);
    ASSERT_FALSE(g_fr.route_line);
    ASSERT(fr_last("OpkgTun3")->up);
    ASSERT_EQ(0, starts_of(&f, "opkgtun3"));
    fx_down(&f);
    PASS();
}

TEST opkg_health_respects_a_manual_switch_during_an_outage(void)
{
    static fx_t f;
    ASSERT(pol_prepare(&f, IFF_UP | IFF_LOWER_UP));
    char path[128];
    snprintf(path, sizeof path, "%s/tunnels.yaml", f.dir);
    firc_tunrun_set_path(f.run, path);
    g_fr.route_line = true;
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"no_node\",\"retry\":60}", 1);
    apply_file(&f, path, "tunnels:\n  - id: t1\n    device: opkgtun3\n    routerPolicies: true\n"
                         "    opkgHealth: true\n    opkgHealthDelay: 0\n    sources:\n"
                         "      - id: 0000000a\n        link: \"vless://" U "@a.example:443?security=none#A\"\n");
    ASSERT_EQ(FIRC_TUN_ST_NO_NODE, run_until_status(&f, "t1", FIRC_TUN_ST_NO_NODE, 3000));
    ASSERT_FALSE(g_fr.route_line);
    ASSERT(fr_last("OpkgTun3")->up);
    fr_toggle(false, fr_last("OpkgTun3")->turn);
    ASSERT_EQ(FIRC_TUN_ST_OFF, run_until_status(&f, "t1", FIRC_TUN_ST_OFF, 3000));
    ASSERT_FALSE(fr_last("OpkgTun3")->up);
    ASSERT_FALSE(fr_last("OpkgTun3")->temporary_route);
    ASSERT_FALSE(firc_tunrun_config(f.run)->t[0].enable);
    fx_down(&f);
    PASS();
}

/* catches: the guard off, a trip that does not remove the route, or a trip said nowhere */
TEST the_main_default_guard_removes_the_route(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    ASSERT(route_wanted());
    ASSERT(g_fr.route_line);
    main_default(&f, TUN_IF);
    tick(&f, 2000);
    ASSERT_EQ(1, trips());
    ASSERT_FALSE(route_wanted());
    ASSERT_FALSE(g_fr.route_line);
    ASSERT(strstr(g_fr.log, "-OpkgTun3") == NULL);
    firc_opkgtun_seen_t r = router_of_t1(&f);
    ASSERT_EQ(FIRC_OPKG_POL_FAILED, r.policies);
    ASSERT(strstr(r.pol_error, "made OpkgTun3 its main default") != NULL);
    ASSERT_EQ(1, levels(FIRC_LOG_ERROR, "made OpkgTun3 its main default"));
    ASSERT_EQ(FIRC_TUN_ST_UP, state_of(&f, "t1").status);
    fx_down(&f);
    PASS();
}

static void add_tun_default(firc_loop_t *loop, void *ud)
{
    (void)loop;
    main_default(ud, TUN_IF);
}

/* catches: the guard on the 15 s watch instead of a one-second timer of its own */
TEST the_guard_runs_on_its_own_one_second_timer(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_LOWER_UP));
    firc_event_reset_for_test();
    firc_rtnl_set_nametoindex_for_test(pol_index);
    (void)firc_tunrun_set_watch_for_test(f.run, now_ms, 15000);
    fr_attach(&f, FR_READY);
    g_fr.pol = true;
    papply(&f, true, true);
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "t1", FIRC_TUN_ST_UP, 3000));
    for (int i = 0; i < 80 && !route_wanted(); i++) {
        run_ms(&f, 100);
    }
    ASSERT(route_wanted());
    add_tun_default(f.loop, &f);
    run_ms(&f, 3000);
    ASSERT_EQ(1, trips());
    int64_t gap = g_fr.trip_at - g_fr.route_at;
    ASSERT(gap >= 800 && gap <= 1400);
    fx_down(&f);
    PASS();
}

TEST the_guard_stops_the_child_when_the_route_stays(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    tick(&f, 1000);
    ASSERT(g_fr.route_line);
    pid_t first = last_pid(&f, "opkgtun3");
    g_fr.stuck = true;
    main_default(&f, TUN_IF);
    tick(&f, 2000);
    ASSERT_EQ(1, trips());
    tick(&f, 6999);
    run_ms(&f, 300);
    ASSERT_EQ(0, signal_child(first, 0));
    tick(&f, 7000);
    run_ms(&f, 1500);
    ASSERT(signal_child(first, 0) != 0);
    ASSERT_EQ(1, starts_of(&f, "opkgtun3"));
    firc_tun_state_t st = state_of(&f, "t1");
    ASSERT_EQ(FIRC_TUN_ST_ROUTER, st.status);
    ASSERT_STR_EQ("router policies: the default route could not be removed; the tunnel is stopped", st.why);
    g_fr.stuck = false;
    fr_route_read(false);
    run_ms(&f, 100);
    tick(&f, 8000);
    ASSERT_EQ(2, run_until_starts(&f, "opkgtun3", 2, 3000));
    fx_down(&f);
    PASS();
}

static void flap(fx_t *f, int64_t *at)
{
    fake_rtnl_clear_routes(f->kernel);
    main_default(f, TUN_IF);
    tick(f, *at);
    fake_rtnl_clear_routes(f->kernel);
    main_default(f, WAN_IF);
    for (int i = 1; i <= 7; i++) {
        tick(f, *at + i * 1000);
    }
    *at += 8000;
}

/* catches: a latching trip, or no cap on how often a flapping WAN re-adds the route */
TEST a_trip_does_not_latch(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    ASSERT_EQ(1u, g_fr.adds);
    int64_t at = 2000;
    flap(&f, &at);
    ASSERT_EQ(1, trips());
    ASSERT_EQ(2u, g_fr.adds);
    ASSERT(route_wanted());
    flap(&f, &at);
    ASSERT_EQ(3u, g_fr.adds);
    ASSERT_EQ(0, levels(FIRC_LOG_ERROR, "router policies are off for it until the next edit"));
    flap(&f, &at);
    ASSERT_EQ(3, trips());
    ASSERT_EQ(3u, g_fr.adds);
    ASSERT_FALSE(route_wanted());
    ASSERT_EQ(1, levels(FIRC_LOG_ERROR,
                        "the router keeps making OpkgTun3 its main default; router policies are off for it until the "
                        "next edit"));
    uint32_t saved = checked();
    flap(&f, &at);
    ASSERT_EQ(3u, g_fr.adds);
    ASSERT_EQ(saved, checked());
    ASSERT_EQ(1, levels(FIRC_LOG_ERROR, "router policies are off for it until the next edit"));
    ASSERT_EQ(FIRC_OPKG_POL_FAILED, router_of_t1(&f).policies);
    fx_down(&f);
    PASS();
}

/* catches: no trip on a WAN-down main, or a restore before 5000 ms of another device's default */
TEST the_wan_down_case_trips_and_restores(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    ASSERT(g_fr.route_line);
    fake_rtnl_clear_routes(f.kernel);
    main_default(&f, TUN_IF);
    tick(&f, 1500);
    ASSERT_EQ(1, trips());
    ASSERT_FALSE(g_fr.route_line);
    const char *t = strstr(g_fr.log, "T OpkgTun3;");
    ASSERT(t != NULL && strstr(t, "+OpkgTun3") == NULL);
    fake_rtnl_clear_routes(f.kernel);
    main_default(&f, WAN_IF);
    tick(&f, 2000);
    tick(&f, 6999);
    ASSERT_FALSE(route_wanted());
    ASSERT_EQ(1u, g_fr.adds);
    tick(&f, 7000);
    ASSERT(route_wanted());
    ASSERT_EQ(2u, g_fr.adds);
    ASSERT_EQ(0u, checked());
    tick(&f, 7000);
    tick(&f, 11999);
    ASSERT_EQ(0u, checked());
    tick(&f, 12000);
    ASSERT_EQ(2u, checked());
    fx_down(&f);
    PASS();
}

/* catches: the save window counted with the link down, or a route added before the link */
TEST a_window_with_the_link_down_saves_no_route(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    tick(&f, 1000);
    ASSERT_EQ(1u, g_fr.adds);
    tick(&f, 2000);
    carrier(&f, 3000, false);
    ASSERT_FALSE(route_wanted());
    ASSERT_FALSE(g_fr.route_line);
    carrier(&f, 4000, true);
    tick(&f, 8999);
    ASSERT_FALSE(route_wanted());
    ASSERT_EQ(1u, g_fr.adds);
    tick(&f, 9000);
    ASSERT_EQ(2u, g_fr.adds);
    tick(&f, 9000);
    tick(&f, 13999);
    ASSERT_EQ(0u, checked());
    tick(&f, 14000);
    ASSERT_EQ(2u, checked());
    fx_down(&f);

    ASSERT(pol_up(&f, IFF_UP));
    main_default(&f, WAN_IF);
    for (int i = 1; i <= 10; i++) {
        tick(&f, i * 1000);
    }
    ASSERT_FALSE(route_wanted());
    ASSERT_EQ(0u, g_fr.adds);
    ASSERT_EQ(0u, checked());
    fx_down(&f);
    PASS();
}

/* catches: the route sent before the child is up, a disabled tunnel given the route, or global dropped with it */
TEST a_disabled_tunnel_holds_global_only(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP | IFF_LOWER_UP));
    firc_event_reset_for_test();
    firc_rtnl_set_nametoindex_for_test(pol_index);
    g_watch_now = 1000;
    (void)firc_tunrun_set_watch_for_test(f.run, watch_now, 3600000);
    fr_attach(&f, FR_MANUAL);
    papply(&f, true, false);
    tick(&f, 1000);
    const firc_opkgtun_want_t *w = fr_last("OpkgTun3");
    ASSERT(w != NULL && w->present && w->policies && !w->route);
    papply(&f, true, true);
    run_ms(&f, 100);
    tick(&f, 1100);
    ASSERT_EQ(0, starts_of(&f, "opkgtun3"));
    ASSERT_FALSE(route_wanted());
    g_watch_now = 2000;
    fr_answer("OpkgTun3", FIRC_OPKG_READY, false, fr_last("OpkgTun3")->recheck, "", true);
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "t1", FIRC_TUN_ST_UP, 3000));
    tick(&f, 2000);
    tick(&f, 6999);
    ASSERT_FALSE(route_wanted());
    tick(&f, 7000);
    ASSERT(route_wanted());
    papply(&f, true, false);
    w = fr_last("OpkgTun3");
    ASSERT(w != NULL && w->present && w->policies && !w->route);
    fx_down(&f);
    PASS();
}

/* catches: the guard disarmed while a removal is failing, or never disarmed after a read shows none */
TEST the_guard_runs_while_a_removal_is_failing(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    tick(&f, 1000);
    ASSERT(g_fr.route_line);
    g_fr.stuck = true;
    papply(&f, false, true);
    run_ms(&f, 100);
    ASSERT(g_fr.route_line);
    main_default(&f, TUN_IF);
    tick(&f, 2000);
    ASSERT_EQ(1, trips());
    fx_down(&f);

    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    tick(&f, 1000);
    papply(&f, false, true);
    run_ms(&f, 100);
    ASSERT_FALSE(g_fr.route_line);
    main_default(&f, TUN_IF);
    tick(&f, 2000);
    ASSERT_EQ(0, trips());
    fx_down(&f);
    PASS();
}

/* catches: a save released before the guard has seen main clean for 5000 ms, or after a trip */
TEST no_save_until_main_was_checked(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    tick(&f, 1000);
    for (int i = 1; i <= 4; i++) {
        tick(&f, 1000 + i * 1000);
        ASSERT_EQ(0u, checked());
    }
    tick(&f, 5999);
    ASSERT_EQ(0u, checked());
    tick(&f, 6000);
    ASSERT_EQ(1u, checked());
    fx_down(&f);

    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    tick(&f, 1000);
    tick(&f, 2000);
    main_default(&f, TUN_IF);
    tick(&f, 3000);
    ASSERT_EQ(1, trips());
    for (int i = 4; i <= 9; i++) {
        tick(&f, i * 1000);
    }
    ASSERT_EQ(0u, checked());
    ASSERT_FALSE(g_fr.route_line);
    fx_down(&f);
    PASS();
}

/* catches: an edit that drops a policies record without saying the router lost it */
TEST a_removed_policies_record_warns(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    firc_tunnels_t none = {0};
    (void)firc_tunrun_apply(f.run, &none);
    run_ms(&f, 200);
    ASSERT_EQ(1, levels(FIRC_LOG_WARN, "OpkgTun3 was removed; router policies that used it no longer have it"));
    fx_down(&f);

    ASSERT(fx_up(&f, IFF_UP | IFF_LOWER_UP));
    firc_event_reset_for_test();
    fr_attach(&f, FR_READY);
    papply(&f, false, true);
    (void)firc_tunrun_apply(f.run, &none);
    run_ms(&f, 200);
    ASSERT_EQ(0, levels(FIRC_LOG_WARN, "router policies that used it"));
    fx_down(&f);
    PASS();
}

/* catches: a cut left set by a switch-off apply, which holds the child at the gate for good */
TEST a_switch_off_frees_a_child_the_bound_stopped(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    tick(&f, 1000);
    g_fr.stuck = true;
    main_default(&f, TUN_IF);
    tick(&f, 2000);
    tick(&f, 7000);
    run_ms(&f, 1500);
    ASSERT_EQ(1, starts_of(&f, "opkgtun3"));
    papply(&f, false, true);
    run_ms(&f, 200);
    fake_rtnl_clear_routes(f.kernel);
    main_default(&f, WAN_IF);
    g_fr.stuck = false;
    fr_route_read(false);
    run_ms(&f, 100);
    tick(&f, 8000);
    ASSERT_EQ(2, run_until_starts(&f, "opkgtun3", 2, 3000));
    fx_down(&f);
    PASS();
}

/* catches: an unchecked route kept while the link is down, which holds every save of the router */
TEST an_unchecked_route_is_withdrawn_while_the_link_is_down(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    ASSERT(g_fr.route_line);
    carrier(&f, 2000, false);
    ASSERT_FALSE(route_wanted());
    ASSERT_FALSE(g_fr.route_line);
    for (int i = 3; i <= 30; i++) {
        tick(&f, i * 1000);
    }
    ASSERT_FALSE(route_wanted());
    ASSERT_EQ(1u, g_fr.adds);
    ASSERT_EQ(0u, checked());
    carrier(&f, 31000, true);
    tick(&f, 35999);
    ASSERT_FALSE(route_wanted());
    tick(&f, 36000);
    ASSERT(route_wanted());
    ASSERT_EQ(2u, g_fr.adds);
    fx_down(&f);

    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    tick(&f, 1000);
    tick(&f, 6000);
    ASSERT_EQ(1u, checked());
    carrier(&f, 7000, false);
    ASSERT(route_wanted());
    ASSERT(g_fr.route_line);
    fx_down(&f);
    PASS();
}

/* catches: a restart dropping a saved route while the link is not up yet, then saving it again */
TEST a_saved_route_is_kept_while_the_link_comes_up(void)
{
    static fx_t f;
    ASSERT(fx_up(&f, IFF_UP));
    firc_event_reset_for_test();
    firc_rtnl_set_nametoindex_for_test(pol_index);
    g_watch_now = 1000;
    (void)firc_tunrun_set_watch_for_test(f.run, watch_now, 3600000);
    fr_attach(&f, FR_READY);
    g_fr.pol = true;
    g_fr.route_line = true;
    papply(&f, true, true);
    ASSERT_EQ(FIRC_TUN_ST_UP, run_until_status(&f, "t1", FIRC_TUN_ST_UP, 3000));
    main_default(&f, WAN_IF);
    for (int i = 1; i <= 5; i++) {
        tick(&f, i * 1000);
    }
    ASSERT(route_wanted());
    ASSERT(g_fr.route_line);
    ASSERT_EQ(0u, g_fr.adds);
    carrier(&f, 6000, true);
    ASSERT(route_wanted());
    ASSERT_EQ(0u, g_fr.adds);
    fx_down(&f);
    PASS();
}

static void saved_start(fx_t *f, bool enable, bool unsaved, bool no_read)
{
    (void)fx_up(f, IFF_UP);
    firc_event_reset_for_test();
    firc_rtnl_set_nametoindex_for_test(pol_index);
    g_watch_now = 1000;
    (void)firc_tunrun_set_watch_for_test(f->run, watch_now, 3600000);
    fr_attach(f, FR_READY);
    g_fr.pol = true;
    g_fr.route_line = true;
    g_fr.unsaved = unsaved;
    g_fr.no_read = no_read;
    papply(f, true, enable);
    main_default(f, WAN_IF);
    for (int i = 1; i <= 5; i++) {
        tick(f, i * 1000);
    }
}

/* catches: keep dropped before the route is read, which removes the saved line, or no resend once it is read */
TEST keep_holds_until_the_route_is_read(void)
{
    static fx_t f;
    saved_start(&f, true, false, true);
    ASSERT(g_fr.route_line);
    papply(&f, true, true);
    tick(&f, 5500);
    ASSERT(g_fr.route_line);
    unsigned sent = (unsigned)g_fr.wants;
    tick(&f, 5800);
    tick(&f, 5900);
    ASSERT_EQ(sent, (unsigned)g_fr.wants);
    ASSERT(fr_last("OpkgTun3")->keep);
    g_fr.no_read = false;
    fr_route_read(true);
    run_ms(&f, 20);
    ASSERT_EQ(sent + 1, (unsigned)g_fr.wants);
    ASSERT_FALSE(fr_last("OpkgTun3")->keep);
    ASSERT(route_wanted());
    ASSERT(g_fr.route_line);
    ASSERT_EQ(0u, g_fr.adds);
    fx_down(&f);
    PASS();
}

/* catches: a route line kept on a disabled tunnel because it was there at the start */
TEST a_disabled_tunnel_drops_a_route_found_at_start(void)
{
    static fx_t f;
    saved_start(&f, false, false, false);
    ASSERT_FALSE(route_wanted());
    ASSERT_FALSE(g_fr.route_line);
    fx_down(&f);
    PASS();
}

/* catches: an unsaved line found at start kept without a link, so the next save writes it unchecked */
TEST an_unsaved_route_found_at_start_is_withdrawn_without_a_link(void)
{
    static fx_t f;
    saved_start(&f, true, true, false);
    ASSERT_FALSE(route_wanted());
    ASSERT_FALSE(g_fr.route_line);
    fx_down(&f);
    PASS();
}

/* catches: a restore that ignores the link, re-adding the route while the device has no carrier */
TEST a_restore_waits_for_the_link(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    tick(&f, 1000);
    main_default(&f, TUN_IF);
    tick(&f, 2000);
    ASSERT_EQ(1, trips());
    fake_rtnl_clear_routes(f.kernel);
    main_default(&f, WAN_IF);
    carrier(&f, 3000, false);
    for (int i = 4; i <= 12; i++) {
        tick(&f, i * 1000);
    }
    ASSERT_FALSE(route_wanted());
    carrier(&f, 13000, true);
    tick(&f, 17999);
    ASSERT_FALSE(route_wanted());
    tick(&f, 18000);
    ASSERT(route_wanted());
    fx_down(&f);
    PASS();
}

static void papply_desc(fx_t *f, const char *desc)
{
    const ospec_t o[] = {{"t1", "opkgtun3", false}};
    firc_tunnels_t t;
    otunnels(&t, o, 1);
    t.t[0].router_policies = true;
    snprintf(t.t[0].description, sizeof t.t[0].description, "%s", desc);
    (void)firc_tunrun_apply(f->run, &t);
    firc_tunnels_free(&t);
}

/* catches: a latch cleared by any apply, such as a reload or another tunnel's edit */
TEST a_latch_holds_until_its_tunnel_is_edited(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    int64_t at = 2000;
    flap(&f, &at);
    flap(&f, &at);
    flap(&f, &at);
    ASSERT_EQ(1, levels(FIRC_LOG_ERROR, "router policies are off for it until the next edit"));
    papply(&f, true, true);
    for (int i = 0; i < 7; i++) {
        tick(&f, at + i * 1000);
    }
    ASSERT_FALSE(route_wanted());
    papply_desc(&f, "edited");
    tick(&f, at + 8000);
    for (int i = 9; i <= 15; i++) {
        tick(&f, at + i * 1000);
    }
    ASSERT(route_wanted());
    fx_down(&f);
    PASS();
}

/* catches: a route sent at the first live tick, after a live spell under 5000 ms, or a spell not restarted by a drop */
TEST a_route_waits_for_five_seconds_of_live(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP));
    main_default(&f, WAN_IF);
    carrier(&f, 1000, true);
    ASSERT_FALSE(route_wanted());
    for (int at = 2000; at <= 5000; at += 1000) {
        tick(&f, at);
        ASSERT_FALSE(route_wanted());
    }
    tick(&f, 5999);
    ASSERT_FALSE(route_wanted());
    carrier(&f, 6000, false);
    for (int at = 7000; at <= 10000; at += 1000) {
        tick(&f, at);
        ASSERT_FALSE(route_wanted());
    }
    ASSERT_EQ(0u, g_fr.adds);
    carrier(&f, 11000, true);
    tick(&f, 15999);
    ASSERT_FALSE(route_wanted());
    ASSERT_EQ(0u, g_fr.adds);
    tick(&f, 16000);
    ASSERT(route_wanted());
    ASSERT_EQ(1u, g_fr.adds);
    fx_down(&f);
    PASS();
}

/* catches: an edit inside the save window that marks the route checked early or restarts the window */
TEST an_edit_inside_the_window_does_not_save_early(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    ASSERT_EQ(1u, g_fr.adds);
    tick(&f, 1000);
    tick(&f, 3000);
    papply_desc(&f, "edited");
    run_ms(&f, 100);
    ASSERT_EQ(0u, checked());
    ASSERT_STR_EQ("firc:t1 edited", fr_last("OpkgTun3")->desc);
    tick(&f, 5999);
    ASSERT_EQ(0u, checked());
    tick(&f, 6000);
    ASSERT_EQ(1u, checked());
    ASSERT_EQ(1u, g_fr.adds);
    fx_down(&f);
    PASS();
}

/* catches: a switch turned on over a tunnel the guard stopped watching, so a stale live spell sends the route at once */
TEST a_switch_on_waits_for_five_seconds_of_live(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    ASSERT(route_wanted());
    g_watch_now = 2000;
    papply(&f, false, true);
    run_ms(&f, 100);
    tick(&f, 2000);
    ASSERT_FALSE(g_fr.route_line);
    g_watch_now = 3000;
    fake_rtnl_set_link_flags(f.kernel, IFF_UP);
    run_ms(&f, 100);
    g_watch_now = 4000;
    fake_rtnl_set_link_flags(f.kernel, IFF_UP | IFF_LOWER_UP);
    run_ms(&f, 100);
    g_watch_now = 5000;
    papply(&f, true, true);
    run_ms(&f, 100);
    tick(&f, 5000);
    tick(&f, 9999);
    ASSERT_FALSE(route_wanted());
    tick(&f, 10000);
    ASSERT(route_wanted());
    fx_down(&f);
    PASS();
}

/* catches: a removed record keeping its checked count, which a new record's first add could equal */
TEST a_removed_record_forgets_its_checked_route(void)
{
    static fx_t f;
    ASSERT(pol_up(&f, IFF_UP | IFF_LOWER_UP));
    main_default(&f, WAN_IF);
    tick(&f, 1000);
    tick(&f, 1000);
    tick(&f, 6000);
    ASSERT_EQ(1u, checked());
    firc_tunnels_t none = {0};
    (void)firc_tunrun_apply(f.run, &none);
    run_ms(&f, 200);
    papply(&f, true, true);
    run_ms(&f, 100);
    const firc_opkgtun_want_t *w = fr_last("OpkgTun3");
    ASSERT(w != NULL && w->present);
    ASSERT_EQ(0u, w->checked);
    fx_down(&f);
    PASS();
}

SUITE(opkg)
{
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(no_spawn_before_ready);
    RUN_TEST(a_failed_record_keeps_the_tunnel_down);
    RUN_TEST(a_disabled_tunnel_keeps_its_record);
    RUN_TEST(release_waits_for_the_reap);
    RUN_TEST(a_swap_to_tunvless_waits_for_the_removal);
    RUN_TEST(no_release_while_another_tunnel_names_it);
    RUN_TEST(each_spawn_runs_a_full_present_sequence);
    RUN_TEST(a_link_down_of_a_ready_device_asks_for_a_converge);
    RUN_TEST(a_toggle_in_the_router_switches_the_tunnel_and_writes_the_file);
    RUN_TEST(a_toggle_in_the_router_is_put_back_over_a_hand_edited_file);
    RUN_TEST(a_switch_in_firc_is_one_turn_and_other_edits_are_none);
    RUN_TEST(only_a_link_against_the_switch_is_checked);
    RUN_TEST(the_starting_window_covers_pending);
    RUN_TEST(a_start_with_our_old_record_brings_up_the_tunvless_tunnel);
    RUN_TEST(wants_are_recorded_before_the_apply);
    RUN_TEST(a_failing_removal_says_why_the_tunnel_waits);
    RUN_TEST(a_created_record_asks_for_a_pass);
    RUN_TEST(an_up_only_restore_asks_for_a_pass);
    RUN_TEST(a_stale_wait_does_not_open_a_tunnel_moved_to_another_record);
    RUN_TEST(a_sweep_removal_of_a_named_record_is_not_a_completed_removal);
    RUN_TEST(a_renamed_record_answers_no_earlier_state);
    RUN_TEST(an_event_on_an_opkg_tunnel_s_own_device_is_not_a_network_change);
    RUN_TEST(an_event_on_a_foreign_opkgtun_is_a_network_change);
    RUN_TEST(an_event_on_an_opkgtun_being_removed_is_not_a_network_change);
    RUN_TEST(a_nudged_opkg_tunnel_waits_for_its_record_again);
    RUN_TEST(a_failed_load_sweeps_nothing);
    RUN_TEST(a_failed_apply_sweeps_nothing);
    RUN_TEST(an_absent_file_loads_empty);
    RUN_TEST(opkg_health_does_not_hold_an_unchecked_route_without_carrier);
    RUN_TEST(opkg_health_restarts_the_recovery_timer_for_a_new_process);
    RUN_TEST(opkg_health_brings_the_route_back_only_after_a_good_check);
    RUN_TEST(opkg_health_does_not_take_a_hand_check_for_a_proof);
    RUN_TEST(opkg_health_counts_an_unproven_node_as_an_outage_going_on);
    RUN_TEST(opkg_health_adds_no_route_before_the_first_good_check);
    RUN_TEST(opkg_health_says_when_the_route_leaves_and_returns);
    RUN_TEST(opkg_health_keeps_the_route_during_a_node_change);
    RUN_TEST(opkg_health_keeps_the_next_delay_after_a_late_first_route_read);
    RUN_TEST(opkg_health_delays_only_the_route_and_waits_for_recovery);
    RUN_TEST(opkg_health_zero_withdraws_immediately);
    RUN_TEST(opkg_health_can_change_during_an_outage);
    RUN_TEST(opkg_health_does_not_delay_the_main_default_guard);
    RUN_TEST(opkg_health_waits_for_nodes_without_a_child);
    RUN_TEST(opkg_health_respects_a_manual_switch_during_an_outage);
    RUN_TEST(the_main_default_guard_removes_the_route);
    RUN_TEST(the_guard_runs_on_its_own_one_second_timer);
    RUN_TEST(the_guard_stops_the_child_when_the_route_stays);
    RUN_TEST(a_trip_does_not_latch);
    RUN_TEST(the_wan_down_case_trips_and_restores);
    RUN_TEST(a_window_with_the_link_down_saves_no_route);
    RUN_TEST(a_disabled_tunnel_holds_global_only);
    RUN_TEST(the_guard_runs_while_a_removal_is_failing);
    RUN_TEST(no_save_until_main_was_checked);
    RUN_TEST(a_removed_policies_record_warns);
    RUN_TEST(a_switch_off_frees_a_child_the_bound_stopped);
    RUN_TEST(an_unchecked_route_is_withdrawn_while_the_link_is_down);
    RUN_TEST(a_saved_route_is_kept_while_the_link_comes_up);
    RUN_TEST(keep_holds_until_the_route_is_read);
    RUN_TEST(a_disabled_tunnel_drops_a_route_found_at_start);
    RUN_TEST(an_unsaved_route_found_at_start_is_withdrawn_without_a_link);
    RUN_TEST(a_restore_waits_for_the_link);
    RUN_TEST(a_latch_holds_until_its_tunnel_is_edited);
    RUN_TEST(a_route_waits_for_five_seconds_of_live);
    RUN_TEST(an_edit_inside_the_window_does_not_save_early);
    RUN_TEST(a_switch_on_waits_for_five_seconds_of_live);
    RUN_TEST(a_removed_record_forgets_its_checked_route);
}

static char g_net[96];
static char g_traffic[96];
static char g_traffic_ram[96];
static bool g_traffic_disk;

static bool traffic_up(fx_t *f)
{
    if (!fx_up(f, 0)) {
        return false;
    }
    snprintf(g_net, sizeof g_net, "%s/net", f->dir);
    snprintf(g_traffic, sizeof g_traffic, "%s/traffic", f->dir);
    snprintf(g_traffic_ram, sizeof g_traffic_ram, "%s/traffic.ram", f->dir);
    g_traffic_disk = true;
    mkdir(g_net, 0700);
    g_watch_now = 1000;
    (void)firc_tunrun_set_watch_for_test(f->run, watch_now, 3600000);
    firc_tunrun_set_traffic(f->run, g_traffic, g_traffic_ram, &g_traffic_disk, g_net);
    return true;
}

static void sysfs_put(const char *dev, unsigned long long rx, unsigned long long tx)
{
    char p[192];
    snprintf(p, sizeof p, "%s/%s", g_net, dev);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/%s/statistics", g_net, dev);
    mkdir(p, 0700);
    const char *const which[] = {"rx_bytes", "tx_bytes"};
    const unsigned long long v[] = {rx, tx};
    for (int i = 0; i < 2; i++) {
        snprintf(p, sizeof p, "%s/%s/statistics/%s", g_net, dev, which[i]);
        FILE *fp = fopen(p, "we");
        if (fp != NULL) {
            fprintf(fp, "%llu\n", v[i]);
            fclose(fp);
        }
    }
}

static const char *traffic_of(fx_t *f, const char *id)
{
    static char out[128];
    firc_traffic_t s = firc_tunrun_traffic(f->run, id);
    snprintf(out, sizeof out, "%llu %llu, %llu %llu", (unsigned long long)s.day.rx, (unsigned long long)s.day.tx,
             (unsigned long long)s.month.rx, (unsigned long long)s.month.tx);
    return out;
}

#define OFF_TUN(id, n) "  - id: " id "\n    device: tunvless" n "\n    enable: false\n"

TEST traffic_is_sampled_every_ten_seconds_without_a_reader(void)
{
    static fx_t f;
    ASSERT(traffic_up(&f));
    sysfs_put("tunvless0", 5000, 500);
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "0"));
    sysfs_put("tunvless0", 6000, 510);
    g_watch_now += 9999;
    firc_tunrun_guard_for_test(f.run);
    ASSERT_STR_EQ("0 0, 0 0", traffic_of(&f, "a"));
    g_watch_now += 1;
    firc_tunrun_guard_for_test(f.run);
    ASSERT_STR_EQ("1000 10, 1000 10", traffic_of(&f, "a"));
    sysfs_put("tunvless0", 6100, 511);
    g_watch_now += 9999;
    firc_tunrun_guard_for_test(f.run);
    ASSERT_STR_EQ("1000 10, 1000 10", traffic_of(&f, "a"));
    fx_down(&f);
    PASS();
}

static bool traffic_is(fx_t *f, const void *arg)
{
    return strcmp(traffic_of(f, "a"), arg) == 0;
}

TEST device_redirected_and_inbound_bytes_count_once_each(void)
{
    static fx_t f;
    ASSERT(traffic_up(&f));
    ib_env(&f);
    setenv("FAKE_AFTER",
           "{\"type\":\"bytes\",\"rx\":1000,\"tx\":20}\n"
           "{\"type\":\"ibytes\",\"port\":1081,\"rx\":300,\"tx\":4}\n"
           "{\"type\":\"ibytes\",\"port\":9999,\"rx\":7000000,\"tx\":7000000}",
           1);
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", IB_A));
    bool events = run_until(&f, traffic_is, "1300 24, 1300 24", 3000);
    unsetenv("FAKE_AFTER");
    ASSERT_STR_EQ("1300 24, 1300 24", traffic_of(&f, "a"));
    ASSERT(events);
    run_ms(&f, 100);
    sysfs_put("tunvless0", 50000, 6000);
    g_watch_now += 10000;
    firc_tunrun_guard_for_test(f.run);
    g_watch_now += 10000;
    firc_tunrun_guard_for_test(f.run);
    ASSERT_STR_EQ("51300 6024, 51300 6024", traffic_of(&f, "a"));
    fx_down(&f);
    PASS();
}

TEST traffic_is_sampled_before_a_tunnel_is_restarted_or_edited(void)
{
    static fx_t f;
    ASSERT(traffic_up(&f));
    apply_yaml(&f, "tunnels:\n" KT_TUN("a", "0", ""));
    ASSERT_EQ(1, run_until_starts(&f, "tunvless0", 1, 2000));
    sysfs_put("tunvless0", 1000, 10);
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(f.run, "a"));
    ASSERT_STR_EQ("1000 10, 1000 10", traffic_of(&f, "a"));
    sysfs_put("tunvless0", 3000, 30);
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "5"));
    ASSERT_STR_EQ("3000 30, 3000 30", traffic_of(&f, "a"));
    fx_down(&f);
    PASS();
}

TEST a_tunnel_added_later_starts_from_what_its_device_shows_then(void)
{
    static fx_t f;
    ASSERT(traffic_up(&f));
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "0"));
    sysfs_put("tunvless1", 7000, 700);
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "0") OFF_TUN("b", "1") OFF_TUN("c", "2"));
    sysfs_put("tunvless1", 7001, 702);
    sysfs_put("tunvless2", 90, 9);
    g_watch_now += 10000;
    firc_tunrun_guard_for_test(f.run);
    ASSERT_STR_EQ("1 2, 1 2", traffic_of(&f, "b"));
    ASSERT_STR_EQ("90 9, 90 9", traffic_of(&f, "c"));
    ASSERT_STR_EQ("0 0, 0 0", traffic_of(&f, "a"));
    fx_down(&f);
    PASS();
}

TEST a_counter_that_cannot_be_read_is_not_a_device_made_anew(void)
{
    static fx_t f;
    ASSERT(traffic_up(&f));
    sysfs_put("tunvless0", 5000, 500);
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "0"));
    char p[192];
    snprintf(p, sizeof p, "%s/tunvless0/statistics/rx_bytes", g_net);
    ASSERT_EQ(0, truncate(p, 0));
    g_watch_now += 10000;
    firc_tunrun_guard_for_test(f.run);
    sysfs_put("tunvless0", 5030, 503);
    g_watch_now += 10000;
    firc_tunrun_guard_for_test(f.run);
    ASSERT_STR_EQ("30 3, 30 3", traffic_of(&f, "a"));
    fx_down(&f);
    PASS();
}

TEST a_stop_counts_the_last_bytes_and_the_next_start_shows_them(void)
{
    static fx_t f;
    ASSERT(traffic_up(&f));
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "0"));
    sysfs_put("tunvless0", 1000, 10);
    firc_tunrun_stop(f.run, 0);
    firc_tunrun_t *next = firc_tunrun_new(f.loop, f.rtnl, START, FAKE, NULL);
    ASSERT(next != NULL);
    firc_tunrun_set_traffic(next, g_traffic, g_traffic_ram, &g_traffic_disk, g_net);
    firc_tunrun_free(f.run);
    f.run = next;
    ASSERT_EQ(FIRC_ERR_NOENT, firc_tunrun_start(f.run, NULL));
    ASSERT_STR_EQ("1000 10, 1000 10", traffic_of(&f, "a"));
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "0"));
    ASSERT_STR_EQ("1000 10, 1000 10", traffic_of(&f, "a"));
    fx_down(&f);
    PASS();
}

TEST the_switch_moves_the_traffic_file_within_10_s(void)
{
    static fx_t f;
    ASSERT(traffic_up(&f));
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "0"));
    g_traffic_disk = false;
    g_watch_now += 10000;
    firc_tunrun_guard_for_test(f.run);
    ASSERT_EQ(0, access(g_traffic_ram, F_OK));
    ASSERT(access(g_traffic, F_OK) != 0);
    g_traffic_disk = true;
    g_watch_now += 10000;
    firc_tunrun_guard_for_test(f.run);
    ASSERT_EQ(0, access(g_traffic, F_OK));
    ASSERT(access(g_traffic_ram, F_OK) != 0);
    fx_down(&f);
    PASS();
}

TEST a_running_daemon_writes_the_traffic_after_600_s(void)
{
    static fx_t f;
    ASSERT(traffic_up(&f));
    apply_yaml(&f, "tunnels:\n" OFF_TUN("a", "0"));
    sysfs_put("tunvless0", 1000, 10);
    g_watch_now += 600000;
    firc_tunrun_guard_for_test(f.run);
    struct stat st;
    bool wrote = false;
    for (int i = 0; i < 300 && !wrote; i++) {
        wrote = stat(g_traffic, &st) == 0;
        run_ms(&f, 10);
    }
    ASSERT(wrote);
    fx_down(&f);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    GREATEST_MAIN_BEGIN();
    firc_sub_fetch_global_init();
    RUN_SUITE(tunrun);
    RUN_SUITE(opkg);
    firc_sub_fetch_global_cleanup();
    RUN_TEST(traffic_is_sampled_every_ten_seconds_without_a_reader);
    RUN_TEST(device_redirected_and_inbound_bytes_count_once_each);
    RUN_TEST(traffic_is_sampled_before_a_tunnel_is_restarted_or_edited);
    RUN_TEST(a_tunnel_added_later_starts_from_what_its_device_shows_then);
    RUN_TEST(a_counter_that_cannot_be_read_is_not_a_device_made_anew);
    RUN_TEST(a_stop_counts_the_last_bytes_and_the_next_start_shows_them);
    RUN_TEST(the_switch_moves_the_traffic_file_within_10_s);
    RUN_TEST(a_running_daemon_writes_the_traffic_after_600_s);
    GREATEST_MAIN_END();
}
