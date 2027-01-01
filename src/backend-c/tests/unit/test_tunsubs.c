#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "firc/httpd.h"
#include "firc/events.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/sub_fetch.h"
#include "firc/utf8.h"
#include "firc/subhdr.h"
#include "firc/tunnels.h"
#include "firc/tunsubs.h"
#include "firc/version.h"

#define PORT 18140
#define U "11111111-2222-3333-4444-555555555555"
#define URL "http://127.0.0.1:18140/sub?token=s3cr3t"
#define SLOW_URL "http://127.0.0.1:18140/slow?token=s3cr3t"
#define BODY_AB "vless://" U "@a.example:443?security=none#A\nvless://" U "@b.example:443?security=none#B\n"
#define BODY_C "vless://" U "@c.example:443?security=none#C\n"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_hits;
static int g_status = 200;
static int g_delay_ms;
static char g_body[512] = BODY_AB;
static char g_userinfo[160];
static const char *const SEEN[] = {"User-Agent", "X-HWID", "X-Device-OS", "X-Ver-OS", "X-Device-Model", "X-Extra"};
#define N_SEEN (sizeof SEEN / sizeof SEEN[0])
static char g_seen[N_SEEN][128];
static bool g_seen_set[N_SEEN];
static char g_body_without_hwid[512];

static void h_sub(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    int delay = ud != NULL ? *(int *)ud : 0;
    pthread_mutex_lock(&g_mu);
    g_hits++;
    for (size_t i = 0; i < N_SEEN; i++) {
        const char *v = firc_http_req_header(req, SEEN[i]);
        g_seen_set[i] = v != NULL;
        snprintf(g_seen[i], sizeof g_seen[i], "%s", v != NULL ? v : "");
    }
    bool hwid_less = g_body_without_hwid[0] != '\0' && !g_seen_set[1];
    int status = g_status;
    char body[512];
    snprintf(body, sizeof body, "%s", hwid_less ? g_body_without_hwid : g_body);
    char userinfo[sizeof g_userinfo];
    snprintf(userinfo, sizeof userinfo, "%s", g_userinfo);
    pthread_mutex_unlock(&g_mu);
    if (delay > 0) {
        struct timespec ts = {delay / 1000, (long)(delay % 1000) * 1000000L};
        nanosleep(&ts, NULL);
    }
    if (userinfo[0] != '\0') {
        firc_http_res_set_header(res, "Subscription-Userinfo", userinfo);
    }
    firc_http_res_write(res, status, "text/plain", (const uint8_t *)body, strlen(body));
}

static void h_redir(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    (void)ud;
    firc_http_res_set_header(res, "Location", URL);
    firc_http_res_write(res, 302, "text/plain", (const uint8_t *)"moved", 5);
}

static void h_redir_host(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    (void)ud;
    firc_http_res_set_header(res, "Location", "http://hop.test:18140/sub?token=s3cr3t");
    firc_http_res_write(res, 302, "text/plain", (const uint8_t *)"moved", 5);
}

typedef struct {
    firc_loop_t *loop;
    firc_httpd_t *srv;
    pthread_t thread;
} server_t;

static server_t *g_srv;

static void *server_thread(void *ud)
{
    firc_loop_run(((server_t *)ud)->loop);
    return NULL;
}

static bool server_start(void)
{
    server_t *s = calloc(1, sizeof *s);
    if (s == NULL || firc_loop_create(&s->loop) != FIRC_OK || firc_httpd_create(s->loop, &s->srv) != FIRC_OK) {
        return false;
    }
    firc_httpd_route(s->srv, "GET", "/sub", h_sub, NULL);
    firc_httpd_route(s->srv, "GET", "/slow", h_sub, &g_delay_ms);
    firc_httpd_route(s->srv, "GET", "/redir", h_redir, NULL);
    firc_httpd_route(s->srv, "GET", "/redir_host", h_redir_host, NULL);
    if (firc_httpd_listen_tcp(s->srv, "127.0.0.1", PORT) != FIRC_OK) {
        return false;
    }
    pthread_create(&s->thread, NULL, server_thread, s);
    g_srv = s;
    return true;
}

static void server_stop(void)
{
    if (g_srv == NULL) {
        return;
    }
    firc_loop_stop(g_srv->loop);
    pthread_join(g_srv->thread, NULL);
    firc_httpd_destroy(g_srv->srv);
    firc_loop_destroy(g_srv->loop);
    free(g_srv);
    g_srv = NULL;
}

static const char *seen(const char *name)
{
    static char copy[128];
    const char *out = NULL;
    pthread_mutex_lock(&g_mu);
    for (size_t i = 0; i < N_SEEN; i++) {
        if (strcmp(SEEN[i], name) == 0 && g_seen_set[i]) {
            snprintf(copy, sizeof copy, "%.127s", g_seen[i]);
            out = copy;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return out;
}

static const char *sent(const char *name)
{
    const char *v = seen(name);
    return v != NULL ? v : "(not sent)";
}

static int hits(void)
{
    pthread_mutex_lock(&g_mu);
    int n = g_hits;
    pthread_mutex_unlock(&g_mu);
    return n;
}

static uint32_t g_marks[8];
static int g_n_marks;
static int g_sockopt_fail;

static int record_sockopt(int fd, int level, int name, const void *val, socklen_t len)
{
    (void)fd;
    if (level == SOL_SOCKET && name == SO_MARK && len == sizeof(uint32_t)) {
        pthread_mutex_lock(&g_mu);
        if (g_n_marks < 8) {
            memcpy(&g_marks[g_n_marks++], val, sizeof(uint32_t));
        }
        pthread_mutex_unlock(&g_mu);
        if (g_sockopt_fail) {
            errno = EPERM;
            return -1;
        }
    }
    return 0;
}

typedef struct {
    firc_loop_t *loop;
    firc_tunsubs_t *subs;
    firc_tunnels_t cfg;
    char dir[64];
    char cache[96];
    int changed;
} fx_t;

static fx_t *g_fx;

static void on_changed(void *ud)
{
    ((fx_t *)ud)->changed++;
}

static void reset_server(void)
{
    pthread_mutex_lock(&g_mu);
    g_hits = 0;
    g_status = 200;
    g_delay_ms = 0;
    snprintf(g_body, sizeof g_body, "%s", BODY_AB);
    g_userinfo[0] = 0;
    g_n_marks = 0;
    g_sockopt_fail = 0;
    g_body_without_hwid[0] = 0;
    memset(g_seen_set, 0, sizeof g_seen_set);
    pthread_mutex_unlock(&g_mu);
}

static bool fx_up(fx_t *f)
{
    memset(f, 0, sizeof *f);
    reset_server();
    firc_sub_fetch_set_setsockopt_for_test(record_sockopt);
    snprintf(f->dir, sizeof f->dir, "/tmp/firc_tunsubs_XXXXXX");
    if (tmpdirs_make(f->dir) == NULL) {
        return false;
    }
    snprintf(f->cache, sizeof f->cache, "%s/c/tunnels", f->dir);
    g_fx = f;
    if (firc_loop_create(&f->loop) != FIRC_OK) {
        return false;
    }
    f->subs = firc_tunsubs_new(f->loop, f->cache, on_changed, f);
    return f->subs != NULL;
}

static void fx_down(fx_t *f)
{
    firc_tunsubs_free(f->subs);
    f->subs = NULL;
    if (f->loop != NULL) {
        firc_loop_destroy(f->loop);
        f->loop = NULL;
    }
    firc_tunnels_free(&f->cfg);
    f->dir[0] = 0;
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    g_fx = NULL;
}

static void teardown(void *ud)
{
    (void)ud;
    if (g_fx != NULL) {
        fx_down(g_fx);
    }
    server_stop();
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    firc_log_set_fd(1);
    tmpdirs_sweep();
}

static bool load(fx_t *f, const char *tunnels)
{
    char doc[2048];
    snprintf(doc, sizeof doc, "tunnels:\n%s", tunnels);
    firc_tunnels_free(&f->cfg);
    firc_tun_err_t e = {0};
    if (firc_tunnels_load_buffer(&f->cfg, doc, strlen(doc), &e) != FIRC_OK) {
        fprintf(stderr, "config: %s: %s\n", e.where, e.why);
        return false;
    }
    return true;
}

#define TUN(id, n, url, interval)                                                                 \
    "  - id: " id "\n    device: tunvless" n "\n    sources:\n      - id: 0000000" n "\n"           \
    "        subscription: { name: P, url: \"" url "\", interval: " interval " }\n"
#define TUN_UP(id, n, url, up) TUN(id, n, url, "6h") "    uplink: " up "\n"

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

typedef struct {
    fx_t *f;
    bool (*done)(fx_t *f, void *arg);
    void *arg;
    int64_t deadline;
    bool ok;
} wait_t;

static void wait_cb(firc_loop_t *loop, void *ud)
{
    wait_t *w = ud;
    w->ok = w->done(w->f, w->arg);
    if (w->ok || mono_ms() >= w->deadline) {
        firc_loop_stop(loop);
    }
}

static bool run_until(fx_t *f, bool (*done)(fx_t *f, void *arg), void *arg, int ms)
{
    wait_t w = {f, done, arg, mono_ms() + ms, false};
    int timer = 0;
    firc_loop_add_timer(f->loop, 10, 10, wait_cb, &w, &timer);
    firc_loop_run(f->loop);
    firc_loop_del_timer(f->loop, timer);
    return w.ok;
}

static bool settled_after(fx_t *f, void *arg)
{
    const int *want_hits = arg;
    firc_tun_sub_state_t st;
    return hits() >= *want_hits && firc_tunsubs_state(f->subs, URL, 0, 0, &st) == 1 && !st.fetching &&
           st.last_try_ms > 0;
}

static bool changed_once(fx_t *f, void *arg)
{
    (void)arg;
    return f->changed >= 1;
}

static bool never(fx_t *f, void *arg)
{
    (void)f;
    (void)arg;
    return false;
}

static void idle(fx_t *f, int ms)
{
    (void)run_until(f, never, NULL, ms);
}

#define DEFAULT_LINES ""
#define NO_HWID_LINES "\nX-HWID: "

static bool hash16_with(const char *url, const char *ident, const char *lines, char out[17])
{
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "printf '%%s\\n%%s%%s' '%s' '%s' '%s' | sha256sum", url, ident, lines);
    FILE *p = popen(cmd, "r");
    if (p == NULL) {
        return false;
    }
    bool ok = fread(out, 1, 16, p) == 16;
    out[16] = 0;
    pclose(p);
    return ok;
}

static bool hash16(const char *url, const char *ident, char out[17])
{
    return hash16_with(url, ident, DEFAULT_LINES, out);
}

static bool cache_path_with(fx_t *f, const char *url, const char *ident, const char *lines, char *buf, size_t cap)
{
    char h[17];
    if (!hash16_with(url, ident, lines, h)) {
        return false;
    }
    snprintf(buf, cap, "%s/%s", f->cache, h);
    return true;
}

static bool cache_path(fx_t *f, const char *url, const char *ident, char *buf, size_t cap)
{
    return cache_path_with(f, url, ident, DEFAULT_LINES, buf, cap);
}

static size_t slurp(const char *path, char *buf, size_t cap)
{
    buf[0] = 0;
    FILE *fp = fopen(path, "re");
    if (fp == NULL) {
        return 0;
    }
    size_t n = fread(buf, 1, cap - 1, fp);
    buf[n] = 0;
    fclose(fp);
    return n;
}

static void want(fx_t *f, const uint32_t *marks)
{
    firc_tunsubs_want(f->subs, &f->cfg, marks);
}

static void full_defaults(fx_t *f)
{
    firc_subhdr_set_t d;
    firc_subhdr_defaults("6e58d9776d738a31", "5.01.C.6.0-1", "Ultra (KN-1810)", &d);
    firc_tunsubs_set_defaults(f->subs, &d);
}

#define TUN_H(id, n, url, headers)                                                                \
    "  - id: " id "\n    device: tunvless" n "\n    sources:\n      - id: 0000000" n "\n"           \
    "        subscription: { name: P, url: \"" url "\", interval: 6h, headers: " headers " }\n"

/* catches: a body not cached, cached under another key, or a cache readable by others */
TEST the_first_fetch_writes_a_private_cache_file(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    char path[160];
    ASSERT(cache_path(&f, URL, "auto", path, sizeof path));
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ_FMT(0600u, (unsigned)(st.st_mode & 0777), "%o");
    ASSERT_EQ(0, stat(f.cache, &st));
    ASSERT_EQ_FMT(0700u, (unsigned)(st.st_mode & 0777), "%o");
    char buf[512];
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_STR_EQ(URL, b[0].url);
    ASSERT_EQ_FMT(0u, b[0].mark, "%u");
    ASSERT_EQ_FMT(strlen(BODY_AB), b[0].len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b[0].body, strlen(BODY_AB));
    firc_tun_sub_state_t ss;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &ss), "%zu");
    ASSERT_EQ_FMT((size_t)2, ss.nodes, "%zu");
    char h[17];
    ASSERT(hash16(URL, "auto", h));
    ASSERT_STR_EQ(h, ss.url_hash);
    ASSERT_STR_EQ("", ss.error);
    ASSERT(ss.last_ok_ms > 0 && ss.last_ok_ms == ss.last_try_ms);
    ASSERT_EQ(1, f.changed);
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: the cache rewritten (flash wear) or changed() fired when the body came back the same */
TEST an_unchanged_body_is_not_rewritten(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    char path[160];
    ASSERT(cache_path(&f, URL, "auto", path, sizeof path));
    struct stat a;
    ASSERT_EQ(0, stat(path, &a));
    struct timespec ts = {0, 20 * 1000000L};
    nanosleep(&ts, NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int two = 2;
    ASSERT(run_until(&f, settled_after, &two, 3000));
    struct stat b;
    ASSERT_EQ(0, stat(path, &b));
    ASSERT_EQ(a.st_ino, b.st_ino);
    ASSERT_EQ(a.st_mtim.tv_nsec, b.st_mtim.tv_nsec);
    ASSERT_EQ(a.st_mtim.tv_sec, b.st_mtim.tv_sec);
    ASSERT_EQ(1, f.changed);
    pthread_mutex_lock(&g_mu);
    snprintf(g_body, sizeof g_body, "%s", BODY_C);
    pthread_mutex_unlock(&g_mu);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int three = 3;
    ASSERT(run_until(&f, settled_after, &three, 3000));
    char buf[512];
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_C, buf);
    ASSERT_EQ(2, f.changed);
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: a failed refresh dropping the last good body, or no error and last success shown */
TEST a_failed_fetch_keeps_the_body_and_says_why(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    firc_tun_sub_state_t ok;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &ok), "%zu");
    pthread_mutex_lock(&g_mu);
    g_status = 503;
    pthread_mutex_unlock(&g_mu);
    struct timespec ts = {0, 20 * 1000000L};
    nanosleep(&ts, NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int two = 2;
    ASSERT(run_until(&f, settled_after, &two, 3000));
    firc_tun_sub_state_t bad;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &bad), "%zu");
    ASSERT(strstr(bad.error, "503") != NULL);
    ASSERT_EQ(ok.last_ok_ms, bad.last_ok_ms);
    ASSERT(bad.last_try_ms > bad.last_ok_ms);
    ASSERT_EQ_FMT((size_t)2, bad.nodes, "%zu");
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b[0].body, strlen(BODY_AB));
    ASSERT_EQ(1, f.changed);
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: a restart without network leaving the tunnel with no nodes although the cache holds them */
TEST a_restart_takes_the_cache_without_network(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    server_stop();
    firc_tunsubs_free(f.subs);
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    want(&f, marks);
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_STR_EQ(URL, b[0].url);
    ASSERT_MEM_EQ(BODY_AB, b[0].body, strlen(BODY_AB));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT_EQ_FMT((size_t)2, st.nodes, "%zu");
    fx_down(&f);
    PASS();
}

static bool write_padded(const char *path, size_t size)
{
    FILE *fp = fopen(path, "we");
    if (fp == NULL) {
        return false;
    }
    size_t n = strlen(BODY_AB);
    bool ok = fwrite(BODY_AB, 1, n, fp) == n;
    for (; ok && n < size; n++) {
        ok = fputc('\n', fp) != EOF;
    }
    return fclose(fp) == 0 && ok;
}

/* catches: a cache file above the fetch cap read into memory, or one at the cap refused */
TEST an_oversized_cache_file_is_refused(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    char path[160];
    ASSERT(cache_path(&f, URL, "auto", path, sizeof path));
    ASSERT(write_padded(path, FIRC_SUB_FETCH_MAX_BODY_BYTES + 1));
    const uint32_t marks[] = {0};
    want(&f, marks);
    size_t n = 7;
    (void)firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)0, n, "%zu");
    ASSERT(write_padded(path, FIRC_SUB_FETCH_MAX_BODY_BYTES));
    firc_tunsubs_free(f.subs);
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    want(&f, marks);
    (void)firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    fx_down(&f);
    PASS();
}

static bool hits_at_least(fx_t *f, void *arg)
{
    (void)f;
    return hits() >= *(int *)arg;
}

static bool bodies_at_least(fx_t *f, void *arg)
{
    size_t n = 0;
    (void)firc_tunsubs_bodies(f->subs, &n);
    return n >= *(size_t *)arg;
}

static uint32_t seen_marks(int *n)
{
    pthread_mutex_lock(&g_mu);
    uint32_t seen = 0;
    for (int i = 0; i < g_n_marks; i++) {
        seen |= g_marks[i];
    }
    *n = g_n_marks;
    pthread_mutex_unlock(&g_mu);
    return seen;
}

static bool body_for(fx_t *f, uint32_t mark)
{
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f->subs, &n);
    for (size_t i = 0; i < n; i++) {
        if (b[i].mark == mark && strcmp(b[i].url, URL) == 0) {
            return true;
        }
    }
    return false;
}

/* catches: one fetch shared by two uplinks, so a tunnel takes a body fetched through another's way out */
TEST two_uplinks_fetch_twice_and_cache_apart(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_UP("t0", "0", URL, "iface:eth8") TUN_UP("t1", "1", URL, "iface:eth9")));
    const uint32_t marks[] = {0x10000, 0x20000};
    want(&f, marks);
    size_t two = 2;
    ASSERT(run_until(&f, bodies_at_least, &two, 3000));
    idle(&f, 200);
    ASSERT_EQ(2, hits());
    int n_marks = 0;
    ASSERT_EQ_FMT(0x30000u, seen_marks(&n_marks), "%x");
    ASSERT_EQ(2, n_marks);
    char p1[160], p2[160];
    ASSERT(cache_path(&f, URL, "iface:eth8", p1, sizeof p1));
    ASSERT(cache_path(&f, URL, "iface:eth9", p2, sizeof p2));
    ASSERT(strcmp(p1, p2) != 0);
    ASSERT_EQ(0, access(p1, F_OK));
    ASSERT_EQ(0, access(p2, F_OK));
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: two tunnels on one uplink fetching twice, or one of them left without the body under its own mark */
TEST one_uplink_fetches_once_for_two_marks(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_UP("t0", "0", URL, "iface:eth8") TUN_UP("t1", "1", URL, "iface:eth8")));
    const uint32_t marks[] = {0x10000, 0x20000};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    idle(&f, 300);
    ASSERT_EQ(1, hits());
    int n_marks = 0;
    uint32_t seen = seen_marks(&n_marks);
    ASSERT_EQ(1, n_marks);
    ASSERT(seen == 0x10000 || seen == 0x20000);
    size_t n = 0;
    (void)firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)2, n, "%zu");
    ASSERT(body_for(&f, 0x10000));
    ASSERT(body_for(&f, 0x20000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0x20000, 0, &st), "%zu");
    char h[17];
    ASSERT(hash16(URL, "iface:eth8", h));
    ASSERT_STR_EQ(h, st.url_hash);
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: the cache keyed by the mark, which the next start may hand out differently, so a reboot misses it */
TEST a_new_mark_on_the_same_uplink_takes_the_cache(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_UP("t0", "0", URL, "iface:eth8")));
    const uint32_t first[] = {0x10000};
    want(&f, first);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    server_stop();
    firc_tunsubs_free(f.subs);
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    const uint32_t second[] = {0x30000};
    want(&f, second);
    ASSERT(body_for(&f, 0x30000));
    fx_down(&f);
    PASS();
}

/* catches: the same subscription fetched once per tunnel instead of once per (url, uplink) */
TEST one_mark_fetches_once_for_two_tunnels(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h") TUN("t1", "1", URL, "12h")));
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    idle(&f, 300);
    ASSERT_EQ(1, hits());
    size_t n = 0;
    (void)firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t1"));
    int two = 2;
    ASSERT(run_until(&f, hits_at_least, &two, 3000));
    ASSERT_EQ(FIRC_ERR_NOENT, firc_tunsubs_refresh(f.subs, "zz"));
    fx_down(&f);
    server_stop();
    PASS();
}

static void set_body(const char *body)
{
    pthread_mutex_lock(&g_mu);
    snprintf(g_body, sizeof g_body, "%s", body);
    pthread_mutex_unlock(&g_mu);
}

/* catches: a captive portal or empty answer replacing the nodes, rewriting the cache or firing changed() */
TEST an_answer_without_nodes_is_a_failed_refresh(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    set_body("<html><body>Log in to the hotel wifi</body></html>\n");
    struct timespec ts = {0, 20 * 1000000L};
    nanosleep(&ts, NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int two = 2;
    ASSERT(run_until(&f, settled_after, &two, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT_STR_EQ("no nodes in the answer", st.error);
    ASSERT(st.last_try_ms > st.last_ok_ms);
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b[0].body, strlen(BODY_AB));
    char path[160], buf[512];
    ASSERT(cache_path(&f, URL, "auto", path, sizeof path));
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    ASSERT_EQ(1, f.changed);
    set_body("");
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int three = 3;
    ASSERT(run_until(&f, settled_after, &three, 3000));
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT_STR_EQ("no nodes in the answer", st.error);
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    ASSERT_EQ(1, f.changed);
    fx_down(&f);
    server_stop();
    PASS();
}

#define BODY_INSECURE "vless://" U "@a.example:443?security=tls&sni=a.example&allowInsecure=1#A\n"

static const firc_tun_node_t *only_node(const firc_tunnel_t *t, const firc_tun_body_t *b, size_t nb,
                                        firc_tun_nodes_t *out)
{
    if (firc_tun_nodes_build(t, 0, b, nb, out) != FIRC_OK || out->n != 1) {
        return NULL;
    }
    return &out->v[0];
}

/* catches: allowInsecure nodes counted as none, so the body is refused even for a tunnel that allows them */
TEST an_insecure_only_body_is_kept_and_left_to_each_tunnel(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    set_body(BODY_INSECURE);
    ASSERT(load(&f, TUN("t0", "0", URL, "6h") "    advanced: { insecure: true }\n" TUN("t1", "1", URL, "6h")));
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT_STR_EQ("", st.error);
    ASSERT_EQ_FMT((size_t)1, st.nodes, "%zu");
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_MEM_EQ(BODY_INSECURE, b[0].body, strlen(BODY_INSECURE));
    firc_tun_nodes_t yes, no;
    const firc_tun_node_t *ny = only_node(&f.cfg.t[0], b, n, &yes);
    const firc_tun_node_t *nn = only_node(&f.cfg.t[1], b, n, &no);
    bool ok = ny != NULL && nn != NULL && ny->link != NULL && nn->link == NULL &&
              strstr(nn->skip_reason, "allowInsecure") != NULL;
    firc_tun_nodes_free(&yes);
    firc_tun_nodes_free(&no);
    ASSERT(ok);
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: a cache write that failed never tried again while the body stays the same */
TEST a_failed_cache_write_is_retried(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    char path[160];
    ASSERT(cache_path(&f, URL, "auto", path, sizeof path));
    ASSERT_EQ(0, mkdir(path, 0700));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    ASSERT(S_ISDIR(st.st_mode));
    ASSERT_EQ(0, rmdir(path));
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int two = 2;
    ASSERT(run_until(&f, settled_after, &two, 3000));
    char buf[512];
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    ASSERT_EQ(1, f.changed);
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: a cache directory left readable by others because it already existed */
TEST an_open_cache_dir_is_made_private(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    firc_tunsubs_free(f.subs);
    ASSERT_EQ(0, chmod(f.cache, 0755));
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    struct stat st;
    ASSERT_EQ(0, stat(f.cache, &st));
    ASSERT_EQ_FMT(0700u, (unsigned)(st.st_mode & 0777), "%o");
    fx_down(&f);
    PASS();
}

/* catches: a cache file that is a symlink followed to whatever it points at */
TEST a_symlinked_cache_file_is_refused(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    char real[96];
    snprintf(real, sizeof real, "%s/real", f.dir);
    ASSERT(write_padded(real, strlen(BODY_AB)));
    char path[160];
    ASSERT(cache_path(&f, URL, "auto", path, sizeof path));
    ASSERT_EQ(0, symlink(real, path));
    const uint32_t marks[] = {0};
    want(&f, marks);
    size_t n = 7;
    (void)firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)0, n, "%zu");
    ASSERT_EQ(0, unlink(path));
    ASSERT(write_padded(path, strlen(BODY_AB)));
    firc_tunsubs_free(f.subs);
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    want(&f, marks);
    (void)firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    fx_down(&f);
    PASS();
}

/* catches: a rotated URL's cache kept for ever, or the sweep taking a disabled tunnel's cache or a foreign file */
TEST the_sweep_removes_only_unused_cache_files(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s") TUN_UP("t1", "1", SLOW_URL, "iface:eth8") "    enable: false\n"));
    char kept1[160], kept2[160], stale[160], other[160];
    ASSERT(cache_path(&f, URL, "auto", kept1, sizeof kept1));
    ASSERT(cache_path(&f, SLOW_URL, "iface:eth8", kept2, sizeof kept2));
    ASSERT(cache_path(&f, URL, "iface:eth8", stale, sizeof stale));
    snprintf(other, sizeof other, "%s/notes.txt", f.cache);
    ASSERT(write_padded(kept1, strlen(BODY_AB)));
    ASSERT(write_padded(kept2, strlen(BODY_AB)));
    ASSERT(write_padded(stale, strlen(BODY_AB)));
    ASSERT(write_padded(other, strlen(BODY_AB)));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(0, access(kept1, F_OK));
    ASSERT_EQ(0, access(kept2, F_OK));
    ASSERT_EQ(0, access(other, F_OK));
    ASSERT_EQ(-1, access(stale, F_OK));
    fx_down(&f);
    PASS();
}

#define DESYNC_TUN(id, dev) "  - id: " id "\n    device: tunvless" dev "\n    desync: true\n"

TEST sweep_keeps_configured_desync_file(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, DESYNC_TUN("d", "0")));
    char keep[160];
    snprintf(keep, sizeof keep, "%s/d.desync", f.cache);
    ASSERT(write_padded(keep, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(0, access(keep, F_OK));
    fx_down(&f);
    PASS();
}

TEST sweep_removes_orphan_desync_file(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, DESYNC_TUN("d", "0")));
    char gone[160], other[160];
    snprintf(gone, sizeof gone, "%s/gone.desync", f.cache);
    snprintf(other, sizeof other, "%s/d.desync.bak", f.cache);
    ASSERT(write_padded(gone, 40));
    ASSERT(write_padded(other, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(-1, access(gone, F_OK));
    ASSERT_EQ(0, access(other, F_OK));
    fx_down(&f);
    PASS();
}

TEST sweep_removes_a_desync_file_of_a_nodes_tunnel(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    char file[160];
    snprintf(file, sizeof file, "%s/t0.desync", f.cache);
    ASSERT(write_padded(file, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(-1, access(file, F_OK));
    fx_down(&f);
    PASS();
}

TEST sweep_removes_desync_tmp(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, DESYNC_TUN("d", "0")));
    char t1[160], t2[160], t3[160];
    snprintf(t1, sizeof t1, "%s/d.desync.tmp.notapid.1", f.cache);
    snprintf(t2, sizeof t2, "%s/gone.desync.tmp.", f.cache);
    snprintf(t3, sizeof t3, "%s/d.desync.tmp.0.1", f.cache);
    ASSERT(write_padded(t1, 40));
    ASSERT(write_padded(t2, 40));
    ASSERT(write_padded(t3, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(-1, access(t1, F_OK));
    ASSERT_EQ(-1, access(t2, F_OK));
    ASSERT_EQ(-1, access(t3, F_OK));
    fx_down(&f);
    PASS();
}

TEST sweep_removes_tmp_of_a_group_or_wrapped_pid(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, DESYNC_TUN("d", "0")));
    char neg[160], wrap[160];
    snprintf(neg, sizeof neg, "%s/d.desync.tmp.-%ld.1", f.cache, (long)getpgrp());
    snprintf(wrap, sizeof wrap, "%s/d.desync.tmp.4294967297.1", f.cache);
    ASSERT(write_padded(neg, 40));
    ASSERT(write_padded(wrap, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(-1, access(neg, F_OK));
    ASSERT_EQ(-1, access(wrap, F_OK));
    fx_down(&f);
    PASS();
}

TEST sweep_keeps_tmp_of_live_pid(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, DESYNC_TUN("d", "0")));
    char live[160];
    snprintf(live, sizeof live, "%s/d.desync.tmp.%ld.77", f.cache, (long)getpid());
    ASSERT(write_padded(live, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(0, access(live, F_OK));
    fx_down(&f);
    PASS();
}

TEST sweep_removes_tmp_of_dead_pid(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, DESYNC_TUN("d", "0")));
    pid_t child = fork();
    ASSERT(child >= 0);
    if (child == 0) {
        _exit(0);
    }
    ASSERT_EQ(child, waitpid(child, NULL, 0));
    char dead[160];
    snprintf(dead, sizeof dead, "%s/d.desync.tmp.%ld.77", f.cache, (long)child);
    ASSERT(write_padded(dead, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(-1, access(dead, F_OK));
    fx_down(&f);
    PASS();
}

TEST the_sweep_keeps_subscription_caches_beside_desync_files(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s") DESYNC_TUN("d", "1")));
    char kept1[160], keep[160];
    ASSERT(cache_path(&f, URL, "auto", kept1, sizeof kept1));
    snprintf(keep, sizeof keep, "%s/d.desync", f.cache);
    ASSERT(write_padded(kept1, strlen(BODY_AB)));
    ASSERT(write_padded(keep, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(0, access(kept1, F_OK));
    ASSERT_EQ(0, access(keep, F_OK));
    fx_down(&f);
    PASS();
}

TEST the_sweep_leaves_the_lock_the_measurements_share(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    char lock[160], gone[160];
    snprintf(lock, sizeof lock, "%s/bw.lock", f.cache);
    snprintf(gone, sizeof gone, "%s/gone.bw", f.cache);
    ASSERT(write_padded(lock, 0));
    ASSERT(write_padded(gone, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(0, access(lock, F_OK));
    ASSERT_EQ(-1, access(gone, F_OK));
    fx_down(&f);
    PASS();
}

TEST the_sweep_keeps_bw_files_of_configured_tunnels_only(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s") DESYNC_TUN("d", "1")));
    static const char *const kept[] = {"t0.bw", "gone.bw.bak"};
    static const char *const gone[] = {"gone.bw", "d.bw", "t0.bw.tmp.notapid.1", ".bw"};
    char path[160];
    for (size_t i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "%s/%s", f.cache, kept[i]);
        ASSERT(write_padded(path, 40));
    }
    for (size_t i = 0; i < 4; i++) {
        snprintf(path, sizeof path, "%s/%s", f.cache, gone[i]);
        ASSERT(write_padded(path, 40));
    }
    char live[160];
    snprintf(live, sizeof live, "%s/t0.bw.tmp.%ld.77", f.cache, (long)getpid());
    ASSERT(write_padded(live, 40));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    for (size_t i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "%s/%s", f.cache, kept[i]);
        ASSERT_EQm(kept[i], 0, access(path, F_OK));
    }
    for (size_t i = 0; i < 4; i++) {
        snprintf(path, sizeof path, "%s/%s", f.cache, gone[i]);
        ASSERT_EQm(gone[i], -1, access(path, F_OK));
    }
    ASSERT_EQ(0, access(live, F_OK));
    fx_down(&f);
    PASS();
}

/* catches: a disabled tunnel's body dropped from memory, fetched, handed to the running build, or held under another uplink */
TEST a_disabled_tunnel_keeps_its_body_unfetched_for_display(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h") "    enable: false\n" TUN_UP("t1", "1", URL, "iface:eth9")
                        "    enable: false\n"));
    want(&f, marks);
    size_t n = 1;
    (void)firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)0, n, "%zu");
    ASSERT_EQ(FIRC_ERR_NOENT, firc_tunsubs_refresh(f.subs, "t0"));
    firc_tun_body_t held[2];
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_held(f.subs, &f.cfg.t[0], &f.cfg.t[1], held, 2), "%zu");
    ASSERT_STR_EQ(URL, held[0].url);
    ASSERT_EQ_FMT(0u, held[0].mark, "%u");
    ASSERT_EQ_FMT(strlen(BODY_AB), held[0].len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, held[0].body, strlen(BODY_AB));
    ASSERT_EQ_FMT((size_t)0, firc_tunsubs_held(f.subs, &f.cfg.t[1], &f.cfg.t[0], held, 2), "%zu");
    firc_tunsubs_free(f.subs);
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    want(&f, marks);
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_held(f.subs, &f.cfg.t[0], &f.cfg.t[0], held, 2), "%zu");
    idle(&f, 300);
    ASSERT_EQ(1, hits());
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    want(&f, marks);
    int two = 2;
    ASSERT(run_until(&f, hits_at_least, &two, 3000));
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: the longer interval of two tunnels sharing a pair winning, or a manual-only pair fetched on schedule */
TEST the_shortest_interval_wins_and_zero_is_by_hand(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "12h") TUN("t1", "1", URL, "10m")));
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    int one = 1;
    ASSERT(run_until(&f, settled_after, &one, 3000));
    firc_tunsubs_advance_for_test(f.subs, 599 * 1000);
    firc_tunsubs_due(f.subs);
    idle(&f, 200);
    ASSERT_EQ(1, hits());
    firc_tunsubs_advance_for_test(f.subs, 2 * 1000);
    firc_tunsubs_due(f.subs);
    int two = 2;
    ASSERT(run_until(&f, settled_after, &two, 3000));
    ASSERT_EQ(2, hits());

    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    want(&f, marks);
    firc_tunsubs_advance_for_test(f.subs, (int64_t)400 * 24 * 3600 * 1000);
    firc_tunsubs_due(f.subs);
    idle(&f, 200);
    ASSERT_EQ(2, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

static size_t journal_at(firc_log_level_t level, const char *needle)
{
    firc_event_t ev[64];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 64, &next, &dropped), c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == level && strstr(ev[i].u.log.text, needle) != NULL) {
            c++;
        }
    }
    return c;
}

/* Catches: a pair that never got a body waiting a whole interval (hours) after a failed first fetch, a retry every minute warned about each time, or the fetch that works again not said. */
TEST a_pair_without_a_body_retries_on_the_next_tick(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    firc_event_reset_for_test();
    pthread_mutex_lock(&g_mu);
    g_status = 500;
    pthread_mutex_unlock(&g_mu);
    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    int one = 1;
    ASSERT(run_until(&f, settled_after, &one, 3000));
    firc_tunsubs_advance_for_test(f.subs, 59 * 1000);
    firc_tunsubs_due(f.subs);
    idle(&f, 200);
    ASSERT_EQ(1, hits());
    firc_tunsubs_advance_for_test(f.subs, 2 * 1000);
    firc_tunsubs_due(f.subs);
    int two = 2;
    ASSERT(run_until(&f, settled_after, &two, 3000));
    pthread_mutex_lock(&g_mu);
    g_status = 200;
    pthread_mutex_unlock(&g_mu);
    firc_tunsubs_advance_for_test(f.subs, 61 * 1000);
    firc_tunsubs_due(f.subs);
    int three = 3;
    ASSERT(run_until(&f, settled_after, &three, 3000));
    firc_tunsubs_advance_for_test(f.subs, 3600 * 1000);
    firc_tunsubs_due(f.subs);
    idle(&f, 200);
    ASSERT_EQ(3, hits());
    ASSERT_EQ_FMT((size_t)1, journal_at(FIRC_LOG_WARN, ": fetch failed: "), "%zu");
    ASSERT_EQ_FMT((size_t)1, journal_at(FIRC_LOG_DEBUG, ": fetch failed: "), "%zu");
    ASSERT_EQ_FMT((size_t)1, journal_at(FIRC_LOG_INFO, ": recovered after 2 failures over "), "%zu");
    fx_down(&f);
    server_stop();
    PASS();
}

static bool slow_done(fx_t *f, void *arg)
{
    (void)arg;
    firc_tun_sub_state_t st;
    return firc_tunsubs_state(f->subs, SLOW_URL, 0, 0, &st) == 1 && !st.fetching && st.last_ok_ms > 0;
}

/* catches: due or refresh queueing a second fetch of a pair already in flight */
TEST a_pair_in_flight_is_not_queued_again(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    g_delay_ms = 400;
    ASSERT(load(&f, TUN("t0", "0", SLOW_URL, "10m")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    int one = 1;
    ASSERT(run_until(&f, hits_at_least, &one, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, SLOW_URL, 0, 0, &st), "%zu");
    ASSERT(st.fetching);
    firc_tunsubs_advance_for_test(f.subs, 3600 * 1000);
    firc_tunsubs_due(f.subs);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    firc_tunsubs_due(f.subs);
    ASSERT(run_until(&f, slow_done, NULL, 3000));
    idle(&f, 600);
    ASSERT_EQ(1, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

/* catches: the mark never set on the socket, set when none was asked, or a refused mark fetching unmarked */
TEST the_mark_reaches_the_socket_or_the_fetch_fails(void)
{
    ASSERT(server_start());
    reset_server();
    firc_sub_fetch_set_setsockopt_for_test(record_sockopt);
    char *body = NULL;
    size_t len = 0;
    int status = 0;
    ASSERT_EQ(FIRC_OK, firc_sub_fetch_list_mark(URL, 0x2a0000, &body, &len, &status));
    free(body);
    ASSERT_EQ(200, status);
    ASSERT_EQ(1, g_n_marks);
    ASSERT_EQ_FMT(0x2a0000u, g_marks[0], "%x");
    ASSERT_EQ(FIRC_OK, firc_sub_fetch_list_mark(URL, 0, &body, &len, &status));
    free(body);
    ASSERT_EQ(1, g_n_marks);
    ASSERT_EQ(2, hits());
    g_sockopt_fail = 1;
    body = NULL;
    ASSERT_EQ(FIRC_ERR_SYS, firc_sub_fetch_list_mark(URL, 0x2a0000, &body, &len, &status));
    ASSERT_EQ(NULL, body);
    ASSERT_EQ(2, g_n_marks);
    ASSERT_EQ(2, hits());
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    server_stop();
    PASS();
}

/* catches: a token in the URL's path or query reaching the log or the shown error */
TEST the_url_is_logged_as_scheme_and_host_only(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    char logp[96];
    snprintf(logp, sizeof logp, "%s/log", f.dir);
    int fd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT(fd >= 0);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    firc_log_set_fd(fd);
    pthread_mutex_lock(&g_mu);
    g_status = 500;
    pthread_mutex_unlock(&g_mu);
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    int one = 1;
    bool done = run_until(&f, settled_after, &one, 3000);
    firc_tun_sub_state_t st;
    size_t have = firc_tunsubs_state(f.subs, URL, 0, 0, &st);
    firc_log_set_fd(1);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    close(fd);
    ASSERT(done);
    ASSERT_EQ_FMT((size_t)1, have, "%zu");
    char buf[4096];
    slurp(logp, buf, sizeof buf);
    ASSERT(strstr(buf, "http://127.0.0.1/…") != NULL);
    ASSERT_EQ(NULL, strstr(buf, "s3cr3t"));
    ASSERT_EQ(NULL, strstr(buf, "/sub"));
    ASSERT(st.error[0] != 0);
    ASSERT_EQ(NULL, strstr(st.error, "s3cr3t"));
    ASSERT_EQ(NULL, strstr(st.error, "/sub"));
    char r[64];
    firc_sub_url_redact("https://user:pw@h.example:8443/p/tok?x=1#f", r, sizeof r);
    ASSERT_STR_EQ("https://h.example/…", r);
    firc_sub_url_redact("not a url", r, sizeof r);
    ASSERT_STR_EQ("(bad url)", r);
    fx_down(&f);
    server_stop();
    PASS();
}

#define PLACEHOLDER "vless://" U "@0.0.0.0:1?type=tcp&security=none#Please%20turn%20on%20HWID%20in%20your%20app\n"

/* Catches: a placeholder taken as one working node, the previous body or cache dropped, or the server's words not shown. */
TEST a_placeholder_answer_keeps_the_body_and_says_what_the_server_said(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    set_body(PLACEHOLDER);
    struct timespec ts = {0, 20 * 1000000L};
    nanosleep(&ts, NULL);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int two = 2;
    ASSERT(run_until(&f, settled_after, &two, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT_STR_EQ("the server answered: Please turn on HWID in your app", st.error);
    ASSERT_EQ_FMT((size_t)2, st.nodes, "%zu");
    ASSERT(st.last_try_ms > st.last_ok_ms);
    char path[160], buf[512];
    ASSERT(cache_path(&f, URL, "auto", path, sizeof path));
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    ASSERT_EQ(1, f.changed);
    set_body(PLACEHOLDER BODY_AB BODY_C);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int three = 3;
    ASSERT(run_until(&f, settled_after, &three, 3000));
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT_STR_EQ("", st.error);
    ASSERT_EQ_FMT((size_t)3, st.nodes, "%zu");
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(PLACEHOLDER BODY_AB BODY_C, buf);
    ASSERT_EQ(2, f.changed);
    fx_down(&f);
    server_stop();
    PASS();
}

static void set_userinfo(const char *value)
{
    pthread_mutex_lock(&g_mu);
    snprintf(g_userinfo, sizeof g_userinfo, "%s", value);
    pthread_mutex_unlock(&g_mu);
}

static bool info_path(fx_t *f, char *buf, size_t cap)
{
    if (!cache_path(f, URL, "auto", buf, cap - 5)) {
        return false;
    }
    strcat(buf, ".info");
    return true;
}

TEST the_provider_userinfo_is_kept_across_a_restart(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    set_userinfo("upload=100; download=2000; total=107374182400; expire=1767225600");
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT(st.info.have);
    ASSERT_EQ_FMT((uint64_t)100, st.info.upload, "%" PRIu64);
    ASSERT_EQ_FMT((uint64_t)2000, st.info.download, "%" PRIu64);
    ASSERT_EQ_FMT((uint64_t)107374182400, st.info.total, "%" PRIu64);
    ASSERT_EQ_FMT((int64_t)1767225600, st.info.expire, "%" PRId64);
    char path[176], buf[256];
    ASSERT(info_path(&f, path, sizeof path));
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ("upload=100; download=2000; total=107374182400; expire=1767225600\n", buf);
    server_stop();
    firc_tunsubs_free(f.subs);
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    want(&f, marks);
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT(st.info.have);
    ASSERT_EQ_FMT((uint64_t)2000, st.info.download, "%" PRIu64);
    ASSERT_EQ_FMT((int64_t)1767225600, st.info.expire, "%" PRId64);
    fx_down(&f);
    PASS();
}

TEST the_userinfo_follows_a_placeholder_and_goes_with_the_header(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    set_userinfo("upload=0; download=10; total=100; expire=1767225600");
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    set_body(PLACEHOLDER);
    set_userinfo("upload=0; download=100; total=100; expire=1700000000");
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int two = 2;
    ASSERT(run_until(&f, settled_after, &two, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT(st.error[0] != 0);
    ASSERT(st.info.have);
    ASSERT_EQ_FMT((uint64_t)100, st.info.download, "%" PRIu64);
    ASSERT_EQ_FMT((int64_t)1700000000, st.info.expire, "%" PRId64);
    set_body(BODY_AB);
    set_userinfo("");
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int three = 3;
    ASSERT(run_until(&f, settled_after, &three, 3000));
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT_STR_EQ("", st.error);
    ASSERT(!st.info.have);
    char path[176];
    ASSERT(info_path(&f, path, sizeof path));
    ASSERT_EQ(-1, access(path, F_OK));
    fx_down(&f);
    server_stop();
    PASS();
}

TEST the_userinfo_line_at_the_top_of_the_body_is_read(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    set_body("#profile-title: P\n#subscription-userinfo: upload=1; download=2; total=3; expire=4\n" BODY_AB);
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT_EQ_FMT((size_t)2, st.nodes, "%zu");
    ASSERT(st.info.have);
    ASSERT_EQ_FMT((uint64_t)3, st.info.total, "%" PRIu64);
    ASSERT_EQ_FMT((int64_t)4, st.info.expire, "%" PRId64);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST the_sweep_removes_an_unused_info_file(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    char kept[176], stale[176];
    ASSERT(info_path(&f, kept, sizeof kept));
    ASSERT(cache_path(&f, URL, "iface:eth8", stale, sizeof stale - 5));
    strcat(stale, ".info");
    ASSERT(write_padded(kept, 10));
    ASSERT(write_padded(stale, 10));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(0, access(kept, F_OK));
    ASSERT_EQ(-1, access(stale, F_OK));
    fx_down(&f);
    PASS();
}

/* Catches: a long name in Cyrillic cut inside a character, so the state's error is not UTF-8 and breaks the JSON. */
TEST a_long_placeholder_name_is_cut_on_a_character(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    char body[1024] = "vless://" U "@0.0.0.0:1?security=none#a";
    for (int i = 0; i < 70; i++) {
        strcat(body, "\xd0\x96");
    }
    strcat(body, "\n");
    set_body(body);
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    int one = 1;
    ASSERT(run_until(&f, settled_after, &one, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, URL, 0, 0, &st), "%zu");
    ASSERT(strncmp(st.error, "the server answered: a\xd0\x96", 24) == 0);
    ASSERT(firc_utf8_valid(st.error));
    ASSERT(strlen(st.error) <= 21 + FIRC_TUN_SAID_MAX);
    fx_down(&f);
    server_stop();
    PASS();
}

/* Catches: a default header or the subscription's own one missing from the request, or a removed default still sent. */
TEST the_fetch_sends_the_defaults_and_the_own_headers(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    full_defaults(&f);
    ASSERT(load(&f, TUN_H("t0", "0", URL, "{ x-device-model: \"\", X-Extra: \"1\" }")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT_STR_EQ("firc/" FIRC_VERSION, sent("User-Agent"));
    ASSERT_STR_EQ("6e58d9776d738a31", sent("X-HWID"));
    ASSERT_STR_EQ("KeeneticOS", sent("X-Device-OS"));
    ASSERT_STR_EQ("5.01.C.6.0-1", sent("X-Ver-OS"));
    ASSERT_EQ(NULL, seen("X-Device-Model"));
    ASSERT_STR_EQ("1", sent("X-Extra"));
    fx_down(&f);
    server_stop();
    PASS();
}

/* Catches: two subscriptions of one URL and one uplink with other headers sharing a fetch, a cache file or a body. */
TEST one_url_with_other_headers_fetches_and_caches_apart(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    pthread_mutex_lock(&g_mu);
    snprintf(g_body_without_hwid, sizeof g_body_without_hwid, "%s", BODY_C);
    pthread_mutex_unlock(&g_mu);
    full_defaults(&f);
    ASSERT(load(&f, TUN("t0", "0", URL, "6h") TUN_H("t1", "1", URL, "{ X-HWID: \"\" }")));
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    size_t two = 2;
    ASSERT(run_until(&f, bodies_at_least, &two, 3000));
    idle(&f, 200);
    ASSERT_EQ(2, hits());
    char with[160], without[160];
    ASSERT(cache_path_with(&f, URL, "auto", DEFAULT_LINES, with, sizeof with));
    ASSERT(cache_path_with(&f, URL, "auto", NO_HWID_LINES, without, sizeof without));
    char buf[512];
    slurp(with, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    slurp(without, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_C, buf);
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f.subs, &n);
    firc_tun_nodes_t a, c;
    ASSERT_EQ(FIRC_OK, firc_tun_nodes_build(&f.cfg.t[0], 0, b, n, &a));
    ASSERT_EQ(FIRC_OK, firc_tun_nodes_build(&f.cfg.t[1], 0, b, n, &c));
    ASSERT_EQ_FMT((size_t)2, a.n, "%zu");
    ASSERT_EQ_FMT((size_t)1, c.n, "%zu");
    ASSERT_STR_EQ("C", c.v[0].name);
    firc_tun_nodes_free(&a);
    firc_tun_nodes_free(&c);
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1,
                  firc_tunsubs_state(f.subs, URL, 0, firc_tun_sub_sig(&f.cfg.t[1].src[0].sub), &st), "%zu");
    ASSERT_EQ_FMT((size_t)1, st.nodes, "%zu");
    fx_down(&f);
    server_stop();
    PASS();
}

/* Catches: the sweep keeping the file of headers no subscription sends any more, or taking the one it still uses. */
TEST the_sweep_drops_a_file_whose_headers_changed(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    full_defaults(&f);
    ASSERT(load(&f, TUN_H("t0", "0", URL, "{ X-HWID: \"\" }")));
    char old[160], kept[160];
    ASSERT(cache_path_with(&f, URL, "auto", DEFAULT_LINES, old, sizeof old));
    ASSERT(cache_path_with(&f, URL, "auto", NO_HWID_LINES, kept, sizeof kept));
    ASSERT(write_padded(old, strlen(BODY_AB)));
    ASSERT(write_padded(kept, strlen(BODY_AB)));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(-1, access(old, F_OK));
    ASSERT_EQ(0, access(kept, F_OK));
    fx_down(&f);
    PASS();
}

/* Catches: the key of a subscription without headers moved off today's file name, which would drop every cache at this upgrade. */
TEST a_subscription_without_headers_keeps_todays_cache_name(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    char path[160];
    snprintf(path, sizeof path, "%s/7128cf92565f9ede", f.cache);
    ASSERT_EQ(0, access(path, F_OK));
    fx_down(&f);
    server_stop();
    PASS();
}

/* Catches: a draft with edited headers showing an empty table instead of the nodes fetched with the saved ones. */
TEST a_draft_with_other_headers_shows_the_saved_body(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    full_defaults(&f);
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    firc_tunnels_t draft = {0};
    char doc[1024];
    snprintf(doc, sizeof doc, "tunnels:\n%s", TUN_H("t0", "0", URL, "{ X-HWID: \"\" }"));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&draft, doc, strlen(doc), NULL));
    firc_tun_body_t held[1];
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_held(f.subs, &f.cfg.t[0], &draft.t[0], held, 1), "%zu");
    ASSERT_MEM_EQ(BODY_AB, held[0].body, strlen(BODY_AB));
    firc_tun_nodes_t nodes;
    ASSERT_EQ(FIRC_OK, firc_tun_nodes_build(&draft.t[0], 0, held, 1, &nodes));
    ASSERT_EQ_FMT((size_t)2, nodes.n, "%zu");
    firc_tun_nodes_free(&nodes);
    firc_tunnels_free(&draft);
    fx_down(&f);
    server_stop();
    PASS();
}

/* Catches: a new default set (a firc or firmware upgrade) renaming the cache file or dropping the held body, or the next fetch still sending the old defaults. */
TEST a_new_default_set_keeps_the_key_and_the_cache(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    char path[160];
    ASSERT(cache_path(&f, URL, "auto", path, sizeof path));
    ASSERT_EQ(0, access(path, F_OK));
    firc_tunsubs_free(f.subs);
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    server_stop();
    want(&f, marks);
    full_defaults(&f);
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f.subs, &n);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b[0].body, strlen(BODY_AB));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(0, access(path, F_OK));
    int zero = 0;
    ASSERT(run_until(&f, settled_after, &zero, 3000));
    ASSERT_EQ(0, access(path, F_OK));
    ASSERT(server_start());
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    int two = 2;
    ASSERT(run_until(&f, hits_at_least, &two, 3000));
    ASSERT_STR_EQ("6e58d9776d738a31", sent("X-HWID"));
    ASSERT_STR_EQ("Ultra (KN-1810)", sent("X-Device-Model"));
    fx_down(&f);
    server_stop();
    PASS();
}

static bool settled_own(fx_t *f, void *arg)
{
    firc_tun_sub_state_t st;
    uint64_t sig = firc_tun_sub_sig(&f->cfg.t[0].src[0].sub);
    return hits() >= *(int *)arg && firc_tunsubs_state(f->subs, URL, 0, sig, &st) == 1 && !st.fetching &&
           st.last_try_ms > 0;
}

/* Catches: a header value (a token) written to the log or the journal by a failing fetch, an HTTP error or no answer at all. */
TEST a_header_value_never_reaches_the_log(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    char logp[96];
    snprintf(logp, sizeof logp, "%s/log", f.dir);
    int fd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT(fd >= 0);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    firc_log_set_fd(fd);
    pthread_mutex_lock(&g_mu);
    g_status = 500;
    pthread_mutex_unlock(&g_mu);
    ASSERT(load(&f, TUN_H("t0", "0", URL, "{ X-Token: \"tok-s3cr3t-hdr\" }")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    int one = 1;
    bool done = run_until(&f, settled_own, &one, 3000);
    server_stop();
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    bool done_io = run_until(&f, settled_own, &one, 20000);
    firc_tun_sub_state_t st;
    size_t have = firc_tunsubs_state(f.subs, URL, 0, firc_tun_sub_sig(&f.cfg.t[0].src[0].sub), &st);
    firc_log_set_fd(1);
    close(fd);
    ASSERT(done);
    ASSERT(done_io);
    ASSERT_EQ_FMT((size_t)1, have, "%zu");
    ASSERT(st.error[0] != 0);
    ASSERT_EQ(NULL, strstr(st.error, "tok-s3cr3t-hdr"));
    ASSERT_EQ(NULL, strstr(st.error, "s3cr3t"));
    char buf[8192];
    slurp(logp, buf, sizeof buf);
    ASSERT(strstr(buf, "fetch failed: HTTP 500") != NULL);
    ASSERT(strstr(buf, "fetch failed: Failed to connect") != NULL);
    ASSERT_EQ(NULL, strstr(buf, "tok-s3cr3t-hdr"));
    ASSERT_EQ(NULL, strstr(buf, "s3cr3t"));
    for (int level = FIRC_LOG_DEBUG; level <= FIRC_LOG_ERROR; level++) {
        ASSERT_EQ_FMT((size_t)0, journal_at((firc_log_level_t)level, "tok-s3cr3t-hdr"), "%zu");
    }
    fx_down(&f);
    PASS();
}

TEST a_failed_connect_names_its_reason(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_H("t0", "0", URL, "{}")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    int one = 1;
    bool done = run_until(&f, settled_own, &one, 3000);
    server_stop();
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    bool done_io = run_until(&f, settled_own, &one, 20000);
    firc_tun_sub_state_t st;
    size_t have = firc_tunsubs_state(f.subs, URL, 0, firc_tun_sub_sig(&f.cfg.t[0].src[0].sub), &st);
    ASSERT(done);
    ASSERT(done_io);
    ASSERT_EQ_FMT((size_t)1, have, "%zu");
    ASSERTm(st.error, strstr(st.error, "Failed to connect") != NULL);
    fx_down(&f);
    PASS();
}

#define VIA_URL "http://127.0.0.1:18140/redir?token=s3cr3t"
#define DROP_PORT 18142
#define DROP_URL "http://127.0.0.1:18142/sub?token=s3cr3t"
#define TUN_VIA(id, n, url, interval, via)                                                          \
    "  - id: " id "\n    device: tunvless" n "\n    sources:\n      - id: 0000000" n "\n"           \
    "        subscription: { name: P, url: \"" url "\", interval: " interval ", fetchVia: \"" via "\" }\n"

static void routes(fx_t *f, const char *target, uint32_t mark, bool up, const char *why)
{
    firc_tun_route_t r = {.mark = mark, .up = up};
    snprintf(r.target, sizeof r.target, "%s", target);
    snprintf(r.why, sizeof r.why, "%s", why);
    firc_tunsubs_set_routes(f->subs, &r, 1);
}

static bool state_of(fx_t *f, size_t ti, uint32_t mark, firc_tun_sub_state_t *st)
{
    const firc_tun_src_t *src = &f->cfg.t[ti].src[0];
    return firc_tunsubs_state(f->subs, src->sub.url, mark, firc_tun_sub_sig(&src->sub), st) == 1;
}

static bool t0_failed(fx_t *f, void *arg)
{
    firc_tun_sub_state_t st;
    return state_of(f, 0, *(uint32_t *)arg, &st) && !st.fetching && st.error[0] != '\0';
}

static bool t0_settled(fx_t *f, void *arg)
{
    firc_tun_sub_state_t st;
    return state_of(f, 0, *(uint32_t *)arg, &st) && !st.fetching && st.last_try_ms > 0;
}

static bool t0_ok(fx_t *f, void *arg)
{
    firc_tun_sub_state_t st;
    return state_of(f, 0, *(uint32_t *)arg, &st) && !st.fetching && st.error[0] == '\0';
}

static bool tunnel_fetched(fx_t *f, void *arg)
{
    firc_tun_sub_state_t st;
    return state_of(f, *(size_t *)arg, 0, &st) && !st.fetching && st.last_ok_ms > 0;
}

static const firc_tun_body_t *body_at(fx_t *f, size_t ti, size_t si, uint32_t mark)
{
    size_t n = 0;
    const firc_tun_body_t *b = firc_tunsubs_bodies(f->subs, &n);
    const firc_tun_src_t *src = &f->cfg.t[ti].src[si];
    for (size_t i = 0; i < n; i++) {
        if (b[i].mark == mark && b[i].hsig == firc_tun_sub_sig(&src->sub) && strcmp(b[i].url, src->sub.url) == 0) {
            return &b[i];
        }
    }
    return NULL;
}

static const firc_tun_body_t *body_of(fx_t *f, size_t ti, uint32_t mark)
{
    return body_at(f, ti, 0, mark);
}

static int marks_seen(uint32_t *v, int cap)
{
    pthread_mutex_lock(&g_mu);
    int n = g_n_marks < cap ? g_n_marks : cap;
    memcpy(v, g_marks, (size_t)n * sizeof *v);
    pthread_mutex_unlock(&g_mu);
    return n;
}

TEST a_via_source_fetches_with_the_route_mark(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9") "    uplink: iface:eth8\n"));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0x10000};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    uint32_t seen[8];
    ASSERT_EQ(1, marks_seen(seen, 8));
    ASSERT_EQ_FMT(0x40050000u, seen[0], "%x");
    const firc_tun_body_t *b = body_of(&f, 0, 0x10000);
    ASSERT(b != NULL);
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    char path[160];
    ASSERT(cache_path(&f, URL, "via:iface:eth9", path, sizeof path));
    char buf[512];
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_redirect_hop_carries_the_route_mark(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", VIA_URL, "6h", "t0")));
    routes(&f, "t0", 0x70000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    uint32_t seen[8];
    ASSERT_EQ(2, marks_seen(seen, 8));
    ASSERT_EQ_FMT(0x40070000u, seen[0], "%x");
    ASSERT_EQ_FMT(0x40070000u, seen[1], "%x");
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_route_not_up_fails_without_fetching_and_says_why(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    firc_event_reset_for_test();
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    firc_tun_sub_state_t ok;
    ASSERT(state_of(&f, 0, 0, &ok));
    routes(&f, "iface:eth9", 0x50000, false, "interface eth9 is down");
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 3000));
    idle(&f, 100);
    ASSERT_EQ(1, hits());
    uint32_t seen[8];
    ASSERT_EQ(1, marks_seen(seen, 8));
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_STR_EQ("interface eth9 is down", st.error);
    ASSERT_EQ(ok.last_ok_ms, st.last_ok_ms);
    ASSERT_EQ_FMT((size_t)2, st.nodes, "%zu");
    const firc_tun_body_t *b = body_of(&f, 0, 0);
    ASSERT(b != NULL);
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    ASSERT_EQ_FMT((size_t)1, journal_at(FIRC_LOG_WARN, ": fetch failed: interface eth9 is down"), "%zu");
    ASSERT_EQ(1, f.changed);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_route_without_a_mark_never_fetches(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0, true, "the route through iface:eth9 could not be set up (out of memory)");
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 3000));
    idle(&f, 100);
    ASSERT_EQ(0, hits());
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_STR_EQ("the route through iface:eth9 could not be set up (out of memory)", st.error);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_target_with_no_route_yet_never_fetches(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "t0")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 3000));
    ASSERT_EQ(0, hits());
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_STR_EQ("the route through t0 is not set up", st.error);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_refused_route_mark_is_named_as_the_route_mark(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    g_sockopt_fail = 1;
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 3000));
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_STR_EQ("the route mark could not be set", st.error);
    ASSERT_EQ(0, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

TEST via_and_plain_on_one_url_fetch_and_cache_apart(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h") TUN_VIA("t1", "1", URL, "6h", "t0")));
    routes(&f, "t0", 0x50000, true, "");
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    size_t two = 2;
    ASSERT(run_until(&f, bodies_at_least, &two, 3000));
    idle(&f, 200);
    ASSERT_EQ(2, hits());
    uint32_t seen[8];
    ASSERT_EQ(1, marks_seen(seen, 8));
    ASSERT_EQ_FMT(0x40050000u, seen[0], "%x");
    char plain[160], via[160];
    ASSERT(cache_path(&f, URL, "auto", plain, sizeof plain));
    ASSERT(cache_path(&f, URL, "via:t0", via, sizeof via));
    ASSERT_EQ(0, access(plain, F_OK));
    ASSERT_EQ(0, access(via, F_OK));
    ASSERT(body_of(&f, 0, 0) != NULL);
    ASSERT(body_of(&f, 1, 0) != NULL);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_start_before_the_route_is_up_logs_no_failure_and_fetches_once_up(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    firc_event_reset_for_test();
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "0s", "t0")));
    routes(&f, "t0", 0x50000, false, "tunnel t0 is not up");
    const uint32_t marks[] = {0};
    want(&f, marks);
    idle(&f, 300);
    ASSERT_EQ(0, hits());
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_FALSE(st.fetching);
    ASSERT_STR_EQ("tunnel t0 is not up", st.error);
    ASSERT_EQ_FMT((size_t)0, journal_at(FIRC_LOG_WARN, "fetch failed"), "%zu");
    ASSERT_EQ_FMT((size_t)0, journal_at(FIRC_LOG_DEBUG, "fetch failed"), "%zu");
    routes(&f, "t0", 0x50000, true, "");
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT_EQ(1, hits());
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_STR_EQ("", st.error);
    ASSERT_EQ_FMT((size_t)0, journal_at(FIRC_LOG_WARN, "fetch failed"), "%zu");
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_route_up_requeues_only_the_pairs_it_held_back(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    firc_event_reset_for_test();
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "t0")));
    routes(&f, "t0", 0x50000, true, "");
    const uint32_t one_mark[] = {0};
    want(&f, one_mark);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT_EQ(1, hits());
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "t0") TUN_VIA("t1", "1", SLOW_URL, "6h", "t0")
                    TUN_VIA("t2", "2", SLOW_URL, "6h", "iface:eth7")));
    firc_tun_route_t down[2] = {{.target = "t0", .mark = 0x50000, .up = false, .why = "tunnel t0 is not up"},
                                {.target = "iface:eth7", .mark = 0x60000, .up = false, .why = "interface eth7 is down"}};
    firc_tunsubs_set_routes(f.subs, down, 2);
    const uint32_t marks[] = {0, 0, 0};
    want(&f, marks);
    idle(&f, 200);
    ASSERT_EQ(1, hits());
    firc_tunsubs_set_routes(f.subs, down, 2);
    firc_tun_route_t up[2] = {{.target = "t0", .mark = 0x50000, .up = true},
                              {.target = "iface:eth7", .mark = 0x60000, .up = false, .why = "interface eth7 is down"}};
    firc_tunsubs_set_routes(f.subs, up, 2);
    size_t slow = 1;
    ASSERT(run_until(&f, tunnel_fetched, &slow, 3000));
    firc_tunsubs_set_routes(f.subs, up, 2);
    idle(&f, 300);
    ASSERT_EQ(2, hits());
    uint32_t seen[8];
    ASSERT_EQ(2, marks_seen(seen, 8));
    ASSERT_EQ_FMT(0x40050000u, seen[1], "%x");
    ASSERT_EQ_FMT((size_t)0, journal_at(FIRC_LOG_WARN, "fetch failed"), "%zu");
    fx_down(&f);
    server_stop();
    PASS();
}

static bool posted_within(fx_t *f, size_t n, int ms)
{
    int64_t deadline = mono_ms() + ms;
    for (;;) {
        size_t posted = 0, pending = 0;
        firc_tunsubs_results_for_test(f->subs, &posted, &pending);
        if (posted >= n) {
            return true;
        }
        if (mono_ms() >= deadline) {
            return false;
        }
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
    }
}

static bool results_taken(fx_t *f, void *arg)
{
    (void)arg;
    size_t posted = 0, pending = 0;
    firc_tunsubs_results_for_test(f->subs, &posted, &pending);
    return pending == 0;
}

TEST a_route_up_while_its_refusal_is_on_the_way_fetches_again(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "t0")));
    routes(&f, "t0", 0x50000, false, "tunnel t0 is not up");
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    ASSERT(posted_within(&f, 1, 3000));
    routes(&f, "t0", 0x50000, true, "");
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT_EQ(1, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

typedef struct {
    int fd;
    int delay_ms;
    int accepted;
    pthread_t thread;
} drop_srv_t;

static void *drop_thread(void *ud)
{
    drop_srv_t *d = ud;
    int64_t deadline = mono_ms() + 10000;
    while (mono_ms() < deadline) {
        struct pollfd p = {d->fd, POLLIN, 0};
        if (poll(&p, 1, 50) <= 0) {
            continue;
        }
        int c = accept(d->fd, NULL, NULL);
        if (c < 0) {
            break;
        }
        pthread_mutex_lock(&g_mu);
        d->accepted++;
        int delay = d->delay_ms;
        pthread_mutex_unlock(&g_mu);
        struct timespec ts = {delay / 1000, (long)(delay % 1000) * 1000000L};
        nanosleep(&ts, NULL);
        close(c);
    }
    return NULL;
}

static bool drop_start(drop_srv_t *d, int delay_ms)
{
    memset(d, 0, sizeof *d);
    d->delay_ms = delay_ms;
    d->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(d->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(DROP_PORT)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (d->fd < 0 || bind(d->fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(d->fd, 4) != 0) {
        return false;
    }
    return pthread_create(&d->thread, NULL, drop_thread, d) == 0;
}

static void drop_stop(drop_srv_t *d)
{
    shutdown(d->fd, SHUT_RDWR);
    pthread_join(d->thread, NULL);
    close(d->fd);
}

static int drop_accepted(drop_srv_t *d)
{
    pthread_mutex_lock(&g_mu);
    int n = d->accepted;
    pthread_mutex_unlock(&g_mu);
    return n;
}

static bool accepted_at_least(fx_t *f, void *arg)
{
    (void)f;
    drop_srv_t *d = arg;
    return drop_accepted(d) >= 2;
}

static bool accepted_once(fx_t *f, void *arg)
{
    (void)f;
    return drop_accepted(arg) >= 1;
}

TEST a_route_lost_mid_fetch_names_the_route(void)
{
    static fx_t f;
    static drop_srv_t d;
    ASSERT(drop_start(&d, 400));
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", DROP_URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    (void)run_until(&f, accepted_once, &d, 3000);
    int first = drop_accepted(&d);
    routes(&f, "iface:eth9", 0x50000, false, "interface eth9 is down");
    uint32_t mark = 0;
    bool failed = run_until(&f, t0_failed, &mark, 3000);
    firc_tun_sub_state_t st;
    bool have = state_of(&f, 0, 0, &st);
    routes(&f, "iface:eth9", 0x50000, true, "");
    bool again = run_until(&f, accepted_at_least, &d, 3000);
    drop_stop(&d);
    ASSERT_EQ(1, first);
    ASSERT(failed);
    ASSERT(have);
    ASSERT_STR_EQ("interface eth9 is down", st.error);
    ASSERT(again);
    fx_down(&f);
    PASS();
}

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#define HOST_URL "http://sub.test:18140/sub?token=s3cr3t"
#define LOCAL_URL "http://localhost:18140/sub?token=s3cr3t"

typedef struct {
    pthread_mutex_t mu;
    int calls;
    char hosts[4][64];
    char target[22];
    uint32_t mark;
    bool had_cancel;
    bool saw_raised;
    int hold_ms;
    bool wait_cancel;
    bool wait_gate;
    _Atomic int gate;
    _Atomic int entered;
} rslv_t;

static rslv_t g_rslv = {.mu = PTHREAD_MUTEX_INITIALIZER};

static void rslv_reset(void)
{
    pthread_mutex_lock(&g_rslv.mu);
    g_rslv.calls = 0;
    memset(g_rslv.hosts, 0, sizeof g_rslv.hosts);
    g_rslv.target[0] = 0;
    g_rslv.mark = 0;
    g_rslv.had_cancel = false;
    g_rslv.saw_raised = false;
    g_rslv.hold_ms = 0;
    g_rslv.wait_cancel = false;
    g_rslv.wait_gate = false;
    pthread_mutex_unlock(&g_rslv.mu);
    atomic_store(&g_rslv.gate, 0);
    atomic_store(&g_rslv.entered, 0);
}

static bool fake_resolve(void *ud, const char *target, uint32_t mark, firc_cancel_t *cancel, const char *host,
                         char *addrs, size_t cap)
{
    rslv_t *r = ud;
    pthread_mutex_lock(&r->mu);
    if (r->calls < 4) {
        snprintf(r->hosts[r->calls], sizeof r->hosts[0], "%s", host);
    }
    r->calls++;
    snprintf(r->target, sizeof r->target, "%s", target);
    r->mark = mark;
    r->had_cancel = cancel != NULL;
    int hold = r->hold_ms;
    bool wait_cancel = r->wait_cancel;
    bool wait_gate = r->wait_gate;
    pthread_mutex_unlock(&r->mu);
    atomic_store(&r->entered, 1);
    for (int waited = 0;
         ((wait_cancel || (wait_gate && !atomic_load(&r->gate))) && waited < 5000) || waited < hold; waited += 10) {
        if (wait_cancel && firc_cancel_raised(cancel)) {
            pthread_mutex_lock(&r->mu);
            r->saw_raised = true;
            pthread_mutex_unlock(&r->mu);
            return false;
        }
        struct timespec ts = {0, 10 * 1000000L};
        nanosleep(&ts, NULL);
    }
    if (strcmp(host, "sub.test") != 0 && strcmp(host, "hop.test") != 0) {
        return false;
    }
    snprintf(addrs, cap, "127.0.0.1");
    return true;
}

static int rslv_calls(void)
{
    pthread_mutex_lock(&g_rslv.mu);
    int n = g_rslv.calls;
    pthread_mutex_unlock(&g_rslv.mu);
    return n;
}

static bool via_failed(fx_t *f, size_t want_calls, const char *url, const char *why, bool resolver)
{
    if (!server_start() || !fx_up(f)) {
        return false;
    }
    rslv_reset();
    char doc[512];
    snprintf(doc, sizeof doc, TUN_VIA("t0", "0", "%s", "6h", "iface:eth9"), url);
    if (!load(f, doc)) {
        return false;
    }
    routes(f, "iface:eth9", 0x50000, true, "");
    if (resolver) {
        firc_tunsubs_set_resolver(f->subs, fake_resolve, &g_rslv);
    }
    const uint32_t marks[] = {0};
    want(f, marks);
    uint32_t mark = 0;
    bool failed = run_until(f, t0_failed, &mark, 3000);
    firc_tun_sub_state_t st;
    bool have = state_of(f, 0, 0, &st);
    int calls = rslv_calls();
    int served = hits();
    fx_down(f);
    server_stop();
    if (!failed || !have || (size_t)calls != want_calls || served != 0) {
        fprintf(stderr, "failed %d have %d calls %d served %d\n", failed, have, calls, served);
        return false;
    }
    if (strcmp(st.error, why) != 0) {
        fprintf(stderr, "error: %s\n", st.error);
        return false;
    }
    return true;
}

TEST a_via_source_resolves_its_host_through_the_route(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    rslv_reset();
    ASSERT(load(&f, TUN_VIA("t0", "0", HOST_URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    firc_tunsubs_set_resolver(f.subs, fake_resolve, &g_rslv);
    const uint32_t marks[] = {0};
    want(&f, marks);
    bool changed = run_until(&f, changed_once, NULL, 3000);
    uint32_t seen[8];
    int n_seen = marks_seen(seen, 8);
    const firc_tun_body_t *b = body_of(&f, 0, 0);
    bool body = b != NULL && b->len == strlen(BODY_AB) && memcmp(b->body, BODY_AB, b->len) == 0;
    int served = hits();
    fx_down(&f);
    server_stop();
    ASSERT(changed);
    ASSERT(body);
    ASSERT_EQ(1, served);
    ASSERT_EQ(1, g_rslv.calls);
    ASSERT_STR_EQ("sub.test", g_rslv.hosts[0]);
    ASSERT_STR_EQ("iface:eth9", g_rslv.target);
    ASSERT_EQ_FMT(0x40050000u, g_rslv.mark, "%x");
    ASSERT(g_rslv.had_cancel);
    ASSERT_EQ(1, n_seen);
    ASSERT_EQ_FMT(0x40050000u, seen[0], "%x");
    PASS();
}

TEST a_via_host_the_route_cannot_resolve_is_never_fetched_and_says_so(void)
{
    static fx_t f;
    ASSERT(via_failed(&f, 1, LOCAL_URL, "the route's DNS did not resolve localhost", true));
    PASS();
}

TEST a_via_source_without_a_resolver_never_falls_back_to_the_system(void)
{
    static fx_t f;
    ASSERT(via_failed(&f, 0, LOCAL_URL, "the route's DNS did not resolve localhost", false));
    PASS();
}

TEST a_via_redirect_hop_is_resolved_through_the_route(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    rslv_reset();
    ASSERT(load(&f, TUN_VIA("t0", "0", "http://sub.test:18140/redir_host?token=s3cr3t", "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    firc_tunsubs_set_resolver(f.subs, fake_resolve, &g_rslv);
    const uint32_t marks[] = {0};
    want(&f, marks);
    bool changed = run_until(&f, changed_once, NULL, 3000);
    fx_down(&f);
    server_stop();
    ASSERT(changed);
    ASSERT_EQ(2, g_rslv.calls);
    ASSERT_STR_EQ("sub.test", g_rslv.hosts[0]);
    ASSERT_STR_EQ("hop.test", g_rslv.hosts[1]);
    PASS();
}

TEST a_via_address_literal_asks_no_resolver(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    rslv_reset();
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    firc_tunsubs_set_resolver(f.subs, fake_resolve, &g_rslv);
    const uint32_t marks[] = {0};
    want(&f, marks);
    bool changed = run_until(&f, changed_once, NULL, 3000);
    fx_down(&f);
    server_stop();
    ASSERT(changed);
    ASSERT_EQ(0, g_rslv.calls);
    PASS();
}

TEST a_plain_source_never_asks_the_route_resolver(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    rslv_reset();
    ASSERT(load(&f, TUN("t0", "0", LOCAL_URL, "6h")));
    firc_tunsubs_set_resolver(f.subs, fake_resolve, &g_rslv);
    const uint32_t marks[] = {0};
    want(&f, marks);
    bool changed = run_until(&f, changed_once, NULL, 3000);
    int served = hits();
    fx_down(&f);
    server_stop();
    ASSERT(changed);
    ASSERT_EQ(1, served);
    ASSERT_EQ(0, g_rslv.calls);
    PASS();
}

static bool resolve_entered(fx_t *f, void *arg)
{
    (void)f;
    (void)arg;
    return atomic_load(&g_rslv.entered) != 0;
}

TEST freeing_the_subs_ends_a_resolve_wait(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    rslv_reset();
    g_rslv.wait_cancel = true;
    ASSERT(load(&f, TUN_VIA("t0", "0", HOST_URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    firc_tunsubs_set_resolver(f.subs, fake_resolve, &g_rslv);
    const uint32_t marks[] = {0};
    want(&f, marks);
    bool entered = run_until(&f, resolve_entered, NULL, 3000);
    int64_t t0 = now_ms();
    firc_tunsubs_free(f.subs);
    f.subs = NULL;
    int64_t took = now_ms() - t0;
    int served = hits();
    fx_down(&f);
    server_stop();
    ASSERT(entered);
    ASSERT(g_rslv.saw_raised);
    ASSERT_LT(took, 1000);
    ASSERT_EQ(0, served);
    PASS();
}

TEST a_route_lost_during_the_resolve_names_the_route(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    rslv_reset();
    g_rslv.wait_gate = true;
    ASSERT(load(&f, TUN_VIA("t0", "0", LOCAL_URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    firc_tunsubs_set_resolver(f.subs, fake_resolve, &g_rslv);
    const uint32_t marks[] = {0};
    want(&f, marks);
    bool entered = run_until(&f, resolve_entered, NULL, 3000);
    routes(&f, "iface:eth9", 0x50000, false, "interface eth9 is down");
    atomic_store(&g_rslv.gate, 1);
    uint32_t mark = 0;
    bool failed = run_until(&f, t0_failed, &mark, 3000);
    firc_tun_sub_state_t st;
    bool have = state_of(&f, 0, 0, &st);
    int served = hits();
    fx_down(&f);
    server_stop();
    ASSERT(entered);
    ASSERT(failed);
    ASSERT(have);
    ASSERT_STR_EQ("interface eth9 is down", st.error);
    ASSERT_EQ(0, served);
    PASS();
}

static int g_done_calls;
static int g_done_busy;

static void on_done(void *ud)
{
    fx_t *f = ud;
    g_done_calls++;
    g_done_busy += firc_tunsubs_route_busy(f->subs, 0x50000) ? 1 : 0;
}

static bool busy_seen(fx_t *f, void *arg)
{
    (void)arg;
    return firc_tunsubs_route_busy(f->subs, 0x50000);
}

TEST route_busy_is_true_only_while_the_job_runs(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    g_delay_ms = 400;
    g_done_calls = 0;
    g_done_busy = 0;
    firc_tunsubs_on_done(f.subs, on_done, &f);
    ASSERT_FALSE(firc_tunsubs_route_busy(NULL, 0x50000));
    ASSERT(load(&f, TUN_VIA("t0", "0", SLOW_URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    ASSERT_FALSE(firc_tunsubs_route_busy(f.subs, 0x50000));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, busy_seen, NULL, 3000));
    ASSERT_FALSE(firc_tunsubs_route_busy(f.subs, 0x60000));
    ASSERT_FALSE(firc_tunsubs_route_busy(f.subs, 0));
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT_FALSE(firc_tunsubs_route_busy(f.subs, 0x50000));
    ASSERT_EQ(1, g_done_calls);
    ASSERT_EQ(0, g_done_busy);
    routes(&f, "iface:eth9", 0x50000, false, "interface eth9 is down");
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 3000));
    ASSERT_EQ(2, g_done_calls);
    firc_tunsubs_set_routes(NULL, NULL, 0);
    firc_tunsubs_on_done(NULL, on_done, &f);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST the_sweep_keeps_a_via_pairs_cache(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9") "    uplink: iface:eth8\n"));
    char via[160], uplink[160];
    ASSERT(cache_path(&f, URL, "via:iface:eth9", via, sizeof via));
    ASSERT(cache_path(&f, URL, "iface:eth8", uplink, sizeof uplink));
    ASSERT(write_padded(via, strlen(BODY_AB)));
    ASSERT(write_padded(uplink, strlen(BODY_AB)));
    firc_tunsubs_sweep(f.subs, &f.cfg);
    ASSERT_EQ(0, access(via, F_OK));
    ASSERT_EQ(-1, access(uplink, F_OK));
    fx_down(&f);
    PASS();
}

TEST a_draft_with_another_route_shows_the_saved_body(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    firc_tunnels_t draft = {0};
    char doc[1024];
    snprintf(doc, sizeof doc, "tunnels:\n%s", TUN_VIA("t0", "0", URL, "6h", "iface:eth7"));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&draft, doc, strlen(doc), NULL));
    firc_tun_body_t held[1];
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_held(f.subs, &f.cfg.t[0], &draft.t[0], held, 1), "%zu");
    ASSERT_MEM_EQ(BODY_AB, held[0].body, strlen(BODY_AB));
    ASSERT_EQ(firc_tun_sub_sig(&draft.t[0].src[0].sub), held[0].hsig);
    firc_tunnels_free(&draft);
    fx_down(&f);
    server_stop();
    PASS();
}

struct holds {
    size_t ti;
    const char *body;
};

static bool tunnel_holds(fx_t *f, void *arg)
{
    const struct holds *h = arg;
    const firc_tun_body_t *b = body_of(f, h->ti, 0);
    return b != NULL && b->len == strlen(h->body) && memcmp(b->body, h->body, b->len) == 0;
}

static bool source_holds(fx_t *f, void *arg)
{
    const size_t *at = arg;
    return body_at(f, at[0], at[1], 0) != NULL;
}

TEST editing_fetch_via_keeps_the_nodes_until_the_new_route_answers(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    set_body(BODY_C);
    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    struct holds t0c = {0, BODY_C};
    ASSERT(run_until(&f, tunnel_holds, &t0c, 10000));
    set_body(BODY_AB);
    ASSERT(load(&f, TUN("t0", "0", URL, "0s") TUN_VIA("t1", "1", URL, "0s", "iface:eth9")));
    want(&f, marks);
    struct holds t1ab = {1, BODY_AB};
    ASSERT(run_until(&f, tunnel_holds, &t1ab, 10000));
    ASSERT_EQ(2, hits());
    const firc_tun_body_t *first = body_of(&f, 1, 0);
    ASSERT(first != NULL);
    ASSERT_MEM_EQ(BODY_AB, first->body, strlen(BODY_AB));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s") TUN_VIA("t1", "1", URL, "0s", "iface:eth7")));
    firc_tun_route_t v[2] = {{.target = "iface:eth9", .mark = 0x50000, .up = true},
                             {.target = "iface:eth7", .mark = 0x60000, .up = false, .why = "interface eth7 is down"}};
    firc_tunsubs_set_routes(f.subs, v, 2);
    want(&f, marks);
    firc_tunsubs_sweep(f.subs, &f.cfg);
    idle(&f, 200);
    ASSERT_EQ(2, hits());
    const firc_tun_body_t *b = body_of(&f, 1, 0);
    ASSERT(b != NULL);
    ASSERT_EQ_FMT(strlen(BODY_AB), b->len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    char old[160], next[160];
    ASSERT(cache_path(&f, URL, "via:iface:eth9", old, sizeof old));
    ASSERT(cache_path(&f, URL, "via:iface:eth7", next, sizeof next));
    ASSERT_EQ(-1, access(old, F_OK));
    set_body(BODY_C);
    v[1].up = true;
    firc_tunsubs_set_routes(f.subs, v, 2);
    struct holds t1c = {1, BODY_C};
    ASSERT(run_until(&f, tunnel_holds, &t1c, 3000));
    b = body_of(&f, 1, 0);
    ASSERT(b != NULL);
    ASSERT_MEM_EQ(BODY_C, b->body, strlen(BODY_C));
    char buf[512];
    slurp(next, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_C, buf);
    ASSERT(load(&f, TUN("t0", "0", URL, "0s") TUN_VIA("t1", "1", URL, "0s", "iface:eth7") "    enable: false\n"));
    want(&f, marks);
    ASSERT(load(&f, TUN("t0", "0", URL, "0s") TUN_VIA("t1", "1", URL, "0s", "iface:eth7")));
    want(&f, marks);
    idle(&f, 300);
    ASSERT_EQ(3, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_seeded_body_is_fetched_again_until_its_own_route_answers(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "0s")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    pthread_mutex_lock(&g_mu);
    g_status = 503;
    pthread_mutex_unlock(&g_mu);
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "0s", "iface:eth9")));
    want(&f, marks);
    firc_tun_sub_state_t st;
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 3000));
    ASSERT_EQ(2, hits());
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_STR_EQ("HTTP 503", st.error);
    ASSERT(body_of(&f, 0, 0) != NULL);
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "0s", "iface:eth9") "    enable: false\n"));
    want(&f, marks);
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "0s", "iface:eth9")));
    want(&f, marks);
    int three = 3;
    ASSERT(run_until(&f, hits_at_least, &three, 3000));
    fx_down(&f);
    server_stop();
    PASS();
}

static void set_status(int status)
{
    pthread_mutex_lock(&g_mu);
    g_status = status;
    pthread_mutex_unlock(&g_mu);
}

TEST router_fetch_ignores_the_uplink_mark_but_preserves_the_owner_and_retries(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    uint32_t marks[] = {0x10000};
    ASSERT(load(&f, TUN("t0", "0", URL, "6h") "    uplink: iface:eth8\n"));
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    uint32_t seen[8];
    ASSERT_EQ(1, marks_seen(seen, 8));
    ASSERT_EQ_FMT(marks[0], seen[0], "%x");
    set_status(503);
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "wan") "    uplink: iface:eth8\n"));
    want(&f, marks);
    ASSERT(run_until(&f, t0_failed, marks, 3000));
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, marks[0], &st));
    ASSERT(strstr(st.error, "503") != NULL);
    ASSERT(body_of(&f, 0, marks[0]) != NULL);
    ASSERT_EQ(2, hits());
    set_status(200);
    set_body(BODY_C);
    firc_tunsubs_advance_for_test(f.subs, 61000);
    firc_tunsubs_due(f.subs);
    ASSERT(run_until(&f, t0_ok, marks, 3000));
    ASSERT_EQ(3, hits());
    const firc_tun_body_t *b = body_of(&f, 0, marks[0]);
    ASSERT(b != NULL && b->len == strlen(BODY_C));
    ASSERT_MEM_EQ(BODY_C, b->body, strlen(BODY_C));
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(f.subs, "t0"));
    ASSERT(run_until(&f, t0_ok, marks, 3000));
    ASSERT_EQ(4, hits());
    ASSERT_EQ(1, marks_seen(seen, 8));
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_seeded_body_retries_on_the_short_tick(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    set_status(503);
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    want(&f, marks);
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 3000));
    idle(&f, 100);
    ASSERT_EQ(2, hits());
    firc_tunsubs_advance_for_test(f.subs, 59000);
    firc_tunsubs_due(f.subs);
    idle(&f, 100);
    ASSERT_EQ(2, hits());
    set_status(200);
    firc_tunsubs_advance_for_test(f.subs, 2000);
    firc_tunsubs_due(f.subs);
    ASSERT(run_until(&f, t0_ok, &mark, 3000));
    ASSERT_EQ(3, hits());
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_STR_EQ("", st.error);
    firc_tunsubs_advance_for_test(f.subs, 61000);
    firc_tunsubs_due(f.subs);
    idle(&f, 200);
    ASSERT_EQ(3, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_seeded_body_survives_a_restart_before_its_route_answers(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    set_userinfo("upload=100; download=2000; total=107374182400; expire=1767225600");
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    want(&f, marks);
    firc_tunsubs_sweep(f.subs, &f.cfg);
    char plain[160], via[160];
    ASSERT(cache_path(&f, URL, "auto", plain, sizeof plain));
    ASSERT(cache_path(&f, URL, "via:iface:eth9", via, sizeof via));
    ASSERT_EQ(-1, access(plain, F_OK));
    char buf[512];
    slurp(via, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    firc_tunsubs_free(f.subs);
    f.subs = firc_tunsubs_new(f.loop, f.cache, on_changed, &f);
    ASSERT(f.subs != NULL);
    want(&f, marks);
    idle(&f, 100);
    const firc_tun_body_t *b = body_of(&f, 0, 0);
    ASSERT(b != NULL);
    ASSERT_EQ_FMT(strlen(BODY_AB), b->len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT(st.info.have);
    ASSERT_EQ_FMT((uint64_t)2000, st.info.download, "%" PRIu64);
    ASSERT_EQ_FMT((int64_t)1767225600, st.info.expire, "%" PRId64);
    ASSERT_EQ(1, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

#define TWO_SRC(id, n, a, b) "  - id: " id "\n    device: tunvless" n "\n    sources:\n" a b
#define SRC(sid, url, extra)                                                                         \
    "      - id: " sid "\n        subscription: { name: N" sid ", url: \"" url "\", interval: 6h" extra " }\n"

TEST a_seed_never_comes_from_another_url_of_the_tunnel(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    set_body(BODY_C);
    ASSERT(load(&f, TWO_SRC("t0", "0", SRC("0000000a", SLOW_URL, ""), "")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    size_t first[] = {0, 0};
    ASSERT(run_until(&f, source_holds, first, 3000));
    set_body(BODY_AB);
    ASSERT(load(&f, TWO_SRC("t0", "0", SRC("0000000a", SLOW_URL, ""), SRC("0000000b", URL, ""))));
    want(&f, marks);
    size_t second[] = {0, 1};
    ASSERT(run_until(&f, source_holds, second, 3000));
    ASSERT(load(&f, TWO_SRC("t0", "0", SRC("0000000a", SLOW_URL, ""),
                            SRC("0000000b", URL, ", fetchVia: \"iface:eth9\""))));
    want(&f, marks);
    const firc_tun_body_t *b = body_at(&f, 0, 1, 0);
    ASSERT(b != NULL);
    ASSERT_EQ_FMT(strlen(BODY_AB), b->len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    ASSERT_EQ(2, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_seed_never_comes_from_other_headers_of_the_tunnel(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    set_body(BODY_C);
    ASSERT(load(&f, TWO_SRC("t0", "0", SRC("0000000a", URL, ", headers: { X-Extra: \"1\" }"), "")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    size_t first[] = {0, 0};
    ASSERT(run_until(&f, source_holds, first, 3000));
    set_body(BODY_AB);
    ASSERT(load(&f, TWO_SRC("t0", "0", SRC("0000000a", URL, ", headers: { X-Extra: \"1\" }"),
                            SRC("0000000b", URL, ""))));
    want(&f, marks);
    size_t second[] = {0, 1};
    ASSERT(run_until(&f, source_holds, second, 3000));
    ASSERT(load(&f, TWO_SRC("t0", "0", SRC("0000000a", URL, ", headers: { X-Extra: \"1\" }"),
                            SRC("0000000b", URL, ", fetchVia: \"iface:eth9\""))));
    want(&f, marks);
    const firc_tun_body_t *b = body_at(&f, 0, 1, 0);
    ASSERT(b != NULL);
    ASSERT_EQ_FMT(strlen(BODY_AB), b->len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    ASSERT_EQ(2, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_seed_whose_cache_write_failed_is_written_by_the_next_fetch(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    char via[160];
    ASSERT(cache_path(&f, URL, "via:iface:eth9", via, sizeof via));
    ASSERT_EQ(0, mkdir(via, 0700));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    want(&f, marks);
    ASSERT(body_of(&f, 0, 0) != NULL);
    ASSERT_EQ(0, rmdir(via));
    routes(&f, "iface:eth9", 0x50000, true, "");
    int two = 2;
    ASSERT(run_until(&f, hits_at_least, &two, 3000));
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_settled, &mark, 3000));
    char buf[512];
    slurp(via, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_seeded_body_its_route_answers_unchanged_is_not_rewritten(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    want(&f, marks);
    char via[160];
    ASSERT(cache_path(&f, URL, "via:iface:eth9", via, sizeof via));
    struct stat a;
    ASSERT_EQ(0, stat(via, &a));
    routes(&f, "iface:eth9", 0x50000, true, "");
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_settled, &mark, 3000));
    ASSERT_EQ(2, hits());
    struct stat b;
    ASSERT_EQ(0, stat(via, &b));
    ASSERT_EQ(a.st_ino, b.st_ino);
    fx_down(&f);
    server_stop();
    PASS();
}

TEST another_tunnels_pair_is_never_the_seed(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h") TUN_VIA("t1", "1", URL, "6h", "iface:eth9")));
    want(&f, marks);
    ASSERT(body_of(&f, 0, 0) != NULL);
    ASSERT(body_of(&f, 1, 0) == NULL);
    char via[160];
    ASSERT(cache_path(&f, URL, "via:iface:eth9", via, sizeof via));
    ASSERT_EQ(-1, access(via, F_OK));
    fx_down(&f);
    server_stop();
    PASS();
}

TEST the_seed_is_the_pair_the_tunnel_held_when_another_takes_it(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    firc_tun_route_t v[2] = {{.target = "iface:eth8", .mark = 0x50000, .up = true},
                             {.target = "iface:eth9", .mark = 0x60000, .up = true}};
    firc_tunsubs_set_routes(f.subs, v, 2);
    set_body(BODY_C);
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth8")));
    const uint32_t marks[] = {0, 0};
    want(&f, marks);
    size_t zero[] = {0, 0};
    ASSERT(run_until(&f, source_holds, zero, 3000));
    set_body(BODY_AB);
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth8") TUN_VIA("t1", "1", URL, "6h", "iface:eth9")));
    want(&f, marks);
    size_t second[] = {1, 0};
    ASSERT(run_until(&f, source_holds, second, 3000));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9") TUN_VIA("t1", "1", URL, "6h", "iface:eth7")));
    want(&f, marks);
    const firc_tun_body_t *b = body_of(&f, 1, 0);
    ASSERT(b != NULL);
    ASSERT_EQ_FMT(strlen(BODY_AB), b->len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    fx_down(&f);
    server_stop();
    PASS();
}

#define CLOSED_URL "http://127.0.0.1:18143/sub?token=s3cr3t"

TEST a_via_fetch_failing_on_an_up_route_says_the_server_reason(void)
{
    static fx_t f;
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", CLOSED_URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 20000));
    idle(&f, 300);
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERTm(st.error, strstr(st.error, "Failed to connect") != NULL);
    uint32_t seen[8];
    ASSERT_EQ(1, marks_seen(seen, 8));
    ASSERT_EQ_FMT(0x40050000u, seen[0], "%x");
    fx_down(&f);
    PASS();
}

TEST clearing_fetch_via_keeps_the_nodes_until_the_uplink_answers(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "iface:eth9")));
    routes(&f, "iface:eth9", 0x50000, true, "");
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    set_status(503);
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    want(&f, marks);
    int two = 2;
    ASSERT(run_until(&f, hits_at_least, &two, 3000));
    uint32_t mark = 0;
    ASSERT(run_until(&f, t0_failed, &mark, 3000));
    firc_tun_sub_state_t st;
    ASSERT(state_of(&f, 0, 0, &st));
    ASSERT_STR_EQ("HTTP 503", st.error);
    const firc_tun_body_t *b = body_of(&f, 0, 0);
    ASSERT(b != NULL);
    ASSERT_EQ_FMT(strlen(BODY_AB), b->len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    fx_down(&f);
    server_stop();
    PASS();
}

TEST editing_fetch_via_on_a_disabled_tunnel_keeps_the_body(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    ASSERT(load(&f, TUN("t0", "0", URL, "6h") "    enable: false\n"));
    want(&f, marks);
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "t0") "    enable: false\n"));
    want(&f, marks);
    firc_tunsubs_sweep(f.subs, &f.cfg);
    firc_tun_body_t held[1];
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_held(f.subs, &f.cfg.t[0], &f.cfg.t[0], held, 1), "%zu");
    ASSERT_EQ_FMT(strlen(BODY_AB), held[0].len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, held[0].body, strlen(BODY_AB));
    char path[160], buf[512];
    ASSERT(cache_path(&f, URL, "via:t0", path, sizeof path));
    slurp(path, buf, sizeof buf);
    ASSERT_STR_EQ(BODY_AB, buf);
    routes(&f, "t0", 0x50000, false, "tunnel t0 is not up");
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "6h", "t0")));
    want(&f, marks);
    const firc_tun_body_t *b = body_of(&f, 0, 0);
    ASSERT(b != NULL);
    ASSERT_EQ_FMT(strlen(BODY_AB), b->len, "%zu");
    ASSERT_MEM_EQ(BODY_AB, b->body, strlen(BODY_AB));
    ASSERT_EQ(1, hits());
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_pair_held_back_for_its_route_is_not_due_on_its_interval(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    firc_event_reset_for_test();
    ASSERT(load(&f, TUN_VIA("t0", "0", URL, "10m", "t0")));
    routes(&f, "t0", 0x50000, false, "tunnel t0 is not up");
    const uint32_t marks[] = {0};
    want(&f, marks);
    firc_tunsubs_advance_for_test(f.subs, (int64_t)3600 * 1000);
    firc_tunsubs_due(f.subs);
    idle(&f, 300);
    size_t posted = 0, pending = 0;
    firc_tunsubs_results_for_test(f.subs, &posted, &pending);
    ASSERT_EQ_FMT((size_t)0, posted, "%zu");
    ASSERT_EQ_FMT((size_t)0, journal_at(FIRC_LOG_WARN, "fetch failed"), "%zu");
    routes(&f, "t0", 0x50000, true, "");
    ASSERT(run_until(&f, changed_once, NULL, 3000));
    idle(&f, 300);
    ASSERT_EQ(1, hits());
    ASSERT_EQ_FMT((size_t)0, journal_at(FIRC_LOG_WARN, "fetch failed"), "%zu");
    fx_down(&f);
    server_stop();
    PASS();
}

TEST a_fetch_whose_pair_left_mid_flight_leaves_no_cache_file(void)
{
    static fx_t f;
    ASSERT(server_start());
    ASSERT(fx_up(&f));
    g_delay_ms = 400;
    set_userinfo("upload=1; download=2; total=3; expire=0");
    ASSERT(load(&f, TUN("t0", "0", SLOW_URL, "6h")));
    const uint32_t marks[] = {0};
    want(&f, marks);
    int one = 1;
    ASSERT(run_until(&f, hits_at_least, &one, 3000));
    firc_tun_sub_state_t st;
    ASSERT_EQ_FMT((size_t)1, firc_tunsubs_state(f.subs, SLOW_URL, 0, 0, &st), "%zu");
    ASSERT(st.fetching);
    firc_tunnels_t none = {0};
    firc_tunsubs_want(f.subs, &none, marks);
    firc_tunsubs_sweep(f.subs, &none);
    ASSERT(posted_within(&f, 1, 3000));
    ASSERT(run_until(&f, results_taken, NULL, 3000));
    size_t posted = 0, pending = 0;
    firc_tunsubs_results_for_test(f.subs, &posted, &pending);
    ASSERT_EQ_FMT((size_t)0, pending, "%zu");
    ASSERT_EQ(1, hits());
    char body[160], info[176];
    ASSERT(cache_path(&f, SLOW_URL, "auto", body, sizeof body));
    snprintf(info, sizeof info, "%s.info", body);
    ASSERT_EQ(-1, access(body, F_OK));
    ASSERT_EQ(-1, access(info, F_OK));
    fx_down(&f);
    server_stop();
    PASS();
}

static const char *reason(firc_err_t err, int status, const char *errbuf, bool via)
{
    static char buf[256];
    firc_tunsubs_reason(err, status, errbuf, via, buf, sizeof buf);
    return buf;
}

TEST a_tunnel_subscription_failure_keeps_its_own_words(void)
{
    ASSERT_STR_EQ("over 8388608 bytes", reason(FIRC_ERR_LIMIT, 200, "", false));
    ASSERT_STR_EQ("over 8388608 bytes", reason(FIRC_ERR_LIMIT, 0, "", true));
    ASSERT_STR_EQ("too many redirects", reason(FIRC_ERR_LIMIT, 302, "", false));
    ASSERT_STR_EQ("too many redirects", reason(FIRC_ERR_LIMIT, 308, "", true));
    ASSERT_STR_EQ("the subscription is not text", reason(FIRC_ERR_PROTO, 200, "", false));
    ASSERT_STR_EQ("the subscription is not text", reason(FIRC_ERR_PROTO, 299, "", true));
    ASSERT_STR_EQ("HTTP 503", reason(FIRC_ERR_PROTO, 503, "", false));
    ASSERT_STR_EQ("HTTP 300", reason(FIRC_ERR_PROTO, 300, "", false));
    ASSERT_STR_EQ("HTTP 199", reason(FIRC_ERR_PROTO, 199, "", false));
    ASSERT_STR_EQ("protocol error", reason(FIRC_ERR_PROTO, 0, "", false));
    ASSERT_STR_EQ("no answer", reason(FIRC_ERR_IO, 0, "", false));
    ASSERT_STR_EQ("Failed to connect", reason(FIRC_ERR_IO, 0, "Failed to connect", true));
    ASSERT_STR_EQ("the route mark could not be set", reason(FIRC_ERR_SYS, 0, "", true));
    ASSERT_STR_EQ("the uplink mark could not be set", reason(FIRC_ERR_SYS, 0, "", false));
    ASSERT_STR_EQ("upstream said no", reason(FIRC_ERR_UPSTREAM, 0, "upstream said no", false));
    ASSERT_STR_EQ("invalid argument", reason(FIRC_ERR_INVAL, 302, "", false));
    PASS();
}

SUITE(tunsubs)
{
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(the_first_fetch_writes_a_private_cache_file);
    RUN_TEST(an_unchanged_body_is_not_rewritten);
    RUN_TEST(a_failed_fetch_keeps_the_body_and_says_why);
    RUN_TEST(a_restart_takes_the_cache_without_network);
    RUN_TEST(an_oversized_cache_file_is_refused);
    RUN_TEST(two_uplinks_fetch_twice_and_cache_apart);
    RUN_TEST(one_uplink_fetches_once_for_two_marks);
    RUN_TEST(a_new_mark_on_the_same_uplink_takes_the_cache);
    RUN_TEST(an_answer_without_nodes_is_a_failed_refresh);
    RUN_TEST(an_insecure_only_body_is_kept_and_left_to_each_tunnel);
    RUN_TEST(a_failed_cache_write_is_retried);
    RUN_TEST(an_open_cache_dir_is_made_private);
    RUN_TEST(a_symlinked_cache_file_is_refused);
    RUN_TEST(the_sweep_removes_only_unused_cache_files);
    RUN_TEST(sweep_keeps_configured_desync_file);
    RUN_TEST(sweep_removes_orphan_desync_file);
    RUN_TEST(sweep_removes_a_desync_file_of_a_nodes_tunnel);
    RUN_TEST(sweep_removes_desync_tmp);
    RUN_TEST(sweep_removes_tmp_of_a_group_or_wrapped_pid);
    RUN_TEST(sweep_keeps_tmp_of_live_pid);
    RUN_TEST(sweep_removes_tmp_of_dead_pid);
    RUN_TEST(the_sweep_keeps_subscription_caches_beside_desync_files);
    RUN_TEST(the_sweep_leaves_the_lock_the_measurements_share);
    RUN_TEST(the_sweep_keeps_bw_files_of_configured_tunnels_only);
    RUN_TEST(one_mark_fetches_once_for_two_tunnels);
    RUN_TEST(a_disabled_tunnel_keeps_its_body_unfetched_for_display);
    RUN_TEST(the_shortest_interval_wins_and_zero_is_by_hand);
    RUN_TEST(a_pair_without_a_body_retries_on_the_next_tick);
    RUN_TEST(a_pair_in_flight_is_not_queued_again);
    RUN_TEST(the_mark_reaches_the_socket_or_the_fetch_fails);
    RUN_TEST(the_url_is_logged_as_scheme_and_host_only);
    RUN_TEST(the_fetch_sends_the_defaults_and_the_own_headers);
    RUN_TEST(one_url_with_other_headers_fetches_and_caches_apart);
    RUN_TEST(the_sweep_drops_a_file_whose_headers_changed);
    RUN_TEST(a_subscription_without_headers_keeps_todays_cache_name);
    RUN_TEST(a_draft_with_other_headers_shows_the_saved_body);
    RUN_TEST(a_new_default_set_keeps_the_key_and_the_cache);
    RUN_TEST(a_header_value_never_reaches_the_log);
    RUN_TEST(a_failed_connect_names_its_reason);
    RUN_TEST(a_placeholder_answer_keeps_the_body_and_says_what_the_server_said);
    RUN_TEST(a_long_placeholder_name_is_cut_on_a_character);
    RUN_TEST(the_provider_userinfo_is_kept_across_a_restart);
    RUN_TEST(the_userinfo_follows_a_placeholder_and_goes_with_the_header);
    RUN_TEST(the_userinfo_line_at_the_top_of_the_body_is_read);
    RUN_TEST(the_sweep_removes_an_unused_info_file);
    RUN_TEST(a_via_source_fetches_with_the_route_mark);
    RUN_TEST(a_redirect_hop_carries_the_route_mark);
    RUN_TEST(a_route_not_up_fails_without_fetching_and_says_why);
    RUN_TEST(a_route_without_a_mark_never_fetches);
    RUN_TEST(a_target_with_no_route_yet_never_fetches);
    RUN_TEST(a_refused_route_mark_is_named_as_the_route_mark);
    RUN_TEST(via_and_plain_on_one_url_fetch_and_cache_apart);
    RUN_TEST(a_start_before_the_route_is_up_logs_no_failure_and_fetches_once_up);
    RUN_TEST(a_route_up_requeues_only_the_pairs_it_held_back);
    RUN_TEST(a_route_up_while_its_refusal_is_on_the_way_fetches_again);
    RUN_TEST(a_route_lost_mid_fetch_names_the_route);
    RUN_TEST(a_via_source_resolves_its_host_through_the_route);
    RUN_TEST(a_via_host_the_route_cannot_resolve_is_never_fetched_and_says_so);
    RUN_TEST(a_via_source_without_a_resolver_never_falls_back_to_the_system);
    RUN_TEST(a_via_redirect_hop_is_resolved_through_the_route);
    RUN_TEST(a_via_address_literal_asks_no_resolver);
    RUN_TEST(a_plain_source_never_asks_the_route_resolver);
    RUN_TEST(freeing_the_subs_ends_a_resolve_wait);
    RUN_TEST(a_route_lost_during_the_resolve_names_the_route);
    RUN_TEST(route_busy_is_true_only_while_the_job_runs);
    RUN_TEST(the_sweep_keeps_a_via_pairs_cache);
    RUN_TEST(a_draft_with_another_route_shows_the_saved_body);
    RUN_TEST(editing_fetch_via_keeps_the_nodes_until_the_new_route_answers);
    RUN_TEST(a_seeded_body_is_fetched_again_until_its_own_route_answers);
    RUN_TEST(router_fetch_ignores_the_uplink_mark_but_preserves_the_owner_and_retries);
    RUN_TEST(a_seeded_body_retries_on_the_short_tick);
    RUN_TEST(a_seeded_body_survives_a_restart_before_its_route_answers);
    RUN_TEST(a_seed_never_comes_from_another_url_of_the_tunnel);
    RUN_TEST(a_seed_never_comes_from_other_headers_of_the_tunnel);
    RUN_TEST(a_seed_whose_cache_write_failed_is_written_by_the_next_fetch);
    RUN_TEST(a_seeded_body_its_route_answers_unchanged_is_not_rewritten);
    RUN_TEST(another_tunnels_pair_is_never_the_seed);
    RUN_TEST(the_seed_is_the_pair_the_tunnel_held_when_another_takes_it);
    RUN_TEST(a_via_fetch_failing_on_an_up_route_says_the_server_reason);
    RUN_TEST(clearing_fetch_via_keeps_the_nodes_until_the_uplink_answers);
    RUN_TEST(editing_fetch_via_on_a_disabled_tunnel_keeps_the_body);
    RUN_TEST(a_pair_held_back_for_its_route_is_not_due_on_its_interval);
    RUN_TEST(a_fetch_whose_pair_left_mid_flight_leaves_no_cache_file);
    RUN_TEST(a_tunnel_subscription_failure_keeps_its_own_words);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    firc_sub_fetch_global_init();
    RUN_SUITE(tunsubs);
    firc_sub_fetch_global_cleanup();
    GREATEST_MAIN_END();
}
