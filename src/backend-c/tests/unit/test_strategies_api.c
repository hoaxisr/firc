#include "greatest.h"
#include "tmpdirs.h"
#include "test_ids.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "dsygolden.h"
#include "firc/app.h"
#include "firc/httpd.h"
#include "firc/loop.h"
#include "firc/models.h"
#include "firc/stratcheck.h"
#include "firc/strategies_api.h"
#include "firc/tunnels_api.h"
#include "firc/tunrun.h"

#define QUIC_A "--filter-udp=443 --lua-desync=fake:blob=stun:repeats=6"
#define OK_A "--lua-desync=multisplit:pos=1,99"
#define ONE(name, text) "{\"strategies\":[{\"name\":\"" name "\",\"text\":\"" text "\"}]}"
#define BAD_ARG "--lua-desync=fake:blob=fake_default_tls:tcp_nop_del"

typedef struct {
    firc_loop_t *loop;
    firc_httpd_t *http;
    firc_config_t cfg;
    firc_app_t *app;
    firc_tunnels_ctx_t ctx;
    pthread_t thread;
    char dir[64];
    char strat[96];
    char blobs[96];
    char sock[96];
    firc_doh_t *doh;
    int silent;
} sx_t;

static sx_t *g_sx;
static int g_restarts;
static int g_orders;
static char g_run;
static int g_fail_object;
static char g_raw[131072];

static firc_tunrun_own_t g_own[FIRC_TUN_MAX];
static size_t g_n_own;

size_t __wrap_firc_tunrun_restart_desync(firc_tunrun_t *t);
size_t __wrap_firc_tunrun_desync_own(const firc_tunrun_t *t, firc_tunrun_own_t *out);
const firc_tunnels_t *__wrap_firc_tunrun_config(const firc_tunrun_t *t);
bool __wrap_firc_tunrun_mark_of(const firc_tunrun_t *t, const char *id, uint32_t *mark, bool *held);
firc_err_t __real_firc_stratcheck_start(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *const *sites,
                                        size_t n_sites, const firc_sc_strategy_t *strategies, size_t n, uint32_t *id);
firc_err_t __wrap_firc_stratcheck_start(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *const *sites,
                                        size_t n_sites, const firc_sc_strategy_t *strategies, size_t n, uint32_t *id);
firc_err_t __real_firc_stratcheck_find(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *site, firc_sc_set_t set,
                                       uint32_t *id);
firc_err_t __wrap_firc_stratcheck_find(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *site, firc_sc_set_t set,
                                       uint32_t *id);
const firc_sc_finds_t *__real_firc_stratcheck_finds(const firc_stratcheck_t *c);
const firc_sc_finds_t *__wrap_firc_stratcheck_finds(const firc_stratcheck_t *c);
const firc_stratcheck_view_t *__real_firc_stratcheck_view(firc_stratcheck_t *c);
const firc_stratcheck_view_t *__wrap_firc_stratcheck_view(firc_stratcheck_t *c);
cJSON *__real_cJSON_CreateObject(void);
cJSON *__wrap_cJSON_CreateObject(void);

size_t __wrap_firc_tunrun_restart_desync(firc_tunrun_t *t)
{
    if (t == (firc_tunrun_t *)&g_run) {
        __atomic_add_fetch(&g_restarts, 1, __ATOMIC_SEQ_CST);
    }
    return 0;
}

size_t __wrap_firc_tunrun_desync_own(const firc_tunrun_t *t, firc_tunrun_own_t *out)
{
    if (t != (const firc_tunrun_t *)&g_run) {
        return 0;
    }
    memcpy(out, g_own, g_n_own * sizeof *out);
    return g_n_own;
}

static firc_tunnels_t g_tunnels;
static bool g_held;
static bool g_unmarked;
static char g_asked[4096];
static const firc_fakeip_t *g_pool;
static firc_fakeip_t *g_app_pool;
static const firc_stratcheck_view_t *g_view;
static const firc_sc_finds_t *g_finds;
static bool g_no_dns;

const firc_tunnels_t *__wrap_firc_tunrun_config(const firc_tunrun_t *t)
{
    return t == (const firc_tunrun_t *)&g_run ? &g_tunnels : NULL;
}

bool __wrap_firc_tunrun_mark_of(const firc_tunrun_t *t, const char *id, uint32_t *mark, bool *held)
{
    *mark = t == (const firc_tunrun_t *)&g_run && strcmp(id, "d1") == 0 ? 0x50000 : 0x60000;
    *mark = g_unmarked ? 0 : *mark;
    *held = g_held;
    return true;
}

static size_t note_opts(const firc_stratcheck_opts_t *o)
{
    g_pool = o->pool;
    return (size_t)snprintf(g_asked, sizeof g_asked, "%s %s 0x%x %s %s\n", o->binary,
                            strcmp(o->files, g_sx->blobs) == 0 ? "files" : o->files, (unsigned)o->mark, o->resolver[0],
                            o->resolver[1]);
}

static firc_stratcheck_opts_t local_opts(const firc_stratcheck_opts_t *o)
{
    static char kept[64];
    struct sockaddr_in a = {0};
    socklen_t al = sizeof a;
    getsockname(g_sx->silent, (struct sockaddr *)&a, &al);
    snprintf(kept, sizeof kept, "http://127.0.0.1:%u/", g_no_dns ? 1 : ntohs(a.sin_port));
    firc_stratcheck_opts_t local = *o;
    local.mark = 0;
    local.resolver[0] = local.resolver[1] = kept;
    return local;
}

firc_err_t __wrap_firc_stratcheck_find(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *site, firc_sc_set_t set,
                                       uint32_t *id)
{
    size_t at = note_opts(o);
    static const char *const sets[] = {"quick", "full", "quic"};
    snprintf(g_asked + at, sizeof g_asked - at, "%s %s %s\n", site, sets[set],
             strcmp(o->strategies, g_sx->strat) == 0 ? "own" : o->strategies);
    firc_stratcheck_opts_t local = local_opts(o);
    return __real_firc_stratcheck_find(c, &local, site, set, id);
}

const firc_sc_finds_t *__wrap_firc_stratcheck_finds(const firc_stratcheck_t *c)
{
    return g_finds != NULL ? g_finds : __real_firc_stratcheck_finds(c);
}

firc_err_t __wrap_firc_stratcheck_start(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *const *sites,
                                        size_t n_sites, const firc_sc_strategy_t *strategies, size_t n, uint32_t *id)
{
    size_t at = note_opts(o);
    for (size_t i = 0; i < n_sites; i++) {
        at += (size_t)snprintf(g_asked + at, sizeof g_asked - at, "%s\n", sites[i]);
    }
    for (size_t i = 0; i < n; i++) {
        at += (size_t)snprintf(g_asked + at, sizeof g_asked - at, "%d%s %s\n", strategies[i].n,
                               strategies[i].quic ? " quic" : "",
                               strategies[i].id != NULL ? strategies[i].id : strategies[i].text);
    }
    firc_stratcheck_opts_t local = local_opts(o);
    return __real_firc_stratcheck_start(c, &local, sites, n_sites, strategies, n, id);
}

const firc_stratcheck_view_t *__wrap_firc_stratcheck_view(firc_stratcheck_t *c)
{
    return g_view != NULL ? g_view : __real_firc_stratcheck_view(c);
}

cJSON *__wrap_cJSON_CreateObject(void)
{
    if (__atomic_exchange_n(&g_fail_object, 0, __ATOMIC_SEQ_CST)) {
        return NULL;
    }
    return __real_cJSON_CreateObject();
}

static int restarts(void)
{
    return __atomic_load_n(&g_restarts, __ATOMIC_SEQ_CST);
}

static void *loop_main(void *ud)
{
    firc_loop_run(ud);
    return NULL;
}

static void write_file(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");
    if (fp != NULL) {
        fputs(text, fp);
        fclose(fp);
    }
}

static void strat_file(sx_t *s, const char *name, const char *text)
{
    char p[160];
    mkdir(s->strat, 0755);
    snprintf(p, sizeof p, "%s/%s", s->strat, name);
    write_file(p, text);
}

static bool strat_exists(sx_t *s, const char *name)
{
    char p[160];
    snprintf(p, sizeof p, "%s/%s", s->strat, name);
    return access(p, F_OK) == 0;
}

static void pin_group(sx_t *s, const char *name, const char *const *tcp, size_t n)
{
    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->enable = false;
    (void)firc_strset(&g->name, name);
    (void)firc_strset(&g->iface, "tunvless0");
    for (size_t i = 0; i < n; i++) {
        firc_rule_t *r = firc_rule_new();
        r->id = test_random_id();
        r->enable = true;
        (void)firc_rule_set_type(r, "domain");
        (void)firc_strset(&r->rule, "x.test");
        (void)firc_strset(&r->strategy_tcp, tcp[i]);
        (void)firc_group_add_rule(g, r);
    }
    (void)firc_app_add_group(s->app, g);
}

static sx_t *sx_start_run(void (*prep)(sx_t *s), bool run)
{
    sx_t *s = calloc(1, sizeof *s);
    g_sx = s;
    snprintf(s->dir, sizeof s->dir, "/tmp/firc_stratapi_XXXXXX");
    if (tmpdirs_make(s->dir) == NULL) {
        return NULL;
    }
    snprintf(s->strat, sizeof s->strat, "%s/strategies", s->dir);
    snprintf(s->sock, sizeof s->sock, "%s/sock", s->dir);
    snprintf(s->blobs, sizeof s->blobs, "%s/blobs", s->dir);
    setenv("FIRC_STRATEGIES_DIR", s->strat, 1);
    setenv("FIRC_STRATEGY_FILES_DIR", s->blobs, 1);
    __atomic_store_n(&g_restarts, 0, __ATOMIC_SEQ_CST);
    if (firc_loop_create(&s->loop) != FIRC_OK) {
        return NULL;
    }
    firc_config_init_defaults(&s->cfg);
    firc_app_deps_t deps = {.cfg = &s->cfg, .loop = s->loop, .pool = g_app_pool};
    s->app = firc_app_create(&deps);
    if (s->app == NULL) {
        return NULL;
    }
    if (prep != NULL) {
        prep(s);
    }
    s->ctx.app = s->app;
    s->ctx.run = run ? (firc_tunrun_t *)&g_run : NULL;
    if (firc_httpd_create(s->loop, &s->http) != FIRC_OK) {
        return NULL;
    }
    firc_strategies_register_routes(s->http, &s->ctx);
    firc_strategy_check_register_routes(s->http, &s->ctx);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    s->silent = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    s->ctx.binary = "the-tunvless";
    s->doh = firc_doh_new(s->loop);
    s->ctx.doh = s->doh;
    if (bind(s->silent, (struct sockaddr *)&a, sizeof a) != 0 || listen(s->silent, 8) != 0 || s->doh == NULL ||
        firc_doh_start(s->doh) != FIRC_OK) {
        return NULL;
    }
    if (firc_httpd_listen_unix(s->http, s->sock) != FIRC_OK) {
        return NULL;
    }
    if (pthread_create(&s->thread, NULL, loop_main, s->loop) != 0) {
        return NULL;
    }
    return s;
}

static sx_t *sx_start(void (*prep)(sx_t *s))
{
    return sx_start_run(prep, true);
}

static void sx_stop(sx_t *s)
{
    if (s == NULL) {
        return;
    }
    if (s->thread != 0) {
        firc_loop_stop(s->loop);
        pthread_join(s->thread, NULL);
    }
    firc_tunnels_api_close(&s->ctx);
    firc_stratcheck_free(s->ctx.check);
    firc_doh_free(s->doh);
    close(s->silent);
    if (s->http != NULL) {
        firc_httpd_destroy(s->http);
    }
    if (s->app != NULL) {
        firc_app_destroy(s->app);
    }
    firc_config_clear(&s->cfg);
    if (s->loop != NULL) {
        firc_loop_destroy(s->loop);
    }
    free(s);
    g_sx = NULL;
}

static void teardown(void *ud)
{
    (void)ud;
    sx_stop(g_sx);
    unsetenv("FIRC_STRATEGIES_DIR");
    unsetenv("FIRC_STRATEGY_FILES_DIR");
    g_n_own = 0;
    __atomic_store_n(&g_orders, 0, __ATOMIC_SEQ_CST);
    memset(&g_tunnels, 0, sizeof g_tunnels);
    g_held = false;
    g_unmarked = false;
    g_view = NULL;
    g_finds = NULL;
    g_no_dns = false;
    g_asked[0] = 0;
    __atomic_store_n(&g_fail_object, 0, __ATOMIC_SEQ_CST);
    tmpdirs_sweep();
}

static int connect_unix(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa = {0};
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    for (int i = 0; i < 100; i++) {
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) {
            return fd;
        }
        struct timespec ts = {0, 10000000};
        nanosleep(&ts, NULL);
    }
    close(fd);
    return -1;
}

static int call(const char *method, const char *path, const char *body, cJSON **out)
{
    int fd = connect_unix(g_sx->sock);
    if (fd < 0) {
        return -1;
    }
    size_t len = body != NULL ? strlen(body) : 0;
    char *req = malloc(len + 512);
    int n = snprintf(req, len + 512,
                     "%s %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     method, path, len, body != NULL ? body : "");
    ssize_t sent = send(fd, req, (size_t)n, MSG_NOSIGNAL);
    free(req);
    if (sent != n) {
        close(fd);
        return -1;
    }
    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    size_t total = 0;
    for (;;) {
        ssize_t got = recv(fd, g_raw + total, sizeof g_raw - 1 - total, 0);
        if (got <= 0) {
            break;
        }
        total += (size_t)got;
        if (total >= sizeof g_raw - 1) {
            break;
        }
    }
    close(fd);
    g_raw[total] = 0;
    int status = 0;
    sscanf(g_raw, "HTTP/1.1 %d", &status);
    if (out != NULL) {
        const char *b = strstr(g_raw, "\r\n\r\n");
        *out = b != NULL ? cJSON_Parse(b + 4) : NULL;
    }
    return status;
}

static const char *str_at(const cJSON *o, const char *k)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

static bool answer_is(cJSON *ans, const char *want)
{
    char *got = cJSON_PrintUnformatted(ans);
    bool same = got != NULL && strcmp(got, want) == 0;
    if (!same) {
        fprintf(stderr, "got  %s\nwant %s\n", got != NULL ? got : "-", want);
    }
    cJSON_free(got);
    cJSON_Delete(ans);
    return same;
}

static const cJSON *row_by_id(const cJSON *ans, const char *id)
{
    const cJSON *row = NULL;
    cJSON_ArrayForEach(row, cJSON_GetObjectItemCaseSensitive(ans, "strategies")) {
        if (strcmp(str_at(row, "id"), id) == 0) {
            return row;
        }
    }
    return NULL;
}

static bool part_is(const cJSON *o, const char *key, const char *want)
{
    const cJSON *part = cJSON_GetObjectItemCaseSensitive(o, key);
    return part != NULL && answer_is(cJSON_Duplicate(part, 1), want);
}

static bool row_is(const cJSON *row, const char *id, const char *kind)
{
    const char *i = str_at(row, "id"), *k = str_at(row, "kind");
    bool ok = i != NULL && k != NULL && strcmp(i, id) == 0 && strcmp(k, kind) == 0 && str_at(row, "name") != NULL &&
              str_at(row, "text") != NULL && cJSON_GetObjectItemCaseSensitive(row, "error") == NULL &&
              cJSON_GetObjectItemCaseSensitive(row, "notes") == NULL;
    if (!ok) {
        fprintf(stderr, "row %s/%s, want %s/%s\n", i != NULL ? i : "-", k != NULL ? k : "-", id, kind);
    }
    return ok;
}

TEST an_empty_directory_lists_the_built_ins_in_order(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, &ans));
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(ans, "strategies");
    ASSERT_EQ(91, cJSON_GetArraySize(rows));
    char id[24];
    ASSERT(row_is(cJSON_GetArrayItem(rows, 0), "none", "none"));
    for (int k = 1; k <= 45; k++) {
        snprintf(id, sizeof id, "golden:%d", k);
        ASSERT(row_is(cJSON_GetArrayItem(rows, k), id, "golden"));
    }
    for (int k = 1; k <= 20; k++) {
        snprintf(id, sizeof id, "silver:%d", k);
        ASSERT(row_is(cJSON_GetArrayItem(rows, 45 + k), id, "silver"));
    }
    for (int k = 1; k <= 25; k++) {
        snprintf(id, sizeof id, "quic:%d", k);
        ASSERT(row_is(cJSON_GetArrayItem(rows, 65 + k), id, "quic"));
    }
    ASSERT_STR_EQ("fake:blob=fake_default_tls:sni=:pos=:host=:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1\n"
                  "multisplit:blob=:sni=:pos=1,midsld:host=:tcp_seq=0:tcp_ts=0:tcp_md5=0:nodrop=0:seqovl=0:repeats=1",
                  str_at(cJSON_GetArrayItem(rows, 1), "text"));
    ASSERT_STR_EQ("", str_at(cJSON_GetArrayItem(rows, 0), "name"));
    cJSON_Delete(ans);
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST a_user_file_follows_the_built_ins_with_its_pasted_text(void)
{
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", "nfqws2 --qnum=200 " OK_A "\r\n");
    strat_file(g_sx, "Bad", OK_A);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, &ans));
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(ans, "strategies");
    ASSERT_EQ(93, cJSON_GetArraySize(rows));
    const cJSON *bad = cJSON_GetArrayItem(rows, 91);
    ASSERT_STR_EQ("", str_at(bad, "id"));
    ASSERT_STR_EQ("Bad", str_at(bad, "name"));
    ASSERT_STR_EQ("user", str_at(bad, "kind"));
    ASSERT_STR_EQ(OK_A, str_at(bad, "text"));
    ASSERT(str_at(bad, "error") != NULL && str_at(bad, "error")[0] != 0);
    const cJSON *mine = cJSON_GetArrayItem(rows, 92);
    ASSERT_STR_EQ("user:mine", str_at(mine, "id"));
    ASSERT_STR_EQ("mine", str_at(mine, "name"));
    ASSERT_STR_EQ("user", str_at(mine, "kind"));
    ASSERT_STR_EQ("tcp", str_at(mine, "proto"));
    ASSERT_EQ(NULL, str_at(cJSON_GetArrayItem(rows, 88), "proto"));
    ASSERT_STR_EQ("nfqws2 --qnum=200 " OK_A "\r\n", str_at(mine, "text"));
    char *notes = cJSON_PrintUnformatted(cJSON_GetObjectItemCaseSensitive(mine, "notes"));
    ASSERT_STR_EQ("[{\"code\":\"ignored\",\"arg\":\"nfqws2\"},{\"code\":\"ignored\",\"arg\":\"--qnum\"}]", notes);
    cJSON_free(notes);
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(bad, "notes"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(mine, "error"));
    cJSON_Delete(ans);
    PASS();
}

TEST a_strategy_the_engine_cannot_run_is_refused_by_name(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call("POST", "/api/v1/strategies", ONE("ttl", BAD_ARG), &ans));
    ASSERT(strstr(str_at(ans, "error"), "tcp_nop_del") != NULL);
    cJSON_Delete(ans);
    ASSERT_FALSE(strat_exists(g_sx, "ttl"));
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST an_add_and_a_delete_each_restart_the_desync_tunnels(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(201, call("POST", "/api/v1/strategies", ONE("mine", OK_A), &ans));
    ASSERT(answer_is(ans, "{\"added\":[{\"id\":\"user:mine\"}]}"));
    ASSERT(strat_exists(g_sx, "mine"));
    ASSERT_EQ(1, restarts());
    ASSERT_EQ(409, call("POST", "/api/v1/strategies", ONE("mine", OK_A), NULL));
    ASSERT_EQ(1, restarts());
    ASSERT_EQ(204, call("DELETE", "/api/v1/strategies/mine", NULL, NULL));
    ASSERT_FALSE(strat_exists(g_sx, "mine"));
    ASSERT_EQ(2, restarts());
    ASSERT_EQ(404, call("DELETE", "/api/v1/strategies/mine", NULL, &ans));
    ASSERT_STR_EQ("no strategy named mine", str_at(ans, "error"));
    cJSON_Delete(ans);
    ASSERT_EQ(2, restarts());
    PASS();
}

void __wrap_firc_tunrun_desync_order(firc_tunrun_t *t);

void __wrap_firc_tunrun_desync_order(firc_tunrun_t *t)
{
    if (t == (firc_tunrun_t *)&g_run) {
        __atomic_add_fetch(&g_orders, 1, __ATOMIC_SEQ_CST);
    }
}

static int orders(void)
{
    return __atomic_load_n(&g_orders, __ATOMIC_SEQ_CST);
}

static void five_files(sx_t *s)
{
    strat_file(s, "a", OK_A);
    strat_file(s, "b", "--lua-desync=multisplit:pos=1,98");
    strat_file(s, "c", "--lua-desync=multisplit:pos=1,97");
    strat_file(s, "Bad", OK_A);
    strat_file(s, "broken", BAD_ARG);
}

static char *order_of(void)
{
    cJSON *ans = NULL;
    if (call("GET", "/api/v1/strategies", NULL, &ans) != 200) {
        cJSON_Delete(ans);
        return NULL;
    }
    const cJSON *o = cJSON_GetObjectItemCaseSensitive(ans, "order");
    char *text = o != NULL ? cJSON_PrintUnformatted(o) : strdup("absent");
    cJSON_Delete(ans);
    return text;
}

static bool order_is(const char *want)
{
    char *got = order_of();
    bool same = got != NULL && strcmp(got, want) == 0;
    if (!same) {
        fprintf(stderr, "got  %s\nwant %s\n", got != NULL ? got : "-", want);
    }
    free(got);
    return same;
}

static const char *order_text(sx_t *s)
{
    static char text[512];
    char p[160];
    snprintf(p, sizeof p, "%s/.order", s->strat);
    FILE *f = fopen(p, "r");
    if (f == NULL) {
        return "<none>";
    }
    size_t n = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[n] = 0;
    return text;
}

TEST without_an_order_the_list_has_none(void)
{
    ASSERT(sx_start(five_files) != NULL);
    ASSERT(order_is("absent"));
    strat_file(g_sx, ".order", "a\na\n");
    ASSERT(order_is("absent"));
    PASS();
}

TEST a_saved_order_lists_every_own_file_and_new_ones_first(void)
{
    ASSERT(sx_start(five_files) != NULL);
    strat_file(g_sx, ".order", "b\r\n*\r\na\r\nzz\r\n");
    ASSERT(order_is("{\"above\":[\"broken\",\"c\",\"b\"],\"below\":[\"a\"]}"));
    strat_file(g_sx, ".order", "*\n");
    ASSERT(order_is("absent"));
    strat_file(g_sx, ".order", "");
    ASSERT(order_is("absent"));
    PASS();
}

TEST an_order_put_is_saved_and_told_to_the_tunnels(void)
{
    ASSERT(sx_start(five_files) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(204, call("PUT", "/api/v1/strategies/order", "{\"above\":[\"c\",\"broken\"],\"below\":[\"a\"]}", &ans));
    cJSON_Delete(ans);
    ASSERT_STR_EQ("c\nbroken\n*\na\n", order_text(g_sx));
    ASSERT_EQ(1, orders());
    ASSERT_EQ(0, restarts());
    ASSERT(order_is("{\"above\":[\"b\",\"c\",\"broken\"],\"below\":[\"a\"]}"));
    ASSERT_EQ(204, call("DELETE", "/api/v1/strategies/a", NULL, NULL));
    ASSERT_STR_EQ("c\nbroken\n*\n", order_text(g_sx));
    ASSERT_EQ(204, call("PUT", "/api/v1/strategies/order", "{\"above\":[],\"below\":[]}", NULL));
    ASSERT_STR_EQ("<none>", order_text(g_sx));
    ASSERT_EQ(2, orders());
    ASSERT(order_is("absent"));
    PASS();
}

TEST an_order_put_takes_only_the_names_the_list_gives(void)
{
    static const struct {
        const char *body;
        const char *answer;
    } bad[] = {
        {"{\"above\":[\"Bad\"],\"below\":[]}",
         "{\"error\":\"name must match ^[a-z0-9][a-z0-9_-]{0,31}$\",\"code\":\"name\",\"arg\":\"Bad\"}"},
        {"{\"above\":[\"a\"],\"below\":[\"a\"]}", "{\"error\":\"a is given twice\",\"code\":\"twice\",\"arg\":\"a\"}"},
        {"{\"above\":[\"zz\"],\"below\":[]}", "{\"error\":\"no strategy named zz\",\"code\":\"unknown\",\"arg\":\"zz\"}"},
        {"{\"above\":[\"a\"]}", "{\"error\":\"order is above and below, lists of names\",\"code\":\"value\",\"arg\":\"order\"}"},
        {"{\"above\":[7],\"below\":[]}", "{\"error\":\"order is above and below, lists of names\",\"code\":\"value\",\"arg\":\"order\"}"},
        {"{\"above\":\"a\",\"below\":[]}", "{\"error\":\"order is above and below, lists of names\",\"code\":\"value\",\"arg\":\"order\"}"},
        {"[]", "{\"error\":\"order is above and below, lists of names\",\"code\":\"value\",\"arg\":\"order\"}"},
        {"not json", "{\"error\":\"not a JSON body\",\"code\":\"value\",\"arg\":\"order\"}"},
        {"{\"above\":[\"a\\u0000\"],\"below\":[]}", "{\"error\":\"a zero byte in the text\",\"code\":\"value\",\"arg\":\"order\"}"},
    };
    ASSERT(sx_start(five_files) != NULL);
    ASSERT_EQ(204, call("PUT", "/api/v1/strategies/order", "{\"above\":[\"b\"],\"below\":[]}", NULL));
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        cJSON *ans = NULL;
        ASSERT_EQ(400, call("PUT", "/api/v1/strategies/order", bad[i].body, &ans));
        ASSERT(answer_is(ans, bad[i].answer));
    }
    ASSERT_STR_EQ("b\n*\n", order_text(g_sx));
    ASSERT_EQ(1, orders());
    PASS();
}

static int order_of_n(size_t n, cJSON **ans)
{
    static char body[8192];
    size_t len = (size_t)snprintf(body, sizeof body, "{\"above\":[");
    for (size_t i = 0; i < n; i++)
        len += (size_t)snprintf(body + len, sizeof body - len, "%s\"n%zu\"", i ? "," : "", i);
    snprintf(body + len, sizeof body - len, "],\"below\":[]}");
    return call("PUT", "/api/v1/strategies/order", body, ans);
}

TEST an_order_names_at_most_256(void)
{
    cJSON *ans = NULL;
    ASSERT(sx_start(five_files) != NULL);
    ASSERT_EQ(400, order_of_n(256, &ans));
    ASSERT(answer_is(ans, "{\"error\":\"no strategy named n0\",\"code\":\"unknown\",\"arg\":\"n0\"}"));
    ASSERT_EQ(400, order_of_n(257, &ans));
    ASSERT(answer_is(ans, "{\"error\":\"at most 256 names\",\"code\":\"value\",\"arg\":\"order\"}"));
    ASSERT_EQ(0, orders());
    PASS();
}

static void pins(sx_t *s)
{
    const char *const beta[] = {"user:keep", "golden:3", "user:keep"};
    const char *const gamma[] = {"user:keeper"};
    const char *const alpha[] = {"user:keep"};
    pin_group(s, "beta", beta, 3);
    pin_group(s, "gamma", gamma, 1);
    pin_group(s, "alpha", alpha, 1);
    strat_file(s, "keep", OK_A);
    strat_file(s, "keeper", "--lua-desync=multisplit:pos=1,98");
}

static void quic_pin(sx_t *s)
{
    const char *const none[] = {NULL};
    pin_group(s, "delta", none, 1);
    strat_file(s, "keep", QUIC_A);
    const firc_group_t *g = firc_ruleset_group(firc_app_user_group_at(s->app, 0));
    (void)firc_strset(&g->rules[0]->strategy_quic, "user:keep");
}

TEST deleting_a_strategy_pinned_for_quic_is_refused(void)
{
    ASSERT(sx_start(quic_pin) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(409, call("DELETE", "/api/v1/strategies/keep", NULL, &ans));
    ASSERT_STR_EQ("strategy keep is pinned by groups delta", str_at(ans, "error"));
    cJSON_Delete(ans);
    ASSERT(strat_exists(g_sx, "keep"));
    PASS();
}

TEST deleting_a_pinned_strategy_names_its_groups_and_keeps_it(void)
{
    ASSERT(sx_start(pins) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(409, call("DELETE", "/api/v1/strategies/keep", NULL, &ans));
    ASSERT(answer_is(ans, "{\"error\":\"strategy keep is pinned by groups beta, alpha\",\"code\":\"used\","
                          "\"arg\":\"beta, alpha\"}"));
    ASSERT(strat_exists(g_sx, "keep"));
    ASSERT_EQ(409, call("DELETE", "/api/v1/strategies/keeper", NULL, &ans));
    ASSERT_STR_EQ("strategy keeper is pinned by groups gamma", str_at(ans, "error"));
    cJSON_Delete(ans);
    ASSERT(strat_exists(g_sx, "keeper"));
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST parse_saves_nothing(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("POST", "/api/v1/strategies/parse",
                        "{\"text\":\"--hostlist=a.txt --lua-desync=fake:blob=tls_clienthello_vk_com:tcp_md5"
                        " --lua-desync=multisplit:pos=2 --new " BAD_ARG " --new --filter-udp=443 " OK_A "\"}",
                        &ans));
    ASSERT(answer_is(
        ans,
        "{\"found\":[{\"n\":1,\"state\":\"ok\",\"proto\":\"tcp\",\"name\":\"strategy-1\",\"text\":"
        "\"--hostlist=a.txt --lua-desync=fake:blob=tls_clienthello_vk_com:tcp_md5 --lua-desync=multisplit:pos=2\","
        "\"parts\":[{\"kind\":\"fake\",\"arg\":\"vk.com\"},{\"kind\":\"split\",\"arg\":\"2\"}],"
        "\"notes\":[{\"code\":\"every_name\",\"arg\":\"--hostlist\"}]},"
        "{\"n\":2,\"state\":\"refused\",\"proto\":\"tcp\",\"name\":\"strategy-2\",\"text\":\"" BAD_ARG "\",\"parts\":[],"
        "\"error\":\"stage 1: tcp_nop_del is not supported\",\"code\":\"argument\",\"arg\":\"tcp_nop_del\"},"
        "{\"n\":3,\"state\":\"refused\",\"proto\":\"quic\",\"name\":\"strategy-3\",\"text\":\"--filter-udp=443 " OK_A "\",\"parts\":[],"
        "\"notes\":[{\"code\":\"no_effect\",\"arg\":\"multisplit\"}],\"error\":\"no stage acts on the quic initial\",\"code\":\"no_quic\",\"arg\":\"multisplit\"}],\"free\":64,\"freeQuic\":21}"));
    ASSERT_EQ(-1, access(g_sx->strat, F_OK));
    ASSERT_EQ(-1, access(g_sx->blobs, F_OK));
    ASSERT_EQ(0, restarts());
    PASS();
}

static void own_file(sx_t *s, const char *name, const char *bytes)
{
    char p[200];
    mkdir(s->blobs, 0755);
    snprintf(p, sizeof p, "%s/%s", s->blobs, name);
    write_file(p, bytes);
}

TEST parse_marks_known_with_same(void)
{
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", OK_A);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("POST", "/api/v1/strategies/parse",
                        "{\"text\":\"" OK_A
                        " --new --lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=multisplit:pos=1,midsld"
                        " --new " OK_A "\"}",
                        &ans));
    const cJSON *found = cJSON_GetObjectItemCaseSensitive(ans, "found");
    ASSERT_EQ(3, cJSON_GetArraySize(found));
    ASSERT_STR_EQ("known", str_at(cJSON_GetArrayItem(found, 0), "state"));
    ASSERT_STR_EQ("user:mine", str_at(cJSON_GetArrayItem(found, 0), "same"));
    ASSERT_EQ(NULL, str_at(cJSON_GetArrayItem(found, 0), "code"));
    ASSERT_STR_EQ("known", str_at(cJSON_GetArrayItem(found, 1), "state"));
    ASSERT_STR_EQ("golden:1", str_at(cJSON_GetArrayItem(found, 1), "same"));
    ASSERT_STR_EQ("refused", str_at(cJSON_GetArrayItem(found, 2), "state"));
    ASSERT_STR_EQ("same", str_at(cJSON_GetArrayItem(found, 2), "code"));
    ASSERT_STR_EQ("1", str_at(cJSON_GetArrayItem(found, 2), "arg"));
    ASSERT_EQ(NULL, str_at(cJSON_GetArrayItem(found, 2), "same"));
    ASSERT_EQ(63, cJSON_GetObjectItemCaseSensitive(ans, "free")->valueint);
    cJSON_Delete(ans);
    PASS();
}

TEST parse_tells_a_missing_and_an_uploaded_file(void)
{
    static const char *const body = "{\"text\":\"--lua-desync=fake:blob=own.bin:tcp_md5 --lua-desync=multisplit:pos=2\"}";
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("POST", "/api/v1/strategies/parse", body, &ans));
    const cJSON *row = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(ans, "found"), 0);
    ASSERT_STR_EQ("file", str_at(row, "state"));
    ASSERT_STR_EQ("own.bin", str_at(row, "arg"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(row, "file"));
    cJSON_Delete(ans);
    own_file(g_sx, "own.bin", "abc");
    ASSERT_EQ(200, call("POST", "/api/v1/strategies/parse", body, &ans));
    row = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(ans, "found"), 0);
    ASSERT_STR_EQ("ok", str_at(row, "state"));
    const cJSON *file = cJSON_GetObjectItemCaseSensitive(row, "file");
    ASSERT_STR_EQ("own.bin", str_at(file, "name"));
    ASSERT(cJSON_GetObjectItemCaseSensitive(file, "at")->valuedouble > 1700000000.0);
    cJSON_Delete(ans);
    PASS();
}

TEST parse_of_empty_text_is_400(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call("POST", "/api/v1/strategies/parse", "{\"text\":\"\"}", &ans));
    ASSERT(answer_is(ans, "{\"error\":\"no --lua-desync=\",\"code\":\"no_tls\",\"arg\":\"\"}"));
    ASSERT_EQ(400, call("POST", "/api/v1/strategies/parse", "{\"text\":\"hello\"}", &ans));
    ASSERT_STR_EQ("no_tls", str_at(ans, "code"));
    cJSON_Delete(ans);
    PASS();
}

TEST a_zero_byte_in_a_text_is_refused(void)
{
    static const char *const bad[] = {"{\"text\":\"" OK_A "\\u0000--lua-desync=rst\"}",
                                      "{\"text\":\"" OK_A "\\\\\\u0000\"}", "{\"text\":\"" OK_A "\\uzzzz\"}"};
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    for (size_t i = 0; i < 3; i++) {
        ASSERT_EQ(400, call("POST", "/api/v1/strategies/parse", bad[i], &ans));
        ASSERT(answer_is(ans, "{\"error\":\"a zero byte in the text\",\"code\":\"value\",\"arg\":\"text\"}"));
    }
    ASSERT_EQ(400, call("POST", "/api/v1/strategies", ONE("a", OK_A "\\u0000x"), &ans));
    ASSERT_STR_EQ("value", str_at(ans, "code"));
    cJSON_Delete(ans);
    ASSERT_FALSE(strat_exists(g_sx, "a"));
    ASSERT_EQ(200, call("POST", "/api/v1/strategies/parse", "{\"text\":\"" OK_A " \\\\u0000 \\u00a0\"}", NULL));
    PASS();
}

TEST a_body_of_another_shape_is_400_value(void)
{
    static const char *const parse[] = {"{\"text\":7}", "{}", "not json", "[]"};
    static const char *const add[] = {"{\"strategies\":[{\"name\":\"a\"}]}",
                                      "{\"strategies\":[{\"name\":7,\"text\":\"" OK_A "\"}]}",
                                      "{\"strategies\":[]}",
                                      "{\"strategies\":{\"name\":\"a\",\"text\":\"" OK_A "\"}}",
                                      "{\"name\":\"a\",\"text\":\"" OK_A "\"}",
                                      "not json"};
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    for (size_t i = 0; i < sizeof parse / sizeof *parse; i++) {
        ASSERT_EQ(400, call("POST", "/api/v1/strategies/parse", parse[i], &ans));
        ASSERT_STR_EQ("value", str_at(ans, "code"));
        ASSERT_STR_EQ("text", str_at(ans, "arg"));
        cJSON_Delete(ans);
    }
    for (size_t i = 0; i < sizeof add / sizeof *add; i++) {
        ASSERT_EQ(400, call("POST", "/api/v1/strategies", add[i], &ans));
        ASSERT_STR_EQ("value", str_at(ans, "code"));
        ASSERT_STR_EQ("strategies", str_at(ans, "arg"));
        cJSON_Delete(ans);
    }
    ASSERT_FALSE(strat_exists(g_sx, "a"));
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST a_quic_file_is_listed_as_quic(void)
{
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "q", QUIC_A);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, &ans));
    const cJSON *row = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(ans, "strategies"), 91);
    ASSERT_STR_EQ("user:q", str_at(row, "id"));
    ASSERT_STR_EQ("user", str_at(row, "kind"));
    ASSERT_STR_EQ("quic", str_at(row, "proto"));
    ASSERT_EQ(NULL, str_at(row, "error"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call("POST", "/api/v1/strategies/parse", "{\"text\":\"" QUIC_A " --new " OK_A "\"}", &ans));
    ASSERT_EQ(20, cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(ans, "freeQuic")));
    ASSERT_EQ(63, cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(ans, "free")));
    const cJSON *found = cJSON_GetObjectItemCaseSensitive(ans, "found");
    ASSERT_STR_EQ("quic", str_at(cJSON_GetArrayItem(found, 0), "proto"));
    ASSERT_STR_EQ("known", str_at(cJSON_GetArrayItem(found, 0), "state"));
    ASSERT_STR_EQ("tcp", str_at(cJSON_GetArrayItem(found, 1), "proto"));
    ASSERT_STR_EQ("ok", str_at(cJSON_GetArrayItem(found, 1), "state"));
    cJSON_Delete(ans);
    PASS();
}

TEST add_restarts_once(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(201, call("POST", "/api/v1/strategies",
                        "{\"strategies\":[{\"name\":\"a\",\"text\":\"" OK_A "\"},"
                        "{\"name\":\"b\",\"text\":\"--lua-desync=multisplit:pos=1,98\"},"
                        "{\"name\":\"c\",\"text\":\"--lua-desync=multisplit:pos=1,97\"}]}",
                        &ans));
    ASSERT(answer_is(ans, "{\"added\":[{\"id\":\"user:a\"},{\"id\":\"user:b\"},{\"id\":\"user:c\"}]}"));
    ASSERT(strat_exists(g_sx, "a") && strat_exists(g_sx, "b") && strat_exists(g_sx, "c"));
    ASSERT_EQ(1, restarts());
    PASS();
}

TEST every_store_refusal_has_a_code(void)
{
    static const struct {
        const char *body;
        int status;
        const char *want;
    } t[] = {
        {ONE("Bad", OK_A), 400,
         "{\"error\":\"name must match ^[a-z0-9][a-z0-9_-]{0,31}$\",\"code\":\"name\",\"arg\":\"Bad\",\"name\":\"Bad\"}"},
        {ONE("x", BAD_ARG), 400,
         "{\"error\":\"stage 1: tcp_nop_del is not supported\",\"code\":\"argument\",\"arg\":\"tcp_nop_del\",\"name\":\"x\"}"},
        {ONE("mine", "--lua-desync=multisplit:pos=1,98"), 409,
         "{\"error\":\"a strategy already exists: mine\",\"code\":\"taken\",\"arg\":\"mine\",\"name\":\"mine\"}"},
        {"{\"strategies\":[{\"name\":\"y\",\"text\":\"--lua-desync=multisplit:pos=1,98\"},{\"name\":\"x\",\"text\":\"" OK_A
         "\"}]}",
         409, "{\"error\":\"same strategy as user:mine\",\"code\":\"same\",\"arg\":\"user:mine\",\"name\":\"x\"}"},
    };
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", OK_A);
    cJSON *ans = NULL;
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        ASSERT_EQ_FMT(t[i].status, call("POST", "/api/v1/strategies", t[i].body, &ans), "%d");
        ASSERT(answer_is(ans, t[i].want));
    }
    for (int i = 1; i < 64; i++) {
        char name[16], text[64];
        snprintf(name, sizeof name, "s%d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 200 + i);
        strat_file(g_sx, name, text);
    }
    ASSERT_EQ(409, call("POST", "/api/v1/strategies", ONE("x", "--lua-desync=multisplit:pos=1,98"), &ans));
    ASSERT(answer_is(ans, "{\"error\":\"1 over the limit of 64\",\"code\":\"room\",\"arg\":\"1\"}"));
    ASSERT_EQ(400, call("DELETE", "/api/v1/strategies/.x", NULL, &ans));
    ASSERT_STR_EQ("name", str_at(ans, "code"));
    cJSON_Delete(ans);
    ASSERT_FALSE(strat_exists(g_sx, "y"));
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST add_over_512k_is_text_long(void)
{
    ASSERT(sx_start(NULL) != NULL);
    enum { TEXT = 16384, N = 33 };
    char *body = malloc((size_t)N * (TEXT + 64) + 64);
    size_t at = (size_t)sprintf(body, "{\"strategies\":[");
    for (int i = 0; i < N; i++) {
        at += (size_t)sprintf(body + at, "%s{\"name\":\"s%d\",\"text\":\"", i ? "," : "", i);
        memset(body + at, ' ', TEXT);
        at += TEXT;
        at += (size_t)sprintf(body + at, "\"}");
    }
    sprintf(body + at, "]}");
    cJSON *ans = NULL;
    int status = call("POST", "/api/v1/strategies", body, &ans);
    free(body);
    ASSERT_EQ(400, status);
    ASSERT(answer_is(ans, "{\"error\":\"the texts are over 524288 bytes together\",\"code\":\"text_long\","
                          "\"arg\":\"524288\"}"));
    PASS();
}

static void set_own(size_t tun, const firc_dsy_own_t *v, size_t n)
{
    g_own[tun] = (firc_tunrun_own_t){v, n};
    if (g_n_own <= tun) {
        g_n_own = tun + 1;
    }
}

TEST list_has_parts_groups_and_stats(void)
{
    static char *names[] = {"discord.com", "youtube.com"};
    static const firc_dsy_own_t own[] = {{"user:keeper", 9, 9, NULL, 0}, {"user:keep", 4, 3, names, 2}};
    ASSERT(sx_start(pins) != NULL);
    strat_file(g_sx, "free", "--lua-desync=multisplit:pos=1,97");
    strat_file(g_sx, "ttl", BAD_ARG);
    strat_file(g_sx, "Bad", OK_A);
    set_own(0, own, 2);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, &ans));
    ASSERT(part_is(row_by_id(ans, "golden:1"), "parts",
                   "[{\"kind\":\"fake\",\"arg\":\"www.microsoft.com\"},{\"kind\":\"split\",\"arg\":\"1,midsld\"}]"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(row_by_id(ans, "golden:1"), "stats"));
    ASSERT(part_is(row_by_id(ans, "none"), "parts", "[]"));
    const cJSON *keep = row_by_id(ans, "user:keep");
    ASSERT(part_is(keep, "parts", "[{\"kind\":\"split\",\"arg\":\"1,99\"}]"));
    ASSERT(part_is(keep, "groups", "[\"beta\",\"alpha\"]"));
    ASSERT(part_is(keep, "stats", "{\"tried\":4,\"won\":3,\"names\":[\"discord.com\",\"youtube.com\"]}"));
    ASSERT(part_is(row_by_id(ans, "user:keeper"), "groups", "[\"gamma\"]"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(row_by_id(ans, "user:free"), "groups"));
    ASSERT(part_is(row_by_id(ans, "user:free"), "stats", "{\"tried\":0,\"won\":0,\"names\":[]}"));
    ASSERT_STR_EQ("argument", str_at(row_by_id(ans, "user:ttl"), "code"));
    ASSERT_STR_EQ("tcp_nop_del", str_at(row_by_id(ans, "user:ttl"), "arg"));
    ASSERT(part_is(row_by_id(ans, "user:ttl"), "parts", "[]"));
    const cJSON *bad = row_by_id(ans, "");
    ASSERT_STR_EQ("name", str_at(bad, "code"));
    ASSERT_STR_EQ("Bad", str_at(bad, "arg"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(bad, "stats"));
    cJSON_Delete(ans);
    PASS();
}

TEST list_says_running_only_with_a_live_desync_tunnel(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, &ans));
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(ans, "running")));
    cJSON_Delete(ans);
    set_own(0, NULL, 0);
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, &ans));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(ans, "running")));
    cJSON_Delete(ans);
    PASS();
}

TEST stats_of_two_tunnels_count_a_name_once(void)
{
    static char *a[] = {"a1.test", "both.test", "a3.test"}, *b[] = {"both.test", "b2.test"};
    static const firc_dsy_own_t one[] = {{"user:mine", 7, 5, a, 3}};
    static const firc_dsy_own_t two[] = {{"user:other", 50, 50, NULL, 0}, {"user:mine", 3, 2, b, 2}};
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", OK_A);
    set_own(0, one, 1);
    set_own(1, two, 2);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, &ans));
    ASSERT(part_is(row_by_id(ans, "user:mine"), "stats",
                   "{\"tried\":9,\"won\":6,\"names\":[\"a1.test\",\"both.test\",\"b2.test\",\"a3.test\"]}"));
    cJSON_Delete(ans);
    PASS();
}

TEST stats_name_at_most_32_sites(void)
{
    static char text[2][32][24], *names[2][32];
    for (int t = 0; t < 2; t++) {
        for (int i = 0; i < 32; i++) {
            snprintf(text[t][i], sizeof text[t][i], "%c%d.test", 'a' + t, i);
            names[t][i] = text[t][i];
        }
    }
    snprintf(text[1][31], sizeof text[1][31], "a31.test");
    const firc_dsy_own_t one[] = {{"user:mine", 40, 40, names[0], 32}}, two[] = {{"user:mine", 32, 32, names[1], 32}};
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", OK_A);
    set_own(0, one, 1);
    set_own(1, two, 1);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, &ans));
    const cJSON *stats = cJSON_GetObjectItemCaseSensitive(row_by_id(ans, "user:mine"), "stats");
    const cJSON *shown = cJSON_GetObjectItemCaseSensitive(stats, "names");
    ASSERT_EQ(32, cJSON_GetArraySize(shown));
    ASSERT_STR_EQ("b0.test", cJSON_GetArrayItem(shown, 1)->valuestring);
    ASSERT_STR_EQ("b15.test", cJSON_GetArrayItem(shown, 31)->valuestring);
    ASSERT_EQ(71, cJSON_GetObjectItemCaseSensitive(stats, "tried")->valueint);
    ASSERT_EQ(71, cJSON_GetObjectItemCaseSensitive(stats, "won")->valueint);
    cJSON_Delete(ans);
    PASS();
}

static void many_pins(sx_t *s)
{
    static const char *const tcp[] = {"user:keep"};
    char name[41];
    strat_file(s, "keep", OK_A);
    for (int i = 0; i < 10; i++) {
        for (int k = 0; k < 20; k++) {
            memcpy(name + 2 * k, "\xd0\xb6", 2);
        }
        name[40] = 0;
        name[0] = (char)('0' + i);
        name[1] = '-';
        pin_group(s, name, tcp, 1);
    }
}

TEST names_of_pinning_groups_travel_whole(void)
{
    ASSERT(sx_start(many_pins) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(409, call("DELETE", "/api/v1/strategies/keep", NULL, &ans));
    const char *arg = str_at(ans, "arg");
    ASSERT_EQ(10u * 40 + 9 * 2, (unsigned)strlen(arg));
    ASSERT_EQ(0, strncmp(arg + 9 * 42, "9-\xd0\xb6", 4));
    ASSERT_EQ(0, strcmp(str_at(ans, "error") + strlen("strategy keep is pinned by groups "), arg));
    cJSON_Delete(ans);
    PASS();
}

#define PLAYS_OWN "--lua-desync=fake:blob=own.bin:tcp_md5 --lua-desync=multisplit:pos=2"

static bool own_file_is(const char *name, const char *want)
{
    char p[200], got[32] = "";
    snprintf(p, sizeof p, "%s/%s", g_sx->blobs, name);
    FILE *f = fopen(p, "r");
    if (f == NULL) {
        return want == NULL;
    }
    got[fread(got, 1, sizeof got - 1, f)] = 0;
    fclose(f);
    return want != NULL && strcmp(got, want) == 0;
}

TEST files_go_there_and_back(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", "/api/v1/strategy-files", NULL, &ans));
    ASSERT(answer_is(ans, "{\"files\":[]}"));
    ASSERT_EQ(204, call("PUT", "/api/v1/strategy-files/own.bin", "{\"data\":\"YWJjZA==\"}", NULL));
    ASSERT(own_file_is("own.bin", "abcd"));
    strat_file(g_sx, "mine", PLAYS_OWN);
    strat_file(g_sx, "also", "--lua-desync=fake:blob=own.bin:tcp_md5 --lua-desync=multisplit:pos=3");
    ASSERT_EQ(200, call("GET", "/api/v1/strategy-files", NULL, &ans));
    cJSON *row = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(ans, "files"), 0);
    double at = cJSON_GetObjectItemCaseSensitive(row, "at")->valuedouble;
    ASSERT(at >= (double)time(NULL) - 60 && at <= (double)time(NULL));
    cJSON_DeleteItemFromObjectCaseSensitive(row, "at");
    ASSERT(answer_is(ans, "{\"files\":[{\"name\":\"own.bin\",\"size\":4,\"usedBy\":[\"also\",\"mine\"]}]}"));
    ASSERT_EQ(204, call("DELETE", "/api/v1/strategies/mine", NULL, NULL));
    ASSERT_EQ(204, call("DELETE", "/api/v1/strategies/also", NULL, NULL));
    ASSERT_EQ(204, call("DELETE", "/api/v1/strategy-files/own.bin", NULL, NULL));
    ASSERT(own_file_is("own.bin", NULL));
    ASSERT_EQ(404, call("DELETE", "/api/v1/strategy-files/own.bin", NULL, &ans));
    ASSERT(answer_is(ans, "{\"error\":\"no file named own.bin\"}"));
    PASS();
}

TEST a_file_reads_back_as_it_was_put(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(204, call("PUT", "/api/v1/strategy-files/own.bin", "{\"data\":\"AAEC/w==\"}", NULL));
    ASSERT_EQ(200, call("GET", "/api/v1/strategy-files/own.bin", NULL, &ans));
    ASSERT(answer_is(ans, "{\"data\":\"AAEC/w==\"}"));
    ASSERT_EQ(204, call("PUT", "/api/v1/strategy-files/own.bin", "{\"data\":\"Bw==\"}", NULL));
    ASSERT_EQ(200, call("GET", "/api/v1/strategy-files/own.bin", NULL, &ans));
    ASSERT(answer_is(ans, "{\"data\":\"Bw==\"}"));
    PASS();
}

TEST a_file_that_is_not_there_is_404(void)
{
    ASSERT(sx_start(NULL) != NULL);
    char outside[200];
    snprintf(outside, sizeof outside, "%s/../outside", g_sx->blobs);
    write_file(outside, "secret");
    own_file(g_sx, ".hidden", "abc");
    own_file(g_sx, "empty.bin", "");
    const char *const paths[] = {"own.bin", "..%2foutside", ".hidden", "empty.bin", "quic_initial"};
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) {
        char path[80];
        snprintf(path, sizeof path, "/api/v1/strategy-files/%s", paths[i]);
        cJSON *ans = NULL;
        ASSERT_EQ_FMT(404, call("GET", path, NULL, &ans), "%d");
        ASSERT(strlen(str_at(ans, "error")) > 0);
        cJSON_Delete(ans);
    }
    unlink(outside);
    PASS();
}

TEST a_used_file_is_409_with_its_users(void)
{
    static const char *const want =
        "{\"error\":\"file own.bin is used by strategies also, mine\",\"code\":\"used\",\"arg\":\"also, mine\","
        "\"usedBy\":[\"also\",\"mine\"]}";
    ASSERT(sx_start(NULL) != NULL);
    own_file(g_sx, "own.bin", "abc");
    strat_file(g_sx, "mine", PLAYS_OWN);
    strat_file(g_sx, "also", "--lua-desync=fake:blob=own.bin:tcp_md5 --lua-desync=multisplit:pos=3");
    cJSON *ans = NULL;
    ASSERT_EQ(409, call("PUT", "/api/v1/strategy-files/own.bin", "{\"data\":\"YWJjZA==\"}", &ans));
    ASSERT(answer_is(ans, want));
    ASSERT_EQ(409, call("DELETE", "/api/v1/strategy-files/own.bin", NULL, &ans));
    ASSERT(answer_is(ans, want));
    ASSERT(own_file_is("own.bin", "abc"));
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST every_file_refusal_has_a_code(void)
{
    static const struct {
        const char *path, *body;
        int status;
        const char *want;
    } t[] = {
        {".x", "{\"data\":\"YQ==\"}", 400, "{\"error\":\"not a file name: .x\",\"code\":\"name\",\"arg\":\".x\"}"},
        {"..%2fx", "{\"data\":\"YQ==\"}", 404, NULL},
        {"a", "{\"data\":\"\"}", 400, "{\"error\":\"a file is 1 to 8192 bytes\",\"code\":\"size\",\"arg\":\"0\"}"},
        {"a", "{\"data\":\"Y!==\"}", 400, "{\"error\":\"data must be base64\",\"code\":\"value\",\"arg\":\"data\"}"},
        {"a", "{\"data\":7}", 400, "{\"error\":\"data must be base64\",\"code\":\"value\",\"arg\":\"data\"}"},
        {"a", "{}", 400, "{\"error\":\"data must be base64\",\"code\":\"value\",\"arg\":\"data\"}"},
        {"a", "x", 400, "{\"error\":\"not a JSON body\",\"code\":\"value\",\"arg\":\"data\"}"},
        {"a", "{\"data\":\"YWJj\\u0000YWJj\"}", 400,
         "{\"error\":\"a zero byte in the text\",\"code\":\"value\",\"arg\":\"data\"}"},
        {"tls_clienthello_vk_com.bin", "{\"data\":\"YQ==\"}", 409,
         "{\"error\":\"tls_clienthello_vk_com.bin ships with firc\",\"code\":\"shipped\","
         "\"arg\":\"tls_clienthello_vk_com.bin\"}"},
    };
    ASSERT(sx_start(NULL) != NULL);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        char path[128];
        cJSON *ans = NULL;
        snprintf(path, sizeof path, "/api/v1/strategy-files/%s", t[i].path);
        ASSERT_EQ_FMT(t[i].status, call("PUT", path, t[i].body, &ans), "%d");
        if (t[i].want != NULL) {
            ASSERT(answer_is(ans, t[i].want));
        } else {
            cJSON_Delete(ans);
        }
    }
    ASSERT_EQ(-1, access(g_sx->blobs, F_OK));
    PASS();
}

TEST a_file_over_the_limit_tells_its_size(void)
{
    static char body[16384 + 16];
    ASSERT(sx_start(NULL) != NULL);
    snprintf(body, sizeof body, "{\"data\":\"%.*s\"}", 10924, "");
    memset(body + 9, 'A', 10924);
    memcpy(body + 9 + 10924, "\"}", 3);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call("PUT", "/api/v1/strategy-files/a", body, &ans));
    ASSERT(answer_is(ans, "{\"error\":\"a file is 1 to 8192 bytes\",\"code\":\"size\",\"arg\":\"8193\"}"));
    memcpy(body + 9 + 10923, "=\"}", 4);
    ASSERT_EQ(204, call("PUT", "/api/v1/strategy-files/a", body, NULL));
    PASS();
}

TEST put_that_revives_a_saved_strategy_restarts_the_tunnels(void)
{
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", PLAYS_OWN);
    ASSERT_EQ(204, call("PUT", "/api/v1/strategy-files/own.bin", "{\"data\":\"YWJjZA==\"}", NULL));
    ASSERT_EQ(1, restarts());
    PASS();
}

TEST put_nobody_uses_restarts_nothing(void)
{
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", OK_A);
    ASSERT_EQ(204, call("PUT", "/api/v1/strategy-files/own.bin", "{\"data\":\"YWJjZA==\"}", NULL));
    ASSERT_EQ(204, call("PUT", "/api/v1/strategy-files/own.bin", "{\"data\":\"YWJj\"}", NULL));
    ASSERT_EQ(204, call("DELETE", "/api/v1/strategy-files/own.bin", NULL, NULL));
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST without_the_tunnels_files_are_only_listed(void)
{
    ASSERT(sx_start_run(NULL, false) != NULL);
    own_file(g_sx, "own.bin", "abc");
    ASSERT_EQ(200, call("GET", "/api/v1/strategy-files", NULL, NULL));
    ASSERT_EQ(200, call("GET", "/api/v1/strategy-files/own.bin", NULL, NULL));
    ASSERT_EQ(503, call("PUT", "/api/v1/strategy-files/own.bin", "{\"data\":\"YWJjZA==\"}", NULL));
    ASSERT_EQ(503, call("DELETE", "/api/v1/strategy-files/own.bin", NULL, NULL));
    ASSERT(own_file_is("own.bin", "abc"));
    PASS();
}

TEST delete_of_a_strategy_that_never_played_restarts_nothing(void)
{
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "ttl", BAD_ARG);
    strat_file(g_sx, "mine", OK_A);
    ASSERT_EQ(204, call("DELETE", "/api/v1/strategies/ttl", NULL, NULL));
    ASSERT_FALSE(strat_exists(g_sx, "ttl"));
    ASSERT_EQ(0, restarts());
    ASSERT_EQ(204, call("DELETE", "/api/v1/strategies/mine", NULL, NULL));
    ASSERT_EQ(1, restarts());
    PASS();
}

static void dir_is_a_file(sx_t *s)
{
    write_file(s->strat, "x");
}

TEST a_directory_that_is_a_file_lists_nothing_and_says_why(void)
{
    ASSERT(sx_start(dir_is_a_file) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(500, call("GET", "/api/v1/strategies", NULL, &ans));
    ASSERT_STR_EQ("Not a directory", str_at(ans, "error"));
    cJSON_Delete(ans);
    PASS();
}

TEST an_add_that_cannot_build_its_answer_stores_nothing(void)
{
    ASSERT(sx_start(NULL) != NULL);
    __atomic_store_n(&g_fail_object, 1, __ATOMIC_SEQ_CST);
    cJSON *ans = NULL;
    ASSERT_EQ(500, call("POST", "/api/v1/strategies", ONE("mine", OK_A), &ans));
    ASSERT_STR_EQ("out of memory", str_at(ans, "error"));
    cJSON_Delete(ans);
    ASSERT_FALSE(strat_exists(g_sx, "mine"));
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST without_tunnels_an_add_or_a_delete_is_refused(void)
{
    ASSERT(sx_start_run(pins, false) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(503, call("POST", "/api/v1/strategies", ONE("mine", OK_A), &ans));
    ASSERT_STR_EQ("tunnels are not running", str_at(ans, "error"));
    cJSON_Delete(ans);
    ASSERT_FALSE(strat_exists(g_sx, "mine"));
    ASSERT_EQ(503, call("DELETE", "/api/v1/strategies/keeper", NULL, NULL));
    ASSERT_EQ(503, call("DELETE", "/api/v1/strategies/zzz", NULL, NULL));
    ASSERT(strat_exists(g_sx, "keeper"));
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, NULL));
    PASS();
}

#define CHECK "/api/v1/strategy-check"
#define THREE                                                                                                          \
    "--filter-tcp=443 --lua-desync=multisplit:pos=7 --new --filter-tcp=443 --lua-desync=nosuch --new "                 \
    "--filter-tcp=443 --lua-desync=multisplit:pos=9,midsld"
#define ASK(sites, text, pick) "{\"sites\":" sites ",\"text\":\"" text "\",\"pick\":" pick "}"

static int start_check(const char *body, uint32_t *id)
{
    cJSON *ans = NULL;
    int status = call("POST", CHECK, body, &ans);
    const cJSON *n = cJSON_GetObjectItemCaseSensitive(ans, "id");
    *id = cJSON_IsNumber(n) ? (uint32_t)n->valuedouble : 0;
    cJSON_Delete(ans);
    return status;
}

static bool check_says(const char *key, const char *want)
{
    cJSON *ans = NULL;
    bool ok = call("GET", CHECK, NULL, &ans) == 200 && part_is(ans, key, want);
    cJSON_Delete(ans);
    return ok;
}

TEST no_check_yet_is_idle(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", CHECK, NULL, &ans));
    ASSERT(answer_is(ans, "{\"id\":0,\"state\":\"idle\",\"mode\":\"check\",\"done\":0,\"total\":0,\"leftS\":0,\"sites\":[],\"pick\":[],"
                          "\"rows\":[]}"));
    PASS();
}

TEST a_check_gets_the_picked_texts_and_the_sites(void)
{
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"YouTube.com\",\"rutracker.org\"]", THREE, "[3,1]"), &id));
    ASSERT(id > 0);
    ASSERT_STR_EQ("the-tunvless files 0x0 https://1.1.1.1/dns-query https://8.8.8.8/dns-query\nYouTube.com\nrutracker.org\n"
                  "3 --filter-tcp=443 --lua-desync=multisplit:pos=9,midsld\n"
                  "1 --filter-tcp=443 --lua-desync=multisplit:pos=7\n",
                  g_asked);
    char want[512];
    snprintf(want, sizeof want,
             "{\"id\":%u,\"state\":\"running\",\"mode\":\"check\",\"done\":0,\"total\":10,\"leftS\":13,\"sites\":["
             "{\"host\":\"youtube.com\",\"tcp\":{\"state\":\"wait\",\"opened\":0,\"tried\":0}},"
             "{\"host\":\"rutracker.org\",\"tcp\":{\"state\":\"wait\",\"opened\":0,\"tried\":0}}],\"pick\":[3,1],\"rows\":["
             "{\"n\":3,\"proto\":\"tcp\",\"cells\":[{\"state\":\"wait\",\"opened\":0,\"tried\":0},{\"state\":\"wait\",\"opened\":0,\"tried\":0}]},"
             "{\"n\":1,\"proto\":\"tcp\",\"cells\":[{\"state\":\"wait\",\"opened\":0,\"tried\":0},{\"state\":\"wait\",\"opened\":0,\"tried\":0}]}]}",
             id);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", CHECK, NULL, &ans));
    ASSERT(answer_is(ans, want));
    ASSERT(access(g_sx->strat, F_OK) != 0);
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST a_check_of_both_kinds_tells_a_baseline_for_each(void)
{
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A " --new " QUIC_A, "[1,2]"), &id));
    ASSERT(strstr(g_asked, "a.test\n1 --") != NULL);
    ASSERT(strstr(g_asked, "\n2 quic --") != NULL);
    ASSERT(check_says("sites", "[{\"host\":\"a.test\",\"tcp\":{\"state\":\"wait\",\"opened\":0,\"tried\":0},"
                               "\"quic\":{\"state\":\"wait\",\"opened\":0,\"tried\":0}}]"));
    ASSERT(check_says("rows", "[{\"n\":1,\"proto\":\"tcp\",\"cells\":[{\"state\":\"wait\",\"opened\":0,\"tried\":0}]},"
                              "{\"n\":2,\"proto\":\"quic\",\"cells\":[{\"state\":\"wait\",\"opened\":0,\"tried\":0}]}]"));
    ASSERT_EQ(204, call("DELETE", CHECK, NULL, NULL));
    char path[64];
    snprintf(path, sizeof path, CHECK "?id=%u", id);
    ASSERT_EQ(204, call("DELETE", path, NULL, NULL));
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", QUIC_A, "[1]"), &id));
    ASSERT(check_says("sites", "[{\"host\":\"a.test\",\"quic\":{\"state\":\"wait\",\"opened\":0,\"tried\":0}}]"));
    PASS();
}

TEST a_check_knows_the_pool_of_the_daemon(void)
{
    firc_fakeip_cfg_t cfg = {.v4 = {{{203, 0}, 4}, 16, 24}, .v6 = {{{0xfd, 0x12}, 16}, 48, 64}, .idle_secs = 3600,
                             .clamp_secs = 60};
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&cfg, &pool));
    g_app_pool = pool;
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    int status = start_check(ASK("[\"a.test\"]", THREE, "[1]"), &id);
    sx_stop(g_sx);
    g_app_pool = NULL;
    firc_fakeip_free(pool);
    ASSERT_EQ(202, status);
    ASSERT_EQ(pool, g_pool);
    PASS();
}

TEST the_answer_names_every_state(void)
{
    static firc_stratcheck_view_t v = {.id = 7, .state = FIRC_SC_DONE, .done = 12, .total = 40, .left_s = 30,
                                       .n_sites = 5, .n_rows = 1, .plays = {true, true}};
    static const char *const hosts[] = {"a.b", "b.b", "c.b", "d.b", "e.b"};
    for (int i = 0; i < 5; i++) {
        snprintf(v.site[i].host, sizeof v.site[i].host, "%s", hosts[i]);
        v.site[i].base[0].state = (uint8_t)i;
        v.site[i].base[1].state = (uint8_t)(i + 2);
        v.row[0].cell[i].state = (uint8_t)i;
    }
    v.site[1].base[0].tried = 3;
    v.row[0].n = 3;
    v.row[0].cell[2].opened = 2;
    v.row[0].cell[2].tried = 3;
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"a.b\"]", THREE, "[1]"), &id));
    g_view = &v;
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", CHECK, NULL, &ans));
    ASSERT(answer_is(ans, "{\"id\":7,\"state\":\"done\",\"mode\":\"check\",\"done\":12,\"total\":40,\"leftS\":30,\"sites\":["
                          "{\"host\":\"a.b\",\"tcp\":{\"state\":\"wait\",\"opened\":0,\"tried\":0}"
                          ",\"quic\":{\"state\":\"open\",\"opened\":0,\"tried\":0}},"
                          "{\"host\":\"b.b\",\"tcp\":{\"state\":\"closed\",\"opened\":0,\"tried\":3}"
                          ",\"quic\":{\"state\":\"silent\",\"opened\":0,\"tried\":0}},"
                          "{\"host\":\"c.b\",\"tcp\":{\"state\":\"open\",\"opened\":0,\"tried\":0}"
                          ",\"quic\":{\"state\":\"unsent\",\"opened\":0,\"tried\":0}},"
                          "{\"host\":\"d.b\",\"tcp\":{\"state\":\"silent\",\"opened\":0,\"tried\":0}"
                          ",\"quic\":{\"state\":\"no_address\",\"opened\":0,\"tried\":0}},"
                          "{\"host\":\"e.b\",\"tcp\":{\"state\":\"unsent\",\"opened\":0,\"tried\":0}"
                          ",\"quic\":{\"state\":\"no_dns\",\"opened\":0,\"tried\":0}}],\"pick\":[3],"
                          "\"rows\":[{\"n\":3,\"proto\":\"tcp\",\"cells\":[{\"state\":\"wait\",\"opened\":0,\"tried\":0},"
                          "{\"state\":\"run\",\"opened\":0,\"tried\":0},{\"state\":\"end\",\"opened\":2,\"tried\":3},"
                          "{\"state\":\"unsent\",\"opened\":0,\"tried\":0},"
                          "{\"state\":\"noconn\",\"opened\":0,\"tried\":0}]}]}"));
    v.site[4].base[0].state = FIRC_SC_SITE_NO_DNS;
    ASSERT_EQ(200, call("GET", CHECK, NULL, &ans));
    const cJSON *last = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(ans, "sites"), 4);
    ASSERT_STR_EQ("no_dns", str_at(cJSON_GetObjectItemCaseSensitive(last, "tcp"), "state"));
    cJSON_Delete(ans);
    static const char *const names[] = {"\"idle\"", "\"running\"", "\"done\"", "\"stopped\"", "\"timeout\"", "\"failed\"",
                                        "\"uplink_changed\""};
    for (int i = 0; i < 7; i++) {
        v.state = (firc_sc_state_t)i;
        ASSERT(check_says("state", names[i]));
    }
    PASS();
}

#define FINDS "/api/v1/strategy-finds"

TEST a_search_gets_the_site_and_the_set(void)
{
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check("{\"sites\":[\"YouTube.com\"],\"find\":\"full\"}", &id));
    ASSERT_STR_EQ("the-tunvless files 0x0 https://1.1.1.1/dns-query https://8.8.8.8/dns-query\nYouTube.com full own\n",
                  g_asked);
    char want[256];
    snprintf(want, sizeof want,
             "{\"id\":%u,\"state\":\"running\",\"mode\":\"find\",\"found\":0,\"done\":0,\"total\":0,\"leftS\":0,\"sites\":["
             "{\"host\":\"youtube.com\",\"tcp\":{\"state\":\"wait\",\"opened\":0,\"tried\":0}}],\"pick\":[],\"rows\":[]}",
             id);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", CHECK, NULL, &ans));
    ASSERT(answer_is(ans, want));
    ASSERT_EQ(200, call("GET", FINDS, NULL, &ans));
    snprintf(want, sizeof want, "{\"id\":%u,\"site\":\"youtube.com\",\"set\":\"full\",\"found\":[]}", id);
    ASSERT(answer_is(ans, want));
    ASSERT_EQ(409, call("POST", CHECK, ASK("[\"b.test\"]", THREE, "[3]"), &ans));
    snprintf(want, sizeof want, "{\"error\":\"a check is running\",\"code\":\"running\",\"id\":%u}", id);
    ASSERT(answer_is(ans, want));
    PASS();
}

TEST find_takes_one_site(void)
{
    static const struct {
        const char *body, *arg;
    } t[] = {
        {"{\"sites\":[\"a.test\",\"b.test\"],\"find\":\"quick\"}", "sites"},
        {"{\"sites\":[],\"find\":\"quick\"}", "sites"},
        {"{\"sites\":[\"localhost\"],\"find\":\"quick\"}", "localhost"},
        {"{\"sites\":[\"a.test\"],\"find\":\"all\"}", "find"},
        {"{\"sites\":[\"a.test\"],\"find\":true}", "find"},
        {"{\"sites\":[\"a.test\"],\"find\":null}", "find"},
    };
    ASSERT(sx_start(NULL) != NULL);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        cJSON *ans = NULL;
        ASSERT_EQm(t[i].body, 400, call("POST", CHECK, t[i].body, &ans));
        ASSERT_STR_EQm(t[i].body, "value", str_at(ans, "code"));
        ASSERT_STR_EQm(t[i].body, t[i].arg, str_at(ans, "arg"));
        cJSON_Delete(ans);
    }
    ASSERT_STR_EQ("", g_asked);
    PASS();
}

TEST a_search_tells_its_end_only_when_done(void)
{
    static firc_stratcheck_view_t v = {.id = 7, .find = true, .found = 12, .n_sites = 1};
    static const char *const ends[] = {"\"none\"", "\"enough\"", "\"turned\"", "\"silent\"", "\"unsent\""};
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check("{\"sites\":[\"a.test\"],\"find\":\"quick\"}", &id));
    g_view = &v;
    v.state = FIRC_SC_DONE;
    for (int i = 0; i < 5; i++) {
        v.end = (firc_sc_end_t)i;
        ASSERT(check_says("end", ends[i]));
        ASSERT(check_says("found", "12"));
    }
    static const firc_sc_state_t others[] = {FIRC_SC_RUNNING, FIRC_SC_STOPPED, FIRC_SC_TIMEOUT, FIRC_SC_FAILED,
                                             FIRC_SC_UPLINK_CHANGED};
    for (int i = 0; i < 5; i++) {
        v.state = others[i];
        cJSON *ans = NULL;
        ASSERT_EQ(200, call("GET", CHECK, NULL, &ans));
        ASSERT_STR_EQ("find", str_at(ans, "mode"));
        ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(ans, "end"));
        cJSON_Delete(ans);
    }
    PASS();
}

static uint64_t ident_of(const char *text)
{
    struct dsy_user u;
    return dsy_user_parse(text, &u) == 0 ? u.ident : 0;
}

TEST find_marks_known_with_same(void)
{
    static char texts[4][64] = {"--lua-desync=multisplit:pos=1,99", "--lua-desync=multisplit:pos=1,98", "golden",
                                "--lua-desync=multisplit:pos=1,97"};
    static struct dsy_part part = {.kind = "multisplit", .arg = "1,99"};
    static firc_sc_finds_t f = {.id = 5, .site = "a.test", .n = 4};
    struct dsy_profile g;
    for (size_t i = 0; i < 4; i++) {
        f.v[i] = (firc_sc_find_t){.text = texts[i], .ident = ident_of(texts[i]), .family = (unsigned)i + 1, .opened = 3,
                                  .tried = 3, .ms = 40};
    }
    ASSERT_EQ(0, dsy_golden(2, &g));
    f.v[2].ident = dsy_profile_ident(&g);
    f.v[0].parts = &part;
    f.v[0].n_parts = 1;
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", FINDS, NULL, &ans));
    ASSERT(answer_is(ans, "{\"id\":0,\"site\":\"\",\"set\":\"\",\"found\":[]}"));
    uint32_t id = 0;
    ASSERT_EQ(202, start_check("{\"sites\":[\"a.test\"],\"find\":\"quick\"}", &id));
    g_finds = &f;
    strat_file(g_sx, "strategy-1", "--lua-desync=multisplit:pos=3");
#define REST "\"opened\":3,\"tried\":3,\"ms\":40"
#define AFTER                                                                                                          \
    "{\"text\":\"golden\",\"parts\":[],\"name\":\"\",\"family\":3," REST ",\"same\":\"golden:2\"},"                     \
    "{\"text\":\"--lua-desync=multisplit:pos=1,97\",\"parts\":[],\"name\":\"strategy-4\",\"family\":4," REST "}]}"
    ASSERT_EQ(200, call("GET", FINDS, NULL, &ans));
    ASSERT(answer_is(ans, "{\"id\":5,\"site\":\"a.test\",\"set\":\"quick\",\"found\":["
                          "{\"text\":\"--lua-desync=multisplit:pos=1,99\",\"parts\":[{\"kind\":\"multisplit\",\"arg\":\"1,99\"}],"
                          "\"name\":\"strategy-2\",\"family\":1," REST "},"
                          "{\"text\":\"--lua-desync=multisplit:pos=1,98\",\"parts\":[],\"name\":\"strategy-3\",\"family\":2," REST
                          "}," AFTER));
    strat_file(g_sx, "strategy-2", texts[0]);
    ASSERT_EQ(200, call("GET", FINDS, NULL, &ans));
    ASSERT(answer_is(ans, "{\"id\":5,\"site\":\"a.test\",\"set\":\"quick\",\"found\":["
                          "{\"text\":\"--lua-desync=multisplit:pos=1,99\",\"parts\":[{\"kind\":\"multisplit\",\"arg\":\"1,99\"}],"
                          "\"name\":\"\",\"family\":1," REST ",\"same\":\"user:strategy-2\"},"
                          "{\"text\":\"--lua-desync=multisplit:pos=1,98\",\"parts\":[],\"name\":\"strategy-3\",\"family\":2," REST
                          "}," AFTER));
    PASS();
}

TEST second_start_is_409(void)
{
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", THREE, "[1]"), &id));
    char want[128];
    snprintf(want, sizeof want, "{\"error\":\"a check is running\",\"code\":\"running\",\"id\":%u}", id);
    cJSON *ans = NULL;
    ASSERT_EQ(409, call("POST", CHECK, ASK("[\"b.test\"]", THREE, "[3]"), &ans));
    ASSERT(answer_is(ans, want));
    ASSERT(check_says("pick", "[1]"));
    PASS();
}

TEST a_stop_names_the_check_it_stops(void)
{
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0, next = 0;
    char path[96];
    ASSERT_EQ(204, call("DELETE", CHECK "?id=1", NULL, NULL));
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", THREE, "[1]"), &id));
    snprintf(path, sizeof path, CHECK "?id=%u", id + 1);
    ASSERT_EQ(204, call("DELETE", path, NULL, NULL));
    ASSERT_EQ(204, call("DELETE", CHECK, NULL, NULL));
    ASSERT_EQ(400, call("DELETE", CHECK "?id=x", NULL, NULL));
    snprintf(path, sizeof path, CHECK "?id=%llu", (unsigned long long)id + (1ull << 32));
    call("DELETE", path, NULL, NULL);
    ASSERT(check_says("state", "\"running\""));
    snprintf(path, sizeof path, CHECK "?id=%u", id);
    ASSERT_EQ(204, call("DELETE", path, NULL, NULL));
    ASSERT(check_says("state", "\"stopped\""));
    ASSERT(check_says("pick", "[1]"));
    ASSERT_EQ(202, start_check(ASK("[\"b.test\"]", THREE, "[3]"), &next));
    ASSERT(next != id);
    PASS();
}

TEST known_may_be_picked_and_refused_may_not(void)
{
    static const struct {
        const char *text, *pick, *code, *arg;
    } t[] = {
        {THREE, "[2]", "function", "nosuch"},
        {THREE, "[1,2]", "function", "nosuch"},
        {THREE, "[4]", "value", "pick"},
        {"--filter-udp=443 --filter-l7=quic --lua-desync=fake:blob=fake_default_quic", "[2]", "value", "pick"},
        {"--filter-udp=443 --filter-l7=quic --lua-desync=multisplit:pos=1", "[1]", "no_quic", "multisplit"},
        {"--lua-desync=fake:blob=gone.bin:tcp_md5 --lua-desync=multisplit:pos=2", "[1]", "file", "gone.bin"},
        {"hello", "[1]", "no_tls", NULL},
    };
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", OK_A);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        char body[1024];
        snprintf(body, sizeof body, ASK("[\"a.test\"]", "%s", "%s"), t[i].text, t[i].pick);
        cJSON *ans = NULL;
        ASSERT_EQ(400, call("POST", CHECK, body, &ans));
        ASSERT_STR_EQ(t[i].code, str_at(ans, "code"));
        if (t[i].arg != NULL) {
            ASSERT_STR_EQ(t[i].arg, str_at(ans, "arg"));
        }
        ASSERT(str_at(ans, "error") != NULL);
        cJSON_Delete(ans);
    }
    ASSERT_STR_EQ("", g_asked);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    ASSERT(strstr(g_asked, "a.test\n1 " OK_A "\n") != NULL);
    PASS();
}

#define BUILTIN(ids) "{\"sites\":[\"a.test\"],\"builtin\":" ids "}"

TEST built_in_strategies_are_checked_by_id(void)
{
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(BUILTIN("[\"silver:17\",\"quic:25\",\"golden:45\"]"), &id));
    ASSERT(id > 0);
    ASSERT(strstr(g_asked, "\na.test\n1 silver:17\n2 quic quic:25\n3 golden:45\n") != NULL);
    ASSERT(check_says("mode", "\"check\""));
    ASSERT(check_says("pick", "[1,2,3]"));
    ASSERT(check_says("sites", "[{\"host\":\"a.test\",\"tcp\":{\"state\":\"wait\",\"opened\":0,\"tried\":0},"
                               "\"quic\":{\"state\":\"wait\",\"opened\":0,\"tried\":0}}]"));
    ASSERT(check_says("rows", "[{\"n\":1,\"id\":\"silver:17\",\"proto\":\"tcp\",\"cells\":[{\"state\":\"wait\",\"opened\":0,\"tried\":0}]},"
                              "{\"n\":2,\"id\":\"quic:25\",\"proto\":\"quic\",\"cells\":[{\"state\":\"wait\",\"opened\":0,\"tried\":0}]},"
                              "{\"n\":3,\"id\":\"golden:45\",\"proto\":\"tcp\",\"cells\":[{\"state\":\"wait\",\"opened\":0,\"tried\":0}]}]"));
    PASS();
}

TEST a_built_in_strategy_that_is_none_is_refused(void)
{
    static const struct {
        const char *body, *arg;
    } t[] = {
        {BUILTIN("[]"), "builtin"},
        {BUILTIN("\"silver:1\""), "builtin"},
        {BUILTIN("null"), "builtin"},
        {BUILTIN("[1]"), "builtin"},
        {BUILTIN("[\"none\"]"), "none"},
        {BUILTIN("[\"silver:1\",\"silver:21\"]"), "silver:21"},
        {BUILTIN("[\"golden:0\"]"), "golden:0"},
        {BUILTIN("[\"golden:46\"]"), "golden:46"},
        {BUILTIN("[\"quic:26\"]"), "quic:26"},
        {BUILTIN("[\"user:mine\"]"), "user:mine"},
        {BUILTIN("[\"silver:01\"]"), "silver:01"},
        {BUILTIN("[\"silver:1\",\"quic:1\",\"silver:1\"]"), "silver:1"},
        {"{\"sites\":[\"a.test\"],\"builtin\":[\"silver:1\"],\"pick\":[1]}", "builtin"},
        {"{\"sites\":[\"a.test\"],\"builtin\":[\"silver:1\"],\"text\":\"" OK_A "\"}", "builtin"},
        {"{\"sites\":[\"a.test\"],\"builtin\":[\"silver:1\"],\"find\":\"quick\"}", "builtin"},
        {"{\"sites\":[],\"builtin\":[\"silver:1\"]}", "sites"},
    };
    ASSERT(sx_start(NULL) != NULL);
    strat_file(g_sx, "mine", OK_A);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        cJSON *ans = NULL;
        ASSERT_EQm(t[i].body, 400, call("POST", CHECK, t[i].body, &ans));
        ASSERT_STR_EQm(t[i].body, "value", str_at(ans, "code"));
        ASSERT_STR_EQm(t[i].body, t[i].arg, str_at(ans, "arg"));
        cJSON_Delete(ans);
    }
    ASSERT_STR_EQ("", g_asked);
    PASS();
}

TEST a_check_of_another_shape_is_400_value(void)
{
    static const struct {
        const char *body, *arg;
    } t[] = {
        {ASK("[\"localhost\"]", THREE, "[1]"), "localhost"},
        {ASK("[\"a.test\",\"1.2.3.4\"]", THREE, "[1]"), "1.2.3.4"},
        {ASK("[\"a_b.test\"]", THREE, "[1]"), "a_b.test"},
        {ASK("[\"a.test\",\"A.test\"]", THREE, "[1]"), "A.test"},
        {ASK("[]", THREE, "[1]"), "sites"},
        {ASK("[1]", THREE, "[1]"), "sites"},
        {ASK("\"a.test\"", THREE, "[1]"), "sites"},
        {ASK("[\"a.b\",\"b.b\",\"c.b\",\"d.b\",\"e.b\",\"f.b\"]", THREE, "[1]"), "sites"},
        {ASK("[\"a.test\"]", THREE, "[]"), "pick"},
        {ASK("[\"a.test\"]", THREE, "1"), "pick"},
        {ASK("[\"a.test\"]", THREE, "[1.5]"), "pick"},
        {ASK("[\"a.test\"]", THREE, "[\"1\"]"), "pick"},
        {ASK("[\"a.test\"]", THREE, "[0]"), "pick"},
        {ASK("[\"a.test\"]", THREE, "[129]"), "pick"},
        {ASK("[\"a.test\"]", THREE, "[-1]"), "pick"},
        {ASK("[\"a.test\"]", THREE, "[1e300]"), "pick"},
        {ASK("[\"a.test\"]", THREE, "[1,3,1]"), "pick"},
        {"{\"sites\":[\"a.test\"],\"pick\":[1]}", "text"},
        {"{\"sites\":[\"a.test\"],\"pick\":[1],\"text\":\"" OK_A "\\u0000\"}", "text"},
        {"{\"sites\":[\"a.test\\u0000\"],\"pick\":[1],\"text\":\"" OK_A "\"}", "text"},
        {"[]", "sites"},
        {"no json", "text"},
    };
    ASSERT(sx_start(NULL) != NULL);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        cJSON *ans = NULL;
        ASSERT_EQm(t[i].body, 400, call("POST", CHECK, t[i].body, &ans));
        ASSERT_STR_EQm(t[i].body, "value", str_at(ans, "code"));
        ASSERT_STR_EQm(t[i].body, t[i].arg, str_at(ans, "arg"));
        cJSON_Delete(ans);
    }
    ASSERT_STR_EQ("", g_asked);
    PASS();
}

TEST without_doh_no_check_starts(void)
{
    ASSERT(sx_start(NULL) != NULL);
    g_sx->ctx.doh = NULL;
    cJSON *ans = NULL;
    int status = call("POST", CHECK, ASK("[\"a.test\"]", OK_A, "[1]"), &ans);
    g_sx->ctx.doh = g_sx->doh;
    ASSERT_EQ(503, status);
    ASSERT(answer_is(ans, "{\"error\":\"DNS over HTTPS is not running\",\"code\":\"no_doh\",\"arg\":\"\"}"));
    ASSERT(check_says("state", "\"idle\""));
    PASS();
}

static bool check_ends(int ms, const char *state)
{
    const struct timespec nap = {0, 50000000};
    for (int i = 0; i < ms / 50; i++) {
        if (check_says("state", state)) {
            return true;
        }
        nanosleep(&nap, NULL);
    }
    return false;
}

TEST a_check_ends_when_its_way_out_changes(void)
{
    static firc_tunnel_t t[2];
    memset(t, 0, sizeof t);
    for (int i = 0; i < 2; i++) {
        snprintf(t[i].id, sizeof t[i].id, "d%d", i + 1);
        t[i].enable = t[i].desync = true;
    }
    g_tunnels.t = t;
    g_tunnels.n = 2;
    g_held = true;
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    g_held = false;
    ASSERT_FALSE(check_ends(1200, "\"uplink_changed\""));
    ASSERT(check_says("state", "\"running\""));
    t[0].enable = false;
    ASSERT(check_ends(1500, "\"uplink_changed\""));
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    t[1].enable = false;
    ASSERT(check_ends(1500, "\"uplink_changed\""));
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    t[0].enable = true;
    ASSERT_FALSE(check_ends(1200, "\"uplink_changed\""));
    ASSERT(check_says("state", "\"running\""));
    PASS();
}

#define SEARCH "{\"sites\":[\"a.test\"],\"find\":\"quick\"}"

TEST a_search_ends_when_its_way_out_changes(void)
{
    static firc_tunnel_t t;
    memset(&t, 0, sizeof t);
    snprintf(t.id, sizeof t.id, "d1");
    t.enable = t.desync = true;
    g_tunnels.t = &t;
    g_tunnels.n = 1;
    g_held = true;
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(SEARCH, &id));
    ASSERT_FALSE(check_ends(700, "\"uplink_changed\""));
    t.enable = false;
    ASSERT(check_ends(1500, "\"uplink_changed\""));
    ASSERT(check_says("mode", "\"find\""));
    PASS();
}

TEST a_search_tells_that_no_resolver_answered(void)
{
    ASSERT(sx_start(NULL) != NULL);
    g_no_dns = true;
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(SEARCH, &id));
    ASSERT(check_ends(5000, "\"done\""));
    char want[256];
    snprintf(want, sizeof want,
             "{\"id\":%u,\"state\":\"done\",\"mode\":\"find\",\"end\":\"none\",\"found\":0,\"done\":0,\"total\":0,\"leftS\":0,"
             "\"sites\":[{\"host\":\"a.test\",\"tcp\":{\"state\":\"no_dns\",\"opened\":0,\"tried\":0}}],\"pick\":[],\"rows\":[]}",
             id);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", CHECK, NULL, &ans));
    ASSERT(answer_is(ans, want));
    PASS();
}

static firc_tunnel_t g_tuns[3];

static void set_tunnels(firc_uplink_kind_t kind, const char *ref)
{
    memset(g_tuns, 0, sizeof g_tuns);
    for (int i = 0; i < 3; i++) {
        snprintf(g_tuns[i].id, sizeof g_tuns[i].id, "d%d", i + 1);
        snprintf(g_tuns[i].device, sizeof g_tuns[i].device, "tunvless%c", (char)('0' + i));
        g_tuns[i].enable = true;
    }
    g_tuns[0].desync = true;
    g_tuns[0].uplink = kind;
    snprintf(g_tuns[0].uplink_ref, sizeof g_tuns[0].uplink_ref, "%s", ref);
    g_tunnels.t = g_tuns;
    g_tunnels.n = 3;
}

TEST a_check_ends_when_its_tunnel_gets_another_interface(void)
{
    static const struct {
        firc_uplink_kind_t kind;
        const char *ref;
    } next[] = {{FIRC_UPLINK_IFACE, "eth3"}, {FIRC_UPLINK_TUNNEL, "d2"}, {FIRC_UPLINK_TUNNEL, "d3"}};
    set_tunnels(FIRC_UPLINK_IFACE, "eth2");
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    for (size_t i = 0; i < 3; i++) {
        ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
        g_held = !g_held;
        ASSERT_FALSE(check_ends(700, "\"uplink_changed\""));
        ASSERT(check_says("state", "\"running\""));
        set_tunnels(next[i].kind, next[i].ref);
        ASSERT(check_ends(1500, "\"uplink_changed\""));
    }
    PASS();
}

TEST a_check_ends_when_a_tunnel_without_an_uplink_goes(void)
{
    set_tunnels(FIRC_UPLINK_AUTO, "");
    g_unmarked = true;
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    ASSERT_EQ(g_asked, strstr(g_asked, "the-tunvless files 0x0 "));
    ASSERT_FALSE(check_ends(700, "\"uplink_changed\""));
    g_tuns[0].enable = false;
    ASSERT(check_ends(1500, "\"uplink_changed\""));
    PASS();
}

TEST a_check_without_the_uplink_of_its_tunnel_is_refused(void)
{
    set_tunnels(FIRC_UPLINK_IFACE, "eth2");
    g_unmarked = true;
    ASSERT(sx_start(NULL) != NULL);
    static const char *const asks[] = {ASK("[\"a.test\"]", OK_A, "[1]"), SEARCH};
    for (size_t i = 0; i < 2; i++) {
        cJSON *ans = NULL;
        ASSERT_EQ(503, call("POST", CHECK, asks[i], &ans));
        ASSERT(answer_is(ans, "{\"error\":\"the uplink of the desync tunnel is not set up\",\"code\":\"no_uplink\","
                              "\"arg\":\"tunvless0\"}"));
    }
    ASSERT_STR_EQ("", g_asked);
    ASSERT(check_says("state", "\"idle\""));
    PASS();
}

static firc_tunnel_t g_pair[4];

static void set_pair(void)
{
    static const struct {
        const char *id;
        bool enable, desync;
    } row[] = {{"off", false, true}, {"n1", true, false}, {"d1", true, true}, {"d2", true, true}};
    memset(g_pair, 0, sizeof g_pair);
    for (int i = 0; i < 4; i++) {
        snprintf(g_pair[i].id, sizeof g_pair[i].id, "%s", row[i].id);
        g_pair[i].enable = row[i].enable;
        g_pair[i].desync = row[i].desync;
    }
    g_tunnels.t = g_pair;
    g_tunnels.n = 4;
    g_held = true;
}

TEST a_search_names_its_tunnel_and_set(void)
{
    set_pair();
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check("{\"sites\":[\"a.test\"],\"find\":\"quic\",\"tunnel\":\"d2\"}", &id));
    ASSERT_STR_EQ("the-tunvless files 0x60000 https://1.1.1.1/dns-query https://8.8.8.8/dns-query\na.test quic own\n",
                  g_asked);
    char want[512];
    snprintf(want, sizeof want,
             "{\"id\":%u,\"state\":\"running\",\"mode\":\"find\",\"tunnel\":\"d2\",\"found\":0,\"done\":0,\"total\":0,"
             "\"leftS\":0,\"sites\":[{\"host\":\"a.test\",\"quic\":{\"state\":\"wait\",\"opened\":0,\"tried\":0}}],"
             "\"pick\":[],\"rows\":[]}",
             id);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", CHECK, NULL, &ans));
    ASSERT(answer_is(ans, want));
    ASSERT_EQ(200, call("GET", FINDS, NULL, &ans));
    snprintf(want, sizeof want, "{\"id\":%u,\"site\":\"a.test\",\"set\":\"quic\",\"tunnel\":\"d2\",\"found\":[]}", id);
    ASSERT(answer_is(ans, want));
    PASS();
}

TEST a_check_takes_the_tunnel_it_names(void)
{
    set_pair();
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check("{\"sites\":[\"a.test\"],\"text\":\"" OK_A "\",\"pick\":[1],\"tunnel\":\"d2\"}", &id));
    ASSERT_EQ(g_asked, strstr(g_asked, "the-tunvless files 0x60000 "));
    ASSERT(check_says("tunnel", "\"d2\""));
    PASS();
}

TEST a_search_without_a_tunnel_takes_the_first(void)
{
    set_pair();
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check("{\"sites\":[\"a.test\"],\"find\":\"quick\"}", &id));
    ASSERT_EQ(g_asked, strstr(g_asked, "the-tunvless files 0x50000 "));
    ASSERT(check_says("tunnel", "\"d1\""));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call("GET", FINDS, NULL, &ans));
    ASSERT_STR_EQ("d1", str_at(ans, "tunnel"));
    ASSERT_STR_EQ("quick", str_at(ans, "set"));
    cJSON_Delete(ans);
    PASS();
}

TEST a_tunnel_that_cannot_search_is_refused(void)
{
    static const char *const tunnel[] = {"\"nosuch\"", "\"off\"", "\"n1\"", "\"\"", "7", "null"};
    set_pair();
    ASSERT(sx_start(NULL) != NULL);
    for (size_t i = 0; i < sizeof tunnel / sizeof *tunnel; i++) {
        for (int find = 0; find < 2; find++) {
            char body[256];
            snprintf(body, sizeof body,
                     find ? "{\"sites\":[\"a.test\"],\"find\":\"quick\",\"tunnel\":%s}"
                          : "{\"sites\":[\"a.test\"],\"text\":\"" OK_A "\",\"pick\":[1],\"tunnel\":%s}",
                     tunnel[i]);
            cJSON *ans = NULL;
            ASSERT_EQm(body, 400, call("POST", CHECK, body, &ans));
            ASSERT_STR_EQm(body, "value", str_at(ans, "code"));
            ASSERT_STR_EQm(body, "tunnel", str_at(ans, "arg"));
            cJSON_Delete(ans);
        }
    }
    ASSERT_STR_EQ("", g_asked);
    ASSERT(check_says("state", "\"idle\""));
    PASS();
}

TEST a_check_ends_when_its_own_tunnel_goes(void)
{
    set_pair();
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check("{\"sites\":[\"a.test\"],\"find\":\"quick\",\"tunnel\":\"d2\"}", &id));
    g_pair[2].enable = false;
    ASSERT_FALSE(check_ends(1200, "\"uplink_changed\""));
    ASSERT(check_says("state", "\"running\""));
    g_pair[3].enable = false;
    ASSERT(check_ends(1500, "\"uplink_changed\""));
    PASS();
}

TEST a_close_stops_the_check_and_takes_no_other(void)
{
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    firc_loop_stop(g_sx->loop);
    pthread_join(g_sx->thread, NULL);
    firc_tunnels_api_close(&g_sx->ctx);
    ASSERT_EQ(0, pthread_create(&g_sx->thread, NULL, loop_main, g_sx->loop));
    ASSERT(check_says("state", "\"stopped\""));
    ASSERT(check_says("pick", "[1]"));
    ASSERT_EQ(503, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    PASS();
}

TEST a_check_leaves_by_the_way_of_the_first_desync_tunnel(void)
{
    firc_tunnel_t t[4];
    memset(t, 0, sizeof t);
    static const struct {
        const char *id;
        bool enable, desync;
    } row[] = {{"off", false, true}, {"n1", true, false}, {"d1", true, true}, {"d2", true, true}};
    for (int i = 0; i < 4; i++) {
        snprintf(t[i].id, sizeof t[i].id, "%s", row[i].id);
        t[i].enable = row[i].enable;
        t[i].desync = row[i].desync;
    }
    g_tunnels.t = t;
    g_tunnels.n = 4;
    g_held = true;
    ASSERT(sx_start(NULL) != NULL);
    uint32_t id = 0;
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    ASSERT_EQ(g_asked, strstr(g_asked, "the-tunvless files 0x50000 "));
    sx_stop(g_sx);
    g_held = false;
    ASSERT(sx_start(NULL) != NULL);
    ASSERT_EQ(202, start_check(ASK("[\"a.test\"]", OK_A, "[1]"), &id));
    ASSERT_EQ(g_asked, strstr(g_asked, "the-tunvless files 0x50000 "));
    memset(&g_tunnels, 0, sizeof g_tunnels);
    PASS();
}

SUITE(strategies_api)
{
    SET_TEARDOWN(teardown, NULL);
    RUN_TEST(an_empty_directory_lists_the_built_ins_in_order);
    RUN_TEST(a_user_file_follows_the_built_ins_with_its_pasted_text);
    RUN_TEST(a_strategy_the_engine_cannot_run_is_refused_by_name);
    RUN_TEST(an_add_and_a_delete_each_restart_the_desync_tunnels);
    RUN_TEST(without_an_order_the_list_has_none);
    RUN_TEST(a_saved_order_lists_every_own_file_and_new_ones_first);
    RUN_TEST(an_order_put_is_saved_and_told_to_the_tunnels);
    RUN_TEST(an_order_put_takes_only_the_names_the_list_gives);
    RUN_TEST(an_order_names_at_most_256);
    RUN_TEST(deleting_a_strategy_pinned_for_quic_is_refused);
    RUN_TEST(deleting_a_pinned_strategy_names_its_groups_and_keeps_it);
    RUN_TEST(a_directory_that_is_a_file_lists_nothing_and_says_why);
    RUN_TEST(an_add_that_cannot_build_its_answer_stores_nothing);
    RUN_TEST(without_tunnels_an_add_or_a_delete_is_refused);
    RUN_TEST(parse_saves_nothing);
    RUN_TEST(parse_marks_known_with_same);
    RUN_TEST(parse_tells_a_missing_and_an_uploaded_file);
    RUN_TEST(parse_of_empty_text_is_400);
    RUN_TEST(a_zero_byte_in_a_text_is_refused);
    RUN_TEST(a_body_of_another_shape_is_400_value);
    RUN_TEST(a_quic_file_is_listed_as_quic);
    RUN_TEST(add_restarts_once);
    RUN_TEST(every_store_refusal_has_a_code);
    RUN_TEST(add_over_512k_is_text_long);
    RUN_TEST(list_has_parts_groups_and_stats);
    RUN_TEST(list_says_running_only_with_a_live_desync_tunnel);
    RUN_TEST(stats_of_two_tunnels_count_a_name_once);
    RUN_TEST(stats_name_at_most_32_sites);
    RUN_TEST(names_of_pinning_groups_travel_whole);
    RUN_TEST(files_go_there_and_back);
    RUN_TEST(a_file_reads_back_as_it_was_put);
    RUN_TEST(a_file_that_is_not_there_is_404);
    RUN_TEST(a_used_file_is_409_with_its_users);
    RUN_TEST(every_file_refusal_has_a_code);
    RUN_TEST(a_file_over_the_limit_tells_its_size);
    RUN_TEST(put_that_revives_a_saved_strategy_restarts_the_tunnels);
    RUN_TEST(put_nobody_uses_restarts_nothing);
    RUN_TEST(without_the_tunnels_files_are_only_listed);
    RUN_TEST(no_check_yet_is_idle);
    RUN_TEST(a_check_gets_the_picked_texts_and_the_sites);
    RUN_TEST(a_check_of_both_kinds_tells_a_baseline_for_each);
    RUN_TEST(a_check_knows_the_pool_of_the_daemon);
    RUN_TEST(the_answer_names_every_state);
    RUN_TEST(a_search_gets_the_site_and_the_set);
    RUN_TEST(find_takes_one_site);
    RUN_TEST(a_search_tells_its_end_only_when_done);
    RUN_TEST(find_marks_known_with_same);
    RUN_TEST(a_search_ends_when_its_way_out_changes);
    RUN_TEST(a_search_tells_that_no_resolver_answered);
    RUN_TEST(second_start_is_409);
    RUN_TEST(a_stop_names_the_check_it_stops);
    RUN_TEST(known_may_be_picked_and_refused_may_not);
    RUN_TEST(built_in_strategies_are_checked_by_id);
    RUN_TEST(a_built_in_strategy_that_is_none_is_refused);
    RUN_TEST(a_check_of_another_shape_is_400_value);
    RUN_TEST(without_doh_no_check_starts);
    RUN_TEST(a_check_ends_when_its_way_out_changes);
    RUN_TEST(a_check_ends_when_its_tunnel_gets_another_interface);
    RUN_TEST(a_check_ends_when_a_tunnel_without_an_uplink_goes);
    RUN_TEST(a_check_without_the_uplink_of_its_tunnel_is_refused);
    RUN_TEST(a_search_names_its_tunnel_and_set);
    RUN_TEST(a_check_takes_the_tunnel_it_names);
    RUN_TEST(a_search_without_a_tunnel_takes_the_first);
    RUN_TEST(a_tunnel_that_cannot_search_is_refused);
    RUN_TEST(a_check_ends_when_its_own_tunnel_goes);
    RUN_TEST(a_close_stops_the_check_and_takes_no_other);
    RUN_TEST(a_check_leaves_by_the_way_of_the_first_desync_tunnel);
    RUN_TEST(delete_of_a_strategy_that_never_played_restarts_nothing);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(strategies_api);
    GREATEST_MAIN_END();
}
