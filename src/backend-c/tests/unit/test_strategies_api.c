#include "greatest.h"
#include "tmpdirs.h"
#include "test_ids.h"

#include <pthread.h>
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

#include "firc/app.h"
#include "firc/httpd.h"
#include "firc/loop.h"
#include "firc/models.h"
#include "firc/strategies_api.h"
#include "firc/tunnels_api.h"
#include "firc/tunrun.h"

#define OK_A "--lua-desync=multisplit:pos=1,99"
#define BAD_AUTOTTL "--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2"

typedef struct {
    firc_loop_t *loop;
    firc_httpd_t *http;
    firc_config_t cfg;
    firc_app_t *app;
    firc_tunnels_ctx_t ctx;
    pthread_t thread;
    char dir[64];
    char strat[96];
    char sock[96];
} sx_t;

static sx_t *g_sx;
static int g_restarts;
static char g_run;
static int g_fail_object;
static char g_raw[131072];

size_t __wrap_firc_tunrun_restart_desync(firc_tunrun_t *t);
cJSON *__real_cJSON_CreateObject(void);
cJSON *__wrap_cJSON_CreateObject(void);

size_t __wrap_firc_tunrun_restart_desync(firc_tunrun_t *t)
{
    if (t == (firc_tunrun_t *)&g_run) {
        __atomic_add_fetch(&g_restarts, 1, __ATOMIC_SEQ_CST);
    }
    return 0;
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
        (void)firc_strset(&r->type, "domain");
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
    setenv("FIRC_STRATEGIES_DIR", s->strat, 1);
    __atomic_store_n(&g_restarts, 0, __ATOMIC_SEQ_CST);
    if (firc_loop_create(&s->loop) != FIRC_OK) {
        return NULL;
    }
    firc_config_init_defaults(&s->cfg);
    firc_app_deps_t deps = {.cfg = &s->cfg, .loop = s->loop};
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

static bool row_is(const cJSON *row, const char *id, const char *kind)
{
    const char *i = str_at(row, "id"), *k = str_at(row, "kind");
    bool ok = i != NULL && k != NULL && strcmp(i, id) == 0 && strcmp(k, kind) == 0 && str_at(row, "name") != NULL &&
              str_at(row, "text") != NULL && cJSON_GetObjectItemCaseSensitive(row, "error") == NULL &&
              cJSON_GetObjectItemCaseSensitive(row, "note") == NULL;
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
    ASSERT_EQ(86, cJSON_GetArraySize(rows));
    char id[24];
    ASSERT(row_is(cJSON_GetArrayItem(rows, 0), "none", "none"));
    for (int k = 1; k <= 45; k++) {
        snprintf(id, sizeof id, "golden:%d", k);
        ASSERT(row_is(cJSON_GetArrayItem(rows, k), id, "golden"));
    }
    for (int k = 1; k <= 16; k++) {
        snprintf(id, sizeof id, "silver:%d", k);
        ASSERT(row_is(cJSON_GetArrayItem(rows, 45 + k), id, "silver"));
    }
    for (int k = 1; k <= 24; k++) {
        snprintf(id, sizeof id, "quic:%d", k);
        ASSERT(row_is(cJSON_GetArrayItem(rows, 61 + k), id, "quic"));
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
    ASSERT_EQ(88, cJSON_GetArraySize(rows));
    const cJSON *bad = cJSON_GetArrayItem(rows, 86);
    ASSERT_STR_EQ("", str_at(bad, "id"));
    ASSERT_STR_EQ("Bad", str_at(bad, "name"));
    ASSERT_STR_EQ("user", str_at(bad, "kind"));
    ASSERT_STR_EQ(OK_A, str_at(bad, "text"));
    ASSERT(str_at(bad, "error") != NULL && str_at(bad, "error")[0] != 0);
    const cJSON *mine = cJSON_GetArrayItem(rows, 87);
    ASSERT_STR_EQ("user:mine", str_at(mine, "id"));
    ASSERT_STR_EQ("mine", str_at(mine, "name"));
    ASSERT_STR_EQ("user", str_at(mine, "kind"));
    ASSERT_STR_EQ("nfqws2 --qnum=200 " OK_A "\r\n", str_at(mine, "text"));
    ASSERT_STR_EQ("nfqws2 ignored; --qnum ignored", str_at(mine, "note"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(mine, "error"));
    cJSON_Delete(ans);
    PASS();
}

TEST a_strategy_the_engine_cannot_run_is_refused_by_name(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call("POST", "/api/v1/strategies", "{\"name\":\"ttl\",\"text\":\"" BAD_AUTOTTL "\"}", &ans));
    ASSERT(strstr(str_at(ans, "error"), "ip_autottl") != NULL);
    cJSON_Delete(ans);
    ASSERT_FALSE(strat_exists(g_sx, "ttl"));
    ASSERT_EQ(400, call("POST", "/api/v1/strategies", "{\"name\":\"ttl\"}", NULL));
    ASSERT_EQ(400, call("POST", "/api/v1/strategies", "{\"name\":7,\"text\":\"" OK_A "\"}", NULL));
    ASSERT_EQ(400, call("POST", "/api/v1/strategies", "not json", NULL));
    ASSERT_EQ(0, restarts());
    PASS();
}

TEST an_add_and_a_delete_each_restart_the_desync_tunnels(void)
{
    ASSERT(sx_start(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(201, call("POST", "/api/v1/strategies", "{\"name\":\"mine\",\"text\":\"" OK_A "\"}", &ans));
    ASSERT_STR_EQ("user:mine", str_at(ans, "id"));
    cJSON_Delete(ans);
    ASSERT(strat_exists(g_sx, "mine"));
    ASSERT_EQ(1, restarts());
    ASSERT_EQ(409, call("POST", "/api/v1/strategies", "{\"name\":\"mine\",\"text\":\"" OK_A "\"}", NULL));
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

TEST deleting_a_pinned_strategy_names_its_groups_and_keeps_it(void)
{
    ASSERT(sx_start(pins) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(409, call("DELETE", "/api/v1/strategies/keep", NULL, &ans));
    ASSERT_STR_EQ("strategy keep is pinned by groups beta, alpha", str_at(ans, "error"));
    cJSON_Delete(ans);
    ASSERT(strat_exists(g_sx, "keep"));
    ASSERT_EQ(409, call("DELETE", "/api/v1/strategies/keeper", NULL, &ans));
    ASSERT_STR_EQ("strategy keeper is pinned by groups gamma", str_at(ans, "error"));
    cJSON_Delete(ans);
    ASSERT(strat_exists(g_sx, "keeper"));
    ASSERT_EQ(0, restarts());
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
    ASSERT_EQ(500, call("POST", "/api/v1/strategies", "{\"name\":\"mine\",\"text\":\"" OK_A "\"}", &ans));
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
    ASSERT_EQ(503, call("POST", "/api/v1/strategies", "{\"name\":\"mine\",\"text\":\"" OK_A "\"}", &ans));
    ASSERT_STR_EQ("tunnels are not running", str_at(ans, "error"));
    cJSON_Delete(ans);
    ASSERT_FALSE(strat_exists(g_sx, "mine"));
    ASSERT_EQ(503, call("DELETE", "/api/v1/strategies/keeper", NULL, NULL));
    ASSERT_EQ(503, call("DELETE", "/api/v1/strategies/zzz", NULL, NULL));
    ASSERT(strat_exists(g_sx, "keeper"));
    ASSERT_EQ(200, call("GET", "/api/v1/strategies", NULL, NULL));
    PASS();
}

SUITE(strategies_api)
{
    SET_TEARDOWN(teardown, NULL);
    RUN_TEST(an_empty_directory_lists_the_built_ins_in_order);
    RUN_TEST(a_user_file_follows_the_built_ins_with_its_pasted_text);
    RUN_TEST(a_strategy_the_engine_cannot_run_is_refused_by_name);
    RUN_TEST(an_add_and_a_delete_each_restart_the_desync_tunnels);
    RUN_TEST(deleting_a_pinned_strategy_names_its_groups_and_keeps_it);
    RUN_TEST(a_directory_that_is_a_file_lists_nothing_and_says_why);
    RUN_TEST(an_add_that_cannot_build_its_answer_stores_nothing);
    RUN_TEST(without_tunnels_an_add_or_a_delete_is_refused);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(strategies_api);
    GREATEST_MAIN_END();
}
