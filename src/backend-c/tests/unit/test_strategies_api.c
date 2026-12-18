#include "greatest.h"
#include "tmpdirs.h"

#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <errno.h>
#include <fcntl.h>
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

#include "firc/app.h"
#include "firc/auth.h"
#include "firc/capture.h"
#include "firc/groups.h"
#include "firc/httpd.h"
#include "firc/json.h"
#include "firc/jwt.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/paths.h"
#include "firc/strategies_api.h"
#include "firc/strategy.h"
#include "firc/strategy_compat.h"
#include "firc/strategy_limits.h"
#include "firc/strategy_snapshot.h"
#include "firc/strategy_snapshot_host.h"
#include "firc/system.h"
#include "firc/tunnels_api.h"
#include "firc/update_api.h"

#define HASH                                                                                           \
    "$6$abcdefghijklmnop$EC.xeLW9zNWcX0r23FSpQaV7PG.Ibd4QnLe3w6UC47i3/"                                 \
    "vkPQouEDwvUpGtqFiad5mzQG96cD/LywQiXv9WfH/"

static const char DOC_A[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Strategy A\",\"description\":\"first\",\"tags\":[\"one\",\"two\"]},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static const char DOC_B[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Strategy B\"},"
    "\"assets\":{\"f\":\"hex:1603010001\"},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}";

static const char DOC_MISSING_NAME[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{},\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}}";

static const char DOC_UNKNOWN_FIELD[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Unknown field\"},\"assets\":{},\"unexpected\":true,"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}}";

static const char DOC_BAD_JSON[] = "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\"";

static const char DOC_NUL[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"bad\\u0000name\"},\"assets\":{},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
    "\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}}";

/* ---- generic helpers ---------------------------------------------------- */

static bool make_temp_dir(char *out, size_t cap) {
    char tmpl[] = "/tmp/firc_strat_api_XXXXXX";
    char *made = tmpdirs_make(tmpl);
    if (made == NULL) { return false; }
    int n = snprintf(out, cap, "%s", made);
    return n > 0 && (size_t)n < cap;
}

static bool write_text_file(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) { return false; }
    size_t len = strlen(text);
    size_t wrote = fwrite(text, 1u, len, f);
    bool ok = wrote == len;
    if (fclose(f) != 0) { ok = false; }
    return ok;
}

static char *join_path(const char *dir, const char *name) {
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    char *path = malloc(dl + 1u + nl + 1u);
    if (path == NULL) { return NULL; }
    for (size_t i = 0; i < dl; i++) { path[i] = dir[i]; }
    path[dl] = '/';
    for (size_t i = 0; i <= nl; i++) { path[dl + 1u + i] = name[i]; }
    return path;
}

static bool write_in_dir(const char *dir, const char *name, const char *text) {
    char *path = join_path(dir, name);
    if (path == NULL) { return false; }
    bool ok = write_text_file(path, text);
    free(path);
    return ok;
}

static char *read_all_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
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
    char *buf = malloc((size_t)n + 1u);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(buf, 1u, (size_t)n, f);
    fclose(f);
    buf[got] = '\0';
    return buf;
}

typedef struct log_capture {
    int fd;
    char path[160];
} log_capture_t;

static bool log_capture_start(log_capture_t *cap) {
    char dir[128];
    if (!make_temp_dir(dir, sizeof dir)) { return false; }
    int n = snprintf(cap->path, sizeof cap->path, "%s/log.txt", dir);
    if (n <= 0 || (size_t)n >= sizeof cap->path) { return false; }
    cap->fd = open(cap->path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (cap->fd < 0) { return false; }
    firc_log_set_fd(cap->fd);
    return true;
}

static char *log_capture_stop(log_capture_t *cap) {
    firc_log_set_fd(STDOUT_FILENO);
    if (cap->fd >= 0) {
        (void)close(cap->fd);
        cap->fd = -1;
    }
    return read_all_file(cap->path);
}

static bool line_has_after(const char *log, const char *first, const char *second) {
    if (log == NULL || first == NULL || second == NULL) { return false; }
    const char *p = log;
    while ((p = strstr(p, first)) != NULL) {
        const char *nl = strchr(p, '\n');
        const char *q = strstr(p, second);
        if (q != NULL && (nl == NULL || q < nl)) { return true; }
        p += strlen(first);
    }
    return false;
}

/* ---- document builders (test-only; P1 parses/compiles/accounts) --------- */

static char *minimal_doc(const char *name, int variant) {
    char tmp[512];
    int n = snprintf(tmp, sizeof tmp,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"%s\"},\"assets\":{},"
                     "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                     "\"stages\":[{\"kind\":\"split\",\"pos\":\"%d\"}]}]}}",
                     name, variant);
    if (n <= 0 || (size_t)n >= sizeof tmp) { return NULL; }
    char *out = malloc((size_t)n + 1u);
    if (out != NULL) { memcpy(out, tmp, (size_t)n + 1u); }
    return out;
}

/* Max-metadata document with two hex assets of raw1/raw2 bytes. */
static char *two_asset_maxmeta_doc(size_t raw1, size_t raw2, int variant) {
    size_t h1 = raw1 * 2u;
    size_t h2 = raw2 * 2u;
    size_t cap = h1 + h2 + 8192u;
    char *d = malloc(cap);
    if (d == NULL) { return NULL; }
    char *p = d;
    int n = snprintf(p, cap, "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                             "\"metadata\":{\"name\":\"");
    if (n <= 0 || (size_t)n >= cap) { free(d); return NULL; }
    p += n;
    memset(p, 'n', 128);
    p += 128;
    n = snprintf(p, cap - (size_t)(p - d), "\",\"description\":\"");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    p += n;
    memset(p, 'd', 1024);
    p += 1024;
    n = snprintf(p, cap - (size_t)(p - d), "\",\"tags\":[");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    p += n;
    for (int t = 0; t < 16; t++) {
        char tag[33];
        snprintf(tag, sizeof tag, "tag%02d_abcdefghijklmnopqrstuvwxy%c", t, 'a' + (t % 26));
        if (t != 0) { *p++ = ','; }
        *p++ = '"';
        memcpy(p, tag, 32);
        p += 32;
        *p++ = '"';
    }
    n = snprintf(p, cap - (size_t)(p - d), "]}," "\"assets\":{\"a\":\"hex:");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    p += n;
    for (size_t i = 0; i < h1; i++) { *p++ = (i & 1u) ? '1' : '4'; }
    n = snprintf(p, cap - (size_t)(p - d), "\",\"b\":\"hex:");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    p += n;
    for (size_t i = 0; i < h2; i++) { *p++ = (i & 1u) ? '2' : '4'; }
    n = snprintf(p, cap - (size_t)(p - d),
                 "\"},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                 "\"stages\":[{\"kind\":\"fake\",\"blob\":\"a\",\"tcp_seq\":%d},"
                 "{\"kind\":\"fake\",\"blob\":\"b\"},"
                 "{\"kind\":\"split\",\"pos\":\"1\"}]}]}}",
                 variant);
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    return d;
}

/* Solve a max-metadata document whose unified per-strategy accounting is exactly target. */
static char *doc_with_accounted_target(size_t target, int variant, size_t *out_raw1,
                                       size_t *out_raw2) {
    firc_strategy_error_t err;
    char *probe = two_asset_maxmeta_doc(1, 1, variant);
    if (probe == NULL) { return NULL; }
    firc_d2_strategy_t *s = NULL;
    if (firc_d2_strategy_compile(probe, strlen(probe), &s, &err) != FIRC_OK) {
        free(probe);
        return NULL;
    }
    size_t base = firc_d2_strategy_resident_bytes(s);
    firc_d2_strategy_free(s);
    free(probe);
    if (base >= target) { return NULL; }
    size_t delta = target - base;
    size_t raw1 = 1u + delta;
    size_t raw2 = 1u;
    if (raw1 > 60000u) {
        size_t excess = raw1 - 60000u;
        raw1 = 60000u;
        raw2 = 1u + excess;
    }
    if (raw2 > 60000u) { return NULL; }
    char *doc = two_asset_maxmeta_doc(raw1, raw2, variant);
    if (doc == NULL) { return NULL; }
    s = NULL;
    if (firc_d2_strategy_compile(doc, strlen(doc), &s, &err) != FIRC_OK) {
        free(doc);
        return NULL;
    }
    size_t got = firc_d2_strategy_resident_bytes(s);
    firc_d2_strategy_free(s);
    if (got != target) {
        free(doc);
        return NULL;
    }
    if (out_raw1 != NULL) { *out_raw1 = raw1; }
    if (out_raw2 != NULL) { *out_raw2 = raw2; }
    return doc;
}

/* ---- JSON contract helpers --------------------------------------------- */

static bool cjson_bool_like(const cJSON *j) {
    return cJSON_IsTrue(j) || cJSON_IsFalse(j);
}

static bool strategy_types_ok(const cJSON *o) {
    if (!cJSON_IsObject(o)) { return false; }
    static const char *const keys[] = {
        "id", "engine", "name", "description", "tags", "protocols", "source", "valid", "compatible",
        "unavailableReason",
    };
    size_t n = 0;
    for (const cJSON *c = o->child; c != NULL; c = c->next) {
        if (n >= sizeof keys / sizeof keys[0] || c->string == NULL || strcmp(c->string, keys[n]) != 0) {
            return false;
        }
        n++;
    }
    if (n != sizeof keys / sizeof keys[0]) { return false; }
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(o, "id");
    if (!cJSON_IsString(id) || strlen(id->valuestring) != FIRC_STRATEGY_ID_LEN) { return false; }
    const char *idv = id->valuestring;
    if (strncmp(idv, "d1:", 3) != 0 && strncmp(idv, "d2:", 3) != 0) { return false; }
    for (size_t i = 3; i < FIRC_STRATEGY_ID_LEN; i++) {
        char c = idv[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { return false; }
    }
    const cJSON *engine = cJSON_GetObjectItemCaseSensitive(o, "engine");
    if (!cJSON_IsString(engine) ||
        (strcmp(engine->valuestring, "desync1") != 0 && strcmp(engine->valuestring, "desync2") != 0)) {
        return false;
    }
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(o, "name");
    const cJSON *description = cJSON_GetObjectItemCaseSensitive(o, "description");
    if (!cJSON_IsString(name) || !cJSON_IsString(description)) { return false; }
    const cJSON *tags = cJSON_GetObjectItemCaseSensitive(o, "tags");
    if (!cJSON_IsArray(tags)) { return false; }
    const cJSON *tag = NULL;
    cJSON_ArrayForEach(tag, tags) {
        if (!cJSON_IsString(tag)) { return false; }
    }
    const cJSON *protocols = cJSON_GetObjectItemCaseSensitive(o, "protocols");
    if (!cJSON_IsArray(protocols)) { return false; }
    int last_rank = -1;
    const cJSON *proto = NULL;
    cJSON_ArrayForEach(proto, protocols) {
        if (!cJSON_IsString(proto)) { return false; }
        int rank = -1;
        if (strcmp(proto->valuestring, "tcp") == 0) { rank = 0; }
        else if (strcmp(proto->valuestring, "quic") == 0) { rank = 1; }
        else if (strcmp(proto->valuestring, "udp") == 0) { rank = 2; }
        else { return false; }
        if (rank <= last_rank) { return false; }
        last_rank = rank;
    }
    const cJSON *source = cJSON_GetObjectItemCaseSensitive(o, "source");
    if (!cJSON_IsString(source) ||
        (strcmp(source->valuestring, "builtin-d1") != 0 &&
         strcmp(source->valuestring, "external-d2") != 0)) {
        return false;
    }
    if (!cjson_bool_like(cJSON_GetObjectItemCaseSensitive(o, "valid"))) { return false; }
    if (!cjson_bool_like(cJSON_GetObjectItemCaseSensitive(o, "compatible"))) { return false; }
    if (!cJSON_IsString(cJSON_GetObjectItemCaseSensitive(o, "unavailableReason"))) { return false; }
    return true;
}

static int rank_proto(const char *token) {
    if (strcmp(token, "tcp") == 0) { return 0; }
    if (strcmp(token, "quic") == 0) { return 1; }
    if (strcmp(token, "udp") == 0) { return 2; }
    return -1;
}

static bool tags_contain(const cJSON *tags, const char *needle) {
    const cJSON *t = NULL;
    cJSON_ArrayForEach(t, tags) {
        if (cJSON_IsString(t) && strcmp(t->valuestring, needle) == 0) { return true; }
    }
    return false;
}

static bool strategy_json_matches(const cJSON *item, const firc_snapshot_entry_t *e) {
    if (!strategy_types_ok(item)) { return false; }
    const char *want_engine = e->engine == FIRC_ENGINE_DESYNC1 ? "desync1" : "desync2";
    const char *want_source = e->source == FIRC_SOURCE_BUILTIN_D1 ? "builtin-d1" : "external-d2";
    if (strcmp(cJSON_GetObjectItemCaseSensitive(item, "id")->valuestring, e->id) != 0) { return false; }
    if (strcmp(cJSON_GetObjectItemCaseSensitive(item, "engine")->valuestring, want_engine) != 0) {
        return false;
    }
    if (strcmp(cJSON_GetObjectItemCaseSensitive(item, "name")->valuestring,
               e->name != NULL ? e->name : "") != 0) {
        return false;
    }
    if (strcmp(cJSON_GetObjectItemCaseSensitive(item, "description")->valuestring,
               e->description != NULL ? e->description : "") != 0) {
        return false;
    }
    if (strcmp(cJSON_GetObjectItemCaseSensitive(item, "source")->valuestring, want_source) != 0) {
        return false;
    }
    const cJSON *valid = cJSON_GetObjectItemCaseSensitive(item, "valid");
    const cJSON *compat = cJSON_GetObjectItemCaseSensitive(item, "compatible");
    if ((cJSON_IsTrue(valid) ? 1 : 0) != (e->valid ? 1 : 0)) { return false; }
    if ((cJSON_IsTrue(compat) ? 1 : 0) != (e->compatible ? 1 : 0)) { return false; }
    if (strcmp(cJSON_GetObjectItemCaseSensitive(item, "unavailableReason")->valuestring,
               e->unavailable_reason) != 0) {
        return false;
    }
    const cJSON *tags = cJSON_GetObjectItemCaseSensitive(item, "tags");
    bool d1_noop = e->source == FIRC_SOURCE_BUILTIN_D1 && e->engine == FIRC_ENGINE_DESYNC1 &&
                   e->d1.slot == 0;
    bool input_has_noop = false;
    for (size_t i = 0; e->tags != NULL && i < e->n_tags; i++) {
        if (e->tags[i] != NULL && strcmp(e->tags[i], "noop") == 0) { input_has_noop = true; }
    }
    bool expect_noop_tag = d1_noop && !input_has_noop;
    size_t want_tags = e->n_tags + (expect_noop_tag ? 1u : 0u);
    if ((size_t)cJSON_GetArraySize(tags) != want_tags) { return false; }
    for (size_t i = 0; e->tags != NULL && i < e->n_tags; i++) {
        const cJSON *tag_item = cJSON_GetArrayItem(tags, (int)i);
        if (tag_item == NULL || tag_item->valuestring == NULL || e->tags[i] == NULL) {
            return false;
        }
        if (strcmp(tag_item->valuestring, e->tags[i]) != 0) { return false; }
    }
    if (expect_noop_tag) {
        if (strcmp(cJSON_GetArrayItem(tags, (int)e->n_tags)->valuestring, "noop") != 0) { return false; }
    }
    if (tags_contain(tags, "noop") && !d1_noop) { return false; }
    const cJSON *protocols = cJSON_GetObjectItemCaseSensitive(item, "protocols");
    size_t want_protos = ((e->protocols & FIRC_PROTO_TCP) != 0 ? 1u : 0u) +
                         ((e->protocols & FIRC_PROTO_QUIC) != 0 ? 1u : 0u) +
                         ((e->protocols & FIRC_PROTO_UDP) != 0 ? 1u : 0u);
    if ((size_t)cJSON_GetArraySize(protocols) != want_protos) { return false; }
    int want_rank = -1;
    for (size_t i = 0; i < want_protos; i++) {
        int r = rank_proto(cJSON_GetArrayItem(protocols, (int)i)->valuestring);
        if (r <= want_rank) { return false; }
        want_rank = r;
    }
    return true;
}

static int test_fold_cmp(const char *a, const char *b) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (;;) {
        unsigned char ca = *pa;
        unsigned char cb = *pb;
        if (ca >= 'A' && ca <= 'Z') { ca = (unsigned char)(ca - 'A' + 'a'); }
        if (cb >= 'A' && cb <= 'Z') { cb = (unsigned char)(cb - 'A' + 'a'); }
        if (ca != cb) { return ca < cb ? -1 : 1; }
        if (ca == 0) { return 0; }
        pa++;
        pb++;
    }
}

static int test_view_cmp(const void *pa, const void *pb) {
    const firc_snapshot_entry_t *const *a = pa;
    const firc_snapshot_entry_t *const *b = pb;
    const char *na = (*a)->name != NULL ? (*a)->name : "";
    const char *nb = (*b)->name != NULL ? (*b)->name : "";
    int c = test_fold_cmp(na, nb);
    if (c != 0) { return c; }
    c = strcmp(na, nb);
    if (c != 0) { return c < 0 ? -1 : 1; }
    c = strcmp((*a)->id, (*b)->id);
    return c < 0 ? -1 : (c > 0 ? 1 : 0);
}

/* ---- HTTP test harness -------------------------------------------------- */

typedef struct api_server {
    firc_loop_t *loop;
    firc_httpd_t *unix_http;
    firc_httpd_t *tcp_http;
    firc_auth_ctx_t auth;
    firc_config_t cfg;
    firc_app_t *app;
    firc_system_ctx_t system_ctx;
    firc_groups_ctx_t groups_ctx;
    firc_tunnels_ctx_t tunnels_ctx;
    firc_capture_ctx_t capture_ctx;
    firc_update_api_ctx_t update_ctx;
    pthread_t thread;
    bool running;
    char dir[128];
    char sock_path[176];
    char shadow_path[176];
    char passwd_path[176];
    char token[FIRC_JWT_MAX_TOKEN];
    uint16_t tcp_port;
} api_server_t;

static const char *auth_dir_fn(void *ud) { return ud; }

/* Same registration order as main.c, including the PR-2 strategies route. */
static bool register_full_routes(firc_httpd_t *h, api_server_t *s, const firc_snapshot_t *snap) {
    firc_system_register_routes(h, &s->system_ctx);
    firc_groups_register_routes(h, &s->groups_ctx);
    firc_tunnels_register_routes(h, &s->tunnels_ctx);
    firc_strategies_register_routes(h, snap);
    firc_capture_register_routes(h, &s->capture_ctx);
    firc_update_register_routes(h, &s->update_ctx);
    if (firc_httpd_route(h, "GET", "/api/v1/auth", firc_auth_status_handler, &s->auth) != FIRC_OK) {
        return false;
    }
    if (firc_httpd_route(h, "POST", "/api/v1/auth", firc_auth_login_handler, &s->auth) != FIRC_OK) {
        return false;
    }
    return true;
}

static void *server_loop_main(void *ud) {
    (void)firc_loop_run(ud);
    return NULL;
}

static uint16_t pick_free_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { return 0; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    uint16_t port = 0;
    socklen_t sl = sizeof sa;
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0 &&
        getsockname(fd, (struct sockaddr *)&sa, &sl) == 0) {
        port = ntohs(sa.sin_port);
    }
    (void)close(fd);
    return port;
}

static void server_stop(api_server_t *s) {
    if (s->running) {
        firc_loop_stop(s->loop);
        (void)pthread_join(s->thread, NULL);
        s->running = false;
    }
    firc_httpd_destroy(s->tcp_http);
    s->tcp_http = NULL;
    firc_httpd_destroy(s->unix_http);
    s->unix_http = NULL;
    if (s->app != NULL) {
        firc_app_destroy(s->app);
        s->app = NULL;
        firc_config_clear(&s->cfg);
    }
    firc_loop_destroy(s->loop);
    s->loop = NULL;
    if (s->sock_path[0] != '\0') { (void)unlink(s->sock_path); }
}

static bool server_start_impl(api_server_t *s, const firc_snapshot_t *snap, bool with_tcp,
                              bool full_routes) {
    memset(s, 0, sizeof *s);
    s->auth.state_dir = auth_dir_fn;
    if (!make_temp_dir(s->dir, sizeof s->dir)) { return false; }
    int n = snprintf(s->sock_path, sizeof s->sock_path, "%s/api.sock", s->dir);
    if (n <= 0 || (size_t)n >= sizeof s->sock_path) { return false; }
    n = snprintf(s->shadow_path, sizeof s->shadow_path, "%s/shadow", s->dir);
    if (n <= 0 || (size_t)n >= sizeof s->shadow_path) { return false; }
    n = snprintf(s->passwd_path, sizeof s->passwd_path, "%s/passwd", s->dir);
    if (n <= 0 || (size_t)n >= sizeof s->passwd_path) { return false; }
    char shadow[256];
    n = snprintf(shadow, sizeof shadow, "admin:%s:19000:0:99999:7:::\n", HASH);
    if (n <= 0 || (size_t)n >= sizeof shadow) { return false; }
    if (!write_text_file(s->shadow_path, shadow)) { return false; }
    if (!write_text_file(s->passwd_path, "admin:x:19000:0:99999:7:::\n")) { return false; }
    if (firc_auth_authenticate_from(s->shadow_path, s->passwd_path, s->dir, "admin", "hunter2",
                                    s->token, sizeof s->token) != FIRC_OK) {
        return false;
    }
    s->auth.ud = s->dir;
    s->auth.shadow_path = s->shadow_path;
    s->auth.passwd_path = s->passwd_path;
    if (firc_loop_create(&s->loop) != FIRC_OK) { return false; }
    if (full_routes) {
        if (firc_config_init_defaults(&s->cfg) != FIRC_OK) { return false; }
        firc_app_deps_t app_deps = {.cfg = &s->cfg, .loop = s->loop};
        s->app = firc_app_create(&app_deps);
        if (s->app == NULL) { return false; }
        s->groups_ctx.app = s->app;
    }
    if (firc_httpd_create(s->loop, &s->unix_http) != FIRC_OK) { return false; }
    if (full_routes) {
        if (!register_full_routes(s->unix_http, s, snap)) { return false; }
    } else {
        firc_strategies_register_routes(s->unix_http, snap);
    }
    if (firc_httpd_listen_unix(s->unix_http, s->sock_path) != FIRC_OK) { return false; }
    if (with_tcp) {
        if (firc_httpd_create(s->loop, &s->tcp_http) != FIRC_OK) { return false; }
        if (full_routes) {
            if (!register_full_routes(s->tcp_http, s, snap)) { return false; }
        } else {
            firc_strategies_register_routes(s->tcp_http, snap);
        }
        firc_httpd_set_middleware(s->tcp_http, firc_auth_middleware, &s->auth);
        s->tcp_port = pick_free_port();
        if (s->tcp_port == 0 ||
            firc_httpd_listen_tcp(s->tcp_http, "127.0.0.1", s->tcp_port) != FIRC_OK) {
            return false;
        }
    }
    if (pthread_create(&s->thread, NULL, server_loop_main, s->loop) != 0) { return false; }
    s->running = true;
    return true;
}

static bool server_start(api_server_t *s, const firc_snapshot_t *snap, bool with_tcp) {
    return server_start_impl(s, snap, with_tcp, false);
}

static bool server_start_full(api_server_t *s, const firc_snapshot_t *snap, bool with_tcp) {
    return server_start_impl(s, snap, with_tcp, true);
}

static int connect_unix_path(const char *path) {
    for (int i = 0; i < 100; i++) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) { return -1; }
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        if (strlen(path) >= sizeof sa.sun_path) {
            (void)close(fd);
            return -1;
        }
        memcpy(sa.sun_path, path, strlen(path) + 1u);
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) { return fd; }
        (void)close(fd);
        struct timespec ts = {0, 10000000};
        nanosleep(&ts, NULL);
    }
    return -1;
}

static int connect_tcp_port(uint16_t port) {
    for (int i = 0; i < 100; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { return -1; }
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) { return fd; }
        (void)close(fd);
        struct timespec ts = {0, 10000000};
        nanosleep(&ts, NULL);
    }
    return -1;
}

static bool send_all_bytes(int fd, const char *buf, size_t len) {
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    while (len > 0) {
        ssize_t n = send(fd, buf, len, flags);
        if (n <= 0) { return false; }
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

typedef struct http_answer {
    int status;
    char *body;
    size_t body_len;
    cJSON *json;
} http_answer_t;

static void answer_free(http_answer_t *a) {
    free(a->body);
    cJSON_Delete(a->json);
    memset(a, 0, sizeof *a);
}

static bool http_do_body(api_server_t *s, bool use_tcp, const char *method, const char *path,
                         bool with_auth, const char *req_body, http_answer_t *ans) {
    memset(ans, 0, sizeof *ans);
    int fd = use_tcp ? connect_tcp_port(s->tcp_port) : connect_unix_path(s->sock_path);
    if (fd < 0) { return false; }
    struct timeval tv = {5, 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char authz[FIRC_JWT_MAX_TOKEN + 48] = "";
    if (with_auth) {
        int an = snprintf(authz, sizeof authz, "Authorization: Bearer %s\r\n", s->token);
        if (an <= 0 || (size_t)an >= sizeof authz) {
            (void)close(fd);
            return false;
        }
    }
    size_t body_len = req_body != NULL ? strlen(req_body) : 0u;
    char req[2048];
    int rn = snprintf(req, sizeof req,
                      "%s %s HTTP/1.1\r\nHost: x\r\n%sContent-Type: application/json\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                      method, path, authz, body_len);
    if (rn <= 0 || (size_t)rn >= sizeof req || !send_all_bytes(fd, req, (size_t)rn) ||
        (body_len > 0 && !send_all_bytes(fd, req_body, body_len))) {
        (void)close(fd);
        return false;
    }
    size_t cap = 4096;
    size_t len = 0;
    char *raw = malloc(cap);
    if (raw == NULL) {
        (void)close(fd);
        return false;
    }
    for (;;) {
        if (len + 1u >= cap) {
            if (cap > SIZE_MAX / 2u) { break; }
            cap *= 2u;
            char *grown = realloc(raw, cap);
            if (grown == NULL) {
                free(raw);
                (void)close(fd);
                return false;
            }
            raw = grown;
        }
        ssize_t n = recv(fd, raw + len, cap - len - 1u, 0);
        if (n <= 0) { break; }
        len += (size_t)n;
    }
    (void)close(fd);
    raw[len] = '\0';
    char *sep = strstr(raw, "\r\n\r\n");
    int status = 0;
    if (sep == NULL || sscanf(raw, "HTTP/1.1 %d", &status) != 1) {
        free(raw);
        return false;
    }
    size_t hdr = (size_t)(sep - raw) + 4u;
    size_t blen = len - hdr;
    if (blen > (size_t)16u * 1024u * 1024u) {
        free(raw);
        return false;
    }
    char *body = malloc(blen + 1u);
    if (body == NULL) {
        free(raw);
        return false;
    }
    memcpy(body, raw + hdr, blen);
    body[blen] = '\0';
    free(raw);
    ans->status = status;
    ans->body = body;
    ans->body_len = blen;
    ans->json = cJSON_ParseWithLength(body, blen);
    return true;
}

static bool http_do(api_server_t *s, bool use_tcp, const char *method, const char *path, bool with_auth,
                    http_answer_t *ans) {
    return http_do_body(s, use_tcp, method, path, with_auth, NULL, ans);
}

static size_t json_view_length(const firc_snapshot_entry_t *entry) {
    cJSON *root = cJSON_CreateObject();
    cJSON *arr = cJSON_CreateArray();
    if (root == NULL || arr == NULL || !cJSON_AddItemToObject(root, "strategies", arr)) {
        cJSON_Delete(root);
        return 0;
    }
    cJSON *item = firc_strategy_json(entry);
    if (item == NULL || !cJSON_AddItemToArray(arr, item)) {
        cJSON_Delete(item);
        cJSON_Delete(root);
        return 0;
    }
    char *text = firc_json_dump(root);
    size_t len = text != NULL ? strlen(text) : 0;
    free(text);
    cJSON_Delete(root);
    return len;
}

/* ---- tests -------------------------------------------------------------- */

TEST d1_only_host_contract_and_json(void) {
    char parent[128];
    ASSERT(make_temp_dir(parent, sizeof parent));
    char missing[192];
    int mn = snprintf(missing, sizeof missing, "%s/missing", parent);
    ASSERT(mn > 0 && (size_t)mn < sizeof missing);

    firc_strategy_snapshot_host_t *host = firc_strategy_snapshot_host_load(missing);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = firc_strategy_snapshot_host_snapshot(host);
    ASSERT(snap != NULL);
    ASSERT_EQ(71u, snap->count);
    ASSERT_EQ(71u, firc_strategy_snapshot_host_count(host));

    unsigned tcp_seen[46] = {0};
    unsigned quic_seen[25] = {0};
    size_t tcp_entries = 0, quic_entries = 0, noop = 0, golden = 0, quic_named = 0;
    const firc_snapshot_entry_t *tcp0 = NULL, *quic0 = NULL, *tcp24 = NULL, *quic24 = NULL;
    const char *prev_id = "";
    for (size_t i = 0; i < snap->count; i++) {
        const firc_snapshot_entry_t *e = firc_strategy_snapshot_host_at(host, i);
        ASSERT(e == &snap->entries[i]);
        ASSERT(strcmp(prev_id, e->id) < 0);
        prev_id = e->id;
        ASSERT_EQ((int)FIRC_SOURCE_BUILTIN_D1, (int)e->source);
        ASSERT_EQ((int)FIRC_ENGINE_DESYNC1, (int)e->engine);
        ASSERT(e->valid && e->compatible);
        ASSERT_STR_EQ("", e->unavailable_reason);
        ASSERT((e->protocols & FIRC_PROTO_UDP) == 0);
        if (e->protocols == FIRC_PROTO_TCP) {
            tcp_entries++;
            ASSERT_EQ((uint8_t)FIRC_PROTO_TCP, e->d1.protocols);
            ASSERT(e->d1.slot <= 45u);
            tcp_seen[e->d1.slot]++;
            if (e->d1.slot == 0) {
                tcp0 = e;
                noop++;
                ASSERT_STR_EQ("None (TCP)", e->name);
            } else {
                golden++;
            }
        } else {
            ASSERT_EQ((uint32_t)FIRC_PROTO_QUIC, e->protocols);
            quic_entries++;
            ASSERT_EQ((uint8_t)FIRC_PROTO_QUIC, e->d1.protocols);
            ASSERT(e->d1.slot <= 24u);
            quic_seen[e->d1.slot]++;
            if (e->d1.slot == 0) {
                quic0 = e;
                noop++;
                ASSERT_STR_EQ("None (QUIC)", e->name);
            } else {
                quic_named++;
            }
        }
        ASSERT(firc_strategy_snapshot_host_find(host, e->id) == e);
    }
    ASSERT_EQ(46u, tcp_entries);
    ASSERT_EQ(25u, quic_entries);
    ASSERT_EQ(45u, golden);
    ASSERT_EQ(24u, quic_named);
    ASSERT_EQ(2u, noop);
    for (unsigned s = 0; s <= 45; s++) { ASSERT_EQ(1u, tcp_seen[s]); }
    for (unsigned s = 0; s <= 24; s++) { ASSERT_EQ(1u, quic_seen[s]); }
    ASSERT(tcp0 != NULL && quic0 != NULL);
    /* The host snapshot keeps P1 metadata; "noop" is added only in the API view. */
    ASSERT_EQ(3u, tcp0->n_tags);
    ASSERT_EQ(3u, quic0->n_tags);
    ASSERT_STR_EQ("d1:259bea637e64e6d3af65d7fe4b0ad5cf0dd9f50f9f21f89501931755ae5b650b", tcp0->id);
    ASSERT_STR_EQ("d1:785db20edb9c978cfbba7a2de2d11efa313bdc19034321fe289e23d045119227", quic0->id);
    ASSERT(firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_TCP, 0) == tcp0);
    ASSERT(firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_QUIC, 0) == quic0);
    tcp24 = firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_TCP, 24);
    quic24 = firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_QUIC, 24);
    ASSERT(tcp24 != NULL && quic24 != NULL && tcp24 != quic24);
    ASSERT_EQ((uint32_t)FIRC_PROTO_TCP, tcp24->protocols);
    ASSERT_EQ((uint32_t)FIRC_PROTO_QUIC, quic24->protocols);
    ASSERT_STR_EQ("Golden #24", tcp24->name);
    ASSERT_STR_EQ("QUIC #24", quic24->name);
    ASSERT(firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_TCP, 45) != NULL);
    ASSERT(firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_QUIC, 25) == NULL);
    ASSERT(firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_TCP, 46) == NULL);
    ASSERT(firc_strategy_snapshot_host_find_d1(host, 0, 0) == NULL);
    ASSERT(firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_UDP, 0) == NULL);
    ASSERT(firc_strategy_snapshot_host_find_d1(host, FIRC_PROTO_TCP | FIRC_PROTO_QUIC, 0) == NULL);
    ASSERT(firc_strategy_snapshot_host_find(host, NULL) == NULL);
    ASSERT(firc_strategy_snapshot_host_find(host, "d1:not-a-real-id") == NULL);
    ASSERT(firc_strategy_snapshot_host_at(host, 71) == NULL);
    ASSERT(firc_strategy_json(NULL) == NULL);

    api_server_t srv;
    ASSERT(server_start(&srv, snap, false));
    http_answer_t ans;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL && cJSON_IsObject(ans.json));
    ASSERT(ans.json->child != NULL && ans.json->child->next == NULL);
    ASSERT_STR_EQ("strategies", ans.json->child->string);
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(ans.json, "strategies");
    ASSERT(cJSON_IsArray(arr));
    ASSERT_EQ(71, cJSON_GetArraySize(arr));

    const firc_snapshot_entry_t **expected = malloc(71u * sizeof *expected);
    ASSERT(expected != NULL);
    for (size_t i = 0; i < 71u; i++) { expected[i] = firc_strategy_snapshot_host_at(host, i); }
    qsort(expected, 71u, sizeof *expected, test_view_cmp);
    size_t idx = 0;
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, arr) {
        ASSERT(idx < 71u);
        ASSERT(strategy_json_matches(item, expected[idx]));
        const firc_snapshot_entry_t *e = expected[idx];
        const cJSON *tags = cJSON_GetObjectItemCaseSensitive(item, "tags");
        if (e->d1.slot == 0) { ASSERT(tags_contain(tags, "noop")); }
        else { ASSERT(!tags_contain(tags, "noop")); }
        const cJSON *protos = cJSON_GetObjectItemCaseSensitive(item, "protocols");
        ASSERT_EQ(1, cJSON_GetArraySize(protos));
        const char *token = cJSON_GetArrayItem(protos, 0)->valuestring;
        ASSERT_STR_EQ(e->protocols == FIRC_PROTO_TCP ? "tcp" : "quic", token);
        ASSERT(strcmp(token, "udp") != 0);
        idx++;
    }
    ASSERT_EQ(71u, idx);
    free(expected);
    answer_free(&ans);
    server_stop(&srv);
    firc_strategy_snapshot_host_free(host);

    /* A directory path that cannot be opened (regular file here) yields D1-only with a warning. */
    char notdir[192];
    int nn = snprintf(notdir, sizeof notdir, "%s/notdir", parent);
    ASSERT(nn > 0 && (size_t)nn < sizeof notdir);
    ASSERT(write_text_file(notdir, "not a directory"));
    log_capture_t cap;
    ASSERT(log_capture_start(&cap));
    firc_strategy_snapshot_host_t *host2 = firc_strategy_snapshot_host_load(notdir);
    char *log = log_capture_stop(&cap);
    ASSERT(host2 != NULL);
    ASSERT(log != NULL);
    ASSERT_EQ(71u, firc_strategy_snapshot_host_count(host2));
    ASSERT(strstr(log, "cannot open directory") != NULL);
    ASSERT(strstr(log, "built-in Desync1 strategies only") != NULL);
    free(log);
    firc_strategy_snapshot_host_free(host2);
    tmpdirs_sweep();
    PASS();
}

TEST d2_loader_compat_and_invalid_docs(void) {
    char dir[128];
    ASSERT(make_temp_dir(dir, sizeof dir));
    ASSERT(write_in_dir(dir, "00-valid-a.json", DOC_A));
    ASSERT(write_in_dir(dir, "01-valid-b.json", DOC_B));
    ASSERT(write_in_dir(dir, "02-missing-name.json", DOC_MISSING_NAME));
    ASSERT(write_in_dir(dir, "03-unknown-field.json", DOC_UNKNOWN_FIELD));
    ASSERT(write_in_dir(dir, "04-bad-json.json", DOC_BAD_JSON));
    char trailing[2048];
    int tn = snprintf(trailing, sizeof trailing, "%s trailing", DOC_A);
    ASSERT(tn > 0 && (size_t)tn < sizeof trailing);
    ASSERT(write_in_dir(dir, "05-trailing.json", trailing));
    ASSERT(write_in_dir(dir, "06-nul.json", DOC_NUL));
    ASSERT(write_in_dir(dir, "07-dup-a.json", DOC_A));
    char *hidden = minimal_doc("Hidden", 77);
    ASSERT(hidden != NULL);
    ASSERT(write_in_dir(dir, ".hidden.json", hidden));
    free(hidden);
    char *sym_path = join_path(dir, "09-symlink.json");
    ASSERT(sym_path != NULL);
    ASSERT_EQ(0, symlink("00-valid-b.json", sym_path));
    free(sym_path);
    char *dir_json_path = join_path(dir, "10-dir.json");
    ASSERT(dir_json_path != NULL);
    ASSERT_EQ(0, mkdir(dir_json_path, 0700));
    free(dir_json_path);
    ASSERT(write_in_dir(dir, "11-ignore.txt", DOC_A));

    log_capture_t cap;
    ASSERT(log_capture_start(&cap));
    firc_strategy_snapshot_host_t *host = firc_strategy_snapshot_host_load(dir);
    char *log = log_capture_stop(&cap);
    ASSERT(host != NULL);
    ASSERT(log != NULL);
    ASSERT_EQ(73u, firc_strategy_snapshot_host_count(host));
    const firc_snapshot_t *snap = firc_strategy_snapshot_host_snapshot(host);
    ASSERT(snap != NULL);

    size_t d1 = 0, d2 = 0;
    bool found_a = false, found_b = false;
    const char *prev = "";
    for (size_t i = 0; i < snap->count; i++) {
        const firc_snapshot_entry_t *e = &snap->entries[i];
        ASSERT(strcmp(prev, e->id) < 0);
        prev = e->id;
        if (e->source == FIRC_SOURCE_BUILTIN_D1) {
            d1++;
            ASSERT(e->valid && e->compatible);
            ASSERT_STR_EQ("", e->unavailable_reason);
        } else {
            d2++;
            ASSERT_EQ((int)FIRC_ENGINE_DESYNC2, (int)e->engine);
            ASSERT(e->valid);
            ASSERT_EQ((uint32_t)FIRC_PROTO_TCP, e->protocols);
            if (strcmp(e->name, "Strategy A") == 0) {
                found_a = true;
                ASSERT(e->compatible);
                ASSERT_STR_EQ("", e->unavailable_reason);
                ASSERT_STR_EQ("first", e->description);
                ASSERT_EQ(2u, e->n_tags);
                ASSERT_STR_EQ("one", e->tags[0]);
                ASSERT_STR_EQ("two", e->tags[1]);
            } else if (strcmp(e->name, "Strategy B") == 0) {
                found_b = true;
                ASSERT(!e->compatible);
                ASSERT_STR_EQ(FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON, e->unavailable_reason);
                ASSERT_STR_EQ("", e->description);
                ASSERT_EQ(0u, e->n_tags);
            } else {
                ASSERT(0);
            }
            ASSERT(firc_strategy_snapshot_host_find(host, e->id) == e);
        }
    }
    ASSERT_EQ(71u, d1);
    ASSERT_EQ(2u, d2);
    ASSERT(found_a && found_b);

    ASSERT(line_has_after(log, "02-missing-name.json", "DOC_LIMIT"));
    ASSERT(line_has_after(log, "03-unknown-field.json", "DOC_LIMIT"));
    ASSERT(line_has_after(log, "04-bad-json.json", "DOC_LIMIT"));
    ASSERT(line_has_after(log, "05-trailing.json", "DOC_LIMIT"));
    ASSERT(line_has_after(log, "06-nul.json", "DOC_LIMIT"));
    ASSERT(line_has_after(log, "07-dup-a.json", "DUPLICATE"));
    ASSERT(line_has_after(log, "09-symlink.json", "symlink"));
    ASSERT(line_has_after(log, "10-dir.json", "non-regular"));
    ASSERT(strstr(log, "00-valid-a.json") == NULL);
    ASSERT(strstr(log, "01-valid-b.json") == NULL);
    const char *p02 = strstr(log, "02-missing-name.json");
    const char *p03 = strstr(log, "03-unknown-field.json");
    const char *p04 = strstr(log, "04-bad-json.json");
    const char *p05 = strstr(log, "05-trailing.json");
    const char *p06 = strstr(log, "06-nul.json");
    const char *p07 = strstr(log, "07-dup-a.json");
    const char *p09 = strstr(log, "09-symlink.json");
    const char *p10 = strstr(log, "10-dir.json");
    ASSERT(p02 != NULL && p03 != NULL && p04 != NULL && p05 != NULL && p06 != NULL && p07 != NULL &&
           p09 != NULL && p10 != NULL);
    ASSERT(p02 < p03 && p03 < p04 && p04 < p05 && p05 < p06 && p06 < p07 && p07 < p09 && p09 < p10);
    free(log);

    api_server_t srv;
    ASSERT(server_start(&srv, snap, false));
    http_answer_t ans;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL);
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(ans.json, "strategies");
    ASSERT(cJSON_IsArray(arr));
    ASSERT_EQ(73, cJSON_GetArraySize(arr));
    size_t json_d1 = 0, json_d2 = 0;
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, arr) {
        ASSERT(strategy_types_ok(item));
        const char *source = cJSON_GetObjectItemCaseSensitive(item, "source")->valuestring;
        if (strcmp(source, "builtin-d1") == 0) {
            json_d1++;
            ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(item, "compatible")));
            ASSERT_STR_EQ("", cJSON_GetObjectItemCaseSensitive(item, "unavailableReason")->valuestring);
        } else {
            json_d2++;
            ASSERT_STR_EQ("external-d2", source);
            ASSERT_STR_EQ("desync2", cJSON_GetObjectItemCaseSensitive(item, "engine")->valuestring);
            ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(item, "valid")));
            const char *nm = cJSON_GetObjectItemCaseSensitive(item, "name")->valuestring;
            if (strcmp(nm, "Strategy A") == 0) {
                ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(item, "compatible")));
                ASSERT_STR_EQ("", cJSON_GetObjectItemCaseSensitive(item, "unavailableReason")->valuestring);
            } else {
                ASSERT_STR_EQ("Strategy B", nm);
                ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(item, "compatible")));
                ASSERT_STR_EQ(FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON,
                              cJSON_GetObjectItemCaseSensitive(item, "unavailableReason")->valuestring);
            }
        }
    }
    ASSERT_EQ(71u, json_d1);
    ASSERT_EQ(2u, json_d2);
    answer_free(&ans);
    server_stop(&srv);
    firc_strategy_snapshot_host_free(host);
    tmpdirs_sweep();
    PASS();
}

TEST loader_determinism_view_sort_no_hot_reload_and_paths(void) {
    char dir1[128], dir2[128];
    ASSERT(make_temp_dir(dir1, sizeof dir1));
    ASSERT(make_temp_dir(dir2, sizeof dir2));
    char *alice = minimal_doc("alice", 1);
    char *bob_upper = minimal_doc("Bob", 2);
    char *bob_lower = minimal_doc("bob", 3);
    char *same1 = minimal_doc("same", 4);
    char *same2 = minimal_doc("same", 5);
    ASSERT(alice && bob_upper && bob_lower && same1 && same2);

    ASSERT(write_in_dir(dir1, "a.json", alice));
    ASSERT(write_in_dir(dir1, "b.json", bob_upper));
    ASSERT(write_in_dir(dir1, "c.json", bob_lower));
    ASSERT(write_in_dir(dir1, "d.json", same1));
    ASSERT(write_in_dir(dir1, "e.json", same2));
    ASSERT(write_in_dir(dir1, "f.json", DOC_A));
    ASSERT(write_in_dir(dir1, "g.json", DOC_B));

    const char *docs2[7] = {DOC_B, same2, same1, bob_lower, bob_upper, alice, DOC_A};
    static const char *const files2[7] = {"a.json", "b.json", "c.json", "d.json", "e.json", "f.json", "g.json"};
    for (size_t i = 0; i < 7; i++) { ASSERT(write_in_dir(dir2, files2[i], docs2[i])); }

    firc_strategy_snapshot_host_t *h1 = firc_strategy_snapshot_host_load(dir1);
    firc_strategy_snapshot_host_t *h2 = firc_strategy_snapshot_host_load(dir2);
    ASSERT(h1 != NULL && h2 != NULL);
    ASSERT_EQ(78u, firc_strategy_snapshot_host_count(h1));
    ASSERT_EQ(78u, firc_strategy_snapshot_host_count(h2));
    const firc_snapshot_t *s1 = firc_strategy_snapshot_host_snapshot(h1);
    const firc_snapshot_t *s2 = firc_strategy_snapshot_host_snapshot(h2);
    ASSERT(s1 != NULL && s2 != NULL);
    for (size_t i = 0; i < s1->count; i++) {
        ASSERT_STR_EQ(s1->entries[i].id, s2->entries[i].id);
        ASSERT_STR_EQ(s1->entries[i].name, s2->entries[i].name);
        if (i > 0) { ASSERT(strcmp(s1->entries[i - 1].id, s1->entries[i].id) < 0); }
    }

    /* Save internal ID order and entry pointers; GET must not mutate them. */
    size_t count = s1->count;
    char **ids_before = malloc(count * sizeof *ids_before);
    const firc_snapshot_entry_t **ptrs_before = malloc(count * sizeof *ptrs_before);
    ASSERT(ids_before != NULL && ptrs_before != NULL);
    for (size_t i = 0; i < count; i++) {
        ids_before[i] = s1->entries[i].id;
        ptrs_before[i] = &s1->entries[i];
    }

    api_server_t srv;
    ASSERT(server_start(&srv, s1, false));
    http_answer_t a1, a2, a1_again;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &a1));
    ASSERT_EQ(200, a1.status);
    ASSERT(a1.json != NULL);
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(a1.json, "strategies");
    ASSERT(cJSON_IsArray(arr));
    ASSERT_EQ((int)count, cJSON_GetArraySize(arr));

    const firc_snapshot_entry_t **expected = malloc(count * sizeof *expected);
    ASSERT(expected != NULL);
    for (size_t i = 0; i < count; i++) { expected[i] = &s1->entries[i]; }
    qsort(expected, count, sizeof *expected, test_view_cmp);
    size_t idx = 0;
    bool differs_from_id_order = false;
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, arr) {
        ASSERT(idx < count);
        ASSERT(strategy_json_matches(item, expected[idx]));
        if (strcmp(expected[idx]->id, ids_before[idx]) != 0) { differs_from_id_order = true; }
        idx++;
    }
    ASSERT_EQ(count, idx);
    ASSERT(differs_from_id_order);
    /* Specific X-02 checks: alice before Bob; Bob before bob; equal names ordered by id. */
    int pos_alice = -1, pos_Bob = -1, pos_bob = -1, pos_same_first = -1, pos_same_second = -1;
    int p = 0;
    const char *same_ids[2] = {NULL, NULL};
    cJSON_ArrayForEach(item, arr) {
        const char *name = cJSON_GetObjectItemCaseSensitive(item, "name")->valuestring;
        const char *id = cJSON_GetObjectItemCaseSensitive(item, "id")->valuestring;
        if (strcmp(name, "alice") == 0 && pos_alice < 0) { pos_alice = p; }
        if (strcmp(name, "Bob") == 0 && pos_Bob < 0) { pos_Bob = p; }
        if (strcmp(name, "bob") == 0 && pos_bob < 0) { pos_bob = p; }
        if (strcmp(name, "same") == 0) {
            if (pos_same_first < 0) { pos_same_first = p; same_ids[0] = id; }
            else if (pos_same_second < 0) { pos_same_second = p; same_ids[1] = id; }
        }
        p++;
    }
    ASSERT(pos_alice >= 0 && pos_Bob >= 0 && pos_bob >= 0);
    ASSERT(pos_alice < pos_Bob);
    ASSERT(pos_Bob < pos_bob);
    ASSERT(pos_same_first >= 0 && pos_same_second > pos_same_first);
    ASSERT(same_ids[0] != NULL && same_ids[1] != NULL);
    ASSERT(strcmp(same_ids[0], same_ids[1]) < 0);

    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &a1_again));
    ASSERT_EQ(200, a1_again.status);
    ASSERT_EQ(a1.body_len, a1_again.body_len);
    ASSERT_MEM_EQ(a1.body, a1_again.body, a1.body_len);

    for (size_t i = 0; i < count; i++) {
        ASSERT(s1->entries[i].id == ids_before[i]);
        ASSERT(&s1->entries[i] == ptrs_before[i]);
        ASSERT(firc_strategy_snapshot_host_at(h1, i) == ptrs_before[i]);
        ASSERT(firc_strategy_snapshot_host_find(h1, ids_before[i]) == ptrs_before[i]);
    }

    answer_free(&a1_again);

    /* Different file order gives identical JSON. */
    server_stop(&srv);
    ASSERT(server_start(&srv, s2, false));
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &a2));
    ASSERT_EQ(200, a2.status);
    ASSERT_EQ(a1.body_len, a2.body_len);
    ASSERT_MEM_EQ(a1.body, a2.body, a1.body_len);

    /* No hot reload: adding a file after load changes nothing until a restart. */
    char *added = minimal_doc("zzz-new", 99);
    ASSERT(added != NULL);
    ASSERT(write_in_dir(dir1, "zz-new.json", added));
    free(added);
    http_answer_t a1_after_add;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &a1_after_add));
    ASSERT_EQ(200, a1_after_add.status);
    ASSERT_EQ(a1.body_len, a1_after_add.body_len);
    ASSERT_MEM_EQ(a1.body, a1_after_add.body, a1_after_add.body_len);
    ASSERT_EQ(78u, firc_strategy_snapshot_host_count(h1));

    /* firc_strategies_dir env override and NULL-dir load (dir2 is still unchanged). */
    ASSERT_EQ(0, setenv("FIRC_STRATEGIES_DIR", dir2, 1));
    ASSERT_STR_EQ(dir2, firc_strategies_dir());
    firc_strategy_snapshot_host_t *h_env = firc_strategy_snapshot_host_load(NULL);
    ASSERT(h_env != NULL);
    ASSERT_EQ(78u, firc_strategy_snapshot_host_count(h_env));
    firc_strategy_snapshot_host_free(h_env);
    ASSERT_EQ(0, unsetenv("FIRC_STRATEGIES_DIR"));
    ASSERT_STR_EQ(FIRC_STRATEGIES_DIR, firc_strategies_dir());

    answer_free(&a2);
    answer_free(&a1_after_add);
    answer_free(&a1);
    server_stop(&srv);
    free(expected);
    free(ids_before);
    free(ptrs_before);
    free(alice);
    free(bob_upper);
    free(bob_lower);
    free(same1);
    free(same2);
    firc_strategy_snapshot_host_free(h1);
    firc_strategy_snapshot_host_free(h2);
    tmpdirs_sweep();
    PASS();
}

TEST resource_contract_32_d2_pass_and_33rd_set_limit(void) {
    char dir32[128], dir33[128];
    ASSERT(make_temp_dir(dir32, sizeof dir32));
    ASSERT(make_temp_dir(dir33, sizeof dir33));
    char *docs[33];
    memset(docs, 0, sizeof docs);
    for (int i = 0; i < 33; i++) {
        char name[32];
        snprintf(name, sizeof name, "d%02d", i);
        docs[i] = minimal_doc(name, i + 1);
        ASSERT(docs[i] != NULL);
    }
    for (int i = 0; i < 32; i++) {
        char file[32];
        snprintf(file, sizeof file, "%02d.json", i);
        ASSERT(write_in_dir(dir32, file, docs[i]));
    }
    for (int i = 0; i < 33; i++) {
        char file[32];
        snprintf(file, sizeof file, "%02d.json", i);
        ASSERT(write_in_dir(dir33, file, docs[i]));
    }

    firc_strategy_snapshot_host_t *h32 = firc_strategy_snapshot_host_load(dir32);
    ASSERT(h32 != NULL);
    ASSERT_EQ(103u, firc_strategy_snapshot_host_count(h32));
    ASSERT_EQ((size_t)FIRC_STRATEGY_MAX_D1_ENTRIES + (size_t)FIRC_STRATEGY_MAX_D2_DOCUMENTS,
              (size_t)FIRC_STRATEGY_MAX_ENTRIES);
    size_t d1 = 0, d2 = 0;
    for (size_t i = 0; i < firc_strategy_snapshot_host_count(h32); i++) {
        const firc_snapshot_entry_t *e = firc_strategy_snapshot_host_at(h32, i);
        if (e->source == FIRC_SOURCE_BUILTIN_D1) { d1++; }
        else {
            d2++;
            ASSERT(e->valid && e->compatible);
            ASSERT_STR_EQ("", e->unavailable_reason);
        }
    }
    ASSERT_EQ(71u, d1);
    ASSERT_EQ(32u, d2);

    api_server_t srv;
    ASSERT(server_start(&srv, firc_strategy_snapshot_host_snapshot(h32), false));
    http_answer_t ans;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL);
    ASSERT_EQ(103, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(ans.json, "strategies")));
    ASSERT(firc_strategy_limits_serialized_ok(ans.body_len));
    answer_free(&ans);
    server_stop(&srv);

    log_capture_t cap;
    ASSERT(log_capture_start(&cap));
    firc_strategy_snapshot_host_t *h33 = firc_strategy_snapshot_host_load(dir33);
    char *log = log_capture_stop(&cap);
    ASSERT(h33 != NULL);
    ASSERT(log != NULL);
    ASSERT_EQ(71u, firc_strategy_snapshot_host_count(h33));
    for (size_t i = 0; i < firc_strategy_snapshot_host_count(h33); i++) {
        const firc_snapshot_entry_t *e = firc_strategy_snapshot_host_at(h33, i);
        ASSERT_EQ((int)FIRC_SOURCE_BUILTIN_D1, (int)e->source);
        ASSERT(e->valid && e->compatible);
        ASSERT_STR_EQ("", e->unavailable_reason);
    }
    ASSERT(line_has_after(log, "32.json", "SET_LIMIT"));
    free(log);

    ASSERT(server_start(&srv, firc_strategy_snapshot_host_snapshot(h33), false));
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL);
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(ans.json, "strategies");
    ASSERT(cJSON_IsArray(arr));
    ASSERT_EQ(71, cJSON_GetArraySize(arr));
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, arr) {
        ASSERT_STR_EQ("builtin-d1", cJSON_GetObjectItemCaseSensitive(item, "source")->valuestring);
    }
    answer_free(&ans);
    server_stop(&srv);
    firc_strategy_snapshot_host_free(h32);
    firc_strategy_snapshot_host_free(h33);
    for (int i = 0; i < 33; i++) { free(docs[i]); }
    tmpdirs_sweep();
    PASS();
}

TEST resource_contract_doc_limit_64k_boundary_and_single_skip(void) {
    size_t raw1 = 0, raw2 = 0;
    char *exact = doc_with_accounted_target(FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES, 1, &raw1, &raw2);
    ASSERT(exact != NULL);
    firc_strategy_error_t err;
    firc_d2_strategy_t *s = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(exact, strlen(exact), &s, &err));
    ASSERT_EQ((size_t)FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES, firc_d2_strategy_resident_bytes(s));
    firc_d2_strategy_free(s);
    char *over = two_asset_maxmeta_doc(raw1, raw2 + 1u, 1);
    ASSERT(over != NULL);
    firc_d2_strategy_t sentinel = {0};
    s = &sentinel;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_d2_strategy_compile(over, strlen(over), &s, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(s == NULL);

    char dir_exact[128], dir_mixed[128];
    ASSERT(make_temp_dir(dir_exact, sizeof dir_exact));
    ASSERT(make_temp_dir(dir_mixed, sizeof dir_mixed));
    ASSERT(write_in_dir(dir_exact, "exact.json", exact));
    ASSERT(write_in_dir(dir_mixed, "00-exact.json", exact));
    ASSERT(write_in_dir(dir_mixed, "01-over.json", over));
    ASSERT(write_in_dir(dir_mixed, "02-valid.json", DOC_B));

    firc_strategy_snapshot_host_t *h_exact = firc_strategy_snapshot_host_load(dir_exact);
    ASSERT(h_exact != NULL);
    ASSERT_EQ(72u, firc_strategy_snapshot_host_count(h_exact));
    const firc_snapshot_entry_t *exact_entry = NULL;
    for (size_t i = 0; i < firc_strategy_snapshot_host_count(h_exact); i++) {
        const firc_snapshot_entry_t *e = firc_strategy_snapshot_host_at(h_exact, i);
        if (e->source == FIRC_SOURCE_EXTERNAL_D2) {
            exact_entry = e;
            ASSERT(e->valid && !e->compatible);
            ASSERT_STR_EQ(FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON, e->unavailable_reason);
        }
    }
    ASSERT(exact_entry != NULL);

    log_capture_t cap;
    ASSERT(log_capture_start(&cap));
    firc_strategy_snapshot_host_t *h_mixed = firc_strategy_snapshot_host_load(dir_mixed);
    char *log = log_capture_stop(&cap);
    ASSERT(h_mixed != NULL);
    ASSERT(log != NULL);
    ASSERT_EQ(73u, firc_strategy_snapshot_host_count(h_mixed));
    size_t d2 = 0;
    bool found_exact = false, found_b = false;
    for (size_t i = 0; i < firc_strategy_snapshot_host_count(h_mixed); i++) {
        const firc_snapshot_entry_t *e = firc_strategy_snapshot_host_at(h_mixed, i);
        if (e->source != FIRC_SOURCE_EXTERNAL_D2) { continue; }
        d2++;
        ASSERT(e->valid && !e->compatible);
        ASSERT_STR_EQ(FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON, e->unavailable_reason);
        if (strcmp(e->id, exact_entry->id) == 0) { found_exact = true; }
        if (strcmp(e->name, "Strategy B") == 0) { found_b = true; }
    }
    ASSERT_EQ(2u, d2);
    ASSERT(found_exact && found_b);
    ASSERT(line_has_after(log, "01-over.json", "DOC_LIMIT"));
    free(log);

    api_server_t srv;
    ASSERT(server_start(&srv, firc_strategy_snapshot_host_snapshot(h_mixed), false));
    http_answer_t ans;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT_EQ(73, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(ans.json, "strategies")));
    answer_free(&ans);
    server_stop(&srv);

    firc_strategy_snapshot_host_free(h_exact);
    firc_strategy_snapshot_host_free(h_mixed);
    free(exact);
    free(over);
    tmpdirs_sweep();
    PASS();
}

TEST resource_contract_set_limit_512k_boundary_and_atomic_fallback(void) {
    char *docs[32];
    memset(docs, 0, sizeof docs);
    for (int i = 0; i < 32; i++) {
        docs[i] = doc_with_accounted_target(16320u, i + 1, NULL, NULL);
        ASSERT(docs[i] != NULL);
    }
    char *over = doc_with_accounted_target(16321u, 101, NULL, NULL);
    ASSERT(over != NULL);

    char dir_exact[128], dir_over[128];
    ASSERT(make_temp_dir(dir_exact, sizeof dir_exact));
    ASSERT(make_temp_dir(dir_over, sizeof dir_over));
    for (int i = 0; i < 32; i++) {
        char file[32];
        snprintf(file, sizeof file, "%02d.json", i);
        ASSERT(write_in_dir(dir_exact, file, docs[i]));
    }
    for (int i = 0; i < 31; i++) {
        char file[32];
        snprintf(file, sizeof file, "%02d.json", i);
        ASSERT(write_in_dir(dir_over, file, docs[i]));
    }
    ASSERT(write_in_dir(dir_over, "31.json", over));

    firc_strategy_snapshot_host_t *h_exact = firc_strategy_snapshot_host_load(dir_exact);
    ASSERT(h_exact != NULL);
    ASSERT_EQ(103u, firc_strategy_snapshot_host_count(h_exact));
    size_t d2 = 0;
    for (size_t i = 0; i < firc_strategy_snapshot_host_count(h_exact); i++) {
        if (firc_strategy_snapshot_host_at(h_exact, i)->source == FIRC_SOURCE_EXTERNAL_D2) { d2++; }
    }
    ASSERT_EQ(32u, d2);

    api_server_t srv;
    ASSERT(server_start(&srv, firc_strategy_snapshot_host_snapshot(h_exact), false));
    http_answer_t ans;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL);
    ASSERT_EQ(103, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(ans.json, "strategies")));
    ASSERT(firc_strategy_limits_serialized_ok(ans.body_len));
    answer_free(&ans);
    server_stop(&srv);

    log_capture_t cap;
    ASSERT(log_capture_start(&cap));
    firc_strategy_snapshot_host_t *h_over = firc_strategy_snapshot_host_load(dir_over);
    char *log = log_capture_stop(&cap);
    ASSERT(h_over != NULL);
    ASSERT(log != NULL);
    ASSERT_EQ(71u, firc_strategy_snapshot_host_count(h_over));
    for (size_t i = 0; i < firc_strategy_snapshot_host_count(h_over); i++) {
        const firc_snapshot_entry_t *e = firc_strategy_snapshot_host_at(h_over, i);
        ASSERT_EQ((int)FIRC_SOURCE_BUILTIN_D1, (int)e->source);
    }
    ASSERT(line_has_after(log, "31.json", "SET_LIMIT"));
    free(log);

    ASSERT(server_start(&srv, firc_strategy_snapshot_host_snapshot(h_over), false));
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL);
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(ans.json, "strategies");
    ASSERT_EQ(71, cJSON_GetArraySize(arr));
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, arr) {
        ASSERT_STR_EQ("builtin-d1", cJSON_GetObjectItemCaseSensitive(item, "source")->valuestring);
    }
    answer_free(&ans);
    server_stop(&srv);

    firc_strategy_snapshot_host_free(h_exact);
    firc_strategy_snapshot_host_free(h_over);
    for (int i = 0; i < 32; i++) { free(docs[i]); }
    free(over);
    tmpdirs_sweep();
    PASS();
}

TEST resource_contract_serialized_file_limit_and_view_boundary(void) {
    char dir[128];
    ASSERT(make_temp_dir(dir, sizeof dir));
    ASSERT(write_in_dir(dir, "00-valid.json", DOC_A));
    char *big_path = join_path(dir, "big.json");
    ASSERT(big_path != NULL);
    int fd = open(big_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT(fd >= 0);
    ASSERT_EQ(0, ftruncate(fd, (off_t)(FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u)));
    ASSERT_EQ(0, close(fd));

    log_capture_t cap;
    ASSERT(log_capture_start(&cap));
    firc_strategy_snapshot_host_t *host = firc_strategy_snapshot_host_load(dir);
    char *log = log_capture_stop(&cap);
    ASSERT(host != NULL);
    ASSERT(log != NULL);
    ASSERT_EQ(72u, firc_strategy_snapshot_host_count(host));
    ASSERT(line_has_after(log, "big.json", "DOC_LIMIT"));
    free(log);
    firc_strategy_snapshot_host_free(host);
    free(big_path);

    /* Synthetic snapshot entry: checks the API view's exact P1 2 MiB boundary
     * (the limit is not reachable through valid P1 metadata alone). */
    firc_snapshot_entry_t synth;
    memset(&synth, 0, sizeof synth);
    memcpy(synth.id, "d1:", 3);
    memset(synth.id + 3, 'a', FIRC_STRATEGY_ID_LEN - 3u);
    synth.id[FIRC_STRATEGY_ID_LEN] = '\0';
    synth.engine = FIRC_ENGINE_DESYNC1;
    synth.source = FIRC_SOURCE_BUILTIN_D1;
    synth.protocols = FIRC_PROTO_TCP;
    synth.valid = true;
    synth.compatible = true;
    synth.name = "Synthetic";
    synth.description = "";
    synth.d1.protocols = FIRC_PROTO_TCP;
    synth.d1.slot = 1;
    size_t base = json_view_length(&synth);
    ASSERT(base > 0u && base < FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
    size_t desc_len = FIRC_STRATEGY_SERIALIZED_MAX_BYTES - base;
    char *desc_exact = malloc(desc_len + 1u);
    ASSERT(desc_exact != NULL);
    memset(desc_exact, 'a', desc_len);
    desc_exact[desc_len] = '\0';
    synth.description = desc_exact;
    ASSERT_EQ(FIRC_STRATEGY_SERIALIZED_MAX_BYTES, json_view_length(&synth));

    firc_snapshot_t synth_snap = {.abi_version = 1, .count = 1, .entries = &synth};
    api_server_t srv;
    ASSERT(server_start(&srv, &synth_snap, false));
    http_answer_t ans;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT_EQ(FIRC_STRATEGY_SERIALIZED_MAX_BYTES, ans.body_len);
    ASSERT(strncmp(ans.body, "{\"strategies\":[", 15u) == 0);
    ASSERT(ans.json != NULL);
    answer_free(&ans);
    server_stop(&srv);

    char *desc_over = malloc(desc_len + 2u);
    ASSERT(desc_over != NULL);
    memset(desc_over, 'a', desc_len + 1u);
    desc_over[desc_len + 1u] = '\0';
    synth.description = desc_over;
    ASSERT_EQ(FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u, json_view_length(&synth));
    ASSERT(server_start(&srv, &synth_snap, false));
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(500, ans.status);
    ASSERT(ans.json != NULL);
    ASSERT_EQ(1, cJSON_GetArraySize(ans.json));
    const cJSON *err_item = cJSON_GetObjectItemCaseSensitive(ans.json, "error");
    ASSERT(cJSON_IsString(err_item));
    ASSERT_STR_EQ("strategy catalog view limit exceeded", err_item->valuestring);
    ASSERT(strstr(ans.body, "strategies") == NULL);
    ASSERT(ans.body_len < 1024u);
    answer_free(&ans);
    server_stop(&srv);
    free(desc_exact);
    free(desc_over);
    tmpdirs_sweep();
    PASS();
}

TEST http_auth_methods_and_null_snapshot(void) {
    char parent[128];
    ASSERT(make_temp_dir(parent, sizeof parent));
    char missing[192];
    int mn = snprintf(missing, sizeof missing, "%s/missing", parent);
    ASSERT(mn > 0 && (size_t)mn < sizeof missing);
    firc_strategy_snapshot_host_t *host = firc_strategy_snapshot_host_load(missing);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = firc_strategy_snapshot_host_snapshot(host);
    ASSERT(snap != NULL);

    api_server_t srv;
    ASSERT(server_start(&srv, snap, true));
    http_answer_t unix_ans, noauth_ans, auth_ans;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &unix_ans));
    ASSERT_EQ(200, unix_ans.status);
    ASSERT(http_do(&srv, true, "GET", "/api/v1/strategies", false, &noauth_ans));
    ASSERT_EQ(401, noauth_ans.status);
    ASSERT(noauth_ans.json != NULL);
    ASSERT_STR_EQ("Unauthorized", cJSON_GetObjectItemCaseSensitive(noauth_ans.json, "error")->valuestring);
    ASSERT(http_do(&srv, true, "GET", "/api/v1/strategies", true, &auth_ans));
    ASSERT_EQ(200, auth_ans.status);
    ASSERT_EQ(unix_ans.body_len, auth_ans.body_len);
    ASSERT_MEM_EQ(unix_ans.body, auth_ans.body, unix_ans.body_len);

    static const char *const methods[] = {"POST", "PUT", "DELETE", "PATCH"};
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; i++) {
        http_answer_t m;
        ASSERT(http_do(&srv, false, methods[i], "/api/v1/strategies", false, &m));
        ASSERT_EQ(404, m.status);
        ASSERT(m.json != NULL);
        ASSERT(cJSON_GetObjectItemCaseSensitive(m.json, "strategies") == NULL);
        ASSERT(cJSON_GetObjectItemCaseSensitive(m.json, "error") != NULL);
        answer_free(&m);
    }
    answer_free(&unix_ans);
    answer_free(&noauth_ans);
    answer_free(&auth_ans);
    server_stop(&srv);

    ASSERT(server_start(&srv, NULL, false));
    http_answer_t null_ans;
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &null_ans));
    ASSERT_EQ(500, null_ans.status);
    ASSERT(null_ans.json != NULL);
    ASSERT_EQ(1, cJSON_GetArraySize(null_ans.json));
    const cJSON *err_item = cJSON_GetObjectItemCaseSensitive(null_ans.json, "error");
    ASSERT(cJSON_IsString(err_item));
    ASSERT_STR_EQ("strategy catalog is not available", err_item->valuestring);
    ASSERT(strstr(null_ans.body, "strategies") == NULL);
    answer_free(&null_ans);
    server_stop(&srv);

    firc_strategy_snapshot_host_free(host);
    tmpdirs_sweep();
    PASS();
}

TEST full_route_table_keeps_auth_and_strategies_on_both_sockets(void) {
    char parent[128];
    ASSERT(make_temp_dir(parent, sizeof parent));
    char missing[192];
    int mn = snprintf(missing, sizeof missing, "%s/missing", parent);
    ASSERT(mn > 0 && (size_t)mn < sizeof missing);
    firc_strategy_snapshot_host_t *host = firc_strategy_snapshot_host_load(missing);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = firc_strategy_snapshot_host_snapshot(host);
    ASSERT(snap != NULL);

    api_server_t srv;
    ASSERT(server_start_full(&srv, snap, true));
    http_answer_t ans;
    ASSERT(http_do(&srv, true, "GET", "/api/v1/auth", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL);
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(ans.json, "enabled")));
    answer_free(&ans);

    /* CI golden http_contract.trace step 3: POST /api/v1/auth must reach the
     * login handler (403 bad credentials), not fall off the route table (404),
     * on both listeners after the strategies route was registered first. */
    const char *bad_login = "{\"login\":\"nobody\",\"password\":\"nothing\"}";
    ASSERT(http_do_body(&srv, true, "POST", "/api/v1/auth", false, bad_login, &ans));
    ASSERT_EQ(403, ans.status);
    ASSERT(ans.json != NULL);
    ASSERT_STR_EQ("Invalid credentials",
                  cJSON_GetObjectItemCaseSensitive(ans.json, "error")->valuestring);
    answer_free(&ans);
    ASSERT(http_do_body(&srv, false, "POST", "/api/v1/auth", false, bad_login, &ans));
    ASSERT_EQ(403, ans.status);
    ASSERT(ans.json != NULL);
    ASSERT_STR_EQ("Invalid credentials",
                  cJSON_GetObjectItemCaseSensitive(ans.json, "error")->valuestring);
    answer_free(&ans);

    /* Strategies route remains reachable on both listeners in the full table. */
    ASSERT(http_do(&srv, false, "GET", "/api/v1/strategies", false, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL);
    ASSERT_EQ(71, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(ans.json, "strategies")));
    answer_free(&ans);
    ASSERT(http_do(&srv, true, "GET", "/api/v1/strategies", true, &ans));
    ASSERT_EQ(200, ans.status);
    ASSERT(ans.json != NULL);
    ASSERT_EQ(71, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(ans.json, "strategies")));
    answer_free(&ans);

    server_stop(&srv);
    firc_strategy_snapshot_host_free(host);
    tmpdirs_sweep();
    PASS();
}

TEST strategy_json_shape_protocol_order_and_noop_tag(void) {
    firc_snapshot_entry_t e;
    memset(&e, 0, sizeof e);
    memcpy(e.id, "d2:", 3);
    memset(e.id + 3, 'b', FIRC_STRATEGY_ID_LEN - 3u);
    e.id[FIRC_STRATEGY_ID_LEN] = '\0';
    e.engine = FIRC_ENGINE_DESYNC2;
    e.source = FIRC_SOURCE_EXTERNAL_D2;
    e.protocols = FIRC_PROTO_TCP | FIRC_PROTO_QUIC | FIRC_PROTO_UDP;
    e.valid = true;
    e.compatible = false;
    snprintf(e.unavailable_reason, sizeof e.unavailable_reason, "%s",
             FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON);
    e.name = "All protocols";
    e.description = "desc";
    e.n_tags = 0;
    e.tags = NULL;

    cJSON *j = firc_strategy_json(&e);
    ASSERT(j != NULL);
    ASSERT(strategy_types_ok(j));
    ASSERT(strategy_json_matches(j, &e));
    const cJSON *protos = cJSON_GetObjectItemCaseSensitive(j, "protocols");
    ASSERT_EQ(3, cJSON_GetArraySize(protos));
    ASSERT_STR_EQ("tcp", cJSON_GetArrayItem(protos, 0)->valuestring);
    ASSERT_STR_EQ("quic", cJSON_GetArrayItem(protos, 1)->valuestring);
    ASSERT_STR_EQ("udp", cJSON_GetArrayItem(protos, 2)->valuestring);
    cJSON_Delete(j);

    e.protocols = FIRC_PROTO_QUIC;
    j = firc_strategy_json(&e);
    ASSERT(j != NULL);
    protos = cJSON_GetObjectItemCaseSensitive(j, "protocols");
    ASSERT_EQ(1, cJSON_GetArraySize(protos));
    ASSERT_STR_EQ("quic", cJSON_GetArrayItem(protos, 0)->valuestring);
    cJSON_Delete(j);

    e.protocols = FIRC_PROTO_UDP;
    j = firc_strategy_json(&e);
    ASSERT(j != NULL);
    protos = cJSON_GetObjectItemCaseSensitive(j, "protocols");
    ASSERT_EQ(1, cJSON_GetArraySize(protos));
    ASSERT_STR_EQ("udp", cJSON_GetArrayItem(protos, 0)->valuestring);
    cJSON_Delete(j);

    /* D1 slot 0 gets the metadata tag "noop" once; ordinary D1 does not. */
    firc_snapshot_entry_t d1;
    memset(&d1, 0, sizeof d1);
    memcpy(d1.id, "d1:", 3);
    memset(d1.id + 3, 'c', FIRC_STRATEGY_ID_LEN - 3u);
    d1.id[FIRC_STRATEGY_ID_LEN] = '\0';
    d1.engine = FIRC_ENGINE_DESYNC1;
    d1.source = FIRC_SOURCE_BUILTIN_D1;
    d1.protocols = FIRC_PROTO_TCP;
    d1.valid = true;
    d1.compatible = true;
    d1.name = "None (TCP)";
    d1.description = "";
    d1.d1.protocols = FIRC_PROTO_TCP;
    d1.d1.slot = 0;
    char *tags[3] = {"builtin", "desync1", "tcp"};
    d1.tags = tags;
    d1.n_tags = 3;
    j = firc_strategy_json(&d1);
    ASSERT(j != NULL);
    ASSERT(strategy_json_matches(j, &d1));
    const cJSON *jt = cJSON_GetObjectItemCaseSensitive(j, "tags");
    ASSERT_EQ(4, cJSON_GetArraySize(jt));
    ASSERT_STR_EQ("noop", cJSON_GetArrayItem(jt, 3)->valuestring);
    cJSON_Delete(j);

    char *tags_with_noop[1] = {"noop"};
    d1.tags = tags_with_noop;
    d1.n_tags = 1;
    j = firc_strategy_json(&d1);
    ASSERT(j != NULL);
    ASSERT_EQ(1, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(j, "tags")));
    cJSON_Delete(j);

    d1.d1.slot = 1;
    d1.tags = tags;
    d1.n_tags = 3;
    j = firc_strategy_json(&d1);
    ASSERT(j != NULL);
    ASSERT_EQ(3, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(j, "tags")));
    cJSON_Delete(j);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(d1_only_host_contract_and_json);
    RUN_TEST(d2_loader_compat_and_invalid_docs);
    RUN_TEST(loader_determinism_view_sort_no_hot_reload_and_paths);
    RUN_TEST(resource_contract_32_d2_pass_and_33rd_set_limit);
    RUN_TEST(resource_contract_doc_limit_64k_boundary_and_single_skip);
    RUN_TEST(resource_contract_set_limit_512k_boundary_and_atomic_fallback);
    RUN_TEST(resource_contract_serialized_file_limit_and_view_boundary);
    RUN_TEST(http_auth_methods_and_null_snapshot);
    RUN_TEST(full_route_table_keeps_auth_and_strategies_on_both_sockets);
    RUN_TEST(strategy_json_shape_protocol_order_and_noop_tag);
    GREATEST_MAIN_END();
}
