#include "greatest.h"
#include "test_ids.h"

#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include "firc/app.h"
#include "firc/dnspipeline.h"
#include "firc/ktcp.h"
#include "firc/listindex.h"
#include "firc/log.h"
#include "firc/rulesnap.h"
#include "firc/ruleset.h"
#include "firc/models.h"
#include "firc/resolveroute.h"
#include "firc/subparse.h"
#include "firc/sub_fetch.h"
#include "firc/sub_worker.h"
#include "firc/yamlio.h"
#include "firc/tapreport.h"
#include "firc/taprules.h"
#include "firc/netfilter_cleaner.h"
#include "fake_iptables.h"
#include "fake_nflog.h"
#include "fake_conntrack.h"
#include "fake_rtnl.h"
#include "firc/events.h"
#include "firc/fakeip.h"
#include "firc/tpins.h"
#include <net/if.h>
#include "test_group_lists_util.h"

void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t a, size_t b);
void *__wrap_realloc(void *p, size_t n);
char *__wrap_strdup(const char *s);

extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);
extern char *__real_strdup(const char *);

static volatile long g_fail_at = -1;
static volatile long g_seen = 0;
static volatile bool g_fail_after = false;

static bool should_fail(void) {
    if (g_fail_at < 0) { return false; }
    long i = g_seen++;
    return g_fail_after ? i >= g_fail_at : i == g_fail_at;
}

static volatile size_t g_largest = 0;
static volatile size_t g_realloc_calls = 0;

static size_t noted(size_t n) {
    if (n > g_largest) { g_largest = n; }
    return n;
}

void *__wrap_malloc(size_t n) { return should_fail() ? NULL : __real_malloc(noted(n)); }
void *__wrap_calloc(size_t a, size_t b) { return should_fail() ? NULL : ((void)noted(a * b), __real_calloc(a, b)); }
void *__wrap_realloc(void *p, size_t n) {
    g_realloc_calls++;
    return should_fail() ? NULL : __real_realloc(p, noted(n));
}
static const char *g_forbid_strdup;

char *__wrap_strdup(const char *s) {
    return s == g_forbid_strdup || should_fail() ? NULL : __real_strdup(s);
}

void __wrap_firc_doh_forget_mark(firc_doh_t *d, uint32_t mark);
void __wrap_firc_dot_forget_mark(firc_dot_t *d, uint32_t mark);
extern void __real_firc_doh_forget_mark(firc_doh_t *d, uint32_t mark);
extern void __real_firc_dot_forget_mark(firc_dot_t *d, uint32_t mark);

static uint32_t g_doh_forgot, g_dot_forgot;
static int g_n_doh_forgot, g_n_dot_forgot;
static uint32_t g_watch_mark;
static bool g_watch_doh, g_watch_dot;

void __wrap_firc_doh_forget_mark(firc_doh_t *d, uint32_t mark) {
    g_watch_doh = g_watch_doh || mark == g_watch_mark;
    g_doh_forgot = mark;
    g_n_doh_forgot++;
    __real_firc_doh_forget_mark(d, mark);
}

void __wrap_firc_dot_forget_mark(firc_dot_t *d, uint32_t mark) {
    g_watch_dot = g_watch_dot || mark == g_watch_mark;
    g_dot_forgot = mark;
    g_n_dot_forgot++;
    __real_firc_dot_forget_mark(d, mark);
}

static void arm(long at) {
    g_seen = 0;
    g_fail_after = false;
    g_fail_at = at;
}

/* Fails every allocation from the `at`-th on, so a path that retries after a failure fails too. */
static void arm_from(long at) {
    arm(at);
    g_fail_after = true;
}

static void disarm(void) {
    g_fail_at = -1;
    g_fail_after = false;
}

/* How many allocations the last sweep intercepted; zero means the wrapping stopped applying. */
static long intercepted(void) { return g_seen; }

TEST text_parse_preserves_body_without_a_full_copy(void) {
    static char body[1024];
    const char prefix[] = "ONE.Example.com\r\n\r\nDOMAIN,Two.Example.com";
    memcpy(body, prefix, sizeof(prefix) - 1);
    memset(body + sizeof(prefix) - 1, ' ', sizeof(body) - sizeof(prefix) - 1);
    body[sizeof(body) - 2] = '\n';
    body[sizeof(body) - 1] = '\0';
    char original[sizeof(body)];
    memcpy(original, body, sizeof(body));

    firc_sub_rules_t rules = {0};
    firc_sub_parse_stats_t st;
    g_forbid_strdup = body;
    firc_err_t err = firc_sub_parse_rules_stats(body, sizeof(body) - 1, &rules, &st, NULL, NULL);
    g_forbid_strdup = NULL;

    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ(2u, rules.n);
    ASSERT_EQ(0u, st.dropped);
    ASSERT_STR_EQ(original, body);
    ASSERT_STR_EQ("one.example.com", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("two.example.com", firc_sub_rules_text(&rules, 1));
    ASSERT_STR_EQ("domain", firc_sub_rules_type(&rules, 1));
    firc_sub_rules_free(&rules);
    PASS();
}

/* Catches: an allocation failure in the parse dropping a rule as junk and returning OK. */
TEST an_allocation_failure_is_never_reported_as_a_bad_line(void) {
    static const char list[] = "^ads[0-9]{1,3}\\.example\\.com$\n";
    long bad = -1;
    for (long at = 0; at < 200; at++) {
        firc_sub_rules_t rules;
        firc_sub_rules_init(&rules);
        size_t dropped = 0;
        arm(at);
        firc_err_t err = firc_sub_parse_rules_counted(list, &rules, &dropped);
        long seen = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing",
                seen > 0);
        if (err == FIRC_OK && rules.n == 0) {
            bad = at;
        }
        firc_sub_rules_free(&rules);
        if (bad >= 0) { break; }
    }
    ASSERT_EQ_FMTm("an allocation failure came back as FIRC_OK with the rule gone", -1L, bad, "%ld");
    PASS();
}

TEST a_failure_never_shortens_the_list_silently(void) {
    static const char list[] = "a.example.com\n"
                               "b.example.com\n"
                               "10.0.0.0/8\n"
                               "^ok\\.example\\.com$\n";
    long bad = -1;
    for (long at = 0; at < 400; at++) {
        firc_sub_rules_t rules;
        firc_sub_rules_init(&rules);
        arm(at);
        firc_err_t err = firc_sub_parse_rules(list, &rules);
        long seen = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing",
                seen > 0);
        if (err == FIRC_OK && rules.n != 4) { bad = at; }
        firc_sub_rules_free(&rules);
        if (bad >= 0) { break; }
    }
    ASSERT_EQ_FMTm("a short list came back as success", -1L, bad, "%ld");
    PASS();
}

typedef struct {
    char buf[2048];
    size_t len;
} oom_said_t;

static void oom_collect(const char *sentence, void *ud) {
    oom_said_t *s = ud;
    int w = snprintf(s->buf + s->len, sizeof(s->buf) - s->len, "%s\n", sentence);
    if (w > 0 && (size_t)w < sizeof(s->buf) - s->len) { s->len += (size_t)w; }
}

TEST a_flow_that_cannot_be_remembered_is_reported_anyway(void) {
    firc_ip_t client = {0};
    client.len = 4;
    client.b[0] = 192; client.b[1] = 168; client.b[2] = 1; client.b[3] = 42;

    long missed = -1, mislabelled = -1, uncounted = -1;
    for (long at = 0; at < 8; at++) {
        firc_tap_report_t *r = firc_tap_report_new(16);
        if (r == NULL) { continue; }
        arm(at);
        bool reported = firc_tap_report_admit(r, &client, "example.com", 1000, NULL);
        long seen = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen > 0);
        if (!reported && missed < 0) { missed = at; }

        static oom_said_t said;
        memset(&said, 0, sizeof(said));
        firc_tap_report_sentences(r, true, oom_collect, &said);
        if (strstr(said.buf, "table filled") != NULL && mislabelled < 0) { mislabelled = at; }
        if (reported && strstr(said.buf, "1 bypass reported") == NULL && uncounted < 0) {
            uncounted = at;
        }
        firc_tap_report_free(r);
    }
    ASSERT_EQ_FMTm("a bypass went unreported because there was no memory", -1L, missed, "%ld");
    ASSERT_EQ_FMTm("an allocation failure was reported as a full table", -1L, mislabelled,
                   "%ld");
    ASSERT_EQ_FMTm("a bypass reported was missing from the count", -1L, uncounted, "%ld");
    PASS();
}

/* Catches: an override's type check that failed for memory read as an unusable type. */
TEST an_override_is_never_dropped_because_memory_ran_out(void) {
    static const char doc[] =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 5eba1111\n"
        "    name: ads\n"
        "    lists:\n"
        "      - id: 7a7a7a01\n"
        "        url: 'https://example.invalid/l.txt'\n"
        "        overrides:\n"
        "          - rule: '^ads[0-9]{1,3}\\.example\\.com$'\n"
        "            type: regex\n";
    long bad = -1, lied = -1;
    bool reached_end = false;
    firc_err_t lied_err = FIRC_OK;
    for (long at = 0; at < 4000 && bad < 0; at++) {
        firc_config_t cfg;
        if (firc_config_init_defaults(&cfg) != FIRC_OK) { continue; }
        arm(at);
        firc_err_t err = firc_config_load_buffer(&cfg, doc, sizeof(doc) - 1);
        long seen = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen > 0);
        if (err == FIRC_OK && (cfg.n_groups != 1 || cfg.groups[0]->n_lists == 0 ||
                               cfg.groups[0]->lists[0]->n_overrides == 0)) {
            bad = at;
        }
        if (err != FIRC_OK && err != FIRC_ERR_NOMEM) {
            lied = at;
            lied_err = err;
        }
        firc_config_clear(&cfg);
        if (lied >= 0) { break; }
        if (seen <= at) {
            reached_end = true;
            break;
        }
    }
    ASSERT_EQ_FMTm("an allocation failure came back as FIRC_OK with the override gone",
                   -1L, bad, "%ld");
    ASSERTm("the load has allocations the loop never failed", reached_end || bad >= 0 || lied >= 0);
    if (lied >= 0) {
        FAILm(firc_err_str(lied_err));
    }
    PASS();
}

/* A group whose list holds "ads.example.com", added and published. */
static firc_group_t *published_list_group(firc_app_t *app, firc_dns_pipeline_t *p) {
    firc_group_t *g = firc_group_new();
    if (g == NULL) { return NULL; }
    g->id = (firc_id_t){{0x0a, 0x0b, 0x0c, 0x0d}};
    g->enable = true;
    test_group_set_list(g);
    if (g->n_lists == 0 || firc_strset(&g->iface, "eth0") != FIRC_OK ||
        firc_strset(&g->lists[0]->url, "https://example.invalid/l.txt") != FIRC_OK ||
        firc_sub_rules_push(&g->lists[0]->rules, "ads.example.com", "namespace", true,
                            test_random_id()) != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    g->lists[0]->has_body_hash = true;
    firc_id_t id = g->id;
    if (firc_app_add_group(app, g) != FIRC_OK) { return NULL; }
    if (firc_app_republish_dns_snapshot(app) != FIRC_OK) { return NULL; }
    if (firc_ruleset_snapshot_owner(firc_dns_pipeline_snapshot(p), "a.ads.example.com", NULL, NULL, NULL, NULL,
                                    NULL) == NULL) {
        return NULL;
    }
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    return rs != NULL ? firc_ruleset_group_mut(rs) : NULL;
}

/* Whether the snapshot still answers for the list's name once no group holds that list. */
static bool a_dropped_list_still_owns_the_name(firc_app_t *app, firc_dns_pipeline_t *p) {
    const firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(p);
    const firc_group_snapshot_t *owner =
        snap != NULL ? firc_ruleset_snapshot_owner(snap, "a.ads.example.com", NULL, NULL, NULL, NULL, NULL)
                     : NULL;
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, (firc_id_t){{0x0a, 0x0b, 0x0c, 0x0d}});
    bool list_there = rs != NULL && (firc_ruleset_group(rs))->n_lists != 0;
    return owner != NULL && !list_there;
}

/* Catches: a delete whose republish fails leaving the snapshot on freed list text. */
TEST a_snapshot_never_outlives_the_list_it_borrows(void) {
    long seen_any = 0;
    for (long at = 0; at < 200; at++) {
        firc_config_t cfg;
        if (firc_config_init_defaults(&cfg) != FIRC_OK) { continue; }
        firc_dns_pipeline_t *p = firc_dns_pipeline_create();
        firc_app_deps_t deps = {.cfg = &cfg, .pipeline = p};
        firc_app_t *app = firc_app_create(&deps);
        ASSERT(app != NULL);
        ASSERT(published_list_group(app, p) != NULL);

        arm(at);
        (void)firc_app_remove_group_by_id(app, (firc_id_t){{0x0a, 0x0b, 0x0c, 0x0d}});
        long seen = intercepted();
        disarm();
        if (seen > 0) { seen_any++; }

        bool stale = a_dropped_list_still_owns_the_name(app, p);
        firc_app_destroy(app);
        firc_dns_pipeline_destroy(p);
        firc_config_clear(&cfg);
        if (stale) { FAILm("a removed group's list still owns a name"); }
        if (seen == 0 && at > 0) { break; }
    }
    ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen_any > 0);
    PASS();
}

TEST a_patch_whose_republish_fails_leaves_no_snapshot_on_the_dropped_index(void) {
    long failed = 0;
    for (long at = 0; at < 200; at++) {
        firc_config_t cfg;
        if (firc_config_init_defaults(&cfg) != FIRC_OK) { continue; }
        firc_dns_pipeline_t *p = firc_dns_pipeline_create();
        firc_app_deps_t deps = {.cfg = &cfg, .pipeline = p};
        firc_app_t *app = firc_app_create(&deps);
        ASSERT(app != NULL);
        firc_group_t *g = published_list_group(app, p);
        ASSERT(g != NULL);
        firc_sub_rules_t *rules = &g->lists[0]->rules;
        ASSERT(rules->index != NULL);
        firc_list_rule_edit_t edit = {.rule = rules->v[0].id, .has_enable = true, .enable = false};
        char msg[256];

        arm_from(at);
        (void)firc_app_patch_list_rules(app, g->id, g->lists[0]->id, &edit, 1, msg, sizeof(msg));
        long seen = intercepted();
        disarm();

        const firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(p);
        bool dangling = snap != NULL && rules->index == NULL;
        if (snap == NULL) { failed++; }
        if (!dangling && snap != NULL) {
            const firc_group_snapshot_t *owner =
                firc_ruleset_snapshot_owner(snap, "a.ads.example.com", NULL, NULL, NULL, NULL, NULL);
            ASSERT_EQ(firc_sub_rules_enable(rules, 0), owner != NULL);
        }
        firc_app_destroy(app);
        firc_dns_pipeline_destroy(p);
        firc_config_clear(&cfg);
        ASSERT_FALSEm("the snapshot reads an index that is gone", dangling);
        if (seen <= at) { break; }
    }
    ASSERTm("fixture: some republish failed", failed > 0);
    PASS();
}

/* Catches: a replace that drops a list leaving the snapshot on its freed text. */
TEST a_replace_that_drops_a_list_never_leaves_a_snapshot_on_it(void) {
    long seen_any = 0;
    for (long at = 0; at < 200; at++) {
        firc_config_t cfg;
        if (firc_config_init_defaults(&cfg) != FIRC_OK) { continue; }
        firc_dns_pipeline_t *p = firc_dns_pipeline_create();
        firc_app_deps_t deps = {.cfg = &cfg, .pipeline = p};
        firc_app_t *app = firc_app_create(&deps);
        ASSERT(app != NULL);
        ASSERT(published_list_group(app, p) != NULL);

        firc_group_t *bare = firc_group_new();
        firc_group_t **arr = calloc(1, sizeof(*arr));
        ASSERT(bare != NULL && arr != NULL);
        bare->id = (firc_id_t){{0x0a, 0x0b, 0x0c, 0x0d}};
        bare->enable = true;
        arr[0] = bare;

        arm_from(at);
        (void)firc_app_replace_groups(app, arr, 1);
        long seen = intercepted();
        disarm();
        if (seen > 0) { seen_any++; }

        bool stale = a_dropped_list_still_owns_the_name(app, p);
        firc_app_destroy(app);
        firc_dns_pipeline_destroy(p);
        firc_config_clear(&cfg);
        if (stale) { FAILm("a dropped list still owns a name"); }
        if (seen <= at && at > 0) { break; }
    }
    ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen_any > 0);
    PASS();
}

#define OOM_PORT 18130
static const char g_oom_response[] =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 23\r\n"
    "Connection: close\r\n\r\none.example\ntwo.example";

static int g_stub_fd = -1;
static volatile int g_stub_stop = 0;

static void *stub_main(void *unused) {
    (void)unused;
    while (!g_stub_stop) {
        int c = accept(g_stub_fd, NULL, NULL);
        if (c < 0) { continue; }
        char req[1024];
        (void)recv(c, req, sizeof(req), 0);
        ssize_t off = 0;
        ssize_t total = (ssize_t)(sizeof(g_oom_response) - 1);
        while (off < total) {
            ssize_t n = send(c, g_oom_response + off, (size_t)(total - off), MSG_NOSIGNAL);
            if (n <= 0) { break; }
            off += n;
        }
        close(c);
    }
    return NULL;
}

static pthread_t g_stub_thread;

static bool stub_start(void) {
    g_stub_stop = 0;
    g_stub_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_stub_fd < 0) { return false; }
    int one = 1;
    setsockopt(g_stub_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct timeval tv = {.tv_sec = 0, .tv_usec = 100 * 1000};
    setsockopt(g_stub_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(OOM_PORT);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(g_stub_fd, (struct sockaddr *)&a, sizeof(a)) != 0) { return false; }
    if (listen(g_stub_fd, 8) != 0) { return false; }
    return pthread_create(&g_stub_thread, NULL, stub_main, NULL) == 0;
}

static void stub_stop(void) {
    g_stub_stop = 1;
    pthread_join(g_stub_thread, NULL);
    close(g_stub_fd);
    g_stub_fd = -1;
}

typedef struct job_sink {
    int n_started;
    int n_result;
    firc_sub_result_kind_t result;
    firc_err_t err;
    size_t n_rules;
} job_sink_t;

static bool job_sink_emit(void *ud, firc_sub_event_t *ev) {
    job_sink_t *s = ud;
    if (ev->kind == FIRC_SUB_EV_STARTED) {
        s->n_started++;
    }
    if (ev->kind == FIRC_SUB_EV_RESULT) {
        s->n_result++;
        s->result = ev->result;
        s->err = ev->err;
        s->n_rules = ev->rules.n;
    }
    firc_sub_event_free(ev);
    return true;
}

/* Catches: a job that posted STARTED unable to post its result for lack of memory. */
TEST a_start_is_always_followed_by_an_end(void) {
    ASSERTm("the stub list server did not start", stub_start());
    static char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/list", OOM_PORT);

    job_sink_t warm = {0};
    firc_sub_job_t probe = {.group_id = {{5, 6, 7, 8}}, .url = strdup(url), .seq = 0};
    arm(LONG_MAX);
    firc_sub_job_run(&probe, NULL, NULL, job_sink_emit, &warm);
    long total = intercepted();
    disarm();
    free(probe.url);
    if (total <= 0 || warm.n_started != 1 || warm.n_result != 1) {
        stub_stop();
        FAILm("the probe job did not start and finish -- the sweep would prove nothing");
    }

    long orphaned_at = -1;
    bool silent_run_seen = false;
    for (long at = 0; at < total; at++) {
        job_sink_t s = {0};
        firc_sub_job_t job = {.group_id = {{5, 6, 7, 8}}, .url = strdup(url), .seq = (uint64_t)at};
        if (job.url == NULL) { break; }
        arm(at);
        firc_sub_job_run(&job, NULL, NULL, job_sink_emit, &s);
        disarm();
        free(job.url);

        if (s.n_started > 0 && s.n_result == 0) { orphaned_at = at; break; }
        if (s.n_started == 0 && s.n_result == 0) { silent_run_seen = true; }
    }
    stub_stop();

    ASSERT_EQ_FMTm("a job said it started and never said how it ended", -1L, orphaned_at, "%ld");
    ASSERTm("no run failed the result event's own allocation -- the case is untested",
            silent_run_seen);
    PASS();
}

TEST a_job_that_ran_out_of_memory_says_so(void) {
    ASSERTm("the stub list server did not start", stub_start());
    static char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/list", OOM_PORT);

    job_sink_t warm = {0};
    firc_sub_job_t probe = {.group_id = {{1, 2, 3, 4}}, .url = strdup(url), .seq = 0};
    arm(LONG_MAX);
    firc_sub_job_run(&probe, NULL, NULL, job_sink_emit, &warm);
    long total = intercepted();
    disarm();
    free(probe.url);
    if (warm.n_result != 1 || warm.result != FIRC_SUB_RESULT_PARSED) {
        stub_stop();
        FAILm("the stub list was not fetched and parsed -- the sweep would prove nothing");
    }
    if (total <= 0) {
        stub_stop();
        FAILm("the allocator seam intercepted nothing -- the sweep would prove nothing");
    }

    bool nomem_seen = false;
    long lied_at = -1;
    long shortened_at = -1;
    for (long at = 0; at < total; at++) {
        job_sink_t s = {0};
        firc_sub_job_t job = {.group_id = {{1, 2, 3, 4}}, .url = strdup(url), .seq = (uint64_t)at};
        if (job.url == NULL) { break; }
        arm(at);
        firc_sub_job_run(&job, NULL, NULL, job_sink_emit, &s);
        disarm();
        free(job.url);

        if (s.n_result == 0) { continue; }
        if (s.result == FIRC_SUB_RESULT_ERROR) {
            if (s.err == FIRC_ERR_NOMEM) { nomem_seen = true; }
            if (s.err == FIRC_ERR_INVAL || s.err == FIRC_ERR_PROTO) { lied_at = at; }
        } else if (s.result == FIRC_SUB_RESULT_PARSED && s.n_rules != 2) {
            shortened_at = at;
        }
        if (lied_at >= 0 || shortened_at >= 0) { break; }
    }
    stub_stop();

    ASSERT_EQ_FMTm("an allocation failure came back as a malformed list", -1L, lied_at, "%ld");
    ASSERT_EQ_FMTm("a parse that lost a rule came back as a complete list", -1L, shortened_at,
                   "%ld");
    ASSERTm("no allocation failure in the whole job was reported as FIRC_ERR_NOMEM",
            nomem_seen);
    PASS();
}

static fake_nflog_t *g_oom_kernel[2];

static firc_nflog_t *oom_nflog_open(uint16_t group, uint16_t copy_range) {
    int w = group == FIRC_TAP_GROUP_NEW ? 0 : 1;
    fake_nflog_stop(g_oom_kernel[w]);
    int fd = -1;
    g_oom_kernel[w] = fake_nflog_start(&fd);
    if (g_oom_kernel[w] == NULL) { return NULL; }
    firc_nflog_t *n = firc_nflog_open_fd(fd, group, copy_range);
    if (n == NULL) { close(fd); }
    return n;
}

TEST a_capture_that_could_not_be_staged_leaves_no_chain(void) {
    firc_fakeip_cfg_t pc = {0};
    pc.v4.base.len = 4; pc.v4.base.b[0] = 198; pc.v4.base.b[1] = 18;
    pc.v4.pool_cidr = 15; pc.v4.chunk_cidr = 24;
    pc.v6.base.len = 16; pc.v6.base.b[0] = 0xfd; pc.v6.base.b[1] = 0x37;
    pc.v6.pool_cidr = 48; pc.v6.chunk_cidr = 64;
    pc.max_names = 64; pc.idle_secs = 86400; pc.clamp_secs = 300;

    long failed = 0, left_behind = -1, at = 0;
    for (;; at++) {
        firc_config_t cfg;
        firc_config_init_defaults(&cfg);
        firc_fakeip_t *pool = NULL;
        ASSERT_EQ(FIRC_OK, firc_fakeip_new(&pc, &pool));
        firc_fake_ipt_t *fake[2] = {firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4),
                                    firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6)};
        firc_ipt_t *ipt[2] = {firc_ipt_new(firc_fake_ipt_as_xt(fake[0]), "FIRC_"),
                              firc_ipt_new(firc_fake_ipt_as_xt(fake[1]), "FIRC_")};
        firc_netfilter_register_base_chains(ipt[0], ipt[1]);
        firc_app_deps_t deps = {.cfg = &cfg,
                                .ipt4 = ipt[0],
                                .ipt6 = ipt[1],
                                .pool = pool,
                                .nflog_open = oom_nflog_open};
        firc_app_t *app = firc_app_create(&deps);
        ASSERT(app != NULL);

        arm(at);
        firc_err_t err = firc_app_capture_start(app, 1000, NULL);
        long seen = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen > 0);

        bool done = seen <= at;
        if (done) { ASSERT_EQ_FMT(FIRC_OK, err, "%d"); }
        if (err != FIRC_OK) {
            failed++;
            for (int e = 0; e < 2; e++) {
                (void)firc_ipt_commit(ipt[e]);
                if (firc_fake_ipt_chain_exists(fake[e], "mangle", "FIRC_TAP") && left_behind < 0) {
                    left_behind = at;
                }
            }
        }
        firc_app_destroy(app);
        for (int w = 0; w < 2; w++) {
            fake_nflog_stop(g_oom_kernel[w]);
            g_oom_kernel[w] = NULL;
        }
        firc_ipt_free(ipt[0]);
        firc_ipt_free(ipt[1]);
        firc_fakeip_free(pool);
        firc_config_clear(&cfg);
        if (done || at > 20000) { break; }
    }
    ASSERTm("the sweep never got past the start's last allocation", at <= 20000);
    ASSERTm("no allocation of a start was ever failed", failed > 0);
    ASSERT_EQ_FMTm("a failed start left a capture chain for the next commit", -1L, left_behind,
                   "%ld");
    PASS();
}

static uint8_t *zero_bomb(size_t inflated, size_t *len) {
    enum { CHUNK = 1 << 20 };
    uint8_t *zeros = calloc(1, CHUNK);
    size_t cap = inflated / 512 + 4096;
    uint8_t *out = malloc(cap);
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (zeros == NULL || out == NULL || deflateInit(&zs, 9) != Z_OK) {
        free(zeros);
        free(out);
        return NULL;
    }
    memcpy(out, "SRS\x02", 4);
    zs.next_out = out + 4;
    zs.avail_out = (uInt)(cap - 4);
    for (size_t done = 0; done < inflated; done += CHUNK) {
        zs.next_in = zeros;
        zs.avail_in = CHUNK;
        (void)deflate(&zs, done + CHUNK >= inflated ? Z_FINISH : Z_NO_FLUSH);
    }
    *len = 4 + zs.total_out;
    deflateEnd(&zs);
    free(zeros);
    return out;
}

TEST a_gibibyte_bomb_is_refused_without_allocating_past_the_cap(void) {
    size_t len = 0;
    uint8_t *body = zero_bomb((size_t)1 << 30, &len);
    ASSERT(body != NULL);
    ASSERT(len < ((size_t)2 << 20));
    firc_sub_rules_t rs;
    firc_sub_rules_init(&rs);
    firc_sub_parse_stats_t st;
    g_largest = 0;
    firc_err_t err = firc_sub_parse_rules_stats((const char *)body, len, &rs, &st, NULL, NULL);
    size_t largest = g_largest;
    free(body);
    ASSERT_EQ_FMT((int)FIRC_ERR_INVAL, (int)err, "%d");
    ASSERT(strstr(st.why, "16 MiB") != NULL);
    ASSERT_EQ_FMT((size_t)0, rs.n, "%zu");
    ASSERT(largest > ((size_t)8 << 20));
    ASSERT(largest <= ((size_t)16 << 20) + 1);
    PASS();
}

typedef struct {
    char *text;
    size_t len, n_cmds;
    size_t counts[8];
} cmds_snap_t;

static void cmds_take(cmds_snap_t *s, const firc_ktcp_cmds_t *c) {
    s->text = __real_calloc(1, c->len + 1);
    if (c->text != NULL) { memcpy(s->text, c->text, c->len + 1); }
    s->len = c->len;
    s->n_cmds = c->n_cmds;
    if (c->n_cmds > 0) { memcpy(s->counts, c->counts, c->n_cmds * sizeof(size_t)); }
}

static bool cmds_same(cmds_snap_t *s, const firc_ktcp_cmds_t *c) {
    bool same = s->len == c->len && s->n_cmds == c->n_cmds &&
                (c->text == NULL ? s->len == 0 : memcmp(s->text, c->text, s->len + 1) == 0) &&
                (s->n_cmds == 0 || memcmp(s->counts, c->counts, s->n_cmds * sizeof(size_t)) == 0);
    free(s->text);
    return same;
}

static void ktcp_base(firc_ktcp_cmds_t *c) {
    const firc_ip_t fake = {{198, 18, 200, 1}, 4};
    const firc_ip_t real = {{8, 8, 4, 4}, 4};
    memset(c, 0, sizeof(*c));
    if (firc_ktcp_line(c, &fake, &real) != FIRC_OK) { abort(); }
}

static void octets_of_digits(unsigned digits, uint8_t o[4]) {
    for (unsigned i = 0; i < 4; i++) {
        unsigned d = digits - (3 - i) > 3 ? 3 : digits - (3 - i);
        o[i] = d == 3 ? 100 : d == 2 ? 10 : 1;
        digits -= d;
    }
}

static firc_err_t line_unchanged_on_failure(firc_ktcp_cmds_t *out, const firc_ip_t *fake, const firc_ip_t *real,
                                            long *failed, bool *changed) {
    for (long at = 0;; at++) {
        cmds_snap_t snap;
        cmds_take(&snap, out);
        arm(at);
        firc_err_t err = firc_ktcp_line(out, fake, real);
        disarm();
        bool same = cmds_same(&snap, out);
        if (err == FIRC_OK) { return FIRC_OK; }
        if (err != FIRC_ERR_NOMEM) { return err; }
        if (!same) { *changed = true; }
        (*failed)++;
    }
}

TEST a_failed_delta_line_leaves_the_commands_as_they_were(void) {
    long failed = 0;
    bool changed = false;
    for (unsigned first = 9; first <= 31; first++) {
        firc_ktcp_cmds_t out = {0};
        firc_ip_t fake = {{0}, 4}, real = {{0}, 4};
        if (first <= 17) {
            octets_of_digits(first - 5, fake.b);
            ASSERT_EQ(FIRC_OK, line_unchanged_on_failure(&out, &fake, NULL, &failed, &changed));
        } else {
            octets_of_digits(first - 7 - (first - 7) / 2, fake.b);
            octets_of_digits((first - 7) / 2, real.b);
            ASSERT_EQ(FIRC_OK, line_unchanged_on_failure(&out, &fake, &real, &failed, &changed));
        }
        ASSERT_EQ_FMT((size_t)first + 6, out.len, "%zu");
        unsigned lines = first == 9 ? 4200 : 300;
        for (unsigned i = 1; i < lines; i++) {
            const firc_ip_t f = {{198, 18, 100, (uint8_t)(100 + i % 100)}, 4};
            ASSERT_EQ(FIRC_OK, line_unchanged_on_failure(&out, &f, NULL, &failed, &changed));
        }
        ASSERTm("a failed line changed the commands", !changed);
        ASSERT_EQ_FMT(first == 9 ? (size_t)2 : (size_t)1, out.n_cmds, "%zu");
        ASSERT_EQ_FMT(first == 9 ? (size_t)4096 : (size_t)300, out.counts[0], "%zu");
        size_t want = first == 9 ? first + 6 + 17 * 4095 + 5 + 17 * 104 : first + 6 + 17 * 299;
        ASSERT_EQ_FMT(want, out.len, "%zu");
        firc_ktcp_cmds_free(&out);
    }
    ASSERT(failed >= 23 * 6);
    PASS();
}

TEST a_failed_map_or_close_set_leaves_the_commands_as_they_were(void) {
    firc_ktcp_image_t im = {0};
    firc_nf_prefix_t *p = __real_calloc(5000, sizeof(*p));
    ASSERT(p != NULL);
    for (unsigned i = 0; i < 5000; i++) {
        const firc_ip_t fake = {{198, 18, (uint8_t)(i >> 8), (uint8_t)i}, 4};
        const firc_ip_t real = {{10, 0, (uint8_t)(i >> 8), (uint8_t)i}, 4};
        ASSERT_EQ(FIRC_OK, firc_ktcp_image_add(&im, 1, &fake, &real));
        p[i] = (firc_nf_prefix_t){.family = 4, .cidr = 32, .addr = {10, 1, (uint8_t)(i >> 8), (uint8_t)i}};
    }
    for (int kind = 0; kind < 3; kind++) {
        long failed = 0;
        for (long at = 0;; at++) {
            firc_ktcp_cmds_t out;
            ktcp_base(&out);
            cmds_snap_t snap;
            cmds_take(&snap, &out);
            arm(at);
            firc_err_t err = kind == 2 ? firc_ktcp_close_cmd(p, 5000, true, &out) : firc_ktcp_map_cmds(&im, 1, kind == 1, true, &out);
            disarm();
            bool same = cmds_same(&snap, &out);
            if (err == FIRC_OK) {
                ASSERT_EQ_FMT((size_t)3, out.n_cmds, "%zu");
                firc_ktcp_cmds_free(&out);
                break;
            }
            firc_ktcp_cmds_free(&out);
            ASSERT_EQ_FMT((int)FIRC_ERR_NOMEM, (int)err, "%d");
            ASSERTm("a failed set changed the commands", same);
            failed++;
        }
        ASSERT(failed >= 5);
    }
    firc_ktcp_image_free(&im);
    free(p);
    PASS();
}

unsigned __real_if_nametoindex(const char *name);
unsigned __wrap_if_nametoindex(const char *name);
unsigned __wrap_if_nametoindex(const char *name) {
    return __real_if_nametoindex(strncmp(name, "tunvless", 8) == 0 ? "lo" : name);
}

typedef struct {
    int calls;
    size_t n;
} oom_close_t;

static int oom_close(uint8_t dev, const firc_nf_prefix_t *p, size_t n, void *ud) {
    (void)dev;
    (void)p;
    oom_close_t *c = ud;
    c->calls++;
    c->n = n;
    return 0;
}

static firc_rule_t *oom_rule(const char *type, const char *text) {
    firc_rule_t *r = firc_rule_new();
    r->id = test_random_id();
    r->type = strdup(type);
    r->rule = strdup(text);
    r->enable = true;
    return r;
}

TEST a_flush_that_cannot_be_queued_closes_at_once(void) {
    firc_fakeip_cfg_t pc = {0};
    pc.v4.base.len = 4; pc.v4.base.b[0] = 198; pc.v4.base.b[1] = 18;
    pc.v4.pool_cidr = 15; pc.v4.chunk_cidr = 24;
    pc.v6.base.len = 16; pc.v6.base.b[0] = 0xfd; pc.v6.base.b[1] = 0x37;
    pc.v6.pool_cidr = 48; pc.v6.chunk_cidr = 64;
    pc.max_names = 64; pc.idle_secs = 86400; pc.clamp_secs = 300;
    long at_once = -1;
    for (long at = 0;; at++) {
        firc_config_t cfg;
        firc_config_init_defaults(&cfg);
        firc_fakeip_t *pool = NULL;
        ASSERT_EQ(FIRC_OK, firc_fakeip_new(&pc, &pool));
        firc_fake_ipt_t *fake[2] = {firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4), firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6)};
        firc_ipt_t *ipt[2] = {firc_ipt_new(firc_fake_ipt_as_xt(fake[0]), "FIRC_"),
                              firc_ipt_new(firc_fake_ipt_as_xt(fake[1]), "FIRC_")};
        firc_netfilter_register_base_chains(ipt[0], ipt[1]);
        firc_rtnl_t *rtnl = NULL;
        firc_ct_t *ct = NULL;
        fake_rtnl_t *kernel = fake_rtnl_start(&rtnl);
        fake_ct_t *ctk = fake_ct_start(&ct);
        ASSERT(kernel != NULL && ctk != NULL);
        fake_rtnl_set_link_flags(kernel, 0x1 | 0x10);
        firc_app_deps_t deps = {.cfg = &cfg, .ipt4 = ipt[0], .ipt6 = ipt[1], .rtnl = rtnl, .ct = ct, .pool = pool};
        firc_app_t *app = firc_app_create(&deps);
        ASSERT(app != NULL);
        firc_app_set_running(app, true);
        oom_close_t seen_close = {0, 0};
        firc_app_ktcp_sink_t sink = {.pushed = NULL, .close = oom_close, .ud = &seen_close};
        firc_app_set_ktcp_sink(app, &sink);
        static const uint16_t ports[FIRC_KTCP_DEVICES] = {0};
        static const char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {[3] = "tunvless3"};
        static const bool none[FIRC_KTCP_DEVICES] = {false};
        firc_app_set_tunnels(app, ports, names, none, none);
        firc_group_t *g = firc_group_new();
        g->id = (firc_id_t){{1, 1, 1, 1}};
        g->name = strdup("t");
        g->iface = strdup("tunvless3");
        g->enable = true;
        firc_group_add_rule(g, oom_rule(FIRC_RULE_DOMAIN, "a.example"));
        firc_group_add_rule(g, oom_rule(FIRC_RULE_SUBNET, "10.81.0.0/24"));
        ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));
        firc_ip_t v4 = {{0}, 0};
        char gid[FIRC_ID_STR_LEN];
        firc_id_format((firc_id_t){{1, 1, 1, 1}}, gid);
        ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example", gid, 1000, &v4, NULL));
        ASSERTm("fixture: routed", firc_ruleset_routed(firc_app_find_group_by_id(app, (firc_id_t){{1, 1, 1, 1}})));

        firc_fake_ipt_refuse_rules_containing(fake[0], "FIRC_");
        arm(at);
        (void)firc_app_remove_group_by_id(app, (firc_id_t){{1, 1, 1, 1}});
        long seen = intercepted();
        disarm();
        firc_fake_ipt_refuse_rules_containing(fake[0], NULL);
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen > 0);
        if (seen_close.calls > 0 && seen_close.n == 3 && at_once < 0) { at_once = at; }
        bool done = seen <= at;
        if (done) { ASSERT_EQ_FMTm("fixture: a queued flush closes nothing before its pass", 0, seen_close.calls, "%d"); }
        firc_app_set_ktcp_sink(app, NULL);
        firc_app_destroy(app);
        firc_ct_close(ct);
        fake_ct_stop(ctk);
        firc_rtnl_close(rtnl);
        fake_rtnl_stop(kernel);
        firc_ipt_free(ipt[0]);
        firc_ipt_free(ipt[1]);
        firc_fakeip_free(pool);
        firc_config_clear(&cfg);
        if (done || at > 20000) { break; }
    }
    ASSERTm("some failure left the flush unqueued and closed its chunk and subnet at once", at_once >= 0);
    PASS();
}

static firc_pin_row_t oom_row(const char *name, const char *tcp) {
    firc_pin_row_t r = {(char *)name, "", ""};
    snprintf(r.tcp, sizeof r.tcp, "%s", tcp);
    return r;
}

TEST a_pin_build_or_diff_that_ran_out_of_memory_leaves_its_output(void) {
    firc_fakeip_cfg_t pc = {0};
    pc.v4.base.len = 4; pc.v4.base.b[0] = 198; pc.v4.base.b[1] = 18;
    pc.v4.pool_cidr = 15; pc.v4.chunk_cidr = 24;
    pc.v6.base.len = 16; pc.v6.base.b[0] = 0xfd; pc.v6.base.b[1] = 0x37;
    pc.v6.pool_cidr = 48; pc.v6.chunk_cidr = 64;
    pc.max_names = 64; pc.idle_secs = 86400; pc.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&pc, &pool));
    firc_ip_t v4, v6;
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.test", "01010101", 1000, &v4, &v6));
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "b.test", "01010101", 1000, &v4, &v6));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{1, 1, 1, 1}};
    g->name = strdup("t");
    g->iface = strdup("tunvless1");
    g->enable = true;
    firc_rule_t *r = oom_rule(FIRC_RULE_NAMESPACE, "test");
    r->strategy_tcp = strdup("golden:3");
    firc_group_add_rule(g, r);
    firc_config_add_group(&cfg, g);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    firc_pin_group_t groups[1] = {{snap->groups[0], "01010101", 1}};
    static firc_pin_table_t out[FIRC_KTCP_DEVICES];
    static firc_pin_row_t sentinel_row;
    const firc_pin_table_t sentinel = {&sentinel_row, 7, 0};
    long failed = 0;
    for (long at = 0;; at++) {
        for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { out[d] = sentinel; }
        arm(at);
        firc_err_t err = firc_pins_build(pool, groups, 1, out, NULL, NULL, NULL);
        long seen = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen > 0);
        if (err != FIRC_OK) {
            failed++;
            for (int d = 0; d < FIRC_KTCP_DEVICES; d++) {
                ASSERT(out[d].v == sentinel.v && out[d].n == sentinel.n);
            }
            continue;
        }
        ASSERT_EQ_FMT((size_t)2, out[1].n, "%zu");
        ASSERT_STR_EQ("a.test", out[1].v[0].name);
        ASSERT_EQ_FMT((size_t)0, out[0].n, "%zu");
        for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { firc_pin_table_free(&out[d]); }
        ASSERT(seen <= at);
        break;
    }
    ASSERT(failed >= 4);

    firc_pin_row_t o[] = {oom_row("a.test", "golden:1"), oom_row("x.test", "golden:1")};
    static char names[300][16];
    static firc_pin_row_t n[300];
    for (size_t i = 0; i < 300; i++) {
        snprintf(names[i], sizeof names[i], "n%03zu.test", i);
        n[i] = oom_row(names[i], "golden:2");
    }
    firc_pin_table_t old = {o, 2, 0}, next = {n, 300, 0};
    for (int all = 0; all < 2; all++) {
        failed = 0;
        for (long at = 0;; at++) {
            firc_ktcp_cmds_t c = {0};
            firc_pin_table_t one = {o, 1, 0};
            ASSERT_EQ(FIRC_OK, firc_pins_all(&one, &c));
            static char before[16384];
            snprintf(before, sizeof before, "%s", c.text);
            size_t len = c.len, n_cmds = c.n_cmds;
            arm(at);
            firc_err_t err = all ? firc_pins_all(&next, &c) : firc_pins_diff(&old, &next, &c);
            long seen = intercepted();
            disarm();
            if (err != FIRC_OK) {
                failed++;
                ASSERT_EQ_FMT(len, c.len, "%zu");
                ASSERT_EQ_FMT(n_cmds, c.n_cmds, "%zu");
                ASSERT_STR_EQ(before, c.text);
            } else {
                ASSERT_EQ_FMT((size_t)2, c.n_cmds, "%zu");
            }
            firc_ktcp_cmds_free(&c);
            if (seen <= at) { break; }
        }
        ASSERT(failed >= 1);
    }
    failed = 0;
    static firc_pin_table_t base[FIRC_KTCP_DEVICES];
    ASSERT_EQ(FIRC_OK, firc_pins_build(pool, groups, 1, base, NULL, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "c.test", "01010101", 1000, &v4, &v6));
    for (long at = 0;; at++) {
        static firc_pin_table_t t[FIRC_KTCP_DEVICES];
        t[1].v = malloc(base[1].n * sizeof(*t[1].v));
        ASSERT(t[1].v != NULL);
        for (size_t i = 0; i < base[1].n; i++) {
            t[1].v[i] = base[1].v[i];
            t[1].v[i].name = strdup(base[1].v[i].name);
        }
        t[1].n = base[1].n;
        firc_ktcp_cmds_t c = {0};
        firc_pin_table_t one = {o, 1, 0};
        ASSERT_EQ(FIRC_OK, firc_pins_all(&one, &c));
        size_t len = c.len, n_cmds = c.n_cmds;
        arm(at);
        const char *c_name[] = {"c.test"};
        firc_err_t err = firc_pins_patch(pool, groups, 1, 1, c_name, 1, &t[1], NULL, NULL, &c);
        long seen = intercepted();
        disarm();
        if (err != FIRC_OK) {
            failed++;
            ASSERT_EQ_FMT((size_t)2, t[1].n, "%zu");
            ASSERT_EQ_FMT(len, c.len, "%zu");
            ASSERT_EQ_FMT(n_cmds, c.n_cmds, "%zu");
        } else {
            ASSERT_EQ_FMT((size_t)3, t[1].n, "%zu");
            ASSERT_STR_EQ("c.test", t[1].v[2].name);
        }
        firc_ktcp_cmds_free(&c);
        for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { firc_pin_table_free(&t[d]); }
        if (seen <= at) { break; }
    }
    ASSERT(failed >= 3);
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { firc_pin_table_free(&base[d]); }
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

typedef struct {
    int calls;
    char text[256];
} oom_pins_t;

static void oom_pins(uint8_t dev, const firc_ktcp_cmds_t *c, void *ud) {
    (void)dev;
    oom_pins_t *r = ud;
    r->calls++;
    snprintf(r->text, sizeof r->text, "%s", c->text);
}

TEST an_answer_with_many_desync_groups_allocates_nothing(void) {
    firc_fakeip_cfg_t pc = {0};
    pc.v4.base.len = 4; pc.v4.base.b[0] = 198; pc.v4.base.b[1] = 18;
    pc.v4.pool_cidr = 15; pc.v4.chunk_cidr = 24;
    pc.v6.base.len = 16; pc.v6.base.b[0] = 0xfd; pc.v6.base.b[1] = 0x37;
    pc.v6.pool_cidr = 48; pc.v6.chunk_cidr = 64;
    pc.max_names = 64; pc.idle_secs = 86400; pc.clamp_secs = 300;
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&pc, &pool));
    firc_dns_pipeline_t *pipe = firc_dns_pipeline_create();
    ASSERT(pipe != NULL);
    firc_rtnl_t *rtnl = NULL;
    firc_ct_t *ct = NULL;
    fake_rtnl_t *kernel = fake_rtnl_start(&rtnl);
    fake_ct_t *ctk = fake_ct_start(&ct);
    ASSERT(kernel != NULL && ctk != NULL);
    firc_app_deps_t deps = {.cfg = &cfg, .rtnl = rtnl, .ct = ct, .pool = pool, .pipeline = pipe};
    firc_app_t *app = firc_app_create(&deps);
    ASSERT(app != NULL);
    firc_app_set_running(app, true);
    oom_pins_t rec = {0};
    firc_app_ktcp_sink_t sink = {.ud = &rec, .pins = oom_pins};
    firc_app_set_ktcp_sink(app, &sink);
    static const uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    static const char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {[1] = "tunvless1"};
    static const bool desync[FIRC_KTCP_DEVICES] = {[1] = true}, none[FIRC_KTCP_DEVICES] = {false};
    firc_app_set_tunnels(app, ports, names, desync, none);
    for (uint8_t i = 1; i <= 17; i++) {
        firc_group_t *g = firc_group_new();
        g->id = (firc_id_t){{i, i, i, i}};
        char label[16];
        snprintf(label, sizeof label, "g%u", (unsigned)i);
        g->name = strdup(label);
        g->iface = strdup("tunvless1");
        g->enable = true;
        snprintf(label, sizeof label, "g%u.test", (unsigned)i);
        firc_rule_t *r = oom_rule(FIRC_RULE_NAMESPACE, label);
        if (i == 1) { r->strategy_tcp = strdup("golden:3"); }
        firc_group_add_rule(g, r);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));
    }
    const firc_id_t g1 = {{1, 1, 1, 1}};
    firc_ip_t v4 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.g1.test", "01010101", 1000, &v4, NULL));
    firc_app_pin_issued(app, g1, "a.g1.test");
    ASSERT_EQ(1, rec.calls);
    ASSERT_STR_EQ("pins\na.g1.test tcp=golden:3\n\n", rec.text);
    arm(1000000);
    firc_app_pin_issued(app, g1, "a.g1.test");
    long seen = intercepted();
    disarm();
    ASSERT_EQ(1, rec.calls);
    ASSERT_EQ_FMT(0L, seen, "%ld");
    firc_app_set_ktcp_sink(app, NULL);
    firc_app_destroy(app);
    firc_ct_close(ct);
    fake_ct_stop(ctk);
    firc_rtnl_close(rtnl);
    fake_rtnl_stop(kernel);
    firc_dns_pipeline_destroy(pipe);
    firc_fakeip_free(pool);
    firc_config_clear(&cfg);
    PASS();
}

TEST pinned_names_that_ran_out_of_memory_keep_the_last_table(void) {
    firc_fakeip_cfg_t pc = {0};
    pc.v4.base.len = 4; pc.v4.base.b[0] = 198; pc.v4.base.b[1] = 18;
    pc.v4.pool_cidr = 15; pc.v4.chunk_cidr = 24;
    pc.v6.base.len = 16; pc.v6.base.b[0] = 0xfd; pc.v6.base.b[1] = 0x37;
    pc.v6.pool_cidr = 48; pc.v6.chunk_cidr = 64;
    pc.max_names = 64; pc.idle_secs = 86400; pc.clamp_secs = 300;
    long kept = 0, kept_patch = 0, kept_rebuild = 0;
    const firc_id_t g_id = {{1, 1, 1, 1}};
    for (long at = 0;; at++) {
        firc_config_t cfg;
        firc_config_init_defaults(&cfg);
        firc_fakeip_t *pool = NULL;
        ASSERT_EQ(FIRC_OK, firc_fakeip_new(&pc, &pool));
        firc_dns_pipeline_t *pipe = firc_dns_pipeline_create();
        ASSERT(pipe != NULL);
        firc_fake_ipt_t *fake[2] = {firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4), firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6)};
        firc_ipt_t *ipt[2] = {firc_ipt_new(firc_fake_ipt_as_xt(fake[0]), "FIRC_"),
                              firc_ipt_new(firc_fake_ipt_as_xt(fake[1]), "FIRC_")};
        firc_netfilter_register_base_chains(ipt[0], ipt[1]);
        firc_rtnl_t *rtnl = NULL;
        firc_ct_t *ct = NULL;
        fake_rtnl_t *kernel = fake_rtnl_start(&rtnl);
        fake_ct_t *ctk = fake_ct_start(&ct);
        ASSERT(kernel != NULL && ctk != NULL);
        fake_rtnl_set_link_flags(kernel, 0x1 | 0x10);
        firc_app_deps_t deps = {.cfg = &cfg, .ipt4 = ipt[0], .ipt6 = ipt[1], .rtnl = rtnl, .ct = ct, .pool = pool,
                                .pipeline = pipe};
        firc_app_t *app = firc_app_create(&deps);
        ASSERT(app != NULL);
        firc_app_set_running(app, true);
        oom_pins_t rec = {0};
        firc_app_ktcp_sink_t sink = {.ud = &rec, .pins = oom_pins};
        firc_app_set_ktcp_sink(app, &sink);
        static const uint16_t ports[FIRC_KTCP_DEVICES] = {0};
        static const char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {[1] = "tunvless1"};
        static const bool desync[FIRC_KTCP_DEVICES] = {[1] = true}, none[FIRC_KTCP_DEVICES] = {false};
        firc_app_set_tunnels(app, ports, names, desync, none);
        firc_group_t *g = firc_group_new();
        g->id = g_id;
        g->name = strdup("t");
        g->iface = strdup("tunvless1");
        g->enable = true;
        firc_rule_t *r = oom_rule(FIRC_RULE_NAMESPACE, "test");
        r->strategy_tcp = strdup("golden:3");
        firc_group_add_rule(g, r);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));
        firc_ip_t v4 = {{0}, 0};
        ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.test", "01010101", 100000, &v4, NULL));
        firc_app_pin_issued(app, g_id, "a.test");
        ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "c.test", "01010101", 1000, &v4, NULL));
        firc_app_pin_issued(app, g_id, "c.test");
        firc_app_pool_changed(app);
        ASSERT_EQ(2, rec.calls);
        FILE *said = tmpfile();
        ASSERT(said != NULL);
        firc_log_set_fd(fileno(said));
        firc_log_set_output_floor(FIRC_LOG_WARN);
        arm(at);
        firc_fakeip_reclaim(pool, 1000 + 86400);
        long seen = intercepted();
        disarm();
        firc_log_set_output_floor(FIRC_LOG_ERROR);
        firc_log_set_fd(1);
        char log_text[1024] = {0};
        rewind(said);
        size_t got = fread(log_text, 1, sizeof log_text - 1, said);
        fclose(said);
        bool warned = got > 0 && strstr(log_text, "no memory for the pinned names") != NULL;
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen > 0);
        if (firc_app_pin_table(app, 1)->n == 2) {
            kept++;
            ASSERT(warned);
            ASSERT_EQ(2, rec.calls);
            firc_app_pool_changed(app);
        }
        ASSERT_EQ(3, rec.calls);
        ASSERT_STR_EQ("pins\nc.test -\n\n", rec.text);
        ASSERT_EQ_FMT((size_t)1, firc_app_pin_table(app, 1)->n, "%zu");
        ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "b.test", "01010101", 100000, &v4, NULL));
        arm(at);
        firc_app_pin_issued(app, g_id, "b.test");
        long seen_patch = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen_patch > 0);
        const firc_pin_table_t *t = firc_app_pin_table(app, 1);
        if (t->n == 1) {
            kept_patch++;
            ASSERT_STR_EQ("a.test", t->v[0].name);
            ASSERT_EQ(3, rec.calls);
            firc_app_pool_changed(app);
        }
        ASSERT_EQ_FMT((size_t)2, t->n, "%zu");
        ASSERT_EQ(4, rec.calls);
        ASSERT_STR_EQ("pins\nb.test tcp=golden:3\n\n", rec.text);
        static const bool plain[FIRC_KTCP_DEVICES] = {false};
        arm(at);
        firc_app_set_tunnels(app, ports, names, plain, plain);
        long seen_rebuild = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen_rebuild > 0);
        if (firc_app_pin_table(app, 1)->n == 2) {
            kept_rebuild++;
            ASSERT_EQ(4, rec.calls);
            firc_app_pool_changed(app);
        }
        ASSERT_EQ(5, rec.calls);
        ASSERT_STR_EQ("pins\na.test -\nb.test -\n\n", rec.text);
        ASSERT_EQ_FMT((size_t)0, firc_app_pin_table(app, 1)->n, "%zu");
        bool done = seen <= at && seen_patch <= at && seen_rebuild <= at;
        firc_app_set_ktcp_sink(app, NULL);
        firc_app_destroy(app);
        firc_ct_close(ct);
        fake_ct_stop(ctk);
        firc_rtnl_close(rtnl);
        fake_rtnl_stop(kernel);
        firc_ipt_free(ipt[0]);
        firc_ipt_free(ipt[1]);
        firc_dns_pipeline_destroy(pipe);
        firc_fakeip_free(pool);
        firc_config_clear(&cfg);
        if (done || at > 20000) { break; }
    }
    ASSERT(kept >= 4);
    ASSERT(kept_patch >= 3);
    ASSERT(kept_rebuild >= 1);
    PASS();
}

/* catches: a failed copy reported as OK, a half copy handed out, or *out written on failure */
TEST a_rule_copy_that_ran_out_of_memory_hands_out_nothing(void) {
    firc_rule_t *r = firc_rule_new();
    ASSERT(r != NULL);
    ASSERT_EQ(FIRC_OK, firc_rule_set_type(r, "domain"));
    ASSERT_EQ(FIRC_OK, firc_strset(&r->rule, "a.example"));
    ASSERT_EQ(FIRC_OK, firc_strset(&r->proto, "tcp"));
    ASSERT_EQ(FIRC_OK, firc_strset(&r->ports, "443"));
    ASSERT_EQ(FIRC_OK, firc_strset(&r->comment, "c"));
    ASSERT_EQ(FIRC_OK, firc_strset(&r->autolist, "a.example"));
    long failed = 0;
    for (long at = 0; at < 64; at++) {
        firc_rule_t *sentinel = (firc_rule_t *)&failed;
        firc_rule_t *d = sentinel;
        arm(at);
        firc_err_t err = firc_rule_dup(r, &d);
        long seen = intercepted();
        disarm();
        ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen > 0);
        if (err == FIRC_OK) {
            ASSERT_STR_EQ("a.example", d->autolist);
            ASSERT_STR_EQ("443", d->ports);
            firc_rule_free(d);
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, err);
        ASSERT(d == sentinel);
        failed++;
    }
    ASSERT_EQ_FMTm("a copy needs the rule and five strings", 6L, failed, "%ld");
    firc_rule_free(r);
    PASS();
}

TEST a_groups_subnets_need_every_allocation(void) {
    firc_group_t *g = firc_group_new();
    firc_group_list_t *l = test_group_add_list_at(g, "http://a.test/l");
    firc_rule_t *r = firc_rule_new();
    ASSERT(g != NULL && l != NULL && r != NULL);
    r->enable = true;
    ASSERT(firc_rule_set_type(r, "subnet") == FIRC_OK && firc_strset(&r->rule, "10.0.0.0/8") == FIRC_OK &&
           firc_strset(&r->proto, "tcp") == FIRC_OK && firc_strset(&r->ports, "443") == FIRC_OK);
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(g, r));
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&l->rules, "2001:db8::/32", "subnet6", true, (firc_id_t){{1, 0, 0, 0}}));
    long failed = 0;
    for (long i = 0;; i++) {
        firc_subnets_t s;
        firc_list_index_drop(&l->rules);
        arm(i);
        firc_err_t err = firc_group_subnets(g, &s);
        disarm();
        if (err == FIRC_OK) {
            ASSERT(s.n4 == 1 && s.n6 == 1);
            firc_subnets_free(&s);
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, err);
        ASSERT(s.v4 == NULL && s.v6 == NULL && s.text == NULL);
        failed++;
    }
    ASSERT_EQ_FMTm("the index, its matcher and its IPv6; then both families and the ports", 6L, failed, "%ld");
    firc_group_free(g);
    PASS();
}

static firc_dns_msg_t *oom_query(const char *label, const char *tld)
{
    uint8_t b[64] = {0};
    b[1] = 0x42;
    b[2] = 0x01;
    b[5] = 1;
    size_t p = 12;
    b[p++] = (uint8_t)strlen(label);
    memcpy(b + p, label, strlen(label));
    p += strlen(label);
    b[p++] = (uint8_t)strlen(tld);
    memcpy(b + p, tld, strlen(tld));
    p += strlen(tld);
    p++;
    b[p + 1] = FIRC_DNS_TYPE_A;
    b[p + 3] = 1;
    p += 4;
    firc_dns_msg_t *m = NULL;
    return firc_dns_msg_parse(b, p, &m) == FIRC_OK ? m : NULL;
}

static firc_group_t *oom_answer_group(firc_config_t *cfg, const char *iface, uint8_t id, const char *name,
                                      const char *answer)
{
    firc_group_t *g = firc_group_new();
    firc_strset(&g->name, iface);
    firc_strset(&g->iface, iface);
    g->enable = true;
    g->id.b[3] = id;
    firc_rule_t *r = firc_rule_new();
    r->id = test_random_id();
    firc_rule_set_type(r, "domain");
    firc_strset(&r->rule, name);
    firc_strset(&r->answer, answer);
    r->enable = true;
    firc_group_add_rule(g, r);
    firc_config_add_group(cfg, g);
    return g;
}

TEST an_answer_that_cannot_be_held_is_servfail_never_the_name_asked(void) {
    firc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    oom_answer_group(&cfg, "nwg0", 7, "pin.test", "10.8.0.5");
    oom_answer_group(&cfg, FIRC_IFACE_HOSTS, 8, "lan.test", "10.0.0.1");
    firc_dns_pipeline_t *pl = firc_dns_pipeline_create();
    firc_resolve_router_t *router = firc_resolve_router_new(pl);
    ASSERT(pl != NULL && router != NULL);
    firc_dns_pipeline_set_snapshot(pl, firc_ruleset_snapshot_build(&cfg));
    firc_ip_t client = {{192, 168, 1, 5}, 4};
    const char *labels[] = {"pin", "lan"};
    const uint8_t ids[] = {7, 8};
    for (size_t i = 0; i < 2; i++) {
        firc_dns_msg_t *q = oom_query(labels[i], "test");
        ASSERT(q != NULL);
        firc_dnsproxy_route_t out;
        ASSERT(firc_resolve_router_decide(router, q, &client, &out));
        ASSERT(out.hosts != NULL);
        ASSERT_FALSE(out.servfail);
        free(out.hosts);
        memset(&out, 0x5a, sizeof(out));
        arm(0);
        bool decided = firc_resolve_router_decide(router, q, &client, &out);
        long seen = intercepted();
        disarm();
        firc_dns_msg_free(q);
        ASSERT_EQ(1, seen);
        ASSERT(decided);
        ASSERT(out.servfail);
        ASSERT(out.hosts == NULL);
        ASSERT_FALSE(out.blocked);
        ASSERT_EQ_FMT((size_t)0, out.n_servers, "%zu");
        ASSERT_EQ(ids[i], out.group_id.b[3]);
        ASSERT_EQ(ids[i], out.owner.b[3]);
    }
    firc_resolve_router_free(router);
    firc_dns_pipeline_destroy(pl);
    firc_config_clear(&cfg);
    PASS();
}

TEST adding_many_wildcards_reallocates_logarithmically(void) {
    enum { N = 4096 };
    firc_matcher_t *m = firc_matcher_new();
    ASSERT(m != NULL);
    g_realloc_calls = 0;
    for (int i = 0; i < N; i++) {
        char rule[32];
        snprintf(rule, sizeof(rule), "*kw%d.*", i);
        ASSERT_EQ(FIRC_OK, firc_matcher_add(m, FIRC_RULE_WILDCARD, rule));
    }
    ASSERT(g_realloc_calls > 0 && g_realloc_calls <= 16);
    ASSERT(firc_matcher_match(m, "a.kw0.example"));
    ASSERT(firc_matcher_match(m, "a.kw4095.example"));
    ASSERT_FALSE(firc_matcher_match(m, "a.kw4096.example"));
    firc_matcher_free(m);
    PASS();
}

static uint32_t via_mark_of(firc_app_t *app, const char *target) {
    uint32_t mark = 0;
    char why[128];
    (void)firc_app_via_route_of(app, target, &mark, why, sizeof why);
    return mark;
}

static void via_one(firc_app_via_route_t *v, const char *target, uint32_t mark, bool up) {
    memset(v, 0, sizeof *v);
    snprintf(v->target, sizeof v->target, "%s", target);
    v->mark = mark;
    v->up = up;
}

TEST a_fetch_route_that_cannot_be_recorded_hands_out_no_stale_mark(void) {
    long seen_any = 0;
    for (int shape = 0; shape < 3; shape++) {
        for (long at = 0; at < 50; at++) {
            firc_config_t cfg;
            if (firc_config_init_defaults(&cfg) != FIRC_OK) { continue; }
            firc_app_deps_t deps = {.cfg = &cfg};
            firc_app_t *app = firc_app_create(&deps);
            ASSERT(app != NULL);
            firc_app_via_route_t was;
            via_one(&was, "iface:Wireguard0", 0x110000u, true);
            firc_app_set_via_routes(app, &was, 1);
            ASSERT_EQ(0x110000u, via_mark_of(app, "iface:Wireguard0"));

            firc_app_via_route_t now;
            via_one(&now, "iface:Wireguard0", shape == 0 ? 0x110000u : 0x220000u, shape != 0);
            arm(at);
            if (shape == 2) {
                firc_tun_route_t tr = {.mark = now.mark, .up = now.up};
                snprintf(tr.target, sizeof tr.target, "%s", now.target);
                firc_app_set_tun_routes(app, &tr, 1);
            } else {
                firc_app_set_via_routes(app, &now, 1);
            }
            long seen = intercepted();
            disarm();
            if (seen > 0) { seen_any++; }
            uint32_t mark = via_mark_of(app, "iface:Wireguard0");
            firc_app_destroy(app);
            firc_config_clear(&cfg);
            if (shape == 0) { ASSERT_EQ_FMT(0u, mark, "%u"); }
            ASSERT(mark != 0x110000u);
            if (seen == 0 && at > 0) { break; }
        }
    }
    ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen_any > 0);
    PASS();
}

static bool fetch_entry_with(const firc_resolve_router_t *r, uint32_t mark) {
    const firc_resolve_table_t *t = firc_resolve_router_table(r);
    for (size_t i = 0; t != NULL && i < t->n; i++) {
        if (t->items[i].fetch && t->items[i].mark == mark) { return true; }
    }
    return false;
}

TEST a_dropped_fetch_route_forgets_its_marks_and_comes_back_after_the_shortage(void) {
    const uint32_t mark = 0x110000u | FIRC_MARK_HANDLED;
    long dropped = 0;
    for (long at = 0; at < 60; at++) {
        firc_config_t cfg;
        if (firc_config_init_defaults(&cfg) != FIRC_OK) { continue; }
        firc_dns_pipeline_t *p = firc_dns_pipeline_create();
        firc_resolve_router_t *router = firc_resolve_router_new(p);
        firc_doh_t *doh = firc_doh_new(NULL);
        firc_dot_t *dot = firc_dot_new(NULL);
        ASSERT(router != NULL && doh != NULL && dot != NULL);
        firc_app_deps_t deps = {.cfg = &cfg, .pipeline = p, .router = router, .doh = doh, .dot = dot};
        firc_app_t *app = firc_app_create(&deps);
        ASSERT(app != NULL);
        firc_app_via_route_t was;
        via_one(&was, "tun1", 0x110000u, true);
        firc_app_set_via_routes(app, &was, 1);
        ASSERT(fetch_entry_with(router, mark));
        g_n_doh_forgot = g_n_dot_forgot = 0;
        g_doh_forgot = g_dot_forgot = 0;
        arm_from(at);
        firc_app_republish_resolve_routes(app);
        disarm();
        bool kept = fetch_entry_with(router, mark);
        int doh_n = g_n_doh_forgot, dot_n = g_n_dot_forgot;
        uint32_t doh_m = g_doh_forgot, dot_m = g_dot_forgot;
        firc_app_retry_owed(app, false);
        bool back = fetch_entry_with(router, mark);
        firc_app_destroy(app);
        firc_dot_free(dot);
        firc_doh_free(doh);
        firc_resolve_router_free(router);
        firc_dns_pipeline_destroy(p);
        firc_config_clear(&cfg);
        ASSERT(back);
        if (kept) { continue; }
        dropped++;
        ASSERT_EQ(1, doh_n);
        ASSERT_EQ(1, dot_n);
        ASSERT_EQ_FMT(mark, doh_m, "%#x");
        ASSERT_EQ_FMT(mark, dot_m, "%#x");
    }
    ASSERTm("no allocation failure dropped the route -- the test proves nothing", dropped > 0);
    PASS();
}

TEST a_fetch_route_that_cannot_be_republished_leaves_no_resolver_entry(void) {
    long seen_any = 0;
    for (long at = 0; at < 60; at++) {
        firc_config_t cfg;
        if (firc_config_init_defaults(&cfg) != FIRC_OK) { continue; }
        firc_dns_pipeline_t *p = firc_dns_pipeline_create();
        firc_resolve_router_t *router = firc_resolve_router_new(p);
        ASSERT(router != NULL);
        firc_app_deps_t deps = {.cfg = &cfg, .pipeline = p, .router = router};
        firc_app_t *app = firc_app_create(&deps);
        ASSERT(app != NULL);
        firc_app_via_route_t was;
        via_one(&was, "tun1", 0x110000u, true);
        firc_app_set_via_routes(app, &was, 1);
        ASSERT(fetch_entry_with(router, 0x110000u | FIRC_MARK_HANDLED));
        firc_app_via_route_t now;
        via_one(&now, "tun1", 0x220000u, true);
        arm_from(at);
        firc_app_set_via_routes(app, &now, 1);
        long seen = intercepted();
        disarm();
        if (seen > 0) { seen_any++; }
        bool stale = fetch_entry_with(router, 0x110000u | FIRC_MARK_HANDLED);
        firc_app_destroy(app);
        firc_resolve_router_free(router);
        firc_dns_pipeline_destroy(p);
        firc_config_clear(&cfg);
        ASSERT_FALSE(stale);
        if (seen == 0 && at > 0) { break; }
    }
    ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen_any > 0);
    PASS();
}

typedef struct resolver_rig {
    firc_config_t cfg;
    firc_dns_pipeline_t *p;
    firc_resolve_router_t *router;
    firc_doh_t *doh;
    firc_dot_t *dot;
    firc_app_t *app;
} resolver_rig_t;

static bool rig_up(resolver_rig_t *r, uint32_t mark) {
    memset(r, 0, sizeof *r);
    if (firc_config_init_defaults(&r->cfg) != FIRC_OK) { return false; }
    r->p = firc_dns_pipeline_create();
    r->router = firc_resolve_router_new(r->p);
    r->doh = firc_doh_new(NULL);
    r->dot = firc_dot_new(NULL);
    if (r->router == NULL || r->doh == NULL || r->dot == NULL) { return false; }
    firc_app_deps_t deps = {.cfg = &r->cfg, .pipeline = r->p, .router = r->router, .doh = r->doh, .dot = r->dot};
    r->app = firc_app_create(&deps);
    if (r->app == NULL) { return false; }
    firc_app_via_route_t v;
    via_one(&v, "tun1", mark, true);
    firc_app_set_via_routes(r->app, &v, 1);
    return true;
}

static void rig_down(resolver_rig_t *r) {
    firc_app_destroy(r->app);
    firc_dot_free(r->dot);
    firc_doh_free(r->doh);
    firc_resolve_router_free(r->router);
    firc_dns_pipeline_destroy(r->p);
    firc_config_clear(&r->cfg);
}

static int g_svc_calls, g_route_calls;

static void count_svc(void *ud) {
    (void)ud;
    g_svc_calls++;
}

static void count_route(void *ud) {
    (void)ud;
    g_route_calls++;
}

static int log_count(int fd, const char *needle) {
    char log[16384];
    ssize_t got = read(fd, log, sizeof log - 1);
    log[got > 0 ? got : 0] = '\0';
    int n = 0;
    for (const char *at = log; (at = strstr(at, needle)) != NULL; at++) { n++; }
    return n;
}

TEST a_lasting_resolver_shortage_retries_only_the_rebuild_and_says_so_once(void) {
    const char *said = "failed to rebuild the group resolver routes";
    long episodes = 0;
    for (long at = 0; at < 80; at++) {
        resolver_rig_t r;
        ASSERT(rig_up(&r, 0x110000u));
        firc_app_set_svc_listener(r.app, count_svc, NULL);
        firc_app_set_route_listener(r.app, count_route, NULL);
        int fds[2];
        ASSERT_EQ(0, pipe(fds));
        firc_log_set_output_floor(FIRC_LOG_WARN);
        firc_log_set_fd(fds[1]);
        g_svc_calls = g_route_calls = 0;
        arm_from(0);
        firc_app_republish_resolve_routes(r.app);
        disarm();
        for (int tick = 0; tick < 4; tick++) {
            arm(at);
            firc_app_retry_owed(r.app, false);
            disarm();
        }
        bool dropped = !fetch_entry_with(r.router, 0x110000u | FIRC_MARK_HANDLED);
        int svc = g_svc_calls, route = g_route_calls;
        firc_app_retry_owed(r.app, false);
        bool back = fetch_entry_with(r.router, 0x110000u | FIRC_MARK_HANDLED);
        arm_from(0);
        firc_app_republish_resolve_routes(r.app);
        disarm();
        firc_app_retry_owed(r.app, false);
        firc_log_set_fd(STDOUT_FILENO);
        firc_log_set_output_floor(FIRC_LOG_ERROR);
        close(fds[1]);
        int warned = log_count(fds[0], said);
        close(fds[0]);
        rig_down(&r);
        ASSERT(back);
        if (!dropped) { continue; }
        episodes++;
        ASSERT_EQ(1, svc);
        ASSERT_EQ(1, route);
        ASSERT_EQ(2, warned);
    }
    ASSERTm("no shortage dropped the route -- the test proves nothing", episodes > 0);
    PASS();
}

TEST a_resolver_shortage_never_leaves_a_retired_mark_unforgotten(void) {
    const uint32_t old_mark = 0x110000u | FIRC_MARK_HANDLED;
    long seen_any = 0;
    for (long at = 0; at < 80; at++) {
        resolver_rig_t r;
        ASSERT(rig_up(&r, 0x110000u));
        ASSERT(fetch_entry_with(r.router, old_mark));
        firc_app_via_route_t now;
        via_one(&now, "tun1", 0x220000u, true);
        g_watch_mark = old_mark;
        g_watch_doh = g_watch_dot = false;
        arm(at);
        firc_app_set_via_routes(r.app, &now, 1);
        long seen = intercepted();
        disarm();
        firc_app_retry_owed(r.app, false);
        bool doh = g_watch_doh, dot = g_watch_dot;
        bool stale = fetch_entry_with(r.router, old_mark);
        g_watch_mark = 0;
        rig_down(&r);
        if (seen > at) { seen_any++; }
        ASSERT_FALSE(stale);
        ASSERT(doh);
        ASSERT(dot);
        if (seen <= at) { break; }
    }
    ASSERTm("the allocator seam intercepted nothing -- the test proves nothing", seen_any > 0);
    PASS();
}

static int g_told_targets;

static void count_targets(void *ud, const char (*targets)[22], size_t n) {
    (void)ud;
    (void)targets;
    (void)n;
    g_told_targets++;
}

TEST a_list_target_tell_that_ran_out_of_memory_is_told_again(void) {
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);
    ASSERT(app != NULL);
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{7, 7, 7, 7}};
    ASSERT_EQ(FIRC_OK, firc_strset(&g->name, "g"));
    ASSERT_EQ(FIRC_OK, firc_strset(&g->iface, "eth0"));
    firc_group_list_t *l = test_group_add_list_at(g, "https://x.example/l");
    ASSERT(l != NULL);
    snprintf(l->fetch_via, sizeof l->fetch_via, "%s", "tun1");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));
    g_told_targets = 0;
    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_WARN);
    firc_log_set_fd(fds[1]);
    arm_from(0);
    firc_app_set_list_targets_listener(app, count_targets, NULL);
    firc_app_retry_owed(app, false);
    disarm();
    int failed = g_told_targets;
    firc_app_retry_owed(app, false);
    int owed = g_told_targets;
    firc_app_retry_owed(app, false);
    int settled = g_told_targets;
    arm_from(0);
    firc_app_retry_owed(app, true);
    disarm();
    firc_app_retry_owed(app, false);
    firc_log_set_fd(STDOUT_FILENO);
    firc_log_set_output_floor(FIRC_LOG_ERROR);
    close(fds[1]);
    char log[4096];
    ssize_t got = read(fds[0], log, sizeof log - 1);
    close(fds[0]);
    log[got > 0 ? got : 0] = '\0';
    int warned = 0;
    for (const char *at = log; (at = strstr(at, "the fetch routes of the lists are not updated")) != NULL; at++) {
        warned++;
    }
    firc_app_set_list_targets_listener(app, NULL, NULL);
    firc_app_destroy(app);
    firc_config_clear(&cfg);
    ASSERT_EQ(0, failed);
    ASSERT_EQ(1, owed);
    ASSERT_EQ(1, settled);
    ASSERT_EQ(2, warned);
    PASS();
}

TEST an_event_without_memory_leaves_no_gap_for_the_reader(void) {
    firc_event_reset_for_test();
    firc_event_t e = {.kind = FIRC_EVENT_DNS}, out[4];
    firc_event_put(&e);
    uint64_t since = firc_event_last(), next = 0, dropped = 7;
    arm(0);
    firc_event_put(&e);
    long seen = intercepted();
    disarm();
    ASSERT_EQ(1, seen);
    ASSERT_EQ(0, firc_event_read(since, out, 4, &next, &dropped));
    ASSERT_EQ(0, dropped);
    firc_event_put(&e);
    ASSERT_EQ(1, firc_event_read(since, out, 4, &next, &dropped));
    ASSERT_EQ(0, dropped);
    ASSERT_EQ(since + 1, out[0].seq);
    firc_event_reset_for_test();
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    firc_log_set_output_floor(FIRC_LOG_ERROR);
    firc_sub_fetch_global_init();
    GREATEST_MAIN_BEGIN();
    RUN_TEST(text_parse_preserves_body_without_a_full_copy);
    RUN_TEST(an_allocation_failure_is_never_reported_as_a_bad_line);
    RUN_TEST(a_rule_copy_that_ran_out_of_memory_hands_out_nothing);
    RUN_TEST(a_pin_build_or_diff_that_ran_out_of_memory_leaves_its_output);
    RUN_TEST(pinned_names_that_ran_out_of_memory_keep_the_last_table);
    RUN_TEST(an_answer_with_many_desync_groups_allocates_nothing);
    RUN_TEST(a_groups_subnets_need_every_allocation);
    RUN_TEST(an_override_is_never_dropped_because_memory_ran_out);
    RUN_TEST(a_snapshot_never_outlives_the_list_it_borrows);
    RUN_TEST(a_patch_whose_republish_fails_leaves_no_snapshot_on_the_dropped_index);
    RUN_TEST(a_replace_that_drops_a_list_never_leaves_a_snapshot_on_it);
    RUN_TEST(a_failure_never_shortens_the_list_silently);
    RUN_TEST(a_flow_that_cannot_be_remembered_is_reported_anyway);
    RUN_TEST(a_capture_that_could_not_be_staged_leaves_no_chain);
    RUN_TEST(a_job_that_ran_out_of_memory_says_so);
    RUN_TEST(a_start_is_always_followed_by_an_end);
    RUN_TEST(a_gibibyte_bomb_is_refused_without_allocating_past_the_cap);
    RUN_TEST(a_failed_delta_line_leaves_the_commands_as_they_were);
    RUN_TEST(a_failed_map_or_close_set_leaves_the_commands_as_they_were);
    RUN_TEST(a_flush_that_cannot_be_queued_closes_at_once);
    RUN_TEST(adding_many_wildcards_reallocates_logarithmically);
    RUN_TEST(an_answer_that_cannot_be_held_is_servfail_never_the_name_asked);
    RUN_TEST(a_fetch_route_that_cannot_be_recorded_hands_out_no_stale_mark);
    RUN_TEST(a_fetch_route_that_cannot_be_republished_leaves_no_resolver_entry);
    RUN_TEST(a_dropped_fetch_route_forgets_its_marks_and_comes_back_after_the_shortage);
    RUN_TEST(a_list_target_tell_that_ran_out_of_memory_is_told_again);
    RUN_TEST(a_lasting_resolver_shortage_retries_only_the_rebuild_and_says_so_once);
    RUN_TEST(a_resolver_shortage_never_leaves_a_retired_mark_unforgotten);
    RUN_TEST(an_event_without_memory_leaves_no_gap_for_the_reader);
    GREATEST_MAIN_END();
}
