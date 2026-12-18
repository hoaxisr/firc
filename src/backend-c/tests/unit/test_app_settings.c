#include "greatest.h"
#include "tmpdirs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "firc/app.h"
#include "firc/dnsproxy.h"
#include "firc/log.h"
#include "firc/settings.h"
#include "firc/yamlio.h"

typedef struct {
    firc_config_t cfg;
    firc_loop_t *loop;
    firc_dnsproxy_t *proxy;
    firc_app_t *app;
} rig_t;

static firc_dns_verdict_t pass_hook(firc_dns_msg_t *msg, const firc_ip_t *client,
                                    const char *network, firc_dns_resolver_t resolver, bool answered, void *ud) {
    (void)msg;
    (void)client;
    (void)network;
    (void)resolver;
    (void)answered;
    (void)ud;
    return FIRC_DNS_PASS;
}

static bool rig_up(rig_t *r) {
    memset(r, 0, sizeof(*r));
    firc_log_set_output_floor(FIRC_LOG_INFO);
    if (firc_config_init_defaults(&r->cfg) != FIRC_OK) { return false; }
    if (firc_loop_create(&r->loop) != FIRC_OK) { return false; }
    firc_dnsproxy_config_t pcfg = {.listen_addr = "127.0.0.1", .listen_port = 1,
                                   .upstream_addr = "127.0.0.1", .upstream_port = 53,
                                   .timeout_ms = 1000, .max_concurrent = 4, .max_idle_conns = 2};
    if (firc_dnsproxy_create(&pcfg, r->loop, pass_hook, NULL, &r->proxy) != FIRC_OK) { return false; }
    firc_app_deps_t deps = {.cfg = &r->cfg, .proxy = r->proxy};
    r->app = firc_app_create(&deps);
    return r->app != NULL;
}

static void rig_down(rig_t *r) {
    firc_app_destroy(r->app);
    firc_dnsproxy_destroy(r->proxy);
    firc_loop_destroy(r->loop);
    firc_config_clear(&r->cfg);
    firc_log_set_output_floor(FIRC_LOG_INFO);
}

static size_t row(const char *path) {
    const firc_setting_t *s = firc_setting_find(path);
    return s != NULL ? (size_t)(s - firc_settings) : FIRC_SETTINGS_COUNT;
}

/* The saved block with three live settings and one restart setting changed, as from the page. */
static firc_err_t edited(const firc_app_t *app, firc_app_config_t *next) {
    memset(next, 0, sizeof(*next));
    firc_err_t err = firc_app_config_copy(next, firc_app_saved_settings(app));
    if (err == FIRC_OK) { err = firc_strset(&next->dns_proxy.upstream.address, "9.9.9.9"); }
    next->dns_proxy.disable_drop_aaaa = true;
    next->update.check = true;
    next->fakeip.max_names = 4096;
    return err;
}

static char *emit(const firc_app_config_t *a) {
    firc_config_t shell;
    memset(&shell, 0, sizeof(shell));
    shell.app = *a;
    char *out = NULL;
    size_t len = 0;
    return firc_config_save_buffer_part(&shell, "0.7.0", FIRC_CFG_SETTINGS, &out, &len) == FIRC_OK
               ? out
               : NULL;
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    char *buf = calloc(1, 65536);
    size_t n = buf != NULL ? fread(buf, 1, 65535, f) : 0;
    (void)n;
    fclose(f);
    return buf;
}

TEST saving_drop_https_reaches_the_proxy_at_once(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_FALSE(firc_dnsproxy_drop_https(r.proxy));
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(r.app)));
    next.dns_proxy.drop_https = true;
    bool applied[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", applied, NULL));
    firc_app_config_clear(&next);
    ASSERT(firc_dnsproxy_drop_https(r.proxy));
    ASSERT(applied[row("app.dnsProxy.dropHttps")]);
    ASSERT(firc_app_running_settings(r.app)->dns_proxy.drop_https);
    rig_down(&r);
    PASS();
}

TEST the_live_apply_sets_the_group_timeout(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(r.app)));
    next.dns_proxy.group_timeout = 700 * FIRC_DURATION_MS;
    bool applied[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", applied, NULL));
    firc_app_config_clear(&next);
    ASSERT_EQ(700u, firc_dnsproxy_group_timeout_ms(r.proxy));
    ASSERT(applied[row("app.dnsProxy.groupTimeout")]);
    ASSERT_EQ(700 * FIRC_DURATION_MS, firc_app_running_settings(r.app)->dns_proxy.group_timeout);
    rig_down(&r);
    PASS();
}

TEST a_reload_sets_the_group_timeout(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(r.app)));
    next.dns_proxy.group_timeout = 2300 * FIRC_DURATION_MS;
    bool applied[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(FIRC_OK, firc_app_reload_settings(r.app, &next, applied));
    firc_app_config_clear(&next);
    ASSERT_EQ(2300u, firc_dnsproxy_group_timeout_ms(r.proxy));
    ASSERT(applied[row("app.dnsProxy.groupTimeout")]);
    rig_down(&r);
    PASS();
}

/* Catches: a live setting not applied, a restart setting applied, or pending-restart wrong. */
TEST a_put_applies_the_live_settings_and_holds_the_rest(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    firc_app_config_t next;
    ASSERT_EQ(FIRC_OK, edited(r.app, &next));
    bool applied[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", applied, NULL));
    firc_app_config_clear(&next);

    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
        bool want = i == row("app.dnsProxy.upstream.address") ||
                    i == row("app.dnsProxy.disableDropAAAA") || i == row("app.update.check");
        ASSERT_EQm(firc_settings[i].path, want, applied[i]);
    }
    uint16_t port = 0;
    ASSERT_STR_EQ("9.9.9.9", firc_dnsproxy_upstream(r.proxy, &port));
    ASSERT_EQ(53, port);
    const firc_app_config_t *run = firc_app_running_settings(r.app);
    ASSERT(run->update.check);
    ASSERT(run->dns_proxy.disable_drop_aaaa);
    ASSERT_STR_EQ("9.9.9.9", run->dns_proxy.upstream.address);
    ASSERT_EQm("a restart setting does not reach the running copy", 65536u, run->fakeip.max_names);
    ASSERT_EQ(4096u, firc_app_saved_settings(r.app)->fakeip.max_names);

    bool pending[FIRC_SETTINGS_COUNT];
    ASSERT_EQ((size_t)1, firc_app_pending_restart(r.app, pending));
    ASSERT(pending[row("app.addressPool.maxNames")]);
    rig_down(&r);
    PASS();
}

TEST a_put_writes_firc_conf_and_not_groups_yaml(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    char dir[] = "/tmp/firc_app_settings_XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[128], groups[128];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    snprintf(groups, sizeof(groups), "%s/groups.yaml", dir);

    firc_app_config_t next;
    ASSERT_EQ(FIRC_OK, edited(r.app, &next));
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, conf, "0.7.0", NULL, NULL));
    firc_app_config_clear(&next);

    char *text = slurp(conf);
    ASSERT(text != NULL);
    ASSERT(strstr(text, "maxNames: 4096\n") != NULL);
    ASSERT(strstr(text, "address: 9.9.9.9\n") != NULL);
    ASSERT_FALSE(strstr(text, "groups:") != NULL);
    ASSERTm("groups.yaml is not written", access(groups, F_OK) != 0);
    free(text);
    rig_down(&r);
    PASS();
}

/* Catches: the flag not copied saved to running (the timer never sees it) or shown as pending restart. */
TEST turning_the_update_check_on_reaches_the_running_copy(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_FALSE(firc_app_running_settings(r.app)->update.check);
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(r.app)));
    next.update.check = true;
    bool applied[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", applied, NULL));
    firc_app_config_clear(&next);
    ASSERT(firc_app_running_settings(r.app)->update.check);
    ASSERT(firc_app_saved_settings(r.app)->update.check);
    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
        ASSERT_EQm(firc_settings[i].path, i == row("app.update.check"), applied[i]);
    }
    bool pending[FIRC_SETTINGS_COUNT];
    ASSERT_EQ((size_t)0, firc_app_pending_restart(r.app, pending));
    rig_down(&r);
    PASS();
}

/* Catches: firc.conf written on a PUT that changes nothing. */
TEST a_put_that_changes_nothing_writes_nothing(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    char dir[] = "/tmp/firc_app_settings_XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[128];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(r.app)));
    bool applied[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, conf, "0.7.0", applied, NULL));
    firc_app_config_clear(&next);
    ASSERT(access(conf, F_OK) != 0);
    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) { ASSERT_FALSE(applied[i]); }
    rig_down(&r);
    PASS();
}

/* Catches: the new settings adopted before the file write succeeded. */
TEST a_put_whose_file_cannot_be_written_changes_nothing(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    firc_app_config_t next;
    ASSERT_EQ(FIRC_OK, edited(r.app, &next));
    ASSERT(firc_app_put_settings(r.app, &next, "/nonexistent-firc-dir/firc.conf", "0.7.0", NULL, NULL) !=
           FIRC_OK);
    firc_app_config_clear(&next);
    ASSERT_EQ(65536u, firc_app_saved_settings(r.app)->fakeip.max_names);
    ASSERT_STR_EQ("127.0.0.1", firc_dnsproxy_upstream(r.proxy, NULL));
    ASSERT_FALSE(firc_app_running_settings(r.app)->update.check);
    rig_down(&r);
    PASS();
}

/* Catches: a reload copying or applying the settings differently from a PUT. */
TEST a_reload_leaves_the_daemon_as_a_put_does(void) {
    rig_t a, b;
    ASSERT(rig_up(&a));
    ASSERT(rig_up(&b));
    firc_app_config_t na, nb;
    ASSERT_EQ(FIRC_OK, edited(a.app, &na));
    ASSERT_EQ(FIRC_OK, edited(b.app, &nb));
    bool by_put[FIRC_SETTINGS_COUNT], by_reload[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(a.app, &na, NULL, "0.7.0", by_put, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_reload_settings(b.app, &nb, by_reload));
    firc_app_config_clear(&na);
    firc_app_config_clear(&nb);

    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
        ASSERT_EQm(firc_settings[i].path, by_put[i], by_reload[i]);
    }
    char *sa = emit(firc_app_saved_settings(a.app)), *sb = emit(firc_app_saved_settings(b.app));
    char *ra = emit(firc_app_running_settings(a.app)), *rb = emit(firc_app_running_settings(b.app));
    ASSERT(sa && sb && ra && rb);
    ASSERT_STR_EQ(sa, sb);
    ASSERT_STR_EQ(ra, rb);
    ASSERT_STR_EQ(firc_dnsproxy_upstream(a.proxy, NULL), firc_dnsproxy_upstream(b.proxy, NULL));
    free(sa);
    free(sb);
    free(ra);
    free(rb);
    rig_down(&b);
    rig_down(&a);
    PASS();
}

/* Catches: a config save writing the running settings over the saved ones. */
TEST save_config_writes_the_saved_settings(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    char dir[] = "/tmp/firc_app_settings_XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[128], groups[128];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    snprintf(groups, sizeof(groups), "%s/groups.yaml", dir);
    firc_app_config_t next;
    ASSERT_EQ(FIRC_OK, edited(r.app, &next));
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", NULL, NULL));
    firc_app_config_clear(&next);

    ASSERT_EQ(FIRC_OK, firc_app_save_config(r.app, conf, "0.7.0"));
    char *text = slurp(conf);
    ASSERT(text != NULL);
    ASSERT(strstr(text, "maxNames: 4096\n") != NULL);
    free(text);
    rig_down(&r);
    PASS();
}

typedef struct {
    int calls;
    bool on;
    firc_err_t answer;
} stats_spy_t;

static firc_err_t spy_stats(void *ud, bool on) {
    stats_spy_t *spy = ud;
    spy->calls++;
    spy->on = on;
    return spy->answer;
}

static firc_err_t stats_off(const firc_app_t *app, firc_app_config_t *next) {
    memset(next, 0, sizeof(*next));
    firc_err_t err = firc_app_config_copy(next, firc_app_saved_settings(app));
    next->dns_proxy.disable_stats = true;
    return err;
}

/* Catches: a PUT or a reload of disableStats not reaching the stats switch, or reaching it with the flag unnegated. */
TEST a_put_and_a_reload_both_switch_the_stats(void) {
    rig_t a, b;
    ASSERT(rig_up(&a));
    ASSERT(rig_up(&b));
    stats_spy_t sa = {0}, sb = {0};
    ASSERT_EQ(FIRC_OK, firc_app_set_dnsstats(a.app, spy_stats, &sa));
    ASSERT_EQ(FIRC_OK, firc_app_set_dnsstats(b.app, spy_stats, &sb));
    sa.calls = sb.calls = 0;
    firc_app_config_t na, nb;
    ASSERT_EQ(FIRC_OK, stats_off(a.app, &na));
    ASSERT_EQ(FIRC_OK, stats_off(b.app, &nb));
    bool by_put[FIRC_SETTINGS_COUNT], by_reload[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(a.app, &na, NULL, "0.7.0", by_put, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_reload_settings(b.app, &nb, by_reload));
    firc_app_config_clear(&na);
    firc_app_config_clear(&nb);
    ASSERT_EQ(1, sa.calls);
    ASSERT_FALSE(sa.on);
    ASSERT_EQ(1, sb.calls);
    ASSERT_FALSE(sb.on);
    ASSERT(by_put[row("app.dnsProxy.disableStats")]);
    ASSERT(by_reload[row("app.dnsProxy.disableStats")]);
    ASSERT(firc_app_running_settings(a.app)->dns_proxy.disable_stats);
    ASSERT(firc_app_running_settings(b.app)->dns_proxy.disable_stats);

    firc_app_config_t again;
    memset(&again, 0, sizeof(again));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&again, firc_app_saved_settings(a.app)));
    again.dns_proxy.disable_drop_aaaa = true;
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(a.app, &again, NULL, "0.7.0", NULL, NULL));
    firc_app_config_clear(&again);
    ASSERTm("a save that leaves the flag alone does not switch", sa.calls == 1);

    memset(&again, 0, sizeof(again));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&again, firc_app_saved_settings(a.app)));
    again.dns_proxy.disable_stats = false;
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(a.app, &again, NULL, "0.7.0", NULL, NULL));
    firc_app_config_clear(&again);
    ASSERT_EQ(2, sa.calls);
    ASSERT(sa.on);
    rig_down(&b);
    rig_down(&a);
    PASS();
}

/* Catches: a switch-on that failed reported as applied, or the running copy saying on while nothing counts. */
TEST a_failed_switch_on_stays_off_and_reports_nomem(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    stats_spy_t spy = {0};
    ASSERT_EQ(FIRC_OK, firc_app_set_dnsstats(r.app, spy_stats, &spy));
    spy.calls = 0;
    firc_app_config_t next;
    ASSERT_EQ(FIRC_OK, stats_off(r.app, &next));
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", NULL, NULL));
    firc_app_config_clear(&next);

    spy.answer = FIRC_ERR_NOMEM;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(r.app)));
    next.dns_proxy.disable_stats = false;
    bool applied[FIRC_SETTINGS_COUNT];
    firc_err_t live = FIRC_OK;
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", applied, &live));
    firc_app_config_clear(&next);
    ASSERT_EQ(FIRC_ERR_NOMEM, live);
    ASSERT_EQ(2, spy.calls);
    ASSERT_FALSE(applied[row("app.dnsProxy.disableStats")]);
    ASSERT(firc_app_running_settings(r.app)->dns_proxy.disable_stats);
    ASSERT_FALSE(firc_app_saved_settings(r.app)->dns_proxy.disable_stats);

    spy.answer = FIRC_OK;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(r.app)));
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", applied, &live));
    firc_app_config_clear(&next);
    ASSERT_EQ(FIRC_OK, live);
    ASSERT_EQm("the same PUT again retries the switch", 3, spy.calls);
    ASSERT(spy.on);
    ASSERT(applied[row("app.dnsProxy.disableStats")]);
    ASSERT_FALSE(firc_app_running_settings(r.app)->dns_proxy.disable_stats);
    rig_down(&r);
    PASS();
}

/* Catches: a hook whose first switch failed leaving the running copy on, so no later save ever differs. */
TEST a_failed_first_switch_marks_the_stats_off(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    stats_spy_t spy = {.answer = FIRC_ERR_NOMEM};
    ASSERT_EQ(FIRC_ERR_NOMEM, firc_app_set_dnsstats(r.app, spy_stats, &spy));
    ASSERT_EQ(1, spy.calls);
    ASSERT(spy.on);
    ASSERT(firc_app_running_settings(r.app)->dns_proxy.disable_stats);
    ASSERT_FALSE(firc_app_saved_settings(r.app)->dns_proxy.disable_stats);

    spy.answer = FIRC_OK;
    ASSERT_EQ(FIRC_OK, firc_app_reload_settings(r.app, firc_app_saved_settings(r.app), NULL));
    ASSERT_EQm("a SIGHUP retries it through the same apply", 2, spy.calls);
    ASSERT(spy.on);
    ASSERT_FALSE(firc_app_running_settings(r.app)->dns_proxy.disable_stats);
    rig_down(&r);
    PASS();
}

/* Catches: a PUT that changes nothing switching, marking a row applied, or logging, when nothing failed before. */
TEST a_put_that_changes_nothing_applies_and_logs_nothing(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    stats_spy_t spy = {0};
    ASSERT_EQ(FIRC_OK, firc_app_set_dnsstats(r.app, spy_stats, &spy));
    ASSERT_EQ(1, spy.calls);
    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    firc_log_set_fd(fds[1]);
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(r.app)));
    bool applied[FIRC_SETTINGS_COUNT];
    firc_err_t live = FIRC_ERR_INVAL;
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(r.app, &next, NULL, "0.7.0", applied, &live));
    FIRC_INFO("marker");
    firc_log_set_fd(STDOUT_FILENO);
    firc_log_set_output_floor(FIRC_LOG_INFO);
    close(fds[1]);
    static char buf[512];
    ssize_t n = read(fds[0], buf, sizeof(buf) - 1);
    close(fds[0]);
    firc_app_config_clear(&next);
    ASSERT(n > 0);
    buf[n] = '\0';
    ASSERT_EQ(FIRC_OK, live);
    ASSERT_EQ(1, spy.calls);
    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) { ASSERT_FALSEm(firc_settings[i].path, applied[i]); }
    ASSERTm(buf, strstr(buf, "marker") != NULL && strstr(buf, "settings:") == NULL);
    ASSERTm(buf, strchr(buf, '\n') == strrchr(buf, '\n'));
    rig_down(&r);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(tmpdirs_teardown, NULL);
    RUN_TEST(saving_drop_https_reaches_the_proxy_at_once);
    RUN_TEST(the_live_apply_sets_the_group_timeout);
    RUN_TEST(a_reload_sets_the_group_timeout);
    RUN_TEST(a_put_applies_the_live_settings_and_holds_the_rest);
    RUN_TEST(turning_the_update_check_on_reaches_the_running_copy);
    RUN_TEST(a_put_writes_firc_conf_and_not_groups_yaml);
    RUN_TEST(a_put_that_changes_nothing_writes_nothing);
    RUN_TEST(a_put_whose_file_cannot_be_written_changes_nothing);
    RUN_TEST(a_reload_leaves_the_daemon_as_a_put_does);
    RUN_TEST(save_config_writes_the_saved_settings);
    RUN_TEST(a_put_and_a_reload_both_switch_the_stats);
    RUN_TEST(a_failed_switch_on_stays_off_and_reports_nomem);
    RUN_TEST(a_failed_first_switch_marks_the_stats_off);
    RUN_TEST(a_put_that_changes_nothing_applies_and_logs_nothing);
    GREATEST_MAIN_END();
}
