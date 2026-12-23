#include <stdio.h>
#include <string.h>

#include "unit.h"
#include "../src/opts.h"

int probe_url_set(const char *url, char *why, size_t why_n) {
    (void)url;
    (void)why;
    (void)why_n;
    return 0;
}

const char *probe_url(void) { return NULL; }

int pool_idle_default(int select, int interval_s) {
    return select == POOL_SELECT_LATENCY ? select * 1000 + interval_s : 7777;
}

static int run(struct opts *o, const char *const *urls, size_t n, const char *status) {
    char why[160];
    opts_defaults(o);
    for (size_t i = 0; i < n; i++)
        if (opts_add_check_url(o, urls[i], why, sizeof why) != 0) return -1;
    if (status && opts_set_check_status(o, status) != 0) return -1;
    o->args_n = 1;
    return opts_finish(o, why, sizeof why);
}

static const char *const two[] = { "http://a.example/x", "https://b.example/y" };

static void two_check_urls_without_status_accept_only_2xx(void) {
    struct opts o;
    check("finish ok", 0, run(&o, two, 2, NULL));
    check("strict", 1, o.check_url_strict);
    static const int pass[] = { 200, 204, 299 };
    static const int fail[] = { 199, 300, 301, 404, 500 };
    char what[64];
    for (size_t i = 0; i < sizeof pass / sizeof *pass; i++) {
        snprintf(what, sizeof what, "default accepts %d", pass[i]);
        check(what, 1, status_spec_match(&o.check_status, pass[i]));
    }
    for (size_t i = 0; i < sizeof fail / sizeof *fail; i++) {
        snprintf(what, sizeof what, "default rejects %d", fail[i]);
        check(what, 0, status_spec_match(&o.check_status, fail[i]));
    }
}

static void an_explicit_status_overrides_the_default(void) {
    struct opts o;
    check("finish 204", 0, run(&o, two, 2, "204"));
    check("204 accepted", 1, status_spec_match(&o.check_status, 204));
    check("200 refused", 0, status_spec_match(&o.check_status, 200));
    check("finish star", 0, run(&o, two, 2, "*"));
    check("301 accepted by star", 1, status_spec_match(&o.check_status, 301));
    check("finish 300-399", 0, run(&o, two, 2, "300-399"));
    check("301 accepted by range", 1, status_spec_match(&o.check_status, 301));
    check("200 refused by range", 0, status_spec_match(&o.check_status, 200));
}

static void a_single_check_url_stays_on_the_legacy_probe(void) {
    struct opts o;
    check("finish", 0, run(&o, two, 1, NULL));
    check("not strict", 0, o.check_url_strict);
}

static void a_bracketed_ipv6_check_url_goes_strict_and_accepts_only_2xx(void) {
    struct opts o;
    static const char *const one[] = { "http://[::1]/" };
    check("finish", 0, run(&o, one, 1, NULL));
    check("strict", 1, o.check_url_strict);
    check("200 accepted", 1, status_spec_match(&o.check_status, 200));
    check("204 accepted", 1, status_spec_match(&o.check_status, 204));
    check("301 refused", 0, status_spec_match(&o.check_status, 301));
}

static void latency_idle_unset_takes_the_pool_default_for_its_select_and_interval(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.select = POOL_SELECT_LATENCY;
    o.interval_s = 90;
    o.args_n = 1;
    check("finish", 0, opts_finish(&o, why, sizeof why));
    check("idle", POOL_SELECT_LATENCY * 1000 + 90, o.idle_timeout_s);
}

static void latency_keeps_an_explicit_idle_timeout(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.select = POOL_SELECT_LATENCY;
    o.interval_s = 90;
    o.idle_timeout_set = 1;
    o.idle_timeout_s = 120;
    o.args_n = 1;
    check("finish", 0, opts_finish(&o, why, sizeof why));
    check("idle", 120, o.idle_timeout_s);
}

static void order_does_not_ask_the_pool_for_an_idle_timeout(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.args_n = 1;
    check("finish", 0, opts_finish(&o, why, sizeof why));
    check("idle", 0, o.idle_timeout_s);
}

static void desync_strategies_without_desync_is_refused(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.desync_strategies = "/opt/etc/firc/strategies";
    o.args_n = 1;
    check("exit 2", 2, opts_finish(&o, why, sizeof why));
    check("message", 0, strcmp(why, "--desync-strategies needs --desync"));
}

static void desync_strategies_with_desync_is_accepted(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.desync = 1;
    o.desync_strategies = "/opt/etc/firc/strategies";
    o.args_n = 0;
    check("finish", 0, opts_finish(&o, why, sizeof why));
    check("kept", 0, strcmp(o.desync_strategies, "/opt/etc/firc/strategies"));
}

static void desync_blobs_without_desync_is_refused(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.desync_blobs = "/opt/etc/firc/blobs";
    o.args_n = 1;
    check("exit 2", 2, opts_finish(&o, why, sizeof why));
    check("message", 0, strcmp(why, "--desync-blobs needs --desync or --desync-check"));
    o.desync = 1;
    o.args_n = 0;
    check("with --desync", 0, opts_finish(&o, why, sizeof why));
}

static int check_with(void (*change)(struct opts *)) {
    struct opts o;
    char why[160] = "";
    opts_defaults(&o);
    o.desync_check = 1;
    o.desync_blobs = "/opt/etc/firc/blobs";
    o.desync_strategies = "/opt/etc/firc/strategies";
    if (change) change(&o);
    int rc = opts_finish(&o, why, sizeof why);
    return rc && strcmp(why, "--desync-check takes --desync-blobs, --desync-strategies and --mark only") ? 99 : rc;
}

static void with_a_node(struct opts *o) { o->args_n = 1; }
static void with_another_option(struct opts *o) { o->not_for_check = 1; }

static void desync_check_stands_alone(void) {
    check("desync_check_stands_alone", 0, check_with(NULL));
    check("desync_check_stands_alone: no node", 2, check_with(with_a_node));
    check("desync_check_stands_alone: no other option", 2, check_with(with_another_option));
}

static int run_bw(struct opts *o, const char *url, char *why, size_t n) {
    o->bw_url_raw = url;
    if (url) o->bw_any_set = 1;
    o->args_n = 1;
    return opts_finish(o, why, n);
}

static const char bw_url[] = "http://speed.example/file";

static void a_bandwidth_url_selects_latency_and_fills_the_defaults(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    check("finish", 0, run_bw(&o, bw_url, why, sizeof why));
    check("select", POOL_SELECT_LATENCY, o.select);
    check("timeout", POOL_LAT_TIMEOUT_S, o.timeout_s);
    check("enabled", 1, o.bw.enabled);
    check("strategy", POOL_BW_THROUGHPUT, o.bw.strategy);
    check("min", 0, o.bw.min_mbps);
    check("tolerance", 20, o.bw.speed_tolerance);
    check("interval", 21600, o.bw.interval_s);
    check("sample timeout", 10, o.bw.timeout_s);
    check("sample", 8, o.bw.sample_mib);
    check("budget", 256, o.bw.budget_mib);
    check("confirmations", 2, o.bw.confirmations);
    check("selected interval", 600, o.bw.selected_interval_s);
    check("host", 0, strcmp(o.bw_url.host, "speed.example"));
}

static void without_a_bandwidth_url_order_and_interrupt_dead_stay(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    check("finish", 0, run_bw(&o, NULL, why, sizeof why));
    check("select", POOL_SELECT_ORDER, o.select);
    check("bandwidth off", 0, o.bw.enabled);
    check("interrupt", POOL_INT_DEAD, o.interrupt);
}

static void a_bandwidth_option_without_its_url_is_refused(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.bw_any_set = 1;
    check("exit 2", 2, run_bw(&o, NULL, why, sizeof why));
    check("message", 0, strcmp(why, "--bw-* options need --bw-url"));
}

static void a_bad_bandwidth_url_is_refused(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    check("exit 2", 2, run_bw(&o, "ftp://speed.example/", why, sizeof why));
    check("message", 0, strncmp(why, "--bw-url: ", 10));
}

static void a_bandwidth_url_with_explicit_order_is_refused(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.select_set = 1;
    check("exit 2", 2, run_bw(&o, bw_url, why, sizeof why));
    check("message", 0, strcmp(why, "--bw-url does not combine with --select order"));
}

static void qualify_defaults_to_50_mbps_and_refuses_zero(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.bw.strategy = POOL_BW_QUALIFY;
    check("finish", 0, run_bw(&o, bw_url, why, sizeof why));
    check("default", 50, o.bw.min_mbps);
    opts_defaults(&o);
    o.bw.strategy = POOL_BW_QUALIFY;
    o.bw_min_set = 1;
    check("exit 2", 2, run_bw(&o, bw_url, why, sizeof why));
    check("message", 0, strcmp(why, "--bw-min-mbps with qualify must be at least 1"));
}

static void a_selected_interval_above_the_sweep_interval_is_refused(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.bw.interval_s = 900;
    o.bw.selected_interval_s = 900;
    o.bw_sel_iv_set = 1;
    check("equal", 0, run_bw(&o, bw_url, why, sizeof why));
    opts_defaults(&o);
    o.bw.interval_s = 900;
    o.bw.selected_interval_s = 901;
    o.bw_sel_iv_set = 1;
    check("exit 2", 2, run_bw(&o, bw_url, why, sizeof why));
    check("message", 0, strcmp(why, "--bw-selected-interval must be at most --bw-interval"));
}

static void an_unset_selected_interval_follows_a_short_sweep_interval(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.bw.interval_s = 300;
    o.bw.adaptive = 1;
    check("finish", 0, run_bw(&o, bw_url, why, sizeof why));
    check("selected interval", 300, o.bw.selected_interval_s);
    opts_defaults(&o);
    o.bw.interval_s = 300;
    o.bw.adaptive = 1;
    o.bw_sel_iv_set = 1;
    check("the same value given by hand is refused", 2, run_bw(&o, bw_url, why, sizeof why));
}

static void a_budget_below_one_sample_is_refused(void) {
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.bw.sample_mib = 64;
    o.bw.budget_mib = 64;
    check("equal", 0, run_bw(&o, bw_url, why, sizeof why));
    opts_defaults(&o);
    o.bw.sample_mib = 64;
    o.bw.budget_mib = 63;
    check("exit 2", 2, run_bw(&o, bw_url, why, sizeof why));
    check("message", 0, strcmp(why, "--bw-budget-mib must be at least --bw-sample-mib"));
}

static void desync_refuses_bandwidth_and_interrupt_options(void) {
    static const char msg[] = "--desync has no nodes to check: selection and check options do not apply";
    struct opts o;
    char why[160];
    opts_defaults(&o);
    o.desync = 1;
    o.bw_url_raw = bw_url;
    o.bw_any_set = 1;
    check("bandwidth exit 2", 2, opts_finish(&o, why, sizeof why));
    check("bandwidth message", 0, strcmp(why, msg));
    opts_defaults(&o);
    o.desync = 1;
    o.interrupt_set = 1;
    check("interrupt exit 2", 2, opts_finish(&o, why, sizeof why));
    check("interrupt message", 0, strcmp(why, msg));
}

int main(void) {
    two_check_urls_without_status_accept_only_2xx();
    an_explicit_status_overrides_the_default();
    a_single_check_url_stays_on_the_legacy_probe();
    a_bracketed_ipv6_check_url_goes_strict_and_accepts_only_2xx();
    latency_idle_unset_takes_the_pool_default_for_its_select_and_interval();
    latency_keeps_an_explicit_idle_timeout();
    order_does_not_ask_the_pool_for_an_idle_timeout();
    desync_strategies_without_desync_is_refused();
    desync_strategies_with_desync_is_accepted();
    desync_blobs_without_desync_is_refused();
    a_bandwidth_url_selects_latency_and_fills_the_defaults();
    without_a_bandwidth_url_order_and_interrupt_dead_stay();
    a_bandwidth_option_without_its_url_is_refused();
    a_bad_bandwidth_url_is_refused();
    a_bandwidth_url_with_explicit_order_is_refused();
    qualify_defaults_to_50_mbps_and_refuses_zero();
    a_selected_interval_above_the_sweep_interval_is_refused();
    an_unset_selected_interval_follows_a_short_sweep_interval();
    a_budget_below_one_sample_is_refused();
    desync_refuses_bandwidth_and_interrupt_options();
    desync_check_stands_alone();
    return unit_done("optsmatch");
}
