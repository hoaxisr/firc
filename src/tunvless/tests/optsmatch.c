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
    return unit_done("optsmatch");
}
