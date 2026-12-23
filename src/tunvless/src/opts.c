#include <stdio.h>
#include <string.h>

#include "opts.h"
#include "client.h"

void opts_defaults(struct opts *g) {
    memset(g, 0, sizeof *g);
    g->active = 1;
    g->by = POOL_BY_CONNECTION;
    g->interval_s = POOL_INTERVAL_S;
    g->silence_s = POOL_SILENCE_S;
    g->timeout_s = 8;
    g->select = POOL_SELECT_ORDER;
    g->tolerance_ms = POOL_TOLERANCE_MS;
    g->interrupt = POOL_INT_DEAD;
    g->bw = POOL_BW_DEFAULTS;
    g->tc.dev = "tunvless0";
    g->tc.prefix = 32;
}

int opts_add_check_url(struct opts *g, const char *url, char *why, size_t n) {
    if (g->check_urls_n >= URLCHECK_MAX_URLS) {
        snprintf(why, n, "at most %d --check-url values", URLCHECK_MAX_URLS);
        return -1;
    }
    g->check_urls_raw[g->check_urls_n++] = url;
    return 0;
}

int opts_set_check_status(struct opts *g, const char *spec) {
    if (status_spec_parse(spec, &g->check_status) != 0) return -1;
    g->check_status_set = 1;
    return 0;
}

static int fail(char *why, size_t n, const char *msg) {
    snprintf(why, n, "%s", msg);
    return 2;
}

static int finish_bw(struct opts *g, char *why, size_t n) {
    char w[128];
    if (g->bw_any_set && !g->bw_url_raw) return fail(why, n, "--bw-* options need --bw-url");
    if (!g->bw_url_raw) return 0;
    if (urlcheck_parse(g->bw_url_raw, &g->bw_url, w, sizeof w) != 0) {
        snprintf(why, n, "--bw-url: %s", w);
        return 2;
    }
    if (g->select_set && g->select == POOL_SELECT_ORDER)
        return fail(why, n, "--bw-url does not combine with --select order");
    g->select = POOL_SELECT_LATENCY;
    g->bw.enabled = 1;
    if (!g->bw_sel_iv_set && g->bw.selected_interval_s > g->bw.interval_s)
        g->bw.selected_interval_s = g->bw.interval_s;
    if (g->bw.strategy == POOL_BW_QUALIFY) {
        if (!g->bw_min_set) g->bw.min_mbps = 50;
        else if (g->bw.min_mbps < 1) return fail(why, n, "--bw-min-mbps with qualify must be at least 1");
    }
    if (g->bw.selected_interval_s > g->bw.interval_s)
        return fail(why, n, "--bw-selected-interval must be at most --bw-interval");
    if (g->bw.budget_mib < g->bw.sample_mib)
        return fail(why, n, "--bw-budget-mib must be at least --bw-sample-mib");
    return 0;
}

int opts_finish(struct opts *g, char *why, size_t n) {
    if (g->desync_check)
        return g->args_n || g->not_for_check ? fail(why, n, "--desync-check takes --desync-blobs, --desync-strategies and --mark only") : 0;
    if (g->fallback_mark_set && !g->desync) return fail(why, n, "--desync-fallback-mark needs --desync");
    if (g->desync_strategies && !g->desync) return fail(why, n, "--desync-strategies needs --desync");
    if (g->desync_blobs && !g->desync)
        return fail(why, n, "--desync-blobs needs --desync or --desync-check");
    if (g->fallback_mark_set && !g->fallback_mark) return fail(why, n, "--desync-fallback-mark must not be 0");
    if (g->check_status_set && !g->check_urls_n) return fail(why, n, "--check-status needs --check-url");
    if (finish_bw(g, why, n)) return 2;
    if (g->select == POOL_SELECT_LATENCY) {
        if (!g->timeout_set) g->timeout_s = POOL_LAT_TIMEOUT_S;
        else if (g->timeout_s > 60) return fail(why, n, "--timeout with --select latency must be 1..60");
        if (!g->idle_timeout_set) g->idle_timeout_s = pool_idle_default(g->select, g->interval_s);
        if (g->failback) return fail(why, n, "--failback does not combine with --select latency");
        if (g->selected_check_interval_s >= g->interval_s)
            return fail(why, n, "--selected-check-interval must be less than --interval");
    } else {
        if (g->selected_check_interval_s != 0)
            return fail(why, n, "--selected-check-interval needs --select latency");
        if (g->tolerance_ms != POOL_TOLERANCE_MS) return fail(why, n, "--tolerance needs --select latency");
    }
    if (g->idle_timeout_s > 0 && g->idle_timeout_s < g->interval_s)
        return fail(why, n, "--idle-timeout must be 0 or at least --interval");
    if (g->check_urls_n > 0) {
        int single_legacy = g->check_urls_n == 1 && !g->check_status_set &&
                            strlen(g->check_urls_raw[0]) <= 256;
        const char *sc = single_legacy ? strstr(g->check_urls_raw[0], "://") : NULL;
        if (single_legacy && !(sc && sc[3] == '[')) {
            char w[96];
            if (probe_url_set(g->check_urls_raw[0], w, sizeof w) != 0) {
                snprintf(why, n, "--check-url: %s", w);
                return 2;
            }
        } else {
            for (size_t i = 0; i < g->check_urls_n; i++) {
                char w[128];
                if (urlcheck_parse(g->check_urls_raw[i], &g->check_urls[i], w, sizeof w) != 0) {
                    snprintf(why, n, "--check-url: %s", w);
                    return 2;
                }
            }
            g->check_url_strict = 1;
            if (!g->check_status_set) {
                g->check_status.n = 1;
                g->check_status.r[0].lo = 200;
                g->check_status.r[0].hi = 299;
            }
        }
    }
    if (g->desync) {
        if (g->args_n || g->want_n || g->list || g->probe) return fail(why, n, "--desync takes no nodes");
        if (g->check_urls_n > 0 || g->check_status_set || g->select == POOL_SELECT_LATENCY ||
            g->selected_check_interval_s != 0 || g->tolerance_ms != POOL_TOLERANCE_MS ||
            g->idle_timeout_set || g->bw_any_set || g->interrupt_set || probe_url())
            return fail(why, n, "--desync has no nodes to check: selection and check options do not apply");
    } else if (g->control) {
        if (g->args_n) return fail(why, n, "--control takes nodes on stdin, not as arguments");
        if (g->list || g->probe) return fail(why, n, "--control does not combine with --list or --probe");
        if (g->active > CTL_ACTIVE_MAX) {
            snprintf(why, n, "--control allows at most %d active nodes", CTL_ACTIVE_MAX);
            return 2;
        }
    } else if (!g->args_n) {
        why[0] = 0;
        return 1;
    }
    return 0;
}
