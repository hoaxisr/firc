#ifndef TUNVLESS_OPTS_H
#define TUNVLESS_OPTS_H
#include <stddef.h>
#include <stdint.h>
#include "ctlmap.h"
#include "pool.h"
#include "stack.h"
#include "urlcheck.h"

#define ROUTES_MAX 64
#define CTL_ACTIVE_MAX 8

struct route { uint32_t dst; int prefix; };

struct opts {
    char **sources;
    int sources_n;
    int *want;
    size_t want_n, want_cap;
    int active, by, interval_s;
    int list, probe, no_probe, no_retry, insecure, control, jobs, desync, desync_check;
    const char *desync_mem;
    const char *desync_strategies;
    const char *desync_blobs;
    const char *ca;
    const char *fp;
    const char *bind_dev;
    uint32_t mark;
    uint32_t fallback_mark;
    int fallback_mark_set;
    uint32_t table;
    int silence_s, timeout_s, timeout_set, failback;
    int select, select_set, selected_check_interval_s, tolerance_ms, idle_timeout_s, idle_timeout_set;
    const char *bw_url_raw;
    struct url_parts bw_url;
    struct pool_bw_cfg bw;
    const char *bw_uplink;
    int bw_min_set, bw_sel_iv_set, bw_any_set;
    int interrupt, interrupt_set;
    const char *check_urls_raw[URLCHECK_MAX_URLS];
    struct url_parts check_urls[URLCHECK_MAX_URLS];
    size_t check_urls_n;
    int check_url_strict;
    struct status_spec check_status;
    int check_status_set;
    int args_n, not_for_check;
    struct tun_cfg tc;
    struct cm_addr pool4, pool6;
    int pool4_len, pool6_len;
    struct route routes[ROUTES_MAX];
    int routes_n;
};

void opts_defaults(struct opts *g);
int opts_add_check_url(struct opts *g, const char *url, char *why, size_t n);
int opts_set_check_status(struct opts *g, const char *spec);
int opts_finish(struct opts *g, char *why, size_t n);

#endif
