#ifndef FIRC_CHANGES_H
#define FIRC_CHANGES_H

#include <stdint.h>

#include "firc/app.h"
#include "firc/dnsproxy.h"
#include "firc/httpd.h"
#include "firc/loop.h"
#include "firc/nfcommit.h"
#include "firc/tunnels_api.h"

#define FIRC_CHANGES_SUBS_MAX 8
#define FIRC_CHANGES_PING_TICKS 10

typedef enum {
    FIRC_CHANGES_GROUPS,
    FIRC_CHANGES_TUNNELS,
    FIRC_CHANGES_AUTOLIST,
    FIRC_CHANGES_JOURNAL,
    FIRC_CHANGES_CAPTURE,
    FIRC_CHANGES_SPEEDTEST,
    FIRC_CHANGES_STRATEGIES,
    FIRC_CHANGES_SETTINGS,
    FIRC_CHANGES_PARTS
} firc_changes_part_t;

typedef struct firc_changes_sub firc_changes_sub_t;

typedef struct firc_changes_ctx {
    firc_app_t *app;
    firc_tunnels_ctx_t *tunnels;
    const firc_dnsproxy_t *dnsproxy;
    int tick_ms;
    firc_loop_t *loop;
    int timer;
    firc_changes_sub_t *subs;
    uint64_t last[FIRC_CHANGES_PARTS];
} firc_changes_ctx_t;

uint64_t firc_changes_value(const firc_changes_ctx_t *ctx, firc_changes_part_t part);
uint64_t firc_changes_health(uint64_t h, const firc_nfcommit_health_t *health);
uint64_t firc_changes_resolver(uint64_t h, const firc_app_resolver_info_t *info);
uint64_t firc_changes_check(uint64_t h, const firc_stratcheck_view_t *v);
uint64_t firc_changes_listen(uint64_t h, const firc_dnsproxy_listen_t *st, const char *error);
void firc_changes_register_routes(firc_httpd_t *h, firc_changes_ctx_t *ctx);
void firc_changes_close(firc_changes_ctx_t *ctx);

#endif
