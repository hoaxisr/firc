#ifndef FIRC_GROUPS_H
#define FIRC_GROUPS_H

#include <stdint.h>

#include "firc/app.h"
#include "firc/httpd.h"
#include "firc/tunrun.h"

typedef struct list_subscriber list_subscriber_t;
typedef struct list_preview list_preview_t;
typedef struct list_catalog list_catalog_t;

typedef struct firc_groups_ctx {
    firc_app_t *app;
    const firc_tunrun_t *tunrun;
    const char *config_path;
    const char *config_version;
    list_subscriber_t *subscribers;
    list_preview_t *previews;
    size_t n_previews;
    const char *catalog_url;
    uint64_t (*catalog_now_ms)(void);
    uint64_t catalog_sweep_ms;
    list_catalog_t *catalog;
    firc_loop_t *catalog_loop;
    int catalog_timer;
    void (*via_idle)(void *ud);
    void *via_idle_ud;
    bool targets_closed;
} firc_groups_ctx_t;

void firc_groups_register_routes(firc_httpd_t *h, firc_groups_ctx_t *ctx);

void firc_groups_api_close_streams(firc_groups_ctx_t *ctx);
bool firc_groups_preview_holds(const firc_groups_ctx_t *ctx, uint32_t mark);
void firc_groups_cut_target_previews(firc_groups_ctx_t *ctx);

#endif /* FIRC_GROUPS_H */
