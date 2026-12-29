#ifndef FIRC_API_ROUTES_H
#define FIRC_API_ROUTES_H

#include <stdbool.h>

#include "firc/auth.h"
#include "firc/capture.h"
#include "firc/changes.h"
#include "firc/groups.h"
#include "firc/httpd.h"
#include "firc/system.h"
#include "firc/tunnels_api.h"
#include "firc/update_api.h"

typedef struct {
    firc_system_ctx_t *system;
    firc_groups_ctx_t *groups;
    firc_tunnels_ctx_t *tunnels;
    firc_capture_ctx_t *capture;
    firc_update_api_ctx_t *update;
    firc_auth_ctx_t *auth;
    firc_changes_ctx_t *changes;
} firc_api_ctxs_t;

bool firc_api_register_routes(firc_httpd_t *h, const firc_api_ctxs_t *c);

#endif
