#include "firc/api_routes.h"

#include "firc/strategies_api.h"
#include "groups_internal.h"

bool firc_api_register_routes(firc_httpd_t *h, const firc_api_ctxs_t *c)
{
    firc_system_register_routes(h, c->system);
    firc_groups_register_routes(h, c->groups);
    firc_tunnels_register_routes(h, c->tunnels);
    firc_strategies_register_routes(h, c->tunnels);
    firc_strategy_check_register_routes(h, c->tunnels);
    firc_capture_register_routes(h, c->capture);
    firc_update_register_routes(h, c->update);
    firc_changes_register_routes(h, c->changes);
    must_route(h, "GET", "/api/v1/auth", firc_auth_status_handler, c->auth);
    must_route(h, "POST", "/api/v1/auth", firc_auth_login_handler, c->auth);
    return firc_httpd_routes_ok(h);
}
