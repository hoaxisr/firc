#include "greatest.h"

#include <stdbool.h>
#include <stddef.h>

#include "firc/api_routes.h"
#include "firc/app.h"
#include "firc/httpd.h"
#include "firc/loop.h"
#include "firc/models.h"

typedef struct {
    firc_loop_t *loop;
    firc_config_t cfg;
    firc_system_ctx_t system;
    firc_groups_ctx_t groups;
    firc_tunnels_ctx_t tunnels;
    firc_capture_ctx_t capture;
    firc_update_api_ctx_t update;
    firc_auth_ctx_t auth;
    firc_changes_ctx_t changes;
    firc_api_ctxs_t ctxs;
} rx_t;

static rx_t g_rx;

static void noop(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    (void)res;
    (void)ud;
}

static bool rx_up(rx_t *r)
{
    if (firc_loop_create(&r->loop) != FIRC_OK) {
        return false;
    }
    firc_config_init_defaults(&r->cfg);
    firc_app_deps_t deps = {.cfg = &r->cfg, .loop = r->loop};
    r->groups.app = firc_app_create(&deps);
    r->ctxs = (firc_api_ctxs_t){&r->system, &r->groups, &r->tunnels, &r->capture, &r->update, &r->auth,
                                 &r->changes};
    return r->groups.app != NULL;
}

static void teardown(void *ud)
{
    (void)ud;
    if (g_rx.groups.app != NULL) {
        firc_app_destroy(g_rx.groups.app);
    }
    firc_config_clear(&g_rx.cfg);
    if (g_rx.loop != NULL) {
        firc_loop_destroy(g_rx.loop);
    }
    g_rx = (rx_t){0};
}

static size_t table_size(firc_loop_t *loop)
{
    firc_httpd_t *h = NULL;
    size_t n = 0;
    if (firc_httpd_create(loop, &h) != FIRC_OK) {
        return 0;
    }
    while (n < 4096 && firc_httpd_route(h, "GET", "/r", noop, NULL) == FIRC_OK) {
        n++;
    }
    firc_httpd_destroy(h);
    return n;
}

TEST every_route_the_daemon_serves_registers(void)
{
    ASSERT(rx_up(&g_rx));
    firc_httpd_t *h = NULL;
    ASSERT_EQ(FIRC_OK, firc_httpd_create(g_rx.loop, &h));
    bool ok = firc_api_register_routes(h, &g_rx.ctxs);
    firc_httpd_destroy(h);
    ASSERT(ok);
    PASS();
}

TEST a_table_without_room_for_every_route_fails_the_registration(void)
{
    ASSERT(rx_up(&g_rx));
    size_t cap = table_size(g_rx.loop);
    ASSERT(cap > 1);
    firc_httpd_t *h = NULL;
    ASSERT_EQ(FIRC_OK, firc_httpd_create(g_rx.loop, &h));
    for (size_t i = 0; i + 1 < cap; i++) {
        (void)firc_httpd_route(h, "GET", "/r", noop, NULL);
    }
    bool before = firc_httpd_routes_ok(h);
    bool ok = firc_api_register_routes(h, &g_rx.ctxs);
    firc_httpd_destroy(h);
    ASSERT(before);
    ASSERT_FALSE(ok);
    PASS();
}

SUITE(api_routes)
{
    SET_TEARDOWN(teardown, NULL);
    RUN_TEST(every_route_the_daemon_serves_registers);
    RUN_TEST(a_table_without_room_for_every_route_fails_the_registration);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(api_routes);
    GREATEST_MAIN_END();
}
