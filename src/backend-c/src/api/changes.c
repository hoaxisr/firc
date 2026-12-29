#include "firc/changes.h"

#include <stdlib.h>
#include <string.h>

#include "firc/events.h"
#include "firc/stamp.h"
#include "firc/tstrat.h"
#include "groups_internal.h"

#define TICK_MS 1000

struct firc_changes_sub {
    firc_changes_sub_t *next;
    firc_changes_ctx_t *ctx;
    firc_http_stream_t *stream;
    unsigned parts, pending;
    unsigned quiet;
    bool fresh;
};

static uint64_t stamp_rule(uint64_t h, const firc_rule_t *r)
{
    const char *const text[] = {r->type,   r->rule,   r->proto,        r->ports,        r->comment,
                                r->answer, r->autolist, r->strategy_tcp, r->strategy_quic};
    h = firc_stamp_bytes(h, r->id.b, sizeof r->id.b);
    h = firc_stamp_num(h, (uint64_t)r->enable << 1 | r->autolist_by_domain);
    for (size_t i = 0; i < sizeof text / sizeof text[0]; i++) {
        h = firc_stamp_str(h, text[i]);
    }
    return h;
}

static uint64_t stamp_list(uint64_t h, const firc_group_list_t *l)
{
    h = firc_stamp_bytes(h, l->id.b, sizeof l->id.b);
    h = firc_stamp_str(firc_stamp_str(firc_stamp_str(h, l->url), l->saved_url), l->fetch_via);
    h = firc_stamp_num(firc_stamp_num(h, l->interval), l->last_update);
    h = firc_stamp_num(firc_stamp_num(h, l->rules.n), l->rules.digest);
    h = firc_stamp_num(h, firc_group_list_overrides_stamp(l));
    h = firc_stamp_str(firc_stamp_num(firc_stamp_num(h, l->sync_seq), (uint64_t)l->sync_state), l->sync_error);
    h = firc_stamp_num(h, (uint64_t)l->sync_progress.stage << 1 | l->sync_progress.applying);
    return firc_stamp_num(firc_stamp_num(h, l->sync_progress.bytes), l->sync_progress.lines);
}

uint64_t firc_changes_health(uint64_t h, const firc_nfcommit_health_t *health)
{
    h = firc_stamp_num(h, (uint64_t)health->first_pending << 1 | health->failing);
    return firc_stamp_num(firc_stamp_num(h, (uint64_t)health->err), (uint64_t)health->since);
}

uint64_t firc_changes_resolver(uint64_t h, const firc_app_resolver_info_t *info)
{
    h = firc_stamp_num(firc_stamp_num(h, (uint64_t)info->source), info->n_servers);
    for (size_t i = 0; i < info->n_servers; i++) {
        h = firc_stamp_bytes(h, info->servers[i].ip.b, info->servers[i].ip.len);
        h = firc_stamp_str(firc_stamp_num(h, info->servers[i].port), info->urls[i]);
    }
    h = firc_stamp_num(h, info->health.has_last ? 1u + info->health.reason : 0);
    return firc_stamp_num(h, info->health.resting);
}

static uint64_t stamp_ifaces(uint64_t h, const firc_app_t *app, const firc_group_t *g)
{
    size_t n = firc_group_n_ifaces(g);
    bool checked = g->check != NULL && g->check[0] != '\0';
    h = firc_stamp_num(h, n);
    for (size_t i = 0; i < n; i++) {
        const char *name = firc_group_iface_at(g, i);
        h = firc_stamp_str(h, name);
        if (n > 1 || checked) {
            firc_if_view_t v;
            firc_app_iface_view(app, name, checked ? g->check : NULL, &v);
            h = firc_stamp_text(firc_stamp_num(h, (uint64_t)v.state << 8 | (uint8_t)v.check), v.error);
        }
    }
    return h;
}

static uint64_t stamp_strs(uint64_t h, char *const *v, size_t n)
{
    h = firc_stamp_num(h, n);
    for (size_t i = 0; i < n; i++) {
        h = firc_stamp_str(h, v[i]);
    }
    return h;
}

static uint64_t stamp_group(uint64_t h, const firc_app_t *app, const firc_ruleset_t *rs)
{
    const firc_group_t *g = firc_ruleset_group(rs);
    const char *why = NULL;
    (void)firc_app_group_live(app, g->id, &why);
    h = firc_stamp_bytes(h, g->id.b, sizeof g->id.b);
    h = firc_stamp_str(firc_stamp_str(firc_stamp_str(h, g->name), g->icon), g->check);
    h = firc_stamp_num(h, (uint64_t)g->block << 4 | (uint64_t)g->enable << 3 | (uint64_t)g->cloudflare << 2 |
                              (uint64_t)g->resolve.tunnel << 1 | g->resolve.fallback);
    h = firc_stamp_str(firc_stamp_str(h, g->resolve.server), why);
    h = firc_stamp_str(h, firc_ruleset_active_iface(rs));
    h = stamp_ifaces(h, app, g);
    firc_app_resolver_info_t info;
    firc_app_group_resolver(app, g, &info);
    h = firc_changes_resolver(h, &info);
    h = stamp_strs(stamp_strs(h, g->devices.allow, g->devices.n_allow), g->devices.deny, g->devices.n_deny);
    h = firc_stamp_num(h, g->n_rules);
    for (size_t i = 0; i < g->n_rules; i++) {
        h = stamp_rule(h, g->rules[i]);
    }
    h = firc_stamp_num(h, g->n_lists);
    for (size_t i = 0; i < g->n_lists; i++) {
        h = stamp_list(h, g->lists[i]);
    }
    return h;
}

static const firc_group_t *group_at(const firc_changes_ctx_t *ctx, size_t i)
{
    return firc_ruleset_group(firc_app_user_group_at(ctx->app, i));
}

static bool plays_a_file(const firc_rule_t *r)
{
    return (r->strategy_tcp != NULL && strncmp(r->strategy_tcp, "user:", 5) == 0) ||
           (r->strategy_quic != NULL && strncmp(r->strategy_quic, "user:", 5) == 0);
}

static uint64_t stamp_pins(uint64_t h, const firc_changes_ctx_t *ctx, const firc_group_t *g)
{
    const firc_tunrun_t *run = ctx->tunnels->run;
    for (size_t i = 0; i < g->n_rules; i++) {
        const firc_rule_t *r = g->rules[i];
        char clash[512];
        h = firc_stamp_str(h, firc_app_pin_clash(ctx->app, g, r, clash, sizeof clash));
        for (size_t k = 0; firc_rule_has_strategy(r) && k < firc_group_n_ifaces(g); k++) {
            const char *dev = firc_group_iface_at(g, k);
            h = firc_stamp_num(h, firc_tunrun_is_desync_device(run, dev));
            h = firc_stamp_num(h, firc_tunrun_pin_lost(run, dev, r->strategy_tcp, false));
            h = firc_stamp_num(h, firc_tunrun_pin_lost(run, dev, r->strategy_quic, true));
        }
    }
    return h;
}

static uint64_t groups_stamp(const firc_changes_ctx_t *ctx)
{
    firc_nfcommit_health_t health;
    firc_app_netfilter_health(ctx->app, &health);
    uint64_t h = firc_changes_health(FIRC_STAMP_START, &health);
    size_t n = firc_app_user_group_count(ctx->app);
    bool pins = false;
    bool files = false;
    for (size_t i = 0; i < n; i++) {
        const firc_group_t *g = group_at(ctx, i);
        h = stamp_group(h, ctx->app, firc_app_user_group_at(ctx->app, i));
        for (size_t k = 0; k < g->n_rules; k++) {
            pins |= firc_rule_has_strategy(g->rules[k]);
            files |= plays_a_file(g->rules[k]);
        }
    }
    for (size_t i = 0; pins && i < n; i++) {
        h = stamp_pins(h, ctx, group_at(ctx, i));
    }
    return files ? firc_stamp_num(h, firc_strat_stamp()) : h;
}

static uint64_t tunnels_stamp(const firc_changes_ctx_t *ctx)
{
    if (ctx->tunnels->run == NULL) {
        return 0;
    }
    uint64_t h = firc_tunrun_stamp(ctx->tunnels->run);
    h = firc_stamp_num(h, (uint64_t)ctx->tunnels->probes << 1 | (ctx->tunnels->probe != NULL));
    h = firc_stamp_num(h, (uint64_t)firc_app_ktcp_off(ctx->app));
    for (int v6 = 0; v6 < 2; v6++) {
        const firc_xt_acl_t *acl = firc_app_ktcp_skipped(ctx->app, v6);
        h = firc_stamp_num(h, acl->n);
        for (size_t i = 0; i < acl->n; i++) {
            h = firc_stamp_str(h, acl->iface[i]);
        }
    }
    const firc_tunnels_t *cur = firc_tunrun_config(ctx->tunnels->run);
    for (size_t i = 0; i < firc_app_user_group_count(ctx->app); i++) {
        const firc_group_t *g = group_at(ctx, i);
        for (size_t k = 0; k < cur->n; k++) {
            if (firc_group_has_iface(g, cur->t[k].device)) {
                h = firc_stamp_str(firc_stamp_num(h, k), g->name);
            }
        }
    }
    return h;
}

static uint64_t autolist_stamp(const firc_changes_ctx_t *ctx) { return firc_app_autolist_stamp(ctx->app); }

static uint64_t journal_stamp(const firc_changes_ctx_t *ctx)
{
    (void)ctx;
    return firc_event_last();
}

static uint64_t capture_stamp(const firc_changes_ctx_t *ctx) { return firc_app_capture_stamp(ctx->app); }

static uint64_t speedtest_stamp(const firc_changes_ctx_t *ctx) { return firc_speedtest_stamp(ctx->tunnels->speed); }

uint64_t firc_changes_check(uint64_t h, const firc_stratcheck_view_t *v)
{
    h = firc_stamp_num(firc_stamp_num(h, v->id), (uint64_t)v->state << 8 | (uint64_t)v->end);
    h = firc_stamp_num(h, (uint64_t)v->found << 32 | v->done);
    for (size_t i = 0; i < v->n_sites; i++) {
        h = firc_stamp_bytes(h, v->site[i].base, sizeof v->site[i].base);
    }
    for (size_t i = 0; i < v->n_rows; i++) {
        h = firc_stamp_bytes(h, v->row[i].cell, sizeof v->row[i].cell);
    }
    return h;
}

static uint64_t strategies_stamp(const firc_changes_ctx_t *ctx)
{
    uint64_t h = firc_stamp_num(FIRC_STAMP_START, firc_strat_stamp());
    firc_tunrun_own_t own[FIRC_TUN_MAX];
    h = firc_stamp_num(h, ctx->tunnels->run != NULL && firc_tunrun_desync_own(ctx->tunnels->run, own) > 0);
    for (size_t i = 0; i < firc_app_user_group_count(ctx->app); i++) {
        const firc_group_t *g = group_at(ctx, i);
        for (size_t k = 0; k < g->n_rules; k++) {
            if (plays_a_file(g->rules[k])) {
                h = firc_stamp_str(firc_stamp_str(h, g->name), g->rules[k]->strategy_tcp);
                h = firc_stamp_str(h, g->rules[k]->strategy_quic);
            }
        }
    }
    const firc_stratcheck_view_t *v = ctx->tunnels->check != NULL ? firc_stratcheck_view(ctx->tunnels->check) : NULL;
    return v != NULL && v->id != 0 ? firc_changes_check(h, v) : h;
}

uint64_t firc_changes_listen(uint64_t h, const firc_dnsproxy_listen_t *st, const char *error)
{
    h = firc_stamp_num(h, st->listening);
    if (st->listening) {
        return h;
    }
    h = firc_stamp_str(firc_stamp_num(h, (uint64_t)st->type), error);
    return st->held ? firc_stamp_num(firc_stamp_str(h, st->holder.name), (uint64_t)st->holder.pid) : h;
}

static uint64_t settings_stamp(const firc_changes_ctx_t *ctx)
{
    uint64_t h = firc_settings_stamp(firc_app_saved_settings(ctx->app));
    h = firc_stamp_num(h, firc_settings_stamp(firc_app_running_settings(ctx->app)));
    if (ctx->dnsproxy == NULL) {
        return h;
    }
    firc_dnsproxy_listen_t st;
    firc_dnsproxy_listen_state(ctx->dnsproxy, &st);
    return firc_changes_listen(h, &st, firc_dnsproxy_listen_error(ctx->dnsproxy));
}

static const struct {
    const char *name;
    uint64_t (*stamp)(const firc_changes_ctx_t *ctx);
} parts[FIRC_CHANGES_PARTS] = {
    [FIRC_CHANGES_GROUPS] = {"groups", groups_stamp},
    [FIRC_CHANGES_TUNNELS] = {"tunnels", tunnels_stamp},
    [FIRC_CHANGES_AUTOLIST] = {"autolist", autolist_stamp},
    [FIRC_CHANGES_JOURNAL] = {"journal", journal_stamp},
    [FIRC_CHANGES_CAPTURE] = {"capture", capture_stamp},
    [FIRC_CHANGES_SPEEDTEST] = {"speedtest", speedtest_stamp},
    [FIRC_CHANGES_STRATEGIES] = {"strategies", strategies_stamp},
    [FIRC_CHANGES_SETTINGS] = {"settings", settings_stamp},
};

uint64_t firc_changes_value(const firc_changes_ctx_t *ctx, firc_changes_part_t part) { return parts[part].stamp(ctx); }

static unsigned asked_parts(const char *list)
{
    if (list == NULL) {
        return (1u << FIRC_CHANGES_PARTS) - 1;
    }
    unsigned out = 0;
    for (const char *p = list; *p != '\0'; p += *p == ',') {
        size_t n = strcspn(p, ",");
        for (unsigned i = 0; i < FIRC_CHANGES_PARTS; i++) {
            if (strlen(parts[i].name) == n && memcmp(parts[i].name, p, n) == 0) {
                out |= 1u << i;
            }
        }
        p += n;
    }
    return out;
}

static unsigned watched(const firc_changes_ctx_t *ctx)
{
    unsigned out = 0;
    for (const firc_changes_sub_t *e = ctx->subs; e != NULL; e = e->next) {
        out |= e->parts;
    }
    return out;
}

static unsigned look(firc_changes_ctx_t *ctx, unsigned at)
{
    unsigned changed = 0;
    for (unsigned i = 0; i < FIRC_CHANGES_PARTS; i++) {
        if ((at & 1u << i) == 0) {
            continue;
        }
        uint64_t now = firc_changes_value(ctx, i);
        if (now != ctx->last[i]) {
            ctx->last[i] = now;
            changed |= 1u << i;
        }
    }
    return changed;
}

static void disarm(firc_changes_ctx_t *ctx)
{
    if (ctx->timer != 0) {
        (void)firc_loop_del_timer(ctx->loop, ctx->timer);
        ctx->timer = 0;
    }
}

static void unlink_sub(firc_changes_sub_t *e)
{
    firc_changes_ctx_t *ctx = e->ctx;
    firc_changes_sub_t **at = &ctx->subs;
    while (*at != e) {
        at = &(*at)->next;
    }
    *at = e->next;
    free(e);
    if (ctx->subs == NULL) {
        disarm(ctx);
    }
}

static void on_close(void *ud) { unlink_sub(ud); }

static void send_text(firc_changes_sub_t *e, const char *text)
{
    e->quiet = 0;
    (void)firc_http_stream_write_prompt(e->stream, text, strlen(text));
}

static void send_event(firc_changes_sub_t *e, unsigned changed)
{
    char text[160] = "data: {\"changed\":[";
    size_t n = strlen(text);
    const char *sep = "";
    for (unsigned i = 0; i < FIRC_CHANGES_PARTS; i++) {
        if ((changed & 1u << i) != 0) {
            n += (size_t)snprintf(text + n, sizeof text - n, "%s\"%s\"", sep, parts[i].name);
            sep = ",";
        }
    }
    (void)snprintf(text + n, sizeof text - n, "]}\n\n");
    send_text(e, text);
}

static bool arm(firc_changes_ctx_t *ctx);

static void tick(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_changes_ctx_t *ctx = ud;
    ctx->timer = 0;
    unsigned changed = look(ctx, watched(ctx));
    for (firc_changes_sub_t *e = ctx->subs, *next = NULL; e != NULL; e = next) {
        next = e->next;
        e->pending |= changed & e->parts;
        if (e->fresh) {
            e->fresh = false;
        } else if (e->pending != 0) {
            unsigned now = e->pending;
            e->pending = 0;
            send_event(e, now);
        } else if (++e->quiet >= FIRC_CHANGES_PING_TICKS) {
            send_text(e, ": ping\n\n");
        }
    }
    if (ctx->subs != NULL && !arm(ctx)) {
        firc_changes_close(ctx);
    }
}

static bool arm(firc_changes_ctx_t *ctx)
{
    uint64_t ms = ctx->tick_ms > 0 ? (uint64_t)ctx->tick_ms : TICK_MS;
    return ctx->timer != 0 || firc_loop_add_timer(ctx->loop, ms, 0, tick, ctx, &ctx->timer) == FIRC_OK;
}

static void handle_changes(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    firc_changes_ctx_t *ctx = ud;
    size_t n = 0;
    for (const firc_changes_sub_t *e = ctx->subs; e != NULL; e = e->next) {
        n++;
    }
    if (n >= FIRC_CHANGES_SUBS_MAX) {
        firc_http_res_write_error(res, 503, "too many subscribers");
        return;
    }
    firc_changes_sub_t *e = calloc(1, sizeof *e);
    if (e == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    *e = (firc_changes_sub_t){
        .next = ctx->subs, .ctx = ctx, .parts = asked_parts(firc_http_req_query(req, "parts")), .fresh = true};
    (void)look(ctx, e->parts & ~watched(ctx));
    ctx->loop = firc_http_res_loop(res);
    ctx->subs = e;
    firc_http_res_set_header(res, "Content-Type", "text/event-stream");
    firc_http_res_set_header(res, "Cache-Control", "no-cache");
    firc_http_res_set_header(res, "X-Accel-Buffering", "no");
    if (arm(ctx)) {
        e->stream = firc_http_res_hold(res, on_close, e);
    }
    if (e->stream == NULL) {
        unlink_sub(e);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    send_event(e, 0);
}

void firc_changes_register_routes(firc_httpd_t *h, firc_changes_ctx_t *ctx)
{
    must_route(h, "GET", "/api/v1/system/changes", handle_changes, ctx);
}

void firc_changes_close(firc_changes_ctx_t *ctx)
{
    while (ctx != NULL && ctx->subs != NULL) {
        firc_http_stream_close(ctx->subs->stream);
        unlink_sub(ctx->subs);
    }
}
