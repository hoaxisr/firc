#include "firc/resolveroute.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/hosts.h"
#include "firc/log.h"
#include "firc/models.h"
#include "firc/rulesnap.h"
#include "firc/utf8.h"

static const char k_desync_doh[] = "https://1.1.1.1/dns-query, https://8.8.8.8/dns-query";

struct firc_resolve_router {
    firc_dns_pipeline_t *pipeline;
    firc_resolve_table_t table;
};

const char *firc_resolve_source_name(firc_resolve_source_t s)
{
    switch (s) {
    case FIRC_RESOLVE_SOURCE_OFF: return "off";
    case FIRC_RESOLVE_SOURCE_NONE: return "none";
    case FIRC_RESOLVE_SOURCE_GROUP: return "group";
    case FIRC_RESOLVE_SOURCE_FIRMWARE: return "firmware";
    case FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT: return "desync-default";
    }
    return "none";
}

bool firc_resolve_route_usable(const firc_resolve_route_t *r)
{
    return r != NULL && (r->mark != 0 || r->dns_only) && r->n_servers > 0;
}

static bool addr_equal(const firc_resolver_addr_t *a, const firc_resolver_addr_t *b)
{
    return a->doh == b->doh && a->dot == b->dot && a->port == b->port && a->ip.len == b->ip.len &&
           memcmp(a->ip.b, b->ip.b, a->ip.len) == 0;
}

static bool same_wiring(const firc_resolve_route_t *a, const firc_resolve_route_t *b)
{
    if (a->mark != b->mark || strcmp(a->iface, b->iface) != 0 || a->n_servers != b->n_servers ||
        a->dns_only != b->dns_only || a->no_fallback != b->no_fallback) {
        return false;
    }
    for (size_t i = 0; i < a->n_servers; i++) {
        if (!addr_equal(&a->servers[i], &b->servers[i]) || a->url_ids[i] != b->url_ids[i] ||
            a->dot_ids[i] != b->dot_ids[i]) {
            return false;
        }
    }
    return true;
}

static void add_family(firc_resolve_route_t *r, const firc_resolver_addr_t *src, size_t n, uint8_t len)
{
    for (size_t i = 0; i < n && r->n_servers < FIRC_RESOLVE_MAX_SERVERS; i++) {
        if (!src[i].doh && !src[i].dot && src[i].ip.len == len) { r->servers[r->n_servers++] = src[i]; }
    }
}

static void warn_dropped(const firc_resolve_route_t *r, const char *kind, const char *url)
{
    if (r->fetch) {
        FIRC_WARN("tunnels: fetch route through %s: %s server %s dropped, no room or no %s client", r->group_name,
                  kind, url, kind);
    } else {
        FIRC_WARN("group \"%s\": %s server %s dropped, no room or no %s client", r->group_name, kind, url, kind);
    }
}

static void add_doh(firc_resolve_route_t *r, const firc_resolver_list_t *own, const firc_resolve_input_t *in,
                    bool keep_only)
{
    for (size_t i = 0; i < own->n && r->n_servers < FIRC_RESOLVE_MAX_SERVERS; i++) {
        if (own->servers[i].doh) {
            if (keep_only) {
                if (in->keep != NULL) { in->keep(in->intern_ud, own->urls[i]); }
                continue;
            }
            uint16_t id = in->intern != NULL ? in->intern(in->intern_ud, own->urls[i]) : 0;
            if (id == 0) {
                warn_dropped(r, "DoH", own->urls[i]);
                r->doh_dropped = true;
                continue;
            }
            size_t k = r->n_servers++;
            r->servers[k] = own->servers[i];
            r->url_ids[k] = id;
            memcpy(r->urls[k], own->urls[i], sizeof(r->urls[k]));
        } else if (own->servers[i].dot) {
            firc_ip_t lit;
            if (!in->v6_route && firc_resolver_url_literal(own->urls[i], &lit) && lit.len == 16) { continue; }
            if (keep_only) {
                if (in->dot_keep != NULL) { in->dot_keep(in->dot_intern_ud, own->urls[i]); }
                continue;
            }
            uint16_t id = in->dot_intern != NULL ? in->dot_intern(in->dot_intern_ud, own->urls[i]) : 0;
            if (id == 0) {
                warn_dropped(r, "DoT", own->urls[i]);
                r->dot_dropped = true;
                continue;
            }
            size_t k = r->n_servers++;
            r->servers[k] = own->servers[i];
            r->dot_ids[k] = id;
            memcpy(r->urls[k], own->urls[i], sizeof(r->urls[k]));
        }
    }
}

static void fetch_fill(const firc_resolve_input_t *in, firc_resolve_route_t *r, bool keep_only)
{
    r->fetch = true;
    r->group_id = in->fetch_id;
    snprintf(r->group_name, sizeof(r->group_name), "%s", in->fetch_target != NULL ? in->fetch_target : "");
    snprintf(r->iface, sizeof(r->iface), "%s", in->iface != NULL ? in->iface : "");
    r->no_fallback = true;
    r->mark = in->mark;
    r->v6 = in->v6_route;
    r->source = FIRC_RESOLVE_SOURCE_FIRMWARE;
    add_family(r, in->firmware, in->n_firmware, 4);
    if (in->v6_route) { add_family(r, in->firmware, in->n_firmware, 16); }
    if (r->n_servers > 0) { return; }
    r->source = FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT;
    firc_resolver_list_t own;
    if (firc_resolver_list_parse(k_desync_doh, &own, NULL, 0) == FIRC_RESOLVER_LIST_OK) {
        add_doh(r, &own, in, keep_only);
    }
}

static void route_fill(const firc_resolve_input_t *in, firc_resolve_route_t *r, bool keep_only)
{
    memset(r, 0, sizeof(*r));
    const firc_group_t *g = in->group;
    if (g == NULL) {
        fetch_fill(in, r, keep_only);
        return;
    }
    r->group_id = g->id;
    const char *gn = g->name != NULL ? g->name : "";
    snprintf(r->group_name, sizeof(r->group_name), "%.*s",
             firc_utf8_clamp(gn, (int)sizeof(r->group_name) - 1), gn);
    snprintf(r->iface, sizeof(r->iface), "%s", in->iface != NULL ? in->iface : (g->iface != NULL ? g->iface : ""));
    r->dns_only = firc_group_is_dns(g);
    r->no_fallback = firc_group_no_fallback(g);
    r->blackhole = in->blackhole && !r->dns_only;
    r->mark = r->dns_only ? 0 : in->mark;
    r->v6 = in->v6_route;
    r->ktcp = in->ktcp;
    if (!r->dns_only && !g->resolve.tunnel) {
        r->source = FIRC_RESOLVE_SOURCE_OFF;
        return;
    }
    if (r->blackhole) {
        r->source = FIRC_RESOLVE_SOURCE_NONE;
        return;
    }
    firc_resolver_list_t own;
    const firc_resolver_addr_t *src = NULL;
    size_t n = 0;
    bool have_own = false;
    if (g->resolve.server != NULL && g->resolve.server[0] != '\0' &&
        firc_resolver_list_parse(g->resolve.server, &own, NULL, 0) == FIRC_RESOLVER_LIST_OK) {
        r->source = FIRC_RESOLVE_SOURCE_GROUP;
        src = own.servers;
        n = own.n;
        have_own = true;
    } else if (r->dns_only) {
        r->source = FIRC_RESOLVE_SOURCE_GROUP;
        return;
    } else if (in->desync && firc_resolver_list_parse(k_desync_doh, &own, NULL, 0) == FIRC_RESOLVER_LIST_OK) {
        r->source = FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT;
        src = own.servers;
        n = own.n;
        have_own = true;
    } else if (in->n_firmware > 0) {
        r->source = FIRC_RESOLVE_SOURCE_FIRMWARE;
        src = in->firmware;
        n = in->n_firmware;
    } else {
        r->source = FIRC_RESOLVE_SOURCE_NONE;
        return;
    }
    add_family(r, src, n, 4);
    if (in->v6_route) { add_family(r, src, n, 16); }
    if (have_own) { add_doh(r, &own, in, keep_only); }
}

size_t firc_resolve_drop_pool(firc_resolver_addr_t *arr, size_t n, const firc_fakeip_t *pool)
{
    if (pool == NULL) { return n; }
    size_t kept = 0;
    for (size_t i = 0; i < n; i++) {
        if (firc_fakeip_overlaps(pool, &arr[i].ip, (uint8_t)(arr[i].ip.len * 8u))) { continue; }
        arr[kept++] = arr[i];
    }
    return kept;
}

bool firc_resolve_plain_for(const firc_group_t *g, const firc_resolver_addr_t *firmware, size_t n_firmware, char *out,
                            size_t cap, uint16_t *port)
{
    if (!firc_group_is_dns(g) && !g->resolve.tunnel) { return false; }
    firc_resolver_list_t own;
    const firc_resolver_addr_t *src = firmware;
    size_t n = n_firmware;
    if (g->resolve.server != NULL && g->resolve.server[0] != '\0' &&
        firc_resolver_list_parse(g->resolve.server, &own, NULL, 0) == FIRC_RESOLVER_LIST_OK) {
        src = own.servers;
        n = own.n;
    }
    for (size_t i = 0; src != NULL && i < n; i++) {
        if (src[i].doh || src[i].dot) { continue; }
        int af = src[i].ip.len == 16 ? AF_INET6 : AF_INET;
        if (inet_ntop(af, src[i].ip.b, out, (socklen_t)cap) == NULL) { return false; }
        *port = src[i].port != 0 ? src[i].port : FIRC_RESOLVER_DEFAULT_PORT;
        return true;
    }
    return false;
}

firc_err_t firc_resolve_table_build(const firc_resolve_input_t *in, size_t n, const firc_resolve_table_t *prev,
                                    firc_resolve_table_t *out)
{
    memset(out, 0, sizeof(*out));
    out->last_gen = prev != NULL ? prev->last_gen : 0;
    if (n == 0) { return FIRC_OK; }
    out->items = calloc(n, sizeof(*out->items));
    if (out->items == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < n; i++) {
        if (in[i].keep != NULL || in[i].dot_keep != NULL) { route_fill(&in[i], &out->items[i], true); }
    }
    for (size_t i = 0; i < n; i++) {
        firc_resolve_route_t *r = &out->items[i];
        route_fill(&in[i], r, false);
        const firc_resolve_route_t *was = firc_resolve_table_find(prev, r->group_id);
        r->gen = (was != NULL && same_wiring(was, r)) ? was->gen : ++out->last_gen;
    }
    out->n = n;
    return FIRC_OK;
}

void firc_resolve_table_free(firc_resolve_table_t *t)
{
    if (t == NULL) { return; }
    free(t->items);
    t->items = NULL;
    t->n = 0;
}

size_t firc_resolve_table_stale(const firc_resolve_table_t *prev, const firc_resolve_table_t *now, firc_id_t *out,
                                size_t cap)
{
    size_t n = 0;
    for (size_t i = 0; prev != NULL && i < prev->n && n < cap; i++) {
        const firc_resolve_route_t *was = &prev->items[i];
        const firc_resolve_route_t *is = firc_resolve_table_find(now, was->group_id);
        if (is == NULL || is->gen != was->gen) { out[n++] = was->group_id; }
    }
    return n;
}

size_t firc_resolve_table_gone(const firc_resolve_table_t *prev, const firc_resolve_table_t *now, firc_id_t *out,
                               size_t cap)
{
    size_t n = 0;
    for (size_t i = 0; prev != NULL && i < prev->n && n < cap; i++) {
        if (firc_resolve_table_find(now, prev->items[i].group_id) == NULL) { out[n++] = prev->items[i].group_id; }
    }
    return n;
}

const firc_resolve_route_t *firc_resolve_table_find(const firc_resolve_table_t *t, firc_id_t id)
{
    if (t == NULL) { return NULL; }
    for (size_t i = 0; i < t->n; i++) {
        if (firc_id_equal(t->items[i].group_id, id)) { return &t->items[i]; }
    }
    return NULL;
}

static size_t servers_text(const firc_resolve_route_t *r, char *buf, size_t cap)
{
    size_t off = 0;
    buf[0] = '\0';
    for (size_t i = 0; i < r->n_servers; i++) {
        char one[FIRC_RESOLVER_ADDR_STRLEN];
        const char *text = r->urls[i];
        if (!r->servers[i].doh && !r->servers[i].dot) {
            if (firc_resolver_addr_format(&r->servers[i], one, sizeof(one)) == 0) { continue; }
            text = one;
        }
        int w = snprintf(buf + off, cap - off, "%s%s", off ? ", " : "", text);
        if (w < 0 || (size_t)w >= cap - off) { break; }
        off += (size_t)w;
    }
    return off;
}

size_t firc_resolve_route_describe(const firc_resolve_route_t *r, char *buf, size_t cap)
{
    char servers[FIRC_RESOLVE_MAX_SERVERS * (FIRC_RESOLVER_URL_MAX + 2) + 1];
    servers_text(r, servers, sizeof(servers));
    char from[48];
    if (r->source == FIRC_RESOLVE_SOURCE_GROUP) {
        snprintf(from, sizeof(from), "resolve.server");
    } else if (r->source == FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT) {
        snprintf(from, sizeof(from), "firc's DoH default for a desync tunnel");
    } else {
        snprintf(from, sizeof(from), "the firmware's for %s", r->iface);
    }
    const char *up = r->no_fallback ? "answers SERVFAIL" : "uses the common upstream";
    int w;
    if (r->dns_only) {
        w = snprintf(buf, cap, "answers its names from resolve.server: %s, %s", r->n_servers ? servers : "no usable server",
                     r->no_fallback ? "never the common upstream" : "the common upstream answers when they fail");
    } else if (r->source == FIRC_RESOLVE_SOURCE_OFF) {
        w = snprintf(buf, cap, "uses the common upstream: resolving through the tunnel is off");
    } else if (strcmp(r->iface, FIRC_IFACE_HOSTS) == 0) {
        w = snprintf(buf, cap, "answers its names itself");
    } else if (r->blackhole && strcmp(r->iface, FIRC_IFACE_BLOCK) == 0) {
        w = snprintf(buf, cap, "uses the common upstream: its names are answered by firc");
    } else if (r->blackhole) {
        w = snprintf(buf, cap, "%s: a blackhole group has no tunnel", up);
    } else if (r->source == FIRC_RESOLVE_SOURCE_NONE) {
        w = snprintf(buf, cap, "%s: the firmware binds no resolver to %s", up, r->iface);
    } else if (r->n_servers == 0 && r->source == FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT) {
        w = snprintf(buf, cap, "%s: %s has no DoH client", up, from);
    } else if (r->n_servers == 0 && (r->doh_dropped || r->dot_dropped)) {
        const char *what = (r->doh_dropped && r->dot_dropped) ? "encrypted DNS servers"
                           : r->dot_dropped                   ? "DoT servers"
                                                              : "DoH servers";
        const char *client = (r->doh_dropped && r->dot_dropped) ? "client"
                             : r->dot_dropped                   ? "DoT client"
                                                                : "DoH client";
        w = snprintf(buf, cap, "%s: %s's %s found no room or no %s", up, from, what, client);
    } else if (r->n_servers == 0) {
        if (r->source == FIRC_RESOLVE_SOURCE_GROUP) {
            w = snprintf(buf, cap,
                         "%s: resolve.server names only IPv6 resolvers and %s has no IPv6 route", up,
                         r->iface);
        } else {
            w = snprintf(buf, cap, "%s: its resolvers for %s are IPv6 and %s has no IPv6 route", up,
                         r->iface, r->iface);
        }
    } else if (r->mark == 0) {
        w = snprintf(buf, cap, "%s until %s is routed (%s, %s)", up, r->iface, servers, from);
    } else {
        w = snprintf(buf, cap, "resolves through %s: %s (%s)%s", r->iface, servers, from,
                     r->no_fallback ? "; answers SERVFAIL when its resolver fails" : "");
    }
    if (w < 0 || (size_t)w >= cap) {
        if (cap) { buf[0] = '\0'; }
        return 0;
    }
    return (size_t)w;
}

firc_resolve_router_t *firc_resolve_router_new(firc_dns_pipeline_t *pipeline)
{
    firc_resolve_router_t *r = calloc(1, sizeof(*r));
    if (r != NULL) { r->pipeline = pipeline; }
    return r;
}

void firc_resolve_router_free(firc_resolve_router_t *r)
{
    if (r == NULL) { return; }
    firc_resolve_table_free(&r->table);
    free(r);
}

void firc_resolve_router_publish(firc_resolve_router_t *r, firc_resolve_table_t *t)
{
    firc_resolve_table_t old = r->table;
    r->table = *t;
    memset(t, 0, sizeof(*t));
    for (size_t i = 0; i < r->table.n; i++) {
        const firc_resolve_route_t *now = &r->table.items[i];
        if (now->fetch) { continue; }
        char a[1400], b[1400];
        firc_resolve_route_describe(now, a, sizeof(a));
        const firc_resolve_route_t *was = firc_resolve_table_find(&old, now->group_id);
        if (was != NULL) {
            firc_resolve_route_describe(was, b, sizeof(b));
            if (strcmp(a, b) == 0 && strcmp(was->group_name, now->group_name) == 0) { continue; }
        }
        FIRC_INFO("group \"%s\" %s", now->group_name, a);
    }
    firc_resolve_table_free(&old);
}

void firc_resolve_router_drop_fetch(firc_resolve_router_t *r)
{
    if (r == NULL) { return; }
    size_t k = 0;
    for (size_t i = 0; i < r->table.n; i++) {
        if (!r->table.items[i].fetch) { r->table.items[k++] = r->table.items[i]; }
    }
    r->table.n = k;
}

const firc_resolve_table_t *firc_resolve_router_table(const firc_resolve_router_t *r)
{
    return r != NULL ? &r->table : NULL;
}

bool firc_resolve_router_route(const firc_resolve_router_t *r, firc_id_t id, firc_resolve_route_t *out)
{
    const firc_resolve_route_t *f = r != NULL ? firc_resolve_table_find(&r->table, id) : NULL;
    if (f == NULL) { return false; }
    *out = *f;
    return true;
}

bool firc_resolve_router_carries_v6(void *ud, firc_id_t group_id)
{
    const firc_resolve_router_t *r = ud;
    const firc_resolve_route_t *rt = r != NULL ? firc_resolve_table_find(&r->table, group_id) : NULL;
    return rt != NULL && rt->v6;
}

bool firc_resolve_router_mark(void *ud, firc_id_t group_id, uint32_t *mark)
{
    const firc_resolve_router_t *r = ud;
    const firc_resolve_route_t *rt = r != NULL ? firc_resolve_table_find(&r->table, group_id) : NULL;
    if (rt == NULL) { return false; }
    *mark = rt->mark;
    return true;
}

bool firc_resolve_router_cross_v6(void *ud, firc_id_t group_id)
{
    const firc_resolve_router_t *r = ud;
    const firc_resolve_route_t *rt = r != NULL ? firc_resolve_table_find(&r->table, group_id) : NULL;
    return rt != NULL && rt->v6 && rt->ktcp;
}

static void route_servers_out(const firc_resolve_route_t *rt, firc_dnsproxy_route_t *out)
{
    out->mark = rt->mark;
    out->gen = rt->gen;
    out->n_servers = rt->n_servers;
    for (size_t i = 0; i < rt->n_servers; i++) {
        out->url_ids[i] = rt->url_ids[i];
        out->dot_ids[i] = rt->dot_ids[i];
        if (!rt->servers[i].doh && !rt->servers[i].dot) {
            firc_resolver_addr_sockaddr(&rt->servers[i], &out->servers[i], &out->server_lens[i]);
        }
    }
}

bool firc_resolve_router_group_route(const firc_resolve_router_t *r, firc_id_t id, firc_dnsproxy_route_t *out)
{
    const firc_resolve_route_t *rt = r != NULL ? firc_resolve_table_find(&r->table, id) : NULL;
    if (rt == NULL || rt->dns_only) { return false; }
    bool usable = firc_resolve_route_usable(rt);
    if (!usable && !rt->no_fallback) { return false; }
    memset(out, 0, sizeof(*out));
    out->group_id = id;
    out->owner = id;
    snprintf(out->group_name, sizeof(out->group_name), "%s", rt->group_name);
    out->no_fallback = rt->no_fallback;
    if (!usable) {
        out->servfail = true;
        return true;
    }
    route_servers_out(rt, out);
    return true;
}

static void hosts_chain(firc_dns_pipeline_t *pl, const firc_group_snapshot_t *owner, const char *qname,
                        const firc_ip_t *client, firc_hosts_reply_t *h)
{
    h->routed = !owner->hosts_group;
    const firc_group_snapshot_t *g = owner;
    const char *name = qname;
    for (;;) {
        firc_hosts_answer_t a;
        if (!firc_hosts_table_lookup(g->answers, name, &a)) {
            if (h->n_cname == 0) {
                h->servfail = true;
            } else {
                h->upstream = true;
            }
            return;
        }
        if (!a.has_cname) {
            h->final = a;
            return;
        }
        if (h->n_cname == FIRC_HOSTS_CHAIN) {
            h->servfail = true;
            return;
        }
        memcpy(h->cname[h->n_cname], a.cname, sizeof(h->cname[0]));
        name = h->cname[h->n_cname++];
        g = firc_dns_pipeline_owner_of(pl, name, client);
        if (g == NULL || (!h->routed && !g->hosts_group)) {
            h->upstream = true;
            return;
        }
    }
}

static bool hosts_claim_for(const firc_group_snapshot_t *owner, const char *qname)
{
    firc_hosts_answer_t a;
    return owner->hosts_group || firc_hosts_table_lookup(owner->answers, qname, &a);
}

static bool claim_hosts(firc_resolve_router_t *r, const firc_group_snapshot_t *owner, const firc_dns_msg_t *query,
                        const firc_ip_t *client, firc_dnsproxy_route_t *out)
{
    char qname[FIRC_DNS_MAX_NAME * 4 + 2];
    if (!firc_dns_msg_queried_name(query, qname, sizeof(qname)) || !hosts_claim_for(owner, qname)) { return false; }
    firc_hosts_reply_t *h = calloc(1, sizeof(*h));
    memset(out, 0, sizeof(*out));
    out->owner = owner->id;
    out->group_id = owner->id;
    if (h == NULL) {
        out->servfail = true;
        return true;
    }
    hosts_chain(r->pipeline, owner, qname, client, h);
    out->hosts = h;
    const firc_resolve_route_t *rt = firc_resolve_table_find(&r->table, owner->id);
    if (h->routed && firc_resolve_route_usable(rt)) {
        snprintf(out->group_name, sizeof(out->group_name), "%s", rt->group_name);
        route_servers_out(rt, out);
        out->no_fallback = owner->no_fallback;
    } else if (h->routed && h->upstream && owner->no_fallback) {
        h->servfail = true;
    }
    return true;
}

bool firc_resolve_router_decide(void *ud, const firc_dns_msg_t *query, const firc_ip_t *client,
                                firc_dnsproxy_route_t *out)
{
    firc_resolve_router_t *r = ud;
    out->blocked = false;
    out->hosts = NULL;
    out->servfail = false;
    if (r == NULL || r->pipeline == NULL) { return false; }
    char qname[FIRC_DNS_MAX_NAME * 4 + 2];
    if (!firc_dns_msg_queried_name(query, qname, sizeof(qname))) { return false; }
    const firc_group_snapshot_t *owner = firc_dns_pipeline_owner_of(r->pipeline, qname, client);
    if (owner == NULL) { return false; }
    out->owner = owner->id;
    if (firc_dns_blockable(query) && claim_hosts(r, owner, query, client, out)) { return true; }
    if (owner->block >= 0 && firc_dns_blockable(query)) {
        memset(out, 0, sizeof(*out));
        out->owner = owner->id;
        out->group_id = owner->id;
        out->blocked = true;
        out->answer = (firc_block_answer_t)owner->block;
        return true;
    }
    const firc_resolve_route_t *rt = firc_resolve_table_find(&r->table, owner->id);
    bool usable = firc_resolve_route_usable(rt);
    if (!owner->dns_only && !usable && !owner->no_fallback) { return false; }
    memset(out, 0, sizeof(*out));
    out->owner = owner->id;
    out->group_id = owner->id;
    out->no_fallback = owner->no_fallback;
    if (!owner->dns_only && !usable) {
        out->servfail = true;
        return true;
    }
    if (owner->dns_only) {
        const char *gn = rt != NULL ? rt->group_name : (owner->name != NULL ? owner->name : "");
        snprintf(out->group_name, sizeof(out->group_name), "%.*s", firc_utf8_clamp(gn, (int)sizeof(out->group_name) - 1), gn);
        out->dns_only = true;
    }
    if (rt == NULL) { return true; }
    if (!owner->dns_only) { snprintf(out->group_name, sizeof(out->group_name), "%s", rt->group_name); }
    route_servers_out(rt, out);
    return true;
}
