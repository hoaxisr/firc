#include "firc/connections.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <cjson/cJSON.h>

#include "firc/app.h"
#include "firc/json.h"
#include "firc/keenetic_policy.h"
#include "firc/ktcp.h"
#include "firc/logrep.h"
#include "firc/mark.h"
#include "firc/match.h"
#include "firc/ruleset.h"
#include "firc/rulesnap.h"
#include "firc/system.h"
#include "firc/tunnels.h"

static bool is_local(const firc_conns_in_t *in, int family, const uint8_t *a) {
    static const uint8_t loop6[16] = {[15] = 1};
    if (family == AF_INET ? a[0] == 127 : memcmp(a, loop6, 16) == 0) { return true; }
    size_t len = family == AF_INET ? 4u : 16u;
    for (size_t i = 0; i < in->n_locals; i++) {
        const firc_ifaddr_t *l = &in->locals[i];
        if (!l->peer && l->family == family && memcmp(l->addr, a, len) == 0) { return true; }
    }
    return false;
}

static bool redirected(const firc_ct_conn_t *c) {
    return c->proto == IPPROTO_TCP && c->reply_sport >= FIRC_TUNNEL_TCP_PORT_BASE &&
           c->reply_sport < FIRC_TUNNEL_TCP_PORT_BASE + FIRC_KTCP_DEVICES;
}

static bool own(const firc_conns_in_t *in, const firc_ct_conn_t *c) {
    return is_local(in, c->family, c->src) || (is_local(in, c->family, c->reply_src) && !redirected(c));
}

static firc_ip_t ip_of(int family, const uint8_t *a) {
    firc_ip_t ip = {.len = family == AF_INET ? 4 : 16};
    memcpy(ip.b, a, ip.len);
    return ip;
}

static const firc_conns_group_t *group_of(const firc_conns_in_t *in, uint32_t mark) {
    uint32_t field = mark & FIRC_MARK_GROUP_MASK;
    if ((mark & FIRC_MARK_HANDLED) == 0 || field == 0 || firc_mark_is_firmware(mark)) { return NULL; }
    for (size_t i = 0; i < in->n_groups; i++) {
        if (in->groups[i].field == field) { return &in->groups[i]; }
    }
    return NULL;
}

static bool in_pool(const firc_conns_in_t *in, const firc_ct_conn_t *c) {
    firc_ip_t dst = ip_of(c->family, c->dst);
    return in->pool != NULL && firc_fakeip_overlaps(in->pool, &dst, (uint8_t)(dst.len * 8));
}

static uint64_t total(const firc_ct_conn_t *c) { return c->counted ? c->up + c->down : 0; }

static int busiest_first(const void *pa, const void *pb) {
    const firc_ct_conn_t *a = *(const firc_ct_conn_t *const *)pa, *b = *(const firc_ct_conn_t *const *)pb;
    uint64_t x = total(a), y = total(b);
    if (x != y) { return x > y ? -1 : 1; }
    return a->id < b->id ? -1 : a->id > b->id ? 1 : 0;
}

static int ip_cmp(const firc_ip_t *a, const firc_ip_t *b) {
    if (a->len != b->len) { return a->len < b->len ? -1 : 1; }
    return memcmp(a->b, b->b, a->len);
}

static int flow_cmp(const void *pa, const void *pb) {
    const firc_tun_flow_t *a = pa, *b = pb;
    if (a->udp != b->udp) { return a->udp ? 1 : -1; }
    int c = ip_cmp(&a->src, &b->src);
    if (c == 0) { c = (a->sport > b->sport) - (a->sport < b->sport); }
    if (c == 0) { c = ip_cmp(&a->dst, &b->dst); }
    if (c == 0) { c = (a->dport > b->dport) - (a->dport < b->dport); }
    return c;
}

static void put_ip(cJSON *o, const char *key, const firc_ip_t *ip) {
    char s[INET6_ADDRSTRLEN];
    if (ip->len != 0 && inet_ntop(ip->len == 4 ? AF_INET : AF_INET6, ip->b, s, sizeof s) != NULL) {
        cJSON_AddStringToObject(o, key, s);
    }
}

static void put_tunnel(cJSON *o, const firc_conns_in_t *in, const firc_conns_tunnel_t *t, const firc_ct_conn_t *c) {
    cJSON *j = cJSON_AddObjectToObject(o, "tunnel");
    if (j == NULL) { return; }
    cJSON_AddStringToObject(j, "id", t->id);
    bool r = redirected(c);
    firc_tun_flow_t key = {.udp = c->proto == IPPROTO_UDP, .src = ip_of(c->family, c->reply_dst),
                           .sport = c->reply_dport, .dst = ip_of(c->family, r ? c->dst : c->reply_src),
                           .dport = r ? c->dport : c->reply_sport};
    const firc_tun_flow_t *f = t->n ? bsearch(&key, t->flows, t->n, sizeof *t->flows, flow_cmp) : NULL;
    if (f == NULL) { return; }
    const firc_tun_node_t *node = in->node_at != NULL ? in->node_at(in->run, t->id, f->pos) : NULL;
    if (node != NULL) {
        cJSON *n = cJSON_AddObjectToObject(j, "node");
        if (n != NULL) {
            cJSON_AddStringToObject(n, "key", node->key);
            cJSON_AddStringToObject(n, "name", node->name);
        }
    } else if (f->fallback) {
        cJSON_AddBoolToObject(j, "fallback", true);
    } else if (f->strategy[0] != '\0') {
        cJSON_AddStringToObject(j, "strategy", f->strategy);
    }
}

static cJSON *row_json(const firc_conns_in_t *in, const firc_ct_conn_t *c) {
    cJSON *o = cJSON_CreateObject();
    if (o == NULL) { return NULL; }
    cJSON_AddNumberToObject(o, "id", c->id);
    cJSON_AddStringToObject(o, "proto", c->proto == IPPROTO_UDP ? "udp" : "tcp");
    cJSON_AddNumberToObject(o, "family", c->family == AF_INET ? 4 : 6);
    firc_ip_t client = ip_of(c->family, c->src), dst = ip_of(c->family, c->dst);
    put_ip(o, "client", &client);
    cJSON_AddNumberToObject(o, "port", c->sport);
    firc_mac_t mac = {0}, zero = {0};
    if (in->device != NULL) { (void)in->device(&client, NULL, 0, &mac, in->device_ud); }
    if (memcmp(&mac, &zero, sizeof mac) != 0) {
        char s[18];
        firc_mac_format(&mac, s);
        cJSON_AddStringToObject(o, "mac", s);
    }
    cJSON_AddNumberToObject(o, "dstPort", c->dport);
    firc_ip_t real = {0};
    const char *name = NULL;
    char recalled[256];
    if (in_pool(in, c)) {
        const char *gid = NULL;
        if (!firc_fakeip_pair_of(in->pool, &dst, &gid, &real) && !redirected(c)) {
            real = ip_of(c->family, c->reply_src);
        }
        name = firc_fakeip_name_of(in->pool, &dst);
        put_ip(o, "real", &real);
        put_ip(o, "fake", &dst);
    } else {
        real = dst;
        put_ip(o, "real", &real);
    }
    if (name == NULL && (firc_recall_by_real(in->seen, &real, recalled, sizeof recalled, NULL) ||
                         firc_recall_by_real(in->recall, &real, recalled, sizeof recalled, NULL))) {
        name = recalled;
    }
    if (name != NULL) { cJSON_AddStringToObject(o, "name", name); }
    const firc_conns_group_t *g = group_of(in, c->mark);
    if (g != NULL) {
        cJSON *j = cJSON_AddObjectToObject(o, "group");
        if (j != NULL) {
            cJSON_AddStringToObject(j, "id", g->id);
            cJSON_AddStringToObject(j, "name", g->name);
        }
        if (g->iface != NULL) {
            cJSON_AddStringToObject(o, "interface", g->iface);
            for (size_t i = 0; i < in->n_tunnels; i++) {
                if (strcmp(in->tunnels[i].device, g->iface) == 0) {
                    put_tunnel(o, in, &in->tunnels[i], c);
                    break;
                }
            }
        }
    }
    if (c->counted) {
        cJSON_AddNumberToObject(o, "up", (double)c->up);
        cJSON_AddNumberToObject(o, "down", (double)c->down);
    }
    return o;
}

cJSON *firc_conns_json(const firc_conns_in_t *in) {
    const firc_ct_conn_t **kept = malloc((in->n ? in->n : 1) * sizeof *kept);
    if (kept == NULL) { return NULL; }
    size_t firc = 0, past = 0, k = 0;
    for (size_t i = 0; i < in->n; i++) {
        const firc_ct_conn_t *c = &in->v[i];
        if (own(in, c)) { continue; }
        bool ours = group_of(in, c->mark) != NULL || in_pool(in, c);
        if (ours) {
            firc++;
        } else {
            past++;
        }
        if (ours || in->all) { kept[k++] = c; }
    }
    qsort(kept, k, sizeof *kept, busiest_first);
    for (size_t i = 0; i < in->n_tunnels; i++) {
        if (in->tunnels[i].n > 1) {
            qsort(in->tunnels[i].flows, in->tunnels[i].n, sizeof *in->tunnels[i].flows, flow_cmp);
        }
    }
    size_t shown = k < in->cap ? k : in->cap;
    cJSON *out = cJSON_CreateObject();
    cJSON *rows = out != NULL ? cJSON_AddArrayToObject(out, "connections") : NULL;
    if (rows == NULL) {
        free(kept);
        cJSON_Delete(out);
        return NULL;
    }
    cJSON_AddNumberToObject(out, "firc", (double)firc);
    cJSON_AddNumberToObject(out, "past", (double)past);
    cJSON_AddNumberToObject(out, "shown", (double)shown);
    cJSON_AddNumberToObject(out, "tookMs", (double)in->took_ms);
    cJSON_AddNumberToObject(out, "at", (double)in->at);
    if (in->partial) { cJSON_AddBoolToObject(out, "partial", true); }
    for (size_t i = 0; i < shown; i++) {
        cJSON *r = row_json(in, kept[i]);
        if (r == NULL) {
            free(kept);
            cJSON_Delete(out);
            return NULL;
        }
        cJSON_AddItemToArray(rows, r);
    }
    free(kept);
    return out;
}

bool firc_conns_rule_fast(const firc_group_t *g, const char *name, firc_conns_rule_t *out) {
    firc_rule_finder_t f;
    firc_rule_finder_init(&f, g, NULL);
    const firc_id_t *id = firc_rule_finder_first(&f, name);
    firc_rule_finder_free(&f);
    for (size_t i = 0; id != NULL && i < g->n_rules; i++) {
        if (&g->rules[i]->id == id) {
            *out = (firc_conns_rule_t){.rule = g->rules[i]->rule, .type = g->rules[i]->type};
            return true;
        }
    }
    const uint8_t dom = firc_rule_type_index(FIRC_RULE_DOMAIN), ns = firc_rule_type_index(FIRC_RULE_NAMESPACE);
    const size_t len = strlen(name);
    for (size_t k = 0; k < g->n_lists; k++) {
        const firc_sub_rules_t *lr = &g->lists[k]->rules;
        for (size_t j = 0; j < lr->n; j++) {
            const firc_sub_rule_ref_t *r = &lr->v[j];
            if (!r->enable || (r->type != dom && r->type != ns)) { continue; }
            const char *t = lr->text + r->off;
            size_t tl = strlen(t);
            bool hit = tl == len && memcmp(t, name, len) == 0;
            if (!hit && r->type == ns) { hit = len > tl && name[len - tl - 1] == '.' && memcmp(name + len - tl, t, tl) == 0; }
            if (hit) {
                *out = (firc_conns_rule_t){.rule = t, .type = firc_rule_type_name(r->type), .list = g->lists[k]};
                return true;
            }
        }
    }
    return false;
}

void firc_conns_slow_free(firc_conns_slow_t *v, size_t n) {
    for (size_t i = 0; v != NULL && i < n; i++) { free(v[i].text); }
    free(v);
}

firc_err_t firc_conns_slow_rules(const firc_group_t *g, firc_conns_slow_t **out, size_t *n) {
    const uint8_t wc = firc_rule_type_index(FIRC_RULE_WILDCARD), re = firc_rule_type_index(FIRC_RULE_REGEX);
    size_t count = 0;
    for (size_t k = 0; k < g->n_lists; k++) {
        const firc_sub_rules_t *lr = &g->lists[k]->rules;
        for (size_t j = 0; j < lr->n; j++) { count += lr->v[j].enable && (lr->v[j].type == wc || lr->v[j].type == re); }
    }
    *out = NULL;
    *n = 0;
    if (count == 0) { return FIRC_OK; }
    firc_conns_slow_t *v = calloc(count, sizeof *v);
    if (v == NULL) { return FIRC_ERR_NOMEM; }
    size_t m = 0;
    for (size_t k = 0; k < g->n_lists; k++) {
        const firc_sub_rules_t *lr = &g->lists[k]->rules;
        for (size_t j = 0; j < lr->n; j++) {
            if (!lr->v[j].enable || (lr->v[j].type != wc && lr->v[j].type != re)) { continue; }
            v[m] = (firc_conns_slow_t){.text = strdup(firc_sub_rules_text(lr, j)), .type = lr->v[j].type, .list = k};
            if (v[m++].text == NULL) {
                firc_conns_slow_free(v, m);
                return FIRC_ERR_NOMEM;
            }
        }
    }
    *out = v;
    *n = m;
    return FIRC_OK;
}

size_t firc_conns_slow_match(const firc_conns_slow_t *v, size_t n, const char *name, const atomic_bool *stop) {
    for (size_t i = 0; i < n && !atomic_load(stop); i++) {
        firc_rule_matcher_t *m = firc_rule_matcher_new(firc_rule_type_name(v[i].type), v[i].text);
        bool hit = m != NULL && firc_rule_matcher_match(m, name);
        firc_rule_matcher_free(m);
        if (hit) { return i; }
    }
    return n;
}

#define NAME_MAX_LEN 253

typedef struct conns_waiter {
    struct conns_waiter *next;
    struct conns *c;
    firc_http_deferred_t *d;
    bool all;
} conns_waiter_t;

typedef struct {
    char id[FIRC_TUNNEL_ID_CAP];
    char device[16];
    struct conns *c;
    firc_tun_flow_t *flows;
    size_t n;
    uint64_t updated;
} conns_ask_t;

typedef struct rule_job {
    struct conns *c;
    pthread_t thread;
    firc_id_t group;
    firc_http_deferred_t *d[2];
    char name[NAME_MAX_LEN + 1];
    char ids[FIRC_GROUP_LISTS_MAX][FIRC_ID_STR_LEN];
    firc_conns_slow_t *v;
    size_t n, hit;
} rule_job_t;

typedef struct conns {
    firc_system_ctx_t *ctx;
    firc_loop_t *loop;
    pthread_t thread;
    bool running, joined, partial;
    atomic_bool stopping;
    int pending;
    int64_t dump_ms, at;
    firc_err_t err;
    int code;
    firc_ct_conn_t *v;
    size_t n;
    firc_ifaddr_t *locals;
    size_t n_locals;
    conns_ask_t asks[FIRC_TUN_MAX];
    size_t n_asks;
    conns_waiter_t *waiters;
    char *body[2];
    int status;
    int fresh_timer;
    rule_job_t *job, *next;
} conns_t;

static bool post_back(conns_t *c, firc_post_cb fn, void *ud) {
    while (firc_loop_post(c->loop, fn, ud) != FIRC_OK) {
        if (atomic_load(&c->stopping)) { return false; }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 20 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return true;
}

static void finish(firc_loop_t *loop, void *ud);

static void one_less(conns_t *c) {
    if (--c->pending == 0 && firc_loop_post(c->loop, finish, c) != FIRC_OK) { finish(c->loop, c); }
}

static void dump_done(firc_loop_t *loop, void *ud) {
    (void)loop;
    conns_t *c = ud;
    pthread_join(c->thread, NULL);
    c->joined = true;
    one_less(c);
}

static void *dump_thread(void *arg) {
    conns_t *c = arg;
    uint64_t t0 = firc_logrep_now_ms();
    c->at = (int64_t)t0;
    firc_ct_t *ct = c->ctx->ct_open != NULL ? c->ctx->ct_open() : firc_ct_open();
    if (ct == NULL) {
        c->err = FIRC_ERR_IO;
        c->code = errno;
    } else {
        c->err = firc_ct_list_open(ct, &c->v, &c->n, &c->code, &c->partial);
        firc_ct_close(ct);
    }
    c->dump_ms = (int64_t)(firc_logrep_now_ms() - t0);
    if (c->err == FIRC_OK) { c->err = firc_ifaddr_list(&c->locals, &c->n_locals); }
    (void)post_back(c, dump_done, c);
    return NULL;
}

static void on_flows(firc_err_t err, firc_tun_flow_t *rows, size_t n, void *ud) {
    (void)err;
    conns_ask_t *a = ud;
    a->flows = rows;
    a->n = n;
    one_less(a->c);
}

static char *error_body(const conns_t *c, int *status) {
    const char *code = c->code == ENOBUFS                       ? "conntrack-overflow"
                       : c->err == FIRC_ERR_AGAIN              ? "conntrack-timeout"
                       : c->code == EPERM || c->code == EACCES ? "conntrack-denied"
                                                               : "conntrack-failed";
    cJSON *o = firc_json_error(c->code == ENOBUFS         ? "the connection table overran the read"
                               : c->err == FIRC_ERR_AGAIN ? "the connection table did not answer in time"
                               : c->code != 0             ? strerror(c->code)
                                                          : firc_err_str(c->err));
    if (o != NULL) { cJSON_AddStringToObject(o, "code", code); }
    *status = 503;
    char *text = o != NULL ? firc_json_dump(o) : NULL;
    cJSON_Delete(o);
    return text;
}

static const firc_tun_node_t *node_at(const void *run, const char *id, int pos) {
    return run != NULL ? firc_tunrun_node_at(run, id, pos) : NULL;
}

static char *body_for(conns_t *c, bool all, int *status) {
    if (c->err != FIRC_OK) { return error_body(c, status); }
    firc_system_ctx_t *ctx = c->ctx;
    size_t ng = firc_app_user_group_count(ctx->app);
    firc_conns_group_t *groups = calloc(ng ? ng : 1, sizeof *groups);
    size_t k = 0;
    for (size_t i = 0; groups != NULL && i < ng; i++) {
        const firc_ruleset_t *rs = firc_app_user_group_at(ctx->app, i);
        uint32_t field = rs != NULL ? firc_ruleset_mark_field(rs) : 0;
        if (field == 0) { continue; }
        const firc_group_t *g = firc_ruleset_group(rs);
        groups[k].field = field;
        firc_id_format(g->id, groups[k].id);
        groups[k].name = g->name != NULL ? g->name : "";
        groups[k++].iface = firc_ruleset_active_iface(rs);
    }
    firc_conns_tunnel_t tunnels[FIRC_TUN_MAX];
    for (size_t i = 0; i < c->n_asks; i++) {
        tunnels[i] = (firc_conns_tunnel_t){.id = c->asks[i].id, .device = c->asks[i].device,
                                           .flows = c->asks[i].flows,
                                           .n = firc_tunrun_updated(ctx->tunrun, c->asks[i].id) == c->asks[i].updated
                                                    ? c->asks[i].n
                                                    : 0};
    }
    firc_conns_in_t in = {.v = c->v, .n = c->n, .locals = c->locals, .n_locals = c->n_locals,
                          .groups = groups, .n_groups = k, .tunnels = tunnels, .n_tunnels = c->n_asks,
                          .pool = ctx->pool, .recall = firc_app_recall(ctx->app), .seen = firc_app_seen(ctx->app),
                          .device = ctx->policies != NULL ? firc_kn_policies_device : NULL,
                          .device_ud = ctx->policies, .node_at = node_at, .run = ctx->tunrun, .all = all,
                          .partial = c->partial, .cap = FIRC_CONNS_CAP, .took_ms = c->dump_ms, .at = c->at};
    cJSON *o = groups != NULL ? firc_conns_json(&in) : NULL;
    free(groups);
    char *text = o != NULL ? firc_json_dump(o) : NULL;
    cJSON_Delete(o);
    *status = 200;
    return text;
}

static void forget_bodies(conns_t *c) {
    free(c->body[0]);
    free(c->body[1]);
    c->body[0] = c->body[1] = NULL;
}

static void fresh_over(firc_loop_t *loop, void *ud) {
    (void)loop;
    conns_t *c = ud;
    c->fresh_timer = 0;
    forget_bodies(c);
}

static void drop_dump(conns_t *c) {
    free(c->v);
    free(c->locals);
    c->v = NULL;
    c->locals = NULL;
    c->n = c->n_locals = 0;
    for (size_t i = 0; i < c->n_asks; i++) { free(c->asks[i].flows); }
    c->n_asks = 0;
}

static void answer(firc_http_deferred_t *d, int status, const char *body) {
    char *copy = body != NULL ? strdup(body) : NULL;
    if (copy == NULL) {
        status = 500;
        copy = strdup("{\"error\":\"out of memory\"}");
    }
    firc_http_deferred_finish(d, status, "application/json; charset=utf-8", (uint8_t *)copy,
                              copy != NULL ? strlen(copy) : 0);
}

static void finish(firc_loop_t *loop, void *ud) {
    (void)loop;
    conns_t *c = ud;
    c->running = false;
    forget_bodies(c);
    c->body[0] = body_for(c, false, &c->status);
    c->body[1] = body_for(c, true, &c->status);
    drop_dump(c);
    while (c->waiters != NULL) {
        conns_waiter_t *w = c->waiters;
        c->waiters = w->next;
        answer(w->d, c->status, c->body[w->all]);
        free(w);
    }
    if (c->fresh_timer != 0) { firc_loop_del_timer(c->loop, c->fresh_timer); }
    c->fresh_timer = 0;
    int64_t fresh = c->dump_ms * 10 > FIRC_CONNS_FRESH_MS ? c->dump_ms * 10 : FIRC_CONNS_FRESH_MS;
    if (firc_loop_add_timer(c->loop, (uint64_t)fresh, 0, fresh_over, c, &c->fresh_timer) != FIRC_OK) {
        forget_bodies(c);
    }
}

static bool tunnel_wanted(const firc_app_t *app, const char *device) {
    for (size_t i = 0, n = firc_app_user_group_count(app); i < n; i++) {
        const firc_ruleset_t *rs = firc_app_user_group_at(app, i);
        if (rs != NULL && firc_ruleset_mark_field(rs) != 0 && firc_group_has_iface(firc_ruleset_group(rs), device)) {
            return true;
        }
    }
    return false;
}

static bool start(conns_t *c) {
    c->err = FIRC_OK;
    c->code = 0;
    c->partial = false;
    c->pending = 1;
    if (pthread_create(&c->thread, NULL, dump_thread, c) != 0) { return false; }
    c->joined = false;
    c->running = true;
    const firc_tunnels_t *ts = c->ctx->tunrun != NULL ? firc_tunrun_config(c->ctx->tunrun) : NULL;
    for (size_t i = 0; ts != NULL && i < ts->n && c->n_asks < FIRC_TUN_MAX; i++) {
        const firc_tunnel_t *t = &ts->t[i];
        if (!t->enable || !tunnel_wanted(c->ctx->app, t->device)) { continue; }
        conns_ask_t *a = &c->asks[c->n_asks];
        *a = (conns_ask_t){.c = c};
        snprintf(a->id, sizeof a->id, "%s", t->id);
        snprintf(a->device, sizeof a->device, "%s", t->device);
        a->updated = firc_tunrun_updated(c->ctx->tunrun, t->id);
        if (firc_tunrun_flows_ask(c->ctx->tunrun, t->id, FIRC_CONNS_TUNNEL_WAIT_MS, on_flows, a) == FIRC_OK) {
            c->n_asks++;
            c->pending++;
        }
    }
    return true;
}

static void waiter_left(void *ud) {
    conns_waiter_t *w = ud;
    for (conns_waiter_t **link = &w->c->waiters; *link != NULL; link = &(*link)->next) {
        if (*link == w) {
            *link = w->next;
            break;
        }
    }
    firc_http_deferred_drop(w->d);
    free(w);
}

static conns_t *conns_of(firc_system_ctx_t *ctx, firc_http_res_t *res) {
    if (ctx->conns == NULL) {
        conns_t *c = calloc(1, sizeof *c);
        if (c == NULL) { return NULL; }
        c->ctx = ctx;
        c->loop = firc_http_res_loop(res);
        c->joined = true;
        atomic_init(&c->stopping, false);
        ctx->conns = c;
    }
    return ctx->conns;
}

void firc_conns_handle(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    firc_system_ctx_t *ctx = ud;
    const char *scope = firc_http_req_query(req, "scope");
    bool all = scope != NULL && strcmp(scope, "all") == 0;
    if (scope != NULL && !all && strcmp(scope, "firc") != 0) {
        firc_http_res_write_error(res, 400, "scope: firc or all");
        return;
    }
    conns_t *c = conns_of(ctx, res);
    if (c == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    if (!c->running && c->fresh_timer != 0) {
        if (c->body[all] == NULL) {
            firc_http_res_write_error(res, 500, "out of memory");
            return;
        }
        firc_http_res_write(res, c->status, "application/json; charset=utf-8", (const uint8_t *)c->body[all],
                            strlen(c->body[all]));
        return;
    }
    conns_waiter_t *w = calloc(1, sizeof *w);
    if (w == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    if (!c->running && !start(c)) {
        free(w);
        firc_http_res_write_error(res, 500, "failed to start the connection read");
        return;
    }
    *w = (conns_waiter_t){.c = c, .all = all, .next = c->waiters};
    w->d = firc_http_res_defer(res, waiter_left, w);
    if (w->d == NULL) {
        free(w);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    c->waiters = w;
}

static char *error_text(const char *msg) {
    cJSON *o = firc_json_error(msg);
    char *text = o != NULL ? firc_json_dump(o) : NULL;
    cJSON_Delete(o);
    return text;
}

static char *rule_body(const char *rule, const char *type, const char *list) {
    cJSON *o = cJSON_CreateObject();
    if (o == NULL) { return NULL; }
    cJSON_AddStringToObject(o, "rule", rule != NULL ? rule : "");
    cJSON_AddStringToObject(o, "type", type != NULL ? type : "");
    if (list != NULL) { cJSON_AddStringToObject(o, "list", list); }
    char *text = firc_json_dump(o);
    cJSON_Delete(o);
    return text;
}

static void job_free(rule_job_t *j) {
    for (size_t i = 0; i < 2; i++) {
        if (j->d[i] != NULL) { firc_http_deferred_drop(j->d[i]); }
    }
    firc_conns_slow_free(j->v, j->n);
    free(j);
}

static void job_answer(rule_job_t *j, int status, const char *body) {
    for (size_t i = 0; i < 2; i++) {
        if (j->d[i] != NULL) { answer(j->d[i], status, body); }
        j->d[i] = NULL;
    }
}

static void *job_thread(void *arg);

static void job_next(conns_t *c) {
    rule_job_t *j = c->next;
    c->next = NULL;
    if (j == NULL) { return; }
    if ((j->d[0] == NULL && j->d[1] == NULL) || pthread_create(&j->thread, NULL, job_thread, j) != 0) {
        job_answer(j, 500, "{\"error\":\"failed to start the rule lookup\"}");
        job_free(j);
        return;
    }
    c->job = j;
}

static void job_done(firc_loop_t *loop, void *ud) {
    (void)loop;
    rule_job_t *j = ud;
    conns_t *c = j->c;
    pthread_join(j->thread, NULL);
    c->job = NULL;
    char *body = j->hit < j->n ? rule_body(j->v[j->hit].text, firc_rule_type_name(j->v[j->hit].type),
                                           j->ids[j->v[j->hit].list])
                               : error_text("no rule matches");
    job_answer(j, j->hit < j->n ? 200 : 404, body);
    free(body);
    job_free(j);
    job_next(c);
}

static void *job_thread(void *arg) {
    rule_job_t *j = arg;
    j->hit = firc_conns_slow_match(j->v, j->n, j->name, &j->c->stopping);
    (void)post_back(j->c, job_done, j);
    return NULL;
}

static void job_left(void *ud) {
    firc_http_deferred_t **slot = ud;
    firc_http_deferred_drop(*slot);
    *slot = NULL;
}

static firc_http_deferred_t **free_slot(rule_job_t *j, firc_id_t group, const char *name) {
    if (j == NULL || !firc_id_equal(j->group, group) || strcmp(j->name, name) != 0) { return NULL; }
    return j->d[0] == NULL ? &j->d[0] : j->d[1] == NULL ? &j->d[1] : NULL;
}

void firc_conns_rule_handle(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    firc_system_ctx_t *ctx = ud;
    const char *gid = firc_http_req_query(req, "group"), *name = firc_http_req_query(req, "name");
    firc_id_t id;
    if (gid == NULL || firc_id_parse(gid, &id) != FIRC_OK) {
        firc_http_res_write_error(res, 400, "group: a group id of 8 hex digits");
        return;
    }
    size_t len = name != NULL ? strlen(name) : 0;
    if (len == 0 || len > NAME_MAX_LEN) {
        firc_http_res_write_error(res, 400, "name: 1 to 253 bytes");
        return;
    }
    const firc_ruleset_t *rs = firc_app_find_group_by_id(ctx->app, id);
    if (rs == NULL) {
        firc_http_res_write_error(res, 404, "no such group");
        return;
    }
    conns_t *c = conns_of(ctx, res);
    if (c == NULL) {
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    const firc_group_t *g = firc_ruleset_group(rs);
    char folded[NAME_MAX_LEN + 1];
    memcpy(folded, name, len + 1);
    firc_rule_fold_name(folded);
    firc_conns_rule_t r;
    if (firc_conns_rule_fast(g, folded, &r)) {
        char list[FIRC_ID_STR_LEN];
        if (r.list != NULL) { firc_id_format(r.list->id, list); }
        char *body = rule_body(r.rule, r.type, r.list != NULL ? list : NULL);
        if (body == NULL) {
            firc_http_res_write_error(res, 500, "out of memory");
            return;
        }
        firc_http_res_take(res, 200, "application/json; charset=utf-8", (uint8_t *)body, strlen(body));
        return;
    }
    firc_http_deferred_t **slot = free_slot(c->job, id, folded);
    if (slot == NULL) { slot = free_slot(c->next, id, folded); }
    if (slot != NULL) {
        *slot = firc_http_res_defer(res, job_left, slot);
        if (*slot == NULL) { firc_http_res_write_error(res, 500, "out of memory"); }
        return;
    }
    if (c->job != NULL && c->next != NULL) {
        firc_http_res_write_error(res, 429, "a rule lookup is running and another waits");
        return;
    }
    rule_job_t *j = calloc(1, sizeof *j);
    if (j == NULL || firc_conns_slow_rules(g, &j->v, &j->n) != FIRC_OK) {
        free(j);
        firc_http_res_write_error(res, 500, "out of memory");
        return;
    }
    if (j->n == 0) {
        job_free(j);
        firc_http_res_write_error(res, 404, "no rule matches");
        return;
    }
    j->c = c;
    j->group = id;
    memcpy(j->name, folded, sizeof folded);
    for (size_t k = 0; k < g->n_lists && k < FIRC_GROUP_LISTS_MAX; k++) { firc_id_format(g->lists[k]->id, j->ids[k]); }
    if (c->job == NULL && pthread_create(&j->thread, NULL, job_thread, j) != 0) {
        job_free(j);
        firc_http_res_write_error(res, 500, "failed to start the rule lookup");
        return;
    }
    if (c->job == NULL) {
        c->job = j;
    } else {
        c->next = j;
    }
    j->d[0] = firc_http_res_defer(res, job_left, &j->d[0]);
    if (j->d[0] == NULL) { firc_http_res_write_error(res, 500, "out of memory"); }
}

void firc_conns_close(firc_system_ctx_t *ctx) {
    conns_t *c = ctx->conns;
    if (c == NULL) { return; }
    ctx->conns = NULL;
    atomic_store(&c->stopping, true);
    if (!c->joined) { pthread_join(c->thread, NULL); }
    if (c->job != NULL) {
        pthread_join(c->job->thread, NULL);
        job_free(c->job);
    }
    if (c->next != NULL) { job_free(c->next); }
    while (c->waiters != NULL) {
        conns_waiter_t *w = c->waiters;
        c->waiters = w->next;
        firc_http_deferred_drop(w->d);
        free(w);
    }
    if (c->fresh_timer != 0) { firc_loop_del_timer(c->loop, c->fresh_timer); }
    forget_bodies(c);
    drop_dump(c);
    free(c);
}
