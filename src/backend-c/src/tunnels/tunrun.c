#include "firc/tunrun.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "firc/events.h"
#include "firc/logrep.h"
#include "firc/mark.h"
#include "firc/settings.h"
#include "firc/stamp.h"
#include "firc/tunstamp.h"
#include "firc/tunnet.h"
#include "firc/tunnodes.h"
#include "firc/tunvless_name.h"
#include "firc/tunwatch.h"
#include "firc/utf8.h"
#include "vlink.h"

#define WATCH_MS 15000
#define GUARD_MS 1000
#define TRAFFIC_MS 10000
#define VIA_HOLD_CAP_MS 600000
#define VIA_FLOWS_MS 5000
#define GUARD_BOUND_MS 5000
#define GUARD_OTHER_MS 5000
#define GUARD_CLEAN_MS 5000
#define FLAP_WINDOW_MS 600000
#define FLAP_MAX 3
#define GUARD_OIFS 32
#define OPKG_N (FIRC_OPKGTUN_MAX + 1)
#define TRIP_TEXT "router policies: the router made %s its main default; its default route is removed"
#define LATCH_TEXT "the router keeps making %s its main default; router policies are off for it until the next edit"
#define WITHDRAWN_TEXT "router policies: no node works, the default route through %s is withdrawn"
#define RETURNED_TEXT "router policies: a node works again, the default route through %s is back"
#define BOUND_TEXT "router policies: the default route could not be removed; the tunnel is stopped"

typedef struct {
    bool named;
    bool removing;
    bool gone;
    firc_opkgtun_want_t w;
    uint32_t recheck;
    uint32_t turn;
    bool have_seen;
    firc_opkgtun_seen_t seen;
    bool waiting;
    char wait_id[16];
    uint32_t wait_gen;
    bool route_ok;
    bool proved;
    bool no_nodes;
    int64_t empty_since;
    bool withdrawn;
    bool live;
    int64_t live_since;
    uint32_t checked;
    bool clean;
    int64_t clean_since;
    bool tripped;
    int64_t trip_at;
    uint32_t trip_reads;
    bool cut;
    bool other;
    int64_t other_since;
    int64_t flaps[FLAP_MAX];
    size_t n_flaps;
    bool latched;
} orec_t;

typedef struct {
    char id[22];
    char device[16];
    bool dfb;
    bool via;
    bool iface_up;
    bool warned;
    uint64_t forget;
    bool holding;
    bool had6;
    int64_t hold_from;
    firc_tunnet_uplink_t u;
} drain_t;

typedef struct forgot_box {
    pthread_mutex_t mu;
    firc_tunrun_t *t;
    firc_loop_t *loop;
    firc_tunrun_forgot_t *done;
    bool posted;
    size_t refs;
} forgot_box_t;

struct firc_tunrun_forgot {
    firc_tunrun_forgot_t *next;
    forgot_box_t *box;
    uint64_t token;
};

typedef struct {
    char target[22];
    firc_tunnet_uplink_t r;
    bool up;
    char why[96];
    bool iface_up;
    char iface_why[96];
    bool warned;
    bool had6;
} via_t;

typedef struct {
    firc_tun_src_t *src;
    size_t *row_of;
    size_t n;
    bool have;
    firc_tun_nodes_t rows;
} sent_t;

typedef struct {
    char key[FIRC_TUN_KEY_MAX + 1];
    int64_t since;
} down_t;

typedef struct {
    down_t *v;
    size_t n;
} keys_t;

typedef struct {
    char key[FIRC_TUN_KEY_MAX + 1];
    bool checked;
    bool measured;
    firc_tun_check_t c;
    firc_tun_speed_t s;
} chk_t;

typedef struct {
    chk_t *v;
    size_t n;
} checks_t;

typedef enum { IB_OK, IB_GONE, IB_NOT_LAN, IB_NO_ADDR } ib_verdict_t;

typedef struct {
    char state[16];
    char why[96];
    uint64_t rx, tx;
    ib_verdict_t verdict;
    bool lined;
} ib_t;

typedef struct {
    firc_tun_status_t syn;
    int64_t syn_since;
    keys_t downs;
    keys_t acts;
    keys_t v6s;
    checks_t checks;
    char hand_key[FIRC_TUN_KEY_MAX + 1];
    bool hand_wait;
    bool hand_done;
    firc_tun_check_t hand_c;
    firc_tun_bw_state_t bw;
    firc_tunwatch_t watch;
    firc_logrep_t no_node;
    ib_t ib[FIRC_TUN_MAX_INBOUNDS];
    char *sent_in;
    int8_t dfb_sent;
    bool dfb_up;
    bool dfb_iface_up;
    bool dfb_warned;
    bool dfb_reset;
    char dfb_clash[IF_NAMESIZE];
} ext_t;

typedef struct {
    char device[16];
    char *url[FIRC_TUN_SVC_MAX];
    int8_t st[FIRC_TUN_SVC_MAX];
    size_t n;
    bool over;
} svc_t;

typedef struct {
    uint8_t dev;
    bool quic;
    char id[FIRC_DSY_STRATEGY_MAX + 1];
} pinlost_t;

struct firc_tunrun {
    firc_loop_t *loop;
    firc_rtnl_t *r;
    uint32_t start;
    firc_tunsup_t *sup;
    firc_tunnels_t cur;
    firc_tunnet_uplink_t *up;
    firc_tunnet_uplink_t *dfb;
    bool *ok;
    sent_t *sent;
    bool *waiting;
    ext_t *ext;
    drain_t *drains;
    size_t n_drains, cap_drains;
    via_t *via;
    size_t n_via;
    char (*list_targets)[22];
    size_t n_list_targets;
    bool applied;
    firc_tunrun_via_busy_fn via_busy;
    void *via_busy_ud;
    firc_tunrun_fetch_routes_fn routes_fn;
    firc_tunrun_via_fn via_fn;
    void *via_ud;
    bool has_forget;
    firc_tunrun_via_forget_t forget;
    forgot_box_t *box;
    uint64_t forget_seq;
    int via_hold_cap_ms;
    firc_tunrun_flows_fn flows;
    void *flows_ud;
    bool flows_asked;
    firc_tunrun_local_fn local_fn;
    void *local_ud;
    bool local4, local6;
    int64_t flows_at;
    int flows_state;
    bool via_starved;
    bool via_stale;
    bool via_oom_said;
    bool list_owed;
    bool list_oom_said;
    firc_tunrun_list_again_fn list_again;
    void *list_again_ud;
    bool via_released;
    void *routes_ud;
    bool routes_said;
    firc_tunsubs_t *subs;
    const char *path;
    size_t list_max;
    bool stopped;
    bool stopping;
    bool pushing;
    char **link;
    bool *wan;
    size_t n_link;
    firc_tunrun_wan_fn wan_of;
    void *wan_ud;
    bool has_k;
    firc_tunrun_ktcp_t k;
    uint16_t ports[FIRC_KTCP_DEVICES];
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP];
    bool desync[FIRC_KTCP_DEVICES];
    bool v6[FIRC_KTCP_DEVICES];
    uint8_t drifts[FIRC_KTCP_DEVICES];
    uint8_t pin_drifts[FIRC_KTCP_DEVICES];
    bool pin_owed[FIRC_KTCP_DEVICES];
    pinlost_t *lost;
    size_t n_lost;
    uint64_t kb_rx[FIRC_KTCP_DEVICES], kb_tx[FIRC_KTCP_DEVICES];
    bool ktcp_unusable;
    int watch_timer;
    int guard_timer;
    int64_t (*now)(void);
    firc_tuntraffic_t *traffic;
    const bool *traffic_on_disk;
    const char *sysfs_net;
    int64_t sampled_at;
    bool has_router;
    firc_tunrun_router_t router;
    orec_t orec[OPKG_N];
    svc_t *svc;
    size_t n_svc;
    firc_tunrun_svc_fn svc_cb;
    void *svc_cb_ud;
    firc_tunrun_svc_src_fn svc_src;
    void *svc_src_ud;
};

bool firc_tun_journal_line(const firc_tev_t *ev, char *buf, size_t cap, firc_log_level_t *level)
{
    switch (ev->kind) {
    case FIRC_TEV_ACTIVE: {
        if (ev->n_active == 0) {
            return false;
        }
        *level = FIRC_LOG_INFO;
        int off = snprintf(buf, cap, "active ");
        for (size_t i = 0; i < ev->n_active && off >= 0 && (size_t)off < cap; i++) {
            off += snprintf(buf + off, cap - (size_t)off, "%s%s", i > 0 ? ", " : "", ev->active[i]);
        }
        return true;
    }
    case FIRC_TEV_NODE_DOWN:
        *level = FIRC_LOG_WARN;
        if (ev->why[0] != 0) {
            snprintf(buf, cap, "%s does not answer (%s)", ev->node, ev->why);
        } else {
            snprintf(buf, cap, "%s does not answer", ev->node);
        }
        return true;
    case FIRC_TEV_NODE_UP:
        *level = FIRC_LOG_INFO;
        snprintf(buf, cap, "%s answers again", ev->node);
        return true;
    case FIRC_TEV_NO_NODE:
        *level = FIRC_LOG_WARN;
        if (ev->retry_s > 0) {
            snprintf(buf, cap, "no node answers, retry in %d s", ev->retry_s);
        } else {
            snprintf(buf, cap, "no node answers");
        }
        return true;
    case FIRC_TEV_READY:
    case FIRC_TEV_BAD:
    default:
        return false;
    }
}

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}


static bool needs_uplink(const firc_tunnel_t *tun)
{
    return tun->enable && tun->uplink != FIRC_UPLINK_AUTO;
}

static bool needs_dfb(const firc_tunnel_t *tun)
{
    return tun->enable && tun->desync && tun->desync_fallback[0] != 0;
}

static void show_uplink(firc_tunrun_t *t, size_t i)
{
    firc_tunsup_set_uplink_ok(t->sup, t->cur.t[i].id, !needs_uplink(&t->cur.t[i]) || t->up[i].routed);
}

static void refresh(firc_tunrun_t *t, size_t i)
{
    firc_err_t err = firc_tunnet_uplink_refresh(t->r, &t->cur.t[i], &t->cur, &t->up[i]);
    if (err != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, t->cur.t[i].device, "uplink route not rewritten: %s", firc_err_str(err));
    }
    show_uplink(t, i);
}

static ssize_t find(const firc_tunnels_t *all, const char *id);

static const down_t *key_find(const keys_t *k, const char *key)
{
    for (size_t i = 0; i < k->n; i++) {
        if (strcmp(k->v[i].key, key) == 0) {
            return &k->v[i];
        }
    }
    return NULL;
}

static void key_add(keys_t *k, const char *key)
{
    if (key_find(k, key) != NULL || k->n >= FIRC_TUN_MAX_NODES) {
        return;
    }
    down_t *g = realloc(k->v, (k->n + 1) * sizeof *g);
    if (g == NULL) {
        return;
    }
    k->v = g;
    snprintf(g[k->n].key, sizeof g[k->n].key, "%s", key);
    g[k->n].since = mono_ms();
    k->n++;
}

static void key_del_at(keys_t *k, size_t i)
{
    memmove(&k->v[i], &k->v[i + 1], (k->n - i - 1) * sizeof *k->v);
    k->n--;
}

static void key_del(keys_t *k, const char *key)
{
    for (size_t i = 0; i < k->n; i++) {
        if (strcmp(k->v[i].key, key) == 0) {
            key_del_at(k, i);
            return;
        }
    }
}

static void key_add_to(void *k, const char *key)
{
    key_add(k, key);
}

static void key_del_from(void *k, const char *key)
{
    key_del(k, key);
}

static chk_t *check_find(const checks_t *k, const char *key)
{
    for (size_t i = 0; i < k->n; i++) {
        if (strcmp(k->v[i].key, key) == 0) {
            return &k->v[i];
        }
    }
    return NULL;
}

static chk_t *check_add(checks_t *k, const char *key)
{
    chk_t *e = check_find(k, key);
    if (e != NULL || k->n >= FIRC_TUN_MAX_NODES) {
        return e;
    }
    chk_t *g = realloc(k->v, (k->n + 1) * sizeof *g);
    if (g == NULL) {
        return NULL;
    }
    k->v = g;
    e = &g[k->n++];
    memset(e, 0, sizeof *e);
    snprintf(e->key, sizeof e->key, "%s", key);
    return e;
}

static void copy_why(char *out, size_t cap, const char *why)
{
    int n = firc_utf8_clamp(why, (int)cap - 1);
    memcpy(out, why, (size_t)n);
    out[n] = 0;
}

static firc_err_t hand_send(firc_tunrun_t *t, size_t i);

static void check_put(chk_t *e, const firc_tev_t *ev, int64_t at)
{
    e->checked = true;
    e->c.ok = ev->check_ok;
    e->c.hs_ms = ev->hs_ms;
    e->c.ttfb_ms = ev->ttfb_ms;
    e->c.at_ms = at;
    copy_why(e->c.why, sizeof e->c.why, ev->why);
    snprintf(e->c.code, sizeof e->c.code, "%s", e->c.ok ? "" : ev->code);
    snprintf(e->c.arg, sizeof e->c.arg, "%s", e->c.ok ? "" : ev->arg);
}

static void each_key(const sent_t *x, int pos, const char *name, void (*fn)(void *, const char *), void *ud)
{
    if (pos >= 0 && (size_t)pos < x->n && x->row_of != NULL) {
        const firc_tun_node_t *row = &x->rows.v[x->row_of[pos]];
        if (strncmp(row->name, name, strlen(name)) == 0) {
            fn(ud, row->key);
            return;
        }
    }
    for (size_t r = 0; r < x->rows.n; r++) {
        if (strcmp(x->rows.v[r].name, name) == 0) {
            fn(ud, x->rows.v[r].key);
        }
    }
}

static const char *check_row(const sent_t *x, int pos, const char *name)
{
    size_t n = strlen(name);
    if (pos >= 0 && (size_t)pos < x->n && x->row_of != NULL) {
        const firc_tun_node_t *row = &x->rows.v[x->row_of[pos]];
        if (strcmp(row->name, name) == 0 ||
            (n >= VLESS_CTL_NAME_MAX - 3 && strncmp(row->name, name, n) == 0)) {
            return row->key;
        }
    }
    const char *one = NULL;
    for (size_t p = 0; p < x->n && x->row_of != NULL; p++) {
        const firc_tun_node_t *row = &x->rows.v[x->row_of[p]];
        if (strcmp(row->name, name) == 0) {
            if (one != NULL) {
                return NULL;
            }
            one = row->key;
        }
    }
    return one;
}

static const char *sent_link(const sent_t *x, const char *key)
{
    for (size_t p = 0; p < x->n && x->row_of != NULL; p++) {
        if (strcmp(x->rows.v[x->row_of[p]].key, key) == 0) {
            return x->src[p].link;
        }
    }
    return NULL;
}

static bool sent_key(const sent_t *x, const char *key)
{
    return sent_link(x, key) != NULL;
}

static void forget_moved_checks(checks_t *k, const sent_t *was, const sent_t *now)
{
    for (size_t i = 0; i < k->n;) {
        const char *a = sent_link(was, k->v[i].key);
        const char *b = sent_link(now, k->v[i].key);
        if (a != NULL && b != NULL && strcmp(a, b) == 0) {
            i++;
        } else {
            memmove(&k->v[i], &k->v[i + 1], (k->n - i - 1) * sizeof *k->v);
            k->n--;
        }
    }
}

static void prune(keys_t *k, const sent_t *x)
{
    for (size_t i = 0; i < k->n;) {
        if (sent_key(x, k->v[i].key)) {
            i++;
        } else {
            key_del_at(k, i);
        }
    }
}

static void track_nodes(firc_tunrun_t *t, const firc_tun_state_t *st, const firc_tev_t *ev)
{
    ssize_t i = find(&t->cur, st->id);
    if (i < 0 || t->ext == NULL) {
        return;
    }
    ext_t *x = &t->ext[i];
    const sent_t *sent = &t->sent[i];
    if (ev == NULL) {
        x->acts.n = 0;
        x->v6s.n = 0;
        if (st->status == FIRC_TUN_ST_STARTING || st->status == FIRC_TUN_ST_OFF) {
            x->downs.n = 0;
        }
        if (st->status == FIRC_TUN_ST_OFF) {
            x->checks.n = 0;
        }
        for (size_t k = 0; st->status == FIRC_TUN_ST_STARTING && k < x->checks.n; k++) {
            x->checks.v[k].measured = false;
        }
        if (st->status != FIRC_TUN_ST_UP && st->status != FIRC_TUN_ST_NO_NODE) {
            memset(&x->bw, 0, sizeof x->bw);
        }
        return;
    }
    switch (ev->kind) {
    case FIRC_TEV_NODE_DOWN:
        each_key(sent, ev->pos, ev->node, key_add_to, &x->downs);
        break;
    case FIRC_TEV_NODE_UP:
        each_key(sent, ev->pos, ev->node, key_del_from, &x->downs);
        break;
    case FIRC_TEV_CHECK:
    case FIRC_TEV_BW_NODE: {
        const char *key = check_row(sent, ev->pos, ev->node);
        chk_t *e = key != NULL ? check_add(&x->checks, key) : NULL;
        if (e != NULL && ev->kind == FIRC_TEV_CHECK) {
            check_put(e, ev, mono_ms());
            if (ev->check_hand && strcmp(x->hand_key, key) == 0) {
                x->hand_done = true;
                x->hand_c = e->c;
            }
        } else if (e != NULL) {
            e->measured = true;
            e->s.mbps = ev->bw_mbps;
            e->s.admitted = ev->bw_admitted;
            e->s.at_ms = mono_ms() - (int64_t)ev->bw_age_s * 1000;
            copy_why(e->s.why, sizeof e->s.why, ev->why);
            snprintf(e->s.code, sizeof e->s.code, "%s", ev->code);
            snprintf(e->s.arg, sizeof e->s.arg, "%s", ev->arg);
        }
        break;
    }
    case FIRC_TEV_BW:
        x->bw = (firc_tun_bw_state_t){
            .have = true, .running = ev->bw_running, .spent = ev->bw_spent, .day = (int64_t)time(NULL) / 86400};
        snprintf(x->bw.mode, sizeof x->bw.mode, "%s", ev->bw_mode);
        break;
    case FIRC_TEV_ACTIVE:
        x->acts.n = 0;
        x->v6s.n = 0;
        for (size_t k = 0; k < ev->n_active && k < 8; k++) {
            each_key(sent, ev->active_pos[k], ev->active[k], key_add_to, &x->acts);
            if (ev->active_v6[k]) {
                each_key(sent, ev->active_pos[k], ev->active[k], key_add_to, &x->v6s);
            }
        }
        break;
    case FIRC_TEV_NO_NODE:
        x->acts.n = 0;
        x->v6s.n = 0;
        break;
    default:
        break;
    }
}

static void publish(const firc_tunrun_t *t)
{
    if (t->has_k && t->k.tunnels != NULL) {
        t->k.tunnels(t->ports, (const char(*)[FIRC_KTCP_NAME_CAP])t->names, t->desync, t->v6, t->k.ud);
    }
}

static void set_port(firc_tunrun_t *t, int dev, uint16_t port, bool v6)
{
    if (t->ports[dev] != port || t->v6[dev] != v6) {
        t->ports[dev] = port;
        t->v6[dev] = v6;
        publish(t);
    }
}

static int send_cmds(firc_tunrun_t *t, const firc_tunnel_t *tun, firc_tun_cmd_t kind, const firc_ktcp_cmds_t *c)
{
    if (c->n_cmds == 0) {
        return 0;
    }
    firc_err_t err = firc_tunsup_command(t->sup, tun->id, kind, c->text, c->len, c->counts, c->n_cmds);
    if (err != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, tun->device, "command not sent: %s", firc_err_str(err));
        return 0;
    }
    return (int)c->n_cmds;
}

static void send_mapall(firc_tunrun_t *t, const firc_tunnel_t *tun, int dev, const firc_ktcp_image_t *im)
{
    static const firc_ktcp_image_t none = {0};
    firc_ktcp_cmds_t c = {0};
    if (firc_ktcp_map_cmds(im != NULL ? im : &none, (uint8_t)dev, true, t->v6[dev], &c) == FIRC_OK) {
        send_cmds(t, tun, FIRC_TUN_CMD_MAP, &c);
    } else {
        firc_log_from(FIRC_LOG_WARN, tun->device, "out of memory, the address map is not sent");
    }
    firc_ktcp_cmds_free(&c);
}

static const firc_ktcp_image_t *image_now(const firc_tunrun_t *t)
{
    return t->has_k && t->k.image != NULL ? t->k.image(t->k.ud) : NULL;
}

static void ready_port(firc_tunrun_t *t, const firc_tunnel_t *tun, int dev, uint16_t got, uint16_t got6)
{
    uint16_t want = firc_tunnel_tcp_port(tun);
    t->drifts[dev] = 0;
    if (want != 0 && got == 0) {
        firc_log_from(FIRC_LOG_WARN, tun->device, "port %u is taken, TCP stays on the TUN", (unsigned)want);
    } else if (want != 0 && got != want) {
        firc_log_from(FIRC_LOG_WARN, tun->device, "tunvless reported port %u, not %u; TCP stays on the TUN",
                      (unsigned)got, (unsigned)want);
    }
    set_port(t, dev, got == want ? want : 0, got != 0 && got == want && got6 == want);
    if (t->ports[dev] != 0) {
        send_mapall(t, tun, dev, image_now(t));
    }
}

static void map_drift(firc_tunrun_t *t, const firc_tunnel_t *tun, int dev, const firc_tev_t *ev)
{
    if (t->drifts[dev] >= 2) {
        return;
    }
    if (++t->drifts[dev] == 1) {
        send_mapall(t, tun, dev, image_now(t));
        return;
    }
    firc_log_from(FIRC_LOG_WARN, tun->device, "tunvless took %d of %d map lines, its map is no longer resent",
                  ev->count, ev->expect);
}

static void send_pinall(firc_tunrun_t *t, const firc_tunnel_t *tun, int dev)
{
    static const firc_pin_table_t none = {0};
    const firc_pin_table_t *pt = t->has_k && t->k.pins != NULL ? t->k.pins((uint8_t)dev, t->k.ud) : NULL;
    firc_ktcp_cmds_t c = {0};
    if (firc_pins_all(pt != NULL ? pt : &none, &c) == FIRC_OK) {
        t->pin_owed[dev] = send_cmds(t, tun, FIRC_TUN_CMD_PINS, &c) == 0;
    } else {
        t->pin_owed[dev] = true;
        firc_log_from(FIRC_LOG_WARN, tun->device, "out of memory, the pin table is not sent");
    }
    firc_ktcp_cmds_free(&c);
}

static void pins_drift(firc_tunrun_t *t, const firc_tunnel_t *tun, int dev, const firc_tev_t *ev)
{
    if (t->pin_drifts[dev] >= 2) {
        return;
    }
    if (++t->pin_drifts[dev] == 1) {
        send_pinall(t, tun, dev);
        return;
    }
    firc_log_from(FIRC_LOG_WARN, tun->device, "tunvless took %d of %d pin lines, its pin table is no longer resent",
                  ev->count, ev->expect);
}

static void lost_clear(firc_tunrun_t *t, int dev)
{
    size_t k = 0;
    for (size_t i = 0; i < t->n_lost; i++) {
        if (t->lost[i].dev != dev) {
            t->lost[k++] = t->lost[i];
        }
    }
    t->n_lost = k;
}

static bool lost_has(const firc_tunrun_t *t, int dev, const char *id, bool quic)
{
    for (size_t i = 0; i < t->n_lost; i++) {
        if (t->lost[i].dev == dev && t->lost[i].quic == quic && strcmp(t->lost[i].id, id) == 0) {
            return true;
        }
    }
    return false;
}

static void lost_add(firc_tunrun_t *t, int dev, const char *id, bool quic)
{
    if (dev < 0 || dev >= FIRC_KTCP_DEVICES || lost_has(t, dev, id, quic)) {
        return;
    }
    pinlost_t *v = realloc(t->lost, (t->n_lost + 1) * sizeof *v);
    if (v == NULL) {
        return;
    }
    t->lost = v;
    pinlost_t *e = &v[t->n_lost++];
    e->dev = (uint8_t)dev;
    e->quic = quic;
    snprintf(e->id, sizeof e->id, "%s", id);
}

static void answer_miss(firc_tunrun_t *t, const firc_tunnel_t *tun, int dev, const firc_ip_t *fake)
{
    firc_ip_t real = {{0}, 0};
    bool known = t->has_k && t->k.real_of != NULL && t->k.real_of((uint8_t)dev, fake, &real, t->k.ud);
    firc_ktcp_cmds_t c = {0};
    if (firc_ktcp_line(&c, fake, known ? &real : NULL) == FIRC_OK) {
        send_cmds(t, tun, FIRC_TUN_CMD_MAP, &c);
    }
    firc_ktcp_cmds_free(&c);
}

static int configured_index(const firc_tunrun_t *t, const char *device)
{
    const firc_tunnel_t *tun = firc_tunnels_by_device(&t->cur, device);
    return tun != NULL ? firc_tunnel_index(tun) : -1;
}

static void sample_traffic(firc_tunrun_t *t)
{
    t->sampled_at = t->now();
    time_t wall = time(NULL);
    for (size_t i = 0; t->traffic != NULL && i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        uint64_t rx = 0, tx = 0;
        firc_err_t err = firc_tun_counters(t->sysfs_net, tun->device, &rx, &tx);
        if (err == FIRC_OK || err == FIRC_ERR_NOENT) {
            firc_tuntraffic_device(t->traffic, tun->id, tun->device, rx, tx, wall);
        }
    }
    if (t->traffic != NULL) {
        firc_tuntraffic_place(t->traffic, *t->traffic_on_disk);
    }
    firc_tuntraffic_save(t->traffic, t->sampled_at);
}

static firc_err_t restart_child(firc_tunrun_t *t, const char *id)
{
    sample_traffic(t);
    return firc_tunsup_restart(t->sup, id);
}

static void add_bytes(firc_tunrun_t *t, int n, uint32_t rx, uint32_t tx)
{
    if (n < 0 || n >= FIRC_KTCP_DEVICES) {
        return;
    }
    t->kb_rx[n] += rx;
    t->kb_tx[n] += tx;
}

static void ktcp_event(firc_tunrun_t *t, const firc_tun_state_t *st, const firc_tev_t *ev)
{
    ssize_t i = find(&t->cur, st->id);
    if (ev == NULL) {
        if (i >= 0 && !firc_tunsup_ready(t->sup, st->id)) {
            lost_clear(t, firc_tunnel_index(&t->cur.t[i]));
        }
        return;
    }
    if (ev->kind == FIRC_TEV_BYTES) {
        if (i >= 0) {
            add_bytes(t, firc_tunnel_index(&t->cur.t[i]), ev->rx, ev->tx);
            firc_tuntraffic_add(t->traffic, st->id, ev->rx, ev->tx, time(NULL));
        }
        return;
    }
    int dev = i < 0 ? -1 : firc_tunnel_ktcp_dev(&t->cur.t[i]);
    if (dev < 0 || !firc_tunsup_ready(t->sup, st->id)) {
        return;
    }
    const firc_tunnel_t *tun = &t->cur.t[i];
    switch (ev->kind) {
    case FIRC_TEV_READY:
        if (t->k.ready != NULL) {
            t->k.ready((uint8_t)dev, t->k.ud);
        }
        if (tun->desync) {
            t->pin_drifts[dev] = 0;
            lost_clear(t, dev);
            send_pinall(t, tun, dev);
        }
        ready_port(t, tun, dev, ev->tcp_port, ev->tcp_port6);
        break;
    case FIRC_TEV_PINS:
        if (ev->drift && tun->desync) {
            pins_drift(t, tun, dev, ev);
        }
        break;
    case FIRC_TEV_PINLOST:
        if (tun->desync) {
            firc_log_from(FIRC_LOG_WARN, tun->device, "strategy %s is not loaded, rules pinned to it fail closed",
                          ev->pin_id);
            lost_add(t, dev, ev->pin_id, ev->pin_quic);
        }
        break;
    case FIRC_TEV_MAP:
        if (ev->drift && t->ports[dev] != 0) {
            map_drift(t, tun, dev, ev);
        }
        break;
    case FIRC_TEV_MISS:
        if (t->ports[dev] != 0) {
            answer_miss(t, tun, dev, &ev->fake);
        }
        break;
    case FIRC_TEV_CLOSE:
        firc_log_from(FIRC_LOG_DEBUG, tun->device, "tunvless closed %d connections", ev->count);
        if (t->k.closed != NULL) {
            t->k.closed((uint8_t)dev, t->k.ud);
        }
        break;
    default:
        break;
    }
}

static void watch(firc_tunrun_t *t)
{
    if (t->stopped || t->ext == NULL) {
        return;
    }
    firc_tun_state_t st[FIRC_TUN_MAX];
    size_t n = firc_tunrun_states(t, st, FIRC_TUN_MAX);
    for (size_t i = 0; i < n && i < FIRC_TUN_MAX; i++) {
        firc_tunwatch_see(&t->ext[i].watch, st[i].device, st[i].status, t->now());
    }
}

static void on_watch(firc_loop_t *loop, void *ud)
{
    (void)loop;
    watch(ud);
}

static void set_ib(ib_t *s, const char *state, const char *why)
{
    snprintf(s->state, sizeof s->state, "%.15s", state);
    snprintf(s->why, sizeof s->why, "%.95s", why);
}

static void judge(const firc_tunnel_t *tun, const firc_tun_inbound_t *b, ib_t *s, ib_verdict_t v)
{
    if (v == s->verdict) {
        return;
    }
    unsigned port = b->port;
    switch (v) {
    case IB_GONE:
        firc_log_from(FIRC_LOG_WARN, tun->device, "inbound :%u: node %s is gone", port, b->node);
        break;
    case IB_NOT_LAN:
        firc_log_from(FIRC_LOG_WARN, tun->device, "inbound :%u: %s is not a LAN interface of app.link", port, b->listen);
        break;
    case IB_NO_ADDR:
        firc_log_from(FIRC_LOG_WARN, tun->device, "inbound :%u: %s has no IPv4 address", port, b->listen);
        break;
    case IB_OK:
        if (s->verdict == IB_GONE) {
            firc_log_from(FIRC_LOG_INFO, tun->device, "inbound :%u: node %s is back", port, b->node);
        }
        break;
    }
    s->verdict = v;
}

static bool lan_ok(firc_tunrun_t *t, const char *name)
{
    if (t->wan_of != NULL) {
        firc_tunrun_wan_fn f = t->wan_of;
        t->wan_of = NULL;
        (void)f((const char *const *)t->link, t->n_link, t->wan, t->wan_ud);
    }
    for (size_t i = 0; i < t->n_link; i++) {
        if (strcmp(t->link[i], name) == 0) {
            return !t->wan[i];
        }
    }
    return false;
}

bool firc_tunrun_lan_ok(firc_tunrun_t *t, const char *name)
{
    return lan_ok(t, name);
}

static void put_field(FILE *fp, const char *s)
{
    if (s[0] == 0) {
        fputc('-', fp);
        return;
    }
    if (strcmp(s, "-") == 0) {
        fputs("%2D", fp);
        return;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != 0; p++) {
        if (*p <= 0x20 || *p == '%' || *p == 0x7f) {
            fprintf(fp, "%%%02X", *p);
        } else {
            fputc(*p, fp);
        }
    }
}

static bool put_line(firc_tunrun_t *t, size_t i, size_t k, const char *link, FILE *fp)
{
    const firc_tunnel_t *tun = &t->cur.t[i];
    const firc_tun_inbound_t *b = &tun->inb[k];
    ib_t *s = &t->ext[i].ib[k];
    char addr[INET_ADDRSTRLEN];
    if (!lan_ok(t, b->listen)) {
        judge(tun, b, s, IB_NOT_LAN);
        set_ib(s, "not-lan", "");
        return false;
    }
    if (firc_iface_ipv4(b->listen, addr, sizeof addr) != 0) {
        judge(tun, b, s, IB_NO_ADDR);
        set_ib(s, "no-address", "");
        return false;
    }
    if (strcmp(b->node, FIRC_TUN_NODE_POOL) == 0) {
        link = FIRC_TUN_NODE_POOL;
    }
    judge(tun, b, s, link != NULL ? IB_OK : IB_GONE);
    fprintf(fp, "%s:%u ", addr, (unsigned)b->port);
    put_field(fp, b->user);
    fputc(' ', fp);
    put_field(fp, b->password);
    fprintf(fp, " %s\n", link != NULL ? link : "-");
    if (link == NULL) {
        set_ib(s, "no-node", "");
        return false;
    }
    return true;
}

static void refresh_inbounds(firc_tunrun_t *t, size_t i)
{
    const firc_tunnel_t *tun = &t->cur.t[i];
    ext_t *x = &t->ext[i];
    if (t->stopping) {
        return;
    }
    if (!tun->enable) {
        for (size_t k = 0; k < tun->n_inb; k++) {
            set_ib(&x->ib[k], "off", "");
        }
        return;
    }
    if (tun->n_inb == 0 && x->sent_in == NULL) {
        return;
    }
    const char *keys[FIRC_TUN_MAX_INBOUNDS];
    char *links[FIRC_TUN_MAX_INBOUNDS] = {NULL};
    for (size_t k = 0; k < tun->n_inb; k++) {
        keys[k] = tun->inb[k].node;
    }
    size_t n_bodies = 0;
    const firc_tun_body_t *bodies = firc_tunsubs_bodies(t->subs, &n_bodies);
    if (tun->n_inb > 0 &&
        firc_tun_nodes_links_of(tun, t->up[i].mark, bodies, n_bodies, keys, tun->n_inb, links) != FIRC_OK) {
        return;
    }
    char *text = NULL;
    size_t len = 0;
    FILE *fp = open_memstream(&text, &len);
    bool live[FIRC_TUN_MAX_INBOUNDS] = {false};
    for (size_t k = 0; fp != NULL && k < tun->n_inb; k++) {
        live[k] = put_line(t, i, k, links[k], fp);
    }
    for (size_t k = 0; k < tun->n_inb; k++) {
        free(links[k]);
    }
    if (fp == NULL || fclose(fp) != 0 || text == NULL) {
        free(text);
        firc_log_from(FIRC_LOG_WARN, tun->device, "out of memory, inbounds not sent");
        return;
    }
    bool ready = firc_tunsup_ready(t->sup, tun->id);
    bool changed = x->sent_in == NULL ? len > 0 : strcmp(x->sent_in, text) != 0;
    bool due = changed;
    for (size_t k = 0; k < tun->n_inb && !due; k++) {
        due = x->ib[k].lined && strcmp(x->ib[k].state, "busy") == 0;
    }
    bool sent = false;
    if (ready && due) {
        firc_err_t err = firc_tunsup_command(t->sup, tun->id, FIRC_TUN_CMD_INBOUNDS, text, len, NULL, 0);
        if (err == FIRC_OK) {
            free(x->sent_in);
            x->sent_in = text;
            text = NULL;
            sent = true;
            for (size_t k = 0; k < tun->n_inb; k++) {
                x->ib[k].lined = live[k];
            }
        } else {
            firc_log_from(FIRC_LOG_WARN, tun->device, "inbounds not sent: %s", firc_err_str(err));
        }
    }
    free(text);
    for (size_t k = 0; k < tun->n_inb; k++) {
        if (live[k] && (sent || !ready) && (changed || strcmp(x->ib[k].state, "busy") != 0)) {
            set_ib(&x->ib[k], "starting", "");
        }
    }
}

static ssize_t ib_at(const firc_tunnel_t *tun, const ext_t *x, uint16_t port)
{
    for (size_t k = 0; k < tun->n_inb; k++) {
        if (x->ib[k].lined && tun->inb[k].port == port) {
            return (ssize_t)k;
        }
    }
    return -1;
}

static void inbound_event(firc_tunrun_t *t, const firc_tun_state_t *st, const firc_tev_t *ev)
{
    ssize_t i = find(&t->cur, st->id);
    if (i < 0 || t->ext == NULL) {
        return;
    }
    ext_t *x = &t->ext[i];
    const firc_tunnel_t *tun = &t->cur.t[i];
    if (ev == NULL) {
        if (!t->pushing) {
            refresh_inbounds(t, (size_t)i);
        }
        return;
    }
    if (ev->kind != FIRC_TEV_INBOUND && ev->kind != FIRC_TEV_IBYTES) {
        return;
    }
    ssize_t k = ib_at(tun, x, ev->ib_port);
    if (k < 0) {
        return;
    }
    ib_t *s = &x->ib[k];
    if (ev->kind == FIRC_TEV_IBYTES) {
        s->rx += ev->rx;
        s->tx += ev->tx;
        firc_tuntraffic_add(t->traffic, st->id, ev->rx, ev->tx, time(NULL));
        return;
    }
    if (strcmp(ev->istate, "busy") == 0 && strcmp(s->state, "busy") != 0) {
        firc_log_from(FIRC_LOG_ERROR, tun->device, "inbound :%u on %s: port is busy", (unsigned)ev->ib_port,
                      tun->inb[k].listen);
    }
    set_ib(s, ev->istate, ev->why);
}

static char *(*g_indextoname)(unsigned index, char *name) = if_indextoname;
static void *(*g_realloc)(void *p, size_t n) = realloc;
static void *(*g_calloc)(size_t n, size_t size) = calloc;
static bool own_device(const firc_tunrun_t *t, const char *iface);

static const char *route_token(firc_tunrun_t *t, const firc_tunnel_t *tun, char name[IF_NAMESIZE])
{
    if (tun->uplink != FIRC_UPLINK_AUTO) {
        return firc_tunnet_uplink_device(tun, &t->cur);
    }
    int oifs[GUARD_OIFS];
    size_t n = 0;
    if (firc_rtnl_main_routed_defaults(t->r, oifs, GUARD_OIFS, &n) != FIRC_OK) {
        n = 0;
    }
    for (size_t i = 0; i < n && i < GUARD_OIFS; i++) {
        if (oifs[i] > 0 && g_indextoname((unsigned)oifs[i], name) != NULL && !own_device(t, name)) {
            return name;
        }
    }
    return NULL;
}

static void send_epoch(firc_tunrun_t *t, const firc_tunnel_t *tun)
{
    char name[IF_NAMESIZE] = {0};
    const char *token = route_token(t, tun, name);
    if (token != NULL &&
        firc_tunsup_command(t->sup, tun->id, FIRC_TUN_CMD_EPOCH, token, strnlen(token, IF_NAMESIZE), NULL, 0) == FIRC_OK) {
        firc_log_from(FIRC_LOG_DEBUG, tun->device, "desync epoch sent: tunnel %s, route token %s", tun->id, token);
    }
}

static bool tunnel_up(const firc_tunrun_t *t, const char *id)
{
    firc_tun_state_t st[FIRC_TUN_MAX];
    size_t n = firc_tunrun_states(t, st, FIRC_TUN_MAX);
    for (size_t i = 0; i < n && i < FIRC_TUN_MAX; i++) {
        if (strcmp(st[i].id, id) == 0) {
            return st[i].status == FIRC_TUN_ST_UP;
        }
    }
    return false;
}

static bool dfb_target_up(firc_tunrun_t *t, size_t i, bool ifaces, const char **dev)
{
    const firc_tunnel_t *tun = &t->cur.t[i];
    const char *fb = tun->desync_fallback;
    *dev = NULL;
    if (strncmp(fb, "iface:", 6) != 0) {
        ssize_t k = find(&t->cur, fb);
        if (k < 0 || !t->cur.t[k].enable || t->cur.t[k].desync) {
            return false;
        }
        *dev = t->cur.t[k].device;
        return tunnel_up(t, fb);
    }
    ext_t *x = &t->ext[i];
    *dev = fb + 6;
    if (!ifaces) {
        return x->dfb_iface_up;
    }
    firc_link_info_t li;
    bool found = false;
    bool up = firc_rtnl_link_by_name(t->r, *dev, &li, &found) == FIRC_OK && found && li.up;
    if (up) {
        char name[IF_NAMESIZE] = {0};
        const char *token = route_token(t, tun, name);
        if (token != NULL && strcmp(token, *dev) == 0) {
            if (strcmp(x->dfb_clash, token) != 0) {
                firc_log_from(FIRC_LOG_INFO, tun->device, "desync fallback %s is the route of %s, counted as down",
                              *dev, tun->id);
                snprintf(x->dfb_clash, sizeof x->dfb_clash, "%s", token);
            }
            up = false;
        } else {
            x->dfb_clash[0] = 0;
        }
    }
    x->dfb_iface_up = up;
    return up;
}

static void dfb_sync(firc_tunrun_t *t, bool ifaces)
{
    if (t->stopping || t->stopped || t->pushing || t->ext == NULL || t->dfb == NULL) {
        return;
    }
    for (size_t i = 0; i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        if (t->dfb[i].mark == 0) {
            continue;
        }
        ext_t *x = &t->ext[i];
        const char *dev = NULL;
        bool up = dfb_target_up(t, i, ifaces, &dev);
        bool same = up && t->dfb[i].routed && strcmp(t->dfb[i].dev, dev) == 0;
        if (ifaces || !same) {
            firc_err_t err = firc_tunnet_route_to(t->r, up ? dev : NULL, &t->dfb[i]);
            if (err != FIRC_OK && !x->dfb_warned) {
                firc_log_from(FIRC_LOG_WARN, tun->device, "desync fallback route not rewritten: %s",
                              firc_err_str(err));
            }
            x->dfb_warned = err != FIRC_OK;
        }
        up = up && t->dfb[i].routed;
        x->dfb_up = up;
        if (x->dfb_reset &&
            firc_tunsup_command(t->sup, tun->id, FIRC_TUN_CMD_FALLBACK, "down", 4, NULL, 0) == FIRC_OK) {
            x->dfb_reset = false;
            x->dfb_sent = 0;
        }
        int8_t want = up ? 1 : 0;
        if (x->dfb_sent != want &&
            firc_tunsup_command(t->sup, tun->id, FIRC_TUN_CMD_FALLBACK, up ? "up" : "down", up ? 2 : 4, NULL, 0) ==
                FIRC_OK) {
            x->dfb_sent = want;
            firc_log_from(FIRC_LOG_DEBUG, tun->device, "desync fallback %s: %s", tun->desync_fallback,
                          up ? "up" : "down");
        }
    }
}

static bool has_gateway(firc_rtnl_t *r, int ifindex)
{
    bool found = false, gatewayless = false;
    uint8_t gw[16];
    uint8_t len = 0;
    firc_err_t err = firc_rtnl_gateway_for_iface2(r, AF_INET, ifindex, &found, gw, &len, &gatewayless);
    return err == FIRC_OK && (found || gatewayless);
}

static bool via_target_up(firc_tunrun_t *t, via_t *v, bool ifaces, const char **dev)
{
    *dev = NULL;
    if (strncmp(v->target, "iface:", 6) != 0) {
        ssize_t k = find(&t->cur, v->target);
        if (k >= 0) {
            *dev = t->cur.t[k].device;
        }
        snprintf(v->why, sizeof v->why, k >= 0 ? "tunnel %s is not up" : "tunnel %s is not on the router",
                 v->target);
        return k >= 0 && tunnel_up(t, v->target);
    }
    *dev = v->target + 6;
    if (ifaces) {
        firc_link_info_t li;
        bool found = false;
        bool read = firc_rtnl_link_by_name(t->r, *dev, &li, &found) == FIRC_OK;
        v->iface_up = read && found && li.up;
        if (read && !found) {
            snprintf(v->iface_why, sizeof v->iface_why, "interface %s is not on the router", *dev);
        } else {
            snprintf(v->iface_why, sizeof v->iface_why, "interface %s is down", *dev);
        }
        if (v->iface_up && !li.point_to_point && !has_gateway(t->r, li.ifindex)) {
            v->iface_up = false;
            snprintf(v->iface_why, sizeof v->iface_why, "interface %s has no gateway yet", *dev);
        }
    }
    snprintf(v->why, sizeof v->why, "%s", v->iface_why);
    return v->iface_up;
}

static bool via_carries_v6(const firc_tunrun_t *t, const via_t *v)
{
    if (!v->up || !v->r.route6.present) {
        return false;
    }
    if (strncmp(v->target, "iface:", 6) == 0) {
        return true;
    }
    ssize_t k = find(&t->cur, v->target);
    return k >= 0 && !t->cur.t[k].desync;
}

static bool local_read(firc_tunrun_t *t)
{
    if (t->local_fn == NULL) {
        return false;
    }
    bool v4 = false, v6 = false;
    t->local_fn(t->local_ud, &v4, &v6);
    bool changed = v4 != t->local4 || v6 != t->local6;
    t->local4 = v4;
    t->local6 = v6;
    return changed;
}

static firc_tun_route_t *via_snapshot(const firc_tunrun_t *t)
{
    firc_tun_route_t *snap = calloc(t->n_via + 1, sizeof *snap);
    for (size_t i = 0; snap != NULL && i < t->n_via; i++) {
        const via_t *v = &t->via[i];
        bool v6 = via_carries_v6(t, v);
        bool saved = t->local4 && (t->local6 || !v6);
        snprintf(snap[i].target, sizeof snap[i].target, "%s", v->target);
        snap[i].mark = v->r.mark;
        snap[i].up = v->up && saved;
        snap[i].v6 = v6 && saved;
        snprintf(snap[i].why, sizeof snap[i].why, "%s",
                 v->up && !saved ? "the local connection mark is not written yet" : v->why);
    }
    return snap;
}

static void via_tell(firc_tunrun_t *t, const firc_tun_route_t *snap)
{
    if (t->via_fn != NULL) {
        t->via_fn(t->via_ud, snap, snap != NULL ? t->n_via : 0);
    }
}

static void via_publish(firc_tunrun_t *t)
{
    firc_tun_route_t *snap = via_snapshot(t);
    firc_tunsubs_set_routes(t->subs, snap, snap != NULL ? t->n_via : 0);
    via_tell(t, snap);
    free(snap);
}

static bool via_route(firc_tunrun_t *t, via_t *v, bool ifaces)
{
    const char *dev = NULL;
    bool verdict = via_target_up(t, v, ifaces, &dev);
    bool same = verdict && v->r.routed && strcmp(v->r.dev, dev) == 0;
    if (ifaces || !same) {
        firc_err_t err = firc_tunnet_route_to(t->r, verdict ? dev : NULL, &v->r);
        if (err != FIRC_OK && !v->warned) {
            FIRC_WARN("tunnels: fetch route through %s not rewritten: %s", v->target, firc_err_str(err));
        }
        v->warned = err != FIRC_OK;
    }
    v->had6 = v->had6 || v->r.route6.present;
    return verdict;
}

static void drain_route(firc_tunrun_t *t, drain_t *d, bool ifaces)
{
    via_t v = {.r = d->u, .iface_up = d->iface_up, .warned = d->warned, .had6 = d->had6};
    snprintf(v.target, sizeof v.target, "%s", d->id);
    (void)via_route(t, &v, ifaces);
    d->u = v.r;
    d->had6 = v.had6;
    d->iface_up = v.iface_up;
    d->warned = v.warned;
}

static void via_sync(firc_tunrun_t *t, bool ifaces)
{
    if (t->stopping || t->stopped || t->pushing) {
        return;
    }
    for (size_t i = 0; i < t->n_drains; i++) {
        if (t->drains[i].via) {
            drain_route(t, &t->drains[i], ifaces);
        }
    }
    for (size_t i = 0; i < t->n_via; i++) {
        via_t *v = &t->via[i];
        if (v->r.mark != 0) {
            bool verdict = via_route(t, v, ifaces);
            v->up = verdict && v->r.routed;
            if (v->up) {
                v->why[0] = 0;
            } else if (verdict) {
                snprintf(v->why, sizeof v->why, "the route through %s could not be written", v->target);
            }
        }
    }
    (void)local_read(t);
    via_publish(t);
}

static void routes_sync(firc_tunrun_t *t, bool ifaces)
{
    dfb_sync(t, ifaces);
    via_sync(t, ifaces);
}

static void settled(void *ud)
{
    firc_tunrun_t *t = ud;
    FIRC_DEBUG("network change settled");
    for (size_t i = 0; i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        if (tun->desync && firc_tunsup_ready(t->sup, tun->id)) {
            send_epoch(t, tun);
        }
    }
    routes_sync(t, true);
}

static void svc_event(firc_tunrun_t *t, const firc_tun_state_t *st, const firc_tev_t *ev);

static void note_nodes(firc_tunrun_t *t, const firc_tunnel_t *tun, bool empty);

static int opkg_n(const char *device)
{
    int n = firc_tundev_is_opkg(device) ? firc_tundev_name_index(device) : -1;
    return n >= 0 && n < OPKG_N ? n : -1;
}

static bool note_proof(firc_tunrun_t *t, const firc_tun_state_t *st, const firc_tev_t *ev)
{
    int n = opkg_n(st->device);
    if (n < 0) {
        return false;
    }
    orec_t *o = &t->orec[n];
    if (ev == NULL || ev->kind == FIRC_TEV_NO_NODE || (ev->kind == FIRC_TEV_ACTIVE && ev->n_active == 0)) {
        o->proved = false;
    } else if (ev->kind == FIRC_TEV_CHECK && ev->check_ok && !ev->check_hand) {
        o->proved = true;
    }
    return o->proved;
}

static void on_event(const firc_tun_state_t *st, const firc_tev_t *ev, void *ud)
{
    firc_tunrun_t *t = ud;
    if (ev != NULL && ev->kind == FIRC_TEV_SVC) {
        svc_event(t, st, ev);
        return;
    }
    track_nodes(t, st, ev);
    ktcp_event(t, st, ev);
    ssize_t at = find(&t->cur, st->id);
    bool empty = st->status == FIRC_TUN_ST_NO_NODE || st->status == FIRC_TUN_ST_BACKOFF ||
                 st->status == FIRC_TUN_ST_BAD_CONFIG;
    if (at >= 0 && strcmp(t->cur.t[at].device, st->device) == 0) {
        bool proved = note_proof(t, st, ev);
        if (empty || (proved && st->status == FIRC_TUN_ST_UP && st->n_active > 0)) {
            note_nodes(t, &t->cur.t[at], empty);
        }
    }
    firc_logrep_t *no_node = at >= 0 && t->ext != NULL ? &t->ext[at].no_node : NULL;
    char line[FIRC_EVENT_TEXT];
    firc_log_level_t level = FIRC_LOG_INFO;
    if (ev != NULL && firc_tun_journal_line(ev, line, sizeof line, &level)) {
        if (ev->kind == FIRC_TEV_NO_NODE && no_node != NULL) {
            firc_logrep_fail(no_node, level, st->device, "%s", line);
        } else {
            firc_log_from(level, st->device, "%s", line);
        }
    }
    if (ev != NULL && ev->kind == FIRC_TEV_ACTIVE && ev->n_active > 0 && no_node != NULL) {
        (void)firc_logrep_ok(no_node, st->device, "nodes");
    }
    watch(t);
    inbound_event(t, st, ev);
    bool ready = ev != NULL && ev->kind == FIRC_TEV_READY;
    if (ready && at >= 0 && t->cur.t[at].desync) {
        send_epoch(t, &t->cur.t[at]);
        if (t->ext != NULL) {
            t->ext[at].dfb_sent = -1;
        }
    }
    if (ev == NULL || ready || ev->kind == FIRC_TEV_ACTIVE || ev->kind == FIRC_TEV_NO_NODE) {
        routes_sync(t, false);
    }
    if (!ready) {
        return;
    }
    for (size_t i = 0; i < t->cur.n; i++) {
        if (t->cur.t[i].uplink == FIRC_UPLINK_TUNNEL && strcmp(t->cur.t[i].uplink_ref, st->id) == 0) {
            refresh(t, i);
        }
    }
    if (at >= 0 && t->ext != NULL) {
        free(t->ext[at].sent_in);
        t->ext[at].sent_in = NULL;
        refresh_inbounds(t, (size_t)at);
        (void)hand_send(t, (size_t)at);
    }
}

static void forget(firc_tunrun_t *t, const char *prefix, const char *id)
{
    char owner[32];
    snprintf(owner, sizeof owner, "%s%s", prefix, id);
    firc_rtnl_forget_mark_field(t->r, owner);
}

static void remove_uplink(firc_tunrun_t *t, const char *device, firc_tunnet_uplink_t *u)
{
    firc_err_t err = firc_tunnet_uplink_remove(t->r, u);
    if (err != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, device, "uplink not fully removed: %s", firc_err_str(err));
    }
    memset(u, 0, sizeof *u);
}

static ssize_t find_drain(const firc_tunrun_t *t, const char *id, bool dfb)
{
    for (size_t i = 0; i < t->n_drains; i++) {
        if (!t->drains[i].via && t->drains[i].dfb == dfb && strcmp(t->drains[i].id, id) == 0) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static void drop_drain(firc_tunrun_t *t, size_t i)
{
    memmove(&t->drains[i], &t->drains[i + 1], (t->n_drains - i - 1) * sizeof *t->drains);
    t->n_drains--;
}

static const char *owner_prefix(bool dfb)
{
    return dfb ? FIRC_MARK_DFB_OWNER : FIRC_MARK_TUNNEL_OWNER;
}

static bool held(const firc_tunrun_t *t, const char *id, uint32_t mark, bool dfb)
{
    return dfb ? firc_tunsup_holds_dfb(t->sup, id, mark) : firc_tunsup_holds(t->sup, id, mark);
}

static void remove_via(const char *target, firc_rtnl_t *r, firc_tunnet_uplink_t *u)
{
    firc_err_t err = firc_tunnet_uplink_remove(r, u);
    if (err != FIRC_OK) {
        FIRC_WARN("tunnels: fetch route through %s not fully removed: %s", target, firc_err_str(err));
    }
    memset(u, 0, sizeof *u);
}

static void release(firc_tunrun_t *t, size_t i)
{
    if (t->drains[i].via) {
        remove_via(t->drains[i].id, t->r, &t->drains[i].u);
    } else {
        remove_uplink(t, t->drains[i].device, &t->drains[i].u);
        forget(t, owner_prefix(t->drains[i].dfb), t->drains[i].id);
    }
    drop_drain(t, i);
}

static bool reserve_drains(firc_tunrun_t *t, size_t extra)
{
    size_t want = t->n_drains + extra;
    if (want <= t->cap_drains) {
        return true;
    }
    drain_t *grown = g_realloc(t->drains, want * sizeof *grown);
    if (grown == NULL) {
        return false;
    }
    t->drains = grown;
    t->cap_drains = want;
    return true;
}

static void drain(firc_tunrun_t *t, const firc_tunnel_t *tun, firc_tunnet_uplink_t *u, bool dfb)
{
    if (!held(t, tun->id, u->mark, dfb)) {
        remove_uplink(t, tun->device, u);
        forget(t, owner_prefix(dfb), tun->id);
        return;
    }
    if (!reserve_drains(t, 1)) {
        firc_log_from(FIRC_LOG_WARN, tun->device, "out of memory, its uplink rule stays until the next start");
        memset(u, 0, sizeof *u);
        return;
    }
    drain_t *d = &t->drains[t->n_drains++];
    memset(d, 0, sizeof *d);
    snprintf(d->id, sizeof d->id, "%s", tun->id);
    snprintf(d->device, sizeof d->device, "%s", tun->device);
    d->dfb = dfb;
    d->u = *u;
    memset(u, 0, sizeof *u);
}

static void box_unref(forgot_box_t *b)
{
    pthread_mutex_lock(&b->mu);
    bool last = --b->refs == 0;
    pthread_mutex_unlock(&b->mu);
    if (last) {
        pthread_mutex_destroy(&b->mu);
        free(b);
    }
}

static void box_drop(void *ud) { box_unref(ud); }

static void via_forgotten(firc_tunrun_t *t, uint64_t token);

static void box_take(forgot_box_t *b)
{
    pthread_mutex_lock(&b->mu);
    firc_tunrun_forgot_t *done = b->done;
    b->done = NULL;
    firc_tunrun_t *t = b->t;
    pthread_mutex_unlock(&b->mu);
    while (done != NULL) {
        firc_tunrun_forgot_t *next = done->next;
        if (t != NULL) {
            via_forgotten(t, done->token);
        }
        free(done);
        done = next;
    }
}

static void box_posted(firc_loop_t *loop, void *ud)
{
    (void)loop;
    forgot_box_t *b = ud;
    pthread_mutex_lock(&b->mu);
    b->posted = false;
    pthread_mutex_unlock(&b->mu);
    box_take(b);
    box_unref(b);
}

void firc_tunrun_forgot(firc_tunrun_forgot_t *done)
{
    if (done == NULL) {
        return;
    }
    forgot_box_t *b = done->box;
    pthread_mutex_lock(&b->mu);
    bool post = false;
    if (b->t != NULL) {
        done->next = b->done;
        b->done = done;
        done = NULL;
        post = !b->posted;
        if (post) {
            b->posted = true;
            b->refs++;
        }
    }
    pthread_mutex_unlock(&b->mu);
    free(done);
    if (post && firc_loop_post_with_drop(b->loop, box_posted, b, box_drop) != FIRC_OK) {
        pthread_mutex_lock(&b->mu);
        b->posted = false;
        pthread_mutex_unlock(&b->mu);
        box_unref(b);
    }
    box_unref(b);
}

static firc_tunrun_forgot_t *forgot_new(firc_tunrun_t *t)
{
    if (!t->has_forget || t->box == NULL) {
        return NULL;
    }
    firc_tunrun_forgot_t *done = calloc(1, sizeof *done);
    if (done == NULL) {
        return NULL;
    }
    done->box = t->box;
    done->token = ++t->forget_seq;
    pthread_mutex_lock(&t->box->mu);
    t->box->refs++;
    pthread_mutex_unlock(&t->box->mu);
    return done;
}

static void say_fetch_routes(firc_tunrun_t *t);

static void via_apply(firc_tunrun_t *t);

static void release_via(firc_tunrun_t *t, size_t i)
{
    release(t, i);
    t->via_released = true;
}

static bool route_busy(const firc_tunrun_t *t, uint32_t mark)
{
    return firc_tunsubs_route_busy(t->subs, mark) || (t->via_busy != NULL && t->via_busy(t->via_busy_ud, mark));
}

static void linger(firc_tunrun_t *t, size_t i)
{
    drain_t *d = &t->drains[i];
    if (d->holding || d->forget != 0 || route_busy(t, d->u.mark)) {
        return;
    }
    if (t->via_hold_cap_ms <= 0) {
        release_via(t, i);
        return;
    }
    d->holding = true;
    d->hold_from = t->now();
}

static void after_release(firc_tunrun_t *t)
{
    bool released = t->via_released;
    t->via_released = false;
    if (released && t->via_starved && !t->stopping && !t->stopped) {
        via_apply(t);
    }
}

enum { FLOWS_COUNTED, FLOWS_UNREAD, FLOWS_UNSAVED };

static void say_flows(firc_tunrun_t *t, int state)
{
    if (state == t->flows_state) {
        return;
    }
    t->flows_state = state;
    if (state == FLOWS_UNREAD) {
        FIRC_INFO("tunnels: conntrack could not count the connections of a retired fetch route; it is held up to "
                  "%d s",
                  t->via_hold_cap_ms / 1000);
    } else if (state == FLOWS_UNSAVED) {
        FIRC_INFO("tunnels: the local connection mark is not written, so the connections of a retired fetch route "
                  "cannot be counted; it is held up to %d s",
                  t->via_hold_cap_ms / 1000);
    } else {
        FIRC_INFO("tunnels: the connections of a retired fetch route are counted again");
    }
}

static bool held_via(const firc_tunrun_t *t)
{
    for (size_t i = 0; i < t->n_drains; i++) {
        if (t->drains[i].via && t->drains[i].holding) {
            return true;
        }
    }
    return false;
}

static void lingered(firc_tunrun_t *t)
{
    if (t->stopped) {
        return;
    }
    if (!held_via(t)) {
        after_release(t);
        return;
    }
    int64_t now = t->now();
    firc_tunrun_flows_t fl;
    memset(&fl, 0, sizeof fl);
    bool asked = t->flows != NULL && (!t->flows_asked || now - t->flows_at >= VIA_FLOWS_MS);
    bool read = false;
    int state = FLOWS_COUNTED;
    if (asked) {
        t->flows_asked = true;
        t->flows_at = now;
        read = t->flows(t->flows_ud, &fl);
        if (!read) {
            state = FLOWS_UNREAD;
        }
    }
    bool any = false;
    for (size_t i = t->n_drains; i-- > 0;) {
        drain_t *d = &t->drains[i];
        if (!d->via || !d->holding) {
            continue;
        }
        if (route_busy(t, d->u.mark)) {
            d->hold_from = now;
            continue;
        }
        bool open = true;
        if (read) {
            if (fl.saved4 && (fl.saved6 || !d->had6)) {
                open = fl.n[(d->u.mark & FIRC_MARK_GROUP_MASK) >> FIRC_MARK_GROUP_SHIFT] != 0;
            } else {
                state = FLOWS_UNSAVED;
            }
        }
        bool capped = now - d->hold_from >= t->via_hold_cap_ms;
        if (open && !capped) {
            continue;
        }
        if (open) {
            FIRC_WARN("tunnels: fetch route through %s released after %d s with its connections not known closed",
                      d->id, t->via_hold_cap_ms / 1000);
        }
        release_via(t, i);
        any = true;
    }
    if (asked) {
        say_flows(t, state);
    }
    if (any) {
        say_fetch_routes(t);
    }
    after_release(t);
}

static void retire(firc_tunrun_t *t, via_t *v)
{
    if (v->r.mark == 0) {
        return;
    }
    firc_tunrun_forgot_t *done = forgot_new(t);
    drain_t *d = &t->drains[t->n_drains++];
    memset(d, 0, sizeof *d);
    snprintf(d->id, sizeof d->id, "%s", v->target);
    d->via = true;
    d->iface_up = v->iface_up;
    d->warned = v->warned;
    d->forget = done != NULL ? done->token : 0;
    d->u = v->r;
    d->had6 = v->had6;
    drain_route(t, d, false);
    if (done != NULL) {
        t->forget.forget(t->forget.ud, d->u.mark, done);
    } else {
        linger(t, t->n_drains - 1);
    }
}

static bool fetch_routes(const firc_tunrun_t *t)
{
    for (size_t i = 0; i < t->n_via; i++) {
        if (t->via[i].r.mark != 0) {
            return true;
        }
    }
    for (size_t i = 0; i < t->n_drains; i++) {
        if (t->drains[i].via) {
            return true;
        }
    }
    return false;
}

static void say_fetch_routes(firc_tunrun_t *t)
{
    bool now = fetch_routes(t);
    if (now == t->routes_said) {
        return;
    }
    t->routes_said = now;
    if (t->routes_fn != NULL) {
        t->routes_fn(now, t->routes_ud);
    }
}

static void via_done(void *ud)
{
    firc_tunrun_t *t = ud;
    for (size_t i = t->n_drains; i-- > 0;) {
        if (t->drains[i].via) {
            linger(t, i);
        }
    }
    say_fetch_routes(t);
    after_release(t);
}

static ssize_t via_drain_of(const firc_tunrun_t *t, const char *target)
{
    for (size_t i = t->n_drains; i-- > 0;) {
        if (t->drains[i].via && strcmp(t->drains[i].id, target) == 0) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static ssize_t via_at(const via_t *v, size_t n, const char *target)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(v[i].target, target) == 0) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static void via_take(firc_tunrun_t *t, via_t *nv, size_t *k, const char *via, bool *starved)
{
    if (via[0] == 0 || via_at(nv, *k, via) >= 0) {
        return;
    }
    via_t *v = &nv[(*k)++];
    ssize_t o = via_at(t->via, t->n_via, via);
    if (o >= 0 && t->via[o].r.mark != 0) {
        *v = t->via[o];
        t->via[o].target[0] = 0;
        return;
    }
    snprintf(v->target, sizeof v->target, "%s", via);
    ssize_t dr = via_drain_of(t, via);
    if (dr >= 0) {
        v->r = t->drains[dr].u;
        v->iface_up = t->drains[dr].iface_up;
        v->warned = t->drains[dr].warned;
        v->had6 = t->drains[dr].had6;
        drop_drain(t, (size_t)dr);
        return;
    }
    firc_err_t err = firc_tunnet_via_apply(t->r, t->start, &v->r);
    if (err == FIRC_ERR_LIMIT) {
        *starved = true;
    }
    if (err != FIRC_OK) {
        if (v->r.mark != 0) {
            remove_via(via, t->r, &v->r);
        }
        memset(&v->r, 0, sizeof v->r);
        snprintf(v->why, sizeof v->why, "the route through %s could not be set up (%s)", via, firc_err_str(err));
        FIRC_ERROR("tunnels: fetch route through %s not set up (%s)", via, firc_err_str(err));
    }
}

static void via_apply(firc_tunrun_t *t)
{
    size_t cap = t->n_list_targets;
    for (size_t i = 0; i < t->cur.n; i++) {
        cap += t->cur.t[i].n_src;
    }
    via_t *nv = calloc(cap + 1, sizeof *nv);
    if (nv == NULL || !reserve_drains(t, t->n_via)) {
        free(nv);
        if (!t->via_oom_said) {
            FIRC_WARN("tunnels: out of memory, the fetch routes are not updated");
        }
        t->via_oom_said = true;
        t->via_stale = true;
        return;
    }
    size_t k = 0;
    bool starved = false;
    for (size_t i = 0; i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        for (size_t j = 0; tun->enable && t->ok[i] && j < tun->n_src; j++) {
            const firc_tun_src_t *src = &tun->src[j];
            if (src->kind == FIRC_TUN_SRC_SUB && src->sub.url != NULL &&
                firc_tun_sub_has_target(src->sub.fetch_via)) {
                via_take(t, nv, &k, src->sub.fetch_via, &starved);
            }
        }
    }
    for (size_t i = 0; i < t->n_list_targets; i++) {
        via_take(t, nv, &k, t->list_targets[i], &starved);
    }
    via_t *old = t->via;
    size_t n_old = t->n_via;
    t->via = nv;
    t->n_via = k;
    t->via_starved = starved;
    via_sync(t, true);
    for (size_t j = 0; j < n_old; j++) {
        if (old[j].target[0] != 0) {
            retire(t, &old[j]);
        }
    }
    free(old);
    t->via_stale = false;
    t->via_oom_said = false;
    say_fetch_routes(t);
}

static void send_wants(firc_tunrun_t *t)
{
    if (!t->has_router) {
        return;
    }
    firc_opkgtun_want_t w[OPKG_N];
    size_t k = 0;
    for (int n = 0; n < OPKG_N; n++) {
        const orec_t *o = &t->orec[n];
        if (o->named) {
            w[k] = o->w;
            w[k].route = o->route_ok;
            w[k].temporary_route = o->withdrawn && !o->tripped && !o->latched;
            w[k].keep = !(o->have_seen && o->seen.route_reads > 0) && o->w.policies && !o->withdrawn;
            w[k].checked = o->checked;
            k++;
        } else if (o->removing && firc_tunsup_holds_device(t->sup, o->w.device)) {
            w[k++] = o->w;
        } else if (o->removing) {
            memset(&w[k], 0, sizeof w[k]);
            snprintf(w[k].name, sizeof w[k].name, "OpkgTun%u", (unsigned)n % OPKG_N);
            snprintf(w[k].device, sizeof w[k].device, "opkgtun%u", (unsigned)n % OPKG_N);
            w[k].n = n;
            k++;
        }
    }
    t->router.want(w, k, t->router.ud);
}

static bool withdraw_due(orec_t *o, const firc_tunnel_t *tun, int64_t now)
{
    if (!o->no_nodes || o->withdrawn || !o->w.policies || tun == NULL || !tun->opkg_health ||
        now - o->empty_since < (int64_t)tun->opkg_health_delay_s * 1000) {
        return false;
    }
    o->withdrawn = true;
    o->route_ok = false;
    o->live = false;
    firc_log_from(FIRC_LOG_INFO, o->w.device, WITHDRAWN_TEXT, o->w.name);
    return true;
}

static void note_nodes(firc_tunrun_t *t, const firc_tunnel_t *tun, bool empty)
{
    int n = opkg_n(tun->device);
    if (n < 0 || !t->orec[n].named || !tun->enable || tun->desync) {
        return;
    }
    orec_t *o = &t->orec[n];
    if (o->no_nodes == empty) {
        return;
    }
    o->no_nodes = empty;
    if (empty) {
        o->empty_since = t->now();
        if (o->withdrawn) {
            o->live = false;
        }
        if (withdraw_due(o, tun, o->empty_since)) {
            send_wants(t);
        }
    }
}

static void on_reap(const char *id, const char *device, pid_t pid, void *ud)
{
    (void)pid;
    firc_tunrun_t *t = ud;
    firc_tunsubs_sweep(t->subs, &t->cur);
    for (int k = 0; k < 2; k++) {
        ssize_t d = find_drain(t, id, k == 1);
        if (d >= 0) {
            release(t, (size_t)d);
        }
    }
    int n = opkg_n(device);
    if (n >= 0 && !t->stopping && t->orec[n].removing && !firc_tunsup_holds_device(t->sup, device)) {
        send_wants(t);
    }
}

static void hold(orec_t *o, const char *id, uint32_t gen)
{
    o->waiting = true;
    snprintf(o->wait_id, sizeof o->wait_id, "%s", id);
    o->wait_gen = gen;
}

static firc_tun_gate_t gate(const char *id, const char *device, int n, uint32_t gen, void *ud)
{
    firc_tunrun_t *t = ud;
    if (!t->has_router) {
        return firc_tundev_is_opkg(device) ? FIRC_TUN_GATE_WAIT : FIRC_TUN_GATE_GO;
    }
    if (n < 0 || n >= OPKG_N) {
        return FIRC_TUN_GATE_GO;
    }
    orec_t *o = &t->orec[n];
    if (o->removing) {
        hold(o, id, gen);
        return FIRC_TUN_GATE_WAIT;
    }
    if (!firc_tundev_is_opkg(device) || !o->named) {
        return FIRC_TUN_GATE_GO;
    }
    if (o->withdrawn) {
        o->no_nodes = true;
        o->live = false;
    }
    o->w.recheck = ++o->recheck;
    hold(o, id, gen);
    send_wants(t);
    return FIRC_TUN_GATE_WAIT;
}

static void open_waiter(firc_tunrun_t *t, orec_t *o)
{
    if (o->waiting && !o->cut) {
        o->waiting = false;
        firc_tunsup_gate_open(t->sup, o->wait_id, o->wait_gen);
    }
}

static void restart_bad(firc_tunrun_t *t, int n)
{
    firc_tun_state_t st[FIRC_TUN_MAX * 2];
    size_t k = firc_tunsup_states(t->sup, st, sizeof st / sizeof st[0]);
    for (size_t i = 0; i < k && i < sizeof st / sizeof st[0]; i++) {
        if (st[i].status == FIRC_TUN_ST_BAD_CONFIG && firc_tundev_name_index(st[i].device) == n) {
            (void)restart_child(t, st[i].id);
        }
    }
}

static void removed(firc_tunrun_t *t, int n)
{
    orec_t *o = &t->orec[n];
    o->removing = false;
    o->gone = true;
    o->have_seen = false;
    t->router.pass(t->router.ud);
    open_waiter(t, o);
    restart_bad(t, n);
}

static int record_index(const char *name)
{
    static const char stem[] = "OpkgTun";
    if (strncmp(name, stem, sizeof stem - 1) != 0) {
        return -1;
    }
    char dev[16];
    snprintf(dev, sizeof dev, "opkgtun%s", name + sizeof stem - 1);
    return opkg_n(dev);
}

static bool route_wanted(const firc_tunrun_t *t, const orec_t *o, int64_t now)
{
    const firc_tunnel_t *tun = firc_tunnels_by_device(&t->cur, o->w.device);
    bool may = tun != NULL && tun->enable && o->w.policies && !o->latched && !o->tripped;
    bool settled = o->live && now - o->live_since >= GUARD_CLEAN_MS;
    bool unchecked = o->have_seen && o->seen.route && o->seen.route_adds != o->checked;
    bool kept = o->route_ok || (o->have_seen && o->seen.route);
    if (o->withdrawn) {
        return may && settled;
    }
    if (may && tun->opkg_health && o->no_nodes) {
        return kept && (settled || !unchecked);
    }
    return may && (settled || (kept && !unchecked));
}

static bool update_route(const firc_tunrun_t *t, orec_t *o, int64_t now)
{
    bool want = route_wanted(t, o, now);
    if (want == o->route_ok) {
        return false;
    }
    if (want && o->withdrawn) {
        o->withdrawn = false;
        firc_log_from(FIRC_LOG_INFO, o->w.device, RETURNED_TEXT, o->w.name);
    }
    o->route_ok = want;
    return true;
}

static const char *take_switch(firc_tunrun_t *t, const char *device, bool up)
{
    if (t->path == NULL || !firc_tunnels_file_unchanged(&t->cur, t->path)) {
        return "tunnels.yaml changed on disk since it was loaded";
    }
    firc_tunnels_t set = {0};
    firc_tun_err_t e = {0};
    if (firc_tunnels_load_file(&set, t->path, &e) != FIRC_OK) {
        return "tunnels.yaml could not be read";
    }
    const char *why = NULL;
    for (size_t i = 0; i < set.n; i++) {
        if (strcmp(set.t[i].device, device) == 0) {
            set.t[i].enable = up;
        }
    }
    if (firc_tunnels_save_file(&set, t->path) != FIRC_OK) {
        why = "tunnels.yaml could not be written";
    } else {
        (void)firc_tunrun_apply(t, &set);
        if (set.t != NULL) {
            why = "the change could not be applied";
        }
    }
    firc_tunnels_free(&set);
    return why;
}

static void router_switch(firc_tunrun_t *t, orec_t *o)
{
    char device[16];
    memcpy(device, o->w.device, sizeof device);
    bool up = o->seen.router_up;
    const char *word = up ? "on" : "off";
    const char *why = take_switch(t, device, up);
    if (why == NULL) {
        firc_log_from(FIRC_LOG_INFO, device, "switched %s in the router", word);
        return;
    }
    firc_log_from(FIRC_LOG_WARN, device, "switched %s in the router, but %s; switched back %s", word, why,
                  up ? "off" : "on");
    o->w.turn = ++o->turn;
    o->w.recheck = ++o->recheck;
    send_wants(t);
}

static void on_router(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)fd;
    (void)events;
    firc_tunrun_t *t = ud;
    if (!t->has_router || t->stopped) {
        return;
    }
    firc_opkgtun_seen_t v[FIRC_OPKGTUN_MAX_WANTS];
    uint32_t swept = 0;
    size_t m = t->router.seen(v, FIRC_OPKGTUN_MAX_WANTS, &swept, t->router.ud);
    bool resend = false;
    bool toggled[OPKG_N] = {false};
    for (size_t i = 0; i < m && i < FIRC_OPKGTUN_MAX_WANTS; i++) {
        int n = record_index(v[i].name);
        if (n < 0) {
            continue;
        }
        orec_t *o = &t->orec[n];
        bool was_ready = o->have_seen && o->seen.state == FIRC_OPKG_READY && o->seen.removing == v[i].removing &&
                         o->seen.rechecked == v[i].rechecked;
        bool first_read = !(o->have_seen && o->seen.route_reads > 0) && v[i].route_reads > 0;
        o->seen = v[i];
        o->have_seen = true;
        if (first_read && o->named && o->w.policies && !v[i].removing) {
            (void)update_route(t, o, t->now());
            resend = true;
        }
        if (v[i].removing) {
            if (o->removing && v[i].state == FIRC_OPKG_READY && !firc_tunsup_holds_device(t->sup, o->w.device)) {
                removed(t, n);
                resend = true;
            }
            continue;
        }
        if (!o->named || v[i].state != FIRC_OPKG_READY) {
            continue;
        }
        if (!was_ready) {
            t->router.pass(t->router.ud);
        }
        if (v[i].toggled && v[i].turned == o->turn && v[i].router_up != o->w.up) {
            toggled[n] = true;
            continue;
        }
        if (v[i].rechecked == o->recheck) {
            open_waiter(t, o);
        }
        if (o->checked > v[i].route_adds) {
            o->checked = v[i].route_adds;
        }
    }
    for (int n = 0; n < OPKG_N; n++) {
        if ((swept & (1u << n)) != 0 && !t->orec[n].named) {
            removed(t, n);
        }
    }
    if (resend) {
        send_wants(t);
    }
    for (int n = 0; n < OPKG_N; n++) {
        if (toggled[n]) {
            router_switch(t, &t->orec[n]);
        }
    }
}

void firc_tunrun_refresh_inbounds(firc_tunrun_t *t)
{
    if (t == NULL || t->stopped) {
        return;
    }
    for (size_t i = 0; i < t->cur.n; i++) {
        refresh_inbounds(t, i);
    }
}

static bool guard_armed(const orec_t *o)
{
    return o->named && (o->route_ok || o->tripped || o->cut || (o->have_seen && o->seen.route));
}

static void note_flap(orec_t *o, int64_t now)
{
    size_t k = 0;
    for (size_t i = 0; i < o->n_flaps; i++) {
        if (now - o->flaps[i] < FLAP_WINDOW_MS) {
            o->flaps[k++] = o->flaps[i];
        }
    }
    if (k == FLAP_MAX) {
        memmove(o->flaps, o->flaps + 1, (FLAP_MAX - 1) * sizeof o->flaps[0]);
        k--;
    }
    o->flaps[k++] = now;
    o->n_flaps = k;
}

static void trip(firc_tunrun_t *t, orec_t *o, int64_t now)
{
    o->tripped = true;
    o->trip_at = now;
    o->trip_reads = o->have_seen ? o->seen.route_reads : 0;
    o->route_ok = false;
    o->other = false;
    o->clean = false;
    note_flap(o, now);
    if (o->n_flaps >= FLAP_MAX && !o->latched) {
        o->latched = true;
        firc_log_from(FIRC_LOG_ERROR, o->w.device, LATCH_TEXT, o->w.name);
    } else if (!o->latched) {
        firc_log_from(FIRC_LOG_ERROR, o->w.device, TRIP_TEXT, o->w.name);
    }
    send_wants(t);
    if (t->router.trip != NULL) {
        t->router.trip(o->w.name, t->router.ud);
    }
}

static bool guard_one(firc_tunrun_t *t, orec_t *o, const int *oifs, size_t n_oifs, bool read_ok, int64_t now)
{
    const firc_tunnel_t *tun = firc_tunnels_by_device(&t->cur, o->w.device);
    firc_link_info_t li;
    bool found = false;
    bool carrier = firc_rtnl_link_by_name(t->r, o->w.device, &li, &found) == FIRC_OK && found && li.carrier;
    bool empty = tun != NULL && tun->opkg_health && !tun->desync && !o->proved;
    bool live = tun != NULL && tun->enable && carrier && firc_tunsup_ready(t->sup, tun->id) && (!empty || o->route_ok);
    if (live && !o->live) {
        o->live_since = now;
    }
    o->live = live;
    bool via = false;
    bool other = false;
    for (size_t i = 0; read_ok && i < n_oifs; i++) {
        if (found && oifs[i] == li.ifindex) {
            via = true;
        } else {
            other = true;
        }
    }
    bool sent = false;
    if (guard_armed(o) && via && !o->tripped) {
        trip(t, o, now);
        sent = true;
    }
    bool gone = o->have_seen && o->seen.route_reads != o->trip_reads && !o->seen.route;
    if (o->tripped && !gone && !o->cut && tun != NULL && now - o->trip_at >= GUARD_BOUND_MS) {
        o->cut = true;
        firc_log_from(FIRC_LOG_ERROR, o->w.device, "%s", BOUND_TEXT);
        (void)restart_child(t, tun->id);
    } else if (gone && o->cut) {
        o->cut = false;
        if (o->have_seen && o->seen.state == FIRC_OPKG_READY && o->seen.rechecked == o->recheck) {
            open_waiter(t, o);
        }
    }
    if (o->tripped) {
        if (!o->latched && !via && other && live) {
            if (!o->other) {
                o->other = true;
                o->other_since = now;
            }
            if (now - o->other_since >= GUARD_OTHER_MS) {
                o->tripped = false;
                o->other = false;
            }
        } else {
            o->other = false;
        }
    }
    bool changed = false;
    if (o->have_seen && o->seen.route && o->seen.route_adds != o->checked && !o->tripped) {
        if (live && read_ok && !via) {
            if (!o->clean) {
                o->clean = true;
                o->clean_since = now;
            }
            if (now - o->clean_since >= GUARD_CLEAN_MS) {
                o->checked = o->seen.route_adds;
                o->clean = false;
                changed = true;
            }
        } else {
            o->clean = false;
        }
    } else {
        o->clean = false;
    }
    changed = withdraw_due(o, tun, now) || changed;
    changed = update_route(t, o, now) || changed;
    return changed && !sent;
}

static void guard(firc_tunrun_t *t)
{
    if (!t->stopped && !t->stopping && t->now() - t->sampled_at >= TRAFFIC_MS) {
        sample_traffic(t);
    }
    if (t->box != NULL) {
        box_take(t->box);
    }
    lingered(t);
    if (t->list_again != NULL && !t->stopping && !t->stopped) {
        bool owed = t->list_owed;
        t->list_owed = false;
        t->list_again(t->list_again_ud, owed);
    }
    if (t->via_stale && t->applied && !t->stopping && !t->stopped && !t->pushing) {
        via_apply(t);
    }
    if (!t->stopped && !t->stopping && !t->pushing && local_read(t) && t->n_via > 0) {
        via_publish(t);
    }
    if (t->stopped || !t->has_router) {
        return;
    }
    int64_t now = t->now();
    bool any = false;
    for (int n = 0; n < OPKG_N; n++) {
        any = any || guard_armed(&t->orec[n]) || (t->orec[n].named && t->orec[n].w.policies);
    }
    if (!any) {
        return;
    }
    int oifs[GUARD_OIFS];
    size_t n_oifs = 0;
    bool read_ok = false;
    for (int n = 0; n < OPKG_N; n++) {
        if (guard_armed(&t->orec[n])) {
            read_ok = firc_rtnl_main_defaults(t->r, oifs, GUARD_OIFS, &n_oifs) == FIRC_OK;
            if (n_oifs > GUARD_OIFS) {
                n_oifs = GUARD_OIFS;
            }
            break;
        }
    }
    bool changed = false;
    for (int n = 0; n < OPKG_N; n++) {
        if (t->orec[n].named) {
            changed = guard_one(t, &t->orec[n], oifs, n_oifs, read_ok, now) || changed;
        }
    }
    if (changed) {
        send_wants(t);
    }
}

static void on_guard(firc_loop_t *loop, void *ud)
{
    (void)loop;
    guard(ud);
}

void firc_tunrun_guard_for_test(firc_tunrun_t *t)
{
    guard(t);
}

static bool copy_lan(firc_tunrun_t *t, const firc_tunrun_lan_t *lan)
{
    if (lan == NULL) {
        return true;
    }
    t->link = calloc(lan->n_link + 1, sizeof *t->link);
    t->wan = calloc(lan->n_link + 1, sizeof *t->wan);
    if (t->link == NULL || t->wan == NULL) {
        return false;
    }
    for (size_t i = 0; i < lan->n_link; i++) {
        t->link[i] = strdup(lan->link[i]);
        if (t->link[i] == NULL) {
            return false;
        }
        t->n_link++;
    }
    t->wan_of = lan->wan_of;
    t->wan_ud = lan->wan_ud;
    return true;
}

static void free_lan(firc_tunrun_t *t)
{
    for (size_t i = 0; i < t->n_link; i++) {
        free(t->link[i]);
    }
    free(t->link);
    free(t->wan);
}

firc_tunrun_t *firc_tunrun_new(firc_loop_t *loop, firc_rtnl_t *r, uint32_t start_table, const char *binary,
                               const firc_tunrun_lan_t *lan)
{
    firc_tunrun_t *t = calloc(1, sizeof *t);
    if (t == NULL) {
        return NULL;
    }
    if (!copy_lan(t, lan)) {
        free_lan(t);
        free(t);
        return NULL;
    }
    t->loop = loop;
    t->r = r;
    t->list_max = VLESS_CTL_NODES_MAX;
    t->start = start_table;
    t->now = mono_ms;
    t->local4 = true;
    t->local6 = true;
    t->via_hold_cap_ms = VIA_HOLD_CAP_MS;
    t->sup = firc_tunsup_new(loop, binary, on_event, t);
    t->box = calloc(1, sizeof *t->box);
    if (t->sup == NULL || t->box == NULL) {
        firc_tunsup_free(t->sup);
        free(t->box);
        free_lan(t);
        free(t);
        return NULL;
    }
    pthread_mutex_init(&t->box->mu, NULL);
    t->box->t = t;
    t->box->loop = loop;
    t->box->refs = 1;
    firc_tunsup_set_on_reap(t->sup, on_reap, t);
    firc_tunsup_set_gate(t->sup, gate, t);
    firc_tunsup_set_on_settle(t->sup, settled, t);
    if (firc_loop_add_timer(loop, WATCH_MS, WATCH_MS, on_watch, t, &t->watch_timer) != FIRC_OK) {
        t->watch_timer = 0;
        FIRC_WARN("tunnels: a tunnel with no working node will not be reported");
    }
    if (firc_loop_add_timer(loop, GUARD_MS, GUARD_MS, on_guard, t, &t->guard_timer) != FIRC_OK) {
        t->guard_timer = 0;
        FIRC_ERROR("tunnels: the main-default guard cannot run; firc adds no default route for router policies");
    }
    return t;
}

typedef struct {
    const char *prefix[FIRC_MARK_MAX_GROUPS];
    char id[FIRC_MARK_MAX_GROUPS][16];
    size_t n;
} tun_owners_t;

static void collect_tun_owners(void *ud, const firc_rtnl_field_t *v, size_t n)
{
    static const char *const prefixes[] = {FIRC_MARK_TUNNEL_OWNER, FIRC_MARK_DFB_OWNER};
    tun_owners_t *o = ud;
    for (size_t i = 0; i < n && o->n < FIRC_MARK_MAX_GROUPS; i++) {
        for (size_t k = 0; k < sizeof prefixes / sizeof prefixes[0]; k++) {
            size_t pl = strlen(prefixes[k]);
            if (strncmp(v[i].owner, prefixes[k], pl) == 0 && strlen(v[i].owner + pl) < sizeof o->id[0]) {
                o->prefix[o->n] = prefixes[k];
                snprintf(o->id[o->n++], sizeof o->id[0], "%s", v[i].owner + pl);
                break;
            }
        }
    }
}

static bool holds_field(const firc_tunrun_t *t, const char *prefix, const char *id)
{
    bool dfb = strcmp(prefix, FIRC_MARK_DFB_OWNER) == 0;
    if (!dfb && strcmp(prefix, FIRC_MARK_TUNNEL_OWNER) != 0) {
        return false;
    }
    for (size_t i = 0; i < t->cur.n; i++) {
        const firc_tunnet_uplink_t *u = dfb ? &t->dfb[i] : &t->up[i];
        if (u->mark != 0 && strcmp(t->cur.t[i].id, id) == 0) {
            return true;
        }
    }
    return find_drain(t, id, dfb) >= 0;
}

static void free_unheld_fields(firc_tunrun_t *t)
{
    tun_owners_t *o = calloc(1, sizeof *o);
    if (o == NULL) {
        return;
    }
    firc_rtnl_fields_now(t->r, collect_tun_owners, o);
    for (size_t i = 0; i < o->n; i++) {
        if (!holds_field(t, o->prefix[i], o->id[i])) {
            forget(t, o->prefix[i], o->id[i]);
        }
    }
    free(o);
}

static ssize_t find(const firc_tunnels_t *all, const char *id)
{
    for (size_t i = 0; i < all->n; i++) {
        if (strcmp(all->t[i].id, id) == 0) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static void keep(firc_tunrun_t *t, const firc_tunnel_t *nt, const firc_tunnels_t *want, firc_tunnet_uplink_t *u)
{
    firc_err_t err = firc_tunnet_uplink_refresh(t->r, nt, want, u);
    if (err != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, nt->device, "uplink route not rewritten: %s", firc_err_str(err));
    }
}

static void free_sendable(firc_tun_src_t *v, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free(v[i].link);
    }
    free(v);
}

static void free_one_sent(sent_t *x)
{
    free_sendable(x->src, x->n);
    free(x->row_of);
    firc_tun_nodes_free(&x->rows);
    memset(x, 0, sizeof *x);
}

static size_t fit_stdin(const firc_tunnel_t *tun, firc_tun_src_t *v, size_t k, firc_tun_nodes_t *nodes,
                        const size_t *row_of, size_t max)
{
    size_t total = 1;
    size_t keep = 0;
    while (keep < k && total + strlen(v[keep].link) + 1 <= max) {
        total += strlen(v[keep].link) + 1;
        keep++;
    }
    if (keep == k) {
        return k;
    }
    for (size_t p = keep; p < k; p++) {
        free(v[p].link);
        v[p].link = NULL;
        snprintf(nodes->v[row_of[p]].skip_reason, sizeof nodes->v[row_of[p]].skip_reason, "%s",
                 "over tunvless's 4 MiB node list");
    }
    firc_log_from(FIRC_LOG_WARN, tun->device, "node list over %zu bytes, %zu nodes kept, %zu left out", max, keep, k - keep);
    return keep;
}

static firc_err_t sendable(const firc_tunnel_t *tun, uint32_t mark, const firc_tun_body_t *bodies, size_t n_bodies,
                           size_t max, sent_t *out)
{
    firc_tun_nodes_t nodes;
    firc_err_t err = firc_tun_nodes_build(tun, mark, bodies, n_bodies, &nodes);
    if (err != FIRC_OK) {
        return err;
    }
    firc_tun_src_t *v = calloc(nodes.n + 1, sizeof *v);
    size_t *row_of = calloc(nodes.n + 1, sizeof *row_of);
    if (v == NULL || row_of == NULL) {
        free(v);
        free(row_of);
        firc_tun_nodes_free(&nodes);
        return FIRC_ERR_NOMEM;
    }
    size_t k = 0;
    for (size_t i = 0; i < nodes.n; i++) {
        if (nodes.v[i].link != NULL) {
            v[k].kind = FIRC_TUN_SRC_LINK;
            v[k].link = nodes.v[i].link;
            nodes.v[i].link = NULL;
            row_of[k] = i;
            k++;
        }
    }
    k = fit_stdin(tun, v, k, &nodes, row_of, max);
    out->src = v;
    out->row_of = row_of;
    out->n = k;
    out->have = true;
    out->rows = nodes;
    return FIRC_OK;
}

static void want_subs(firc_tunrun_t *t)
{
    size_t n = t->cur.n;
    firc_tunnel_t *view = calloc(n + 1, sizeof *view);
    uint32_t *marks = calloc(n + 1, sizeof *marks);
    if (view == NULL || marks == NULL) {
        free(view);
        free(marks);
        FIRC_WARN("tunnels: out of memory, the subscriptions to fetch are not updated");
        return;
    }
    for (size_t i = 0; i < n; i++) {
        view[i] = t->cur.t[i];
        view[i].enable = view[i].enable && t->ok[i];
        marks[i] = t->ok[i] ? t->up[i].mark : 0;
    }
    firc_tunnels_t sel = {.t = view, .n = n};
    firc_tunsubs_want(t->subs, &sel, marks);
    free(view);
    free(marks);
}

static void mark_syn(firc_tunrun_t *t)
{
    for (size_t i = 0; i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        firc_tun_status_t cls = !tun->enable ? FIRC_TUN_ST_OFF
                                : !t->ok[i]  ? FIRC_TUN_ST_UPLINK_DOWN
                                : t->waiting[i] ? FIRC_TUN_ST_WAITING
                                                : FIRC_TUN_ST_STARTING;
        if (cls != t->ext[i].syn || t->ext[i].syn_since == 0) {
            t->ext[i].syn = cls;
            t->ext[i].syn_since = mono_ms();
        }
    }
}

static void svc_rehand(firc_tunrun_t *t);

static firc_err_t push(firc_tunrun_t *t, bool want)
{
    size_t n = t->cur.n;
    firc_tunnel_t *run = calloc(n + 1, sizeof *run);
    uint32_t *marks = calloc(n + 1, sizeof *marks);
    uint32_t *dfb_marks = calloc(n + 1, sizeof *dfb_marks);
    if (run == NULL || marks == NULL || dfb_marks == NULL) {
        free(run);
        free(marks);
        free(dfb_marks);
        return FIRC_ERR_NOMEM;
    }
    if (want && t->subs != NULL) {
        want_subs(t);
    }
    size_t n_bodies = 0;
    const firc_tun_body_t *bodies = firc_tunsubs_bodies(t->subs, &n_bodies);
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        if (!t->ok[i]) {
            note_nodes(t, tun, true);
            continue;
        }
        uint32_t mark = t->up[i].mark;
        sent_t fresh = {0};
        firc_err_t err = sendable(tun, mark, bodies, n_bodies, t->list_max, &fresh);
        if (err != FIRC_OK) {
            firc_log_from(FIRC_LOG_ERROR, tun->device, "node list not built: %s", firc_err_str(err));
        } else {
            forget_moved_checks(&t->ext[i].checks, &t->sent[i], &fresh);
            free_one_sent(&t->sent[i]);
            t->sent[i] = fresh;
            prune(&t->ext[i].downs, &t->sent[i]);
            prune(&t->ext[i].acts, &t->sent[i]);
            prune(&t->ext[i].v6s, &t->sent[i]);
        }
        if (tun->enable && !tun->desync && t->sent[i].n == 0) {
            note_nodes(t, tun, true);
            if (!t->waiting[i]) {
                firc_log_from(FIRC_LOG_INFO, tun->device, "no nodes to use yet");
                t->waiting[i] = true;
            }
            continue;
        }
        t->waiting[i] = false;
        run[k] = *tun;
        run[k].src = t->sent[i].src;
        run[k].n_src = t->sent[i].n;
        marks[k] = mark;
        dfb_marks[k] = t->dfb[i].mark;
        k++;
    }
    firc_tunnels_t sel = {.t = run, .n = k};
    t->pushing = true;
    firc_err_t rc = firc_tunsup_apply(t->sup, &sel, marks, dfb_marks);
    t->pushing = false;
    if (rc != FIRC_OK) {
        FIRC_ERROR("tunnels: not every tunnel could be started: %s", firc_err_str(rc));
    }
    svc_rehand(t);
    free(run);
    free(marks);
    free(dfb_marks);
    mark_syn(t);
    for (size_t i = 0; i < n; i++) {
        refresh_inbounds(t, i);
    }
    routes_sync(t, true);
    return rc;
}

static void free_sent(sent_t *v, size_t n)
{
    for (size_t i = 0; v != NULL && i < n; i++) {
        free_one_sent(&v[i]);
    }
    free(v);
}

static void free_ext(ext_t *v, size_t n)
{
    for (size_t i = 0; v != NULL && i < n; i++) {
        free(v[i].downs.v);
        free(v[i].acts.v);
        free(v[i].v6s.v);
        free(v[i].checks.v);
        free(v[i].sent_in);
    }
    free(v);
}

static void sync_tunnels(firc_tunrun_t *t)
{
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP];
    firc_tunnels_names(&t->cur, names);
    bool desync[FIRC_KTCP_DEVICES] = {false};
    for (size_t i = 0; i < t->cur.n; i++) {
        int n = firc_tunnel_index(&t->cur.t[i]);
        if (n >= 0 && n < FIRC_KTCP_DEVICES) {
            desync[n] = t->cur.t[i].desync;
        }
    }
    bool changed = memcmp(names, t->names, sizeof names) != 0 || memcmp(desync, t->desync, sizeof desync) != 0;
    memcpy(t->names, names, sizeof names);
    memcpy(t->desync, desync, sizeof desync);
    for (int dev = 0; dev < FIRC_KTCP_DEVICES; dev++) {
        if (!desync[dev]) {
            lost_clear(t, dev);
        }
        bool kept = false;
        for (size_t i = 0; i < t->cur.n && t->ports[dev] != 0 && !kept; i++) {
            kept = firc_tunnel_tcp_port(&t->cur.t[i]) == t->ports[dev];
        }
        if (t->ports[dev] != 0 && !kept) {
            t->ports[dev] = 0;
            t->v6[dev] = false;
            t->drifts[dev] = 0;
            changed = true;
        }
    }
    if (changed) {
        publish(t);
    }
}

static void remap_ib(ext_t *x, const firc_tunnel_t *was, const firc_tunnel_t *now)
{
    ib_t old[FIRC_TUN_MAX_INBOUNDS];
    memcpy(old, x->ib, sizeof old);
    memset(x->ib, 0, sizeof x->ib);
    for (size_t k = 0; k < now->n_inb; k++) {
        for (size_t j = 0; j < was->n_inb; j++) {
            const firc_tun_inbound_t *a = &was->inb[j];
            const firc_tun_inbound_t *b = &now->inb[k];
            if (a->port == b->port && strcmp(a->listen, b->listen) == 0) {
                x->ib[k] = old[j];
                if (strcmp(a->node, b->node) != 0) {
                    x->ib[k].verdict = IB_OK;
                }
                break;
            }
        }
    }
}

static bool plan_wants(const firc_tunnels_t *want, firc_opkgtun_want_t w[OPKG_N], bool named[OPKG_N])
{
    memset(w, 0, OPKG_N * sizeof *w);
    memset(named, 0, OPKG_N * sizeof *named);
    for (size_t i = 0; i < want->n; i++) {
        const firc_tunnel_t *tun = &want->t[i];
        int n = opkg_n(tun->device);
        if (n < 0) {
            continue;
        }
        char *desc = firc_opkgtun_description(tun->id, tun->description);
        if (desc == NULL) {
            firc_log_from(FIRC_LOG_ERROR, tun->device,
                          "tunnel %s: its id and description do not fit the router's record; nothing applied",
                          tun->id);
            return false;
        }
        firc_opkgtun_want_t *x = &w[n];
        memset(x, 0, sizeof *x);
        snprintf(x->name, sizeof x->name, "OpkgTun%u", (unsigned)n % OPKG_N);
        snprintf(x->device, sizeof x->device, "%s", tun->device);
        x->n = n;
        snprintf(x->mark, sizeof x->mark, "firc:%s", tun->id);
        snprintf(x->desc, sizeof x->desc, "%s", desc);
        x->present = true;
        x->up = tun->enable;
        x->policies = tun->router_policies;
        free(desc);
        named[n] = true;
    }
    return true;
}

static void record_wants(firc_tunrun_t *t, const firc_opkgtun_want_t w[OPKG_N], const bool named[OPKG_N],
                         const bool edited[OPKG_N])
{
    bool used[OPKG_N] = {false};
    for (size_t i = 0; i < t->cur.n; i++) {
        int n = firc_tunnel_index(&t->cur.t[i]);
        if (n >= 0 && n < OPKG_N) {
            used[n] = true;
        }
    }
    for (int n = 0; n < OPKG_N; n++) {
        orec_t *o = &t->orec[n];
        if (!used[n]) {
            o->waiting = false;
        }
        if (named[n]) {
            const firc_tunnel_t *tun = firc_tunnels_by_device(&t->cur, w[n].device);
            if (!o->named || o->w.up != w[n].up) {
                o->turn++;
            }
            if (!o->named || strcmp(o->w.mark, w[n].mark) != 0 || tun == NULL || !tun->enable || tun->desync) {
                o->no_nodes = false;
                o->withdrawn = false;
            }
            o->w = w[n];
            o->w.recheck = o->recheck;
            o->w.turn = o->turn;
            o->named = true;
            o->removing = false;
            o->route_ok = o->route_ok && w[n].policies && tun != NULL && tun->enable;
            if (!w[n].policies || tun == NULL || !tun->opkg_health) {
                o->withdrawn = false;
            } else {
                (void)withdraw_due(o, tun, t->now());
            }
            if (edited[n]) {
                o->latched = false;
                o->n_flaps = 0;
            }
            if (!w[n].policies) {
                o->live = false;
                o->tripped = false;
                o->other = false;
            }
        } else {
            if (o->named && o->w.policies) {
                FIRC_WARN("tunnels: OpkgTun%d was removed; router policies that used it no longer have it", n);
            }
            o->removing = o->removing || o->named;
            o->named = false;
            o->route_ok = false;
            o->checked = 0;
            o->live = false;
            o->tripped = false;
            o->cut = false;
        }
    }
    send_wants(t);
}

firc_err_t firc_tunrun_apply(firc_tunrun_t *t, firc_tunnels_t *want)
{
    if (t->stopped) {
        return FIRC_ERR_STATE;
    }
    firc_opkgtun_want_t planned[OPKG_N];
    bool named[OPKG_N];
    if (!plan_wants(want, planned, named)) {
        return FIRC_ERR_INVAL;
    }
    sample_traffic(t);
    size_t n = want->n;
    firc_tunnet_uplink_t *up = calloc(n + 1, sizeof *up);
    firc_tunnet_uplink_t *dfb = calloc(n + 1, sizeof *dfb);
    bool *ok = calloc(n + 1, sizeof *ok);
    bool *kept = calloc(t->cur.n + 1, sizeof *kept);
    sent_t *sent = calloc(n + 1, sizeof *sent);
    bool *waiting = calloc(n + 1, sizeof *waiting);
    ext_t *ext = calloc(n + 1, sizeof *ext);
    if (up == NULL || dfb == NULL || ok == NULL || kept == NULL || sent == NULL || waiting == NULL || ext == NULL) {
        free(up);
        free(dfb);
        free(ok);
        free(kept);
        free(sent);
        free(waiting);
        free(ext);
        return FIRC_ERR_NOMEM;
    }
    bool edited[OPKG_N];
    for (int k = 0; k < OPKG_N; k++) {
        edited[k] = true;
    }
    for (size_t i = 0; i < n; i++) {
        int k = opkg_n(want->t[i].device);
        const firc_tunnel_t *was = k >= 0 ? firc_tunnels_by_device(&t->cur, want->t[i].device) : NULL;
        if (k >= 0 && was != NULL && strcmp(was->id, want->t[i].id) == 0 && firc_tunnel_same_argv(was, &want->t[i]) &&
            strcmp(was->description, want->t[i].description) == 0 &&
            was->router_policies == want->t[i].router_policies) {
            edited[k] = false;
        }
    }
    for (size_t i = 0; i < n; i++) {
        const firc_tunnel_t *nt = &want->t[i];
        ssize_t j = find(&t->cur, nt->id);
        bool need = needs_uplink(nt);
        if (j >= 0) {
            kept[j] = true;
            sent[i] = t->sent[j];
            memset(&t->sent[j], 0, sizeof t->sent[j]);
            waiting[i] = t->waiting[j];
            ext[i] = t->ext[j];
            memset(&t->ext[j], 0, sizeof t->ext[j]);
            remap_ib(&ext[i], &t->cur.t[j], nt);
            if (t->up[j].mark != 0) {
                if (need) {
                    up[i] = t->up[j];
                    memset(&t->up[j], 0, sizeof t->up[j]);
                    keep(t, nt, want, &up[i]);
                } else {
                    drain(t, nt, &t->up[j], false);
                }
                ok[i] = true;
                continue;
            }
        }
        if (!need) {
            ok[i] = true;
            continue;
        }
        ssize_t d = find_drain(t, nt->id, false);
        if (d >= 0) {
            up[i] = t->drains[d].u;
            drop_drain(t, (size_t)d);
            keep(t, nt, want, &up[i]);
            ok[i] = true;
            continue;
        }
        firc_err_t err = firc_tunnet_uplink_apply(t->r, t->start, nt, want, &up[i]);
        if (err != FIRC_OK) {
            if (up[i].mark != 0) {
                remove_uplink(t, nt->device, &up[i]);
            }
            memset(&up[i], 0, sizeof up[i]);
            forget(t, FIRC_MARK_TUNNEL_OWNER, nt->id);
            firc_log_from(FIRC_LOG_ERROR, nt->device, "not started, its uplink could not be set up (%s)",
                          firc_err_str(err));
            continue;
        }
        ok[i] = true;
    }
    for (size_t i = 0; i < n; i++) {
        const firc_tunnel_t *nt = &want->t[i];
        ssize_t j = find(&t->cur, nt->id);
        if (j < 0) {
            ext[i].dfb_sent = -1;
        }
        bool need = needs_dfb(nt);
        if (j >= 0 && t->dfb[j].mark != 0) {
            if (need) {
                dfb[i] = t->dfb[j];
                memset(&t->dfb[j], 0, sizeof t->dfb[j]);
                if (strcmp(t->cur.t[j].desync_fallback, nt->desync_fallback) != 0) {
                    ext[i].dfb_reset = true;
                }
            } else {
                drain(t, nt, &t->dfb[j], true);
            }
            continue;
        }
        if (!need) {
            continue;
        }
        ssize_t d = find_drain(t, nt->id, true);
        if (d >= 0) {
            dfb[i] = t->drains[d].u;
            drop_drain(t, (size_t)d);
            continue;
        }
        firc_err_t err = firc_tunnet_dfb_apply(t->r, t->start, nt->id, &dfb[i]);
        if (err != FIRC_OK) {
            if (dfb[i].mark != 0) {
                remove_uplink(t, nt->device, &dfb[i]);
            }
            memset(&dfb[i], 0, sizeof dfb[i]);
            forget(t, FIRC_MARK_DFB_OWNER, nt->id);
            firc_log_from(FIRC_LOG_ERROR, nt->device, "desync fallback not set up (%s), the tunnel runs without it",
                          firc_err_str(err));
        }
    }
    for (size_t j = 0; j < t->cur.n; j++) {
        if (!kept[j] && t->up[j].mark != 0) {
            drain(t, &t->cur.t[j], &t->up[j], false);
        } else if (!kept[j] && find_drain(t, t->cur.t[j].id, false) < 0) {
            forget(t, FIRC_MARK_TUNNEL_OWNER, t->cur.t[j].id);
        }
        if (!kept[j] && t->dfb[j].mark != 0) {
            drain(t, &t->cur.t[j], &t->dfb[j], true);
        }
    }
    free_sent(t->sent, t->cur.n);
    free_ext(t->ext, t->cur.n);
    firc_tunnels_free(&t->cur);
    free(t->up);
    free(t->dfb);
    free(t->ok);
    free(t->waiting);
    t->cur = *want;
    t->up = up;
    t->dfb = dfb;
    t->ok = ok;
    t->sent = sent;
    t->waiting = waiting;
    t->ext = ext;
    want->t = NULL;
    want->n = 0;
    firc_tuntraffic_keep(t->traffic, &t->cur);
    sample_traffic(t);
    sync_tunnels(t);
    free_unheld_fields(t);
    record_wants(t, planned, named, edited);
    t->applied = true;
    via_apply(t);
    firc_err_t rc = push(t, true);
    firc_tunsubs_sweep(t->subs, &t->cur);
    for (size_t i = 0; i < t->cur.n; i++) {
        show_uplink(t, i);
    }
    free(kept);
    firc_tunrun_svc_refresh(t);
    return rc;
}

static void detach_router(firc_tunrun_t *t)
{
    if (t->has_router && t->router.fd >= 0) {
        (void)firc_loop_del_fd(t->loop, t->router.fd);
    }
    t->has_router = false;
}

void firc_tunrun_set_router(firc_tunrun_t *t, const firc_tunrun_router_t *r)
{
    detach_router(t);
    if (r == NULL || t->stopped) {
        return;
    }
    t->router = *r;
    t->has_router = true;
    if (r->fd >= 0 && firc_loop_add_fd(t->loop, r->fd, EPOLLIN, on_router, t) != FIRC_OK) {
        FIRC_ERROR("tunnels: the router's records cannot be watched; opkgtun tunnels will not start");
        t->router.fd = -1;
    }
    send_wants(t);
}

firc_err_t firc_tunrun_start(firc_tunrun_t *t, firc_tunnels_t *want)
{
    firc_err_t err = want != NULL ? firc_tunrun_apply(t, want) : FIRC_ERR_NOENT;
    if (err == FIRC_OK && t->has_router) {
        t->router.sweep(t->router.ud);
    }
    if (!t->applied && !t->stopping && !t->stopped) {
        t->applied = true;
        via_apply(t);
    }
    return err;
}

void firc_tunrun_link(firc_tunrun_t *t, const char *device, bool up)
{
    if (t == NULL || t->stopped) {
        return;
    }
    routes_sync(t, true);
    if (!t->has_router) {
        return;
    }
    bool any = false;
    for (int n = 0; n < OPKG_N; n++) {
        orec_t *o = &t->orec[n];
        if (!o->named || !o->have_seen || o->seen.removing || o->seen.state == FIRC_OPKG_FOREIGN ||
            (device != NULL && (opkg_n(device) != n || o->w.up == up))) {
            continue;
        }
        o->w.recheck = ++o->recheck;
        any = true;
    }
    if (any) {
        send_wants(t);
    }
}

static bool router_pending(const orec_t *o)
{
    return !o->have_seen || o->seen.removing || o->seen.rechecked != o->recheck ||
           o->seen.state == FIRC_OPKG_PENDING;
}

static void router_status(const firc_tunrun_t *t, const firc_tunnel_t *tun, firc_tun_state_t *st)
{
    int n = firc_tunnel_index(tun);
    if (!t->has_router || n < 0 || n >= OPKG_N || st->status != FIRC_TUN_ST_STARTING || st->why[0] == 0) {
        return;
    }
    const orec_t *o = &t->orec[n];
    if (o->cut && firc_tundev_is_opkg(tun->device)) {
        st->status = FIRC_TUN_ST_ROUTER;
        snprintf(st->why, sizeof st->why, "%s", BOUND_TEXT);
        return;
    }
    if (o->removing) {
        if (o->have_seen && o->seen.removing && o->seen.state == FIRC_OPKG_FAILED && o->seen.error[0] != 0) {
            snprintf(st->why, sizeof st->why, "waiting for OpkgTun%d to be removed: %.100s", n, o->seen.error);
        } else {
            snprintf(st->why, sizeof st->why, "waiting for OpkgTun%d to be removed", n);
        }
        return;
    }
    if (!firc_tundev_is_opkg(tun->device)) {
        return;
    }
    st->status = FIRC_TUN_ST_ROUTER;
    if (!router_pending(o) && o->seen.error[0] != 0) {
        snprintf(st->why, sizeof st->why, "%s", o->seen.error);
    }
}

bool firc_tunrun_router_of(const firc_tunrun_t *t, const char *id, firc_opkgtun_seen_t *out)
{
    ssize_t i = id != NULL ? find(&t->cur, id) : -1;
    int n = i >= 0 ? opkg_n(t->cur.t[i].device) : -1;
    if (n < 0) {
        return false;
    }
    const orec_t *o = &t->orec[n];
    memset(out, 0, sizeof *out);
    if (o->have_seen && !o->seen.removing) {
        *out = o->seen;
    } else {
        out->state = FIRC_OPKG_PENDING;
    }
    if (o->latched || o->tripped) {
        out->policies = FIRC_OPKG_POL_FAILED;
        if (o->latched) {
            snprintf(out->pol_error, sizeof out->pol_error, LATCH_TEXT, o->w.name);
        } else if (o->cut) {
            snprintf(out->pol_error, sizeof out->pol_error, "%s", BOUND_TEXT);
        } else {
            snprintf(out->pol_error, sizeof out->pol_error, TRIP_TEXT, o->w.name);
        }
    }
    snprintf(out->name, sizeof out->name, "OpkgTun%u", (unsigned)n % OPKG_N);
    return true;
}

void firc_tunrun_set_subs(firc_tunrun_t *t, firc_tunsubs_t *subs)
{
    firc_tunsubs_on_done(t->subs, NULL, NULL);
    t->subs = subs;
    firc_tunsubs_on_done(subs, via_done, t);
    if (subs != NULL) {
        via_sync(t, false);
    }
}

void firc_tunrun_set_path(firc_tunrun_t *t, const char *path)
{
    t->path = path;
}

static void prune_keys(firc_tunrun_t *t)
{
    size_t n_bodies = 0;
    const firc_tun_body_t *bodies = firc_tunsubs_bodies(t->subs, &n_bodies);
    bool any = false;
    for (size_t i = 0; i < t->cur.n; i++) {
        firc_tunnel_t *tun = &t->cur.t[i];
        size_t dropped = 0;
        if (tun->enable && t->ok[i] &&
            firc_tun_nodes_prune(tun, t->up[i].mark, bodies, n_bodies, &dropped) == FIRC_OK && dropped > 0) {
            FIRC_INFO("tunnel %s: dropped %zu keys no source gives any more", tun->id, dropped);
            any = true;
        }
    }
    if (any && t->path != NULL && !firc_tunnels_file_unchanged(&t->cur, t->path)) {
        FIRC_WARN("tunnels.yaml changed on disk since it was loaded; stale node keys not removed, reload to apply");
    } else if (any && t->path != NULL) {
        firc_err_t err = firc_tunnels_save_file(&t->cur, t->path);
        if (err != FIRC_OK) {
            FIRC_ERROR("tunnels: %s not written: %s", t->path, firc_err_str(err));
        }
    }
}

void firc_tunrun_bodies_changed(void *ud)
{
    firc_tunrun_t *t = ud;
    if (t == NULL || t->stopped) {
        return;
    }
    prune_keys(t);
    (void)push(t, false);
}

size_t firc_tunrun_states(const firc_tunrun_t *t, firc_tun_state_t *out, size_t cap)
{
    firc_tun_state_t run[FIRC_TUN_MAX * 2];
    size_t n_run = firc_tunsup_states(t->sup, run, sizeof run / sizeof run[0]);
    if (n_run > sizeof run / sizeof run[0]) {
        n_run = sizeof run / sizeof run[0];
    }
    for (size_t i = 0; i < t->cur.n && i < cap; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        firc_tun_state_t *st = &out[i];
        memset(st, 0, sizeof *st);
        snprintf(st->id, sizeof st->id, "%s", tun->id);
        snprintf(st->device, sizeof st->device, "%s", tun->device);
        st->status = t->ext[i].syn;
        st->since_ms = t->ext[i].syn_since;
        st->uplink_ok = !needs_uplink(tun) || (t->ok[i] && t->up[i].routed);
        int dev = firc_tunnel_ktcp_dev(tun);
        uint16_t port = dev < 0 || t->ktcp_unusable ? 0 : t->ports[dev];
        st->tcp_port = port;
        if (t->ext[i].syn != FIRC_TUN_ST_UPLINK_DOWN && t->ext[i].syn != FIRC_TUN_ST_WAITING) {
            st->status = FIRC_TUN_ST_OFF;
            for (size_t k = 0; k < n_run; k++) {
                if (strcmp(run[k].id, tun->id) == 0) {
                    *st = run[k];
                    st->tcp_port = port;
                    router_status(t, tun, st);
                    break;
                }
            }
        }
        st->n_ib = tun->n_inb;
        for (size_t k = 0; k < tun->n_inb; k++) {
            const ib_t *s = &t->ext[i].ib[k];
            st->ib[k].port = tun->inb[k].port;
            memcpy(st->ib[k].state, s->state, sizeof st->ib[k].state);
            memcpy(st->ib[k].why, s->why, sizeof st->ib[k].why);
            st->ib[k].rx = s->rx;
            st->ib[k].tx = s->tx;
        }
    }
    return t->cur.n;
}

bool firc_tunrun_is_desync_device(const firc_tunrun_t *t, const char *device)
{
    const firc_tunnel_t *tun = t != NULL ? firc_tunnels_by_device(&t->cur, device) : NULL;
    return tun != NULL && tun->desync;
}

bool firc_tunrun_device_down(const firc_tunrun_t *t, const char *device)
{
    if (device == NULL) {
        return false;
    }
    firc_tun_state_t st[FIRC_TUN_MAX];
    size_t n = firc_tunrun_states(t, st, FIRC_TUN_MAX);
    for (size_t i = 0; i < n && i < FIRC_TUN_MAX; i++) {
        if (strcmp(st[i].device, device) == 0) {
            return st[i].status != FIRC_TUN_ST_UP;
        }
    }
    return false;
}

bool firc_tunrun_device_starting(const firc_tunrun_t *t, const char *device, int64_t *since_ms)
{
    if (device == NULL) {
        return false;
    }
    firc_tun_state_t st[FIRC_TUN_MAX];
    size_t n = firc_tunrun_states(t, st, FIRC_TUN_MAX);
    for (size_t i = 0; i < n && i < FIRC_TUN_MAX; i++) {
        if (strcmp(st[i].device, device) != 0) {
            continue;
        }
        int k = opkg_n(device);
        bool pending = st[i].status == FIRC_TUN_ST_ROUTER && k >= 0 && router_pending(&t->orec[k]);
        if (st[i].status != FIRC_TUN_ST_STARTING && st[i].status != FIRC_TUN_ST_WAITING && !pending) {
            return false;
        }
        *since_ms = st[i].since_ms;
        return true;
    }
    return false;
}

const firc_tunnels_t *firc_tunrun_config(const firc_tunrun_t *t)
{
    return &t->cur;
}

firc_err_t firc_tunrun_restart(firc_tunrun_t *t, const char *id)
{
    if (t->stopped || find(&t->cur, id) < 0) {
        return FIRC_ERR_NOENT;
    }
    firc_err_t err = restart_child(t, id);
    return err == FIRC_ERR_NOENT ? FIRC_ERR_STATE : err;
}

size_t firc_tunrun_restart_desync(firc_tunrun_t *t)
{
    size_t n = 0;
    for (size_t i = 0; i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        if (tun->desync && firc_tunsup_has_child(t->sup, tun->id) &&
            restart_child(t, tun->id) == FIRC_OK) {
            n++;
        }
    }
    return n;
}

void firc_tunrun_desync_order(firc_tunrun_t *t)
{
    for (size_t i = 0; i < t->cur.n; i++) {
        (void)firc_tunsup_command(t->sup, t->cur.t[i].id, FIRC_TUN_CMD_ORDER, NULL, 0, NULL, 0);
    }
}

size_t firc_tunrun_desync_own(const firc_tunrun_t *t, firc_tunrun_own_t out[FIRC_TUN_MAX])
{
    size_t n = 0;
    for (size_t i = 0; i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        if (tun->desync && firc_tunsup_has_child(t->sup, tun->id)) {
            out[n].v = firc_tunsup_own(t->sup, tun->id, &out[n].n);
            n++;
        }
    }
    return n;
}

size_t firc_tunrun_desync_snapshot(const firc_tunrun_t *t, const char *id, firc_dsy_entry_t *out, size_t cap)
{
    return firc_tunsup_desync_snapshot(t->sup, id, out, cap, (int64_t)time(NULL));
}

size_t firc_tunrun_desync_count(const firc_tunrun_t *t, const char *id)
{
    return firc_tunsup_desync_count(t->sup, id);
}

bool firc_tunrun_desync_full(const firc_tunrun_t *t, const char *id)
{
    return firc_tunsup_desync_full(t->sup, id);
}

firc_err_t firc_tunrun_desync_clear(firc_tunrun_t *t, const char *id)
{
    if (t->stopped || find(&t->cur, id) < 0) {
        return FIRC_ERR_NOENT;
    }
    if (firc_tunsup_has_child(t->sup, id)) {
        return firc_tunsup_command(t->sup, id, FIRC_TUN_CMD_CLEAR, NULL, 0, NULL, 0);
    }
    char mem[PATH_MAX];
    if (!firc_tunnel_desync_path(id, mem, sizeof mem) || (unlink(mem) != 0 && errno != ENOENT)) {
        return FIRC_ERR_SYS;
    }
    return FIRC_OK;
}

firc_err_t firc_tunrun_desync_ask(firc_tunrun_t *t, const char *id, const char *forget, bool quic, firc_dsy_ask_fn fn,
                                  void *ud)
{
    if (t->stopped || find(&t->cur, id) < 0 || !firc_tunsup_has_child(t->sup, id)) {
        return FIRC_ERR_NOENT;
    }
    return firc_tunsup_desync_ask(t->sup, id, forget, quic, fn, ud);
}

firc_err_t firc_tunrun_flows_ask(firc_tunrun_t *t, const char *id, int wait_ms, firc_tun_flows_fn fn, void *ud)
{
    if (t->stopped || find(&t->cur, id) < 0 || !firc_tunsup_has_child(t->sup, id)) {
        return FIRC_ERR_NOENT;
    }
    return firc_tunsup_flows_ask(t->sup, id, wait_ms, fn, ud);
}

const firc_tun_node_t *firc_tunrun_node_at(const firc_tunrun_t *t, const char *id, int pos)
{
    ssize_t i = find(&t->cur, id);
    if (i < 0 || pos < 0 || (size_t)pos >= t->sent[i].n || t->sent[i].row_of == NULL) {
        return NULL;
    }
    return &t->sent[i].rows.v[t->sent[i].row_of[pos]];
}

uint64_t firc_tunrun_start_seq(const firc_tunrun_t *t)
{
    return firc_tunsup_start_seq(t->sup);
}

uint64_t firc_tunrun_started(const firc_tunrun_t *t, const char *id)
{
    return firc_tunsup_started(t->sup, id);
}

uint64_t firc_tunrun_updated(const firc_tunrun_t *t, const char *id)
{
    return firc_tunsup_updated(t->sup, id);
}

const firc_tun_nodes_t *firc_tunrun_nodes(const firc_tunrun_t *t, const char *id)
{
    ssize_t i = find(&t->cur, id);
    if (i < 0 || !t->sent[i].have) {
        return NULL;
    }
    return &t->sent[i].rows;
}

bool firc_tunrun_node_down(const firc_tunrun_t *t, const char *id, const char *key, int64_t *since_ms)
{
    ssize_t i = find(&t->cur, id);
    const down_t *d = i < 0 ? NULL : key_find(&t->ext[i].downs, key);
    if (d == NULL) {
        return false;
    }
    *since_ms = d->since;
    return true;
}

void firc_tunrun_node_answered(firc_tunrun_t *t, const char *id, const char *key)
{
    ssize_t i = find(&t->cur, id);
    if (i >= 0) {
        key_del(&t->ext[i].downs, key);
    }
}

void firc_tunrun_wake(firc_tunrun_t *t, const char *id, const char *const *links, size_t n)
{
    if (n == 0 || !firc_tunsup_ready(t->sup, id)) {
        return;
    }
    size_t len = 0;
    for (size_t i = 0; i < n; i++) {
        len += strlen(links[i]) + 1;
    }
    char *text = malloc(len + 1);
    if (text == NULL) {
        FIRC_WARN("tunnels: out of memory, %s not woken", id);
        return;
    }
    size_t at = 0;
    for (size_t i = 0; i < n; i++) {
        size_t l = strlen(links[i]);
        memcpy(text + at, links[i], l);
        text[at + l] = '\n';
        at += l + 1;
    }
    firc_err_t err = firc_tunsup_command(t->sup, id, FIRC_TUN_CMD_WAKE, text, len, NULL, 0);
    free(text);
    if (err != FIRC_OK) {
        FIRC_WARN("tunnels: wake of %s not sent: %s", id, firc_err_str(err));
    }
}

static firc_err_t hand_send(firc_tunrun_t *t, size_t i)
{
    ext_t *x = &t->ext[i];
    const sent_t *v = &t->sent[i];
    const char *link = sent_link(v, x->hand_key);
    if (!x->hand_wait || link == NULL || !firc_tunsup_ready(t->sup, t->cur.t[i].id)) {
        return FIRC_OK;
    }
    x->hand_wait = false;
    if (link != v->src[0].link) {
        return FIRC_OK;
    }
    size_t len = strlen(link);
    char *text = malloc(len + 1);
    if (text == NULL) {
        return FIRC_ERR_NOMEM;
    }
    memcpy(text, link, len);
    text[len] = '\n';
    firc_err_t err = firc_tunsup_command(t->sup, t->cur.t[i].id, FIRC_TUN_CMD_FIRST, text, len + 1, NULL, 0);
    free(text);
    if (err != FIRC_OK) {
        FIRC_WARN("tunnels: first node of %s not sent: %s", t->cur.t[i].id, firc_err_str(err));
    }
    return err;
}

bool firc_tunrun_has_child(const firc_tunrun_t *t, const char *id)
{
    return !t->stopped && find(&t->cur, id) >= 0 && firc_tunsup_has_child(t->sup, id);
}

firc_err_t firc_tunrun_first(firc_tunrun_t *t, const char *id, const char *key)
{
    ssize_t i = find(&t->cur, id);
    if (i < 0 || t->ext == NULL) {
        return FIRC_ERR_STATE;
    }
    ext_t *x = &t->ext[i];
    snprintf(x->hand_key, sizeof x->hand_key, "%s", key);
    x->hand_done = false;
    x->hand_wait = true;
    return hand_send(t, (size_t)i);
}

bool firc_tunrun_node_active(const firc_tunrun_t *t, const char *id, const char *key)
{
    ssize_t i = find(&t->cur, id);
    return i >= 0 && key_find(&t->ext[i].acts, key) != NULL;
}

bool firc_tunrun_node_check(const firc_tunrun_t *t, const char *id, const char *key, firc_tun_check_t *out)
{
    ssize_t i = find(&t->cur, id);
    const chk_t *e = i >= 0 && t->ext != NULL ? check_find(&t->ext[i].checks, key) : NULL;
    if (e == NULL || !e->checked) {
        return false;
    }
    *out = e->c;
    return true;
}

bool firc_tunrun_node_hand(const firc_tunrun_t *t, const char *id, const char *key, firc_tun_check_t *out)
{
    ssize_t i = find(&t->cur, id);
    if (i < 0 || t->ext == NULL || !t->ext[i].hand_done || strcmp(t->ext[i].hand_key, key) != 0) {
        return false;
    }
    *out = t->ext[i].hand_c;
    return true;
}

bool firc_tunrun_node_speed(const firc_tunrun_t *t, const char *id, const char *key, firc_tun_speed_t *out)
{
    ssize_t i = find(&t->cur, id);
    const chk_t *e = i >= 0 && t->ext != NULL ? check_find(&t->ext[i].checks, key) : NULL;
    if (e == NULL || !e->measured) {
        return false;
    }
    *out = e->s;
    return true;
}

bool firc_tunrun_bandwidth(const firc_tunrun_t *t, const char *id, int64_t wall_s, firc_tun_bw_state_t *out)
{
    ssize_t i = find(&t->cur, id);
    if (i < 0 || t->ext == NULL || !t->ext[i].bw.have) {
        return false;
    }
    *out = t->ext[i].bw;
    if (!out->running && wall_s / 86400 > out->day) {
        out->spent = 0;
    }
    return true;
}

bool firc_tunrun_node_v6(const firc_tunrun_t *t, const char *id, const char *key)
{
    ssize_t i = find(&t->cur, id);
    return i >= 0 && key_find(&t->ext[i].v6s, key) != NULL;
}

bool firc_tunrun_mark_of(const firc_tunrun_t *t, const char *id, uint32_t *mark, bool *held)
{
    *mark = 0;
    *held = false;
    ssize_t i = find(&t->cur, id);
    if (i < 0) {
        return false;
    }
    *mark = t->up[i].mark;
    *held = *mark != 0 && firc_tunsup_holds(t->sup, id, *mark);
    return true;
}

bool firc_tunrun_fallback_up(const firc_tunrun_t *t, const char *id)
{
    ssize_t i = find(&t->cur, id);
    return i >= 0 && t->dfb[i].mark != 0 && t->ext[i].dfb_up;
}

static uint64_t stamp_keys(uint64_t h, const keys_t *k)
{
    h = firc_stamp_num(h, k->n);
    for (size_t i = 0; i < k->n; i++) {
        h = firc_stamp_str(h, k->v[i].key);
    }
    return h;
}

static uint64_t stamp_ext(uint64_t h, const ext_t *x)
{
    h = stamp_keys(stamp_keys(stamp_keys(h, &x->downs), &x->acts), &x->v6s);
    for (size_t i = 0; i < x->checks.n; i++) {
        const chk_t *e = &x->checks.v[i];
        h = firc_stamp_str(h, e->key);
        h = e->checked ? firc_tunstamp_check(h, &e->c) : firc_stamp_num(h, 0);
        h = e->measured ? firc_tunstamp_speed(h, &e->s) : firc_stamp_num(h, 0);
    }
    if (x->hand_done) {
        h = firc_stamp_num(firc_stamp_str(h, x->hand_key), (uint64_t)x->hand_c.at_ms);
    }
    return firc_tunstamp_bw(h, &x->bw);
}

static uint64_t stamp_subs(uint64_t h, const firc_tunrun_t *t, size_t i)
{
    const firc_tunnel_t *tun = &t->cur.t[i];
    for (size_t k = 0; t->subs != NULL && k < tun->n_src; k++) {
        const firc_tun_sub_t *sub = &tun->src[k].sub;
        firc_tun_sub_state_t ss;
        if (tun->src[k].kind != FIRC_TUN_SRC_SUB ||
            firc_tunsubs_state(t->subs, sub->url, t->up[i].mark, firc_tun_sub_sig(sub), &ss) == 0) {
            h = firc_stamp_num(h, 0);
            continue;
        }
        h = firc_tunstamp_sub(h, &ss);
    }
    return h;
}

uint64_t firc_tunrun_stamp(const firc_tunrun_t *t)
{
    firc_tun_state_t st[FIRC_TUN_MAX];
    size_t n = firc_tunrun_states(t, st, FIRC_TUN_MAX);
    uint64_t h = firc_stamp_bytes(FIRC_STAMP_START, t->cur.file_sha, sizeof t->cur.file_sha);
    for (size_t i = 0; i < n && i < FIRC_TUN_MAX; i++) {
        const char *id = t->cur.t[i].id;
        firc_opkgtun_seen_t r;
        h = firc_tunstamp_state(h, &st[i]);
        if (firc_tunrun_router_of(t, id, &r)) {
            h = firc_tunstamp_router(h, &r);
        }
        h = firc_stamp_num(h, firc_tunrun_fallback_up(t, id));
        const firc_tun_nodes_t *rows = firc_tunrun_nodes(t, id);
        for (size_t k = 0; rows != NULL && k < rows->n; k++) {
            h = firc_tunstamp_node(h, &rows->v[k]);
        }
        h = stamp_ext(h, &t->ext[i]);
        h = stamp_subs(h, t, i);
    }
    return h;
}

void firc_tunrun_refresh_uplinks(firc_tunrun_t *t, const char *ifname)
{
    if (t == NULL || t->stopped) {
        return;
    }
    for (size_t i = 0; i < t->cur.n; i++) {
        const char *dev = firc_tunnet_uplink_device(&t->cur.t[i], &t->cur);
        if (t->up[i].mark != 0 && dev != NULL && (ifname == NULL || strcmp(dev, ifname) == 0)) {
            refresh(t, i);
        }
    }
    routes_sync(t, true);
}

static bool own_device(const firc_tunrun_t *t, const char *iface)
{
    if (iface == NULL) {
        return false;
    }
    if (firc_tunnels_by_device(&t->cur, iface) != NULL) {
        return true;
    }
    int n = opkg_n(iface);
    return n >= 0 && (t->orec[n].removing || t->orec[n].gone);
}

void firc_tunrun_net_event(firc_tunrun_t *t, const char *iface)
{
    if (t == NULL || t->stopped || own_device(t, iface)) {
        return;
    }
    firc_tunsup_net_changed(t->sup);
}

static size_t mark_add(uint32_t *marks, size_t n, uint32_t mark)
{
    for (size_t i = 0; i < n; i++) {
        if (marks[i] == mark) {
            return n;
        }
    }
    marks[n] = mark;
    return n + 1;
}

static void forget_all(firc_tunrun_t *t)
{
    if (!t->has_forget || t->forget.forget_all == NULL) {
        return;
    }
    uint32_t *marks = calloc(t->n_drains + t->n_via + 1, sizeof *marks);
    if (marks == NULL) {
        FIRC_WARN("tunnels: out of memory, the fetch routes go before their DoH connections close");
        return;
    }
    size_t n = 0;
    for (size_t i = 0; i < t->n_drains; i++) {
        if (t->drains[i].via && t->drains[i].u.mark != 0 && !t->drains[i].holding) {
            n = mark_add(marks, n, t->drains[i].u.mark);
        }
    }
    for (size_t i = 0; i < t->n_via; i++) {
        if (t->via[i].r.mark != 0) {
            n = mark_add(marks, n, t->via[i].r.mark);
        }
    }
    if (n > 0) {
        t->forget.forget_all(t->forget.ud, marks, n);
    }
    free(marks);
}

void firc_tunrun_stop(firc_tunrun_t *t, int grace_ms)
{
    if (t == NULL || t->stopped) {
        return;
    }
    t->stopping = true;
    detach_router(t);
    if (t->watch_timer != 0) {
        (void)firc_loop_del_timer(t->loop, t->watch_timer);
        t->watch_timer = 0;
    }
    if (t->guard_timer != 0) {
        (void)firc_loop_del_timer(t->loop, t->guard_timer);
        t->guard_timer = 0;
    }
    sample_traffic(t);
    firc_tuntraffic_flush(t->traffic);
    firc_tunsup_stop(t->sup, grace_ms);
    forget_all(t);
    while (t->n_drains > 0) {
        release(t, t->n_drains - 1);
    }
    for (size_t i = 0; i < t->cur.n; i++) {
        remove_uplink(t, t->cur.t[i].device, &t->up[i]);
        remove_uplink(t, t->cur.t[i].device, &t->dfb[i]);
    }
    for (size_t i = 0; i < t->n_via; i++) {
        remove_via(t->via[i].target, t->r, &t->via[i].r);
    }
    t->stopped = true;
    say_fetch_routes(t);
}

void firc_tunrun_free(firc_tunrun_t *t)
{
    if (t == NULL) {
        return;
    }
    firc_tunrun_stop(t, 0);
    firc_tunsup_free(t->sup);
    pthread_mutex_lock(&t->box->mu);
    t->box->t = NULL;
    firc_tunrun_forgot_t *left = t->box->done;
    t->box->done = NULL;
    pthread_mutex_unlock(&t->box->mu);
    while (left != NULL) {
        firc_tunrun_forgot_t *next = left->next;
        free(left);
        left = next;
    }
    box_unref(t->box);
    free_sent(t->sent, t->cur.n);
    free_ext(t->ext, t->cur.n);
    firc_tunnels_free(&t->cur);
    firc_tuntraffic_free(t->traffic);
    free(t->up);
    free(t->dfb);
    free(t->ok);
    free(t->waiting);
    free(t->drains);
    free(t->via);
    free(t->list_targets);
    free_lan(t);
    for (size_t i = 0; i < t->n_svc; i++) {
        svc_t *e = &t->svc[i];
        for (size_t k = 0; k < e->n; k++) {
            free(e->url[k]);
        }
    }
    free(t->svc);
    free(t->lost);
    free(t);
}

void firc_tunrun_set_list_max_for_test(firc_tunrun_t *t, size_t bytes)
{
    t->list_max = bytes;
}

void firc_tunrun_set_via_forget(firc_tunrun_t *t, const firc_tunrun_via_forget_t *f)
{
    t->has_forget = f != NULL && f->forget != NULL;
    t->forget = t->has_forget ? *f : (firc_tunrun_via_forget_t){0};
}

static void via_forgotten(firc_tunrun_t *t, uint64_t token)
{
    if (t->stopped) {
        return;
    }
    for (size_t i = t->n_drains; i-- > 0;) {
        drain_t *d = &t->drains[i];
        if (!d->via || d->forget != token) {
            continue;
        }
        d->forget = 0;
        linger(t, i);
    }
    say_fetch_routes(t);
    after_release(t);
}

void firc_tunrun_set_via_listener(firc_tunrun_t *t, firc_tunrun_via_fn fn, void *ud)
{
    t->via_fn = fn;
    t->via_ud = ud;
    if (fn != NULL) {
        firc_tun_route_t *snap = via_snapshot(t);
        via_tell(t, snap);
        free(snap);
    }
}

void firc_tunrun_set_fetch_routes(firc_tunrun_t *t, firc_tunrun_fetch_routes_fn fn, void *ud)
{
    t->routes_fn = fn;
    t->routes_ud = ud;
    t->routes_said = fetch_routes(t);
    if (fn != NULL) {
        fn(t->routes_said, ud);
    }
}

void firc_tunrun_set_ktcp(firc_tunrun_t *t, const firc_tunrun_ktcp_t *k)
{
    t->has_k = k != NULL;
    if (k != NULL) {
        t->k = *k;
        publish(t);
    }
}

typedef struct {
    firc_ktcp_cmds_t per[FIRC_KTCP_DEVICES];
    const firc_tunnel_t *to[FIRC_KTCP_DEVICES];
    bool failed[FIRC_KTCP_DEVICES];
    const bool *v6;
} push_t;

static void delta_line(uint8_t dev, const firc_ip_t *fake, const firc_ip_t *real, void *ud)
{
    push_t *p = ud;
    if (dev < FIRC_KTCP_DEVICES && p->to[dev] != NULL && !p->failed[dev] && (fake->len == 4 || p->v6[dev]) &&
        firc_ktcp_line(&p->per[dev], fake, real) != FIRC_OK) {
        p->failed[dev] = true;
    }
}

static const firc_tunnel_t *live_with_port(const firc_tunrun_t *t, int dev)
{
    for (size_t i = 0; i < t->cur.n && t->ports[dev] != 0; i++) {
        if (firc_tunnel_ktcp_dev(&t->cur.t[i]) == dev && firc_tunsup_ready(t->sup, t->cur.t[i].id)) {
            return &t->cur.t[i];
        }
    }
    return NULL;
}

void firc_tunrun_map_pushed(firc_tunrun_t *t, const firc_ktcp_image_t *prev, const firc_ktcp_image_t *next)
{
    if (t->stopped) {
        return;
    }
    push_t *p = calloc(1, sizeof *p);
    if (p == NULL) {
        FIRC_WARN("tunnels: out of memory, address map changes not sent");
        return;
    }
    p->v6 = t->v6;
    bool any = false;
    for (int dev = 0; dev < FIRC_KTCP_DEVICES; dev++) {
        p->to[dev] = live_with_port(t, dev);
        any = any || p->to[dev] != NULL;
    }
    if (any) {
        firc_ktcp_image_diff(prev, next, delta_line, p);
    }
    for (int dev = 0; dev < FIRC_KTCP_DEVICES; dev++) {
        if (p->failed[dev]) {
            send_mapall(t, p->to[dev], dev, next);
        } else if (p->to[dev] != NULL) {
            send_cmds(t, p->to[dev], FIRC_TUN_CMD_MAP, &p->per[dev]);
        }
        firc_ktcp_cmds_free(&p->per[dev]);
    }
    free(p);
}

void firc_tunrun_pins_pushed(firc_tunrun_t *t, uint8_t dev, const firc_ktcp_cmds_t *c)
{
    for (size_t i = 0; !t->stopped && i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        if (tun->desync && firc_tunnel_index(tun) == dev && firc_tunsup_ready(t->sup, tun->id)) {
            if (t->pin_owed[dev] || send_cmds(t, tun, FIRC_TUN_CMD_PINS, c) == 0) {
                send_pinall(t, tun, dev);
            }
            return;
        }
    }
}

static int device_index(const firc_tunrun_t *t, const char *device)
{
    const firc_tunnel_t *tun = t != NULL ? firc_tunnels_by_device(&t->cur, device) : NULL;
    return tun != NULL ? firc_tunnel_index(tun) : -1;
}

bool firc_tunrun_pin_lost(const firc_tunrun_t *t, const char *device, const char *id, bool quic)
{
    int dev = device_index(t, device);
    return dev >= 0 && id != NULL && lost_has(t, dev, id, quic);
}

void firc_tunrun_pin_lost_for_test(firc_tunrun_t *t, const char *device, const char *id, bool quic)
{
    lost_add(t, device_index(t, device), id, quic);
}

void firc_tunrun_set_ktcp_usable(firc_tunrun_t *t, bool usable)
{
    t->ktcp_unusable = !usable;
}

void firc_tunrun_set_tcp_pool(firc_tunrun_t *t, const firc_ip_t *base, uint8_t len)
{
    firc_tunsup_set_tcp_pool(t->sup, base, len);
}

void firc_tunrun_set_check_url(firc_tunrun_t *t, const char *url)
{
    firc_tunsup_set_check_url(t->sup, url);
}

int firc_tunrun_close(firc_tunrun_t *t, uint8_t dev, const firc_nf_prefix_t *p, size_t n)
{
    const firc_tunnel_t *tun = t->stopped || dev >= FIRC_KTCP_DEVICES ? NULL : live_with_port(t, dev);
    if (tun == NULL) {
        return 0;
    }
    firc_ktcp_cmds_t c = {0};
    int sent = 0;
    if (firc_ktcp_close_cmd(p, n, t->v6[dev], &c) == FIRC_OK) {
        sent = send_cmds(t, tun, FIRC_TUN_CMD_CLOSE, &c);
    } else {
        firc_log_from(FIRC_LOG_WARN, tun->device, "out of memory, close not sent");
    }
    firc_ktcp_cmds_free(&c);
    return sent;
}

int firc_tunrun_set_watch_for_test(firc_tunrun_t *t, int64_t (*now_ms)(void), int period_ms)
{
    t->now = now_ms != NULL ? now_ms : mono_ms;
    if (t->watch_timer != 0) {
        (void)firc_loop_del_timer(t->loop, t->watch_timer);
    }
    if (firc_loop_add_timer(t->loop, (uint64_t)period_ms, (uint64_t)period_ms, on_watch, t, &t->watch_timer) != FIRC_OK) {
        t->watch_timer = 0;
    }
    return t->watch_timer;
}

bool firc_tunrun_ktcp_bytes(const firc_tunrun_t *t, const char *device, uint64_t *rx, uint64_t *tx)
{
    *rx = 0;
    *tx = 0;
    int n = t != NULL ? configured_index(t, device) : -1;
    if (n < 0 || n >= FIRC_KTCP_DEVICES) {
        return false;
    }
    *rx = t->kb_rx[n];
    *tx = t->kb_tx[n];
    return true;
}

void firc_tunrun_ktcp_bytes_add_for_test(firc_tunrun_t *t, const char *device, uint32_t rx, uint32_t tx)
{
    add_bytes(t, configured_index(t, device), rx, tx);
}

void firc_tunrun_set_traffic(firc_tunrun_t *t, const char *disk, const char *ram, const bool *on_disk,
                             const char *sysfs_net)
{
    firc_tuntraffic_free(t->traffic);
    t->traffic = firc_tuntraffic_new(disk, ram, t->now());
    t->traffic_on_disk = on_disk;
    t->sysfs_net = sysfs_net;
    if (t->traffic == NULL) {
        FIRC_WARN("tunnels: out of memory, traffic is not counted");
    }
}

firc_traffic_t firc_tunrun_traffic(const firc_tunrun_t *t, const char *id)
{
    return firc_tuntraffic_of(t->traffic, id, time(NULL));
}

void firc_tunrun_set_indextoname_for_test(char *(*fn)(unsigned index, char *name))
{
    g_indextoname = fn != NULL ? fn : if_indextoname;
}

void firc_tunrun_set_calloc_for_test(void *(*fn)(size_t n, size_t size))
{
    g_calloc = fn != NULL ? fn : calloc;
}

void firc_tunrun_set_list_again(firc_tunrun_t *t, firc_tunrun_list_again_fn fn, void *ud)
{
    t->list_again = fn;
    t->list_again_ud = ud;
}

void firc_tunrun_set_realloc_for_test(void *(*fn)(void *p, size_t n))
{
    g_realloc = fn != NULL ? fn : realloc;
}

static svc_t *svc_find(const firc_tunrun_t *t, const char *device)
{
    for (size_t i = 0; i < t->n_svc; i++) {
        if (strcmp(t->svc[i].device, device) == 0) {
            return &t->svc[i];
        }
    }
    return NULL;
}

static void svc_drop(firc_tunrun_t *t, svc_t *e)
{
    for (size_t k = 0; k < e->n; k++) {
        free(e->url[k]);
    }
    size_t i = (size_t)(e - t->svc);
    memmove(e, e + 1, (t->n_svc - i - 1) * sizeof *e);
    t->n_svc--;
}

static int svc_at(const svc_t *e, const char *url)
{
    for (size_t k = 0; e != NULL && k < e->n; k++) {
        if (strcmp(e->url[k], url) == 0) {
            return (int)k;
        }
    }
    return -1;
}

static bool svc_changed(const svc_t *e, const char *const *urls, size_t n)
{
    if (e->n != n) {
        return true;
    }
    for (size_t k = 0; k < n; k++) {
        if (strcmp(e->url[k], urls[k]) != 0) {
            return true;
        }
    }
    return false;
}

static bool svc_take(svc_t *e, const char *const *urls, size_t n)
{
    char *url[FIRC_TUN_SVC_MAX] = {0};
    int8_t st[FIRC_TUN_SVC_MAX] = {0};
    for (size_t k = 0; k < n; k++) {
        int was = svc_at(e, urls[k]);
        url[k] = strdup(urls[k]);
        st[k] = was >= 0 ? e->st[was] : -1;
        if (url[k] == NULL) {
            for (size_t j = 0; j < k; j++) {
                free(url[j]);
            }
            return false;
        }
    }
    for (size_t k = 0; k < e->n; k++) {
        free(e->url[k]);
    }
    memcpy(e->url, url, n * sizeof *url);
    memcpy(e->st, st, n * sizeof *st);
    e->n = n;
    return true;
}

static void svc_hand(firc_tunrun_t *t, const firc_tunnel_t *tun, const svc_t *e)
{
    firc_err_t err = firc_tunsup_set_svc(t->sup, tun->id, (const char *const *)e->url, e->n);
    if (err != FIRC_OK) {
        firc_log_from(err == FIRC_ERR_NOMEM ? FIRC_LOG_WARN : FIRC_LOG_DEBUG, tun->device,
                      "service URLs not handed over: %s", firc_err_str(err));
    }
}

static void svc_rehand(firc_tunrun_t *t)
{
    for (size_t i = 0; i < t->n_svc; i++) {
        const firc_tunnel_t *tun = firc_tunnels_by_device(&t->cur, t->svc[i].device);
        if (tun != NULL && !tun->desync) {
            svc_hand(t, tun, &t->svc[i]);
        }
    }
}

void firc_tunrun_set_svc(firc_tunrun_t *t, const char *device, const char *const *urls, size_t n)
{
    const firc_tunnel_t *tun = firc_tunnels_by_device(&t->cur, device);
    svc_t *e = svc_find(t, device);
    if (tun == NULL || tun->desync) {
        if (e != NULL) {
            svc_drop(t, e);
        }
        return;
    }
    if (e == NULL) {
        svc_t *grown = realloc(t->svc, (t->n_svc + 1) * sizeof *grown);
        if (grown == NULL) {
            firc_log_from(FIRC_LOG_WARN, device, "out of memory, its service URLs are not checked");
            return;
        }
        t->svc = grown;
        e = &t->svc[t->n_svc++];
        memset(e, 0, sizeof *e);
        snprintf(e->device, sizeof e->device, "%s", device);
    }
    bool over = n > FIRC_TUN_SVC_MAX;
    size_t k = over ? FIRC_TUN_SVC_MAX : n;
    bool changed = svc_changed(e, urls, k);
    if (changed && !svc_take(e, urls, k)) {
        firc_log_from(FIRC_LOG_WARN, device, "out of memory, its service URLs stay as they were");
        return;
    }
    if (over && (changed || !e->over)) {
        firc_log_from(FIRC_LOG_WARN, device, "more than %d service URLs; only the first %d are checked",
                      FIRC_TUN_SVC_MAX, FIRC_TUN_SVC_MAX);
    }
    e->over = over;
    svc_hand(t, tun, e);
}

void firc_tunrun_set_svc_interval(firc_tunrun_t *t, int seconds)
{
    firc_tunsup_set_svc_interval(t->sup, seconds);
}

int firc_tunrun_svc_state(const firc_tunrun_t *t, const char *device, const char *url)
{
    const firc_tunnel_t *tun = firc_tunnels_by_device(&t->cur, device);
    if (tun == NULL) {
        return -1;
    }
    if (tun->desync) {
        return -2;
    }
    const svc_t *e = svc_find(t, device);
    int k = svc_at(e, url);
    if (k < 0 || !firc_tunsup_has_child(t->sup, tun->id)) {
        return -1;
    }
    return e->st[k];
}

void firc_tunrun_on_svc(firc_tunrun_t *t, firc_tunrun_svc_fn cb, void *ud)
{
    t->svc_cb = cb;
    t->svc_cb_ud = ud;
}

void firc_tunrun_set_svc_source(firc_tunrun_t *t, firc_tunrun_svc_src_fn fn, void *ud)
{
    t->svc_src = fn;
    t->svc_src_ud = ud;
}

void firc_tunrun_svc_refresh(firc_tunrun_t *t)
{
    if (t->svc_src == NULL || t->stopped) {
        return;
    }
    for (size_t i = 0; i < t->n_svc;) {
        const firc_tunnel_t *tun = firc_tunnels_by_device(&t->cur, t->svc[i].device);
        if (tun == NULL || tun->desync) {
            svc_drop(t, &t->svc[i]);
        } else {
            i++;
        }
    }
    for (size_t i = 0; i < t->cur.n; i++) {
        const firc_tunnel_t *tun = &t->cur.t[i];
        if (tun->desync) {
            continue;
        }
        const char *urls[FIRC_TUN_SVC_MAX + 1];
        size_t n = t->svc_src(t->svc_src_ud, tun->device, urls, FIRC_TUN_SVC_MAX + 1);
        firc_tunrun_set_svc(t, tun->device, urls, n);
    }
}

static void svc_event(firc_tunrun_t *t, const firc_tun_state_t *st, const firc_tev_t *ev)
{
    svc_t *e = svc_find(t, st->device);
    int k = firc_check_url_ok(ev->svc_url) ? svc_at(e, ev->svc_url) : -1;
    if (k < 0) {
        firc_log_from(FIRC_LOG_DEBUG, st->device, "a result for a service URL it was not given is ignored");
        return;
    }
    e->st[k] = ev->svc_ok ? 1 : 0;
    if (t->svc_cb != NULL) {
        t->svc_cb(t->svc_cb_ud, st->device, ev->svc_url, ev->svc_ok ? 1 : 0);
    }
}

void firc_tunrun_set_via_hold_cap_for_test(firc_tunrun_t *t, int ms)
{
    t->via_hold_cap_ms = ms;
}

void firc_tunrun_set_local_saved(firc_tunrun_t *t, firc_tunrun_local_fn fn, void *ud)
{
    t->local_fn = fn;
    t->local_ud = ud;
    local_read(t);
}

void firc_tunrun_set_via_flows(firc_tunrun_t *t, firc_tunrun_flows_fn fn, void *ud)
{
    t->flows = fn;
    t->flows_ud = ud;
}

static bool same_list_targets(const firc_tunrun_t *t, const char (*targets)[22], size_t n)
{
    if (n != t->n_list_targets) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (strncmp(t->list_targets[i], targets[i], sizeof t->list_targets[i]) != 0) {
            return false;
        }
    }
    return true;
}

void firc_tunrun_set_list_targets(firc_tunrun_t *t, const char (*targets)[22], size_t n)
{
    if (!t->via_stale && same_list_targets(t, targets, n)) {
        return;
    }
    char(*copy)[22] = n > 0 ? g_calloc(n, sizeof *copy) : NULL;
    if (n > 0 && copy == NULL) {
        if (!t->list_oom_said) {
            FIRC_WARN("tunnels: out of memory, the fetch routes of the lists are not updated");
        }
        t->list_oom_said = true;
        t->list_owed = true;
        t->via_stale = true;
        return;
    }
    t->list_oom_said = false;
    for (size_t i = 0; i < n; i++) {
        snprintf(copy[i], sizeof copy[i], "%s", targets[i]);
    }
    free(t->list_targets);
    t->list_targets = copy;
    t->n_list_targets = n;
    if (t->applied && !t->stopping && !t->stopped) {
        via_apply(t);
    }
}

void firc_tunrun_set_via_busy(firc_tunrun_t *t, firc_tunrun_via_busy_fn fn, void *ud)
{
    t->via_busy = fn;
    t->via_busy_ud = ud;
}

void firc_tunrun_via_idle(firc_tunrun_t *t)
{
    via_done(t);
}
