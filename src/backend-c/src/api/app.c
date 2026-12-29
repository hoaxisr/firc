#include "firc/app.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/if.h>
#include <malloc.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <net/if.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "firc/keenetic_policy.h"
#include "firc/keenetic_rci.h"
#include "firc/mark.h"
#include "firc/json.h"
#include "firc/utf8.h"
#include "firc/hash.h"
#include "firc/atomic_write.h"
#include "firc/yamlio.h"
#include "firc/listcache.h"
#include "firc/listindex.h"
#include "firc/log.h"
#include "firc/logrep.h"
#include "firc/match.h"
#include "firc/misrouted.h"
#include "firc/dnat.h"
#include "firc/dscp.h"
#include "firc/mss.h"
#include "firc/keepmark.h"
#include "firc/localmark.h"
#include "firc/seal.h"
#include "firc/redir.h"
#include "firc/pool_reject.h"
#include "firc/ifacename.h"
#include "firc/rand.h"
#include "firc/taprules.h"
#include "firc/autolistcheck.h"
#include "firc/autolistrules.h"
#include "firc/autolistsvc.h"
#include "firc/ifcheck.h"
#include "firc/regdomain.h"

#define AL_ADDS_PER_HOUR 30
#define AL_RECHECK_HOSTS 32
#define AL_PTR_PER_MINUTE 30
#include "firc/tapwindow.h"
#include "firc/events.h"
#include "firc/recall.h"
#include "firc/netfilter_cleaner.h"
#include "firc/nfcommit.h"
#include "firc/purge.h"
#include "firc/rulesnap.h"
#include "firc/stamp.h"
#include "firc/sub_fetch.h"
#include "firc/sub_worker.h"
#include "firc/subparse.h"

enum { LIST_URL_CLIP = 200 };

#define FIRC_IFACE_NAME_CAP 16

/* a flow flush a pass must carry before it runs */
typedef struct nf_flush {
    uint32_t value; /* firc_mark_group_value(field) */
    firc_id_t owner;
    char owner_s[FIRC_ID_STR_LEN];
    char iface[64];
    int dev;
    uint64_t ticket;
    bool narrowed; /* owner's selector narrowed: paid even if routed again the same way */
    bool sweep;
    firc_nf_prefixes_t close;
    firc_nf_prefixes_t lost;
} nf_flush_t;

typedef enum { FLUSH_TEARDOWN, FLUSH_NARROWED, FLUSH_SWEEP } flush_kind_t;

typedef enum { WD_FLUSH, WD_UNCOND, WD_SWEEP } withdraw_kind_t;

typedef struct ct_wait {
    uint32_t value;
    firc_id_t owner;
    char owner_s[FIRC_ID_STR_LEN];
    char iface[64];
    uint8_t dev;
    int acks;
    uint32_t gen;
    withdraw_kind_t kind;
    bool sweep_lost;
    bool forget;
    uint64_t due_ms;
} ct_wait_t;

#define FIRC_APP_CLOSE_WAIT_MS 1000

typedef struct nf_held {
    firc_ipset_to_link_t *link;
    firc_id_t owner;
    uint64_t ticket;
} nf_held_t;

typedef struct set_rec {
    firc_id_t id;
    uint8_t family;
    bool live;
    bool failed;
    firc_err_t failed_err;
    firc_nf_print_t print;
    firc_nf_print_t failed_print;
    firc_nf_prefixes_t list;
} set_rec_t;

typedef struct set_job {
    firc_id_t id;
    uint8_t family;
    char live[FIRC_SET_NAME_MAX];
    char scratch[FIRC_SET_NAME_MAX];
    firc_nf_prefixes_t list;
    firc_nf_print_t print;
    bool done;
    bool torn;
    firc_err_t err;
} set_job_t;

typedef struct cf_group {
    firc_id_t id;
    char iface[FIRC_IFACE_NAME_CAP];
    uint32_t field;
    bool blocked;
    uint64_t tag;
} cf_group_t;

typedef struct {
    firc_id_t group;
    firc_id_t rule;
    bool has_rule;
    char id[FIRC_PIN_ID_CAP];
} clash_side_t;

typedef struct {
    char *name;
    clash_side_t *sides;
    size_t n;
    uint8_t dev;
    bool quic;
    bool resolved;
} pin_clash_t;

typedef struct {
    pin_clash_t *v;
    size_t n, cap;
    size_t unresolved;
} clash_list_t;

typedef struct {
    firc_id_t group;
    firc_id_t rule;
    size_t clash;
    size_t side;
} clash_key_t;

typedef struct {
    clash_key_t *keys;
    size_t n;
    bool stale;
} clash_index_t;

typedef struct staged_from {
    uint64_t snap_no;
    void *ids;
    size_t len;
} staged_from_t;

typedef struct redir_family {
    firc_xt_acl_t acl;
    bool acl_known, acl_fail_said, acl_all_said, lack_said, refused_said;
    bool off, staged;
} redir_family_t;

typedef struct redir_seen {
    firc_xt_acl_t skip[2];
    firc_ktcp_off_t off;
    bool v6;
} redir_seen_t;

struct firc_app {
    firc_lograte_t said_snapshot;
    firc_lograte_t said_pins;
    firc_lograte_t said_clash;
    firc_pin_table_t pins[FIRC_KTCP_DEVICES];
    size_t pin_walked;
    bool pins_current;
    char **pin_gone;
    size_t n_pin_gone, cap_pin_gone;
    clash_list_t clashes;
    clash_list_t *clash_into;
    clash_index_t *clash_idx;
    firc_pin_group_t *pin_groups_v;
    char (*pin_groups_ids)[FIRC_ID_STR_LEN];
    size_t pin_groups_cap;
    firc_ruleset_snapshot_t *pins_seen;
    bool pins_redo;
    bool owed_full_sweep; /* a failed-to-report full pass asked for one more; cleared by the next landed report */
    firc_config_t *cfg;
    firc_app_config_t saved; /* what firc.conf holds; cfg->app is what the daemon RUNS, read at run time */
    firc_ipt_t *ipt4;
    firc_ipt_t *ipt6;
    firc_rtnl_t *rtnl;
    firc_ct_t *ct;
    firc_setnl_t *sets;
    set_rec_t *set_recs;
    size_t n_set_recs;
    size_t cap_set_recs;
    char *sets_swept;
    uint64_t set_writes;
    uint64_t marks_swept;
    uint64_t marks_owed;
    int misrouted_timer;
    bool misrouted_retried;
    bool misrouted_asked;
    uint32_t misrouted_wait_ms;
    bool sweep_again;
    bool sweep_said;
    int set_retry_timer;
    uint32_t set_retry_ms;
    bool set_retry_due;
    firc_id_t *set_left;
    size_t n_set_left;
    size_t cap_set_left;
    firc_fakeip_t *pool;                /* borrowed, nullable; loop thread only */
    firc_loop_t *loop;                  /* borrowed, nullable */
    firc_dnsproxy_t *proxy;             /* borrowed, nullable */
    firc_doh_t *doh;
    firc_dot_t *dot;
    pthread_mutex_t snap_mu;
    firc_fakeip_snapshot_t *pool_snap;      /* owned */
    const firc_fakeip_snapshot_t *pass_snap;
    uint64_t pool_snap_no, pass_snap_no;
    staged_from_t dnat_from, image_from, image_next;
    firc_fakeip_snapshot_t **retired;
    size_t n_retired;
    firc_dns_pipeline_t *pipeline;
    firc_resolve_router_t *router;   /* borrowed, nullable */
    firc_kn_resolvers_t *resolvers;  /* borrowed, nullable */
    uint32_t start_idx;
    firc_nf_wans_t wans;
    firc_nf_nets_t nets;
    bool nets_full, no_addrtype_said, no_dscp_said;
    firc_kn_aliases_t levels;
    bool levels_known;
    firc_logrep_t wans_unread;
    bool running;

    firc_ruleset_t **rulesets;
    size_t n_rulesets;
    size_t cap_rulesets;

    firc_port_remap_t *port_remap; /* borrowed, nullable (main() owns it) */

    /* recursive: entry points can grow into nesting; lock/unlock is a no-op pair until a committer starts */
    pthread_mutex_t nf_mu;
    bool nf_mu_ready;
    uint64_t nf_enters; /* acquisitions of nf_mu through app_nf_enter, loop thread's only; test seam */
    firc_nfcommit_t *committer;
    uint64_t nf_change; /* moved on under nf_mu by every mutation that asks for a pass; a pass reads it once, at lock time */
    nf_flush_t *flushes; /* loop thread only, at most one entry per mark field (FIRC_MARK_MAX_GROUPS) */
    size_t n_flushes;
    size_t cap_flushes;
    ct_wait_t *waits;
    size_t n_waits;
    size_t cap_waits;
    int wait_timer;
    uint64_t wait_timer_at;
    int owed[FIRC_KTCP_DEVICES];
    uint32_t child_gen[FIRC_KTCP_DEVICES];
    nf_held_t *held;
    size_t n_held;
    size_t cap_held;

    firc_sub_worker_t *sub_worker;
    pthread_mutex_t sync_mu;
    firc_sub_event_t *sync_head;
    firc_sub_event_t *sync_tail;
    bool sync_wake_posted;
    uint64_t sync_seq_counter; /* monotonic across the app, not per list */
    uint64_t snapshots_built;
    uint64_t groups_saves;
    firc_app_sync_listener_fn sync_listener;
    void *sync_listener_ud;
    const char *config_path; /* borrowed; NULL means an applied sync writes no file */
    const char *lists_cache_dir;
    /* _Atomic/relaxed: committer reads it per pass while the loop writes it; a plain bool here is a data race */
    _Atomic bool tap_open;
    int64_t tap_ends_at;
    int64_t tap_started_ms; /* monotonic, for how long a stopped capture ran */
    int64_t tap_ends_mono; /* the real deadline, on a clock no NTP step moves; tap_ends_at is for printing only */
    int64_t tap_seconds; /* FIRC_CAPTURE_SECONDS, or a test's */
    uint64_t (*mono_ms)(void); /* a failed group's retry spacing */
    int64_t (*wall_s)(void);
    int retry_timer; /* the loop timer armed for the earliest due retry, 0 when none */
    uint64_t retry_timer_at;
    uint64_t retry_timer_delay;
    char tap_token[FIRC_TAP_TOKEN_CHARS + 1];
    int tap_timer; /* 0 when none: the deadline, armed on the loop */
    /* [0] new-connection socket, [1] ClientHello socket; loop-thread state, no lock needed */
    firc_nflog_t *(*tap_nflog_open)(uint16_t group, uint16_t copy_range);
    unsigned (*tap_iface_index)(const char *name);
    struct tap_reader {
        firc_app_t *app;
        firc_nflog_t *sock;
        int which;
    } tap_reader[2];
    char **tap_lan; /* capture's LAN interfaces, copied from app.link at start; read under nf_mu, like tap_open */
    size_t n_tap_lan;
    firc_tap_report_t *tap_report;
    firc_capture_last_t tap_last;
    bool tap_has_last;
    firc_tap_pool_t tap_pool;
    /* counted by the committer, folded into the report by the loop; atomic since the loop must not take nf_mu here */
    _Atomic uint32_t tap_failed_passes;
    uint32_t tap_failed_passes_seen; /* loop thread only */
    firc_devsel_policy_fn tap_policy;
    firc_devsel_device_fn tap_device;
    void *tap_resolver_ud;
    _Atomic bool al_on;
    char **al_lan;
    size_t n_al_lan;
    firc_autolist_svc_t *al_svc;
    const char *al_why_off;
    int64_t al_added[AL_ADDS_PER_HOUR];
    size_t al_added_at;
    bool al_cap_said;
    firc_al_cands_t *al_cands;
    firc_al_probes_t *al_probes;
    firc_autolist_check_t *al_check;
    uint64_t al_check_gen;
    char al_check_host[FIRC_AUTOLIST_NAME_MAX];
    bool al_check_recheck;
    bool al_check_by_domain;
    size_t al_recheck_from;
    int al_tick_timer;
    int al_recheck_timer;
    uint64_t al_recheck_ms;
    int64_t al_checked_at;
    bool al_wan_warning;
    bool al_wan_url_said;
    uint64_t al_switched_off, al_switched_on;
    firc_autolist_probe_fn al_probe;
    firc_ptr_t *al_ptr;
    int64_t al_ptr_sent[AL_PTR_PER_MINUTE];
    size_t al_ptr_sent_at;
    firc_app_tunnel_down_fn tunnel_down;
    void *tunnel_down_ud;
    firc_app_fetch_mark_fn fetch_mark;
    void *fetch_mark_ud;
    firc_app_route_listener_fn route_listener;
    void *route_listener_ud;
    void (*svc_listener)(void *ud);
    void *svc_listener_ud;
    firc_app_host_resolve_fn host_resolve;
    void *host_resolve_ud;
    firc_app_via_resolve_fn via_resolve;
    void *via_resolve_ud;
    unsigned resolve_budget_ms;
    struct via_entry *via;
    size_t n_via;
    struct {
        bool on;
        firc_id_t group_id;
        firc_id_t list_id;
        uint64_t seq;
        uint32_t field;
    } via_hold;
    void (*via_idle)(void *ud);
    void *via_idle_ud;
    firc_app_list_targets_fn list_targets;
    void *list_targets_ud;
    bool list_targets_owed;
    bool resolve_owed;
    bool dns_down;
    firc_app_ifaces_t ifaces;
    firc_app_dnsstats_fn dnsstats;
    void *dnsstats_ud;
    firc_ruleset_lookup_t lookup; /* filled after the rulesets exist; read on the loop thread when a selector renders */

    bool pass_refused;
    uint16_t ktcp_ports[FIRC_KTCP_DEVICES];
    bool ktcp_v6[FIRC_KTCP_DEVICES];
    bool desync[FIRC_KTCP_DEVICES];
    char tun_names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP];
    firc_ktcp_image_t pass_image;
    bool pass_image_same;
    firc_ktcp_image_t last_image;
    redir_family_t redir[2];
    redir_seen_t pass_redir, last_redir;
    firc_app_ktcp_sink_t ktcp_sink;
    bool ktcp_cap_said[FIRC_KTCP_DEVICES];
    bool mss_off[2], mss_staged[2], mss_refused_said, refused_v6;
    bool seal_off[2], seal_staged[2], seal_refused_said;
    bool local_off[2], local_staged[2], local_refused_said, local_wanted;
    atomic_bool local_saved[2];
    const char *refused_table;
    firc_ip_t reject_base[2]; /* the pool prefixes, for the FORWARD barrier */
    uint8_t reject_len[2];
    bool reject_has[2];
    firc_cftable_t *cf;
    firc_cfjobs_t *cf_jobs;
    cf_group_t *cf_groups;
    size_t n_cf_groups;
    size_t cap_cf_groups;
    uint64_t cf_tag;
    int cf_soon_timer;
    int grow_timer;
    bool grow_owed;
};

/* every entry point that mutates the registry or drives an iptables engine must hold this */
static void app_nf_enter(firc_app_t *app);
static bool ktcp_redirected(const firc_app_t *app, int dev);
static void app_nf_leave(firc_app_t *app);
static void cf_done(void *ud, const char *gid, unsigned fam, uint64_t tag, const firc_cfprobe_t *r, size_t n);
static void cf_check_soon(firc_app_t *app, const char *gid);
static void on_tap_readable(firc_loop_t *loop, int fd, uint32_t events, void *ud);
static void tap_reader_down(firc_app_t *app);
static void on_tap_deadline(firc_loop_t *loop, void *ud);
static firc_err_t capture_end(firc_app_t *app, const char *token, const char *how);
static void autolist_stop(firc_app_t *app);
static void report_committed(firc_app_t *app, uint64_t gen, bool full, uint64_t ticket, uint64_t marks,
                             firc_ktcp_image_t *image, const redir_seen_t *redir, bool sets_failed);
static const firc_fakeip_snapshot_t *rules_snapshot(void *ud);
static void pool_forget_group_id(firc_app_t *app, firc_id_t gid);
static void pool_drop_group_id(firc_app_t *app, firc_id_t gid);
static void firc_app_request_sync_missing_unlocked(firc_app_t *app); /* needed from inside app_nf_enter below */

firc_err_t firc_app_refresh_pool_snapshot(firc_app_t *app) {
    if (app == NULL) { return FIRC_ERR_INVAL; }
    firc_fakeip_snapshot_t *fresh = firc_fakeip_snapshot_take(app->pool);
    if (fresh == NULL && app->pool != NULL) { return FIRC_ERR_NOMEM; }

    pthread_mutex_lock(&app->snap_mu);
    firc_fakeip_snapshot_t *old = app->pool_snap;
    app->pool_snap = fresh;
    app->pool_snap_no++;
    bool in_use = old != NULL && old == app->pass_snap;
    if (in_use) {
        firc_fakeip_snapshot_t **grown =
            realloc(app->retired, (app->n_retired + 1) * sizeof(*grown));
        if (grown == NULL) {
            app->pool_snap = old;
            app->pool_snap_no--;
            pthread_mutex_unlock(&app->snap_mu);
            firc_fakeip_snapshot_free(fresh);
            return FIRC_ERR_NOMEM;
        }
        app->retired = grown;
        app->retired[app->n_retired++] = old;
        old = NULL;
    }
    pthread_mutex_unlock(&app->snap_mu);
    firc_fakeip_snapshot_free(old);
    return FIRC_OK;
}

/* a group edit never writes a chain without its chunk rules: a pass reads its own snapshot */
static const firc_fakeip_snapshot_t *rules_snapshot(void *ud) {
    return firc_app_rules_snapshot(ud);
}

const firc_fakeip_snapshot_t *firc_app_rules_snapshot(firc_app_t *app) {
    pthread_mutex_lock(&app->snap_mu);
    const firc_fakeip_snapshot_t *s = app->pass_snap != NULL ? app->pass_snap : app->pool_snap;
    pthread_mutex_unlock(&app->snap_mu);
    return s;
}

static uint64_t pass_snapshot_begin(firc_app_t *app) {
    pthread_mutex_lock(&app->snap_mu);
    app->pass_snap = app->pool_snap;
    app->pass_snap_no = app->pool_snap_no;
    uint64_t gen = firc_fakeip_snapshot_gen(app->pass_snap);
    pthread_mutex_unlock(&app->snap_mu);
    return gen;
}

static void pass_snapshot_end(firc_app_t *app) {
    pthread_mutex_lock(&app->snap_mu);
    app->pass_snap = NULL;
    firc_fakeip_snapshot_t **retired = app->retired;
    size_t n = app->n_retired;
    app->retired = NULL;
    app->n_retired = 0;
    pthread_mutex_unlock(&app->snap_mu);
    for (size_t i = 0; i < n; i++) { firc_fakeip_snapshot_free(retired[i]); }
    free(retired);
}

void firc_app_nf_enter(firc_app_t *app) { app_nf_enter(app); }
void firc_app_nf_leave(firc_app_t *app) { app_nf_leave(app); }

static void app_nf_enter(firc_app_t *app) {
    if (!app->nf_mu_ready) { return; }
    firc_nfcommit_interrupt(app->committer);
    pthread_mutex_lock(&app->nf_mu);
    app->nf_enters++;
}

static void app_nf_leave(firc_app_t *app) {
    if (!app->nf_mu_ready) { return; }
    pthread_mutex_unlock(&app->nf_mu);
}

static bool tunnel_dev_of(void *ud, const char *iface);

static firc_ruleset_deps_t ruleset_deps(firc_app_t *app) {
    firc_ruleset_deps_t deps = {
        .ipt4 = app->ipt4,
        .ipt6 = app->ipt6,
        .rtnl = app->rtnl,
        .pool = app->pool,
        .snap = rules_snapshot,
        .snap_ud = app,
        .chain_prefix = app->cfg->app.netfilter.iptables.chain_prefix,
        .start_idx = app->start_idx,
        .lookup = &app->lookup,
        .tunnel_dev = tunnel_dev_of,
        .tunnel_ud = app,
        .wans = &app->wans,
        .nets = &app->nets,
    };
    return deps;
}

static firc_err_t rulesets_push(firc_app_t *app, firc_ruleset_t *rs) {
    if (app->n_rulesets == app->cap_rulesets) {
        size_t new_cap = app->cap_rulesets ? app->cap_rulesets * 2 : 8;
        firc_ruleset_t **na = realloc(app->rulesets, new_cap * sizeof(*na));
        if (!na) { return FIRC_ERR_NOMEM; }
        app->rulesets = na;
        app->cap_rulesets = new_cap;
    }
    app->rulesets[app->n_rulesets++] = rs;
    return FIRC_OK;
}

static void rulesets_remove_at(firc_app_t *app, size_t idx) {
    for (size_t i = idx; i + 1 < app->n_rulesets; i++) {
        app->rulesets[i] = app->rulesets[i + 1];
    }
    app->n_rulesets--;
}

/* never a full pass: it would move jumps someone put above ours */
static void app_request_more_locked(firc_app_t *app) {
    app->nf_change++;
    firc_nfcommit_request_more(app->committer);
}

static bool flush_queued_for(const firc_app_t *app, firc_id_t owner) {
    for (size_t i = 0; i < app->n_flushes; i++) {
        if (firc_id_equal(app->flushes[i].owner, owner)) { return true; }
    }
    for (size_t i = 0; i < app->n_waits; i++) {
        if (firc_id_equal(app->waits[i].owner, owner)) { return true; }
    }
    return false;
}

static bool lacks_match(const firc_app_t *app, const char *name) {
    return (app->ipt4 != NULL && !firc_ipt_has(app->ipt4, name)) || (app->ipt6 != NULL && !firc_ipt_has(app->ipt6, name));
}

static uint64_t group_dscp(const firc_app_t *app, const firc_ruleset_t *rs) {
    return lacks_match(app, "dscp") ? 0 : firc_ruleset_dscp(rs);
}

bool firc_app_stale_groups(const firc_app_t *app, firc_app_field_kept_fn kept, void *ud, uint32_t only_field,
                           firc_app_stale_groups_t *out) {
    memset(out, 0, sizeof(*out));
    size_t n = app->n_rulesets;
    if (n == 0) { return true; }
    out->v = calloc(n, sizeof(*out->v));
    out->ids = calloc(n, sizeof(*out->ids));
    if (out->v == NULL || out->ids == NULL) {
        firc_app_stale_groups_free(out);
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        const firc_group_t *g = rs != NULL ? firc_ruleset_group(rs) : NULL;
        if (g == NULL) { continue; }
        firc_stale_group_t *e = &out->v[out->n];
        firc_id_format(g->id, out->ids[out->n]);
        e->id = out->ids[out->n];
        e->field = firc_ruleset_mark_field(rs);
        e->inexact = firc_ruleset_has_devices(rs);
        e->field_kept = kept(ud, g, e->id, e->field);
        e->everything = group_dscp(app, rs) != 0;
        firc_ct_chunk_t *subnets = NULL;
        bool wanted = only_field == 0 || e->field == only_field;
        if (wanted && !firc_stale_group_subnets(g, e->field, e->field_kept, &subnets, &e->n_subnets)) {
            firc_app_stale_groups_free(out);
            return false;
        }
        e->subnets = subnets;
        out->n++;
    }
    return true;
}

void firc_app_stale_groups_free(firc_app_stale_groups_t *t) {
    for (size_t i = 0; t->v != NULL && i < t->n; i++) { free((void *)t->v[i].subnets); }
    free(t->v);
    free(t->ids);
    memset(t, 0, sizeof(*t));
}

static bool list_not_loaded(void *ud, const firc_group_t *g, const char *id, uint32_t field) {
    (void)ud;
    (void)id;
    (void)field;
    for (size_t i = 0; i < g->n_lists; i++) {
        if (!g->lists[i]->has_body_hash) { return true; }
    }
    return false;
}

static void sweep_stale_field(firc_app_t *app, uint32_t value, const char *who) {
    if (app->ct == NULL || app->pool == NULL) { return; }
    firc_app_stale_groups_t t;
    if (!firc_app_stale_groups(app, list_not_loaded, NULL, value, &t)) {
        FIRC_WARN("group %s: no memory to check its flows for a prefix it no longer routes; none were touched", who);
        return;
    }
    size_t dropped = 0;
    firc_err_t err = firc_stale_field_sweep(app->ct, app->pool, t.v, t.n, FIRC_MARK_GROUP_MASK, value, &dropped);
    firc_app_stale_groups_free(&t);
    if (dropped > 0) { FIRC_INFO("group %s: dropped %zu flow(s) to a prefix it no longer routes", who, dropped); }
    if (err != FIRC_OK) {
        FIRC_WARN("group %s: the check of its flows for a prefix it no longer routes did not finish: %s", who,
                  firc_err_str(err));
    }
}

typedef struct {
    firc_nf_prefix_t *v;
    size_t n, cap;
    bool ok;
} chunk_walk_t;

static void chunk_prefix(void *ud, const char *group_id, unsigned family, const firc_ip_t *base, uint8_t prefix) {
    chunk_walk_t *w = ud;
    (void)group_id;
    if (!w->ok) { return; }
    if (w->n == w->cap) {
        size_t cap = w->cap != 0 ? w->cap * 2 : 8;
        firc_nf_prefix_t *v = realloc(w->v, cap * sizeof(*v));
        if (v == NULL) {
            w->ok = false;
            return;
        }
        w->v = v;
        w->cap = cap;
    }
    firc_nf_prefix_t p = {.family = family == FIRC_FAM_V4 ? 4 : 6, .cidr = prefix};
    memcpy(p.addr, base->b, base->len);
    w->v[w->n++] = p;
}

static int tun_dev(const firc_app_t *app, const char *iface) {
    if (iface == NULL || iface[0] == '\0') { return -1; }
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) {
        if (strcmp(app->tun_names[d], iface) == 0) { return d; }
    }
    return -1;
}

static int group_tunnel(const firc_app_t *app, const firc_ruleset_t *rs) {
    return tun_dev(app, firc_ruleset_active_iface(rs));
}

static bool tunnel_dev_of(void *ud, const char *iface) { return tun_dev(ud, iface) >= 0; }

static bool group_on_desync(const firc_app_t *app, const firc_ruleset_t *rs) {
    int dev = group_tunnel(app, rs);
    return dev >= 0 && app->desync[dev];
}

static void say_close_short(const char *id) {
    FIRC_WARN("group %s: no memory to name every redirected flow to close; the rest end on their own", id);
}

static void close_everything(const char *id, firc_nf_prefixes_t *out) {
    static const firc_nf_prefix_t all[] = {{.family = 4}, {.family = 6}};
    if (firc_nf_prefixes_join(out, all, 2) != FIRC_OK) { say_close_short(id); }
}

static void close_capture(const firc_app_t *app, const firc_ruleset_t *rs, firc_nf_prefixes_t *out) {
    out->v = NULL;
    out->n = 0;
    const firc_group_t *g = firc_ruleset_group(rs);
    if (group_tunnel(app, rs) < 0) { return; }
    char id[FIRC_ID_STR_LEN];
    firc_id_format(g->id, id);
    if (group_dscp(app, rs) != 0) {
        close_everything(id, out);
        return;
    }
    chunk_walk_t w = {NULL, 0, 0, true};
    firc_fakeip_walk_chunks(app->pool, id, chunk_prefix, &w);
    firc_nf_prefixes_t subs = {NULL, 0};
    bool ok = w.ok && firc_nf_prefixes_join(out, w.v, w.n) == FIRC_OK && firc_ruleset_prefixes(rs, &subs) == FIRC_OK &&
              firc_nf_prefixes_join(out, subs.v, subs.n) == FIRC_OK;
    free(w.v);
    firc_nf_prefixes_clear(&subs);
    if (!ok) { say_close_short(id); }
}

static void lost_capture(const firc_app_t *app, const firc_ruleset_t *rs, const firc_nf_prefixes_t *was,
                         const firc_nf_prefixes_t *now, firc_nf_prefixes_t *out) {
    out->v = NULL;
    out->n = 0;
    const firc_group_t *g = firc_ruleset_group(rs);
    if (group_tunnel(app, rs) < 0) { return; }
    firc_nf_prefixes_t lost = {NULL, 0};
    if (firc_nf_prefixes_lost(was, now, &lost) != FIRC_OK ||
        firc_nf_prefixes_join(out, lost.v, lost.n) != FIRC_OK) {
        char id[FIRC_ID_STR_LEN];
        firc_id_format(g->id, id);
        FIRC_WARN("group %s: no memory to name the redirected flows of a lost prefix; they end on their own", id);
    }
    firc_nf_prefixes_clear(&lost);
}

static bool own_connections(const firc_app_t *app, uint32_t value, const firc_nf_prefixes_t *p, firc_nf_prefixes_t *own) {
    bool every[2] = {false, false}, partial = false;
    for (size_t i = 0; i < p->n; i++) {
        if (p->v[i].cidr == 0) { every[p->v[i].family == 6] = true; }
    }
    if (!every[0] && !every[1]) { return false; }
    firc_ct_conn_t *c = NULL;
    size_t n = 0, k = 0;
    int code = 0;
    if (firc_ct_list_open(app->ct, &c, &n, &code, &partial) != FIRC_OK) { return false; }
    firc_nf_prefix_t *v = partial ? NULL : calloc(p->n + n, sizeof(*v));
    for (size_t i = 0; v != NULL && i < p->n; i++) {
        if (p->v[i].cidr != 0) { v[k++] = p->v[i]; }
    }
    for (size_t i = 0; v != NULL && i < n; i++) {
        bool v6 = c[i].family == AF_INET6;
        if (!every[v6] || c[i].proto != IPPROTO_TCP ||
            (c[i].mark & (FIRC_MARK_GROUP_MASK | FIRC_MARK_HANDLED)) != (value | FIRC_MARK_HANDLED)) {
            continue;
        }
        v[k] = (firc_nf_prefix_t){.family = v6 ? 6 : 4, .cidr = v6 ? 128 : 32};
        memcpy(v[k++].addr, c[i].dst, v6 ? 16 : 4);
    }
    bool ok = v != NULL && firc_nf_prefixes_join(own, v, k) == FIRC_OK;
    free(v);
    free(c);
    return ok;
}

static int send_close(firc_app_t *app, int dev, uint32_t value, const firc_nf_prefixes_t *p) {
    if (dev < 0 || p->n == 0 || app->ktcp_sink.close == NULL) { return 0; }
    firc_nf_prefixes_t own = {NULL, 0};
    if (own_connections(app, value, p, &own)) { p = &own; }
    int sent = p->n > 0 ? app->ktcp_sink.close((uint8_t)dev, p->v, p->n, app->ktcp_sink.ud) : 0;
    firc_nf_prefixes_clear(&own);
    return sent > 0 ? sent : 0;
}

static void pay_ct(firc_app_t *app, uint32_t value, const char *who, bool sweep, bool forget) {
    if (sweep) {
        sweep_stale_field(app, value, who);
    } else {
        firc_ipset_to_link_flush_mark(app->ct, value, who);
    }
    if (forget) { firc_rtnl_forget_mark_field(app->rtnl, who); }
}

static void on_wait_timer(firc_loop_t *loop, void *ud);

static void waits_rearm(firc_app_t *app) {
    uint64_t earliest = 0;
    for (size_t i = 0; i < app->n_waits; i++) {
        if (earliest == 0 || app->waits[i].due_ms < earliest) { earliest = app->waits[i].due_ms; }
    }
    if (app->wait_timer != 0 && earliest == app->wait_timer_at) { return; }
    if (app->wait_timer != 0) { (void)firc_loop_del_timer(app->loop, app->wait_timer); }
    app->wait_timer = 0;
    app->wait_timer_at = 0;
    if (earliest == 0 || app->loop == NULL) { return; }
    uint64_t now = app->mono_ms();
    uint64_t delay = earliest > now ? earliest - now : 1;
    int id = 0;
    if (firc_loop_add_timer(app->loop, delay, 0, on_wait_timer, app, &id) != FIRC_OK) {
        FIRC_WARN("could not arm the deadline of a close; its flush is paid with the next ack or pass");
        return;
    }
    app->wait_timer = id;
    app->wait_timer_at = earliest;
}

static bool field_owner_gone(const firc_ruleset_t *rs) {
    return rs == NULL || firc_group_no_kernel(firc_ruleset_group(rs));
}

static void wait_pay_at(firc_app_t *app, size_t i) {
    ct_wait_t w = app->waits[i];
    memmove(&app->waits[i], &app->waits[i + 1], (app->n_waits - i - 1) * sizeof(*app->waits));
    app->n_waits--;
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, w.owner);
    const char *now = rs != NULL ? firc_ruleset_active_iface(rs) : NULL;
    if (w.kind == WD_FLUSH && rs != NULL && firc_ruleset_routed(rs) && now != NULL && strcmp(now, w.iface) == 0 &&
        firc_ruleset_mark_field(rs) == w.value) {
        FIRC_DEBUG("group %s routes through %s again: its flows are its own, not flushed", w.owner_s, w.iface);
        if (w.sweep_lost) { sweep_stale_field(app, w.value, w.owner_s); }
        return;
    }
    pay_ct(app, w.value, w.owner_s, w.kind == WD_SWEEP, w.forget && field_owner_gone(rs) && !flush_queued_for(app, w.owner));
}

static bool wait_takes_forget(firc_app_t *app, firc_id_t owner) {
    for (size_t i = app->n_waits; i > 0; i--) {
        if (firc_id_equal(app->waits[i - 1].owner, owner)) {
            app->waits[i - 1].forget = true;
            return true;
        }
    }
    return false;
}

static void owe(firc_app_t *app, int dev, int acks, uint32_t gen) {
    if (dev >= 0 && dev < FIRC_KTCP_DEVICES && gen == app->child_gen[dev]) { app->owed[dev] += acks; }
}

static void waits_due(firc_app_t *app) {
    uint64_t now = app->mono_ms();
    for (size_t i = 0; i < app->n_waits;) {
        if (app->waits[i].due_ms <= now) {
            owe(app, app->waits[i].dev, app->waits[i].acks, app->waits[i].gen);
            wait_pay_at(app, i);
        } else {
            i++;
        }
    }
    waits_rearm(app);
}

static void on_wait_timer(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    app->wait_timer = 0;
    app->wait_timer_at = 0;
    waits_due(app);
}

static bool wait_add(firc_app_t *app, const char *iface, int dev, int acks, uint32_t value, firc_id_t owner,
                     const char *who, withdraw_kind_t kind, bool sweep_lost, bool forget) {
    if (app->n_waits == app->cap_waits) {
        size_t cap = app->cap_waits != 0 ? app->cap_waits * 2 : 8;
        ct_wait_t *grown = realloc(app->waits, cap * sizeof(*grown));
        if (grown == NULL) { return false; }
        app->waits = grown;
        app->cap_waits = cap;
    }
    ct_wait_t *w = &app->waits[app->n_waits++];
    *w = (ct_wait_t){.value = value, .owner = owner, .dev = (uint8_t)dev, .acks = acks, .gen = app->child_gen[dev],
                     .kind = kind, .sweep_lost = sweep_lost,
                     .forget = forget, .due_ms = app->mono_ms() + FIRC_APP_CLOSE_WAIT_MS};
    snprintf(w->owner_s, sizeof(w->owner_s), "%s", who);
    snprintf(w->iface, sizeof(w->iface), "%s", iface != NULL ? iface : "");
    waits_rearm(app);
    return true;
}

static void withdraw(firc_app_t *app, const char *iface, int dev, uint32_t value, firc_id_t owner, const char *who,
                     withdraw_kind_t kind, bool sweep_lost, bool forget, const firc_nf_prefixes_t *a,
                     const firc_nf_prefixes_t *b) {
    int sent = send_close(app, dev, value, a) + (b != NULL ? send_close(app, dev, value, b) : 0);
    if (sent == 0 || !wait_add(app, iface, dev, sent, value, owner, who, kind, sweep_lost, forget)) {
        if (sent > 0) { owe(app, dev, sent, app->child_gen[dev]); }
        bool handed = forget && wait_takes_forget(app, owner);
        pay_ct(app, value, who, kind == WD_SWEEP, forget && !handed);
    }
}

static void flush_entry_clear(nf_flush_t *e) {
    firc_nf_prefixes_clear(&e->close);
    firc_nf_prefixes_clear(&e->lost);
}

static void note_close_lost(const char *who) {
    FIRC_WARN("group %s: no memory to add to the redirected flows to close; some end on their own", who);
}

static void flush_queue_add(firc_app_t *app, uint32_t value, const firc_group_t *g, const char *iface,
                            flush_kind_t kind, const firc_nf_prefixes_t *close) {
    uint64_t ticket = ++app->nf_change;
    bool narrowed = kind == FLUSH_NARROWED, sweep = kind == FLUSH_SWEEP;
    char who[FIRC_ID_STR_LEN];
    firc_id_format(g->id, who);
    for (size_t i = 0; i < app->n_flushes; i++) {
        nf_flush_t *e = &app->flushes[i];
        if (e->value == value) {
            e->ticket = ticket;
            e->narrowed = e->narrowed || narrowed;
            e->sweep = e->sweep || sweep;
            if (firc_nf_prefixes_join(sweep ? &e->lost : &e->close, close->v, close->n) != FIRC_OK) { note_close_lost(who); }
            return;
        }
    }
    if (app->n_flushes == app->cap_flushes) {
        size_t cap = app->cap_flushes != 0 ? app->cap_flushes * 2 : 8;
        nf_flush_t *grown = realloc(app->flushes, cap * sizeof(*grown));
        if (grown == NULL) {
            FIRC_WARN("no memory to queue the flush of group %s; flushing now", who);
            withdraw(app, iface, tun_dev(app, iface), value, g->id, who,
                     sweep ? WD_SWEEP : narrowed ? WD_UNCOND : WD_FLUSH, false, false, close, NULL);
            return;
        }
        app->flushes = grown;
        app->cap_flushes = cap;
    }
    nf_flush_t *e = &app->flushes[app->n_flushes++];
    e->value = value;
    e->owner = g->id;
    snprintf(e->owner_s, sizeof(e->owner_s), "%s", who);
    snprintf(e->iface, sizeof(e->iface), "%s", iface != NULL ? iface : "");
    e->dev = tun_dev(app, iface);
    e->ticket = ticket;
    e->narrowed = narrowed;
    e->sweep = sweep;
    e->close = (firc_nf_prefixes_t){NULL, 0};
    e->lost = (firc_nf_prefixes_t){NULL, 0};
    if (firc_nf_prefixes_join(sweep ? &e->lost : &e->close, close->v, close->n) != FIRC_OK) { note_close_lost(who); }
}

static void release_link(firc_ipset_to_link_t *link, const firc_ipset_to_link_t *newer) {
    firc_err_t err = firc_ipset_to_link_release(link, newer);
    if (err != FIRC_OK) { FIRC_WARN("a withdrawn group's ip rules and routes: %s", firc_err_str(err)); }
}

static firc_err_t hold_routing(firc_app_t *app, firc_ruleset_t *rs) {
    firc_id_t owner = firc_ruleset_group(rs)->id;
    firc_ipset_to_link_t *link = firc_ruleset_disable_hold(rs);
    if (link == NULL) { return FIRC_OK; }
    if (app->n_held == app->cap_held) {
        size_t cap = app->cap_held != 0 ? app->cap_held * 2 : 8;
        nf_held_t *grown = realloc(app->held, cap * sizeof(*grown));
        if (grown == NULL) {
            release_link(link, NULL);
            return FIRC_ERR_NOMEM;
        }
        app->held = grown;
        app->cap_held = cap;
    }
    app->held[app->n_held++] = (nf_held_t){link, owner, ++app->nf_change};
    return FIRC_OK;
}

static void release_held(firc_app_t *app, uint64_t ticket, const firc_id_t *owner, const firc_ipset_to_link_t *newer) {
    size_t kept = 0;
    for (size_t i = 0; i < app->n_held; i++) {
        if (owner != NULL ? !firc_id_equal(app->held[i].owner, *owner) : app->held[i].ticket > ticket) {
            app->held[kept++] = app->held[i];
            continue;
        }
        release_link(app->held[i].link, newer);
    }
    app->n_held = kept;
}

static void pay_flushes(firc_app_t *app, uint64_t ticket) {
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        if (!firc_ruleset_take_flush(rs)) { continue; }
        char who[FIRC_ID_STR_LEN];
        firc_id_format(firc_ruleset_group(rs)->id, who);
        firc_nf_prefixes_t close;
        close_capture(app, rs, &close);
        withdraw(app, firc_ruleset_active_iface(rs), group_tunnel(app, rs), firc_ruleset_mark_field(rs),
                 firc_ruleset_group(rs)->id, who, WD_UNCOND, false, false, &close, NULL);
        firc_nf_prefixes_clear(&close);
    }
    size_t kept = 0;
    for (size_t i = 0; i < app->n_flushes; i++) {
        nf_flush_t e = app->flushes[i];
        if (e.ticket > ticket) {
            app->flushes[kept++] = e;
            continue;
        }
        firc_ruleset_t *rs = firc_app_find_group_by_id(app, e.owner);
        const char *now = rs != NULL ? firc_ruleset_active_iface(rs) : NULL;
        bool again = rs != NULL && firc_ruleset_routed(rs) && now != NULL && strcmp(now, e.iface) == 0 &&
                     firc_ruleset_mark_field(rs) == e.value;
        if (again && !e.narrowed) {
            if (e.sweep) {
                withdraw(app, e.iface, e.dev, e.value, e.owner, e.owner_s, WD_SWEEP, false, false, &e.lost, NULL);
            } else {
                FIRC_DEBUG("group %s routes through %s again: its flows are its own, not flushed", e.owner_s, e.iface);
            }
            flush_entry_clear(&e);
            continue;
        }
        bool joined = firc_nf_prefixes_join(&e.close, e.lost.v, e.lost.n) == FIRC_OK;
        withdraw(app, e.iface, e.dev, e.value, e.owner, e.owner_s, e.narrowed ? WD_UNCOND : WD_FLUSH, e.sweep, field_owner_gone(rs),
                 &e.close, joined ? NULL : &e.lost);
        flush_entry_clear(&e);
    }
    app->n_flushes = kept;
    release_held(app, ticket, NULL, NULL);
}

static uint64_t real_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int64_t real_wall_s(void) {
    return (int64_t)time(NULL);
}

static bool retry_pending(firc_ruleset_t *rs) {
    return firc_ruleset_group(rs)->enable && !firc_ruleset_runtime_enabled(rs) &&
           firc_ruleset_retry(rs)->backoff_ms != 0;
}

static void on_retry_timer(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    app->retry_timer = 0; /* a one-shot: the loop retired it */
    app->retry_timer_at = 0;
    (void)firc_app_retry_groups(app, NULL); /* re-arms for what is left */
}

/* keeps one loop timer armed for the earliest due retry; makes a try happen even if nothing else arrives */
static void retry_rearm(firc_app_t *app) {
    uint64_t earliest = 0;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        if (!retry_pending(rs)) { continue; }
        uint64_t at = firc_ruleset_retry(rs)->at_ms;
        if (earliest == 0 || at < earliest) { earliest = at; }
    }
    if (app->retry_timer != 0 && earliest == app->retry_timer_at) { return; }
    if (app->retry_timer != 0) { (void)firc_loop_del_timer(app->loop, app->retry_timer); }
    app->retry_timer = 0;
    app->retry_timer_at = 0;
    if (earliest == 0 || app->loop == NULL || !app->running) { return; } /* nothing is tried before the app runs */
    uint64_t now = app->mono_ms();
    uint64_t delay = earliest > now ? earliest - now : 1;
    int id = 0;
    if (firc_loop_add_timer(app->loop, delay, 0, on_retry_timer, app, &id) != FIRC_OK) {
        FIRC_WARN("could not arm the retry of a group that failed to come up; the next link "
                  "event or completed pass tries it");
        return;
    }
    app->retry_timer = id;
    app->retry_timer_at = earliest;
    app->retry_timer_delay = delay;
}

/* 1s after the first failure, doubling to 60s; fresh (not a retry's own failure) restarts the run at 1s */
static void retry_note_failure(firc_app_t *app, firc_ruleset_t *rs, bool fresh) {
    firc_ruleset_retry_t *r = firc_ruleset_retry(rs);
    if (fresh) { *r = (firc_ruleset_retry_t){0}; }
    uint32_t next = r->backoff_ms == 0 ? FIRC_APP_RETRY_MIN_MS : r->backoff_ms * 2u;
    r->backoff_ms = next < FIRC_APP_RETRY_MAX_MS ? next : FIRC_APP_RETRY_MAX_MS;
    r->at_ms = app->mono_ms() + r->backoff_ms;
    retry_rearm(app);
}

static void retry_note_success(firc_app_t *app, firc_ruleset_t *rs) {
    const char *name = firc_ruleset_group(rs)->name;
    (void)firc_logrep_ok(&firc_ruleset_retry(rs)->said, NULL, "group \"%s\"", name != NULL ? name : "");
    *firc_ruleset_retry(rs) = (firc_ruleset_retry_t){0};
    retry_rearm(app);
}

#define FIRC_APP_GROUP_ERROR_AFTER_MS (5u * 60u * 1000u)

static void group_failed(firc_app_t *app, firc_ruleset_t *rs, const char *step, firc_err_t err, bool fresh,
                         char *why, size_t why_len) {
    const char *name = firc_ruleset_group(rs)->name;
    char line[256];
    snprintf(line, sizeof(line), "group \"%s\": %s: %s", name != NULL ? name : "", step != NULL ? step : "enable",
             firc_err_str(err));
    retry_note_failure(app, rs, fresh);
    firc_logrep_fail_for(&firc_ruleset_retry(rs)->said, FIRC_APP_GROUP_ERROR_AFTER_MS, NULL,
                         "%s; trying again, spaced up to every %u s, until it comes up", line,
                         (unsigned)(FIRC_APP_RETRY_MAX_MS / 1000u));
    if (why != NULL && why_len > 0) { snprintf(why, why_len, "%s", line); }
}

static firc_err_t app_group_up_ex(firc_app_t *app, firc_ruleset_t *rs, char *why, size_t why_len,
                                  bool retry) {
    const firc_group_t *g = firc_ruleset_group(rs);
    const char *step = NULL;
    firc_ifchoice_t at = app->ifaces.pick != NULL ? app->ifaces.pick(app->ifaces.ud, g) : (firc_ifchoice_t){0, false};
    firc_ruleset_set_start(rs, at.active, at.all_dead);
    firc_err_t err = firc_ruleset_enable(rs, &step);
    if (err != FIRC_OK) {
        group_failed(app, rs, step, err, !retry, why, why_len);
    } else {
        retry_note_success(app, rs);
        if (firc_ruleset_routed(rs)) { release_held(app, 0, &g->id, firc_ruleset_link(rs)); }
    }
    app_request_more_locked(app);
    return err;
}

static firc_err_t app_group_up(firc_app_t *app, firc_ruleset_t *rs, char *why, size_t why_len) {
    return app_group_up_ex(app, rs, why, why_len, false);
}

/* an rtnetlink error is logged and returned, but no caller stops on it: the next enable deletes a stale rule first */
static firc_err_t app_group_down(firc_app_t *app, firc_ruleset_t *rs) {
    const firc_group_t *g = firc_ruleset_group(rs);
    bool had_chain = firc_ruleset_routed(rs);
    uint32_t value = firc_ruleset_mark_field(rs);
    firc_nf_prefixes_t close = {NULL, 0};
    if (had_chain && value != 0) { close_capture(app, rs, &close); }
    char was[FIRC_IFACE_NAME_CAP];
    snprintf(was, sizeof(was), "%s", firc_ruleset_active_iface(rs));
    firc_err_t err = had_chain && app->committer != NULL ? hold_routing(app, rs) : firc_ruleset_disable(rs);
    if (err != FIRC_OK) {
        FIRC_WARN("group \"%s\": teardown: %s", g->name != NULL ? g->name : "", firc_err_str(err));
    }
    if (had_chain) {
        /* queued even when it keeps its routing: pay_flushes skips it if the group comes back on the same interface/field */
        if (value != 0) { flush_queue_add(app, value, g, was, FLUSH_TEARDOWN, &close); }
        app_request_more_locked(app);
    }
    firc_nf_prefixes_clear(&close);
    return err;
}

/* newly routed: its pairs are uncommitted, so their next answer waits for a pass whose snapshot stages the chain */
static void hold_if_newly_routed(firc_app_t *app, firc_ruleset_t *rs, bool was_routed) {
    if (was_routed || app->pool == NULL || !firc_ruleset_routed(rs)) { return; }
    char id[FIRC_ID_STR_LEN];
    firc_id_format(firc_ruleset_group(rs)->id, id);
    if (firc_fakeip_uncommit_group(app->pool, id) > 0) { firc_app_pool_changed(app); }
    if (firc_ruleset_group(rs)->cloudflare) { cf_check_soon(app, id); }
}

static void note_narrowed_closing(firc_app_t *app, firc_ruleset_t *rs, bool everything) {
    uint32_t value = firc_ruleset_mark_field(rs);
    if (value == 0 || !firc_ruleset_routed(rs)) { return; }
    const firc_group_t *g = firc_ruleset_group(rs);
    char who[FIRC_ID_STR_LEN];
    firc_id_format(g->id, who);
    firc_nf_prefixes_t close = {NULL, 0};
    if (everything) {
        close_everything(who, &close);
    } else {
        close_capture(app, rs, &close);
    }
    if (app->committer != NULL) {
        flush_queue_add(app, value, g, firc_ruleset_active_iface(rs), FLUSH_NARROWED, &close);
    } else {
        withdraw(app, firc_ruleset_active_iface(rs), group_tunnel(app, rs), value, g->id, who, WD_UNCOND, false, false,
                 &close, NULL);
    }
    firc_nf_prefixes_clear(&close);
}

static void note_narrowed(firc_app_t *app, firc_ruleset_t *rs) { note_narrowed_closing(app, rs, false); }

typedef struct {
    firc_nf_prefixes_t p;
    uint64_t dscp;
    bool routed;
    bool ok;
} subnets_before_t;

static subnets_before_t subnets_before(const firc_app_t *app, const firc_ruleset_t *rs) {
    subnets_before_t b = {.dscp = group_dscp(app, rs), .routed = firc_ruleset_routed(rs), .ok = true};
    if (b.routed) { b.ok = firc_ruleset_prefixes(rs, &b.p) == FIRC_OK; }
    return b;
}

static bool queue_field_sweep(firc_app_t *app, firc_ruleset_t *rs, const firc_nf_prefixes_t *lost) {
    uint32_t value = firc_ruleset_mark_field(rs);
    if (value == 0 || !firc_ruleset_routed(rs)) { return false; }
    const firc_group_t *g = firc_ruleset_group(rs);
    if (app->committer != NULL) {
        flush_queue_add(app, value, g, firc_ruleset_active_iface(rs), FLUSH_SWEEP, lost);
        return true;
    }
    char who[FIRC_ID_STR_LEN];
    firc_id_format(g->id, who);
    withdraw(app, firc_ruleset_active_iface(rs), group_tunnel(app, rs), value, g->id, who, WD_SWEEP, false, false, lost,
             NULL);
    return false;
}

static void note_subnets_shrunk(firc_app_t *app, firc_ruleset_t *rs, subnets_before_t *b) {
    firc_nf_prefixes_t now = {NULL, 0}, lost = {NULL, 0};
    bool both = b->routed && firc_ruleset_routed(rs);
    if (both && (b->dscp & ~group_dscp(app, rs)) != 0) { note_narrowed_closing(app, rs, true); }
    bool got = both && b->ok && firc_ruleset_prefixes(rs, &now) == FIRC_OK;
    bool shrunk = both && (!got || firc_nf_prefixes_narrow(&b->p, &now));
    if (shrunk && got) { lost_capture(app, rs, &b->p, &now, &lost); }
    if (shrunk && !got && group_tunnel(app, rs) >= 0) {
        char id[FIRC_ID_STR_LEN];
        firc_id_format(firc_ruleset_group(rs)->id, id);
        FIRC_WARN("group %s: no memory to read the prefixes it lost; their redirected flows end on their own", id);
    }
    firc_nf_prefixes_clear(&now);
    firc_nf_prefixes_clear(&b->p);
    b->routed = false;
    if (shrunk) { (void)queue_field_sweep(app, rs, &lost); }
    firc_nf_prefixes_clear(&lost);
}

/* kept across a teardown so the enable after it can compare; ok false (OOM) counts as a narrowing */
typedef struct {
    firc_nf_devices_t dev;
    bool ok;
} devices_before_t;

static devices_before_t devices_before(const firc_ruleset_t *rs) {
    devices_before_t b = {{0}, true};
    const firc_nf_devices_t *d = firc_ruleset_devices(rs);
    if (d != NULL) { b.ok = firc_nf_devices_copy(&b.dev, d) == FIRC_OK; }
    return b;
}

/* a host table collected since the render can move a device with no edit, so a later refresh would compare equal */
static bool devices_narrowed_since(const firc_ruleset_t *rs, const devices_before_t *b) {
    const firc_nf_devices_t *now = firc_ruleset_devices(rs);
    if (now == NULL) { return false; }
    return !b->ok || firc_nf_devices_narrows(&b->dev, now);
}

static void republish_or_log(firc_app_t *app) {
    firc_err_t err = firc_app_republish_dns_snapshot(app);
    if (err != FIRC_OK) { FIRC_ERROR("failed to republish DNS-matching snapshot: %s", firc_err_str(err)); }
}

/* drops the snapshot before building the next one: holding both has OOM-killed the daemon on a large list before */
static void release_dns_snapshot(firc_app_t *app) {
    if (app->pipeline != NULL) { firc_dns_pipeline_set_snapshot(app->pipeline, NULL); }
}

static firc_group_t *find_group(firc_app_t *app, firc_id_t id) {
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        if (firc_id_equal(app->cfg->groups[i]->id, id)) { return app->cfg->groups[i]; }
    }
    return NULL;
}

static bool list_syncing(const firc_group_list_t *l) {
    return l->sync_state == FIRC_SUB_SYNC_QUEUED || l->sync_state == FIRC_SUB_SYNC_FETCHING;
}

static bool group_stream_ends(firc_app_t *app, firc_id_t owner) {
    const firc_group_t *g = find_group(app, owner);
    return g == NULL || !firc_app_group_syncing(g);
}

/* without this a DELETE mid-sync leaves the socket held forever: the worker's result is dropped for a gone owner */
static void sync_end_for_removed_list(firc_app_t *app, firc_id_t owner, firc_group_list_t *l,
                                      const char *why) {
    if (app->sync_listener == NULL) { return; }
    l->sync_state = FIRC_SUB_SYNC_ERROR;
    snprintf(l->sync_error, sizeof(l->sync_error), "%s", why);
    app->sync_listener(app->sync_listener_ud, owner, l, group_stream_ends(app, owner));
}

/* an idle list has no stream open; handle_get_sync_events answers one with its terminal event directly */
static void end_sync_in_flight(firc_app_t *app, firc_group_t *g, const char *why) {
    for (size_t i = 0; i < g->n_lists; i++) {
        if (list_syncing(g->lists[i])) { sync_end_for_removed_list(app, g->id, g->lists[i], why); }
    }
}

static bool cf_eligible(const firc_app_t *app, const firc_ruleset_t *rs) {
    const firc_group_t *g = firc_ruleset_group(rs);
    return g->cloudflare && !firc_group_without_pool(g) && firc_ruleset_routed(rs) &&
           !ktcp_redirected(app, group_tunnel(app, rs)) && !group_on_desync(app, rs);
}

static bool cf_key_moved(const cf_group_t *e, const firc_ruleset_t *rs) {
    bool blocked = false;
    (void)firc_ruleset_active(rs, &blocked);
    return e->blocked != blocked || e->field != firc_ruleset_mark_field(rs) ||
           strncmp(e->iface, firc_ruleset_active_iface(rs), sizeof(e->iface)) != 0;
}

static void cf_key_take(cf_group_t *e, const firc_ruleset_t *rs) {
    (void)firc_ruleset_active(rs, &e->blocked);
    e->field = firc_ruleset_mark_field(rs);
    snprintf(e->iface, sizeof(e->iface), "%s", firc_ruleset_active_iface(rs));
}

static void cf_say(const char *name, unsigned fam, const firc_ip_t *t) {
    char a[INET6_ADDRSTRLEN] = "none";
    if (t != NULL) { (void)inet_ntop(t->len == 4 ? AF_INET : AF_INET6, t->b, a, sizeof(a)); }
    FIRC_INFO("cloudflare target %s for %s %s", a, name != NULL ? name : "", fam == FIRC_FAM_V4 ? "v4" : "v6");
}

static void on_cf_soon(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    app->cf_soon_timer = 0;
    firc_app_cf_tick(app);
}

static void cf_check_soon(firc_app_t *app, const char *gid) {
    if (!firc_cftable_recheck(app->cf, gid) || app->loop == NULL || app->cf_soon_timer != 0) { return; }
    int id = 0;
    if (firc_loop_add_timer(app->loop, 0, 0, on_cf_soon, app, &id) == FIRC_OK) { app->cf_soon_timer = id; }
}

static bool cf_withdraw(firc_app_t *app, cf_group_t *e, const firc_ruleset_t *rs, bool keep) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(e->id, gid);
    bool changed = false;
    for (unsigned fam = 0; fam < 2; fam++) {
        uint64_t before = firc_fakeip_gen(app->pool);
        firc_fakeip_set_cf_target(app->pool, gid, fam, NULL);
        if (firc_fakeip_gen(app->pool) == before) { continue; }
        changed = true;
        if (rs != NULL) { cf_say(firc_ruleset_group(rs)->name, fam, NULL); }
    }
    e->tag = ++app->cf_tag;
    if (keep) {
        cf_check_soon(app, gid);
        cf_key_take(e, rs);
    } else {
        firc_cftable_forget(app->cf, gid);
    }
    return changed;
}

static void cf_reconcile(firc_app_t *app) {
    if (app->pool == NULL) { return; }
    size_t kept = 0;
    bool changed = false;
    for (size_t i = 0; i < app->n_cf_groups; i++) {
        cf_group_t e = app->cf_groups[i];
        const firc_ruleset_t *rs = firc_app_find_group_by_id(app, e.id);
        if (rs == NULL || !cf_eligible(app, rs)) {
            changed |= cf_withdraw(app, &e, rs, false);
            continue;
        }
        if (cf_key_moved(&e, rs)) { changed |= cf_withdraw(app, &e, rs, true); }
        app->cf_groups[kept++] = e;
    }
    app->n_cf_groups = kept;
    if (changed) { firc_app_pool_changed(app); }
}

static cf_group_t *cf_group_of(firc_app_t *app, firc_id_t id) {
    for (size_t i = 0; i < app->n_cf_groups; i++) {
        if (firc_id_equal(app->cf_groups[i].id, id)) { return &app->cf_groups[i]; }
    }
    return NULL;
}

static cf_group_t *cf_group_add(firc_app_t *app, const firc_ruleset_t *rs) {
    cf_group_t *e = cf_group_of(app, firc_ruleset_group(rs)->id);
    if (e != NULL) { return e; }
    if (app->n_cf_groups == app->cap_cf_groups) {
        size_t cap = app->cap_cf_groups ? app->cap_cf_groups * 2 : 4;
        cf_group_t *v = realloc(app->cf_groups, cap * sizeof(*v));
        if (v == NULL) { return NULL; }
        app->cf_groups = v;
        app->cap_cf_groups = cap;
    }
    e = &app->cf_groups[app->n_cf_groups++];
    memset(e, 0, sizeof(*e));
    e->id = firc_ruleset_group(rs)->id;
    e->tag = ++app->cf_tag;
    cf_key_take(e, rs);
    return e;
}

static uint16_t doh_intern(void *ud, const char *url) { return firc_doh_intern(ud, url); }

static void doh_keep(void *ud, const char *url) { firc_doh_intern_keep(ud, url); }

static uint16_t dot_intern(void *ud, const char *url) { return firc_dot_intern(ud, url); }

static void dot_keep(void *ud, const char *url) { firc_dot_intern_keep(ud, url); }

static uint32_t group_mark(const firc_ruleset_t *rs) {
    uint32_t field = firc_ruleset_mark_field(rs);
    return (field != 0 && firc_ruleset_runtime_enabled(rs) && firc_ruleset_group(rs)->enable) ? (field | FIRC_MARK_HANDLED)
                                                                                                : 0;
}

typedef struct via_entry {
    char target[22];
    uint32_t mark;
    bool up;
    bool ever_up;
    bool v6;
    firc_id_t id;
    char said[160];
    char why[96];
} via_entry_t;

static const char k_via_iface[] = "iface:";

static bool via_is_iface(const char *target) { return strncmp(target, k_via_iface, sizeof k_via_iface - 1) == 0; }

static firc_id_t via_id_of(uint32_t v) {
    return (firc_id_t){{(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v}};
}

static bool via_id_held(const firc_app_t *app, firc_id_t id, const via_entry_t *v, size_t n, size_t self) {
    if (firc_app_find_group_by_id(app, id) != NULL) { return true; }
    for (size_t i = 0; i < n; i++) {
        if (i != self && firc_id_equal(v[i].id, id)) { return true; }
    }
    for (size_t i = 0; v != app->via && i < app->n_via; i++) {
        if (firc_id_equal(app->via[i].id, id)) { return true; }
    }
    return false;
}

static firc_id_t via_id_pick(const firc_app_t *app, const via_entry_t *v, size_t n, size_t self) {
    for (uint32_t k = 0xffffffffu; k != 0; k--) {
        firc_id_t id = via_id_of(k);
        if (!via_id_held(app, id, v, n, self)) { return id; }
    }
    return via_id_of(0);
}

static via_entry_t *via_find(firc_app_t *app, const char *target) {
    for (size_t i = 0; i < app->n_via; i++) {
        if (strcmp(app->via[i].target, target) == 0) { return &app->via[i]; }
    }
    return NULL;
}

static void via_repick(firc_app_t *app) {
    for (size_t i = 0; i < app->n_via; i++) {
        via_entry_t *e = &app->via[i];
        if (firc_app_find_group_by_id(app, e->id) == NULL) { continue; }
        firc_id_t old = e->id;
        e->id = via_id_pick(app, app->via, app->n_via, i);
        if (app->proxy != NULL) { firc_dnsproxy_forget_group(app->proxy, old); }
    }
}

static void via_say(firc_app_t *app) {
    const firc_resolve_table_t *t = firc_resolve_router_table(app->router);
    for (size_t i = 0; i < app->n_via; i++) {
        via_entry_t *e = &app->via[i];
        const firc_resolve_route_t *rt = e->mark != 0 ? firc_resolve_table_find(t, e->id) : NULL;
        char line[sizeof e->said];
        if (rt == NULL) {
            line[0] = '\0';
        } else if (rt->n_servers == 0) {
            snprintf(line, sizeof line, "tunnels: fetch route through %s has no resolver", e->target);
        } else if (rt->source == FIRC_RESOLVE_SOURCE_FIRMWARE) {
            snprintf(line, sizeof line, "tunnels: fetch route through %s resolves through the firmware's resolvers for %s",
                     e->target, rt->iface);
        } else {
            snprintf(line, sizeof line, "tunnels: fetch route through %s resolves through the DoH default", e->target);
        }
        if (strcmp(line, e->said) == 0) { continue; }
        memcpy(e->said, line, sizeof e->said);
        if (line[0] != '\0') { FIRC_INFO("%s", line); }
    }
}

static bool via_same(firc_app_t *app, const firc_app_via_route_t *v, size_t n) {
    if (n != app->n_via) { return false; }
    for (size_t i = 0; i < n; i++) {
        const via_entry_t *was = via_find(app, v[i].target);
        if (was == NULL || was->mark != v[i].mark || was->v6 != v[i].v6) { return false; }
    }
    return true;
}

static bool via_route_up(const firc_app_via_route_t *v) { return v->up && v->mark != 0; }

static void via_came_up(firc_app_t *app, const via_entry_t *was, const firc_app_via_route_t *now) {
    if (!was->up && now->up && now->mark != 0 && was->mark == now->mark && app->doh != NULL) {
        firc_doh_forget_mark(app->doh, now->mark | FIRC_MARK_HANDLED);
    }
}

static firc_err_t request_sync_as(firc_app_t *app, firc_id_t id, firc_id_t list_id, bool manual);

static bool list_on_target(const firc_group_list_t *l, const char *target) {
    firc_via_kind_t kind = FIRC_VIA_WAN;
    return firc_fetch_via_parse(l->fetch_via, &kind) && (kind == FIRC_VIA_TUNNEL || kind == FIRC_VIA_IFACE) &&
           (target == NULL || strcmp(l->fetch_via, target) == 0);
}

static void tell_list(firc_app_t *app, firc_id_t gid, const firc_group_list_t *l) {
    if (app->sync_listener != NULL) { app->sync_listener(app->sync_listener_ud, gid, l, group_stream_ends(app, gid)); }
}

static void follow_route_why(firc_app_t *app) {
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        firc_group_t *g = app->cfg->groups[i];
        for (size_t k = 0; k < g->n_lists; k++) {
            firc_group_list_t *l = g->lists[k];
            if (!l->route_wait || l->sync_state != FIRC_SUB_SYNC_ERROR || !list_on_target(l, NULL)) { continue; }
            char why[sizeof l->sync_error];
            uint32_t field = 0;
            if ((firc_app_via_route_of(app, l->fetch_via, &field, why, sizeof why) && field != 0) ||
                strcmp(why, l->sync_error) == 0) {
                continue;
            }
            snprintf(l->sync_error, sizeof l->sync_error, "%s", why);
            tell_list(app, g->id, l);
        }
    }
}

static void requeue_target_lists(firc_app_t *app, const char *target) {
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        firc_group_t *g = app->cfg->groups[i];
        for (size_t k = 0; k < g->n_lists; k++) {
            firc_group_list_t *l = g->lists[k];
            if (g->enable && l->route_wait && list_on_target(l, target) &&
                request_sync_as(app, g->id, l->id, false) == FIRC_OK) {
                l->route_wait = false;
            }
        }
    }
}

static void via_drop(firc_app_t *app) {
    FIRC_WARN("tunnels: the fetch routes are dropped: out of memory");
    free(app->via);
    app->via = NULL;
    app->n_via = 0;
    firc_app_republish_resolve_routes(app);
    follow_route_why(app);
}

static void via_update_same(firc_app_t *app, const firc_app_via_route_t *v, size_t n) {
    for (size_t i = 0; i < n; i++) {
        via_entry_t *was = via_find(app, v[i].target);
        bool came_up = via_route_up(&v[i]) && (!was->up || was->mark == 0);
        via_came_up(app, was, &v[i]);
        was->up = v[i].up;
        was->ever_up = was->ever_up || via_route_up(&v[i]);
        snprintf(was->why, sizeof was->why, "%s", v[i].why);
        if (came_up) { requeue_target_lists(app, v[i].target); }
    }
}

static bool via_replace(firc_app_t *app, const firc_app_via_route_t *v, size_t n) {
    bool *up = n > 0 ? calloc(n, sizeof(*up)) : NULL;
    via_entry_t *now = n > 0 ? calloc(n, sizeof(*now)) : NULL;
    if (n > 0 && (up == NULL || now == NULL)) {
        free(up);
        free(now);
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        const via_entry_t *was = via_find(app, v[i].target);
        up[i] = via_route_up(&v[i]) && (was == NULL || !was->up || was->mark == 0);
        snprintf(now[i].target, sizeof now[i].target, "%s", v[i].target);
        now[i].mark = v[i].mark;
        now[i].up = v[i].up;
        now[i].ever_up = via_route_up(&v[i]) || (was != NULL && was->ever_up);
        now[i].v6 = v[i].v6;
        snprintf(now[i].why, sizeof now[i].why, "%s", v[i].why);
        if (was == NULL) { continue; }
        now[i].id = was->id;
        memcpy(now[i].said, was->said, sizeof now[i].said);
        via_came_up(app, was, &v[i]);
    }
    for (size_t i = 0; i < n; i++) {
        if (via_find(app, now[i].target) == NULL) { now[i].id = via_id_pick(app, now, n, i); }
    }
    free(app->via);
    app->via = now;
    app->n_via = n;
    firc_app_republish_resolve_routes(app);
    for (size_t i = 0; i < n; i++) {
        if (up[i]) { requeue_target_lists(app, v[i].target); }
    }
    free(up);
    return true;
}

void firc_app_set_via_routes(firc_app_t *app, const firc_app_via_route_t *v, size_t n) {
    if (app == NULL || (n > 0 && v == NULL)) { return; }
    if (via_same(app, v, n)) {
        via_update_same(app, v, n);
    } else if (!via_replace(app, v, n)) {
        via_drop(app);
        return;
    }
    follow_route_why(app);
}

void firc_app_set_tun_routes(firc_app_t *app, const firc_tun_route_t *v, size_t n) {
    if (app == NULL) { return; }
    firc_app_via_route_t *out = n > 0 ? calloc(n, sizeof *out) : NULL;
    if (n > 0 && out == NULL) {
        via_drop(app);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        snprintf(out[i].target, sizeof out[i].target, "%s", v[i].target);
        out[i].mark = v[i].mark;
        out[i].up = v[i].up;
        out[i].v6 = v[i].v6;
        snprintf(out[i].why, sizeof out[i].why, "%s", v[i].why);
    }
    firc_app_set_via_routes(app, out, n);
    free(out);
}

bool firc_app_via_route_of(firc_app_t *app, const char *target, uint32_t *mark, char *why, size_t cap) {
    *mark = 0;
    const via_entry_t *e = app != NULL && target != NULL ? via_find(app, target) : NULL;
    if (e == NULL) {
        snprintf(why, cap, "the route through %s is not set up", target != NULL ? target : "");
        return false;
    }
    if (e->up && e->mark != 0) {
        *mark = e->mark;
        if (cap > 0) { why[0] = '\0'; }
    } else if (e->why[0] != '\0') {
        snprintf(why, cap, "%s", e->why);
    } else {
        snprintf(why, cap, "the route through %s is not set up", target);
    }
    return true;
}

bool firc_app_via_busy(firc_app_t *app, uint32_t mark) {
    return app != NULL && mark != 0 && app->via_hold.on && app->via_hold.field == mark;
}

void firc_app_set_via_idle_listener(firc_app_t *app, void (*fn)(void *ud), void *ud) {
    if (app == NULL) { return; }
    app->via_idle = fn;
    app->via_idle_ud = ud;
}

static void via_hold_drop(firc_app_t *app) {
    if (!app->via_hold.on) { return; }
    app->via_hold.on = false;
    if (app->via_idle != NULL) { app->via_idle(app->via_idle_ud); }
}

static void tell_list_targets(firc_app_t *app) {
    if (app == NULL || app->list_targets == NULL) { return; }
    size_t cap = 0;
    for (size_t i = 0; i < app->cfg->n_groups; i++) { cap += app->cfg->groups[i]->n_lists; }
    if (cap == 0) {
        app->list_targets_owed = false;
        app->list_targets(app->list_targets_ud, NULL, 0);
        return;
    }
    char (*t)[22] = calloc(cap, sizeof *t);
    if (t == NULL) {
        if (!app->list_targets_owed) {
            FIRC_WARN("tunnels: out of memory, the fetch routes of the lists are not updated");
        }
        app->list_targets_owed = true;
        return;
    }
    app->list_targets_owed = false;
    size_t n = 0;
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        const firc_group_t *g = app->cfg->groups[i];
        for (size_t k = 0; k < g->n_lists; k++) {
            const firc_group_list_t *l = g->lists[k];
            if (!list_on_target(l, NULL)) { continue; }
            bool seen = false;
            for (size_t j = 0; j < n && !seen; j++) { seen = strcmp(t[j], l->fetch_via) == 0; }
            if (!seen) { snprintf(t[n++], sizeof t[0], "%s", l->fetch_via); }
        }
    }
    app->list_targets(app->list_targets_ud, (const char (*)[22])t, n);
    free(t);
}

void firc_app_set_list_targets_listener(firc_app_t *app, firc_app_list_targets_fn fn, void *ud) {
    if (app == NULL) { return; }
    app->list_targets = fn;
    app->list_targets_ud = ud;
    tell_list_targets(app);
}

static void forget_stale_marks(firc_app_t *app, const firc_resolve_table_t *prev, const firc_id_t *stale,
                               size_t n_stale) {
    if (app->doh == NULL && app->dot == NULL) { return; }
    for (size_t i = 0; i < n_stale; i++) {
        const firc_resolve_route_t *was = firc_resolve_table_find(prev, stale[i]);
        if (was != NULL && was->mark != 0) {
            if (app->doh != NULL) { firc_doh_forget_mark(app->doh, was->mark); }
            if (app->dot != NULL) { firc_dot_forget_mark(app->dot, was->mark); }
        }
    }
}

static firc_err_t firc_app_request_sync_unlocked(firc_app_t *app, firc_id_t id, firc_id_t list_id);

static bool via_still_routed(firc_app_t *app, firc_id_t id, uint32_t mark) {
    if (app->fetch_mark != NULL) {
        uint32_t now = 0;
        return app->fetch_mark(app->fetch_mark_ud, id, &now) && (mark == 0 || now == mark);
    }
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    if (rs == NULL) { return false; }
    const firc_group_t *g = firc_ruleset_group(rs);
    bool blocked = false;
    (void)firc_ruleset_active(rs, &blocked);
    return g->enable && firc_ruleset_runtime_enabled(rs) && firc_ruleset_routed(rs) && !blocked &&
           !firc_group_is_block(g) && !firc_iface_is_sink(firc_ruleset_active_iface(rs)) &&
           (mark == 0 || group_mark(rs) == mark);
}

bool firc_app_group_still_routed(firc_app_t *app, firc_id_t id, uint32_t mark) {
    return app != NULL && via_still_routed(app, id, mark);
}

void firc_app_set_route_listener(firc_app_t *app, firc_app_route_listener_fn fn, void *ud) {
    app->route_listener = fn;
    app->route_listener_ud = ud;
}

void firc_app_set_svc_listener(firc_app_t *app, void (*fn)(void *ud), void *ud) {
    if (app == NULL) { return; }
    app->svc_listener = fn;
    app->svc_listener_ud = ud;
}

size_t firc_app_svc_urls(const firc_app_t *app, const char *device, const char **out, size_t cap) {
    size_t n = 0;
    for (size_t i = 0; app != NULL && i < app->n_rulesets && n < cap; i++) {
        const firc_group_t *g = firc_ruleset_group(app->rulesets[i]);
        if (!g->enable || g->check == NULL || g->check[0] == 0 || !firc_group_has_iface(g, device)) { continue; }
        bool seen = false;
        for (size_t k = 0; k < n && !seen; k++) { seen = strcmp(out[k], g->check) == 0; }
        if (!seen) { out[n++] = g->check; }
    }
    return n;
}

static void requeue_down_lists(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_group_t *g = firc_ruleset_group(app->rulesets[i]);
        bool routed = via_still_routed(app, g->id, 0);
        for (size_t k = 0; k < g->n_lists; k++) {
            firc_group_list_t *l = g->lists[k];
            if (strcmp(l->fetch_via, "group") != 0) { continue; }
            if (!routed) {
                l->down_requeued = false;
            } else if (l->sync_state == FIRC_SUB_SYNC_ERROR && strcmp(l->sync_error, FIRC_SUB_WHY_GROUP_DOWN) == 0) {
                (void)firc_app_request_sync_unlocked(app, g->id, l->id);
            }
        }
    }
}

static void via_cut(firc_app_t *app) {
    if (app->route_listener != NULL) { app->route_listener(app->route_listener_ud); }
    if (app->loop != NULL) { (void)firc_loop_post(app->loop, requeue_down_lists, app); }
    firc_id_t id;
    uint32_t mark = 0;
    if (app->sub_worker == NULL || !firc_sub_worker_running_via(app->sub_worker, &id, &mark)) { return; }
    if (!via_still_routed(app, id, mark)) { firc_sub_worker_cut_group(app->sub_worker, id); }
}

static void drop_fetch_routes(firc_app_t *app) {
    app->resolve_owed = true;
    const firc_resolve_table_t *t = firc_resolve_router_table(app->router);
    for (size_t i = 0; t != NULL && i < t->n; i++) {
        const firc_resolve_route_t *rt = &t->items[i];
        if (!rt->fetch) { continue; }
        if (app->proxy != NULL) { firc_dnsproxy_forget_group(app->proxy, rt->group_id); }
        if (rt->mark != 0 && app->doh != NULL) { firc_doh_forget_mark(app->doh, rt->mark); }
        if (rt->mark != 0 && app->dot != NULL) { firc_dot_forget_mark(app->dot, rt->mark); }
    }
    firc_resolve_router_drop_fetch(app->router);
}

static void rebuild_resolve_routes(firc_app_t *app) {
    if (app->router == NULL) { return; }
    via_repick(app);
    size_t n = app->n_rulesets;
    size_t total = n;
    for (size_t i = 0; i < app->n_via; i++) { total += app->via[i].mark != 0 ? 1u : 0u; }
    const firc_resolve_table_t *prev = firc_resolve_router_table(app->router);
    size_t n_prev = prev != NULL ? prev->n : 0;
    firc_resolve_input_t *in = calloc(total + 1, sizeof(*in));
    firc_resolver_addr_t (*fw)[FIRC_RESOLVE_MAX_SERVERS] = calloc(total + 1, sizeof(*fw));
    firc_id_t *stale = calloc(2 * n_prev + 1, sizeof(*stale));
    if (in == NULL || fw == NULL || stale == NULL) {
        free(in);
        free(fw);
        free(stale);
        if (!app->resolve_owed) { FIRC_WARN("failed to rebuild the group resolver routes: out of memory"); }
        drop_fetch_routes(app);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        const firc_group_t *g = firc_ruleset_group(rs);
        const char *active = firc_ruleset_active_iface(rs);
        in[i].group = g;
        in[i].iface = active;
        in[i].mark = group_mark(rs);
        bool blocked = false;
        (void)firc_ruleset_active(rs, &blocked);
        in[i].blackhole = blocked || firc_iface_is_sink(active);
        in[i].desync = group_on_desync(app, rs);
        in[i].v6_route = firc_group_is_dns(g) || (firc_ruleset_has_iface_route(rs, AF_INET6) && !in[i].desync);
        in[i].ktcp = ktcp_redirected(app, group_tunnel(app, rs)) && app->last_redir.off == FIRC_KTCP_OFF_NONE;
        in[i].firmware = fw[i];
        in[i].n_firmware = firc_kn_resolvers_for(app->resolvers, active, fw[i], FIRC_RESOLVE_MAX_SERVERS);
        in[i].n_firmware = firc_resolve_drop_pool(fw[i], in[i].n_firmware, app->pool);
        in[i].intern = app->doh != NULL ? doh_intern : NULL;
        in[i].keep = app->doh != NULL ? doh_keep : NULL;
        in[i].intern_ud = app->doh;
        in[i].dot_intern = app->dot != NULL ? dot_intern : NULL;
        in[i].dot_keep = app->dot != NULL ? dot_keep : NULL;
        in[i].dot_intern_ud = app->dot;
    }
    size_t k = n;
    for (size_t i = 0; i < app->n_via; i++) {
        const via_entry_t *e = &app->via[i];
        if (e->mark == 0) { continue; }
        bool on_iface = via_is_iface(e->target);
        const char *dev = on_iface ? e->target + sizeof k_via_iface - 1 : e->target;
        in[k].fetch_id = e->id;
        in[k].fetch_target = e->target;
        in[k].iface = dev;
        in[k].mark = e->mark | FIRC_MARK_HANDLED;
        in[k].v6_route = e->v6;
        in[k].firmware = fw[k];
        if (on_iface) {
            in[k].n_firmware = firc_kn_resolvers_for(app->resolvers, dev, fw[k], FIRC_RESOLVE_MAX_SERVERS);
            in[k].n_firmware = firc_resolve_drop_pool(fw[k], in[k].n_firmware, app->pool);
        }
        in[k].intern = app->doh != NULL ? doh_intern : NULL;
        in[k].keep = app->doh != NULL ? doh_keep : NULL;
        in[k].intern_ud = app->doh;
        k++;
    }
    firc_resolve_table_t t;
    firc_doh_intern_begin(app->doh);
    firc_dot_intern_begin(app->dot);
    firc_err_t err = firc_resolve_table_build(in, k, firc_resolve_router_table(app->router), &t);
    free(in);
    free(fw);
    if (err == FIRC_OK) {
        firc_doh_intern_end(app->doh);
        firc_dot_intern_end(app->dot);
    }
    if (err != FIRC_OK) {
        free(stale);
        if (!app->resolve_owed) { FIRC_WARN("failed to rebuild the group resolver routes: %s", firc_err_str(err)); }
        drop_fetch_routes(app);
        return;
    }
    size_t n_stale = n_prev > 0 ? firc_resolve_table_stale(prev, &t, stale, n_prev) : 0;
    size_t n_gone = n_prev > 0 ? firc_resolve_table_gone(prev, &t, stale + n_prev, n_prev) : 0;
    forget_stale_marks(app, prev, stale, n_stale);
    firc_resolve_router_publish(app->router, &t);
    for (size_t i = 0; app->proxy != NULL && i < n_stale; i++) {
        firc_dnsproxy_close_group_pools(app->proxy, stale[i]);
    }
    for (size_t i = 0; app->proxy != NULL && i < n_gone; i++) {
        firc_dnsproxy_forget_group(app->proxy, stale[n_prev + i]);
    }
    free(stale);
    app->resolve_owed = false;
    via_say(app);
}

void firc_app_republish_resolve_routes(firc_app_t *app) {
    if (app == NULL) { return; }
    via_cut(app);
    if (app->svc_listener != NULL) { app->svc_listener(app->svc_listener_ud); }
    cf_reconcile(app);
    rebuild_resolve_routes(app);
}

void firc_app_retry_owed(firc_app_t *app, bool targets) {
    if (app == NULL) { return; }
    if (targets || app->list_targets_owed) { tell_list_targets(app); }
    if (app->resolve_owed) { rebuild_resolve_routes(app); }
}

static void tell_tunrun_targets(void *ud, const char (*targets)[22], size_t n) {
    firc_tunrun_set_list_targets(ud, targets, n);
}

static void retry_owed_hook(void *ud, bool owed) {
    firc_app_retry_owed(ud, owed);
}

void firc_app_follow_tunrun(firc_app_t *app, firc_tunrun_t *t) {
    if (app == NULL || t == NULL) { return; }
    firc_app_set_list_targets_listener(app, tell_tunrun_targets, t);
    firc_tunrun_set_list_again(t, retry_owed_hook, app);
}

const firc_fakeip_t *firc_app_pool(const firc_app_t *app) {
    return app != NULL ? app->pool : NULL;
}

const firc_recall_t *firc_app_recall(const firc_app_t *app) {
    return app != NULL && app->pipeline != NULL ? firc_dns_pipeline_recall(app->pipeline) : NULL;
}

const firc_recall_t *firc_app_seen(const firc_app_t *app) {
    return app != NULL && app->pipeline != NULL ? firc_dns_pipeline_seen(app->pipeline) : NULL;
}

void firc_app_group_resolver(const firc_app_t *app, const firc_group_t *g, firc_app_resolver_info_t *out) {
    memset(out, 0, sizeof(*out));
    firc_resolve_route_t r;
    r.gen = 0;
    if (app != NULL && firc_resolve_router_route(app->router, g->id, &r)) {
        out->source = r.source;
        if (firc_resolve_route_usable(&r)) { /* a route with no mark lists no servers: queries go to the common upstream */
            out->n_servers = r.n_servers;
            memcpy(out->servers, r.servers, sizeof(out->servers));
            memcpy(out->urls, r.urls, sizeof(out->urls));
        }
    } else { /* no router: not published yet */
        out->source = g->resolve.tunnel ? FIRC_RESOLVE_SOURCE_NONE : FIRC_RESOLVE_SOURCE_OFF;
    }
    if (app != NULL) { out->wall_s = app->wall_s(); }
    if (app != NULL && app->proxy != NULL && out->n_servers > 0) {
        firc_dnsproxy_group_health(app->proxy, g->id, r.gen, &out->health);
    }
}

static void pins_rebuild(firc_app_t *app);
static void clash_list_free(clash_list_t *l);
static void clashes_settle(firc_app_t *app, bool prune, bool all);
static void pin_issued(void *ud, firc_id_t group_id, const char *qname);
static void pin_gone(void *ud, const char *qname, const char *group_id);
static void pins_gone_done(void *ud);

static bool group_in_view(const firc_group_t *g, void *ud) {
    return firc_ruleset_in_view(firc_app_find_group_by_id(ud, g->id));
}

static bool on_desync(const firc_group_snapshot_t *g, void *ud) {
    const firc_app_t *app = ud;
    const firc_ruleset_t *rs = firc_app_find_group_by_id(app, g->id);
    int dev = rs != NULL ? group_tunnel(app, rs) : -1;
    return dev >= 0 && app->desync[dev];
}

static firc_err_t republish_dns_matching_only(firc_app_t *app) {
    firc_ruleset_snapshot_t *snap = app->running ? firc_ruleset_snapshot_build_where(app->cfg, group_in_view, app)
                                                 : firc_ruleset_snapshot_build(app->cfg);
    if (snap == NULL) { return FIRC_ERR_NOMEM; }
    app->snapshots_built++;
    if (app->pipeline == NULL) {
        firc_ruleset_snapshot_free(snap);
        return FIRC_OK;
    }
    bool pinned = firc_ruleset_snapshot_pinned(snap);
    firc_ruleset_snapshot_t *seen = pinned ? firc_ruleset_snapshot_pins_copy(snap, on_desync, app) : NULL;
    bool lost = pinned && seen == NULL;
    bool repin = app->pins_redo || lost ||
                 ((firc_ruleset_snapshot_pinned(app->pins_seen) || pinned) &&
                  !firc_ruleset_snapshot_pins_same(app->pins_seen, seen));
    firc_ruleset_snapshot_free(app->pins_seen);
    app->pins_seen = seen;
    app->pins_redo = lost;
    firc_dns_pipeline_set_snapshot(app->pipeline, snap);
    if (repin) {
        pins_rebuild(app);
    } else {
        clashes_settle(app, true, true);
    }
    return FIRC_OK;
}

const firc_ruleset_snapshot_t *firc_app_dns_snapshot(const firc_app_t *app) {
    return app != NULL && app->pipeline != NULL ? firc_dns_pipeline_snapshot(app->pipeline) : NULL;
}

/* resolve routes read the kernel's marks, not the snapshot: a just-enabled group needs its route either way */
firc_err_t firc_app_republish_dns_snapshot(firc_app_t *app) {
    firc_err_t err = republish_dns_matching_only(app);
    firc_app_republish_resolve_routes(app);
    return err;
}

firc_app_t *firc_app_create(const firc_app_deps_t *deps) {
    firc_app_t *app = calloc(1, sizeof(*app));
    if (!app) { return NULL; }
    app->cfg = deps->cfg;
    app->ipt4 = deps->ipt4;
    app->ipt6 = deps->ipt6;
    app->rtnl = deps->rtnl;
    app->ct = deps->ct;
    app->sets = deps->sets;
    app->router = deps->router;
    app->resolvers = deps->resolvers;
    app->pool = deps->pool;
    /* pool prefixes never change; copied so a pass reads no live pool */
    for (unsigned fam = 0; fam < 2; fam++) {
        app->reject_has[fam] = deps->pool != NULL &&
            firc_fakeip_pool_prefix(deps->pool, fam == 0 ? FIRC_FAM_V4 : FIRC_FAM_V6, &app->reject_base[fam], &app->reject_len[fam]);
    }
    app->loop = deps->loop;
    app->tap_nflog_open = deps->nflog_open != NULL ? deps->nflog_open : firc_nflog_open;
    app->tap_iface_index = deps->iface_index != NULL ? deps->iface_index : if_nametoindex;
    app->tap_seconds = deps->capture_seconds > 0 ? deps->capture_seconds : FIRC_CAPTURE_SECONDS;
    app->mono_ms = deps->mono_ms != NULL ? deps->mono_ms : real_mono_ms;
    app->misrouted_wait_ms = (FIRC_KN_POLICY_REFRESH_SECS + 5u) * 1000u;
    app->wall_s = deps->wall_s != NULL ? deps->wall_s : real_wall_s;
    app->proxy = deps->proxy;
    app->doh = deps->doh;
    app->dot = deps->dot;
    app->pool_snap = firc_fakeip_snapshot_take(deps->pool); /* so a pass before anything is issued still has a consistent view */
    pthread_mutex_init(&app->snap_mu, NULL);
    pthread_mutex_init(&app->sync_mu, NULL);
    app->pipeline = deps->pipeline;
    app->clash_idx = calloc(1, sizeof(*app->clash_idx));
    if (app->pipeline != NULL) { firc_dns_pipeline_set_issued_fn(app->pipeline, pin_issued, app); }
    const firc_fakeip_drop_hook_t drop_hook = {pin_gone, pins_gone_done, app};
    firc_fakeip_set_drop_hook(app->pool, &drop_hook);
    app->config_path = deps->config_path;
    app->lists_cache_dir = deps->lists_cache_dir;
    app->start_idx = deps->start_idx;
    if (app->loop != NULL && (app->al_ptr = firc_ptr_new(app->loop, 3000)) == NULL) {
        firc_app_destroy(app);
        return NULL;
    }
    app->cf = firc_cftable_new();
    app->cf_jobs = firc_cfjobs_new(app->loop, cf_done, app);
    if (app->cf == NULL || app->cf_jobs == NULL) {
        firc_app_destroy(app);
        return NULL;
    }

    firc_ruleset_deps_t rdeps = ruleset_deps(app);
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        firc_ruleset_t *rs = firc_ruleset_new(app->cfg->groups[i], &rdeps);
        if (!rs || rulesets_push(app, rs) != FIRC_OK) {
            firc_ruleset_free(rs);
            firc_app_destroy(app);
            return NULL;
        }
    }
    if (firc_app_config_copy(&app->saved, &app->cfg->app) != FIRC_OK ||
        firc_app_mark_groups_saved(app) != FIRC_OK) {
        firc_app_destroy(app);
        return NULL;
    }
    return app;
}

static firc_err_t firc_app_stage_pool_reject_one(firc_app_t *app, unsigned fam) {
    firc_ipt_t *engine = fam == 0 ? app->ipt4 : app->ipt6;
    if (engine == NULL || !app->reject_has[fam]) { return FIRC_OK; }
    return firc_pool_reject_build_rules(engine, app->cfg->app.netfilter.iptables.chain_prefix, &app->reject_base[fam],
                                        app->reject_len[fam]);
}

static firc_err_t stop_step(void *ud) {
    firc_app_t *app = ud;
    firc_ipt_t *engines[] = {app->ipt4, app->ipt6};
    firc_err_t first = FIRC_OK;
    for (unsigned i = 0; i < 2; i++) {
        if (engines[i] == NULL) { continue; }
        firc_ipt_discard(engines[i]);
        firc_err_t err = firc_netfilter_register_base_chains(engines[i], NULL);
        if (err == FIRC_OK) { err = firc_app_stage_pool_reject_one(app, i); }
        if (err == FIRC_OK) {
            err = firc_ipt_commit_full(engines[i]);
        } else {
            firc_ipt_discard(engines[i]);
        }
        if (err != FIRC_OK && first == FIRC_OK) { first = err; }
    }
    return first;
}

static firc_err_t write_stop_state(firc_app_t *app) {
    firc_err_t err = firc_netfilter_retry_races(stop_step, app);
    if (err != FIRC_OK) {
        FIRC_WARN("netfilter not cleaned at stop (%s): the groups keep their ip rules and routes, so a rewritten "
                  "packet still leaves by its group; the next start sweeps them", firc_err_str(err));
    }
    return err;
}

void firc_app_destroy(firc_app_t *app) {
    if (!app) { return; }
    firc_app_stop_netfilter_committer(app); /* nothing below is safe while a rebuild can still read the registry */
    firc_cfjobs_free(app->cf_jobs);
    app->cf_jobs = NULL;
    firc_kn_aliases_free(&app->levels);
    firc_cftable_free(app->cf);
    app->cf = NULL;
    free(app->cf_groups);
    free(app->via);
    app->cf_groups = NULL;
    app->n_cf_groups = 0;
    if (app->retry_timer != 0) { (void)firc_loop_del_timer(app->loop, app->retry_timer); }
    app->retry_timer = 0;
    if (app->cf_soon_timer != 0) { (void)firc_loop_del_timer(app->loop, app->cf_soon_timer); }
    app->cf_soon_timer = 0;
    if (app->grow_timer != 0) { (void)firc_loop_del_timer(app->loop, app->grow_timer); }
    app->grow_timer = 0;
    if (app->set_retry_timer != 0) { (void)firc_loop_del_timer(app->loop, app->set_retry_timer); }
    app->set_retry_timer = 0;
    if (app->misrouted_timer != 0) { (void)firc_loop_del_timer(app->loop, app->misrouted_timer); }
    app->misrouted_timer = 0;
    firc_app_stop_list_worker(app); /* before the config it reports about goes: a result it posts could reach a loop whose app no longer exists */
    (void)firc_app_capture_stop(app, NULL);
    autolist_stop(app);
    firc_ptr_free(app->al_ptr);
    app->al_ptr = NULL;
    firc_err_t stopped = write_stop_state(app); /* no pass will run again, so write directly; before the flushes, so a flushed flow meets no chain to re-mark it */
    (void)firc_purge_sets(app->sets, app->cfg->app.netfilter.iptables.chain_prefix, NULL);
    for (size_t i = 0; stopped != FIRC_OK && i < app->n_held; i++) { firc_ipset_to_link_free(app->held[i].link); }
    if (stopped != FIRC_OK) { app->n_held = 0; }
    memset(&app->ktcp_sink, 0, sizeof(app->ktcp_sink));
    pay_flushes(app, UINT64_MAX); /* before the groups go, so an owner routed again is still recognised */
    while (app->n_waits > 0) { wait_pay_at(app, 0); }
    if (app->wait_timer != 0) { (void)firc_loop_del_timer(app->loop, app->wait_timer); }
    app->wait_timer = 0;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        if (stopped == FIRC_OK) {
            firc_ruleset_disable(app->rulesets[i]); /* pool is saved/restored, same names/addrs/marks, so in-flight flows stay correct across a restart */
        }
        firc_ruleset_free(app->rulesets[i]);
    }
    free(app->rulesets);
    free(app->flushes);
    free(app->waits);
    free(app->held);
    for (size_t i = 0; i < app->n_set_recs; i++) { firc_nf_prefixes_clear(&app->set_recs[i].list); }
    free(app->set_recs);
    free(app->sets_swept);
    free(app->set_left);
    firc_fakeip_snapshot_free(app->pool_snap);
    app->pool_snap = NULL;
    for (size_t i = 0; i < app->n_retired; i++) { firc_fakeip_snapshot_free(app->retired[i]); }
    free(app->retired);
    free(app->dnat_from.ids);
    free(app->image_from.ids);
    free(app->image_next.ids);
    firc_ktcp_image_free(&app->pass_image);
    firc_ktcp_image_free(&app->last_image);
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { firc_pin_table_free(&app->pins[d]); }
    if (app->pipeline != NULL) { firc_dns_pipeline_set_issued_fn(app->pipeline, NULL, NULL); }
    firc_fakeip_set_drop_hook(app->pool, NULL);
    for (size_t i = 0; i < app->n_pin_gone; i++) { free(app->pin_gone[i]); }
    free(app->pin_gone);
    clash_list_free(&app->clashes);
    if (app->clash_idx != NULL) { free(app->clash_idx->keys); }
    free(app->clash_idx);
    free(app->pin_groups_v);
    free(app->pin_groups_ids);
    firc_ruleset_snapshot_free(app->pins_seen);
    pthread_mutex_destroy(&app->snap_mu);
    pthread_mutex_destroy(&app->sync_mu);
    firc_app_config_clear(&app->saved);
    free(app);
}

void firc_app_set_running(firc_app_t *app, bool running) {
    app->running = running;
}
bool firc_app_is_running(const firc_app_t *app) { return app->running; }

/* enabled as a mutation would, chain by the committer's first full pass, so nothing here writes iptables directly */
firc_err_t firc_app_start_groups(firc_app_t *app, const firc_tunnels_t *ts) {
    app_nf_enter(app);
    firc_tunnels_names(ts, app->tun_names);
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        const char *step = NULL;
        firc_err_t err = firc_ruleset_enable(rs, &step);
        if (err != FIRC_OK) { group_failed(app, rs, step, err, true, NULL, 0); }
    }
    app->running = true;
    retry_rearm(app); /* the failures above could not arm it before running */
    firc_nfcommit_request_more(app->committer); /* no-op in the daemon (committer starts after this); a caller with one running still gets a pass */
    firc_err_t err = firc_app_republish_dns_snapshot(app); /* also republishes resolve routes */
    app_nf_leave(app);
    if (err != FIRC_OK) { FIRC_ERROR("failed to publish the DNS view: %s", firc_err_str(err)); }
    return err;
}

size_t firc_app_user_group_count(const firc_app_t *app) {
    return app->n_rulesets;
}

firc_ruleset_t *firc_app_user_group_at(const firc_app_t *app, size_t idx) {
    return idx < app->n_rulesets ? app->rulesets[idx] : NULL;
}

firc_ruleset_t *firc_app_find_group_by_id(const firc_app_t *app, firc_id_t id) {
    for (size_t i = 0; i < app->n_rulesets; i++) {
        if (firc_id_equal(firc_ruleset_group(app->rulesets[i])->id, id)) { return app->rulesets[i]; }
    }
    return NULL;
}

/* rolls the add back on failure; only while running and only for a single add */
static firc_err_t activate_group_at(firc_app_t *app, size_t idx, char *why, size_t why_len) {
    firc_ruleset_t *rs = app->rulesets[idx];
    firc_err_t err = app_group_up(app, rs, why, why_len); /* carries the prefixes already */
    if (err == FIRC_OK) { hold_if_newly_routed(app, rs, false); } /* defensive: an id re-added after a delete may have parked mappings */
    if (err != FIRC_OK) {
        rulesets_remove_at(app, idx); /* the enable rolled itself back; the next pass drops its chain */
        firc_ruleset_free(rs);
        /* no snapshot release: it borrows nothing of this group, built before the group existed */
        end_sync_in_flight(app, app->cfg->groups[idx], "group removed");
        firc_config_remove_group_by_index(app->cfg, idx);
        retry_rearm(app); /* the failure armed a try for a group that is gone */
    }
    return err;
}

/* activate false adds without enabling: a batch adds every group first, activates them afterwards */
static firc_err_t firc_app_add_group_unlocked(firc_app_t *app, firc_group_t *group, bool activate,
                                              char *why, size_t why_len) {
    firc_err_t err = FIRC_OK; /* every refusal below frees group; in a replace it may carry a list whose sync-in-flight stream ends here */
    for (size_t i = 0; err == FIRC_OK && i < app->cfg->n_groups; i++) {
        if (firc_id_equal(app->cfg->groups[i]->id, group->id)) { err = FIRC_ERR_EXIST; }
    }
    if (err == FIRC_OK) {
        err = firc_group_check_rule_ids(group);
        if (err == FIRC_ERR_EXIST) { err = FIRC_ERR_INVAL; }
    }
    if (err == FIRC_OK) { err = firc_config_add_group(app->cfg, group); }
    if (err != FIRC_OK) {
        end_sync_in_flight(app, group, "group removed");
        firc_group_free(group);
        return err;
    }
    size_t group_idx = app->cfg->n_groups - 1;

    firc_ruleset_deps_t rdeps = ruleset_deps(app);
    firc_ruleset_t *rs = firc_ruleset_new(app->cfg->groups[group_idx], &rdeps);
    err = rs != NULL ? rulesets_push(app, rs) : FIRC_ERR_NOMEM;
    if (err != FIRC_OK) {
        firc_ruleset_free(rs);
        end_sync_in_flight(app, group, "group removed");
        firc_config_remove_group_by_index(app->cfg, group_idx);
        return err;
    }

    if (app->running && activate) {
        err = activate_group_at(app, app->n_rulesets - 1, why, why_len);
        if (err != FIRC_OK) { return err; }
    }
    if (activate) { /* a batch republishes once and asks for missing lists once, in firc_app_replace_groups; a single add (POST /groups) does both here */
        republish_or_log(app);
        if (group->n_lists != 0) { firc_app_request_sync_missing_unlocked(app); }
    }
    return FIRC_OK;
}

firc_err_t firc_app_add_group_why(firc_app_t *app, firc_group_t *group, char *why, size_t why_len) {
    app_nf_enter(app);
    firc_err_t r = firc_app_add_group_unlocked(app, group, true, why, why_len);
    app_nf_leave(app);
    tell_list_targets(app);
    return r;
}

firc_err_t firc_app_add_group(firc_app_t *app, firc_group_t *group) {
    return firc_app_add_group_why(app, group, NULL, 0);
}

/* asked of the kernel each call, on the loop that owns app->rtnl, so it is never stale; blackhole needs no link */
static bool iface_link_up(const firc_app_t *app, const char *iface) {
    if (firc_iface_is_sink(iface)) { return true; }
    if (app->rtnl == NULL || iface == NULL) { return false; }
    firc_link_info_t li;
    bool found = false;
    if (firc_rtnl_link_by_name(app->rtnl, iface, &li, &found) != FIRC_OK) { return false; }
    return found && li.up;
}

static bool dns_servers_parse(const firc_group_t *g) {
    firc_resolver_list_t list;
    return g->resolve.server != NULL && firc_resolver_list_parse(g->resolve.server, &list, NULL, 0) == FIRC_RESOLVER_LIST_OK;
}

static bool dns_route_has_servers(const firc_app_t *app, firc_id_t id) {
    firc_resolve_route_t r;
    return !firc_resolve_router_route(app->router, id, &r) || r.n_servers > 0;
}

bool firc_app_group_live(const firc_app_t *app, firc_id_t id, const char **reason) {
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    const char *why = NULL;
    bool blocked = false;
    const char *active = NULL;
    if (rs != NULL) {
        (void)firc_ruleset_active(rs, &blocked);
        active = firc_ruleset_active_iface(rs);
    }
    if (rs != NULL && !firc_ruleset_group(rs)->enable) {
        why = "disabled";
    } else if (rs == NULL || !firc_ruleset_runtime_enabled(rs)) {
        why = "not-enabled";
    } else if (app->dns_down) {
        why = "dns-down";
    } else if (firc_group_is_hosts(firc_ruleset_group(rs))) {
        why = NULL;
    } else if (firc_group_is_dns(firc_ruleset_group(rs))) {
        if (!dns_servers_parse(firc_ruleset_group(rs)) || !dns_route_has_servers(app, id)) { why = "not-enabled"; }
    } else if (!firc_ruleset_routed(rs)) {
        why = "no-interface";
    } else if (blocked) {
        why = "no-interface";
    } else if (app->tunnel_down != NULL && app->tunnel_down(app->tunnel_down_ud, active)) {
        why = "tunnel-down";
    } else if (!iface_link_up(app, active)) {
        why = "no-interface"; /* routing itself does not read the link; the table's blackhole default routes nowhere either way */
    } else {
        /* no false live: before the first pass, or after 5s of failures, the chain may not be in the kernel */
        firc_nfcommit_health_t h;
        firc_app_netfilter_health(app, &h);
        if (h.failing || h.first_pending || firc_ruleset_pass(rs) == FIRC_RULESET_PASS_LEFT_OUT ||
            firc_ruleset_sets_stale(rs)) {
            why = "not-written";
        }
    }
    if (reason != NULL) { *reason = why; }
    return why == NULL;
}

bool firc_app_group_fetch_mark(const firc_app_t *app, firc_id_t id, uint32_t *mark) {
    *mark = 0;
    if (app == NULL) { return false; }
    if (app->fetch_mark != NULL) { return app->fetch_mark(app->fetch_mark_ud, id, mark) && *mark != 0; }
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    if (rs == NULL || !firc_app_group_live(app, id, NULL)) { return false; }
    const firc_group_t *g = firc_ruleset_group(rs);
    if (firc_group_without_pool(g) || firc_iface_is_sink(firc_ruleset_active_iface(rs))) {
        return false;
    }
    *mark = group_mark(rs);
    return *mark != 0;
}

void firc_app_set_via_resolve_for_test(firc_app_t *app, firc_app_via_resolve_fn fn, void *ud) {
    app->via_resolve = fn;
    app->via_resolve_ud = ud;
}

void firc_app_set_host_resolve_for_test(firc_app_t *app, firc_app_host_resolve_fn fn, void *ud) {
    app->host_resolve = fn;
    app->host_resolve_ud = ud;
}

void firc_app_set_resolve_budget_for_test(firc_app_t *app, unsigned ms) { app->resolve_budget_ms = ms; }

void firc_app_set_fetch_mark_for_test(firc_app_t *app, firc_app_fetch_mark_fn fn, void *ud) {
    app->fetch_mark = fn;
    app->fetch_mark_ud = ud;
}

static bool retry_due(const firc_app_t *app, firc_ruleset_t *rs, const char *iface, uint64_t now) {
    const firc_group_t *g = firc_ruleset_group(rs);
    if (!app->running || !retry_pending(rs) || now < firc_ruleset_retry(rs)->at_ms) { return false; }
    return iface == NULL || firc_group_has_iface(g, iface);
}

bool firc_app_set_retry_armed_for_test(const firc_app_t *app) { return app->set_retry_timer != 0; }

uint32_t firc_app_set_retry_backoff_for_test(const firc_app_t *app) { return app->set_retry_ms; }

bool firc_app_retry_timer_for_test(const firc_app_t *app, uint64_t *delay_ms) {
    if (delay_ms != NULL) { *delay_ms = app->retry_timer != 0 ? app->retry_timer_delay : 0; }
    return app->retry_timer != 0;
}

/* the due check runs first, without the lock, so nothing-due does not interrupt a pass in flight */
bool firc_app_retry_groups(firc_app_t *app, const char *iface) {
    if (app == NULL) { return false; }
    uint64_t now = app->mono_ms();
    bool any = false;
    for (size_t i = 0; i < app->n_rulesets && !any; i++) { any = retry_due(app, app->rulesets[i], iface, now); }
    if (!any) {
        retry_rearm(app); /* a timer that fired early is armed again for when it is due */
        return false;
    }
    app_nf_enter(app);
    bool came_up = false;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        if (!retry_due(app, rs, iface, now)) { continue; }
        if (app_group_up_ex(app, rs, NULL, 0, true) == FIRC_OK) {
            hold_if_newly_routed(app, rs, false);
            came_up = true;
        }
    }
    if (came_up) { republish_or_log(app); }
    app_nf_leave(app);
    return came_up;
}

void firc_app_netfilter_health(const firc_app_t *app, firc_nfcommit_health_t *out) {
    firc_nfcommit_health(app != NULL ? app->committer : NULL, out);
}

/* without the lock: firc_app_sync_group is this plus the lock, for a caller not already inside it */
static firc_err_t sync_group_ruleset_locked(firc_app_t *app, firc_ruleset_t *rs) {
    bool chain_changed = false;
    subnets_before_t before = subnets_before(app, rs);
    firc_err_t r = firc_ruleset_sync(rs, &chain_changed);
    /* asked for even on error: a failed devices render already handed the link new prefixes the next sync would miss */
    if (chain_changed) { app_request_more_locked(app); }
    if (firc_ruleset_devices_narrowed(rs)) { note_narrowed(app, rs); } /* a render that narrowed resets its flows exactly as a narrowing edit does */
    if (!chain_changed) { before.routed = false; }
    note_subnets_shrunk(app, rs, &before);
    return r;
}

firc_err_t firc_app_sync_group(firc_app_t *app, firc_ruleset_t *rs) {
    app_nf_enter(app);
    firc_err_t r = sync_group_ruleset_locked(app, rs);
    app_nf_leave(app);
    return r;
}

static int rule_ptr_cmp(const void *a, const void *b) {
    uintptr_t x = (uintptr_t) * (firc_rule_t *const *)a;
    uintptr_t y = (uintptr_t) * (firc_rule_t *const *)b;
    return x < y ? -1 : x > y;
}

static firc_rule_t **sorted_rules(firc_rule_t *const *v, size_t n) {
    firc_rule_t **s = malloc((n > 0 ? n : 1) * sizeof(*s));
    if (s == NULL) { return NULL; }
    if (n > 0) {
        memcpy(s, v, n * sizeof(*s));
        qsort(s, n, sizeof(*s), rule_ptr_cmp);
    }
    return s;
}

static bool rule_among(const firc_rule_t *r, firc_rule_t *const *v, size_t n, firc_rule_t **sorted) {
    if (sorted != NULL) { return bsearch(&r, sorted, n, sizeof(*sorted), rule_ptr_cmp) != NULL; }
    for (size_t i = 0; i < n; i++) {
        if (v[i] == r) { return true; }
    }
    return false;
}

static bool rules_listed_twice(firc_rule_t *const *v, size_t n) {
    firc_rule_t **s = sorted_rules(v, n);
    bool twice = false;
    for (size_t i = 1; i < n; i++) {
        if (s != NULL ? s[i] == s[i - 1] : rule_among(v[i], v, i, NULL)) {
            twice = true;
            break;
        }
    }
    free(s);
    return twice;
}

static void free_rules_not_in(firc_rule_t **loser, size_t n_loser, firc_rule_t *const *keep, size_t n_keep,
                              bool may_repeat) {
    firc_rule_t **sk = sorted_rules(keep, n_keep);
    firc_rule_t **sl = may_repeat ? sorted_rules(loser, n_loser) : NULL;
    firc_rule_t **walk = sl != NULL ? sl : loser;
    for (size_t i = 0; i < n_loser; i++) {
        if (may_repeat && (sl != NULL ? i > 0 && sl[i] == sl[i - 1] : rule_among(loser[i], loser, i, NULL))) {
            continue;
        }
        if (!rule_among(walk[i], keep, n_keep, sk)) { firc_rule_free(walk[i]); }
    }
    free(sl);
    free(sk);
    free(loser);
}

static bool hand_rules_refused(const firc_group_t *g, const firc_group_t *next) {
    firc_group_t probe = *g;
    probe.rules = next->rules;
    probe.n_rules = next->n_rules;
    const char *field = NULL;
    size_t idx = SIZE_MAX;
    return (firc_group_is_dns(g) && firc_group_dns_check(&probe, &field) != NULL) ||
           firc_group_dscp_check(&probe, &field, &idx) != NULL ||
           firc_group_hosts_check(&probe, &field, &idx) != NULL ||
           firc_group_strategy_check(&probe, &field, &idx) != NULL;
}

void firc_app_drop_hand_rules(const firc_ruleset_t *rs, firc_group_t *next) {
    const firc_group_t *g = firc_ruleset_group(rs);
    free_rules_not_in(next->rules, next->n_rules, g->rules, g->n_rules, true);
}

firc_err_t firc_app_set_hand_rules(firc_app_t *app, firc_ruleset_t *rs, firc_group_t *next, const char *save_path,
                                   bool *unsaved) {
    *unsaved = false;
    firc_group_t *g = firc_ruleset_group_mut(rs);
    if (rules_listed_twice(next->rules, next->n_rules) || hand_rules_refused(g, next)) {
        firc_app_drop_hand_rules(rs, next);
        return FIRC_ERR_INVAL;
    }
    firc_rule_t **old = g->rules;
    size_t n_old = g->n_rules;
    app_nf_enter(app);
    g->rules = next->rules;
    g->n_rules = next->n_rules;
    firc_err_t err = firc_ruleset_runtime_enabled(rs) ? sync_group_ruleset_locked(app, rs) : FIRC_OK;
    if (err != FIRC_OK) {
        g->rules = old;
        g->n_rules = n_old;
        firc_err_t again = sync_group_ruleset_locked(app, rs);
        if (again != FIRC_OK) {
            FIRC_ERROR("group \"%s\": rules put back, group not synced: %s", g->name != NULL ? g->name : "",
                       firc_err_str(again));
        }
    }
    republish_or_log(app);
    app_nf_leave(app);
    if (err != FIRC_OK) {
        free_rules_not_in(next->rules, next->n_rules, old, n_old, false);
        return err;
    }
    free_rules_not_in(old, n_old, g->rules, g->n_rules, false);
    if (save_path == NULL) { return FIRC_OK; }
    err = firc_app_save_groups(app, save_path);
    if (err != FIRC_OK) { *unsaved = true; }
    return err;
}

static bool id_among(firc_id_t id, firc_group_t *const *keep, size_t n_keep) {
    for (size_t i = 0; i < n_keep; i++) {
        if (keep[i] != NULL && firc_id_equal(keep[i]->id, id)) { return true; }
    }
    return false;
}

static bool loses_its_pool(firc_id_t id, firc_group_t *const *keep, size_t n_keep) {
    for (size_t i = 0; i < n_keep; i++) {
        if (keep[i] != NULL && firc_id_equal(keep[i]->id, id)) { return firc_group_without_pool(keep[i]); }
    }
    return false;
}

/* keep: groups about to be re-added under the same ids, whose mappings must survive the replace */
static void clear_groups_keeping(firc_app_t *app, firc_group_t *const *keep, size_t n_keep, bool republish) {
    release_dns_snapshot(app); /* the snapshot borrows the lists freed below */
    /* forgetting a group may rebuild tables on the spot, walking the ruleset list, so the list is emptied first */
    size_t n_gone = 0, n_poolless = 0;
    firc_id_t *gone = app->n_rulesets ? calloc(2 * app->n_rulesets, sizeof(*gone)) : NULL;
    firc_id_t *poolless = gone != NULL ? gone + app->n_rulesets : NULL;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_group_t *g = firc_ruleset_group(app->rulesets[i]);
        (void)app_group_down(app, app->rulesets[i]);
        if (poolless != NULL && !firc_group_without_pool(g) && loses_its_pool(g->id, keep, n_keep)) {
            poolless[n_poolless++] = g->id;
        }
        if (!id_among(g->id, keep, n_keep)) {
            for (size_t j = 0; j < g->n_lists; j++) {
                sync_end_for_removed_list(app, g->id, g->lists[j], "group removed");
            }
            if (gone != NULL) { gone[n_gone++] = g->id; }
        }
        firc_ruleset_free(app->rulesets[i]);
    }
    app->n_rulesets = 0;
    firc_config_clear_groups(app->cfg);
    for (size_t i = 0; i < n_gone; i++) { pool_forget_group_id(app, gone[i]); }
    for (size_t i = 0; i < n_poolless; i++) { pool_drop_group_id(app, poolless[i]); }
    free(gone);
    if (republish) { republish_or_log(app); }
    retry_rearm(app);
}

static void firc_app_clear_groups_unlocked(firc_app_t *app) {
    clear_groups_keeping(app, NULL, 0, true);
}


void firc_app_clear_groups(firc_app_t *app) {
    app_nf_enter(app);
    firc_app_clear_groups_unlocked(app);
    app_nf_leave(app);
    tell_list_targets(app);
}

static void carry_list(firc_group_list_t *nw, firc_group_list_t *old) {
    nw->sync_state = old->sync_state;
    nw->sync_seq = old->sync_seq;
    nw->sync_progress = old->sync_progress;
    memcpy(nw->sync_error, old->sync_error, sizeof(nw->sync_error));
    nw->route_wait = old->route_wait;

    firc_sub_rules_free(&nw->rules);
    firc_sub_rules_move(&nw->rules, &old->rules);
    memcpy(nw->body_hash, old->body_hash, sizeof(nw->body_hash));
    nw->has_body_hash = old->has_body_hash;
    nw->last_check = old->last_check;
    nw->failed_fetches = old->failed_fetches;
    nw->cached_at = old->cached_at;
    nw->last_update = old->last_update;
    firc_sub_apply_overrides(nw, &nw->rules);

    old->has_body_hash = false;
    memset(old->body_hash, 0, sizeof(old->body_hash));
    old->sync_state = FIRC_SUB_SYNC_IDLE;
    old->last_check = 0;
}

static bool same_url(const firc_group_list_t *a, const firc_group_list_t *b) {
    return strcmp(a->url != NULL ? a->url : "", b->url != NULL ? b->url : "") == 0;
}

static void hand_over_lists(firc_app_t *app, firc_group_t *live, firc_group_t *arrival) {
    for (size_t j = 0; j < live->n_lists; j++) {
        firc_group_list_t *l = live->lists[j];
        firc_group_list_t *a = firc_group_find_list(arrival, l->id);
        if (a == NULL) {
            sync_end_for_removed_list(app, live->id, l, "list removed");
        } else if (!same_url(a, l) && list_syncing(l)) {
            sync_end_for_removed_list(app, live->id, l, "list url changed");
        }
    }
    for (size_t j = 0; j < live->n_lists; j++) {
        firc_group_list_t *l = live->lists[j];
        firc_group_list_t *a = firc_group_find_list(arrival, l->id);
        if (a != NULL && same_url(a, l)) {
            carry_list(a, l);
            a->refetch = l->refetch || strcmp(a->fetch_via, l->fetch_via) != 0;
            if (a->refetch) { a->last_check = 0; }
        }
    }
}

firc_err_t firc_app_replace_groups(firc_app_t *app, firc_group_t **groups, size_t n) {
    app_nf_enter(app);
    size_t n_was = 0;
    firc_id_t *was = app->n_rulesets != 0 ? calloc(app->n_rulesets, sizeof(*was)) : NULL;
    if (app->n_rulesets != 0 && was == NULL) {
        app_nf_leave(app);
        for (size_t i = 0; i < n; i++) { firc_group_free(groups[i]); }
        free(groups);
        return FIRC_ERR_NOMEM;
    }
    for (size_t i = 0; i < app->n_rulesets; i++) {
        if (firc_ruleset_routed(app->rulesets[i])) { was[n_was++] = firc_ruleset_group(app->rulesets[i])->id; }
    }
    size_t n_narrowed = 0;
    firc_id_t *narrowed = n != 0 ? calloc(n, sizeof(*narrowed)) : NULL;
    devices_before_t *was_dev = n_was != 0 ? calloc(n_was, sizeof(*was_dev)) : NULL;
    subnets_before_t *was_sub = n_was != 0 ? calloc(n_was, sizeof(*was_sub)) : NULL;
    if ((n != 0 && narrowed == NULL) || (n_was != 0 && (was_dev == NULL || was_sub == NULL))) {
        free(narrowed);
        free(was_dev);
        free(was_sub);
        free(was);
        app_nf_leave(app);
        for (size_t i = 0; i < n; i++) { firc_group_free(groups[i]); }
        free(groups);
        return FIRC_ERR_NOMEM;
    }
    for (size_t i = 0; i < n; i++) {
        firc_ruleset_t *old = firc_app_find_group_by_id(app, groups[i]->id);
        if (old != NULL && firc_ruleset_routed(old) &&
            firc_devsel_spec_narrows(&firc_ruleset_group(old)->devices, &groups[i]->devices)) {
            narrowed[n_narrowed++] = groups[i]->id;
        }
    }
    for (size_t w = 0; w < n_was; w++) {
        firc_ruleset_t *old = firc_app_find_group_by_id(app, was[w]);
        was_dev[w] = devices_before(old);
        was_sub[w] = subnets_before(app, old);
    }
    release_dns_snapshot(app);
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < app->cfg->n_groups; j++) {
            if (firc_id_equal(app->cfg->groups[j]->id, groups[i]->id)) {
                hand_over_lists(app, app->cfg->groups[j], groups[i]);
                break;
            }
        }
    }
    clear_groups_keeping(app, groups, n, false);
    firc_err_t err = FIRC_OK;
    size_t i = 0;
    for (; i < n; i++) {
        err = firc_app_add_group_unlocked(app, groups[i], false, NULL, 0);
        if (err != FIRC_OK) { break; }
    }
    if (app->running) {
        for (size_t k = 0; k < app->n_rulesets; k++) {
            firc_ruleset_t *rs = app->rulesets[k];
            bool was_routed = false;
            size_t at = 0;
            for (size_t w = 0; w < n_was && !was_routed; w++) {
                was_routed = firc_id_equal(was[w], firc_ruleset_group(rs)->id);
                at = w;
            }
            if (app_group_up(app, rs, NULL, 0) == FIRC_OK) {
                hold_if_newly_routed(app, rs, was_routed);
                bool narrows = was_routed && devices_narrowed_since(rs, &was_dev[at]);
                for (size_t w = 0; w < n_narrowed && !narrows; w++) {
                    narrows = firc_id_equal(narrowed[w], firc_ruleset_group(rs)->id);
                }
                if (narrows) { note_narrowed(app, rs); }
            }
            if (was_routed) { note_subnets_shrunk(app, rs, &was_sub[at]); }
        }
    }
    for (size_t w = 0; w < n_was; w++) {
        firc_nf_devices_clear(&was_dev[w].dev);
        firc_nf_prefixes_clear(&was_sub[w].p);
    }
    free(was_dev);
    free(was_sub);
    free(was);
    free(narrowed);
    for (size_t j = i + 1; j < n; j++) {
        end_sync_in_flight(app, groups[j], "group removed");
        firc_group_free(groups[j]);
    }
    republish_or_log(app);
    firc_app_request_sync_missing_unlocked(app);
    app_nf_leave(app);
    free(groups);
    tell_list_targets(app);
    return err;
}

/* moves fields from from into into in place, preserving into's address and id; frees the emptied from shell */
static void group_move_into(firc_app_t *app, firc_group_t *into, firc_group_t *from) {
    free(into->name);
    into->name = from->name;
    free(into->iface);
    into->iface = from->iface;
    for (size_t i = 0; i < into->n_iface_rest; i++) { free(into->iface_rest[i]); }
    memcpy(into->iface_rest, from->iface_rest, sizeof(into->iface_rest));
    into->n_iface_rest = from->n_iface_rest;
    into->enable = from->enable;
    for (size_t i = 0; i < into->n_rules; i++) { firc_rule_free(into->rules[i]); }
    free(into->rules);
    into->rules = from->rules;
    into->n_rules = from->n_rules;
    firc_devsel_spec_clear(&into->devices);
    into->devices = from->devices;
    free(into->resolve.server);
    into->resolve = from->resolve;
    into->block = from->block;
    into->cloudflare = from->cloudflare;
    free(into->icon);
    into->icon = from->icon;
    free(into->check);
    into->check = from->check;
    hand_over_lists(app, into, from);
    for (size_t i = 0; i < into->n_lists; i++) { firc_group_list_free(into->lists[i]); }
    free(into->lists);
    into->lists = from->lists;
    into->n_lists = from->n_lists;
    free(from); /* the shell: everything it held has moved */
}

firc_err_t firc_app_update_group(firc_app_t *app, firc_id_t id, firc_group_t *built) {
    app_nf_enter(app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    if (rs == NULL) {
        app_nf_leave(app);
        firc_group_free(built);
        return FIRC_ERR_NOENT;
    }
    firc_group_t *live = firc_ruleset_group_mut(rs);
    bool was_routed = firc_ruleset_routed(rs);
    bool to_poolless = !firc_group_without_pool(live) && firc_group_without_pool(built);
    bool narrowed = was_routed && firc_devsel_spec_narrows(&live->devices, &built->devices);
    devices_before_t before = devices_before(rs);
    subnets_before_t sub_before = subnets_before(app, rs);
    if (firc_ruleset_runtime_enabled(rs)) {
        (void)app_group_down(app, rs);
    }
    release_dns_snapshot(app);
    group_move_into(app, live, built);
    if (to_poolless) { pool_drop_group_id(app, id); }
    if (app->running && app_group_up(app, rs, NULL, 0) == FIRC_OK) {
        hold_if_newly_routed(app, rs, was_routed);
        if (narrowed || (was_routed && devices_narrowed_since(rs, &before))) { note_narrowed(app, rs); }
    }
    firc_app_request_sync_missing_unlocked(app);
    note_subnets_shrunk(app, rs, &sub_before);
    firc_nf_devices_clear(&before.dev);
    firc_err_t snap_err = republish_dns_matching_only(app);
    if (snap_err != FIRC_OK) {
        FIRC_ERROR("failed to republish DNS-matching snapshot: %s", firc_err_str(snap_err));
    }
    firc_app_republish_resolve_routes(app);
    app_nf_leave(app);
    tell_list_targets(app);
    return FIRC_OK;
}

/* a subnet rule is part of the chain, so its enable/type needs the kernel told; a name rule needs only the snapshot */
static bool is_subnet_type(const char *type) {
    return strcmp(type, FIRC_RULE_SUBNET) == 0 || strcmp(type, FIRC_RULE_SUBNET6) == 0;
}

/* "" and NULL are the same spec everywhere a proto/ports pair is compared */
static bool spec_eq(const char *a, const char *b) { return strcmp(a != NULL ? a : "", b != NULL ? b : "") == 0; }

/* whether some OTHER rule shares idx's text/proto/ports, the only case an override needs list_type to tell apart */
static bool rule_has_twin(const firc_sub_rules_t *rs, size_t idx) {
    const char *text = firc_sub_rules_text(rs, idx);
    const char *proto = firc_sub_rules_proto(rs, idx), *ports = firc_sub_rules_ports(rs, idx);
    const char *answer = firc_sub_rules_answer(rs, idx);
    for (size_t j = 0; j < rs->n; j++) {
        if (j != idx && strcmp(firc_sub_rules_text(rs, j), text) == 0 &&
            spec_eq(firc_sub_rules_proto(rs, j), proto) && spec_eq(firc_sub_rules_ports(rs, j), ports) &&
            spec_eq(firc_sub_rules_answer(rs, j), answer)) {
            return true;
        }
    }
    return false;
}

/* a later PATCH finding no twin must still land on this entry, or the edit silently reverts at the next sync */
static bool has_typed_override(const firc_group_list_t *l, const firc_sub_rule_key_t *key) {
    for (size_t i = 0; i < l->n_overrides; i++) {
        const firc_sub_override_t *o = l->overrides[i];
        if (strcmp(o->rule, key->text) == 0 && spec_eq(o->list_type, key->list_type) &&
            spec_eq(o->proto, key->proto) && spec_eq(o->ports, key->ports) && spec_eq(o->answer, key->answer)) {
            return true;
        }
    }
    return false;
}

firc_err_t firc_app_patch_list_rules(firc_app_t *app, firc_id_t id, firc_id_t list_id,
                                     const firc_list_rule_edit_t *edits, size_t n, char *msg, size_t msg_len) {
    app_nf_enter(app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    firc_group_list_t *l = rs != NULL ? firc_group_find_list(firc_ruleset_group(rs), list_id) : NULL;
    if (l == NULL) {
        app_nf_leave(app);
        return FIRC_ERR_NOENT;
    }
    if (n == 0) {
        app_nf_leave(app);
        return FIRC_OK;
    }
    /* pass one resolves every edit before any is applied: the rule's index and, for a type edit, the override to store */
    size_t *at = calloc(n, sizeof(*at));
    const char **override = calloc(n, sizeof(*override));
    if (at == NULL || override == NULL) {
        free(at);
        free(override);
        app_nf_leave(app);
        return FIRC_ERR_NOMEM;
    }
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; err == FIRC_OK && i < n; i++) {
        if (!firc_sub_rules_find_id(&l->rules, edits[i].rule, &at[i])) {
            err = FIRC_ERR_NOENT;
            break;
        }
        if (edits[i].type == NULL) { continue; }
        const char *text = firc_sub_rules_text(&l->rules, at[i]);
        const char *proto = firc_sub_rules_proto(&l->rules, at[i]),
                   *ports = firc_sub_rules_ports(&l->rules, at[i]);
        const char *why = NULL;
        if (!firc_list_rule_is_usable(edits[i].type, text, proto, ports, &why)) {
            snprintf(msg, msg_len, "rule \"%.*s\" (type \"%.*s\"): %.90s",
                     firc_utf8_clamp(text, 120), text, firc_utf8_clamp(edits[i].type, 20),
                     edits[i].type, why != NULL ? why : "unusable");
            err = FIRC_ERR_INVAL;
            break;
        }
        /* an override exists to disagree with the list: a type equal to the one the list gave is stored as "", clearing it */
        const char *given = firc_sub_rules_list_type(&l->rules, at[i]);
        override[i] = strcmp(given, edits[i].type) == 0 ? "" : edits[i].type;
    }
    if (err != FIRC_OK) { /* refused before anything changed */
        free(at);
        free(override);
        app_nf_leave(app);
        return err;
    }

    bool chain_touched = false; /* pass two can only fail for memory; whatever it applied before that is published below like a whole edit */
    for (size_t i = 0; i < n; i++) {
        const char *text = firc_sub_rules_text(&l->rules, at[i]);
        const char *given = firc_sub_rules_list_type(&l->rules, at[i]);
        const char *proto = firc_sub_rules_proto(&l->rules, at[i]),
                   *ports = firc_sub_rules_ports(&l->rules, at[i]);
        /* keyed by text+spec alone, except a twin of a different type: then the list's own type joins the key too */
        if (edits[i].has_enable || override[i] != NULL) {
            firc_sub_rule_key_t key = {.text = text,
                                       .list_type = given,
                                       .proto = proto,
                                       .ports = ports,
                                       .answer = firc_sub_rules_answer(&l->rules, at[i])};
            if (!rule_has_twin(&l->rules, at[i]) && !has_typed_override(l, &key)) { key.list_type = NULL; }
            err = firc_group_list_set_override(l, &key, override[i],
                                               edits[i].has_enable ? &edits[i].enable : NULL);
            if (err != FIRC_OK) { break; }
        }
        if (is_subnet_type(firc_sub_rules_type(&l->rules, at[i]))) { chain_touched = true; }
        if (edits[i].has_enable) { l->rules.v[at[i]].enable = edits[i].enable; }
        if (edits[i].type != NULL) { firc_sub_rules_set_type(&l->rules, at[i], edits[i].type); }
        if (is_subnet_type(firc_sub_rules_type(&l->rules, at[i]))) { chain_touched = true; }
    }
    free(at);
    free(override);
    release_dns_snapshot(app);
    firc_list_index_drop(&l->rules);
    l->rules.stamp = firc_group_list_overrides_stamp(l);
    republish_or_log(app);
    if (chain_touched && firc_ruleset_runtime_enabled(rs)) {
        firc_err_t serr = sync_group_ruleset_locked(app, rs);
        if (err == FIRC_OK) { err = serr; }
    }
    app_nf_leave(app);
    return err;
}

uint64_t firc_app_nf_enters_for_test(const firc_app_t *app) { return app->nf_enters; }
uint64_t firc_app_nf_passes_for_test(const firc_app_t *app) {
    return app->committer ? firc_nfcommit_passes(app->committer) : 0;
}

uint64_t firc_app_nf_last_completed_pass_for_test(const firc_app_t *app) {
    return app->committer ? firc_nfcommit_last_completed_pass(app->committer) : 0;
}

uint64_t firc_app_nf_change_for_test(const firc_app_t *app) { return app->nf_change; }
void firc_app_pay_flushes_for_test(firc_app_t *app, uint64_t ticket) { pay_flushes(app, ticket); }

/* forgets a group that is gone: its mappings, its chunks (parked for the quarantine window) */
static void pool_drop_group_id(firc_app_t *app, firc_id_t gid) {
    if (app->pool == NULL) { return; }
    char id[FIRC_ID_STR_LEN];
    firc_id_format(gid, id);
    firc_fakeip_drop_group(app->pool, id, (int64_t)time(NULL));
    firc_app_pool_changed(app);
}

static void pool_forget_group_id(firc_app_t *app, firc_id_t gid) {
    char id[FIRC_ID_STR_LEN];
    firc_id_format(gid, id);
    /* the mark field goes back too, but not while a flush of its flows is still queued: pay_flushes forgets it then */
    if (!flush_queued_for(app, gid)) { firc_rtnl_forget_mark_field(app->rtnl, id); }
    pool_drop_group_id(app, gid);
}


static void firc_app_remove_group_by_index_unlocked(firc_app_t *app, size_t idx) {
    if (idx >= app->n_rulesets) { return; }
    /* out of the kernel before the config: ip rules/routes now, the chain with the next pass */
    if (firc_ruleset_runtime_enabled(app->rulesets[idx])) {
        (void)app_group_down(app, app->rulesets[idx]);
    }
    firc_group_t *g = app->cfg->groups[idx];
    firc_id_t gid = g->id;
    firc_ruleset_free(app->rulesets[idx]);
    rulesets_remove_at(app, idx);
    release_dns_snapshot(app); /* it borrows the list freed next */
    for (size_t j = 0; j < g->n_lists; j++) { sync_end_for_removed_list(app, gid, g->lists[j], "group removed"); }
    firc_config_remove_group_by_index(app->cfg, idx);
    pool_forget_group_id(app, gid); /* after the list is consistent: see clear_groups_keeping */
    republish_or_log(app);
    retry_rearm(app); /* a failed group gone takes its timer with it */
}

void firc_app_remove_group_by_index(firc_app_t *app, size_t idx) {
    app_nf_enter(app);
    firc_app_remove_group_by_index_unlocked(app, idx);
    app_nf_leave(app);
    tell_list_targets(app);
}

static bool firc_app_remove_group_by_id_unlocked(firc_app_t *app, firc_id_t id) {
    for (size_t i = 0; i < app->n_rulesets; i++) {
        if (firc_id_equal(firc_ruleset_group(app->rulesets[i])->id, id)) {
            firc_app_remove_group_by_index_unlocked(app, i);
            return true;
        }
    }
    return false;
}

bool firc_app_remove_group_by_id(firc_app_t *app, firc_id_t id) {
    app_nf_enter(app);
    bool r = firc_app_remove_group_by_id_unlocked(app, id);
    app_nf_leave(app);
    tell_list_targets(app);
    return r;
}

static uint64_t sync_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* the seq answers three questions (exists, url unchanged, no newer request); checked here and nowhere else */
static bool sync_seq_is_current(const firc_group_list_t *list, const firc_sub_event_t *ev) {
    return ev->seq == list->sync_seq;
}

/* unflattened: a server refusal names its HTTP status, the four reasons call for four operator actions */
static void sync_set_error(firc_group_list_t *list, firc_err_t err, long http_status, const char *why) {
    list->sync_state = FIRC_SUB_SYNC_ERROR;
    if (why != NULL) {
        snprintf(list->sync_error, sizeof(list->sync_error), "%s", why);
    } else if (http_status != 0) {
        snprintf(list->sync_error, sizeof(list->sync_error), "%s: HTTP %ld", firc_err_str(err),
                 http_status);
    } else {
        snprintf(list->sync_error, sizeof(list->sync_error), "%s", firc_err_str(err));
    }
}

static void sync_set_idle(firc_group_list_t *list) {
    list->sync_state = FIRC_SUB_SYNC_IDLE;
    list->sync_error[0] = '\0';
}

static void warn_unusable_overrides(const char *owner_name, const firc_sub_rules_t *rules) {
    size_t unusable = 0;
    const char *first_why = "", *first_type = "", *first_rule = "";
    for (size_t i = 0; i < rules->n; i++) {
        if (rules->v[i].type == rules->v[i].list_type || !firc_sub_rules_enable(rules, i)) { continue; }
        const char *type = firc_sub_rules_type(rules, i);
        const char *text = firc_sub_rules_text(rules, i);
        const char *proto = firc_sub_rules_proto(rules, i), *ports = firc_sub_rules_ports(rules, i);
        const char *why = NULL;
        if (!firc_rule_spec_is_usable(type, text, proto, ports, &why)) {
            if (unusable == 0) {
                first_why = why ? why : "unusable";
                first_type = type;
                first_rule = text;
            }
            unusable++;
        }
    }
    if (unusable > 0) {
        FIRC_WARN("group \"%s\": %zu line(s) give a rule the daemon cannot use and that "
                  "routes nothing, the first being %s (type \"%s\", rule \"%s\")",
                  owner_name, unusable, first_why, first_type, first_rule);
    }
}

static firc_err_t firc_app_request_sync_unlocked(firc_app_t *app, firc_id_t id, firc_id_t list_id); /* for "ask again" on a stale UNCHANGED */
static firc_group_list_t *find_list(firc_app_t *app, firc_id_t id, firc_id_t list_id, const char **name); /* defined below */

static void sync_landed(firc_app_t *app, firc_group_list_t *list, const firc_sub_event_t *ev, const char *name) {
    if (!ev->from_cache) {
        list->cached_at = 0;
        list->failed_fetches = 0;
        return;
    }
    list->cached_at = ev->cached_at;
    list->last_update = ev->cached_at > 0 && ev->cached_at <= (int64_t)UINT32_MAX ? (uint32_t)ev->cached_at : 0;
    firc_err_t qerr = firc_app_request_sync_unlocked(app, ev->group_id, ev->list_id);
    if (qerr != FIRC_OK) {
        FIRC_WARN("\"%s\": could not ask for the fetch its cached list is owed: %s", name, firc_err_str(qerr));
    }
}

static void sweep_after_first_load(firc_app_t *app, firc_id_t id) {
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    static const firc_nf_prefixes_t none = {NULL, 0};
    if (rs != NULL && queue_field_sweep(app, rs, &none)) { app_request_more_locked(app); }
}

typedef struct sync_item {
    firc_sub_event_t *ev;
    firc_group_list_t *list;
    const char *name;
    firc_err_t err;
    bool changed;
    bool staged;
    bool first_load;
    bool sweep_after;
    firc_sub_rules_t prev_rules;
    uint32_t prev_last_check;
    uint32_t prev_last_update;
    uint64_t rebuild_ms, snapshot_ms;
} sync_item_t;

typedef struct sync_batch {
    sync_item_t *items;
    size_t n;
    bool republish;
} sync_batch_t;

static bool route_pending(const firc_sub_event_t *ev) {
    return ev->result == FIRC_SUB_RESULT_ERROR && ev->route_refused && ev->why != NULL &&
           strcmp(ev->why, FIRC_SUB_WHY_ROUTE_PENDING) == 0;
}

static void stage_sync_result(firc_app_t *app, sync_batch_t *b, sync_item_t *it, int64_t now_unix) {
    firc_sub_event_t *ev = it->ev;
    it->list = find_list(app, ev->group_id, ev->list_id, &it->name);
    if (it->list == NULL) {
        it->err = FIRC_ERR_NOENT;
        return;
    }
    firc_group_list_t *list = it->list;
    const char *name = it->name;
    if (!sync_seq_is_current(list, ev)) {
        FIRC_DEBUG("\"%s\": a superseded result (seq %llu, latest %llu) is dropped", name,
                   (unsigned long long)ev->seq, (unsigned long long)list->sync_seq);
        it->list = NULL;
        return;
    }

    if (route_pending(ev)) {
        char why[sizeof list->sync_error];
        uint32_t field = 0;
        if (!firc_app_via_route_of(app, list->fetch_via, &field, why, sizeof why) || field == 0) {
            sync_set_error(list, FIRC_ERR_STATE, 0, why);
        }
        return;
    }
    list->sync_progress.applying = true;
    if (app->sync_listener != NULL) {
        app->sync_listener(app->sync_listener_ud, ev->group_id, list, false);
    }

    switch (ev->result) {
    case FIRC_SUB_RESULT_ERROR:
        sync_set_error(list, ev->err, ev->http_status, ev->why);
        list->last_check = (uint32_t)now_unix;
        if (firc_group_list_untried(list)) { b->republish = true; }
        if (list->failed_fetches < UINT8_MAX) { list->failed_fetches++; }
        if (list->cached_at != 0) {
            char when[32];
            struct tm tm;
            time_t at = (time_t)list->cached_at;
            if (gmtime_r(&at, &tm) == NULL || strftime(when, sizeof(when), "%Y-%m-%d %H:%M UTC", &tm) == 0) {
                snprintf(when, sizeof(when), "%lld", (long long)list->cached_at);
            }
            FIRC_WARN("group \"%s\": list %.*s was not synced: %s; using the copy of %s", name, LIST_URL_CLIP,
                      list->url != NULL ? list->url : "", list->sync_error, when);
        } else {
            FIRC_WARN("group \"%s\": list %.*s was not synced: %s", name, LIST_URL_CLIP,
                      list->url != NULL ? list->url : "", list->sync_error);
        }
        it->err = ev->err;
        break;

    case FIRC_SUB_RESULT_UNCHANGED:
        if (!list->has_body_hash) {
            FIRC_DEBUG("\"%s\": unchanged against a hash this list no longer holds; "
                       "re-requesting",
                       name);
            list->last_check = (uint32_t)now_unix;
            sync_set_idle(list);
            firc_err_t qerr = firc_app_request_sync_unlocked(app, ev->group_id, ev->list_id);
            if (qerr != FIRC_OK) {
                FIRC_WARN("\"%s\": could not ask for the parse it needs: %s", name,
                          firc_err_str(qerr));
            }
            break;
        }
        FIRC_DEBUG("\"%s\": the list is the same bytes as last time, not parsed", name);
        memcpy(list->body_hash, ev->hash, sizeof(list->body_hash));
        list->has_body_hash = true;
        list->last_check = (uint32_t)now_unix;
        sync_set_idle(list);
        list->cached_at = 0;
        list->failed_fetches = 0;
        break;

    case FIRC_SUB_RESULT_PARSED: {
        if (ev->dropped > 0) {
            FIRC_WARN("group \"%s\": %zu entr(y/ies) of its list are neither a name, an address nor "
                      "a regex as written, and were dropped",
                      name, ev->dropped);
        }
        if (ev->unconstrained > 0) {
            FIRC_WARN("group \"%s\": %zu name(s) of its list came with a protocol or port that a name "
                      "rule cannot keep, and route every protocol and port",
                      name, ev->unconstrained);
        }
        if (list->rules.n == ev->rules.n && list->rules.digest == ev->rules.digest) {
            bool first_list = !list->has_body_hash;
            firc_sub_rules_free(&ev->rules);
            memcpy(list->body_hash, ev->hash, sizeof(list->body_hash));
            list->has_body_hash = true;
            if (!ev->from_cache) { list->last_check = (uint32_t)now_unix; }
            sync_set_idle(list);
            sync_landed(app, list, ev, name);
            if (first_list) {
                b->republish = true;
                it->sweep_after = true;
            }
            break;
        }
        firc_sub_apply_overrides(list, &ev->rules);
        it->first_load = !list->has_body_hash;
        it->prev_rules = list->rules;
        it->prev_last_check = list->last_check;
        it->prev_last_update = list->last_update;
        list->rules = ev->rules;
        firc_sub_rules_init(&ev->rules);
        if (!ev->from_cache) {
            list->last_check = (uint32_t)now_unix;
            list->last_update = (uint32_t)now_unix;
        }

        warn_unusable_overrides(name, &list->rules);
        it->staged = true;
        it->changed = true;
        break;
    }
    }
}

static void rollback_staged(sync_item_t *it, firc_err_t err) {
    firc_sub_rules_free(&it->list->rules);
    it->list->rules = it->prev_rules;
    it->list->last_check = it->prev_last_check;
    it->list->last_update = it->prev_last_update;
    sync_set_error(it->list, err, 0, NULL);
    it->err = err;
}

static void keep_staged(firc_app_t *app, sync_item_t *it) {
    firc_sub_rules_free(&it->prev_rules);
    /* set BEFORE the republish: snapshot.c reads has_body_hash on the live group at build time */
    memcpy(it->list->body_hash, it->ev->hash, sizeof(it->list->body_hash));
    it->list->has_body_hash = true;
    sync_set_idle(it->list);
    sync_landed(app, it->list, it->ev, it->name);
}

static void flush_sync_batch(firc_app_t *app, sync_batch_t *b) {
    bool any_staged = false;
    for (size_t i = 0; i < b->n; i++) { any_staged = any_staged || b->items[i].staged; }
    if (!any_staged && !b->republish) { return; }

    release_dns_snapshot(app); /* before anything new is built: holding both was the transition the router could not survive. Old rules stay until the resync succeeds, for the rollback. */
    sync_item_t *last = NULL;
    for (size_t i = 0; i < b->n; i++) {
        if (!b->items[i].staged) { continue; }
        firc_id_t gid = b->items[i].ev->group_id;
        uint64_t t0 = sync_mono_ms();
        firc_ruleset_t *group_rs = firc_app_find_group_by_id(app, gid);
        firc_err_t err = group_rs != NULL ? sync_group_ruleset_locked(app, group_rs) : FIRC_ERR_NOENT;
        b->items[i].rebuild_ms = sync_mono_ms() - t0;
        bool first_load = false;
        for (size_t j = i; j < b->n; j++) {
            sync_item_t *o = &b->items[j];
            if (!o->staged || !firc_id_equal(o->ev->group_id, gid)) { continue; }
            o->staged = false;
            last = o;
            if (err != FIRC_OK) {
                rollback_staged(o, err);
                continue;
            }
            keep_staged(app, o);
            first_load = first_load || o->first_load;
        }
        if (err != FIRC_OK) {
            firc_err_t rollback_err = group_rs != NULL ? sync_group_ruleset_locked(app, group_rs) : FIRC_ERR_NOENT;
            if (rollback_err != FIRC_OK) {
                FIRC_ERROR("failed to rollback the group's ruleset: %s", firc_err_str(rollback_err));
            }
        } else if (first_load) {
            sweep_after_first_load(app, gid);
        }
    }

    uint64_t t3 = sync_mono_ms();
    republish_or_log(app);
    if (last != NULL) { last->snapshot_ms = sync_mono_ms() - t3; }
    for (size_t i = 0; i < b->n; i++) {
        if (b->items[i].sweep_after) { sweep_after_first_load(app, b->items[i].ev->group_id); }
    }

}

static void finish_sync_item(const sync_item_t *it) {
    if (it->list == NULL) { return; }
    it->list->sync_progress.applying = false;
    if (it->ev->result == FIRC_SUB_RESULT_PARSED) { /* tools/bench/run_sub_cost.sh sums this format */
        FIRC_DEBUG("%s: sync applied: rebuild %llu ms, snapshot %llu ms, rules %zu",
                   it->name, (unsigned long long)it->rebuild_ms, (unsigned long long)it->snapshot_ms,
                   it->list->rules.n);
    }
}

static void requeue_if_back(firc_app_t *app, const sync_item_t *it);

static void settle_sync_item(firc_app_t *app, const sync_item_t *it) {
    if (it->list != NULL) { requeue_if_back(app, it); }
}

static bool later_result_of_group(const sync_batch_t *b, size_t i) {
    for (size_t j = i + 1; j < b->n; j++) {
        if (b->items[j].list != NULL && firc_id_equal(b->items[j].ev->group_id, b->items[i].ev->group_id)) {
            return true;
        }
    }
    return false;
}

static bool waits_for_route(firc_app_t *app, const firc_group_list_t *l) {
    if (!l->route_wait || !list_on_target(l, NULL)) { return false; }
    const via_entry_t *e = via_find(app, l->fetch_via);
    return e == NULL || !e->up || e->mark == 0;
}

static void requeue_target_if_back(firc_app_t *app, const sync_item_t *it) {
    firc_group_list_t *l = it->list;
    l->route_wait = it->ev->result == FIRC_SUB_RESULT_ERROR && it->ev->route_refused;
    if (!l->route_wait) {
        l->down_requeued = false;
        return;
    }
    const firc_group_t *g = find_group(app, it->ev->group_id);
    const via_entry_t *e = via_find(app, l->fetch_via);
    bool back = g != NULL && g->enable && e != NULL && e->up && e->mark != 0;
    bool stuck = route_pending(it->ev) && l->sync_state != FIRC_SUB_SYNC_ERROR;
    if (stuck && !back) {
        sync_set_idle(l);
        tell_list(app, it->ev->group_id, l);
        return;
    }
    if (!back || (l->down_requeued && !stuck)) { return; }
    l->down_requeued = true;
    firc_err_t err = firc_app_request_sync_unlocked(app, it->ev->group_id, l->id);
    if (err != FIRC_OK && stuck) {
        sync_set_error(l, err, 0, NULL);
        tell_list(app, it->ev->group_id, l);
    }
}

static void requeue_if_back(firc_app_t *app, const sync_item_t *it) {
    firc_group_list_t *l = it->list;
    if (list_on_target(l, NULL)) {
        requeue_target_if_back(app, it);
        return;
    }
    bool down = it->ev->result == FIRC_SUB_RESULT_ERROR && strcmp(l->sync_error, FIRC_SUB_WHY_GROUP_DOWN) == 0;
    if (!down) {
        l->down_requeued = false;
        return;
    }
    uint32_t mark = 0;
    if (strcmp(l->fetch_via, "group") != 0 || l->down_requeued || !via_still_routed(app, it->ev->group_id, 0) || !firc_app_group_fetch_mark(app, it->ev->group_id, &mark)) {
        return;
    }
    l->down_requeued = true;
    (void)firc_app_request_sync_unlocked(app, it->ev->group_id, l->id);
}

static void apply_sync_batch(firc_app_t *app, sync_batch_t *b) {
    flush_sync_batch(app, b);
    for (size_t i = 0; i < b->n; i++) { finish_sync_item(&b->items[i]); }
    app_nf_leave(app);
    for (size_t i = 0; i < b->n; i++) {
        sync_item_t *it = &b->items[i];
        if (it->list != NULL) {
            if (it->err != FIRC_OK && it->ev->result != FIRC_SUB_RESULT_ERROR) {
                FIRC_WARN("\"%s\": list %.*s: sync failed: %s", it->name, LIST_URL_CLIP,
                          it->list->url != NULL ? it->list->url : "", firc_err_str(it->err));
            }
            if (app->sync_listener != NULL) {
                firc_id_t gid = it->ev->group_id;
                app->sync_listener(app->sync_listener_ud, gid, it->list,
                                   !later_result_of_group(b, i) && group_stream_ends(app, gid));
            }
            settle_sync_item(app, it);
        }
        firc_sub_event_free(it->ev);
    }
    b->n = 0;
    b->republish = false;
}

/* STARTED/PROGRESS take no lock: they write only the list's own sync fields, which no pass reads */
static void apply_sync_events(firc_app_t *app, firc_sub_event_t *head, int64_t now_unix) {
    size_t n_results = 0;
    for (firc_sub_event_t *ev = head; ev != NULL; ev = ev->next) {
        if (ev->kind == FIRC_SUB_EV_RESULT) { n_results++; }
    }
    sync_item_t one;
    sync_batch_t b = {.items = n_results > 1 ? calloc(n_results, sizeof(*b.items)) : NULL};
    size_t cap = b.items != NULL ? n_results : 1;
    if (b.items == NULL) { b.items = &one; }

    bool idle = false;
    firc_sub_event_t *next = NULL;
    for (firc_sub_event_t *ev = head; ev != NULL; ev = next) {
        next = ev->next;
        ev->next = NULL;
        if (ev->kind == FIRC_SUB_EV_RESULT && app->via_hold.on && ev->seq == app->via_hold.seq &&
            firc_id_equal(ev->group_id, app->via_hold.group_id) && firc_id_equal(ev->list_id, app->via_hold.list_id)) {
            app->via_hold.on = false;
            idle = true;
        }
        const char *name = NULL;
        firc_group_list_t *list = find_list(app, ev->group_id, ev->list_id, &name);
        if (list == NULL) {
            char idbuf[FIRC_ID_STR_LEN];
            firc_id_format(ev->group_id, idbuf);
            FIRC_DEBUG("sync event for %s, which is gone: dropped", idbuf);
            firc_sub_event_free(ev);
            continue;
        }
        if (!sync_seq_is_current(list, ev)) {
            FIRC_DEBUG("\"%s\": a superseded sync event (seq %llu, latest %llu) is dropped", name,
                       (unsigned long long)ev->seq, (unsigned long long)list->sync_seq);
            firc_sub_event_free(ev);
            continue;
        }
        if (ev->kind != FIRC_SUB_EV_RESULT) {
            if (ev->kind == FIRC_SUB_EV_STARTED) {
                list->sync_state = FIRC_SUB_SYNC_FETCHING;
                memset(&list->sync_progress, 0, sizeof(list->sync_progress));
            } else {
                list->sync_progress.stage = ev->stage;
                list->sync_progress.bytes = ev->bytes;
                list->sync_progress.total = ev->total;
                list->sync_progress.lines = ev->lines;
                list->sync_progress.applying = false;
            }
            if (app->sync_listener != NULL) { app->sync_listener(app->sync_listener_ud, ev->group_id, list, false); }
            firc_sub_event_free(ev);
            continue;
        }
        if (b.n == 0) { app_nf_enter(app); }
        b.items[b.n] = (sync_item_t){.ev = ev};
        stage_sync_result(app, &b, &b.items[b.n], now_unix);
        b.n++;
        if (b.n == cap) { apply_sync_batch(app, &b); }
    }
    if (b.n > 0) { apply_sync_batch(app, &b); }
    if (b.items != &one) { free(b.items); }
    if (n_results > 0) { malloc_trim(0); }
    if (idle && app->via_idle != NULL) { app->via_idle(app->via_idle_ud); }
}

void firc_app_on_sync_event(firc_app_t *app, firc_sub_event_t *ev, int64_t now_unix) {
    if (ev == NULL) { return; }
    if (app == NULL) {
        firc_sub_event_free(ev);
        return;
    }
    ev->next = NULL;
    apply_sync_events(app, ev, now_unix);
}

void firc_app_set_sync_listener(firc_app_t *app, firc_app_sync_listener_fn fn, void *ud) {
    app->sync_listener = fn;
    app->sync_listener_ud = ud;
}

/* NULL when no group has id, or it holds no list list_id */
static firc_group_list_t *find_list(firc_app_t *app, firc_id_t id, firc_id_t list_id, const char **name) {
    firc_group_t *g = find_group(app, id);
    if (g == NULL) { return NULL; }
    if (name != NULL) { *name = g->name != NULL ? g->name : ""; }
    return firc_group_find_list(g, list_id);
}

typedef struct route_ask {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int refs;
    bool done;
    bool abandoned;
    firc_app_t *app;
    firc_id_t id;
    uint32_t mark;
    bool resolve;
    int pending;
    char via[22];
    uint32_t via_mark;
    char host[256];
    char v4[512];
    char v6[640];
    bool hold;
    firc_id_t list_id;
    uint64_t seq;
    bool automatic;
    char why[96];
} route_ask_t;

static void route_ask_unref(route_ask_t *a) {
    pthread_mutex_lock(&a->mu);
    bool last = --a->refs == 0;
    pthread_mutex_unlock(&a->mu);
    if (!last) { return; }
    pthread_cond_destroy(&a->cv);
    pthread_mutex_destroy(&a->mu);
    free(a);
}

static bool via_hold_take(firc_app_t *app, const route_ask_t *a, uint32_t field) {
    if (app->via_hold.on) {
        FIRC_WARN("tunnels: a list fetch through %s is refused: another one still holds a route", a->via);
        return false;
    }
    app->via_hold.on = true;
    app->via_hold.group_id = a->id;
    app->via_hold.list_id = a->list_id;
    app->via_hold.seq = a->seq;
    app->via_hold.field = field;
    return true;
}

static void route_ask_finish(route_ask_t *a, uint32_t mark) {
    pthread_mutex_lock(&a->mu);
    if (a->hold && mark != 0) {
        bool held = !a->abandoned && via_hold_take(a->app, a, mark);
        mark = held ? mark | FIRC_MARK_HANDLED : 0;
        if (!held) { snprintf(a->why, sizeof a->why, "the route through %s is held by another fetch", a->via); }
    }
    a->mark = mark;
    a->done = true;
    pthread_cond_signal(&a->cv);
    pthread_mutex_unlock(&a->mu);
    route_ask_unref(a);
}

static void addr_append(char *buf, size_t cap, const char *addr) {
    size_t n = strlen(buf);
    if (n + strlen(addr) + 2 > cap) { return; }
    snprintf(buf + n, cap - n, "%s%s", n > 0 ? "," : "", addr);
}

#define HOST_CHAIN_MAX 16

typedef struct {
    uint8_t names[HOST_CHAIN_MAX][FIRC_DNS_MAX_NAME];
    size_t lens[HOST_CHAIN_MAX];
    size_t n;
} host_chain_t;

static bool chain_has(const host_chain_t *c, const uint8_t *name, size_t len) {
    for (size_t i = 0; i < c->n; i++) {
        if (c->lens[i] != len) { continue; }
        size_t k = 0;
        while (k < len && tolower(c->names[i][k]) == tolower(name[k])) { k++; }
        if (k == len) { return true; }
    }
    return false;
}

static void chain_add(host_chain_t *c, const uint8_t *name, size_t len) {
    if (c->n >= HOST_CHAIN_MAX || len > FIRC_DNS_MAX_NAME || chain_has(c, name, len)) { return; }
    memcpy(c->names[c->n], name, len);
    c->lens[c->n++] = len;
}

static void chain_build(host_chain_t *c, const char *host, const firc_dns_msg_t *answer) {
    c->n = 0;
    size_t len = 0;
    if (!firc_dns_name_from_text(host, c->names[0], &len)) { return; }
    c->lens[0] = len;
    c->n = 1;
    for (size_t pass = 0; pass < answer->n_answers; pass++) {
        size_t before = c->n;
        for (size_t i = 0; i < answer->n_answers; i++) {
            const firc_dns_rr_t *rr = &answer->answers[i];
            if (rr->rtype == FIRC_DNS_TYPE_CNAME && chain_has(c, rr->name, rr->name_len)) {
                chain_add(c, rr->rdata, rr->rdata_len);
            }
        }
        if (c->n == before) { break; }
    }
}

static void on_host_answer(void *ud, const firc_dns_msg_t *answer) {
    route_ask_t *a = ud;
    host_chain_t chain = {.n = 0};
    if (answer != NULL) { chain_build(&chain, a->host, answer); }
    for (size_t i = 0; answer != NULL && i < answer->n_answers; i++) {
        const firc_dns_rr_t *rr = &answer->answers[i];
        char text[INET6_ADDRSTRLEN + 2];
        if (!chain_has(&chain, rr->name, rr->name_len)) { continue; }
        if (rr->rtype == FIRC_DNS_TYPE_A && rr->rdata_len == 4 && rr->rdata[0] != 0 && rr->rdata[0] != 127) {
            inet_ntop(AF_INET, rr->rdata, text, sizeof text);
            addr_append(a->v4, sizeof a->v4, text);
        } else if (rr->rtype == FIRC_DNS_TYPE_AAAA && rr->rdata_len == 16) {
            struct in6_addr in6;
            memcpy(&in6, rr->rdata, sizeof in6);
            if (IN6_IS_ADDR_UNSPECIFIED(&in6) || IN6_IS_ADDR_LOOPBACK(&in6) || IN6_IS_ADDR_V4MAPPED(&in6)) { continue; }
            text[0] = '[';
            inet_ntop(AF_INET6, &in6, text + 1, sizeof text - 2);
            strcat(text, "]");
            addr_append(a->v6, sizeof a->v6, text);
        }
    }
    if (--a->pending == 0) { route_ask_finish(a, a->v4[0] != '\0' || a->v6[0] != '\0'); }
}

static void host_lookup(route_ask_t *a, const firc_dnsproxy_route_t *rt, uint16_t qtype) {
    a->pending++;
    if (firc_dnsproxy_lookup(a->app->proxy, rt, a->host, qtype, on_host_answer, a) != FIRC_OK) { a->pending--; }
}

static void via_resolve_start(route_ask_t *a) {
    firc_app_t *app = a->app;
    if (app->via_resolve != NULL) {
        route_ask_finish(a, app->via_resolve(app->via_resolve_ud, a->via, a->via_mark, a->host, a->v4, sizeof a->v4));
        return;
    }
    const via_entry_t *e = via_find(app, a->via);
    if (e == NULL || app->proxy == NULL || app->router == NULL) {
        FIRC_DEBUG("tunnels: fetch route through %s: %s not resolved: the route is gone", a->via, a->host);
        route_ask_finish(a, 0);
        return;
    }
    firc_dnsproxy_route_t rt;
    if (!firc_resolve_router_group_route(app->router, e->id, &rt) || rt.servfail) {
        FIRC_INFO("tunnels: fetch route through %s: %s not resolved: the route has no resolver", a->via, a->host);
        route_ask_finish(a, 0);
        return;
    }
    if (rt.mark != a->via_mark) {
        FIRC_DEBUG("tunnels: fetch route through %s: %s not resolved: the route's mark moved", a->via, a->host);
        route_ask_finish(a, 0);
        return;
    }
    a->pending = 1;
    host_lookup(a, &rt, FIRC_DNS_TYPE_A);
    if (firc_resolve_router_carries_v6(app->router, e->id)) { host_lookup(a, &rt, FIRC_DNS_TYPE_AAAA); }
    on_host_answer(a, NULL);
}

static void host_resolve_start(route_ask_t *a) {
    firc_app_t *app = a->app;
    if (a->via[0] != '\0') {
        via_resolve_start(a);
        return;
    }
    if (app->host_resolve != NULL) {
        route_ask_finish(a, app->host_resolve(app->host_resolve_ud, a->id, a->host, a->v4, sizeof a->v4));
        return;
    }
    if (app->proxy == NULL) {
        route_ask_finish(a, 0);
        return;
    }
    firc_dnsproxy_route_t rt;
    bool own = app->router != NULL && firc_resolve_router_group_route(app->router, a->id, &rt);
    if (own && rt.servfail) {
        FIRC_INFO("group \"%s\": %s not resolved: the group's resolver is unavailable and fallback is off",
                  rt.group_name, a->host);
        route_ask_finish(a, 0);
        return;
    }
    a->pending = 1;
    host_lookup(a, own ? &rt : NULL, FIRC_DNS_TYPE_A);
    if (app->router != NULL && firc_resolve_router_carries_v6(app->router, a->id)) {
        host_lookup(a, own ? &rt : NULL, FIRC_DNS_TYPE_AAAA);
    }
    on_host_answer(a, NULL);
}

static uint32_t target_answer(route_ask_t *a) {
    uint32_t field = 0;
    if (firc_app_via_route_of(a->app, a->via, &field, a->why, sizeof a->why) && field == 0 && a->automatic &&
        !via_find(a->app, a->via)->ever_up) {
        snprintf(a->why, sizeof a->why, "%s", FIRC_SUB_WHY_ROUTE_PENDING);
    }
    return field;
}

static void route_ask_answer(route_ask_t *a, bool ask) {
    pthread_mutex_lock(&a->mu);
    bool abandoned = a->abandoned;
    pthread_mutex_unlock(&a->mu);
    if (ask && !abandoned && a->resolve) {
        host_resolve_start(a);
        return;
    }
    uint32_t mark = 0;
    if (ask && a->hold) {
        mark = target_answer(a);
    } else if (ask && !abandoned) {
        (void)firc_app_group_fetch_mark(a->app, a->id, &mark);
    }
    route_ask_finish(a, mark);
}

static void on_route_ask(firc_loop_t *loop, void *ud) {
    (void)loop;
    route_ask_answer(ud, true);
}

static void on_route_drop(void *ud) { route_ask_answer(ud, false); }

static uint64_t ask_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static route_ask_t *loop_ask(firc_app_t *app, firc_id_t id, const char *host, firc_cancel_t *cancel, const char *via,
                             uint32_t via_mark, const firc_sub_job_t *job) {
    if (app == NULL || app->loop == NULL) { return NULL; }
    route_ask_t *a = calloc(1, sizeof(*a));
    if (a == NULL) { return NULL; }
    if (pthread_mutex_init(&a->mu, NULL) != 0) {
        free(a);
        return NULL;
    }
    if (pthread_cond_init(&a->cv, NULL) != 0) {
        pthread_mutex_destroy(&a->mu);
        free(a);
        return NULL;
    }
    a->refs = 2;
    a->app = app;
    a->id = id;
    if (host != NULL) {
        a->resolve = true;
        snprintf(a->host, sizeof a->host, "%s", host);
    }
    if (via != NULL) {
        snprintf(a->via, sizeof a->via, "%s", via);
        a->via_mark = via_mark;
    }
    if (job != NULL) {
        a->hold = true;
        a->list_id = job->list_id;
        a->seq = job->seq;
        a->automatic = job->automatic;
    }
    if (firc_loop_post_with_drop(app->loop, on_route_ask, a, on_route_drop) != FIRC_OK) {
        a->refs = 1;
        route_ask_unref(a);
        return NULL;
    }
    unsigned budget = app->resolve_budget_ms;
    if (budget == 0) {
        uint32_t proxy_ms = app->proxy != NULL ? firc_dnsproxy_timeout_ms(app->proxy) : 0;
        uint64_t want = (uint64_t)proxy_ms + FIRC_DNSPROXY_FALLBACK_FLOOR_MS + 1000u;
        budget = want > FIRC_APP_RESOLVE_BUDGET_MS ? (unsigned)want : FIRC_APP_RESOLVE_BUDGET_MS;
    }
    uint64_t deadline = ask_now_ms() + budget;
    pthread_mutex_lock(&a->mu);
    while (!a->done && !firc_cancel_raised(cancel) && ask_now_ms() < deadline) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 50L * 1000 * 1000;
        if (ts.tv_nsec >= 1000L * 1000 * 1000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000L * 1000 * 1000;
        }
        (void)pthread_cond_timedwait(&a->cv, &a->mu, &ts);
    }
    a->abandoned = !a->done;
    if (!a->done) { a->mark = 0; }
    pthread_mutex_unlock(&a->mu);
    return a;
}

static bool fetch_route_ask(void *ud, const firc_sub_job_t *job, firc_cancel_t *cancel, uint32_t *mark, char *why,
                            size_t why_cap) {
    bool target = job->via == FIRC_VIA_TUNNEL || job->via == FIRC_VIA_IFACE;
    route_ask_t *a = loop_ask(ud, job->group_id, NULL, cancel, target ? job->target : NULL, 0, target ? job : NULL);
    *mark = 0;
    if (a == NULL) { return false; }
    pthread_mutex_lock(&a->mu);
    *mark = a->mark;
    if (a->abandoned && target) {
        snprintf(why, why_cap, "the route through %s did not answer in time", job->target);
    } else if (why_cap > 0) {
        snprintf(why, why_cap, "%s", a->why);
    }
    pthread_mutex_unlock(&a->mu);
    route_ask_unref(a);
    return *mark != 0;
}

static bool ask_addrs(route_ask_t *a, char *addrs, size_t cap) {
    if (a == NULL) { return false; }
    pthread_mutex_lock(&a->mu);
    bool ok = a->mark != 0;
    if (ok) {
        snprintf(addrs, cap, "%s", a->v4);
        if (a->v6[0] != '\0') { addr_append(addrs, cap, a->v6); }
    }
    pthread_mutex_unlock(&a->mu);
    route_ask_unref(a);
    return ok && addrs[0] != '\0';
}

bool firc_app_resolve_via_group(firc_app_t *app, firc_id_t id, const char *host, firc_cancel_t *cancel, char *addrs,
                                size_t cap) {
    if (cap > 0) { addrs[0] = '\0'; }
    if (host == NULL || cap == 0) { return false; }
    return ask_addrs(loop_ask(app, id, host, cancel, NULL, 0, NULL), addrs, cap);
}

bool firc_app_resolve_via_route(firc_app_t *app, const char *target, uint32_t mark, firc_cancel_t *cancel,
                                const char *host, char *addrs, size_t cap) {
    if (cap > 0) { addrs[0] = '\0'; }
    if (host == NULL || target == NULL || target[0] == '\0' || cap == 0) { return false; }
    return ask_addrs(loop_ask(app, (firc_id_t){{0}}, host, cancel, target, mark, NULL), addrs, cap);
}

static bool fetch_resolve_ask(void *ud, const firc_sub_job_t *job, uint32_t mark, firc_cancel_t *cancel,
                              const char *host, char *addrs, size_t cap) {
    if (job->via == FIRC_VIA_GROUP) { return firc_app_resolve_via_group(ud, job->group_id, host, cancel, addrs, cap); }
    return firc_app_resolve_via_route(ud, job->target, mark, cancel, host, addrs, cap);
}

static void job_route(firc_app_t *app, firc_id_t id, const firc_group_list_t *l, firc_sub_job_t *job) {
    if (!firc_fetch_via_parse(l->fetch_via, &job->via)) { job->via = FIRC_VIA_TUNNEL; }
    if (job->via == FIRC_VIA_WAN) { return; }
    if (job->via != FIRC_VIA_GROUP) { snprintf(job->target, sizeof job->target, "%s", l->fetch_via); }
    job->resolve = fetch_resolve_ask;
    job->route_ud = app;
    if (app->loop != NULL) {
        job->route = fetch_route_ask;
        return;
    }
    if (job->via == FIRC_VIA_GROUP) { (void)firc_app_group_fetch_mark(app, id, &job->mark); }
}

static firc_group_list_t *index_shell(firc_app_t *app, firc_id_t id, const firc_group_list_t *l) {
    const firc_group_t *g = find_group(app, id);
    if (g == NULL || !g->enable || firc_group_is_hosts(g)) { return NULL; }
    firc_group_list_t *shell = firc_group_list_new();
    if (shell != NULL && firc_group_list_copy_overrides(shell, l) != FIRC_OK) {
        firc_group_list_free(shell);
        return NULL;
    }
    return shell;
}

static firc_err_t request_sync_as(firc_app_t *app, firc_id_t id, firc_id_t list_id, bool manual) {
    if (app->sub_worker == NULL) { return FIRC_ERR_STATE; }
    firc_group_list_t *l = find_list(app, id, list_id, NULL);
    if (l == NULL) { return FIRC_ERR_NOENT; }
    if (l->url == NULL || l->url[0] == '\0') { return FIRC_ERR_INVAL; }

    firc_sub_job_t job;
    memset(&job, 0, sizeof(job));
    job.group_id = id;
    job.list_id = l->id;
    if (firc_strset(&job.url, l->url) != FIRC_OK) { return FIRC_ERR_NOMEM; }
    job_route(app, id, l, &job);
    job.automatic = !manual;
    job.has_hash = l->has_body_hash;
    job.cache_first = !l->has_body_hash;
    memcpy(job.expected_hash, l->body_hash, sizeof(job.expected_hash));
    job.seq = ++app->sync_seq_counter;

    job.shell = index_shell(app, id, l);

    firc_err_t err = firc_sub_worker_enqueue(app->sub_worker, &job);
    if (err != FIRC_OK) { return err; }

    l->sync_seq = job.seq;
    l->refetch = false;
    l->sync_state = FIRC_SUB_SYNC_QUEUED;
    l->sync_error[0] = '\0';
    memset(&l->sync_progress, 0, sizeof(l->sync_progress));
    return FIRC_OK;
}

static firc_err_t firc_app_request_sync_unlocked(firc_app_t *app, firc_id_t id, firc_id_t list_id) {
    return request_sync_as(app, id, list_id, false);
}

firc_err_t firc_app_request_sync(firc_app_t *app, firc_id_t id, firc_id_t list_id) {
    return request_sync_as(app, id, list_id, true);
}

firc_err_t firc_app_request_sync_group(firc_app_t *app, firc_id_t id, size_t *queued) {
    size_t n = 0;
    firc_group_t *g = find_group(app, id);
    firc_err_t first = g == NULL || g->n_lists == 0 ? FIRC_ERR_NOENT : FIRC_OK;
    for (size_t i = 0; g != NULL && i < g->n_lists; i++) {
        firc_err_t err = request_sync_as(app, id, g->lists[i]->id, true);
        if (err == FIRC_OK) { n++; }
        if (first == FIRC_OK) { first = err; }
    }
    if (queued != NULL) { *queued = n; }
    return first;
}

bool firc_app_group_syncing(const firc_group_t *g) {
    for (size_t i = 0; i < g->n_lists; i++) {
        if (list_syncing(g->lists[i])) { return true; }
    }
    return false;
}

static bool url_held_by_another(const firc_group_t *g, const firc_group_list_t *l, const char *url) {
    for (size_t i = 0; i < g->n_lists; i++) {
        if (g->lists[i] != l && strcmp(g->lists[i]->url != NULL ? g->lists[i]->url : "", url) == 0) { return true; }
    }
    return false;
}

firc_err_t firc_app_set_list_url(firc_app_t *app, firc_id_t id, firc_id_t list_id, const char *url) {
    /* id checked first: 400 "cannot take this url" would be a lie when there is no such list at all */
    firc_group_list_t *l = find_list(app, id, list_id, NULL);
    if (l == NULL) {
        return FIRC_ERR_NOENT;
    }
    if (url == NULL || !firc_sub_url_is_supported(url)) {
        return FIRC_ERR_INVAL;
    }
    if (strcmp(l->url != NULL ? l->url : "", url) == 0) {
        return FIRC_OK;
    }
    if (url_held_by_another(find_group(app, id), l, url)) { return FIRC_ERR_INVAL; }
    if (firc_strset(&l->url, url) != FIRC_OK) {
        return FIRC_ERR_NOMEM;
    }
    /* the body hash is kept deliberately: it hashes the list, not the address */
    return FIRC_OK;
}

static void log_request_failure(firc_id_t id, const char *name, const firc_group_list_t *l, firc_err_t err) {
    char idbuf[FIRC_ID_STR_LEN];
    firc_id_format(id, idbuf);
    FIRC_WARN("list %.*s of %s (\"%s\") was not queued for a sync: %s", LIST_URL_CLIP, l->url != NULL ? l->url : "",
              idbuf, name, firc_err_str(err));
}

/* has_body_hash is the filter, not last_check; skips QUEUED/FETCHING, the due sweep only FETCHING */
static void request_if_missing(firc_app_t *app, firc_id_t id, const char *name, bool enable,
                               const firc_group_list_t *l) {
    if (!enable || l->url == NULL || l->url[0] == '\0' || (l->has_body_hash && !l->refetch)) { return; }
    if (list_syncing(l) && !l->refetch) { return; }
    firc_err_t err = firc_app_request_sync_unlocked(app, id, l->id);
    if (err != FIRC_OK) { log_request_failure(id, name, l, err); }
}

static void firc_app_request_sync_missing_unlocked(firc_app_t *app) {
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        firc_group_t *g = app->cfg->groups[i];
        for (size_t j = 0; j < g->n_lists; j++) {
            request_if_missing(app, g->id, g->name != NULL ? g->name : "", g->enable, g->lists[j]);
        }
    }
}

void firc_app_request_sync_missing(firc_app_t *app) {
    firc_app_request_sync_missing_unlocked(app);
}

void firc_app_request_sync_due(firc_app_t *app, int64_t now_unix) {
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        firc_group_t *g = app->cfg->groups[i];
        for (size_t j = 0; j < g->n_lists; j++) {
            if (!firc_sub_is_due(g->enable, g->lists[j], now_unix) || waits_for_route(app, g->lists[j])) { continue; }
            if (g->lists[j]->sync_state == FIRC_SUB_SYNC_FETCHING) { continue; }
            firc_err_t err = firc_app_request_sync_unlocked(app, g->id, g->lists[j]->id);
            if (err != FIRC_OK) { log_request_failure(g->id, g->name != NULL ? g->name : "", g->lists[j], err); }
        }
    }
}

static void on_sync_mailbox(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    pthread_mutex_lock(&app->sync_mu);
    firc_sub_event_t *head = app->sync_head;
    app->sync_head = NULL;
    app->sync_tail = NULL;
    app->sync_wake_posted = false;
    pthread_mutex_unlock(&app->sync_mu);
    apply_sync_events(app, head, app->wall_s());
}

/* file-scope, not app fields: a test reads them after firc_app_destroy */
static _Atomic size_t g_sync_events_posted;
static _Atomic size_t g_sync_results_posted;
static _Atomic size_t g_sync_events_dropped;

void firc_app_sync_event_counts_for_test(size_t *out_posted, size_t *out_results,
                                         size_t *out_dropped) {
    if (out_posted != NULL) { *out_posted = atomic_load(&g_sync_events_posted); }
    if (out_results != NULL) { *out_results = atomic_load(&g_sync_results_posted); }
    if (out_dropped != NULL) { *out_dropped = atomic_load(&g_sync_events_dropped); }
}

static bool same_job(const firc_sub_event_t *a, const firc_sub_event_t *b) {
    return firc_id_equal(a->group_id, b->group_id) && firc_id_equal(a->list_id, b->list_id) && a->seq == b->seq;
}

static bool sync_worker_emit(void *ud, firc_sub_event_t *ev) {
    firc_app_t *app = ud;
    if (app->loop == NULL) {
        firc_sub_event_free(ev);
        return true;
    }
    bool is_result = ev->kind == FIRC_SUB_EV_RESULT; /* read before the post: the loop may free ev once it is queued */
    ev->next = NULL;
    pthread_mutex_lock(&app->sync_mu);
    firc_sub_event_t *tail = app->sync_tail;
    if (ev->kind == FIRC_SUB_EV_PROGRESS && tail != NULL && tail->kind == FIRC_SUB_EV_PROGRESS && same_job(tail, ev)) {
        tail->stage = ev->stage;
        tail->bytes = ev->bytes;
        tail->total = ev->total;
        tail->lines = ev->lines;
        pthread_mutex_unlock(&app->sync_mu);
        firc_sub_event_free(ev);
        return true;
    }
    if (tail != NULL) {
        tail->next = ev;
    } else {
        app->sync_head = ev;
    }
    app->sync_tail = ev;
    bool wake = !app->sync_wake_posted;
    app->sync_wake_posted = true;
    pthread_mutex_unlock(&app->sync_mu);
    if (wake && firc_loop_post(app->loop, on_sync_mailbox, app) != FIRC_OK) {
        pthread_mutex_lock(&app->sync_mu);
        app->sync_head = NULL; /* with no post standing the mailbox held nothing before ev */
        app->sync_tail = NULL;
        app->sync_wake_posted = false;
        pthread_mutex_unlock(&app->sync_mu);
        return false;
    }
    if (is_result) { atomic_fetch_add(&g_sync_results_posted, 1); }
    atomic_fetch_add(&g_sync_events_posted, 1);
    return true;
}

static uint32_t cached_time_of(const char *dir, const char *url) {
    if (dir == NULL || url == NULL || url[0] == '\0') { return 0; }
    char key[17];
    firc_listcache_key(url, key);
    time_t at = 0;
    firc_err_t err = firc_listcache_stamp(dir, key, &at);
    return err == FIRC_OK && at > 0 && (uint64_t)at <= UINT32_MAX ? (uint32_t)at : 0;
}

static void date_disabled_lists(firc_app_t *app) {
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        firc_group_t *g = app->cfg->groups[i];
        if (g->enable) { continue; }
        for (size_t j = 0; j < g->n_lists; j++) {
            g->lists[j]->last_update = cached_time_of(app->lists_cache_dir, g->lists[j]->url);
        }
    }
}

firc_err_t firc_app_start_list_worker(firc_app_t *app) {
    if (app->sub_worker != NULL) { return FIRC_ERR_STATE; }
    if (app->loop == NULL) { return FIRC_ERR_STATE; } /* a worker that can fetch but not report is worse than none */
    date_disabled_lists(app);

    app->sub_worker = firc_sub_worker_new(FIRC_SUB_WORKER_CAPACITY, sync_worker_emit, app, app->lists_cache_dir);
    if (app->sub_worker == NULL) { return FIRC_ERR_NOMEM; }

    firc_err_t err = firc_sub_worker_start(app->sub_worker);
    if (err != FIRC_OK) {
        firc_sub_worker_free(app->sub_worker);
        app->sub_worker = NULL;
        return err;
    }
    FIRC_DEBUG("list worker started");
    return FIRC_OK;
}

void firc_app_cut_target_fetches(firc_app_t *app) {
    if (app == NULL) { return; }
    firc_sub_worker_cut_targets(app->sub_worker);
    via_hold_drop(app);
}

void firc_app_stop_list_worker(firc_app_t *app) {
    if (app == NULL || app->sub_worker == NULL) { return; }
    firc_sub_worker_free(app->sub_worker);
    app->sub_worker = NULL;
    via_hold_drop(app);
    pthread_mutex_lock(&app->sync_mu);
    firc_sub_event_t *head = app->sync_head;
    app->sync_head = NULL;
    app->sync_tail = NULL;
    app->sync_wake_posted = false;
    pthread_mutex_unlock(&app->sync_mu);
    while (head != NULL) {
        firc_sub_event_t *next = head->next;
        firc_sub_event_free(head);
        atomic_fetch_add(&g_sync_events_dropped, 1);
        head = next;
    }
}

static bool all_digits(const char *p, const char *end) {
    if (p == end) { return false; }
    for (; p < end; p++) {
        if (*p < '0' || *p > '9') { return false; }
    }
    return true;
}

static bool is_radio(const char *name) {
    if (strncmp(name, "ra", 2) != 0) { return false; }
    const char *p = name + 2;
    if (*p == 'i') { p++; }
    const char *end = p + strlen(p);
    const char *dot = strchr(p, '.');
    if (dot == NULL) { return all_digits(p, end); }
    return all_digits(p, dot) && all_digits(dot + 1, end);
}

static bool iface_listed(const char *name) {
    return strcmp(name, "lo") != 0 && strcmp(name, "ezcfg0") != 0 && !is_radio(name);
}

bool firc_iface_listed_for_test(const char *name) { return iface_listed(name); }

static bool named_with_number(const char *name, const char *prefix) {
    size_t n = strlen(prefix);
    return strncmp(name, prefix, n) == 0 && all_digits(name + n, name + strlen(name));
}

static firc_iface_role_t iface_role(const char *name, unsigned flags, bool inet, const firc_tunnels_t *ts) {
    if (firc_tunnels_by_device(ts, name) != NULL) { return FIRC_IFACE_TUNNEL; }
    if (inet) { return FIRC_IFACE_WAN; }
    if ((flags & IFF_POINTOPOINT) != 0) { return FIRC_IFACE_TUNNEL; }
    if (named_with_number(name, "br")) { return FIRC_IFACE_LAN; }
    return FIRC_IFACE_OTHER;
}

firc_iface_role_t firc_iface_role_for_test(const char *name, unsigned flags, bool inet, const firc_tunnels_t *ts) {
    return iface_role(name, flags, inet, ts);
}

const char *firc_iface_role_name(firc_iface_role_t role) {
    switch (role) {
    case FIRC_IFACE_TUNNEL: return "tunnel";
    case FIRC_IFACE_WAN: return "wan";
    case FIRC_IFACE_LAN: return "lan";
    case FIRC_IFACE_OTHER: break;
    }
    return "other";
}

firc_err_t firc_app_list_interfaces(const firc_kn_aliases_t *aliases, const firc_tunnels_t *ts, firc_iface_info_t **out,
                                    size_t *out_n) {
    *out = NULL;
    *out_n = 0;
    static const firc_kn_aliases_t none = {0};
    if (aliases == NULL) { aliases = &none; }

    struct ifaddrs *ifap;
    if (getifaddrs(&ifap) != 0) { return firc_err_from_errno(errno); }

    size_t cap = 0;
    size_t n = 0;
    firc_iface_info_t *arr = NULL;

    for (struct ifaddrs *p = ifap; p != NULL; p = p->ifa_next) {
        bool already = false;
        for (size_t i = 0; i < n; i++) {
            if (strcmp(arr[i].id, p->ifa_name) == 0) {
                already = true;
                break;
            }
        }
        if (already) { continue; }

        if (!iface_listed(p->ifa_name)) { continue; }

        if (n == cap) {
            size_t new_cap = cap ? cap * 2 : 8;
            firc_iface_info_t *na = realloc(arr, new_cap * sizeof(*na));
            if (!na) {
                free(arr);
                freeifaddrs(ifap);
                return FIRC_ERR_NOMEM;
            }
            arr = na;
            cap = new_cap;
        }
        memset(&arr[n], 0, sizeof(arr[n]));
        snprintf(arr[n].id, sizeof(arr[n].id), "%s", p->ifa_name);
        const char *description = firc_kn_aliases_lookup(aliases, arr[n].id);
        if (description) { snprintf(arr[n].name, sizeof(arr[n].name), "%.63s", description); }
        const char *ndms_name = firc_kn_aliases_ndms_name(aliases, arr[n].id);
        if (ndms_name) { snprintf(arr[n].ndms_name, sizeof(arr[n].ndms_name), "%.63s", ndms_name); }
        arr[n].role = iface_role(arr[n].id, p->ifa_flags, firc_kn_aliases_inet(aliases, arr[n].id), ts);
        if (aliases->n > 0 && arr[n].role != FIRC_IFACE_TUNNEL && !firc_kn_aliases_known(aliases, arr[n].id)) {
            continue;
        }
        n++;
    }
    freeifaddrs(ifap);

    *out = arr;
    *out_n = n;
    return FIRC_OK;
}

static void free_urls(char **urls, size_t n) {
    for (size_t i = 0; urls != NULL && i < n; i++) { free(urls[i]); }
    free(urls);
}

static firc_err_t copy_saved_urls(const firc_app_t *app, char ***out, size_t *out_n) {
    size_t n = 0;
    for (size_t i = 0; i < app->cfg->n_groups; i++) { n += app->cfg->groups[i]->n_lists; }
    char **urls = calloc(n + 1, sizeof(*urls));
    if (urls == NULL) { return FIRC_ERR_NOMEM; }
    size_t k = 0;
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        const firc_group_t *g = app->cfg->groups[i];
        for (size_t j = 0; j < g->n_lists; j++, k++) {
            urls[k] = strdup(g->lists[j]->url != NULL ? g->lists[j]->url : "");
            if (urls[k] == NULL) {
                free_urls(urls, k);
                return FIRC_ERR_NOMEM;
            }
        }
    }
    *out = urls;
    *out_n = n;
    return FIRC_OK;
}

static void take_saved_urls(firc_app_t *app, char **urls) {
    size_t k = 0;
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        firc_group_t *g = app->cfg->groups[i];
        for (size_t j = 0; j < g->n_lists; j++, k++) {
            free(g->lists[j]->saved_url);
            g->lists[j]->saved_url = urls[k];
        }
    }
    free(urls);
}

firc_err_t firc_app_mark_groups_saved(firc_app_t *app) {
    char **urls = NULL;
    size_t n = 0;
    firc_err_t err = copy_saved_urls(app, &urls, &n);
    if (err == FIRC_OK) { take_saved_urls(app, urls); }
    return err;
}

firc_err_t firc_app_reload_groups(firc_app_t *app, firc_group_t **groups, size_t n) {
    firc_err_t err = firc_app_replace_groups(app, groups, n);
    if (err != FIRC_OK) { return err; }
    err = firc_app_mark_groups_saved(app);
    if (err != FIRC_OK) {
        FIRC_ERROR("groups reloaded, but the saved list urls were not kept: %s", firc_err_str(err));
    }
    return FIRC_OK;
}

firc_err_t firc_app_save_groups(firc_app_t *app, const char *conf_path) {
    /* derived here rather than carried alongside conf_path, so the two paths cannot drift apart */
    char groups_path[4096];
    firc_err_t err = firc_config_groups_path(conf_path, groups_path, sizeof(groups_path));
    if (err != FIRC_OK) { return err; }
    app->groups_saves++;
    char *data = NULL;
    size_t len = 0;
    char **urls = NULL;
    size_t n = 0;
    err = firc_config_save_buffer_part(app->cfg, FIRC_CFG_GROUPS, &data, &len);
    if (err == FIRC_OK) { err = copy_saved_urls(app, &urls, &n); }
    if (err == FIRC_OK) { err = firc_atomic_write(groups_path, data, len); }
    free(data);
    if (err != FIRC_OK) {
        free_urls(urls, n);
        return err;
    }
    take_saved_urls(app, urls);
    firc_app_sweep_list_cache(app);
    return FIRC_OK;
}

void firc_app_sweep_list_cache(firc_app_t *app) {
    if (app->lists_cache_dir == NULL) { return; }
    size_t n = 0;
    for (size_t i = 0; i < app->cfg->n_groups; i++) { n += app->cfg->groups[i]->n_lists; }
    char (*keys)[17] = calloc(n + 1, sizeof(*keys));
    const char **ptrs = calloc(n + 1, sizeof(*ptrs));
    if (keys == NULL || ptrs == NULL) {
        free(keys);
        free(ptrs);
        return;
    }
    size_t k = 0;
    for (size_t i = 0; i < app->cfg->n_groups; i++) {
        const firc_group_t *g = app->cfg->groups[i];
        for (size_t j = 0; j < g->n_lists; j++) {
            const char *url = g->lists[j]->url;
            if (url == NULL || url[0] == '\0') { continue; }
            firc_listcache_key(url, keys[k]);
            ptrs[k] = keys[k];
            k++;
        }
    }
    firc_err_t err = firc_listcache_sweep(app->lists_cache_dir, ptrs, k);
    if (err != FIRC_OK) { FIRC_WARN("lists: the cache in %s was not swept: %s", app->lists_cache_dir, firc_err_str(err)); }
    free(keys);
    free(ptrs);
}

void firc_app_publish_counts_for_test(const firc_app_t *app, uint64_t *out_snapshots, uint64_t *out_saves) {
    if (out_snapshots != NULL) { *out_snapshots = app->snapshots_built; }
    if (out_saves != NULL) { *out_saves = app->groups_saves; }
}

firc_err_t firc_app_save_config(firc_app_t *app, const char *conf_path) {
    /* settings first, groups second, each its own atomic write; writes the SAVED copy, not cfg->app */
    firc_config_t shell;
    memset(&shell, 0, sizeof(shell));
    shell.app = app->saved; /* shallow: never cleared */
    firc_err_t err = firc_config_save_part_file(&shell, FIRC_CFG_SETTINGS, conf_path);
    if (err != FIRC_OK) { return err; }
    return firc_app_save_groups(app, conf_path);
}

const firc_app_config_t *firc_app_saved_settings(const firc_app_t *app) { return &app->saved; }

const firc_app_config_t *firc_app_running_settings(const firc_app_t *app) { return &app->cfg->app; }

size_t firc_app_pending_restart(const firc_app_t *app, bool pending[FIRC_SETTINGS_COUNT]) {
    size_t n = 0;
    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
        const firc_setting_t *s = &firc_settings[i];
        pending[i] = s->cls == FIRC_SETTING_RESTART && !firc_setting_equal(s, &app->saved, &app->cfg->app);
        if (pending[i]) { n++; }
    }
    return n;
}

/* the proxy is told first: the running copy's old string is about to be freed by the copy */
static firc_err_t apply_live(firc_app_t *app, bool applied[FIRC_SETTINGS_COUNT]) {
    firc_err_t first = FIRC_OK;
    firc_app_config_t *run = &app->cfg->app;
    const firc_app_config_t *sav = &app->saved;
    bool differ[FIRC_SETTINGS_COUNT];
    bool upstream = false, flags = false, check = false, stats = false, autolist = false;
    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
        const firc_setting_t *s = &firc_settings[i];
        differ[i] = s->cls == FIRC_SETTING_LIVE && !firc_setting_equal(s, sav, run);
        if (!differ[i]) { continue; }
        if (s->apply == FIRC_APPLY_UPSTREAM) { upstream = true; }
        if (s->apply == FIRC_APPLY_PROXY_FLAGS) { flags = true; }
        if (s->apply == FIRC_APPLY_DNS_STATS) { stats = true; }
        if (s->apply == FIRC_APPLY_AUTOLIST) { autolist = true; }
        if (s->apply == FIRC_APPLY_CHECK || s->apply == FIRC_APPLY_UPSTREAM) { check = true; }
    }
    if (upstream && app->proxy != NULL) {
        firc_err_t err = firc_dnsproxy_set_upstream(app->proxy, sav->dns_proxy.upstream.address,
                                                    sav->dns_proxy.upstream.port);
        if (err != FIRC_OK) {
            FIRC_ERROR("settings: the DNS proxy stays on %s:%u: %s", run->dns_proxy.upstream.address,
                       run->dns_proxy.upstream.port, firc_err_str(err));
            first = err;
            for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
                if (firc_settings[i].apply == FIRC_APPLY_UPSTREAM) { differ[i] = false; }
            }
        }
    }
    if (flags && app->proxy != NULL) {
        firc_dnsproxy_set_disable_drop_aaaa(app->proxy, sav->dns_proxy.disable_drop_aaaa);
        firc_dnsproxy_set_drop_https(app->proxy, sav->dns_proxy.drop_https);
    }
    if (stats && app->dnsstats != NULL) {
        firc_err_t err = app->dnsstats(app->dnsstats_ud, !sav->dns_proxy.disable_stats);
        if (err != FIRC_OK) {
            if (first == FIRC_OK) { first = err; }
            for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
                if (firc_settings[i].apply == FIRC_APPLY_DNS_STATS) { differ[i] = false; }
            }
        }
    }
    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
        if (applied != NULL) { applied[i] = false; }
        if (!differ[i]) { continue; }
        const firc_setting_t *s = &firc_settings[i];
        if (firc_setting_copy(s, run, sav) != FIRC_OK) {
            FIRC_WARN("settings: %s not applied: out of memory", s->path);
            if (first == FIRC_OK) { first = FIRC_ERR_NOMEM; }
            continue;
        }
        if (s->apply == FIRC_APPLY_GROUP_TIMEOUT && app->proxy != NULL) {
            firc_dnsproxy_set_group_timeout(app->proxy, (uint32_t)(run->dns_proxy.group_timeout / FIRC_DURATION_MS));
        }
        if (s->apply == FIRC_APPLY_UNMATCHED_TTL && app->pipeline != NULL) {
            firc_dns_pipeline_set_unmatched_ttl(
                app->pipeline, (uint32_t)(run->dns_proxy.unmatched_ttl / FIRC_DURATION_SEC));
        }
        if (applied != NULL) { applied[i] = true; }
        FIRC_INFO("settings: %s applied", s->path);
    }
    if (check && app->ifaces.settings != NULL) { app->ifaces.settings(app->ifaces.ud, run); }
    if (autolist && app->running) { (void)firc_app_autolist_apply(app); }
    return first;
}

/* next becomes the saved copy (taken: zeroed on return); returns apply_live's first failure */
static firc_err_t adopt_saved(firc_app_t *app, firc_app_config_t *next,
                              bool applied[FIRC_SETTINGS_COUNT]) {
    firc_app_config_clear(&app->saved);
    app->saved = *next;
    memset(next, 0, sizeof(*next));
    return apply_live(app, applied);
}

firc_err_t firc_app_put_settings(firc_app_t *app, firc_app_config_t *next, const char *conf_path,
                                 bool applied[FIRC_SETTINGS_COUNT], firc_err_t *live_err) {
    if (applied != NULL) { memset(applied, 0, FIRC_SETTINGS_COUNT * sizeof(bool)); }
    if (live_err != NULL) { *live_err = FIRC_OK; }
    bool changed = false;
    for (size_t i = 0; i < FIRC_SETTINGS_COUNT && !changed; i++) {
        changed = !firc_setting_equal(&firc_settings[i], next, &app->saved);
    }
    if (!changed) {
        firc_app_config_clear(next);
        firc_err_t lerr = apply_live(app, applied);
        if (live_err != NULL) { *live_err = lerr; }
        return FIRC_OK;
    }
    if (conf_path != NULL) {
        firc_config_t shell;
        memset(&shell, 0, sizeof(shell));
        shell.app = *next; /* shallow: never cleared */
        firc_err_t err = firc_config_save_part_file(&shell, FIRC_CFG_SETTINGS, conf_path);
        if (err != FIRC_OK) { return err; }
    }
    firc_err_t lerr = adopt_saved(app, next, applied);
    if (live_err != NULL) { *live_err = lerr; }
    return FIRC_OK;
}

firc_err_t firc_app_move_web_port(firc_app_t *app, uint16_t port, const char *conf_path) {
    app->cfg->app.http_web.host.port = port;
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    firc_err_t err = firc_app_config_copy(&next, &app->saved);
    if (err == FIRC_OK) {
        next.http_web.host.port = port;
        err = firc_app_put_settings(app, &next, conf_path, NULL, NULL);
    }
    if (err != FIRC_OK) {
        firc_app_config_clear(&next);
        app->saved.http_web.host.port = port;
    }
    return err;
}

firc_err_t firc_app_reload_settings(firc_app_t *app, const firc_app_config_t *from_file,
                                    bool applied[FIRC_SETTINGS_COUNT]) {
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    firc_err_t err = firc_app_config_copy(&next, from_file);
    if (err != FIRC_OK) {
        firc_app_config_clear(&next);
        return err;
    }
    return adopt_saved(app, &next, applied);
}

void firc_app_set_port_remap(firc_app_t *app, firc_port_remap_t *remap) {
    app->port_remap = remap;
}

static void set_remap_addrs(firc_app_t *app, const firc_remap_addr_t *addrs, size_t n) {
    app_nf_enter(app);
    firc_err_t err = firc_port_remap_set_addrs(app->port_remap, addrs, n);
    if (err == FIRC_OK) { app_request_more_locked(app); }
    app_nf_leave(app);
    if (err != FIRC_OK) { FIRC_WARN("port 53 redirect keeps its old addresses: %s", firc_err_str(err)); }
}

void firc_app_refresh_remap(firc_app_t *app, const char *iface) {
    if (app->port_remap == NULL) { return; }
    const firc_app_config_t *running = firc_app_running_settings(app);
    bool listed = iface == NULL;
    for (size_t i = 0; !listed && i < running->n_link; i++) { listed = strcmp(running->link[i], iface) == 0; }
    if (!listed) { return; }

    firc_remap_addr_t *addrs = NULL;
    size_t n = 0;
    firc_err_t err = firc_port_remap_collect(running->link, running->n_link, false, &addrs, &n);
    bool same = err == FIRC_OK && firc_port_remap_same_addrs(app->port_remap, addrs, n);
    free(addrs);
    addrs = NULL;
    if (err == FIRC_OK && !same) { err = firc_port_remap_collect(running->link, running->n_link, true, &addrs, &n); }
    if (err != FIRC_OK) {
        FIRC_WARN("port 53 redirect keeps its old addresses: %s", firc_err_str(err));
    } else if (!same) {
        set_remap_addrs(app, addrs, n);
    }
    free(addrs);
}

/* collected by the pass under nf_mu while it walks the registry: DNAT follows "routed" */
typedef struct routed_ids {
    char (*ids)[FIRC_ID_STR_LEN];
    size_t n;
} routed_ids_t;

static int routed_id_cmp(const void *a, const void *b) { return strcmp(a, b); }

static bool routed_has(const char *group_id, void *ud) {
    const routed_ids_t *r = ud;
    return r->n != 0 && bsearch(group_id, r->ids, r->n, sizeof(*r->ids), routed_id_cmp) != NULL;
}

static bool from_same(const staged_from_t *f, uint64_t snap_no, const void *ids, size_t len) {
    return f->ids != NULL && f->snap_no == snap_no && f->len == len &&
           (len == 0 || memcmp(f->ids, ids, len) == 0);
}

static void from_set(staged_from_t *f, uint64_t snap_no, void *ids, size_t len) {
    free(f->ids);
    *f = (staged_from_t){snap_no, ids, len};
}

static bool staged_in_pass(const firc_ruleset_t *rs, const firc_ruleset_t *skip) {
    return rs != skip && firc_ruleset_pass(rs) != FIRC_RULESET_PASS_LEFT_OUT && firc_ruleset_routed(rs);
}

typedef struct redir_id {
    char id[FIRC_ID_STR_LEN];
    uint8_t dev;
    bool v6;
} redir_id_t;

typedef struct {
    firc_app_t *app;
    const redir_id_t *ids;
    size_t n;
    size_t held[FIRC_KTCP_DEVICES];
    firc_err_t err;
} image_walk_t;

static void image_add(void *ud, const char *group_id, const firc_ip_t *fake, const firc_ip_t *real) {
    image_walk_t *w = ud;
    if (w->err != FIRC_OK || group_id == NULL || fake == NULL || real == NULL) { return; }
    const redir_id_t *hit = bsearch(group_id, w->ids, w->n, sizeof(*w->ids), routed_id_cmp);
    if (hit == NULL || (fake->len == 16 && !hit->v6)) { return; }
    if (w->held[hit->dev]++ >= FIRC_KTCP_MAP_MAX) {
        if (!w->app->ktcp_cap_said[hit->dev]) {
            w->app->ktcp_cap_said[hit->dev] = true;
            FIRC_WARN("kernel TCP map of %s is full at %u addresses; the rest are left to the miss query",
                      w->app->tun_names[hit->dev], (unsigned)FIRC_KTCP_MAP_MAX);
        }
        return;
    }
    w->err = firc_ktcp_image_add(&w->app->pass_image, hit->dev, fake, real);
}

static void image_pair(void *ud, const char *group_id, unsigned family, const firc_ip_t *fake, const firc_ip_t *real) {
    (void)family;
    image_add(ud, group_id, fake, real);
}

static const char *const k_redir_word[2] = {"", "IPv6 "};

static firc_err_t redir_gate(redir_family_t *r, firc_ipt_t *ipt, const char *word, firc_ktcp_off_t *off) {
    *off = FIRC_KTCP_OFF_NONE;
    if (!firc_ipt_has(ipt, "REDIRECT") || !firc_ipt_has(ipt, "addrtype")) {
        if (!r->lack_said) {
            r->lack_said = true;
            FIRC_ERROR("kernel TCP needs the %sREDIRECT target and the addrtype match; %sTCP stays on the TUN", word, word);
        }
        *off = FIRC_KTCP_OFF_KERNEL;
        return FIRC_OK;
    }
    if (r->off) {
        *off = FIRC_KTCP_OFF_REFUSED;
        return FIRC_OK;
    }
    if (!r->acl_known) {
        firc_xt_acl_t acl;
        firc_err_t rd = firc_ipt_acl_denying(ipt, "filter", FIRC_REDIR_ACL_CHAIN, FIRC_REDIR_ACL_OUT_CHAIN, &acl);
        if (rd == FIRC_ERR_AGAIN) { return rd; }
        r->acl_known = rd == FIRC_OK;
        if (rd == FIRC_OK) {
            r->acl = acl;
            if (r->acl_fail_said) {
                r->acl_fail_said = false;
                FIRC_INFO("kernel TCP reads the segments' %saccess lists again", word);
            }
        } else if (!r->acl_fail_said) {
            r->acl_fail_said = true;
            FIRC_ERROR("kernel TCP cannot read the segments' %saccess lists (%s); %sTCP stays on the TUN", word,
                       firc_err_str(rd), word);
        }
    }
    if (!r->acl_known) {
        *off = FIRC_KTCP_OFF_ACL;
        return FIRC_OK;
    }
    if (r->acl.all) {
        *off = FIRC_KTCP_OFF_ACL;
        if (!r->acl_all_said) {
            FIRC_ERROR("kernel TCP cannot tell which segments an %saccess list covers; %sTCP stays on the TUN", word, word);
        }
    }
    r->acl_all_said = r->acl.all;
    return FIRC_OK;
}

static firc_err_t stage_redir_family(firc_app_t *app, size_t f, const char *prefix, const firc_redir_group_t *groups,
                                     size_t n) {
    firc_ipt_t *ipt = f == 0 ? app->ipt4 : app->ipt6;
    if (ipt == NULL || n == 0) { return FIRC_OK; }
    redir_family_t *r = &app->redir[f];
    firc_ktcp_off_t off;
    firc_err_t err = redir_gate(r, ipt, k_redir_word[f], &off);
    if (f == 0) { app->pass_redir.off = off; }
    if (err != FIRC_OK || off != FIRC_KTCP_OFF_NONE) { return err; }
    err = firc_redir_build_rules(ipt, prefix, groups, n, (const char (*)[16])r->acl.iface, r->acl.n,
                                 app->pass_snap);
    if (err == FIRC_OK && f == 1) { err = firc_redir_build_input(ipt, prefix); }
    if (err != FIRC_OK) { return err; }
    r->staged = true;
    app->pass_redir.skip[f] = r->acl;
    return FIRC_OK;
}

static firc_err_t stage_image(firc_app_t *app, redir_id_t *ids, size_t n) {
    qsort(ids, n, sizeof(*ids), routed_id_cmp);
    app->pass_image_same = from_same(&app->image_from, app->pass_snap_no, ids, n * sizeof(*ids));
    firc_err_t err = FIRC_OK;
    if (!app->pass_image_same) {
        image_walk_t w = {.app = app, .ids = ids, .n = n, .err = FIRC_OK};
        firc_fakeip_snapshot_walk(app->pass_snap, image_pair, &w);
        firc_fakeip_snapshot_cross_walk(app->pass_snap, image_add, &w);
        err = w.err;
        firc_ktcp_image_sort(&app->pass_image);
    }
    from_set(&app->image_next, app->pass_snap_no, ids, n * sizeof(*ids));
    return err;
}

static firc_err_t stage_redir(firc_app_t *app, const firc_ruleset_t *skip, const char *prefix) {
    firc_ktcp_image_free(&app->pass_image);
    app->pass_image_same = false;
    from_set(&app->image_next, 0, NULL, 0);
    memset(&app->pass_redir, 0, sizeof(app->pass_redir));
    app->redir[0].staged = app->redir[1].staged = false;
    if (app->ipt4 == NULL || app->n_rulesets == 0) { return FIRC_OK; }
    firc_redir_group_t *groups = calloc(2 * app->n_rulesets, sizeof(*groups));
    redir_id_t *ids = calloc(app->n_rulesets, sizeof(*ids));
    if (groups == NULL || ids == NULL) {
        free(groups);
        free(ids);
        return FIRC_ERR_NOMEM;
    }
    firc_redir_group_t *groups6 = groups + app->n_rulesets;
    size_t n = 0, n6 = 0;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        if (!staged_in_pass(rs, skip)) { continue; }
        int dev = group_tunnel(app, rs);
        if (dev < 0 || app->ktcp_ports[dev] == 0) { continue; }
        groups[n].mark = FIRC_MARK_HANDLED | firc_ruleset_mark_field(rs);
        groups[n].port = app->ktcp_ports[dev];
        firc_id_format(firc_ruleset_group(rs)->id, ids[n].id);
        groups[n].id = ids[n].id;
        groups[n].foreign_fakes = group_dscp(app, rs) != 0;
        ids[n].dev = (uint8_t)dev;
        ids[n].v6 = app->ktcp_v6[dev];
        if (ids[n].v6) { groups6[n6++] = groups[n]; }
        n++;
    }
    firc_err_t err = stage_redir_family(app, 0, prefix, groups, n);
    if (err == FIRC_OK && app->redir[0].staged) {
        err = stage_redir_family(app, 1, prefix, groups6, n6);
        app->pass_redir.v6 = app->redir[1].staged;
        for (size_t i = 0; i < n; i++) { ids[i].v6 = ids[i].v6 && app->redir[1].staged; }
        if (err == FIRC_OK && app->pass_snap != NULL) {
            err = stage_image(app, ids, n);
            ids = NULL;
        }
    }
    free(groups);
    free(ids);
    return err;
}

static const uint8_t k_set_families[2] = {4, 6};

static firc_ipt_t *set_engine(const firc_app_t *app, uint8_t family) { return family == 4 ? app->ipt4 : app->ipt6; }

static set_rec_t *set_rec_find(const firc_app_t *app, firc_id_t id, uint8_t family) {
    for (size_t i = 0; i < app->n_set_recs; i++) {
        if (app->set_recs[i].family == family && firc_id_equal(app->set_recs[i].id, id)) { return &app->set_recs[i]; }
    }
    return NULL;
}

static set_rec_t *set_rec_get(firc_app_t *app, firc_id_t id, uint8_t family) {
    set_rec_t *rec = set_rec_find(app, id, family);
    if (rec != NULL) { return rec; }
    if (app->n_set_recs == app->cap_set_recs) {
        size_t cap = app->cap_set_recs ? app->cap_set_recs * 2 : 8;
        set_rec_t *v = realloc(app->set_recs, cap * sizeof(*v));
        if (v == NULL) { return NULL; }
        app->set_recs = v;
        app->cap_set_recs = cap;
    }
    rec = &app->set_recs[app->n_set_recs++];
    memset(rec, 0, sizeof(*rec));
    rec->id = id;
    rec->family = family;
    return rec;
}

static bool set_live(const firc_app_t *app, firc_id_t id, uint8_t family) {
    const set_rec_t *rec = set_rec_find(app, id, family);
    return rec != NULL && rec->live;
}

static bool set_missing(const firc_app_t *app, const firc_ruleset_t *rs) {
    firc_id_t id = firc_ruleset_group(rs)->id;
    for (size_t f = 0; f < 2; f++) {
        uint8_t fam = k_set_families[f];
        if (set_engine(app, fam) != NULL && firc_ruleset_has_bare(rs, fam) && !set_live(app, id, fam)) { return true; }
    }
    return false;
}

static void set_jobs_free(set_job_t *jobs, size_t n) {
    for (size_t i = 0; i < n; i++) { firc_nf_prefixes_clear(&jobs[i].list); }
    free(jobs);
}

static bool same_print(firc_nf_print_t a, firc_nf_print_t b) { return a.n == b.n && a.hash == b.hash; }

static firc_err_t sets_collect(firc_app_t *app, set_job_t **out, size_t *n_out, bool *was_due) {
    *out = NULL;
    *n_out = 0;
    *was_due = false;
    if (app->sets == NULL || app->n_rulesets == 0) { return FIRC_OK; }
    set_job_t *jobs = calloc(app->n_rulesets * 2, sizeof(*jobs));
    if (jobs == NULL) { return FIRC_ERR_NOMEM; }
    size_t n = 0;
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; i < app->n_rulesets && err == FIRC_OK; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        if (!firc_ruleset_routed(rs)) { continue; }
        firc_id_t id = firc_ruleset_group(rs)->id;
        for (size_t f = 0; f < 2 && err == FIRC_OK; f++) {
            uint8_t fam = k_set_families[f];
            if (set_engine(app, fam) == NULL) { continue; }
            firc_nf_print_t print = firc_ruleset_bare_print(rs, fam);
            if (print.n == 0) { continue; }
            set_rec_t *rec = set_rec_find(app, id, fam);
            if (rec != NULL && rec->live && same_print(rec->print, print)) {
                rec->failed = false;
                continue;
            }
            if (rec != NULL && rec->failed && !app->set_retry_due && same_print(rec->failed_print, print)) { continue; }
            set_job_t *j = &jobs[n];
            err = firc_ruleset_bare(rs, fam, &j->list);
            if (err != FIRC_OK) { continue; }
            j->print = print;
            j->id = id;
            j->family = fam;
            j->err = firc_ruleset_set_name(rs, fam, false, j->live, sizeof(j->live));
            if (j->err == FIRC_OK) { j->err = firc_ruleset_set_name(rs, fam, true, j->scratch, sizeof(j->scratch)); }
            j->done = j->err != FIRC_OK;
            n++;
        }
    }
    if (err != FIRC_OK) {
        set_jobs_free(jobs, app->n_rulesets * 2);
        return err;
    }
    *was_due = app->set_retry_due;
    app->set_retry_due = false;
    *out = jobs;
    *n_out = n;
    return FIRC_OK;
}

static bool sets_write(firc_app_t *app, set_job_t *jobs, size_t n, firc_cancel_t *cancel) {
    for (size_t i = 0; i < n; i++) {
        if (firc_cancel_raised(cancel)) { return false; }
        set_job_t *j = &jobs[i];
        if (j->done) { continue; }
        const set_rec_t *rec = set_rec_find(app, j->id, j->family);
        j->err = FIRC_ERR_LIMIT;
        if (rec != NULL && rec->live && rec->list.n > 0) {
            j->err = firc_setnl_update(app->sets, j->live, j->family, &rec->list, &j->list);
            FIRC_DEBUG("ip_set %s: only the difference: %s", j->live, firc_err_str(j->err));
        }
        j->torn = j->err != FIRC_OK && j->err != FIRC_ERR_LIMIT;
        if (j->err != FIRC_OK) {
            j->err = firc_setnl_replace(app->sets, j->live, j->scratch, j->family, j->list.v, j->list.n);
        }
        j->done = true;
    }
    return true;
}

static void sets_record(firc_app_t *app, set_job_t *jobs, size_t n, bool was_due) {
    for (size_t i = 0; i < n; i++) {
        set_job_t *j = &jobs[i];
        if (!j->done && was_due) { app->set_retry_due = true; }
        if (j->done && j->err != FIRC_ERR_NOSYS && j->err != FIRC_ERR_INVAL) { app->sweep_again = true; }
        firc_ruleset_t *rs = j->done ? firc_app_find_group_by_id(app, j->id) : NULL;
        set_rec_t *rec = rs != NULL ? set_rec_get(app, j->id, j->family) : set_rec_find(app, j->id, j->family);
        if (!j->done || rec == NULL) { continue; }
        firc_nf_prefixes_clear(&rec->list);
        if (rs == NULL) {
            rec->live = false;
            continue;
        }
        if (j->err == FIRC_OK) {
            if (rec->failed && rec->live) { firc_ruleset_owe_flush(rs); }
            rec->failed = false;
            rec->live = true;
            rec->print = j->print;
            rec->list = j->list;
            j->list = (firc_nf_prefixes_t){0};
            app->set_writes++;
            if (firc_ruleset_pass(rs) == FIRC_RULESET_PASS_LEFT_OUT) {
                firc_ruleset_set_pass(rs, FIRC_RULESET_PASS_ON_TRIAL);
            }
            continue;
        }
        if (!rec->failed) {
            const firc_group_t *g = firc_ruleset_group(rs);
            char id[FIRC_ID_STR_LEN];
            firc_id_format(g->id, id);
            FIRC_WARN("group \"%s\" (%s): its subnet set was not written: %s", g->name != NULL ? g->name : "", id,
                      firc_err_str(j->err));
        }
        rec->failed = true;
        rec->failed_err = j->err;
        rec->failed_print = j->print;
        if (j->torn) { rec->print = (firc_nf_print_t){0}; }
    }
}

static int set_name_cmp(const void *a, const void *b) { return strcmp(a, b); }

static bool set_wanted(const firc_app_t *app, const set_rec_t *rec) {
    const firc_ruleset_t *rs = firc_app_find_group_by_id(app, rec->id);
    return rs != NULL && firc_ruleset_has_bare(rs, rec->family);
}

static void sets_mark_stale(firc_app_t *app) {
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        firc_id_t id = firc_ruleset_group(rs)->id;
        bool stale = false;
        for (size_t f = 0; f < 2; f++) {
            const set_rec_t *rec = set_rec_find(app, id, k_set_families[f]);
            stale = stale || (rec != NULL && rec->failed && set_wanted(app, rec));
        }
        firc_ruleset_set_sets_stale(rs, stale);
    }
}

typedef struct {
    char (*names)[FIRC_SET_NAME_MAX];
    bool *seen;
    size_t n;
} live_names_t;

static void on_kernel_set(const char *name, void *ud) {
    live_names_t *l = ud;
    for (size_t i = 0; i < l->n; i++) {
        if (strcmp(l->names[i], name) == 0) { l->seen[i] = true; }
    }
}

static void sets_forget_gone(firc_app_t *app) {
    if (app->sets == NULL || app->n_set_recs == 0) { return; }
    live_names_t l = {calloc(app->n_set_recs, sizeof(*l.names)), calloc(app->n_set_recs, sizeof(*l.seen)),
                      app->n_set_recs};
    if (l.names != NULL && l.seen != NULL) {
        for (size_t i = 0; i < l.n; i++) {
            const set_rec_t *rec = &app->set_recs[i];
            firc_ruleset_t *rs = firc_app_find_group_by_id(app, rec->id);
            l.seen[i] = rs == NULL ||
                        firc_ruleset_set_name(rs, rec->family, false, l.names[i], sizeof(l.names[i])) != FIRC_OK;
        }
        if (firc_setnl_names(app->sets, on_kernel_set, &l) == FIRC_OK) {
            for (size_t i = 0; i < l.n; i++) {
                if (!l.seen[i]) { app->set_recs[i].live = false; }
            }
        }
    }
    free(l.names);
    free(l.seen);
}

static void sets_sweep(firc_app_t *app) {
    if (app->sets == NULL) { return; }
    size_t kept = 0;
    for (size_t i = 0; i < app->n_set_recs; i++) {
        if (set_wanted(app, &app->set_recs[i])) {
            app->set_recs[kept++] = app->set_recs[i];
        } else {
            firc_nf_prefixes_clear(&app->set_recs[i].list);
        }
    }
    app->n_set_recs = kept;
    char(*names)[FIRC_SET_NAME_MAX] = kept != 0 ? calloc(kept, sizeof(*names)) : NULL;
    const char **keep = kept != 0 ? calloc(kept, sizeof(*keep)) : NULL;
    char *joined = calloc(kept * FIRC_SET_NAME_MAX + 1, 1);
    if ((kept != 0 && (names == NULL || keep == NULL)) || joined == NULL) {
        free(names);
        free(keep);
        free(joined);
        return;
    }
    size_t n = 0;
    for (size_t i = 0; i < kept; i++) {
        const set_rec_t *rec = &app->set_recs[i];
        if (rec->live &&
            firc_ruleset_set_name(firc_app_find_group_by_id(app, rec->id), rec->family, false, names[n],
                                  sizeof(names[n])) == FIRC_OK) {
            n++;
        }
    }
    if (n > 1) { qsort(names, n, sizeof(*names), set_name_cmp); }
    size_t at = 0;
    for (size_t i = 0; i < n; i++) {
        keep[i] = names[i];
        size_t len = strlen(names[i]);
        memcpy(joined + at, names[i], len);
        joined[at + len] = '\n';
        at += len + 1;
    }
    if (app->sweep_again || strcmp(joined, app->sets_swept != NULL ? app->sets_swept : "") != 0) {
        firc_err_t err = firc_setnl_sweep(app->sets, app->cfg->app.netfilter.iptables.chain_prefix, keep, n, NULL);
        if (err != FIRC_OK && err != FIRC_ERR_AGAIN && firc_setnl_probe(app->sets, NULL) == FIRC_ERR_NOSYS) {
            err = FIRC_OK;
        }
        if (err == FIRC_OK || err == FIRC_ERR_AGAIN) {
            free(app->sets_swept);
            app->sets_swept = joined;
            joined = NULL;
            app->sweep_again = err == FIRC_ERR_AGAIN;
            app->sweep_said = false;
        } else if (!app->sweep_said) {
            app->sweep_said = true;
            FIRC_WARN("subnet sets no group names are left in the kernel: %s", firc_err_str(err));
        }
    }
    free(names);
    free(keep);
    free(joined);
}

static bool sets_failing(const firc_app_t *app) {
    for (size_t i = 0; i < app->n_set_recs; i++) {
        if (app->set_recs[i].failed && app->set_recs[i].failed_err != FIRC_ERR_NOSYS) { return true; }
    }
    return false;
}

static void on_set_retry(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    app->set_retry_timer = 0;
    app_nf_enter(app);
    app->set_retry_due = true;
    app_request_more_locked(app);
    app_nf_leave(app);
}

static void set_retry_arm(firc_app_t *app, bool failed) {
    if (!failed) {
        if (app->set_retry_timer != 0) { (void)firc_loop_del_timer(app->loop, app->set_retry_timer); }
        app->set_retry_timer = 0;
        app->set_retry_ms = 0;
        return;
    }
    if (app->set_retry_timer != 0) { return; }
    uint32_t next = app->set_retry_ms == 0 ? FIRC_APP_RETRY_MIN_MS : app->set_retry_ms * 2u;
    app->set_retry_ms = next < FIRC_APP_RETRY_MAX_MS ? next : FIRC_APP_RETRY_MAX_MS;
    int id = 0;
    if (firc_loop_add_timer(app->loop, app->set_retry_ms, 0, on_set_retry, app, &id) != FIRC_OK) {
        FIRC_WARN("could not arm the retry of a subnet set; the next pass writes it");
        app_nf_enter(app);
        app->set_retry_due = true;
        app_nf_leave(app);
        return;
    }
    app->set_retry_timer = id;
}

static firc_err_t leave_out_for_set(firc_app_t *app, firc_ruleset_t *rs) {
    const firc_group_t *g = firc_ruleset_group(rs);
    if (app->n_set_left == app->cap_set_left) {
        size_t cap = app->cap_set_left ? app->cap_set_left * 2 : 8;
        firc_id_t *v = realloc(app->set_left, cap * sizeof(*v));
        if (v == NULL) { return FIRC_ERR_NOMEM; }
        app->set_left = v;
        app->cap_set_left = cap;
    }
    app->set_left[app->n_set_left++] = g->id;
    firc_ruleset_set_pass(rs, FIRC_RULESET_PASS_LEFT_OUT);
    char id[FIRC_ID_STR_LEN];
    firc_id_format(g->id, id);
    FIRC_WARN("group \"%s\" (%s) is left out of netfilter: its subnet set is not in the kernel",
              g->name != NULL ? g->name : "", id);
    return FIRC_OK;
}

static void owe_set_left(firc_app_t *app) {
    for (size_t i = 0; i < app->n_set_left; i++) {
        firc_ruleset_t *rs = firc_app_find_group_by_id(app, app->set_left[i]);
        if (rs != NULL && firc_ruleset_pass(rs) == FIRC_RULESET_PASS_LEFT_OUT) { firc_ruleset_owe_flush(rs); }
    }
    app->n_set_left = 0;
}

static firc_err_t stage_mss(firc_app_t *app, const firc_ruleset_t *skip, const char *prefix) {
    app->mss_staged[0] = app->mss_staged[1] = false;
    bool used[FIRC_KTCP_DEVICES] = {false};
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        if (!staged_in_pass(rs, skip)) { continue; }
        const firc_group_t *g = firc_ruleset_group(rs);
        for (size_t k = 0; k < firc_group_n_ifaces(g); k++) {
            int dev = tun_dev(app, firc_group_iface_at(g, k));
            if (dev >= 0) { used[dev] = true; }
        }
    }
    const char *devs[FIRC_KTCP_DEVICES];
    size_t n = 0;
    for (size_t d = 0; d < FIRC_KTCP_DEVICES; d++) {
        if (used[d]) { devs[n++] = app->tun_names[d]; }
    }
    if (n == 0) { return FIRC_OK; }
    firc_ipt_t *const ipts[] = {app->ipt4, app->ipt6};
    for (size_t f = 0; f < 2; f++) {
        if (ipts[f] == NULL || app->mss_off[f] || !firc_ipt_has(ipts[f], "TCPMSS")) { continue; }
        firc_err_t err = firc_mss_build_rules(ipts[f], prefix, devs, n);
        if (err != FIRC_OK) { return err; }
        app->mss_staged[f] = true;
    }
    return FIRC_OK;
}

static firc_err_t stage_localmark(firc_app_t *app, const firc_ruleset_t *skip, const char *prefix) {
    app->local_staged[0] = app->local_staged[1] = false;
    bool any = app->local_wanted;
    for (size_t i = 0; i < app->n_rulesets && !any; i++) { any = staged_in_pass(app->rulesets[i], skip); }
    firc_ipt_t *const ipts[] = {app->ipt4, app->ipt6};
    for (size_t f = 0; any && f < 2; f++) {
        if (ipts[f] == NULL || app->local_off[f]) { continue; }
        firc_err_t err = firc_localmark_build_rules(ipts[f], prefix);
        if (err != FIRC_OK) { return err; }
        app->local_staged[f] = true;
    }
    return FIRC_OK;
}

static firc_err_t stage_seal(firc_app_t *app, const firc_ruleset_t *skip) {
    app->seal_staged[0] = app->seal_staged[1] = false;
    bool any = false;
    for (size_t i = 0; i < app->n_rulesets && !any; i++) { any = staged_in_pass(app->rulesets[i], skip); }
    firc_ipt_t *const ipts[] = {app->ipt4, app->ipt6};
    for (size_t f = 0; any && f < 2; f++) {
        if (!firc_ipt_seals(ipts[f]) || app->seal_off[f]) { continue; }
        firc_err_t err = firc_seal_build_rules(ipts[f]);
        if (err != FIRC_OK) { return err; }
        app->seal_staged[f] = true;
    }
    return FIRC_OK;
}

static firc_err_t stage_dscp(firc_app_t *app, const firc_ruleset_t *skip) {
    firc_dscp_group_t *groups = app->n_rulesets != 0 ? calloc(app->n_rulesets, sizeof(*groups)) : NULL;
    if (groups == NULL) { return app->n_rulesets != 0 ? FIRC_ERR_NOMEM : FIRC_OK; }
    size_t n = 0;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        if (!staged_in_pass(rs, skip) || firc_ruleset_dscp(rs) == 0) { continue; }
        groups[n++] = (firc_dscp_group_t){.chain = firc_ipset_to_link_chain(firc_ruleset_link(rs)),
                                          .mark = FIRC_MARK_HANDLED | firc_ruleset_mark_field(rs),
                                          .with_devices = firc_ruleset_devices(rs)->active,
                                          .values = firc_ruleset_dscp(rs)};
    }
    firc_err_t err = FIRC_OK;
    if (n > 0 && lacks_match(app, "dscp")) {
        if (!app->no_dscp_said) { FIRC_WARN("the kernel has no dscp match: rules of type dscp take no traffic"); }
        app->no_dscp_said = true;
        n = 0;
    }
    firc_ipt_t *const ipts[] = {app->ipt4, app->ipt6};
    for (size_t f = 0; f < 2 && err == FIRC_OK; f++) {
        if (ipts[f] != NULL) { err = firc_dscp_build_rules(ipts[f], groups, n, &app->wans, &app->nets); }
    }
    free(groups);
    return err;
}

static firc_err_t rebuild_netfilter_locked(firc_app_t *app, firc_cancel_t *cancel, bool full,
                                           const firc_ruleset_t *skip, int *refusal) {
    *refusal = 0;
    app->refused_table = NULL;
    app->refused_v6 = false;
    firc_err_t err = firc_netfilter_register_base_chains(app->ipt4, app->ipt6);
    if (err != FIRC_OK) { return err; }

    err = firc_port_remap_prepare_iptables(app->port_remap);
    if (err != FIRC_OK) { return err; }

    err = firc_app_stage_tap(app);
    if (err != FIRC_OK) { return err; }
    err = firc_app_stage_autolist(app);
    if (err != FIRC_OK) { return err; }
    err = stage_seal(app, skip);
    if (err != FIRC_OK) { return err; }

    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        if (!staged_in_pass(rs, skip)) { continue; }
        if (set_missing(app, rs)) {
            err = leave_out_for_set(app, rs);
            if (err != FIRC_OK) { return err; }
        }
    }
    err = stage_dscp(app, skip);
    if (err != FIRC_OK) { return err; }
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        if (!staged_in_pass(rs, skip)) { continue; }
        err = firc_ruleset_prepare_iptables(rs);
        if (err != FIRC_OK) { return err; }
    }
    err = firc_app_stage_pool_reject(app);
    if (err != FIRC_OK) { return err; }

    const char *prefix = app->cfg->app.netfilter.iptables.chain_prefix;
    routed_ids_t routed = {NULL, 0};
    if (app->n_rulesets != 0) {
        routed.ids = calloc(app->n_rulesets, sizeof(*routed.ids));
        if (routed.ids == NULL) { return FIRC_ERR_NOMEM; }
    }
    for (size_t i = 0; i < app->n_rulesets; i++) {
        if (staged_in_pass(app->rulesets[i], skip)) {
            firc_id_format(firc_ruleset_group(app->rulesets[i])->id, routed.ids[routed.n++]);
        }
    }
    if (routed.n > 1) { qsort(routed.ids, routed.n, sizeof(*routed.ids), routed_id_cmp); }
    size_t routed_len = routed.n * sizeof(*routed.ids);
    bool same = from_same(&app->dnat_from, app->pass_snap_no, routed.ids, routed_len);
    from_set(&app->dnat_from, 0, NULL, 0);
    if (app->ipt4 && app->pass_snap) {
        err = firc_dnat_build_rules(app->ipt4, prefix, app->pass_snap, routed_has, &routed, same);
    }
    if (err == FIRC_OK && app->ipt6 && app->pass_snap) {
        err = firc_dnat_build_rules(app->ipt6, prefix, app->pass_snap, routed_has, &routed, same);
    }
    if (err != FIRC_OK) { goto out; }
    err = stage_redir(app, skip, prefix);
    if (err != FIRC_OK) { goto out; }
    err = stage_mss(app, skip, prefix);
    if (err != FIRC_OK) { goto out; }
    err = stage_localmark(app, skip, prefix);
    if (err != FIRC_OK) { goto out; }
    if (app->ipt4) { err = firc_keepmark_build_rules(app->ipt4); }
    if (err != FIRC_OK) { goto out; }

    if (firc_cancel_raised(cancel)) {
        err = FIRC_ERR_CANCELED;
        goto out;
    }

    if (app->ipt4) {
        err = full ? firc_ipt_commit_full(app->ipt4) : firc_ipt_commit(app->ipt4);
        *refusal = firc_ipt_refusal(app->ipt4);
        app->refused_table = firc_ipt_refused_table(app->ipt4);
        if (err != FIRC_OK) { goto out; }
    }
    if (app->ipt6) {
        err = full ? firc_ipt_commit_full(app->ipt6) : firc_ipt_commit(app->ipt6);
        *refusal = firc_ipt_refusal(app->ipt6);
        app->refused_table = firc_ipt_refused_table(app->ipt6);
        app->refused_v6 = true;
        if (err != FIRC_OK) { goto out; }
    }
    from_set(&app->dnat_from, app->pass_snap_no, routed.ids, routed_len);
    return FIRC_OK;
out:
    free(routed.ids);
    return err;
}

static void say_pass_group(bool out, const firc_ruleset_t *rs) {
    char id[FIRC_ID_STR_LEN];
    const firc_group_t *g = firc_ruleset_group(rs);
    firc_id_format(g->id, id);
    if (out) {
        FIRC_WARN("group \"%s\" (%s) is left out of netfilter: the kernel refused the pass with it",
                  g->name != NULL ? g->name : "", id);
    } else {
        FIRC_INFO("group \"%s\" (%s) is back in netfilter", g->name != NULL ? g->name : "", id);
    }
}

static bool refused_rule(firc_err_t err, int refusal) {
    return err == FIRC_ERR_IO && (refusal == EINVAL || refusal == ENOENT || refusal == ELOOP);
}

static firc_err_t rebuild_again(firc_app_t *app, firc_cancel_t *cancel, bool full, const firc_ruleset_t *skip,
                                int *refusal) {
    firc_ipt_discard(app->ipt4);
    firc_ipt_discard(app->ipt6);
    return rebuild_netfilter_locked(app, cancel, full, skip, refusal);
}

#define N_PIECES 8

static bool *dropped(firc_app_t *app, size_t i) {
    bool *const offs[N_PIECES] = {&app->local_off[0], &app->local_off[1], &app->mss_off[0],
                                  &app->mss_off[1],   &app->redir[0].off, &app->redir[1].off,
                                  &app->seal_off[0],  &app->seal_off[1]};
    return offs[i];
}

static bool any_dropped(firc_app_t *app) {
    for (size_t i = 0; i < N_PIECES; i++) {
        if (*dropped(app, i)) { return true; }
    }
    return false;
}

static void forget_dropped(firc_app_t *app) {
    for (size_t i = 0; i < N_PIECES; i++) { *dropped(app, i) = false; }
}

static bool drop_piece(firc_app_t *app) {
    if (app->refused_table == NULL) { return false; }
    int f = app->refused_v6 ? 1 : 0;
    bool mangle = strcmp(app->refused_table, "mangle") == 0;
    if (mangle && app->local_staged[f] && !app->local_off[f]) {
        app->local_off[f] = true;
    } else if (mangle && app->mss_staged[f] && !app->mss_off[f]) {
        app->mss_off[f] = true;
    } else if (strncmp(app->refused_table, "raw", 3) == 0 && app->seal_staged[f] && !app->seal_off[f]) {
        app->seal_off[f] = true;
    } else if ((strcmp(app->refused_table, "nat") == 0 || (f == 1 && strcmp(app->refused_table, "filter") == 0)) &&
               app->redir[f].staged && !app->redir[f].off) {
        app->redir[f].off = true;
    } else {
        return false;
    }
    return true;
}

static firc_err_t restore_dropped(firc_app_t *app, firc_cancel_t *cancel, bool full, const firc_ruleset_t *skip,
                                  int *refusal) {
    static const int table[N_PIECES] = {0, 1, 0, 1, 2, 3, 0, 1};
    for (size_t i = 0; i < N_PIECES; i++) {
        bool *off = dropped(app, i);
        bool suspect = skip != NULL;
        for (size_t j = 0; j < N_PIECES && !suspect; j++) {
            suspect = j != i && *dropped(app, j) && table[j] == table[i];
        }
        if (!*off || !suspect) { continue; }
        *off = false;
        firc_err_t err = rebuild_again(app, cancel, full, skip, refusal);
        if (err == FIRC_OK) { continue; }
        if (!refused_rule(err, *refusal)) { return err; }
        *off = true;
        err = rebuild_again(app, cancel, full, skip, refusal);
        if (err != FIRC_OK) { return err; }
    }
    return FIRC_OK;
}

static firc_err_t rebuild_dropping(firc_app_t *app, firc_cancel_t *cancel, bool full, const firc_ruleset_t *skip,
                                   int *refusal) {
    firc_err_t err = rebuild_again(app, cancel, full, skip, refusal);
    while (refused_rule(err, *refusal) && drop_piece(app)) { err = rebuild_again(app, cancel, full, skip, refusal); }
    return err == FIRC_OK && any_dropped(app) ? restore_dropped(app, cancel, full, skip, refusal) : err;
}

static void say_dropped(firc_app_t *app) {
    if ((app->local_off[0] || app->local_off[1]) && !app->local_refused_said) {
        app->local_refused_said = true;
        FIRC_ERROR("the kernel refused the local connection mark; the router's own resets leave by main");
    }
    if ((app->mss_off[0] || app->mss_off[1]) && !app->mss_refused_said) {
        app->mss_refused_said = true;
        FIRC_ERROR("the kernel refused the TCP MSS clamp; TCP into tunvless keeps the client's MSS");
    }
    if ((app->seal_off[0] || app->seal_off[1]) && !app->seal_refused_said) {
        app->seal_refused_said = true;
        FIRC_ERROR("the kernel refused the guard in raw_out; a group's traffic is not held while the firmware rewrites "
                   "its tables");
    }
    for (size_t f = 0; f < 2; f++) {
        if (!app->redir[f].off || app->redir[f].refused_said) { continue; }
        app->redir[f].refused_said = true;
        FIRC_ERROR("the kernel refused the %skernel TCP redirect; %sTCP stays on the TUN", k_redir_word[f],
                   k_redir_word[f]);
    }
}

static firc_err_t rebuild_leaving_out(firc_app_t *app, firc_cancel_t *cancel, bool full, bool *set_gone) {
    *set_gone = false;
    int refusal = 0;
    firc_err_t err = rebuild_dropping(app, cancel, full, NULL, &refusal);
    int why = refusal;
    bool refused = refused_rule(err, refusal);
    bool search = refused && app->pass_refused;
    if (err != FIRC_ERR_CANCELED && err != FIRC_ERR_AGAIN) { app->pass_refused = refused; }
    firc_ruleset_t *out = NULL;
    for (size_t i = 0; search && refused && i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        if (!staged_in_pass(rs, NULL)) { continue; }
        firc_err_t again = rebuild_dropping(app, cancel, full, rs, &refusal);
        if (again == FIRC_OK) { out = rs; }
        refused = refused_rule(again, refusal);
        if (!refused) {
            err = again;
            why = refusal;
        }
    }
    if (err == FIRC_OK) { say_dropped(app); }
    bool write_back = err != FIRC_OK && (search || (refused && any_dropped(app)));
    forget_dropped(app);
    if (write_back) { (void)rebuild_again(app, cancel, full, NULL, &refusal); }
    if (search && refused) { app->pass_refused = false; }
    if (err != FIRC_OK) {
        *set_gone = refused_rule(err, why) && why == ENOENT;
        return err;
    }
    owe_set_left(app);
    app->pass_refused = false;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        if (rs == out || firc_ruleset_pass(rs) != FIRC_RULESET_PASS_ON_TRIAL) { continue; }
        if (firc_ruleset_routed(rs)) { say_pass_group(false, rs); }
        firc_ruleset_set_pass(rs, FIRC_RULESET_PASS_IN);
    }
    if (out != NULL) {
        firc_ruleset_set_pass(out, FIRC_RULESET_PASS_LEFT_OUT);
        firc_ruleset_owe_flush(out);
        say_pass_group(true, out);
    }
    return FIRC_OK;
}

firc_err_t firc_app_stage_tap(firc_app_t *app) {
    if (app == NULL || !app->tap_open) { return FIRC_OK; }
    const char *prefix = app->cfg->app.netfilter.iptables.chain_prefix;
    firc_ipt_t *engines[] = {app->ipt4, app->ipt6};
    for (unsigned fam = 0; fam < 2; fam++) {
        if (engines[fam] == NULL) { continue; }
        firc_err_t err = firc_tap_rules_install(engines[fam], prefix, app->pool,
                                                (const char *const *)app->tap_lan,
                                                app->n_tap_lan);
        if (err != FIRC_OK) { return err; }
    }
    return FIRC_OK;
}

/* dedup table has no eviction; once full, every further bypass becomes its own event. 1024 is an estimate. */
#define TAP_MAX_FLOWS 1024

/* unprefixed: a prefix would cut the sentence's end off, already at most one log event's text */
_Static_assert(FIRC_TAP_SENTENCE_MAX < FIRC_EVENT_TEXT, "a summary sentence fits a log event");
static void say_sentence(const char *sentence, void *ud) {
    (void)ud;
    FIRC_INFO("%s", sentence);
}

_Static_assert(FIRC_CAPTURE_LAST_SENTENCES == FIRC_TAP_SENTENCES_MAX, "a kept summary holds every sentence");
_Static_assert(FIRC_CAPTURE_LAST_SENTENCE_BYTES > FIRC_TAP_SENTENCE_MAX, "a kept sentence fits");
static void keep_sentence(const char *sentence, void *ud) {
    firc_capture_last_t *last = ud;
    say_sentence(sentence, NULL);
    if (last->n_summary < FIRC_CAPTURE_LAST_SENTENCES) {
        snprintf(last->summary[last->n_summary++], sizeof(last->summary[0]), "%s", sentence);
    }
}

static void tap_lan_free(char **lan, size_t n) {
    for (size_t i = 0; i < n; i++) { free(lan[i]); }
    free(lan);
}

/* built before the rules are staged: a reader not yet bound is packets the kernel drops */
static firc_err_t tap_reader_up(firc_app_t *app) {
    static const uint16_t groups[2] = {FIRC_TAP_GROUP_NEW, FIRC_TAP_GROUP_HELLO};
    static const uint16_t ranges[2] = {FIRC_TAP_HEAD_RANGE, FIRC_TAP_COPY_RANGE};
    firc_tap_pool_t pool;
    if (!firc_tap_pool_from_fakeip(app->pool, &pool)) { return FIRC_ERR_STATE; }
    firc_tap_report_t *report = firc_tap_report_new(TAP_MAX_FLOWS);
    if (report == NULL) { return FIRC_ERR_NOMEM; }

    firc_nflog_t *socks[2] = {NULL, NULL};
    bool on_loop[2] = {false, false};
    firc_err_t err = FIRC_OK;
    for (int w = 0; w < 2 && err == FIRC_OK; w++) {
        socks[w] = app->tap_nflog_open(groups[w], ranges[w]);
        if (socks[w] == NULL) {
            FIRC_WARN("capture refused: could not bind NFLOG group %u", (unsigned)groups[w]);
            err = FIRC_ERR_SYS;
            break;
        }
        app->tap_reader[w].app = app;
        app->tap_reader[w].which = w;
        /* without a loop the group is bound but nothing drains it; the kernel still copies in rather than drop it */
        if (app->loop != NULL) {
            firc_err_t watched = firc_loop_add_fd(app->loop, firc_nflog_fd(socks[w]), EPOLLIN,
                                                  on_tap_readable, &app->tap_reader[w]);
            if (watched != FIRC_OK) { /* same FIRC_ERR_SYS as a failed bind; this log line is what tells them apart */
                FIRC_WARN("capture refused: NFLOG group %u bound, but the event loop would not "
                           "watch its socket (%s)",
                           (unsigned)groups[w], firc_err_str(watched));
                err = FIRC_ERR_SYS;
                break;
            }
            on_loop[w] = true;
        }
    }
    if (err != FIRC_OK) {
        for (int w = 0; w < 2; w++) {
            if (on_loop[w]) { (void)firc_loop_del_fd(app->loop, firc_nflog_fd(socks[w])); }
            if (socks[w] != NULL) { firc_nflog_close(socks[w]); }
        }
        firc_tap_report_free(report);
        return err;
    }
    for (int w = 0; w < 2; w++) { app->tap_reader[w].sock = socks[w]; }
    app->tap_report = report;
    app->tap_pool = pool;
    return FIRC_OK;
}

/* nothing is kept after a capture: its events are its result; safe on one that never had readers */
static void tap_reader_down(firc_app_t *app) {
    for (int w = 0; w < 2; w++) {
        firc_nflog_t *sock = app->tap_reader[w].sock;
        if (sock == NULL) { continue; }
        if (app->loop != NULL) { (void)firc_loop_del_fd(app->loop, firc_nflog_fd(sock)); }
        firc_nflog_close(sock);
        app->tap_reader[w].sock = NULL;
    }
    firc_tap_report_free(app->tap_report);
    app->tap_report = NULL;
    memset(&app->tap_pool, 0, sizeof(app->tap_pool));
}

/* The kernel has something on one of the two sockets. */
static void on_tap_readable(firc_loop_t *loop, int fd, uint32_t events, void *ud) {
    (void)loop;
    (void)fd;
    (void)events;
    struct tap_reader *r = ud;
    firc_app_t *app = r->app;
    if (r->sock == NULL) { return; }

    /* read fresh on every wakeup, not kept: the judge's covers() reads the pipeline's own snapshot too */
    firc_tap_drain_t d;
    memset(&d, 0, sizeof(d));
    d.ctx.snap = app->pipeline != NULL ? firc_dns_pipeline_snapshot(app->pipeline) : NULL;
    d.ctx.pool = &app->tap_pool;
    d.ctx.pipeline = app->pipeline;
    d.ctx.recall = app->pipeline != NULL ? firc_dns_pipeline_recall(app->pipeline) : NULL;
    d.ctx.policy = app->tap_policy;
    d.ctx.device = app->tap_device;
    d.ctx.ud = app->tap_resolver_ud;
    d.report = app->tap_report;
    d.which = r->which;

    /* bounded, not "until empty": draining a flood here would stop the daemon answering DNS while it did */
    for (int i = 0; i < 64; i++) {
        firc_err_t e = firc_tap_drain(&d, r->sock, NULL);
        if (e == FIRC_ERR_AGAIN) { return; }
        if (e != FIRC_OK) { /* the reader is broken; carrying on would report a false clean five minutes */
            FIRC_WARN("capture: its %s reader failed (%s), so the capture ends here",
                       r->which == 0 ? "new-connection" : "ClientHello", firc_err_str(e));
            (void)capture_end(app, NULL, "failed");
            return;
        }
    }
}

void firc_app_set_policy_resolver(firc_app_t *app, firc_devsel_policy_fn policy,
                                  firc_devsel_device_fn device, void *ud) {
    if (app == NULL) { return; }
    app->tap_policy = policy;
    app->tap_device = device;
    app->tap_resolver_ud = ud;
}

firc_err_t firc_app_stage_autolist(firc_app_t *app) {
    if (app == NULL || !app->al_on) { return FIRC_OK; }
    const char *prefix = app->cfg->app.netfilter.iptables.chain_prefix;
    firc_ipt_t *engines[] = {app->ipt4, app->ipt6};
    for (unsigned fam = 0; fam < 2; fam++) {
        if (engines[fam] == NULL) { continue; }
        firc_err_t err = firc_autolist_rules_install(engines[fam], prefix, app->pool,
                                                     (const char *const *)app->al_lan, app->n_al_lan);
        if (err != FIRC_OK) { return err; }
    }
    return FIRC_OK;
}

static const firc_group_snapshot_t *autolist_target(firc_app_t *app) {
    const char *gid = app->cfg->app.autolist.group;
    firc_id_t id;
    if (gid == NULL || firc_id_parse(gid, &id) != FIRC_OK || app->pipeline == NULL) { return NULL; }
    const firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(app->pipeline);
    for (size_t i = 0; snap != NULL && i < snap->n_groups; i++) {
        if (firc_id_equal(snap->groups[i]->id, id)) { return snap->groups[i]; }
    }
    return NULL;
}

static firc_ruleset_t *autolist_target_rs(const firc_app_t *app) {
    const char *gid = app->cfg->app.autolist.group;
    firc_id_t id;
    if (gid == NULL || firc_id_parse(gid, &id) != FIRC_OK) { return NULL; }
    return firc_app_find_group_by_id(app, id);
}

static const char *autolist_target_off(const firc_app_t *app) {
    firc_ruleset_t *rs = autolist_target_rs(app);
    if (rs == NULL) { return "the group it adds to does not exist; choose one in the settings"; }
    if (firc_group_is_block(firc_ruleset_group(rs))) {
        return "the group blocks by DNS: nothing to route its names into";
    }
    if (firc_group_is_dns(firc_ruleset_group(rs))) {
        return "the group only answers DNS: nothing to route its names into";
    }
    if (firc_group_is_hosts(firc_ruleset_group(rs))) {
        return "the group answers DNS itself: nothing to route its names into";
    }
    return NULL;
}

static bool autolist_running(const firc_app_t *app) {
    return app->al_svc != NULL && autolist_target_off(app) == NULL;
}

static bool autolist_add_mode(const firc_app_t *app) {
    const char *mode = app->cfg->app.autolist.mode;
    return mode != NULL && strcmp(mode, "add") == 0;
}

static int64_t autolist_now(const firc_app_t *app) { return app->wall_s(); }

static bool autolist_eligible(void *ud, const firc_ip_t *client) {
    firc_app_t *app = ud;
    const firc_group_snapshot_t *g = autolist_target(app);
    if (g == NULL || g->block >= 0 || g->dns_only || g->hosts_group) { return false; }
    if (g->devices == NULL) { return true; }
    return firc_devsel_allows(g->devices, client, app->tap_policy, app->tap_device, app->tap_resolver_ud);
}

static void autolist_hint(void *ud, const firc_ip_t *client, const char *name, const firc_ip_t *reals,
                          size_t n_reals) {
    firc_app_t *app = ud;
    if (!autolist_eligible(app, client)) { return; }
    firc_autolist_svc_hint(app->al_svc, client, name, reals, n_reals);
}

static const char *autolist_why_text(uint8_t why) {
    switch (why) {
    case FIRC_AL_WHY_NO_ANSWER: return "no answer to the ClientHello";
    case FIRC_AL_WHY_RESET: return "a reset before the server answered";
    case FIRC_AL_WHY_FREEZE: return "a freeze the router's probe confirmed";
    case FIRC_AL_WHY_NO_CONNECT: return "no connection the router's probe confirmed";
    default: return "blocked";
    }
}

static bool autolist_covers_excluded(const firc_app_config_t *ac, const char *domain) {
    char *const one[] = {(char *)domain};
    for (size_t i = 0; i < ac->autolist.n_exclude; i++) {
        if (firc_autolist_excluded(ac->autolist.exclude[i], one, 1)) { return true; }
    }
    return false;
}

static bool autolist_covered(firc_app_t *app, const char *host) {
    const firc_group_snapshot_t *g = autolist_target(app);
    return g != NULL && g->matcher != NULL && firc_matcher_match(g->matcher, host);
}

static bool autolist_domain(firc_app_t *app, const char *host, const char *marker, const char *what, char *domain,
                            size_t cap) {
    const firc_app_config_t *ac = &app->cfg->app;
    if (firc_autolist_excluded(host, ac->autolist.exclude, ac->autolist.n_exclude)) {
        FIRC_INFO("autolist: %s, but it is excluded", what);
        return false;
    }
    if (!firc_regdomain(host, domain, cap)) {
        FIRC_INFO("autolist: %s, but it has no domain to add", what);
        return false;
    }
    if (ac->autolist.keep_subdomains) {
        if (autolist_covered(app, host)) {
            FIRC_DEBUG("autolist: %s, but a rule of the group covers it already", what);
            return false;
        }
        snprintf(domain, cap, "%s", host);
    }
    if (autolist_covers_excluded(ac, domain)) {
        FIRC_INFO("autolist: %s, but %s holds an excluded name", what, domain);
        return false;
    }
    if (!firc_autolist_exclude_ok(marker)) {
        FIRC_INFO("autolist: %s, but %s cannot be a rule: a label holds only a-z, 0-9, - and _", what, marker);
        return false;
    }
    return true;
}

static firc_err_t autolist_rule_id(const firc_group_t *g, firc_id_t *out) {
    for (int tries = 0; tries < 8; tries++) {
        firc_err_t err = firc_id_random(out);
        if (err != FIRC_OK) { return err; }
        bool taken = firc_id_is_zero(*out);
        for (size_t i = 0; i < g->n_rules && !taken; i++) { taken = firc_id_equal(g->rules[i]->id, *out); }
        if (!taken) { return FIRC_OK; }
    }
    return FIRC_ERR_EXIST;
}

static uint32_t autolist_added_hour(const firc_app_t *app, int64_t now) {
    uint32_t n = 0;
    for (size_t i = 0; i < AL_ADDS_PER_HOUR; i++) {
        if (app->al_added[i] != 0 && now - app->al_added[i] < 3600) { n++; }
    }
    return n;
}

static void autolist_count_add(firc_app_t *app, int64_t now) {
    app->al_added[app->al_added_at] = now != 0 ? now : 1;
    app->al_added_at = (app->al_added_at + 1) % AL_ADDS_PER_HOUR;
}

static size_t rule_index_by_id(const firc_group_t *g, firc_id_t id) {
    for (size_t i = 0; i < g->n_rules; i++) {
        if (firc_id_equal(g->rules[i]->id, id)) { return i; }
    }
    return SIZE_MAX;
}

static firc_err_t put_saved_rule(firc_group_t *g, const firc_rule_t *rule, bool is_new) {
    size_t at = rule_index_by_id(g, rule->id);
    if (at == SIZE_MAX && !is_new) { return FIRC_OK; }
    firc_rule_t *copy = NULL;
    firc_err_t err = firc_rule_dup(rule, &copy);
    if (err != FIRC_OK) { return err; }
    if (at == SIZE_MAX) {
        err = firc_group_add_rule(g, copy);
        if (err != FIRC_OK) { firc_rule_free(copy); }
        return err;
    }
    firc_rule_free(g->rules[at]);
    g->rules[at] = copy;
    return FIRC_OK;
}

static firc_err_t autolist_save_change(firc_app_t *app, const firc_group_t *live, firc_rule_t *const *fresh,
                                       const bool *is_new, size_t n) {
    firc_id_t gid = live->id;
    if (app->config_path == NULL || n == 0) { return FIRC_OK; }
    char groups_path[4096];
    firc_err_t err = firc_config_groups_path(app->config_path, groups_path, sizeof(groups_path));
    if (err != FIRC_OK) { return err; }
    firc_config_t disk;
    err = firc_config_init_defaults(&disk);
    if (err != FIRC_OK) { return err; }
    firc_log_mute_thread(true);
    err = firc_config_load_file(&disk, groups_path);
    firc_err_t conf_err = FIRC_OK;
    if (err == FIRC_ERR_NOENT || (err == FIRC_OK && disk.n_groups == 0)) {
        conf_err = firc_config_load_file(&disk, app->config_path);
        if (conf_err == FIRC_ERR_NOENT) { conf_err = FIRC_OK; }
        err = firc_config_load_file(&disk, groups_path);
        if (err == FIRC_ERR_NOENT) { err = FIRC_OK; }
        if (err == FIRC_OK) { err = conf_err; }
    }
    firc_log_mute_thread(false);
    if (conf_err != FIRC_OK) { FIRC_ERROR("autolist: %s cannot be read: %s", app->config_path, firc_err_str(conf_err)); }
    firc_group_t *dg = NULL;
    for (size_t i = 0; err == FIRC_OK && dg == NULL && i < disk.n_groups; i++) {
        if (firc_id_equal(disk.groups[i]->id, gid)) { dg = disk.groups[i]; }
    }
    if (err != FIRC_OK || dg == NULL) {
        firc_config_clear(&disk);
        if (err == FIRC_OK) {
            FIRC_WARN("autolist: group \"%s\" is not in the saved groups.yaml, so its change was not written and "
                      "lasts until a restart",
                      live->name != NULL ? live->name : "");
        }
        return err;
    }
    for (size_t i = 0; err == FIRC_OK && i < n; i++) { err = put_saved_rule(dg, fresh[i], is_new[i]); }
    char *data = NULL;
    size_t len = 0;
    if (err == FIRC_OK) { err = firc_config_save_buffer_part(&disk, FIRC_CFG_GROUPS, &data, &len); }
    firc_config_clear(&disk);
    if (err == FIRC_OK) { err = firc_atomic_write(groups_path, data, len); }
    free(data);
    return err;
}

static firc_err_t autolist_set_rules(firc_app_t *app, firc_ruleset_t *rs, firc_group_t *next) {
    const firc_group_t *g = firc_ruleset_group(rs);
    firc_rule_t **fresh = calloc(next->n_rules + 1, sizeof(*fresh));
    bool *is_new = calloc(next->n_rules + 1, sizeof(*is_new));
    size_t n = 0;
    for (size_t i = 0; fresh != NULL && is_new != NULL && i < next->n_rules; i++) {
        bool kept = false;
        for (size_t k = 0; !kept && k < g->n_rules; k++) { kept = g->rules[k] == next->rules[i]; }
        if (kept) { continue; }
        fresh[n] = next->rules[i];
        is_new[n] = rule_index_by_id(g, next->rules[i]->id) == SIZE_MAX;
        n++;
    }
    bool unsaved = false;
    firc_err_t err = fresh == NULL || is_new == NULL ? FIRC_ERR_NOMEM : FIRC_OK;
    if (err == FIRC_OK) { err = firc_app_set_hand_rules(app, rs, next, NULL, &unsaved); }
    if (err == FIRC_OK) {
        unsaved = true;
        err = autolist_save_change(app, firc_ruleset_group(rs), fresh, is_new, n);
    }
    free(fresh);
    free(is_new);
    if (err == FIRC_OK) { return FIRC_OK; }
    g = firc_ruleset_group(rs);
    const char *name = g->name != NULL ? g->name : "";
    if (unsaved) {
        FIRC_ERROR("autolist: group \"%s\" changed, but groups.yaml not saved: %s", name, firc_err_str(err));
        return FIRC_OK;
    }
    FIRC_ERROR("autolist: group \"%s\" not synced, its rules put back: %s", name, firc_err_str(err));
    return err;
}

static size_t autolist_rule_at(const firc_group_t *g, const char *domain) {
    for (size_t i = 0; i < g->n_rules; i++) {
        if (g->rules[i]->rule != NULL && strcmp(g->rules[i]->rule, domain) == 0) { return i; }
    }
    return SIZE_MAX;
}

static firc_rule_t *autolist_rule_named(const firc_group_t *g, const char *domain) {
    size_t at = autolist_rule_at(g, domain);
    return at != SIZE_MAX ? g->rules[at] : NULL;
}

static firc_err_t autolist_add_rule(firc_app_t *app, const char *domain, const char *host, firc_al_why_t why) {
    firc_ruleset_t *rs = autolist_target_rs(app);
    if (rs == NULL || firc_group_without_pool(firc_ruleset_group(rs))) {
        return FIRC_ERR_STATE;
    }
    firc_group_t *g = firc_ruleset_group_mut(rs);
    const char *gname = g->name != NULL ? g->name : "";
    const firc_al_cand_t *c = firc_al_cands_find(app->al_cands, domain);
    unsigned fails = c != NULL ? (unsigned)c->fails : 0;
    bool by_domain = c != NULL && c->by_domain;
    size_t at = autolist_rule_at(g, domain);
    if (at != SIZE_MAX) {
        const firc_rule_t *have = g->rules[at];
        if (have->autolist == NULL) { return FIRC_ERR_EXIST; }
        if (have->enable) { return FIRC_OK; }
        firc_rule_t *on = NULL;
        firc_group_t next = {0};
        firc_err_t set = firc_rule_dup(have, &on);
        if (set == FIRC_OK) { set = firc_strset(&on->autolist, host); }
        if (set == FIRC_OK) {
            on->enable = true;
            on->autolist_by_domain = by_domain;
            set = firc_group_rules_with(g, at, on, NULL, &next);
        }
        if (set != FIRC_OK) {
            firc_rule_free(on);
            FIRC_ERROR("autolist: %s not switched on again: %s", domain, firc_err_str(set));
            return set;
        }
        set = autolist_set_rules(app, rs, &next);
        if (set != FIRC_OK) { return set; }
        app->al_switched_on++;
        FIRC_INFO("autolist: %s switched on again in group \"%s\" for %s: %u failures, %s", domain, gname, host, fails,
                  autolist_why_text(why));
        return FIRC_OK;
    }
    firc_rule_t *r = firc_rule_new();
    firc_err_t err = r != NULL ? autolist_rule_id(g, &r->id) : FIRC_ERR_NOMEM;
    if (err == FIRC_OK) { err = firc_rule_set_type(r, FIRC_RULE_NAMESPACE); }
    if (err == FIRC_OK) { err = firc_strset(&r->rule, domain); }
    if (err == FIRC_OK) { err = firc_strset(&r->autolist, host); }
    firc_group_t next = {0};
    if (err == FIRC_OK) {
        r->enable = true;
        r->autolist_by_domain = by_domain;
        err = firc_group_rules_with(g, SIZE_MAX, NULL, r, &next);
    }
    if (err != FIRC_OK) {
        firc_rule_free(r);
        FIRC_ERROR("autolist: %s not added: %s", domain, firc_err_str(err));
        return err;
    }
    err = autolist_set_rules(app, rs, &next);
    if (err != FIRC_OK) { return err; }
    autolist_count_add(app, autolist_now(app));
    FIRC_INFO("autolist: %s added to group \"%s\" for %s: %u failures, %s", domain, gname, host, fails,
              autolist_why_text(why));
    return FIRC_OK;
}

static void autolist_auto_add(firc_app_t *app, const char *domain, const char *host, firc_al_why_t why) {
    firc_ruleset_t *rs = autolist_target_rs(app);
    bool known = rs != NULL && autolist_rule_named(firc_ruleset_group(rs), domain) != NULL;
    if (!known && autolist_added_hour(app, autolist_now(app)) >= AL_ADDS_PER_HOUR) {
        if (!app->al_cap_said) {
            app->al_cap_said = true;
            FIRC_WARN("autolist: %d hosts added in the last hour, so %s and others wait: so many failing at once "
                      "is more likely the network than blocks",
                      AL_ADDS_PER_HOUR, domain);
        }
        return;
    }
    firc_err_t err = autolist_add_rule(app, domain, host, why);
    firc_al_cand_t *c = firc_al_cands_find(app->al_cands, domain);
    if (err == FIRC_ERR_EXIST) {
        const firc_group_t *g = firc_ruleset_group(rs);
        FIRC_INFO("autolist: %s is already a rule of group \"%s\"", domain, g->name != NULL ? g->name : "");
        if (c != NULL) { c->state = FIRC_AL_CAND; }
        return;
    }
    if (err != FIRC_OK) { return; }
    app->al_cap_said = false;
    if (c != NULL) { c->state = FIRC_AL_ADDED; }
}

static void autolist_listed(void *ud, const firc_autolist_failure_t *f) {
    firc_app_t *app = ud;
    if (!autolist_running(app)) { return; }
    firc_al_why_t why = f->why == FIRC_AUTOLIST_RESET ? FIRC_AL_WHY_RESET : FIRC_AL_WHY_NO_ANSWER;
    bool by_domain = f->domain[0] != '\0';
    char what[2 * FIRC_AUTOLIST_NAME_MAX + 96];
    if (by_domain) {
        snprintf(what, sizeof(what), "%s failed %u times on its hosts, most on %s (%s)", f->domain,
                 (unsigned)f->fails, f->host, autolist_why_text(why));
    } else {
        snprintf(what, sizeof(what), "%s failed %u times in a row (%s)", f->host, (unsigned)f->fails,
                 autolist_why_text(why));
    }
    char domain[FIRC_AUTOLIST_NAME_MAX];
    if (!autolist_domain(app, by_domain ? f->domain : f->host, f->host, what, domain, sizeof(domain))) { return; }
    firc_al_cand_t *c =
        firc_al_cands_note(app->al_cands, domain, f->host, why, f->fails, &f->client, autolist_now(app));
    if (c == NULL) {
        FIRC_DEBUG("autolist: %s, but %s was dismissed within the day", what, domain);
        return;
    }
    c->by_domain = by_domain;
    if (autolist_add_mode(app)) {
        autolist_auto_add(app, domain, f->host, why);
        return;
    }
    if (c->state != FIRC_AL_CHECKING && c->state != FIRC_AL_ADDED) { c->state = FIRC_AL_CAND; }
}

static void autolist_ptr_ask(firc_app_t *app, const firc_ip_t *server) {
    if (app->al_ptr == NULL) { return; }
    int64_t now = app->wall_s();
    int64_t oldest = app->al_ptr_sent[app->al_ptr_sent_at];
    if (oldest != 0 && oldest <= now && now - oldest < 60) { return; }
    firc_ifcheck_settings_t s;
    firc_ifcheck_settings_from(&app->cfg->app, &s);
    char name[FIRC_AUTOLIST_NAME_MAX];
    bool sent = false;
    (void)firc_ptr_get(app->al_ptr, server, s.upstream, s.upstream_port, (int64_t)app->mono_ms(), name, sizeof(name),
                       &sent);
    if (!sent) { return; }
    app->al_ptr_sent[app->al_ptr_sent_at] = now != 0 ? now : 1;
    app->al_ptr_sent_at = (app->al_ptr_sent_at + 1) % AL_PTR_PER_MINUTE;
}

static void autolist_bypassed(void *ud, const firc_autolist_failure_t *f) {
    autolist_ptr_ask(ud, &f->server);
}

static bool autolist_counts(const firc_app_t *app, const firc_ip_t *client, const char *name,
                            char group[FIRC_ID_STR_LEN]) {
    const firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(app->pipeline);
    const firc_group_snapshot_t *owner = firc_ruleset_snapshot_owner(snap, name, client, app->tap_policy,
                                                                     app->tap_device, app->tap_resolver_ud, NULL);
    if (owner == NULL || owner->block >= 0 || owner->dns_only || owner->hosts_group) { return false; }
    firc_id_format(owner->id, group);
    return true;
}

static void autolist_flow(void *ud, const firc_ip_t *client, const firc_ip_t *server, uint8_t proto, uint16_t port,
                          const char *sni) {
    firc_app_t *app = ud;
    if (app->pipeline == NULL || !autolist_running(app)) { return; }
    if (sni == NULL && proto == 6 && port == 443) { return; }
    char group[FIRC_ID_STR_LEN];
    if (sni != NULL && sni[0] != '\0') {
        if (firc_autolist_svc_hinted_name(app->al_svc, client, server, sni)) { return; }
        if (autolist_counts(app, client, sni, group)) {
            firc_autolist_svc_bypass_seen(app->al_svc, client, server, proto, port, sni, group, FIRC_AL_HOW_SNI);
        }
        return;
    }
    if (firc_autolist_svc_hinted(app->al_svc, client, server)) { return; }
    char name[FIRC_AUTOLIST_NAME_MAX];
    if (firc_recall_by_real(firc_dns_pipeline_recall(app->pipeline), server, name, sizeof(name), NULL)) {
        if (autolist_counts(app, client, name, group)) {
            firc_autolist_svc_bypass_seen(app->al_svc, client, server, proto, port, name, group, FIRC_AL_HOW_ANSWER);
        }
        return;
    }
    if (app->al_ptr == NULL) { return; }
    firc_ptr_state_t st = firc_ptr_peek(app->al_ptr, server, (int64_t)app->mono_ms(), name, sizeof(name));
    if (st == FIRC_PTR_PENDING) {
        autolist_ptr_ask(app, server);
    } else if (st == FIRC_PTR_NAME && autolist_counts(app, client, name, group)) {
        firc_autolist_svc_bypass_seen(app->al_svc, client, server, proto, port, name, group, FIRC_AL_HOW_PTR);
    }
}

static bool autolist_has_rule(const firc_app_t *app, const char *name) {
    firc_ruleset_t *rs = autolist_target_rs(app);
    const firc_rule_t *rule = rs != NULL ? autolist_rule_named(firc_ruleset_group(rs), name) : NULL;
    return rule != NULL && rule->enable && rule->autolist != NULL;
}

static void autolist_settle(firc_app_t *app, const char *name, bool blocked) {
    firc_al_cand_t *c = firc_al_cands_find(app->al_cands, name);
    if (c == NULL || c->state != FIRC_AL_CHECKING) { return; }
    if (app->cfg->app.autolist.keep_subdomains && firc_al_probes_queued(app->al_probes, name)) { return; }
    if (blocked || c->fails > 0) {
        c->state = autolist_has_rule(app, name) ? FIRC_AL_ADDED : FIRC_AL_CAND;
    } else {
        (void)firc_al_cands_forget(app->al_cands, name);
    }
}

static void autolist_settle_host(firc_app_t *app, const char *host, const char *asked, bool blocked) {
    char domain[FIRC_AUTOLIST_NAME_MAX];
    if (strcmp(host, asked) != 0) { autolist_settle(app, host, blocked); }
    if (firc_regdomain(host, domain, sizeof(domain)) && strcmp(domain, asked) != 0) {
        autolist_settle(app, domain, blocked);
    }
}

static void autolist_pushed_out(firc_app_t *app, const char *host, const char *asked) {
    if (host[0] == '\0') { return; }
    FIRC_DEBUG("autolist: %s is not probed: the queue is full and others go first", host);
    autolist_settle_host(app, host, asked, false);
}

static void autolist_nominated(void *ud, const firc_autolist_nomination_t *n) {
    firc_app_t *app = ud;
    if (!autolist_running(app)) { return; }
    bool stall = n->kind != FIRC_AL_NOM_NO_CONNECT;
    bool by_domain = n->domain[0] != '\0';
    const char *name = by_domain ? n->domain : n->host;
    char what[FIRC_AUTOLIST_NAME_MAX + 96];
    if (stall) {
        snprintf(what, sizeof(what), "%s stalled after %u bytes on two connections", name, (unsigned)n->received);
    } else {
        snprintf(what, sizeof(what), "%s got no answer to its SYNs", name);
    }
    char domain[FIRC_AUTOLIST_NAME_MAX];
    if (!autolist_domain(app, name, n->host, what, domain, sizeof(domain))) { return; }
    int64_t now = autolist_now(app);
    firc_al_cand_t *c = firc_al_cands_find(app->al_cands, domain);
    if (c != NULL && (c->state == FIRC_AL_ADDED || c->state == FIRC_AL_OFF)) {
        FIRC_DEBUG("autolist: %s, but %s is already added", what, domain);
        return;
    }
    const firc_autolist_result_t *shown =
        c != NULL && c->state == FIRC_AL_CAND ? firc_al_probes_result(app->al_probes, n->host, now, NULL) : NULL;
    bool confirmed = shown != NULL && shown->verdict == FIRC_AUTOLIST_BLOCKED;
    if (confirmed) {
        FIRC_DEBUG("autolist: %s, but it was confirmed blocked lately and waits for the user", what);
    } else {
        char pushed_out[FIRC_AUTOLIST_NAME_MAX];
        firc_al_ask_t ask = firc_al_probes_nominate(app->al_probes, n->host, by_domain, now, pushed_out);
        autolist_pushed_out(app, pushed_out, domain);
        if (ask != FIRC_AL_ASK_QUEUED) {
            FIRC_DEBUG("autolist: %s, but it is not probed: %s", what,
                       ask == FIRC_AL_ASK_CACHED ? "it was probed lately" : "the queue holds only requests");
            return;
        }
    }
    uint32_t fails = c != NULL ? c->fails : 0;
    firc_al_why_t why = c != NULL ? (firc_al_why_t)c->why : stall ? FIRC_AL_WHY_FREEZE : FIRC_AL_WHY_NO_CONNECT;
    c = firc_al_cands_note(app->al_cands, domain, n->host, why, fails, &n->client, now);
    if (c == NULL) { return; }
    c->state = confirmed ? FIRC_AL_CAND : FIRC_AL_CHECKING;
    c->by_domain = by_domain;
    if (!stall) { return; }
    c->notes = c->notes > UINT8_MAX - FIRC_AUTOLIST_NOTES ? UINT8_MAX : (uint8_t)(c->notes + FIRC_AUTOLIST_NOTES);
}

static void autolist_lan_free(char **lan, size_t n) {
    for (size_t i = 0; i < n; i++) { free(lan[i]); }
    free(lan);
}

static const char *autolist_via(const firc_app_t *app) {
    const char *iface = app->cfg->app.autolist.check_iface;
    return iface != NULL && iface[0] != '\0' ? iface : "the default route";
}

static void autolist_rechecked(firc_app_t *app, const char *host, const firc_autolist_result_t *r) {
    const char *via = autolist_via(app);
    if (r->verdict == FIRC_AUTOLIST_BLOCKED) {
        FIRC_DEBUG("autolist: %s is still blocked through %s: %s", host, via, r->error);
        return;
    }
    if (r->verdict != FIRC_AUTOLIST_REACHABLE) {
        FIRC_DEBUG("autolist: %s could not be checked through %s: %s", host, via, r->error);
        return;
    }
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        const firc_group_t *g = firc_ruleset_group(rs);
        bool any = false;
        for (size_t k = 0; !any && k < g->n_rules; k++) {
            const firc_rule_t *rule = g->rules[k];
            any = rule->enable && rule->autolist != NULL && strcmp(rule->autolist, host) == 0;
        }
        if (!any) { continue; }
        firc_group_t next = {0};
        bool *off = calloc(g->n_rules, sizeof(*off));
        size_t n_off = 0;
        firc_err_t err = off == NULL ? FIRC_ERR_NOMEM : FIRC_OK;
        for (size_t k = 0; err == FIRC_OK && k < g->n_rules; k++) {
            firc_rule_t *rule = g->rules[k];
            firc_rule_t *put = rule;
            bool mine = rule->enable && rule->autolist != NULL && strcmp(rule->autolist, host) == 0;
            const firc_al_cand_t *c = mine ? firc_al_cands_find(app->al_cands, rule->rule) : NULL;
            if (mine && r->short_body && rule->autolist_by_domain) {
                FIRC_DEBUG("autolist: %s answered a short page through %s, which says nothing about the rest of %s",
                           host, via, rule->rule);
                mine = false;
            }
            if (mine && r->short_body && c != NULL && c->why == FIRC_AL_WHY_FREEZE) {
                FIRC_DEBUG("autolist: %s answered a short page through %s, which says nothing about a freeze", host,
                           via);
                mine = false;
            }
            if (mine) {
                err = firc_rule_dup(rule, &put);
                if (err != FIRC_OK) { break; }
                put->enable = false;
                off[k] = true;
                n_off++;
            }
            err = firc_group_add_rule(&next, put);
            if (err != FIRC_OK && put != rule) { firc_rule_free(put); }
        }
        if (err != FIRC_OK) {
            for (size_t k = 0; k < next.n_rules; k++) {
                if (next.rules[k] != g->rules[k]) { firc_rule_free(next.rules[k]); }
            }
            FIRC_ERROR("autolist: %s opens through %s again, but group \"%s\" was left as it is: %s", host, via,
                       g->name != NULL ? g->name : "", firc_err_str(err));
        }
        if (err != FIRC_OK || n_off == 0 || autolist_set_rules(app, rs, &next) != FIRC_OK) {
            if (err != FIRC_OK || n_off == 0) { free(next.rules); }
            free(off);
            continue;
        }
        for (size_t k = 0; k < g->n_rules; k++) {
            if (!off[k]) { continue; }
            const firc_rule_t *rule = g->rules[k];
            firc_al_cand_t *c = firc_al_cands_find(app->al_cands, rule->rule);
            app->al_switched_off++;
            if (c != NULL) { c->state = FIRC_AL_OFF; }
            FIRC_INFO("autolist: %s opens through %s again, so %s is switched off in group \"%s\" until it is "
                      "blocked again",
                      host, via, rule->rule, g->name != NULL ? g->name : "");
        }
        free(off);
    }
}

static void autolist_check_began(firc_app_t *app, const char *name) {
    firc_al_cand_t *c = firc_al_cands_find(app->al_cands, name);
    if (c != NULL && c->state == FIRC_AL_CAND) { c->state = FIRC_AL_CHECKING; }
}

static void autolist_probed(firc_app_t *app, const char *host, bool by_domain, const firc_autolist_result_t *r) {
    char what[FIRC_AUTOLIST_NAME_MAX + 96];
    snprintf(what, sizeof(what), "%s is blocked through %s (%s)", host, autolist_via(app),
             autolist_why_text(r->why));
    char domain[FIRC_AUTOLIST_NAME_MAX];
    bool blocked = r->verdict == FIRC_AUTOLIST_BLOCKED;
    autolist_settle_host(app, host, "", blocked);
    if (!blocked) { return; }
    if (!autolist_domain(app, host, host, what, domain, sizeof(domain))) { return; }
    firc_al_why_t why = r->why != 0 ? (firc_al_why_t)r->why : FIRC_AL_WHY_NO_ANSWER;
    const firc_al_cand_t *was = firc_al_cands_find(app->al_cands, domain);
    firc_al_cand_t *c =
        firc_al_cands_note(app->al_cands, domain, host, why, was != NULL ? was->fails : 0, NULL, autolist_now(app));
    if (c != NULL) { c->by_domain = by_domain && !app->cfg->app.autolist.keep_subdomains; }
    if (autolist_add_mode(app)) {
        autolist_auto_add(app, domain, host, why);
        return;
    }
    if (c != NULL && c->state != FIRC_AL_ADDED) { c->state = FIRC_AL_CAND; }
}

static void autolist_wan_seen(firc_app_t *app, const firc_autolist_result_t *r) {
    if (r->wan_unreachable) {
        if (!app->al_wan_warning) {
            FIRC_WARN("autolist: %s has no route, so no unanswered SYN can be confirmed", autolist_via(app));
        }
        app->al_wan_warning = true;
        return;
    }
    bool passed = r->verdict == FIRC_AUTOLIST_REACHABLE ||
                  (r->verdict == FIRC_AUTOLIST_BLOCKED && r->why == FIRC_AL_WHY_NO_CONNECT);
    if (passed) { app->al_wan_warning = false; }
}

static void autolist_probe_done(firc_app_t *app, const char *host, bool recheck, bool by_domain,
                                const firc_autolist_result_t *r) {
    int64_t now = autolist_now(app);
    firc_al_probes_done(app->al_probes, host, r, now);
    autolist_wan_seen(app, r);
    if (!recheck) {
        autolist_probed(app, host, by_domain, r);
        return;
    }
    if (!firc_al_probes_rechecking(app->al_probes)) { app->al_checked_at = now; }
    autolist_rechecked(app, host, r);
    autolist_settle_host(app, host, "", r->verdict == FIRC_AUTOLIST_BLOCKED);
}

static void autolist_pump(firc_app_t *app, bool allow_notes);

static void autolist_checked(void *ud, uint64_t gen, const firc_autolist_probe_t *probes, size_t n) {
    firc_app_t *app = ud;
    if (gen != app->al_check_gen) { return; }
    firc_autolist_check_free(app->al_check);
    app->al_check = NULL;
    if (n == 1) {
        autolist_probe_done(app, probes[0].host, app->al_check_recheck, app->al_check_by_domain, &probes[0].result);
    }
    autolist_pump(app, false);
}

static void autolist_check_stop(firc_app_t *app) {
    app->al_check_gen++;
    firc_autolist_check_free(app->al_check);
    app->al_check = NULL;
}

static size_t autolist_pools(const firc_app_t *app, firc_autolist_net_t *pools) {
    size_t n = 0;
    static const unsigned families[FIRC_AUTOLIST_POOLS] = {FIRC_FAM_V4, FIRC_FAM_V6};
    for (size_t i = 0; i < FIRC_AUTOLIST_POOLS; i++) {
        if (firc_fakeip_pool_prefix(app->pool, families[i], &pools[n].base, &pools[n].prefix)) { n++; }
    }
    return n;
}

static bool autolist_iface_refused(const firc_app_t *app) {
    const char *iface = app->cfg->app.autolist.check_iface;
    firc_ruleset_t *rs = autolist_target_rs(app);
    return iface != NULL && iface[0] != '\0' && rs != NULL && firc_group_has_iface(firc_ruleset_group(rs), iface);
}

static void autolist_pump(firc_app_t *app, bool allow_notes) {
    if (app->al_check != NULL || app->loop == NULL || !autolist_running(app) || autolist_iface_refused(app)) {
        return;
    }
    firc_autolist_probe_t p;
    memset(&p, 0, sizeof(p));
    bool recheck = false, by_domain = false;
    if (!firc_al_probes_next(app->al_probes, autolist_now(app), p.host, sizeof(p.host), allow_notes, &recheck,
                             &by_domain)) {
        return;
    }
    const firc_app_config_t *ac = &app->cfg->app;
    firc_ifcheck_settings_t s;
    firc_ifcheck_settings_from(ac, &s);
    firc_autolist_check_opts_t o;
    memset(&o, 0, sizeof(o));
    snprintf(o.iface, sizeof(o.iface), "%s", ac->autolist.check_iface != NULL ? ac->autolist.check_iface : "");
    snprintf(o.dns, sizeof(o.dns), "%s", s.upstream);
    o.dns_port = s.upstream_port;
    o.timeout_s = 30;
    o.wan_expects_204 = s.wan_url[0] == '\0';
    snprintf(o.wan_url, sizeof(o.wan_url), "%s", o.wan_expects_204 ? s.url : s.wan_url);
    o.n_pools = autolist_pools(app, o.pools);
    if (o.wan_url[0] == '\0' && !app->al_wan_url_said) {
        app->al_wan_url_said = true;
        FIRC_WARN("autolist: app.check.url and app.check.wanUrl are both empty, so no unanswered SYN can be "
                  "confirmed as a block");
    }
    snprintf(app->al_check_host, sizeof(app->al_check_host), "%s", p.host);
    app->al_check_recheck = recheck;
    app->al_check_by_domain = by_domain;
    app->al_check = firc_autolist_check_start(app->loop, &o, &p, 1, ++app->al_check_gen, app->al_probe,
                                              autolist_checked, app);
    if (app->al_check == NULL) {
        firc_autolist_result_t r;
        memset(&r, 0, sizeof(r));
        snprintf(r.error, sizeof(r.error), "the probe could not start a thread");
        FIRC_WARN("autolist: %s not probed: %s", p.host, r.error);
        autolist_probe_done(app, p.host, recheck, by_domain, &r);
    }
}

static void autolist_recheck_run(firc_app_t *app) {
    int64_t now = autolist_now(app);
    const char **hosts = NULL;
    size_t n = 0, cap = 0;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_group_t *g = firc_ruleset_group(app->rulesets[i]);
        for (size_t k = 0; k < g->n_rules; k++) {
            const firc_rule_t *r = g->rules[k];
            if (!r->enable || r->autolist == NULL || r->autolist[0] == '\0') { continue; }
            bool seen = false;
            for (size_t j = 0; j < n && !seen; j++) { seen = strcmp(hosts[j], r->autolist) == 0; }
            if (seen) { continue; }
            if (n == cap) {
                size_t grown_cap = cap != 0 ? cap * 2 : 32;
                const char **grown = realloc(hosts, grown_cap * sizeof(*grown));
                if (grown == NULL) {
                    free(hosts);
                    FIRC_WARN("autolist: no recheck this time: out of memory");
                    return;
                }
                hosts = grown;
                cap = grown_cap;
            }
            hosts[n++] = r->autolist;
        }
    }
    size_t start = n != 0 ? app->al_recheck_from % n : 0;
    size_t take = n < AL_RECHECK_HOSTS ? n : AL_RECHECK_HOSTS;
    size_t queued = 0, done = 0;
    for (; done < take; done++) {
        char pushed_out[FIRC_AUTOLIST_NAME_MAX];
        firc_al_ask_t ask = firc_al_probes_recheck(app->al_probes, hosts[(start + done) % n], now, pushed_out);
        autolist_pushed_out(app, pushed_out, "");
        if (ask == FIRC_AL_ASK_FULL) { break; }
        if (ask == FIRC_AL_ASK_QUEUED) { queued++; }
    }
    app->al_recheck_from = n != 0 ? (start + done) % n : 0;
    free(hosts);
    if (queued == 0) { app->al_checked_at = now; }
    autolist_pump(app, false);
}

static void on_autolist_recheck(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    if (autolist_running(app) && !autolist_iface_refused(app)) { autolist_recheck_run(app); }
}

static void on_autolist_tick(firc_loop_t *loop, void *ud) {
    (void)loop;
    autolist_pump(ud, true);
}

static void autolist_recheck_arm(firc_app_t *app) {
    const firc_app_config_t *ac = &app->cfg->app;
    bool want = app->al_svc != NULL && ac->autolist.recheck && app->loop != NULL;
    uint64_t ms = want ? (uint64_t)(ac->autolist.recheck_interval / FIRC_DURATION_MS) : 0;
    if (want && app->al_recheck_timer != 0 && ms == app->al_recheck_ms) { return; }
    if (app->al_recheck_timer != 0) { (void)firc_loop_del_timer(app->loop, app->al_recheck_timer); }
    app->al_recheck_timer = 0;
    app->al_recheck_ms = 0;
    if (!want) { return; }
    if (firc_loop_add_timer(app->loop, ms, ms, on_autolist_recheck, app, &app->al_recheck_timer) != FIRC_OK) {
        app->al_recheck_timer = 0;
        FIRC_WARN("autolist: the check's timer could not be armed");
        return;
    }
    app->al_recheck_ms = ms;
}

static void autolist_tick_arm(firc_app_t *app) {
    if (app->al_tick_timer != 0 || app->loop == NULL) { return; }
    uint64_t ms = (uint64_t)FIRC_AUTOLIST_PROBES_TICK_SECS * 1000u;
    if (firc_loop_add_timer(app->loop, ms, ms, on_autolist_tick, app, &app->al_tick_timer) != FIRC_OK) {
        app->al_tick_timer = 0;
        FIRC_WARN("autolist: the probe queue's timer could not be armed");
    }
}

firc_err_t firc_app_autolist_recheck_now(firc_app_t *app) {
    if (app == NULL) { return FIRC_ERR_INVAL; }
    if (!autolist_running(app)) { return FIRC_ERR_STATE; }
    if (autolist_iface_refused(app)) { return FIRC_ERR_CLOSED; }
    autolist_recheck_run(app);
    return FIRC_OK;
}

firc_err_t firc_app_autolist_probe(firc_app_t *app, const char *host, firc_al_ask_t *ask) {
    if (app == NULL) { return FIRC_ERR_INVAL; }
    if (!autolist_running(app)) { return FIRC_ERR_STATE; }
    if (autolist_iface_refused(app)) { return FIRC_ERR_CLOSED; }
    if (host == NULL || !firc_autolist_exclude_ok(host)) { return FIRC_ERR_INVAL; }
    int64_t now = autolist_now(app);
    char pushed_out[FIRC_AUTOLIST_NAME_MAX];
    firc_al_ask_t got = firc_al_probes_request(app->al_probes, host, now, pushed_out);
    if (ask != NULL) { *ask = got; }
    if (got == FIRC_AL_ASK_FULL) {
        uint32_t used = 0;
        firc_al_probes_counts(app->al_probes, now, &used, NULL);
        return used < FIRC_AUTOLIST_PROBES_PER_HOUR ? FIRC_ERR_LIMIT : FIRC_OK;
    }
    if (got != FIRC_AL_ASK_QUEUED) { return FIRC_OK; }
    char domain[FIRC_AUTOLIST_NAME_MAX];
    const firc_al_cand_t *c =
        firc_regdomain(host, domain, sizeof(domain)) ? firc_al_cands_find(app->al_cands, domain) : NULL;
    if (c == NULL || (app->cfg->app.autolist.keep_subdomains && strcmp(c->host, host) != 0)) { domain[0] = '\0'; }
    autolist_pushed_out(app, pushed_out, domain);
    autolist_check_began(app, host);
    autolist_check_began(app, domain);
    autolist_pump(app, false);
    return FIRC_OK;
}

firc_err_t firc_app_autolist_candidate_add(firc_app_t *app, const char *domain) {
    if (app == NULL || domain == NULL) { return FIRC_ERR_INVAL; }
    if (!autolist_running(app)) { return FIRC_ERR_STATE; }
    firc_al_cand_t *c = firc_al_cands_find(app->al_cands, domain);
    if (c == NULL) { return FIRC_ERR_NOENT; }
    char host[FIRC_AUTOLIST_CAND_NAME];
    snprintf(host, sizeof(host), "%s", c->host);
    firc_err_t err = autolist_add_rule(app, domain, host, (firc_al_why_t)c->why);
    if (err != FIRC_OK) { return err; }
    c = firc_al_cands_find(app->al_cands, domain);
    if (c != NULL) { c->state = FIRC_AL_ADDED; }
    return FIRC_OK;
}

firc_err_t firc_app_autolist_address_dismiss(firc_app_t *app, const firc_ip_t *server, uint8_t proto, uint16_t port) {
    if (app == NULL || server == NULL) { return FIRC_ERR_INVAL; }
    if (!autolist_running(app)) { return FIRC_ERR_STATE; }
    return firc_autolist_svc_addr_dismiss(app->al_svc, server, proto, port) ? FIRC_OK : FIRC_ERR_NOENT;
}

firc_err_t firc_app_autolist_candidate_dismiss(firc_app_t *app, const char *domain) {
    if (app == NULL || domain == NULL) { return FIRC_ERR_INVAL; }
    return firc_al_cands_dismiss(app->al_cands, domain, autolist_now(app)) ? FIRC_OK : FIRC_ERR_NOENT;
}

void firc_app_autolist_tick_for_test(firc_app_t *app) {
    if (app != NULL) { autolist_pump(app, true); }
}

void firc_app_set_autolist_probe_for_test(firc_app_t *app, firc_autolist_probe_fn probe) {
    if (app != NULL) { app->al_probe = probe; }
}

void firc_app_autolist_hint_for_test(firc_app_t *app, const firc_ip_t *client, const char *name,
                                     const firc_ip_t *reals, size_t n_reals) {
    if (app != NULL && app->al_svc != NULL) { autolist_hint(app, client, name, reals, n_reals); }
}

static void autolist_stop(firc_app_t *app) {
    if (app->loop != NULL) {
        if (app->al_recheck_timer != 0) { (void)firc_loop_del_timer(app->loop, app->al_recheck_timer); }
        if (app->al_tick_timer != 0) { (void)firc_loop_del_timer(app->loop, app->al_tick_timer); }
    }
    app->al_recheck_timer = 0;
    app->al_recheck_ms = 0;
    app->al_tick_timer = 0;
    autolist_check_stop(app);
    app->al_recheck_from = 0;
    app->al_wan_warning = false;
    firc_al_cands_free(app->al_cands);
    app->al_cands = NULL;
    firc_al_probes_free(app->al_probes);
    app->al_probes = NULL;
    if (app->al_svc == NULL) { return; }
    app_nf_enter(app);
    app->al_on = false;
    autolist_lan_free(app->al_lan, app->n_al_lan);
    app->al_lan = NULL;
    app->n_al_lan = 0;
    app_nf_leave(app);
    if (app->pipeline != NULL) { firc_dns_pipeline_set_unmatched_fn(app->pipeline, NULL, NULL); }
    firc_autolist_svc_stop(app->al_svc);
    app->al_svc = NULL;
    if (app->committer != NULL) { firc_nfcommit_request(app->committer); }
    FIRC_INFO("autolist stopped");
}

static void autolist_iface_warn(const firc_app_t *app) {
    if (autolist_iface_refused(app)) {
        FIRC_WARN("autolist: no probe runs: the check interface %s belongs to the group it adds to",
                  app->cfg->app.autolist.check_iface);
    }
}

static void autolist_params(const firc_app_config_t *ac, firc_autolist_params_t *p) {
    p->fail_threshold = ac->autolist.fail_threshold;
    p->fail_secs = (uint32_t)(ac->autolist.fail_time / FIRC_DURATION_SEC);
    p->retrans_threshold = ac->autolist.retrans_threshold;
    p->keep_subdomains = ac->autolist.keep_subdomains;
}

firc_err_t firc_app_autolist_apply(firc_app_t *app) {
    if (app == NULL) { return FIRC_ERR_INVAL; }
    const firc_app_config_t *ac = &app->cfg->app;
    if (!ac->autolist.enabled) {
        app->al_why_off = NULL;
        autolist_stop(app);
        return FIRC_OK;
    }
    firc_autolist_params_t params;
    autolist_params(ac, &params);
    if (app->al_svc != NULL) {
        firc_autolist_svc_set_params(app->al_svc, &params);
        autolist_recheck_arm(app);
        autolist_iface_warn(app);
        return FIRC_OK;
    }

    app->al_why_off = "no LAN interface: `link` in the settings is empty or names something that is not one";
    if (ac->n_link == 0) { return FIRC_ERR_INVAL; }
    for (size_t i = 0; i < ac->n_link; i++) {
        if (!firc_is_interface_name(ac->link[i])) { return FIRC_ERR_INVAL; }
    }
    app->al_why_off = "no address pool: the daemon is not routing yet";
    if (app->pool == NULL) { return FIRC_ERR_STATE; }

    app->al_why_off = "out of memory";
    firc_al_cands_t *cands = firc_al_cands_new();
    firc_al_probes_t *probes = firc_al_probes_new();
    char **lan = calloc(ac->n_link, sizeof(*lan));
    if (cands == NULL || probes == NULL || lan == NULL) {
        firc_al_cands_free(cands);
        firc_al_probes_free(probes);
        free(lan);
        return FIRC_ERR_NOMEM;
    }
    for (size_t i = 0; i < ac->n_link; i++) {
        lan[i] = strdup(ac->link[i]);
        if (lan[i] == NULL) {
            autolist_lan_free(lan, i);
            firc_al_cands_free(cands);
            firc_al_probes_free(probes);
            return FIRC_ERR_NOMEM;
        }
    }
    size_t n_lan = ac->n_link;

    firc_autolist_deps_t deps = {
        .loop = app->loop,
        .nflog_open = app->tap_nflog_open,
        .now = app->wall_s,
        .eligible = autolist_eligible,
        .listed = autolist_listed,
        .bypassed = autolist_bypassed,
        .nominated = autolist_nominated,
        .flow = autolist_flow,
        .ud = app,
    };
    deps.n_pools = autolist_pools(app, deps.pools);
    firc_err_t err;
    firc_autolist_svc_t *svc = firc_autolist_svc_start(&deps, &err);
    if (svc == NULL) {
        autolist_lan_free(lan, n_lan);
        firc_al_cands_free(cands);
        firc_al_probes_free(probes);
        app->al_why_off = err == FIRC_ERR_SYS ? "its NFLOG readers would not start: another tool may hold groups "
                                                "6-12, or the kernel has no nfnetlink_log; the daemon's log says which"
                                              : "out of memory";
        FIRC_WARN("autolist not started: %s", app->al_why_off);
        return err;
    }
    firc_autolist_svc_set_params(svc, &params);

    app_nf_enter(app);
    const char *prefix = ac->netfilter.iptables.chain_prefix;
    if ((app->ipt4 != NULL || app->ipt6 != NULL) && geteuid() == 0) { (void)firc_tap_load_modules(NULL); }
    for (unsigned fam = 0; fam < 2; fam++) {
        firc_ipt_t *engine = fam == 0 ? app->ipt4 : app->ipt6;
        if (engine == NULL) { continue; }
        firc_err_t probed = firc_ipt_probe_capture(engine);
        firc_err_t asked = probed;
        if (asked == FIRC_OK) {
            asked = firc_autolist_rules_supported(engine, prefix, app->pool, (const char *const *)lan, n_lan);
        }
        if (asked == FIRC_ERR_NOSYS || probed != FIRC_OK) {
            app_nf_leave(app);
            firc_autolist_svc_stop(svc);
            autolist_lan_free(lan, n_lan);
            firc_al_cands_free(cands);
            firc_al_probes_free(probes);
            app->al_why_off = asked == FIRC_ERR_NOSYS
                                  ? "this kernel will not take its rules: they need " FIRC_TAP_LAN_MODULES
                                  : "the kernel could not be asked which extensions it has; the daemon's log names "
                                    "the error";
            FIRC_WARN("autolist not started: %s", app->al_why_off);
            return asked == FIRC_ERR_NOSYS ? FIRC_ERR_NOSYS : FIRC_ERR_AGAIN;
        }
        if (asked != FIRC_OK) {
            FIRC_WARN("could not ask whether this kernel takes the autolist rules (%s): starting it anyway",
                      firc_err_str(asked));
        }
    }
    app->al_lan = lan;
    app->n_al_lan = n_lan;
    app->al_on = true;
    app_nf_leave(app);

    app->al_svc = svc;
    app->al_cands = cands;
    app->al_probes = probes;
    app->al_why_off = NULL;
    if (app->pipeline != NULL) { firc_dns_pipeline_set_unmatched_fn(app->pipeline, autolist_hint, app); }
    if (app->committer != NULL) { firc_nfcommit_request(app->committer); }
    autolist_recheck_arm(app);
    autolist_tick_arm(app);
    autolist_iface_warn(app);
    const char *off = autolist_target_off(app);
    if (off != NULL) {
        FIRC_WARN("autolist started, but adds nothing: %s", off);
    } else {
        const firc_group_t *g = firc_ruleset_group(autolist_target_rs(app));
        FIRC_INFO("autolist started: blocked hosts go to group \"%s\"", g->name != NULL ? g->name : "");
    }
    return FIRC_OK;
}

static bool autolist_admits_all(const firc_app_t *app, const firc_group_snapshot_t *g, const firc_autolist_addr_t *a) {
    if (g->block >= 0 || g->dns_only || g->hosts_group) { return false; }
    for (uint8_t i = 0; g->devices != NULL && i < a->n_clients; i++) {
        if (!firc_devsel_allows(g->devices, &a->clients[i], app->tap_policy, app->tap_device, app->tap_resolver_ud)) {
            return false;
        }
    }
    return true;
}

static size_t autolist_covering(const firc_app_t *app, const firc_autolist_addr_t *a, firc_id_t *out) {
    const firc_ruleset_snapshot_t *snap = app->pipeline != NULL ? firc_dns_pipeline_snapshot(app->pipeline) : NULL;
    const char *gid = app->cfg->app.autolist.group;
    firc_id_t target;
    bool has_target = gid != NULL && firc_id_parse(gid, &target) == FIRC_OK;
    size_t n = 0;
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; snap != NULL && i < snap->n_groups && n < FIRC_AUTOLIST_GROUPS_MAX; i++) {
            const firc_group_snapshot_t *g = snap->groups[i];
            bool is_target = has_target && firc_id_equal(g->id, target);
            if (is_target != (pass == 0) || !autolist_admits_all(app, g, a)) { continue; }
            out[n++] = g->id;
        }
    }
    return n;
}

void firc_app_autolist_status(const firc_app_t *app, firc_autolist_status_t *out) {
    if (out == NULL) { return; }
    memset(out, 0, sizeof(*out));
    if (app == NULL) { return; }
    const firc_app_config_t *ac = &app->cfg->app;
    out->enabled = ac->autolist.enabled;
    out->running = autolist_running(app);
    out->why_off = app->al_svc != NULL ? autolist_target_off(app) : app->al_why_off;
    out->mode = ac->autolist.mode != NULL ? ac->autolist.mode : "candidates";
    out->group = ac->autolist.group != NULL && ac->autolist.group[0] != '\0' ? ac->autolist.group : NULL;
    firc_autolist_svc_counts(app->al_svc, &out->failures, &out->listed);
    int64_t now = autolist_now(app);
    out->failures_day = firc_autolist_svc_failures_day(app->al_svc);
    out->ambiguous_day = firc_autolist_svc_ambiguous_day(app->al_svc);
    out->wan_warning = app->al_wan_warning ? "the check interface has no route: the WAN check cannot pass" : NULL;
    out->added_hour = autolist_added_hour(app, now);
    out->checking = firc_al_probes_rechecking(app->al_probes) || (app->al_check != NULL && app->al_check_recheck);
    out->checked_at = app->al_checked_at;
    out->switched_off = app->al_switched_off;
    out->switched_on = app->al_switched_on;
    out->n_addresses = firc_autolist_svc_addresses(app->al_svc, out->addresses, 2 * FIRC_AUTOLIST_ADDRS);
    int64_t now_ms = (int64_t)app->mono_ms();
    for (size_t i = 0; i < out->n_addresses; i++) {
        out->ptr_state[i] = app->al_ptr != NULL ? firc_ptr_peek(app->al_ptr, &out->addresses[i].server, now_ms,
                                                                out->ptr[i], sizeof(out->ptr[i]))
                                                : FIRC_PTR_NONE;
        out->n_groups[i] = autolist_covering(app, &out->addresses[i], out->groups[i]);
    }
    const firc_al_cand_t *cands[FIRC_AUTOLIST_CANDIDATES];
    out->n_candidates = firc_al_cands_list(app->al_cands, cands, FIRC_AUTOLIST_CANDIDATES);
    for (size_t i = 0; i < out->n_candidates; i++) { out->candidates[i] = *cands[i]; }
    firc_al_probes_counts(app->al_probes, now, &out->probes_used_hour, &out->probes_queued);
    out->probe_running = app->al_check != NULL;
    if (out->probe_running) { snprintf(out->probe_host, sizeof(out->probe_host), "%s", app->al_check_host); }
    out->n_results = firc_al_probes_results(app->al_probes, now, out->results, FIRC_AUTOLIST_PROBE_CACHE);
}

uint64_t firc_app_autolist_stamp(const firc_app_t *app) {
    uint64_t h = firc_stamp_str(FIRC_STAMP_START, app->al_svc != NULL ? autolist_target_off(app) : app->al_why_off);
    h = firc_stamp_str(firc_stamp_str(h, app->cfg->app.autolist.mode), app->cfg->app.autolist.group);
    h = firc_stamp_num(h, app->al_svc != NULL);
    h = firc_stamp_num(h, app->al_switched_on);
    h = firc_stamp_num(h, (uint64_t)app->al_checked_at);
    h = firc_stamp_num(h, app->al_check != NULL);
    h = firc_stamp_num(h, app->al_check_gen);
    uint64_t found = 0;
    const firc_al_cand_t *cands[FIRC_AUTOLIST_CANDIDATES];
    size_t n = firc_al_cands_list(app->al_cands, cands, FIRC_AUTOLIST_CANDIDATES);
    for (size_t i = 0; i < n; i++) { found += firc_al_cand_stamp(cands[i]); }
    int64_t now_ms = (int64_t)app->mono_ms();
    for (size_t i = 0; i < 2u * FIRC_AUTOLIST_ADDRS; i++) {
        const firc_autolist_addr_t *a = firc_autolist_svc_address_at(app->al_svc, i);
        if (a == NULL) { continue; }
        char name[FIRC_AUTOLIST_NAME_MAX] = "";
        firc_ptr_state_t ptr = app->al_ptr != NULL ? firc_ptr_peek(app->al_ptr, &a->server, now_ms, name, sizeof(name))
                                                   : FIRC_PTR_NONE;
        found += firc_stamp_num(firc_stamp_str(firc_autolist_addr_stamp(a), name), (uint64_t)ptr);
    }
    return firc_stamp_num(h, found);
}

void firc_app_set_device_lookup(firc_app_t *app, firc_devsel_mark_fn mark, firc_devsel_hosts_fn hosts,
                                firc_devsel_policy_hosts_fn policy_hosts, firc_devsel_policy_nets_fn policy_nets,
                                void *ud) {
    if (app == NULL) { return; }
    app->lookup.policy_mark = mark;
    app->lookup.host_addrs = hosts;
    app->lookup.policy_hosts = policy_hosts;
    app->lookup.policy_nets = policy_nets;
    app->lookup.ud = ud;
}

void firc_app_set_dns_down(firc_app_t *app, bool down) {
    app_nf_enter(app);
    bool up = app->dns_down && !down;
    app->dns_down = down;
    if (up) {
        firc_port_remap_arm(app->port_remap);
        if (app->committer != NULL) { firc_nfcommit_request(app->committer); }
    }
    app_nf_leave(app);
}

bool firc_app_dns_down_for_test(const firc_app_t *app) { return app->dns_down; }

void firc_app_set_tunnel_down(firc_app_t *app, firc_app_tunnel_down_fn down, void *ud) {
    if (app == NULL) { return; }
    app->tunnel_down = down;
    app->tunnel_down_ud = ud;
}

void firc_app_set_ifaces(firc_app_t *app, const firc_app_ifaces_t *h) {
    if (app == NULL) { return; }
    if (h == NULL) {
        memset(&app->ifaces, 0, sizeof(app->ifaces));
        return;
    }
    app->ifaces = *h;
}

firc_err_t firc_app_set_dnsstats(firc_app_t *app, firc_app_dnsstats_fn fn, void *ud) {
    if (app == NULL) { return FIRC_OK; }
    app->dnsstats = fn;
    app->dnsstats_ud = ud;
    if (fn == NULL) { return FIRC_OK; }
    firc_err_t err = fn(ud, !app->cfg->app.dns_proxy.disable_stats);
    if (err != FIRC_OK) { app->cfg->app.dns_proxy.disable_stats = true; }
    return err;
}

bool firc_app_iface_view(const firc_app_t *app, const char *name, const char *url, firc_if_view_t *out) {
    if (app != NULL && app->ifaces.view != NULL && app->ifaces.view(app->ifaces.ud, name, url, out)) { return true; }
    memset(out, 0, sizeof(*out));
    out->state = FIRC_IF_UNKNOWN;
    out->check = -2;
    return false;
}

firc_err_t firc_app_move_up(firc_app_t *app, firc_id_t id) {
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    if (rs == NULL) { return FIRC_ERR_NOENT; }
    if (firc_group_n_ifaces(firc_ruleset_group(rs)) < 2) { return FIRC_ERR_INVAL; }
    if (app->ifaces.move_up == NULL) { return FIRC_ERR_NOSYS; }
    if (!firc_ruleset_routed(rs)) { return FIRC_ERR_AGAIN; }
    firc_err_t err = app->ifaces.move_up(app->ifaces.ud, id);
    return err == FIRC_ERR_NOENT ? FIRC_ERR_NOSYS : err;
}

static void drop_teardown_flushes(firc_app_t *app, uint32_t value, firc_id_t owner) {
    size_t kept = 0;
    for (size_t i = 0; i < app->n_flushes; i++) {
        nf_flush_t e = app->flushes[i];
        if (e.value == value && firc_id_equal(e.owner, owner) && !e.narrowed && !e.sweep) { continue; }
        app->flushes[kept++] = e;
    }
    app->n_flushes = kept;
}

static bool ktcp_redirected(const firc_app_t *app, int dev) {
    return dev >= 0 && dev < FIRC_KTCP_DEVICES && app->ktcp_ports[dev] != 0;
}

static bool queued_redirected(const firc_app_t *app, uint32_t value, firc_id_t owner) {
    for (size_t i = 0; i < app->n_flushes; i++) {
        const nf_flush_t *e = &app->flushes[i];
        if (e->value == value && firc_id_equal(e->owner, owner) && ktcp_redirected(app, e->dev)) { return true; }
    }
    return false;
}

static firc_err_t move_group_locked(firc_app_t *app, firc_id_t id, size_t to, bool blocked, bool *moved) {
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    if (rs == NULL || !firc_ruleset_routed(rs)) { return FIRC_ERR_NOENT; }
    const firc_group_t *g = firc_ruleset_group(rs);
    if (to >= firc_group_n_ifaces(g)) { return FIRC_ERR_INVAL; }
    bool was_blocked = false;
    size_t from = firc_ruleset_active(rs, &was_blocked);
    bool written = blocked || firc_iface_is_sink(firc_group_iface_at(g, to)) ||
                   firc_ruleset_has_iface_route(rs, AF_INET);
    if (from == to && was_blocked == blocked && written) { return FIRC_OK; }
    bool redirected = from != to && (ktcp_redirected(app, group_tunnel(app, rs)) ||
                                     ktcp_redirected(app, tun_dev(app, firc_group_iface_at(g, to))) ||
                                     queued_redirected(app, firc_ruleset_mark_field(rs), g->id));
    firc_nf_prefixes_t close = {NULL, 0};
    if (redirected) { close_capture(app, rs, &close); }
    char was[FIRC_IFACE_NAME_CAP];
    snprintf(was, sizeof(was), "%s", firc_ruleset_active_iface(rs));
    firc_err_t err = firc_ruleset_set_active(rs, to, blocked);
    *moved = from != to;
    if (from != to) {
        char who[FIRC_ID_STR_LEN];
        firc_id_format(g->id, who);
        uint32_t value = firc_ruleset_mark_field(rs);
        if (redirected && app->committer != NULL) {
            flush_queue_add(app, value, g, was, FLUSH_TEARDOWN, &close);
            app_request_more_locked(app);
        } else if (redirected) {
            withdraw(app, was, tun_dev(app, was), value, g->id, who, WD_FLUSH, false, false, &close, NULL);
        } else {
            firc_ipset_to_link_flush_mark(app->ct, value, who);
            drop_teardown_flushes(app, value, g->id);
        }
    }
    firc_nf_prefixes_clear(&close);
    if (from != to || was_blocked != blocked) {
        if (app->proxy != NULL) { firc_dnsproxy_close_group_pools(app->proxy, g->id); }
        firc_app_republish_resolve_routes(app);
    }
    return err;
}

firc_err_t firc_app_move_group(firc_app_t *app, firc_id_t id, size_t to, bool blocked) {
    bool moved = false;
    app_nf_enter(app);
    firc_err_t err = move_group_locked(app, id, to, blocked, &moved);
    app_nf_leave(app);
    if (moved) { pins_rebuild(app); }
    return err;
}

void firc_app_set_policies_read(firc_app_t *app, bool (*read)(void *ud)) {
    if (app != NULL) { app->lookup.policies_read = read; }
}

void firc_app_devices_changed(firc_app_t *app) {
    if (app == NULL || !app->running) { return; }
    /* compared before taking nf_mu, so a table that moved no chain costs the committer nothing */
    bool any = false;
    for (size_t i = 0; i < app->n_rulesets && !any; i++) {
        bool moved = false;
        any = firc_ruleset_devices_would_move(app->rulesets[i], &moved) != FIRC_OK || moved;
    }
    if (!any) { return; }
    app_nf_enter(app);
    bool moved = false;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_t *rs = app->rulesets[i];
        bool changed = false;
        firc_err_t err = firc_ruleset_refresh_devices(rs, &changed);
        if (err != FIRC_OK) {
            const char *name = firc_ruleset_group(rs)->name;
            FIRC_WARN("group \"%s\": its devices chain could not follow the firmware's host table (%s); it keeps "
                      "the one it had", name != NULL ? name : "", firc_err_str(err));
            continue;
        }
        if (!changed) { continue; }
        moved = true;
        /* a device no longer matched by a narrowed chain keeps its flows unless flushed */
        if (firc_ruleset_devices_narrowed(rs)) { note_narrowed(app, rs); }
    }
    if (moved && app->committer != NULL) { app_request_more_locked(app); }
    app_nf_leave(app);
}

static void wans_add(const firc_app_t *app, firc_nf_wans_t *wans, const char *name) {
    const firc_app_config_t *running = firc_app_running_settings(app);
    if (wans->n == FIRC_NF_WANS_MAX || strcmp(name, "br0") == 0 || !firc_is_interface_name(name)) { return; }
    for (size_t i = 0; i < running->n_link; i++) {
        if (strcmp(running->link[i], name) == 0) { return; }
    }
    for (size_t i = 0; i < wans->n; i++) {
        if (strcmp(wans->name[i], name) == 0) { return; }
    }
    snprintf(wans->name[wans->n++], IF_NAMESIZE, "%s", name);
}

static int wan_cmp(const void *a, const void *b) { return strcmp(a, b); }

static void wans_say(const firc_nf_wans_t *wans) {
    if (wans->n == 0) {
        FIRC_INFO("subnet rules apply to connections that come in by any interface");
        return;
    }
    char names[FIRC_NF_WANS_MAX * (IF_NAMESIZE + 2)];
    size_t len = 0;
    for (size_t i = 0; i < wans->n; i++) {
        len += (size_t)snprintf(names + len, sizeof(names) - len, "%s%s", i > 0 ? ", " : "", wans->name[i]);
    }
    FIRC_INFO("subnet rules do not apply to connections that come in by %s; an interface listed in app.link is exempt",
              names);
}

static firc_err_t wans_read(const firc_app_t *app, firc_nf_wans_t *next) {
    int oifs[FIRC_NF_WANS_MAX];
    size_t n = 0;
    firc_err_t err = firc_rtnl_default_oifs(app->rtnl, oifs, FIRC_NF_WANS_MAX, &n);
    if (err != FIRC_OK) { return err; }
    bool found = false;
    for (size_t i = 0; i < n; i++) {
        char name[IF_NAMESIZE];
        err = firc_rtnl_link_name(app->rtnl, oifs[i], name, &found);
        if (err != FIRC_OK) { return err; }
        if (found) { wans_add(app, next, name); }
    }
    for (size_t i = 0; i < app->wans.n; i++) {
        firc_link_info_t li;
        err = firc_rtnl_link_by_name(app->rtnl, app->wans.name[i], &li, &found);
        if (err != FIRC_OK) { return err; }
        if (!found || !li.up) { wans_add(app, next, app->wans.name[i]); }
    }
    qsort(next->name, next->n, sizeof(next->name[0]), wan_cmp);
    return FIRC_OK;
}

typedef struct {
    const firc_app_t *app;
    const firc_nf_wans_t *wans;
} own_ctx_t;

static bool iface_own(void *ud, const char *iface, bool peer) {
    const own_ctx_t *o = ud;
    for (size_t i = 0; i < o->wans->n; i++) {
        if (strcmp(o->wans->name[i], iface) == 0) { return false; }
    }
    bool listed_own = peer ? !firc_kn_aliases_public(&o->app->levels, iface) : firc_kn_aliases_own(&o->app->levels, iface);
    return listed_own && tun_dev(o->app, iface) < 0;
}

static firc_err_t nets_read(const firc_app_t *app, const firc_nf_wans_t *wans, firc_nf_nets_t *out, bool *fit) {
    memset(out, 0, sizeof(*out));
    *fit = true;
    if (!app->levels_known) { return FIRC_OK; }
    firc_ifaddr_t *addrs = NULL;
    size_t n = 0;
    firc_err_t err = firc_ifaddr_list(&addrs, &n);
    own_ctx_t o = {app, wans};
    if (err == FIRC_OK) { err = firc_nf_nets_from(addrs, n, iface_own, &o, app->pool, out, fit); }
    free(addrs);
    return err;
}

void firc_app_take_levels(firc_app_t *app, firc_kn_aliases_t *levels) {
    firc_kn_aliases_free(&app->levels);
    app->levels = *levels;
    app->levels_known = true;
    *levels = (firc_kn_aliases_t){0};
}

static bool any_wide(const firc_app_t *app, const firc_nf_nets_t *nets) {
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ipset_to_link_t *link = firc_ruleset_link(app->rulesets[i]);
        if (link == NULL) { continue; }
        const firc_ipv4_subnet_t *v4;
        const firc_ipv6_subnet_t *v6;
        size_t n4, n6;
        firc_ipset_to_link_subnets(link, &v4, &n4, &v6, &n6);
        for (size_t k = 0; k < n4; k++) {
            if (firc_nf_wide(nets, 4, v4[k].addr, v4[k].cidr)) { return true; }
        }
        for (size_t k = 0; k < n6; k++) {
            if (firc_nf_wide(nets, 6, v6[k].addr, v6[k].cidr)) { return true; }
        }
    }
    return false;
}

static void nets_moved(firc_app_t *app, const firc_nf_nets_t *nets, bool fit) {
    bool wide = any_wide(app, &app->nets) || any_wide(app, nets);
    app->nets = *nets;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        firc_ruleset_nets_moved(app->rulesets[i]);
        wide = wide || group_dscp(app, app->rulesets[i]) != 0;
    }
    if (wide && app->committer != NULL) { app_request_more_locked(app); }
    if (!fit && !app->nets_full) {
        FIRC_WARN("the router has more than %d networks of its own; a wide subnet rule still marks packets to the rest",
                  FIRC_NF_NETS_MAX);
    }
    app->nets_full = !fit;
}

bool firc_app_refresh_wans(firc_app_t *app) {
    if (app->rtnl == NULL) { return true; }
    firc_nf_wans_t next = {0};
    firc_nf_nets_t nets;
    bool fit = true;
    firc_err_t err = wans_read(app, &next);
    if (err == FIRC_OK) { err = nets_read(app, &next, &nets, &fit); }
    if (lacks_match(app, "addrtype") && !app->no_addrtype_said) {
        app->no_addrtype_said = true;
        FIRC_WARN("the kernel has no addrtype match: a wide subnet rule still takes port forwards on the router's own "
                  "address");
    }
    if (err != FIRC_OK) {
        firc_logrep_fail(&app->wans_unread, FIRC_LOG_WARN, NULL,
                         "cannot read which interfaces lead to the internet: %s; the interfaces known before stay",
                         firc_err_str(err));
        return false;
    }
    (void)firc_logrep_ok(&app->wans_unread, NULL, "reading which interfaces lead to the internet");
    bool wans = memcmp(&next, &app->wans, sizeof(next)) != 0, moved = memcmp(&nets, &app->nets, sizeof(nets)) != 0;
    if (!wans && !moved) { return true; }
    app_nf_enter(app);
    if (moved) { nets_moved(app, &nets, fit); }
    if (wans) {
        app->wans = next;
        if (app->committer != NULL) { app_request_more_locked(app); }
    }
    app_nf_leave(app);
    if (wans) { wans_say(&next); }
    return true;
}

/* any missing LAN interface is "one went away": iptables accepts a rule naming one that does not exist */
static void tap_note_iface(firc_app_t *app) {
    if (app->tap_report == NULL || app->n_tap_lan == 0) { return; }
    bool gone = false;
    for (size_t i = 0; i < app->n_tap_lan && !gone; i++) {
        gone = app->tap_iface_index(app->tap_lan[i]) == 0;
    }
    if (gone) {
        firc_tap_report_saw_iface_gone(app->tap_report);
    } else {
        firc_tap_report_saw_iface_there(app->tap_report);
    }
}

/* folds what the committer counted since last asked; called by the stop and the start, so nothing is owed twice */
static void tap_fold_failed_passes(firc_app_t *app) {
    uint32_t failed = atomic_load_explicit(&app->tap_failed_passes, memory_order_relaxed);
    for (; app->tap_failed_passes_seen < failed; app->tap_failed_passes_seen++) {
        firc_tap_report_saw_rules_gone(app->tap_report);
    }
}

static int64_t mono_secs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec;
}

firc_err_t firc_app_capture_start(firc_app_t *app, int64_t now_unix,
                                  char token_out[FIRC_TAP_TOKEN_CHARS + 1]) {
    if (app == NULL) { return FIRC_ERR_INVAL; }
    /* checked first: a running capture is the answer regardless of a cleared link/pool since it started */
    if (app->tap_open) { return FIRC_ERR_EXIST; }
    /* syntax only: the name goes into an -i match */
    const firc_app_config_t *ac = &app->cfg->app;
    if (ac->n_link == 0) { return FIRC_ERR_INVAL; }
    for (size_t i = 0; i < ac->n_link; i++) {
        if (!firc_is_interface_name(ac->link[i])) { return FIRC_ERR_INVAL; }
    }
    if (app->pool == NULL) { return FIRC_ERR_STATE; }

    /* generated before the lock: it reads /dev/urandom, and nf_mu is not a thing to hold across a file */
    char token[FIRC_TAP_TOKEN_CHARS + 1];
    {
        uint8_t raw[FIRC_TAP_TOKEN_CHARS / 2];
        if (firc_random_bytes(raw, sizeof(raw)) != FIRC_OK) { /* FIRC_ERR_IO, deliberately distinct from the NFLOG bind's FIRC_ERR_SYS */
            FIRC_WARN("capture refused: no random bytes for its token");
            return FIRC_ERR_IO;
        }
        for (size_t i = 0; i < sizeof(raw); i++) { snprintf(token + i * 2, 3, "%02x", raw[i]); }
    }

    /* readers come up outside the mutex below: binding an NFLOG group is a kernel round trip with a two-second ceiling */
    char **lan = calloc(ac->n_link, sizeof(*lan));
    if (lan == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < ac->n_link; i++) {
        lan[i] = strdup(ac->link[i]);
        if (lan[i] == NULL) {
            tap_lan_free(lan, i);
            return FIRC_ERR_NOMEM;
        }
    }
    size_t n_lan = ac->n_link;

    /* readers first, rules only if they came up: rules with nothing bound to their groups are packets the kernel drops */
    firc_err_t err = tap_reader_up(app);
    if (err != FIRC_OK) {
        tap_lan_free(lan, n_lan);
        FIRC_WARN("capture refused: its readers could not be started (%s)", firc_err_str(err));
        return err;
    }
    app->tap_failed_passes_seen = /* the last capture's failed passes are its own; it has stopped */
        atomic_load_explicit(&app->tap_failed_passes, memory_order_relaxed);

    app_nf_enter(app); /* driving an iptables engine the committer may be mid-pass on is the race this mutex exists for */
    if (app->tap_open) {
        app_nf_leave(app);
        tap_reader_down(app);
        tap_lan_free(lan, n_lan);
        return FIRC_ERR_EXIST;
    }

    /* probed under the lock: the probe writes mangle, which the committer writes under this same mutex */
    const char *prefix = ac->netfilter.iptables.chain_prefix;
    /* firmware ships xt_NFLOG/xt_string but may not load them after a reboot; root-only so tests avoid the host's modules */
    if ((app->ipt4 != NULL || app->ipt6 != NULL) && geteuid() == 0) {
        (void)firc_tap_load_modules(NULL);
    }
    for (unsigned fam = 0; fam < 2; fam++) {
        firc_ipt_t *engine = fam == 0 ? app->ipt4 : app->ipt6;
        if (engine == NULL) { continue; }
        firc_err_t probed = firc_ipt_probe_capture(engine);
        firc_err_t asked = probed;
        if (asked == FIRC_OK) {
            asked = firc_tap_rules_supported(engine, prefix, app->pool, (const char *const *)lan, n_lan);
        }
        if (asked == FIRC_ERR_NOSYS || probed != FIRC_OK) {
            app_nf_leave(app);
            tap_reader_down(app);
            tap_lan_free(lan, n_lan);
            if (asked == FIRC_ERR_NOSYS) {
                FIRC_WARN("capture refused: this kernel will not take the capture rules. They need "
                           FIRC_TAP_LAN_MODULES "; the log above names what it lacks");
                return FIRC_ERR_NOSYS;
            }
            FIRC_WARN("capture refused: the kernel could not be asked which capture extensions it has (%s); "
                       "the log above names the errno",
                       firc_err_str(probed));
            return FIRC_ERR_AGAIN;
        }
        if (asked != FIRC_OK) {
            FIRC_WARN("could not ask whether this kernel takes the capture rules (%s): starting "
                      "the capture anyway",
                      firc_err_str(asked));
        }
    }

    memcpy(app->tap_token, token, sizeof(token));
    app->tap_lan = lan;
    app->n_tap_lan = n_lan;
    app->tap_ends_at = now_unix + app->tap_seconds;
    app->tap_ends_mono = mono_secs() + app->tap_seconds;
    app->tap_started_ms = (int64_t)app->mono_ms();
    app->tap_open = true;
    app_nf_leave(app);

    /* one-shot deadline; without a loop (tests, the pre-loop window) a capture has no deadline and runs until stopped */
    if (app->loop != NULL) {
        uint64_t ms = (uint64_t)app->tap_seconds * 1000u;
        if (firc_loop_add_timer(app->loop, ms, 0, on_tap_deadline, app, &app->tap_timer) !=
            FIRC_OK) {
            /* reachable only when out of file descriptors, untested; a quiet teardown since the start was never said */
            app->tap_timer = 0;
            app_nf_enter(app);
            app->tap_open = false;
            memset(app->tap_token, 0, sizeof(app->tap_token));
            app->tap_lan = NULL;
            app->n_tap_lan = 0;
            app_nf_leave(app);
            tap_reader_down(app);
            tap_lan_free(lan, n_lan);
            FIRC_WARN("capture refused: its deadline could not be armed");
            return FIRC_ERR_NOMEM;
        }
    }

    app->tap_has_last = false;

    /* a recall with no real address yet recognises nothing by address; noted now, said at the capture's end */
    firc_recall_t *recall = app->pipeline != NULL ? firc_dns_pipeline_recall(app->pipeline) : NULL;
    if (firc_recall_real_count(recall) == 0) { firc_tap_report_saw_cold_recall(app->tap_report); }
    tap_note_iface(app);

    /* said after it is actually running, so the log cannot say the capability is on when it is not */
    char names[FIRC_EVENT_TEXT];
    size_t at = 0;
    names[0] = '\0';
    for (size_t i = 0; i < n_lan && at < sizeof(names); i++) {
        int n = snprintf(names + at, sizeof(names) - at, "%s%s", i ? ", " : "", lan[i]);
        if (n < 0) { break; }
        at += (size_t)n;
    }
    FIRC_INFO("capture started: %llds on the LAN side, on %s", (long long)app->tap_seconds,
                names);
    if (app->committer != NULL) { firc_nfcommit_request(app->committer); }
    if (token_out != NULL) { memcpy(token_out, token, sizeof(token)); }
    return FIRC_OK;
}

static void on_tap_deadline(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    app->tap_timer = 0; /* the timer has fired and is dead; saying so first keeps the stop from deleting an id that names nothing */
    FIRC_INFO("capture reached its end");
    (void)capture_end(app, NULL, "reached-end");
}

firc_err_t firc_app_capture_stop(firc_app_t *app, const char *token) {
    return capture_end(app, token, "stopped");
}

bool firc_app_capture_last(const firc_app_t *app, firc_capture_last_t *out) {
    if (app == NULL || out == NULL || !app->tap_has_last) { return false; }
    *out = app->tap_last;
    return true;
}

static firc_err_t capture_end(firc_app_t *app, const char *token, const char *how) {
    if (app == NULL) { return FIRC_ERR_INVAL; }

    app_nf_enter(app);
    if (!app->tap_open) {
        app_nf_leave(app);
        return FIRC_OK;
    }
    if (token != NULL && strcmp(token, app->tap_token) != 0) { /* decided under the same lock that decides whether a capture exists at all */
        app_nf_leave(app);
        return FIRC_ERR_NOENT;
    }
    tap_note_iface(app); /* the last reading taken while still running; after this the summary is what it is */
    tap_fold_failed_passes(app);
    app->tap_open = false;
    memset(app->tap_token, 0, sizeof(app->tap_token));
    tap_lan_free(app->tap_lan, app->n_tap_lan);
    app->tap_lan = NULL;
    app->n_tap_lan = 0;
    int timer = app->tap_timer; /* noted here, cancelled below the unlock; safe since every caller is the loop thread */
    app->tap_timer = 0;
    app_nf_leave(app);

    if (timer != 0 && app->loop != NULL) { (void)firc_loop_del_timer(app->loop, timer); }

    FIRC_INFO("capture stopped");
    memset(&app->tap_last, 0, sizeof(app->tap_last));
    app->tap_last.started_at = app->tap_ends_at - app->tap_seconds;
    int64_t ran = strcmp(how, "reached-end") == 0
                      ? app->tap_seconds
                      : ((int64_t)app->mono_ms() - app->tap_started_ms) / 1000;
    app->tap_last.ended_at = app->tap_last.started_at + (ran < 0 ? 0 : ran > app->tap_seconds ? app->tap_seconds : ran);
    app->tap_last.ended = how;
    app->tap_last.leaks = firc_tap_report_printed(app->tap_report);
    firc_tap_report_sentences(app->tap_report, true, keep_sentence, &app->tap_last);
    app->tap_has_last = true;
    tap_reader_down(app);
    if (app->committer != NULL) { firc_nfcommit_request(app->committer); }
    return FIRC_OK;
}

void firc_app_capture_status(const firc_app_t *app, firc_capture_status_t *out) {
    if (out == NULL) { return; }
    memset(out, 0, sizeof(*out));
    if (app == NULL) { return; }
    /* the mutex directly, not app_nf_enter, which would wrongly interrupt a running commit for a status read */
    firc_app_t *mut = (firc_app_t *)app;
    if (mut->nf_mu_ready) { pthread_mutex_lock(&mut->nf_mu); }
    out->running = app->tap_open;
    if (out->running) {
        out->ends_at = app->tap_ends_at;
        int64_t left = app->tap_ends_mono - mono_secs();
        out->seconds_left = left > 0 ? left : 0;
    }
    if (mut->nf_mu_ready) { pthread_mutex_unlock(&mut->nf_mu); }
}

uint64_t firc_app_capture_stamp(const firc_app_t *app) {
    uint64_t h = firc_stamp_num(FIRC_STAMP_START, app->tap_open ? (uint64_t)app->tap_ends_at : 0);
    return firc_stamp_num(h, (uint64_t)app->tap_last.ended_at);
}

firc_err_t firc_app_stage_pool_reject(firc_app_t *app) {
    for (unsigned fam = 0; fam < 2; fam++) {
        firc_err_t err = firc_app_stage_pool_reject_one(app, fam);
        if (err != FIRC_OK) { return err; }
    }
    return FIRC_OK;
}

firc_err_t firc_app_rebuild_netfilter(firc_app_t *app, firc_cancel_t *cancel) {
    return firc_app_rebuild_netfilter_kind(app, cancel, true);
}

static firc_err_t firc_app_rebuild_netfilter_locked(firc_app_t *app, firc_cancel_t *cancel,
                                                    bool full);

firc_err_t firc_app_rebuild_netfilter_kind(firc_app_t *app, firc_cancel_t *cancel, bool full) {
    firc_err_t err = firc_app_rebuild_netfilter_locked(app, cancel, full);
    /* a cancelled/raced pass leaves no unwritten window; anything else does, so a capture's rules may be missing */
    if (err != FIRC_OK && err != FIRC_ERR_CANCELED && err != FIRC_ERR_AGAIN && app->tap_open) {
        atomic_fetch_add_explicit(&app->tap_failed_passes, 1u, memory_order_relaxed);
    }
    return err;
}

static bool tables_moved(firc_app_t *app) {
    return firc_ipt_tables_moved(app->ipt4) || firc_ipt_tables_moved(app->ipt6);
}

static firc_err_t firc_app_rebuild_netfilter_locked(firc_app_t *app, firc_cancel_t *cancel,
                                                    bool full) {
    set_job_t *jobs = NULL;
    size_t n_jobs = 0;
    if (app->nf_mu_ready) { pthread_mutex_lock(&app->nf_mu); }
    bool was_due = false;
    firc_err_t err = sets_collect(app, &jobs, &n_jobs, &was_due);
    if (app->nf_mu_ready) { pthread_mutex_unlock(&app->nf_mu); }
    bool sets_whole = sets_write(app, jobs, n_jobs, cancel);
    if (app->nf_mu_ready) { pthread_mutex_lock(&app->nf_mu); }
    sets_record(app, jobs, n_jobs, was_due);
    sets_mark_stale(app);
    set_jobs_free(jobs, n_jobs);
    if (err == FIRC_OK && (!sets_whole || firc_cancel_raised(cancel))) { err = FIRC_ERR_CANCELED; }
    uint64_t ticket = app->nf_change;
    bool repair = full || tables_moved(app);
    if (repair) { app->redir[0].acl_known = app->redir[1].acl_known = false; }

    if (app->ipt4) { firc_ipt_set_cancel(app->ipt4, cancel); }
    if (app->ipt6) { firc_ipt_set_cancel(app->ipt6, cancel); }

    char report4[512], report6[512];
    firc_ipt_take_report(app->ipt4, report4, sizeof(report4));
    firc_ipt_take_report(app->ipt6, report6, sizeof(report6));
    struct timespec pass_t0, pass_t1;
    clock_gettime(CLOCK_MONOTONIC, &pass_t0);
    uint64_t gen = pass_snapshot_begin(app);
    bool set_gone = false;
    if (err == FIRC_OK) {
        err = rebuild_leaving_out(app, cancel, full, &set_gone);
        for (size_t f = 0; f < 2 && err != FIRC_ERR_CANCELED && err != FIRC_ERR_AGAIN; f++) {
            atomic_store(&app->local_saved[f], err == FIRC_OK && app->local_staged[f]);
        }
    }
    if (err == FIRC_OK) { sets_sweep(app); }
    if (set_gone) { sets_forget_gone(app); }
    bool sets_failed = sets_failing(app);
    uint64_t marks = firc_ipt_mark_writes(app->ipt4) + firc_ipt_mark_writes(app->ipt6) + app->set_writes;
    pass_snapshot_end(app);
    bool healed = firc_ipt_take_healed(app->ipt4);
    healed = firc_ipt_take_healed(app->ipt6) || healed;
    if (healed) { firc_nfcommit_owe_full(app->committer); }
    clock_gettime(CLOCK_MONOTONIC, &pass_t1);
    firc_ipt_take_report(app->ipt4, report4, sizeof(report4));
    firc_ipt_take_report(app->ipt6, report6, sizeof(report6));
    FIRC_DEBUG("netfilter pass (%s): %lld ms (%s); ipv4: %s; ipv6: %s", full ? "full" : repair ? "repair" : "incremental",
               (long long)((pass_t1.tv_sec - pass_t0.tv_sec) * 1000 + (pass_t1.tv_nsec - pass_t0.tv_nsec) / 1000000),
               firc_err_str(err), app->ipt4 ? report4 : "off", app->ipt6 ? report6 : "off");

    if (err != FIRC_OK) {
        firc_ipt_discard(app->ipt4);
        firc_ipt_discard(app->ipt6);
    }
    firc_ktcp_image_t image = app->pass_image;
    memset(&app->pass_image, 0, sizeof(app->pass_image));
    redir_seen_t redir = app->pass_redir;
    if (err != FIRC_OK) { firc_ktcp_image_free(&image); }

    if (app->ipt4) { firc_ipt_set_cancel(app->ipt4, NULL); }
    if (app->ipt6) { firc_ipt_set_cancel(app->ipt6, NULL); }

    if (app->nf_mu_ready) { pthread_mutex_unlock(&app->nf_mu); }
    if (err == FIRC_OK) { report_committed(app, gen, repair, ticket, marks, &image, &redir, sets_failed); }
    return err;
}

static firc_err_t rebuild_netfilter_cb(void *ud, firc_cancel_t *cancel, bool full) {
    return firc_app_rebuild_netfilter_kind(ud, cancel, full);
}

static bool tables_moved_cb(void *ud) {
    firc_app_t *app = ud;
    pthread_mutex_lock(&app->nf_mu);
    bool moved = tables_moved(app);
    pthread_mutex_unlock(&app->nf_mu);
    return moved;
}

/* only after a full pass: an incremental one leaves the kernel with our rules, so sweeping it would drop live flows */
/* ponytail: a whole-table dump on the DNS loop thread, cost unmeasured */
static void sweep_fail_open_flows(firc_app_t *app) {
    if (app == NULL || app->ct == NULL || app->pool == NULL) { return; }
    firc_ip_t b4, b6;
    uint8_t l4 = 0, l6 = 0;
    bool has4 = firc_fakeip_pool_prefix(app->pool, FIRC_FAM_V4, &b4, &l4);
    bool has6 = firc_fakeip_pool_prefix(app->pool, FIRC_FAM_V6, &b6, &l6);
    size_t dropped = 0;
    firc_err_t err = firc_ct_flush_pool_replies(app->ct, has4 ? b4.b : NULL, has4 ? l4 : 0,
                                                has6 ? b6.b : NULL, has6 ? l6 : 0, &dropped);
    if (dropped > 0) { /* the count regardless: a sweep that failed halfway has still deleted what it deleted */
        FIRC_INFO("cleared %zu flow(s) answered with a fake address while the pool was "
                  "unprotected",
                  dropped);
    }
    if (err != FIRC_OK) { /* a flow the sweep missed recovers on the client's next connection anyway, and the next full pass sweeps again */
        FIRC_WARN("could not clear the flows of the fail-open window: %s -- any left are swept "
                  "at the next full rebuild",
                  firc_err_str(err));
    }
}

static const firc_group_snapshot_t *snapshot_group(const firc_ruleset_snapshot_t *snap, firc_id_t id);

static size_t misrouted_groups(const firc_app_t *app, firc_misrouted_group_t *out) {
    const firc_ruleset_snapshot_t *snap = app->pipeline != NULL ? firc_dns_pipeline_snapshot(app->pipeline) : NULL;
    size_t n = 0;
    bool any = false;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        const firc_ipset_to_link_t *link = firc_ruleset_link(rs);
        if (link == NULL || !staged_in_pass(rs, NULL)) { continue; }
        const firc_group_snapshot_t *gs = snap != NULL ? snapshot_group(snap, firc_ruleset_group(rs)->id) : NULL;
        firc_misrouted_group_t *g = &out[n];
        *g = (firc_misrouted_group_t){.iface = firc_ruleset_active_iface(rs),
                                      .mark = firc_ruleset_mark_field(rs),
                                      .devices = gs != NULL ? gs->devices : NULL,
                                      .rendered = firc_ruleset_devices(rs),
                                      .unsure = firc_ruleset_sets_stale(rs) ||
                                                (gs == NULL && firc_ruleset_has_devices(rs)),
                                      .by_dscp = group_dscp(app, rs) != 0};
        firc_ipset_to_link_subnets(link, &g->v4, &g->n4, &g->v6, &g->n6);
        any = any || g->n4 + g->n6 > 0;
        n += g->n4 + g->n6 > 0 || g->by_dscp;
    }
    return any ? n : 0;
}

static void on_misrouted_retry(firc_loop_t *loop, void *ud);

void firc_app_set_misrouted_wait_for_test(firc_app_t *app, uint32_t ms) { app->misrouted_wait_ms = ms; }

static bool misrouted_look_in(firc_app_t *app, uint32_t ms) {
    if (app->loop == NULL) { return false; }
    if (app->misrouted_timer != 0) { (void)firc_loop_del_timer(app->loop, app->misrouted_timer); }
    app->misrouted_timer = 0;
    return firc_loop_add_timer(app->loop, ms, 0, on_misrouted_retry, app, &app->misrouted_timer) == FIRC_OK;
}

static bool misrouted_retry(firc_app_t *app, bool progress) {
    if (app->misrouted_retried && !progress) { return false; }
    app->misrouted_retried = !progress;
    return misrouted_look_in(app, FIRC_APP_RETRY_MIN_MS);
}

static void sweep_misrouted_flows(firc_app_t *app, uint64_t marks) {
    if (app->ct == NULL || marks == app->marks_swept || app->n_rulesets == 0) { return; }
    if (marks != app->marks_owed) { app->misrouted_retried = app->misrouted_asked = false; }
    app->marks_owed = marks;
    firc_misrouted_t m = {.wans = &app->wans, .nets = &app->nets, .pool = app->pool, .policy = app->tap_policy,
                          .device = app->tap_device, .ud = app->tap_resolver_ud};
    firc_misrouted_group_t *groups = calloc(app->n_rulesets, sizeof(*groups));
    firc_ifaddr_t *addrs = NULL;
    size_t dropped = 0, unsure = 0;
    firc_err_t err = groups == NULL ? FIRC_ERR_NOMEM : FIRC_OK;
    if (err == FIRC_OK) {
        m.groups = groups;
        m.n_groups = misrouted_groups(app, groups);
        if (m.n_groups > 0) { err = firc_ifaddr_list(&addrs, &m.n_addrs); }
        m.addrs = addrs;
        if (err == FIRC_OK) { err = firc_misrouted_sweep(app->ct, &m, &dropped, &unsure); }
    }
    free(groups);
    free(addrs);
    if (dropped > 0) { FIRC_INFO("ended %zu connection(s) that had gone past a subnet rule", dropped); }
    if (err == FIRC_OK) {
        app->marks_swept = marks;
        if (unsure > 0 && !app->misrouted_asked) { app->misrouted_asked = misrouted_look_in(app, app->misrouted_wait_ms); }
    } else if (!misrouted_retry(app, dropped > 0)) {
        FIRC_WARN("the check for connections that went past a subnet rule did not finish: %s; the next pass repeats it",
                  firc_err_str(err));
    }
}

static void on_misrouted_retry(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    app->misrouted_timer = 0;
    app->marks_swept = 0;
    sweep_misrouted_flows(app, app->marks_owed);
}

typedef struct committed_report {
    firc_app_t *app;
    uint64_t gen;
    bool full;
    uint64_t ticket;
    uint64_t marks;
    firc_ktcp_image_t image;
    bool image_same;
    redir_seen_t redir;
    bool sets_failed;
} committed_report_t;

static void push_image(firc_app_t *app, firc_ktcp_image_t *image) {
    if (app->ktcp_sink.pushed != NULL) { app->ktcp_sink.pushed(&app->last_image, image, app->ktcp_sink.ud); }
    firc_ktcp_image_free(&app->last_image);
    app->last_image = *image;
    memset(image, 0, sizeof(*image));
}

static void close_ipv6(firc_app_t *app) {
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        int dev = group_tunnel(app, rs);
        if (dev < 0 || !app->ktcp_v6[dev] || !firc_ruleset_routed(rs)) { continue; }
        firc_nf_prefixes_t all;
        close_capture(app, rs, &all);
        size_t v4 = 0;
        while (v4 < all.n && all.v[v4].family == 4) { v4++; }
        const firc_nf_prefixes_t v6 = {all.v + v4, all.n - v4};
        owe(app, dev, send_close(app, dev, firc_ruleset_mark_field(rs), &v6), app->child_gen[dev]);
        firc_nf_prefixes_clear(&all);
    }
}

static void take_redir(firc_app_t *app, const redir_seen_t *now) {
    bool moved = app->last_redir.off != now->off, v6_gone = app->last_redir.v6 && !now->v6;
    app->last_redir = *now;
    if (v6_gone) { close_ipv6(app); }
    if (moved) { firc_app_republish_resolve_routes(app); }
}

static void drop_report(void *ud) {
    committed_report_t *r = ud;
    if (r == NULL) { return; }
    firc_ktcp_image_free(&r->image);
    free(r);
}

static void on_committed_posted(firc_loop_t *loop, void *ud) {
    (void)loop;
    committed_report_t *r = ud;
    r->app->owed_full_sweep = false;
    if (!r->image_same) { push_image(r->app, &r->image); }
    take_redir(r->app, &r->redir);
    firc_app_pass_committed(r->app, r->gen);
    if (r->full) { sweep_fail_open_flows(r->app); }
    pay_flushes(r->app, r->ticket);
    waits_due(r->app);
    sweep_misrouted_flows(r->app, r->marks);
    firc_app_retry_groups(r->app, NULL);
    set_retry_arm(r->app, r->sets_failed);
    drop_report(r);
}

static void image_landed(firc_app_t *app, bool landed) {
    from_set(&app->image_from, 0, NULL, 0);
    if (!landed) { return; }
    app->image_from = app->image_next;
    app->image_next = (staged_from_t){0};
}

static void report_committed(firc_app_t *app, uint64_t gen, bool full, uint64_t ticket, uint64_t marks,
                             firc_ktcp_image_t *image, const redir_seen_t *redir, bool sets_failed) {
    if (app->loop == NULL) {
        if (app->nf_mu_ready) { pthread_mutex_lock(&app->nf_mu); }
        if (!app->pass_image_same) { push_image(app, image); }
        image_landed(app, true);
        take_redir(app, redir);
        firc_app_pass_committed(app, gen);
        if (full) { sweep_fail_open_flows(app); }
        pay_flushes(app, ticket);
        waits_due(app);
        sweep_misrouted_flows(app, marks);
        if (app->nf_mu_ready) { pthread_mutex_unlock(&app->nf_mu); }
        return;
    }
    committed_report_t *r = malloc(sizeof(*r));
    if (r != NULL) {
        r->app = app;
        r->gen = gen;
        r->full = full;
        r->ticket = ticket;
        r->marks = marks;
        r->image = *image;
        r->image_same = app->pass_image_same;
        memset(image, 0, sizeof(*image));
        r->redir = *redir;
        r->sets_failed = sets_failed;
    }
    bool posted = r != NULL && firc_loop_post_with_drop(app->loop, on_committed_posted, r, drop_report) == FIRC_OK;
    image_landed(app, posted);
    if (!posted) {
        firc_ktcp_image_free(image);
        drop_report(r);
        if (full) {
            if (app->owed_full_sweep) {
                FIRC_WARN("could not report a completed rebuild again; the flows of its fail-open "
                          "window are left unswept rather than asking for a third pass that would "
                          "open another");
            } else {
                app->owed_full_sweep = true;
                FIRC_WARN("could not report a completed rebuild; asking for another so the flows "
                          "of its fail-open window are swept");
                firc_nfcommit_request(app->committer);
            }
        } else {
            firc_nfcommit_request_more(app->committer);
        }
    }
}

static bool answer_ready(const firc_dns_msg_t *msg, void *ud) {
    return firc_app_answer_ready(ud, msg);
}

bool firc_app_answer_ready(firc_app_t *app, const firc_dns_msg_t *msg) {
    for (size_t i = 0; i < msg->n_answers; i++) {
        const firc_dns_rr_t *rr = &msg->answers[i];
        size_t len = rr->rtype == FIRC_DNS_TYPE_A ? 4 : rr->rtype == FIRC_DNS_TYPE_AAAA ? 16 : 0;
        if (len == 0 || rr->rdata_len != len) { continue; }
        firc_ip_t fake = {{0}, (uint8_t)len};
        memcpy(fake.b, rr->rdata, len);
        if (firc_fakeip_needs_commit(app->pool, &fake)) { return false; }
    }
    return true;
}

void firc_app_pass_committed(firc_app_t *app, uint64_t gen) {
    if (app == NULL) { return; }
    firc_fakeip_mark_committed(app->pool, gen);
    if (app->proxy) { firc_dnsproxy_release(app->proxy, answer_ready, app); }
}

static size_t g_clash_visits;

size_t firc_app_clash_visits_for_test(void) { return g_clash_visits; }

static bool clash_live(const firc_app_t *app, const pin_clash_t *c) {
    const firc_pin_row_t *row = firc_pin_table_find(&app->pins[c->dev], c->name);
    return row != NULL && strcmp(c->quic ? row->quic : row->tcp, "!") == 0;
}

static void clash_free(pin_clash_t *c) {
    free(c->name);
    free(c->sides);
}

static void clash_list_free(clash_list_t *l) {
    for (size_t i = 0; i < l->n; i++) { clash_free(&l->v[i]); }
    free(l->v);
    *l = (clash_list_t){0};
}

static void clash_index_dirty(firc_app_t *app) {
    if (app->clash_idx != NULL) { app->clash_idx->stale = true; }
}

static void clashes_prune(firc_app_t *app) {
    size_t w = 0;
    for (size_t i = 0; i < app->clashes.n; i++) {
        g_clash_visits++;
        if (!clash_live(app, &app->clashes.v[i])) {
            if (!app->clashes.v[i].resolved) { app->clashes.unresolved--; }
            clash_free(&app->clashes.v[i]);
            clash_index_dirty(app);
            continue;
        }
        app->clashes.v[w++] = app->clashes.v[i];
    }
    app->clashes.n = w;
}

static int clash_cmp(const pin_clash_t *c, uint8_t dev, const char *name, bool quic) {
    if (c->dev != dev) { return c->dev < dev ? -1 : 1; }
    int k = strcmp(c->name, name);
    if (k != 0) { return k; }
    return c->quic == quic ? 0 : c->quic ? 1 : -1;
}

static size_t clash_at(const clash_list_t *l, uint8_t dev, const char *name, bool quic) {
    size_t lo = 0, hi = l->n;
    while (lo < hi) {
        g_clash_visits++;
        size_t mid = lo + (hi - lo) / 2;
        if (clash_cmp(&l->v[mid], dev, name, quic) < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

static bool clash_sides_same(const pin_clash_t *c, const firc_pin_side_t *sides, size_t n) {
    if (c->n != n) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (!firc_id_equal(c->sides[i].group, sides[i].gs->id) || strcmp(c->sides[i].id, sides[i].id) != 0) {
            return false;
        }
    }
    return true;
}

static bool clash_room(clash_list_t *l) {
    if (l->n < l->cap) { return true; }
    size_t cap = l->cap != 0 ? l->cap * 2 : 16;
    pin_clash_t *v = realloc(l->v, cap * sizeof(*v));
    if (v == NULL) { return false; }
    l->v = v;
    l->cap = cap;
    return true;
}

static void clash_note(firc_app_t *app, uint8_t dev, const char *name, const firc_pin_side_t *sides, size_t n,
                       bool quic) {
    clash_list_t *into = app->clash_into != NULL ? app->clash_into : &app->clashes;
    size_t at = clash_at(into, dev, name, quic);
    bool had = at < into->n && clash_cmp(&into->v[at], dev, name, quic) == 0;
    if (had && clash_sides_same(&into->v[at], sides, n)) { return; }
    pin_clash_t c = {strdup(name), calloc(n, sizeof(clash_side_t)), n, dev, quic, false};
    if (c.name == NULL || c.sides == NULL || (!had && !clash_room(into))) {
        clash_free(&c);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        clash_side_t *side = &c.sides[i];
        side->group = sides[i].gs->id;
        snprintf(side->id, sizeof side->id, "%s", sides[i].id);
    }
    if (had) {
        if (into->v[at].resolved) { into->unresolved++; }
        clash_free(&into->v[at]);
    } else {
        memmove(&into->v[at + 1], &into->v[at], (into->n - at) * sizeof(*into->v));
        into->n++;
        into->unresolved++;
    }
    into->v[at] = c;
    if (into == &app->clashes) { clash_index_dirty(app); }
}

static int key_cmp(const clash_key_t *x, const clash_key_t *y) {
    int c = memcmp(x->group.b, y->group.b, sizeof x->group.b);
    if (c == 0) { c = memcmp(x->rule.b, y->rule.b, sizeof x->rule.b); }
    if (c == 0) { c = x->clash < y->clash ? -1 : x->clash > y->clash; }
    return c;
}

static int key_qcmp(const void *a, const void *b) { return key_cmp(a, b); }

static bool clash_keys_build(const firc_app_t *app) {
    clash_index_t *idx = app->clash_idx;
    if (idx == NULL) { return false; }
    if (!idx->stale) { return true; }
    size_t n = 0;
    for (size_t i = 0; i < app->clashes.n; i++) {
        for (size_t k = 0; k < app->clashes.v[i].n; k++) { n += app->clashes.v[i].sides[k].has_rule ? 1 : 0; }
    }
    clash_key_t *keys = n > 0 ? malloc(n * sizeof(*keys)) : NULL;
    if (n > 0 && keys == NULL) { return false; }
    size_t w = 0;
    for (size_t i = 0; i < app->clashes.n; i++) {
        const pin_clash_t *c = &app->clashes.v[i];
        for (size_t k = 0; k < c->n; k++) {
            if (c->sides[k].has_rule) { keys[w++] = (clash_key_t){c->sides[k].group, c->sides[k].rule, i, k}; }
        }
    }
    if (n > 1) { qsort(keys, n, sizeof(*keys), key_qcmp); }
    free(idx->keys);
    idx->keys = keys;
    idx->n = n;
    idx->stale = false;
    return true;
}

static const char *group_name_of(const firc_app_t *app, firc_id_t id) {
    const firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    const char *name = rs != NULL ? firc_ruleset_group(rs)->name : NULL;
    return name != NULL ? name : "";
}

static size_t clash_side_of(const pin_clash_t *c, const firc_group_t *g, const firc_rule_t *r) {
    for (size_t k = 0; k < c->n; k++) {
        const clash_side_t *s = &c->sides[k];
        if (s->has_rule && firc_id_equal(s->group, g->id) && firc_id_equal(s->rule, r->id)) { return k; }
    }
    return c->n;
}

static const char *clash_say(const firc_app_t *app, const pin_clash_t *c, size_t k, char *buf, size_t len) {
    if (k == c->n || !clash_live(app, c)) { return NULL; }
    size_t o = 0;
    while (o < c->n && strcmp(c->sides[o].id, c->sides[k].id) == 0) { o++; }
    if (o == c->n) { return NULL; }
    size_t lo = k < o ? k : o, hi = k < o ? o : k;
    snprintf(buf, len, "name %s is pinned differently by groups %s and %s on %s", c->name,
             group_name_of(app, c->sides[lo].group), group_name_of(app, c->sides[hi].group), app->tun_names[c->dev]);
    return buf;
}

static size_t key_at(const clash_index_t *idx, const clash_key_t *want) {
    size_t lo = 0, hi = idx->n;
    while (lo < hi) {
        g_clash_visits++;
        size_t mid = lo + (hi - lo) / 2;
        if (key_cmp(&idx->keys[mid], want) < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

const char *firc_app_pin_clash(const firc_app_t *app, const firc_group_t *g, const firc_rule_t *r, char *buf,
                               size_t len) {
    if (app == NULL || g == NULL || r == NULL) { return NULL; }
    if (!clash_keys_build(app)) {
        for (size_t i = 0; i < app->clashes.n; i++) {
            const pin_clash_t *c = &app->clashes.v[i];
            const char *said = clash_say(app, c, clash_side_of(c, g, r), buf, len);
            if (said != NULL) { return said; }
        }
        return NULL;
    }
    const clash_index_t *idx = app->clash_idx;
    const clash_key_t want = {g->id, r->id, 0, 0};
    for (size_t i = key_at(idx, &want); i < idx->n; i++) {
        const clash_key_t *k = &idx->keys[i];
        if (!firc_id_equal(k->group, g->id) || !firc_id_equal(k->rule, r->id)) { break; }
        g_clash_visits++;
        const char *said = clash_say(app, &app->clashes.v[k->clash], k->side, buf, len);
        if (said != NULL) { return said; }
    }
    return NULL;
}

static void pin_conflict(void *ud, uint8_t dev, const char *name, const firc_pin_side_t *sides, size_t n, bool quic) {
    firc_app_t *app = ud;
    clash_note(app, dev, name, sides, n, quic);
    const firc_pin_row_t *was = firc_pin_table_find(&app->pins[dev], name);
    if (was != NULL && strcmp(quic ? was->quic : was->tcp, "!") == 0) { return; }
    size_t o = 1;
    while (o + 1 < n && strcmp(sides[o].id, sides[0].id) == 0) { o++; }
    firc_lograte_say(&app->said_clash, 60000, FIRC_LOG_WARN, NULL,
                     "name %s is pinned differently by groups %s and %s on %s; its %s fails closed", name,
                     sides[0].gs->name, sides[o].gs->name, app->tun_names[dev], quic ? "quic" : "tcp");
}

static const firc_group_snapshot_t *snapshot_group(const firc_ruleset_snapshot_t *snap, firc_id_t id) {
    for (size_t i = 0; i < snap->n_groups; i++) {
        if (snap->groups[i] != NULL && firc_id_equal(snap->groups[i]->id, id)) { return snap->groups[i]; }
    }
    return NULL;
}

typedef struct {
    firc_id_t group;
    firc_rule_finder_t f;
} side_finder_t;

typedef struct {
    side_finder_t *v;
    size_t n, cap;
} side_finders_t;

static firc_rule_finder_t *finder_for(const firc_app_t *app, const firc_ruleset_snapshot_t *snap, side_finders_t *fs,
                                      firc_id_t id) {
    for (size_t i = 0; i < fs->n; i++) {
        if (firc_id_equal(fs->v[i].group, id)) { return &fs->v[i].f; }
    }
    const firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    const firc_group_snapshot_t *gs = snap != NULL ? snapshot_group(snap, id) : NULL;
    if ((rs == NULL && gs == NULL) || fs->n == fs->cap) { return NULL; }
    side_finder_t *e = &fs->v[fs->n++];
    e->group = id;
    firc_rule_finder_init(&e->f, rs != NULL ? firc_ruleset_group(rs) : NULL, gs);
    return &e->f;
}

static void *(*g_finders_calloc)(size_t n, size_t size) = calloc;

void firc_app_set_finders_calloc_for_test(void *(*fn)(size_t n, size_t size)) {
    g_finders_calloc = fn != NULL ? fn : calloc;
}

static void clash_resolve_one(firc_app_t *app, const firc_ruleset_snapshot_t *snap, side_finders_t *fs,
                              pin_clash_t *c) {
    for (size_t k = 0; k < c->n; k++) {
        firc_rule_finder_t *f = finder_for(app, snap, fs, c->sides[k].group);
        const firc_id_t *rule = f != NULL ? firc_rule_finder_first(f, c->name) : NULL;
        c->sides[k].has_rule = rule != NULL;
        if (rule != NULL) { c->sides[k].rule = *rule; }
    }
    if (!c->resolved) { app->clashes.unresolved--; }
    c->resolved = true;
    clash_index_dirty(app);
}

static bool finders_get(const firc_app_t *app, side_finders_t *fs) {
    if (fs->v != NULL) { return true; }
    fs->v = g_finders_calloc(app->n_rulesets, sizeof(side_finder_t));
    fs->n = 0;
    fs->cap = app->n_rulesets;
    return fs->v != NULL;
}

static void finders_put(side_finders_t *fs) {
    for (size_t i = 0; i < fs->n; i++) { firc_rule_finder_free(&fs->v[i].f); }
    free(fs->v);
}

static void clashes_resolve(firc_app_t *app, bool all) {
    if (app->clashes.n == 0 || (!all && app->clashes.unresolved == 0)) { return; }
    side_finders_t fs = {0};
    if (!finders_get(app, &fs)) { return; }
    const firc_ruleset_snapshot_t *snap = firc_app_dns_snapshot(app);
    for (size_t i = 0; i < app->clashes.n; i++) {
        g_clash_visits++;
        pin_clash_t *c = &app->clashes.v[i];
        if (all || !c->resolved) { clash_resolve_one(app, snap, &fs, c); }
    }
    finders_put(&fs);
}

static void clashes_settle(firc_app_t *app, bool prune, bool all) {
    if (prune) { clashes_prune(app); }
    clashes_resolve(app, all);
}

static void clash_drop_at(firc_app_t *app, size_t at) {
    clash_list_t *l = &app->clashes;
    if (!l->v[at].resolved) { l->unresolved--; }
    clash_free(&l->v[at]);
    memmove(&l->v[at], &l->v[at + 1], (l->n - at - 1) * sizeof(*l->v));
    l->n--;
    clash_index_dirty(app);
}

static void clashes_settle_names(firc_app_t *app, uint8_t dev, const char *const *names, size_t n, bool prune) {
    if (!prune && app->clashes.unresolved == 0) { return; }
    side_finders_t fs = {0};
    bool no_finders = false;
    const firc_ruleset_snapshot_t *snap = firc_app_dns_snapshot(app);
    for (size_t i = 0; i < n && app->clashes.n > 0; i++) {
        for (int q = 0; q < 2; q++) {
            size_t at = clash_at(&app->clashes, dev, names[i], q == 1);
            if (at == app->clashes.n || clash_cmp(&app->clashes.v[at], dev, names[i], q == 1) != 0) { continue; }
            pin_clash_t *c = &app->clashes.v[at];
            if (prune && !clash_live(app, c)) {
                clash_drop_at(app, at);
                continue;
            }
            if (c->resolved || no_finders) { continue; }
            no_finders = !finders_get(app, &fs);
            if (!no_finders) { clash_resolve_one(app, snap, &fs, c); }
        }
    }
    finders_put(&fs);
    if (!no_finders) { clashes_resolve(app, false); }
}

typedef struct {
    firc_pin_group_t *v;
    char (*ids)[FIRC_ID_STR_LEN];
    size_t n;
    bool pinned;
} pin_groups_t;

static firc_err_t pin_groups(firc_app_t *app, pin_groups_t *out) {
    *out = (pin_groups_t){0};
    const firc_ruleset_snapshot_t *snap = firc_app_dns_snapshot(app);
    if (!firc_ruleset_snapshot_pinned(snap) || app->n_rulesets == 0) { return FIRC_OK; }
    if (app->n_rulesets > app->pin_groups_cap) {
        firc_pin_group_t *v = realloc(app->pin_groups_v, app->n_rulesets * sizeof(*v));
        if (v == NULL) { return FIRC_ERR_NOMEM; }
        app->pin_groups_v = v;
        char (*ids)[FIRC_ID_STR_LEN] = realloc(app->pin_groups_ids, app->n_rulesets * sizeof(*ids));
        if (ids == NULL) { return FIRC_ERR_NOMEM; }
        app->pin_groups_ids = ids;
        app->pin_groups_cap = app->n_rulesets;
    }
    out->v = app->pin_groups_v;
    out->ids = app->pin_groups_ids;
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        int dev = group_tunnel(app, rs);
        if (!firc_ruleset_in_view(rs) || dev < 0 || !app->desync[dev]) { continue; }
        const firc_group_snapshot_t *gs = snapshot_group(snap, firc_ruleset_group(rs)->id);
        if (gs == NULL) { continue; }
        firc_id_format(gs->id, out->ids[out->n]);
        out->v[out->n] = (firc_pin_group_t){gs, out->ids[out->n], (uint8_t)dev};
        out->pinned = out->pinned || gs->n_pins > 0;
        out->n++;
    }
    return FIRC_OK;
}

static void pins_push(firc_app_t *app, firc_pin_table_t *next, bool pushed[FIRC_KTCP_DEVICES]) {
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) {
        if (app->pins[d].n == 0 && next[d].n == 0) {
            firc_pin_table_free(&next[d]);
            continue;
        }
        firc_ktcp_cmds_t c = {0};
        if (firc_pins_diff(&app->pins[d], &next[d], &c) != FIRC_OK) {
            app->pins_current = false;
            firc_lograte_say(&app->said_pins, 60000, FIRC_LOG_WARN, NULL,
                             "no memory for the pinned names of %s; it keeps its last table", app->tun_names[d]);
            firc_ktcp_cmds_free(&c);
            firc_pin_table_free(&next[d]);
            continue;
        }
        firc_pin_table_free(&app->pins[d]);
        app->pins[d] = next[d];
        pushed[d] = true;
        if (c.n_cmds > 0 && app->ktcp_sink.pins != NULL) { app->ktcp_sink.pins((uint8_t)d, &c, app->ktcp_sink.ud); }
        firc_ktcp_cmds_free(&c);
    }
}

static void pins_say_rebuilt(const firc_app_t *app, const bool pushed[FIRC_KTCP_DEVICES]) {
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) {
        if (!pushed[d]) { continue; }
        size_t clashes = 0;
        for (size_t i = 0; i < app->clashes.n; i++) { clashes += app->clashes.v[i].dev == d ? 1 : 0; }
        FIRC_DEBUG("%s pins rebuilt, rows: %zu, clashes: %zu", app->tun_names[d], app->pins[d].n, clashes);
    }
}

static bool pins_paused(firc_app_t *app) {
    if (app->pipeline == NULL || firc_dns_pipeline_snapshot(app->pipeline) != NULL) { return false; }
    app->pins_redo = true;
    return true;
}

static void pins_rebuild(firc_app_t *app) {
    if (pins_paused(app)) { return; }
    pin_groups_t g;
    firc_err_t err = pin_groups(app, &g);
    firc_pin_table_t *next = err == FIRC_OK ? calloc(FIRC_KTCP_DEVICES, sizeof(*next)) : NULL;
    if (err == FIRC_OK && next == NULL) { err = FIRC_ERR_NOMEM; }
    clash_list_t fresh = {0};
    app->clash_into = &fresh;
    if (err == FIRC_OK && g.pinned) {
        size_t walked = 0;
        err = firc_pins_build(app->pool, g.v, g.n, next, pin_conflict, app, &walked);
        app->pin_walked += walked;
    }
    app->clash_into = NULL;
    if (err != FIRC_OK) {
        clash_list_free(&fresh);
        app->pins_current = false;
        firc_lograte_say(&app->said_pins, 60000, FIRC_LOG_WARN, NULL,
                         "no memory for the pinned names; every desync tunnel keeps its last table");
    } else {
        bool pushed[FIRC_KTCP_DEVICES] = {false};
        pins_push(app, next, pushed);
        clash_list_free(&app->clashes);
        app->clashes = fresh;
        clash_index_dirty(app);
        clashes_settle(app, true, false);
        pins_say_rebuilt(app, pushed);
    }
    free(next);
}

const firc_pin_table_t *firc_app_pin_table(const firc_app_t *app, uint8_t dev) {
    return app != NULL && dev < FIRC_KTCP_DEVICES ? &app->pins[dev] : NULL;
}

size_t firc_app_pin_walked_for_test(const firc_app_t *app) { return app->pin_walked; }

static firc_err_t pins_patch_dev(firc_app_t *app, const pin_groups_t *g, uint8_t dev, const char *const *names,
                                 size_t n) {
    firc_ktcp_cmds_t c = {0};
    firc_err_t err = firc_pins_patch(app->pool, g->v, g->n, dev, names, n, &app->pins[dev], pin_conflict, app, &c);
    clashes_settle_names(app, dev, names, n, err != FIRC_OK || c.n_cmds > 0);
    if (err == FIRC_OK && c.n_cmds > 0) {
        size_t lines = 0;
        for (size_t i = 0; i < c.n_cmds; i++) { lines += c.counts[i]; }
        FIRC_DEBUG("%s pins patched, lines: %zu", app->tun_names[dev], lines);
        if (app->ktcp_sink.pins != NULL) { app->ktcp_sink.pins(dev, &c, app->ktcp_sink.ud); }
    }
    firc_ktcp_cmds_free(&c);
    return err;
}

static void pins_patch_failed(firc_app_t *app) {
    app->pins_current = false;
    firc_lograte_say(&app->said_pins, 60000, FIRC_LOG_WARN, NULL,
                     "no memory for the pinned names; they wait for the next pool change");
}

void firc_app_pin_issued(firc_app_t *app, firc_id_t group_id, const char *qname) {
    if (app == NULL || qname == NULL || pins_paused(app)) { return; }
    pin_groups_t g;
    firc_err_t err = pin_groups(app, &g);
    size_t i = 0;
    while (err == FIRC_OK && i < g.n && !firc_id_equal(g.v[i].gs->id, group_id)) { i++; }
    if (err == FIRC_OK && g.pinned && i < g.n) {
        const char *one[] = {qname};
        err = pins_patch_dev(app, &g, g.v[i].dev, one, 1);
    }
    if (err != FIRC_OK) { pins_patch_failed(app); }
}

static void pin_gone(void *ud, const char *qname, const char *group_id) {
    (void)group_id;
    firc_app_t *app = ud;
    bool held = false;
    for (int d = 0; d < FIRC_KTCP_DEVICES && !held; d++) { held = firc_pin_table_find(&app->pins[d], qname) != NULL; }
    if (!held) { return; }
    if (app->n_pin_gone == app->cap_pin_gone) {
        size_t cap = app->cap_pin_gone != 0 ? app->cap_pin_gone * 2 : 16;
        char **grown = realloc(app->pin_gone, cap * sizeof(*grown));
        if (grown == NULL) {
            pins_patch_failed(app);
            return;
        }
        app->pin_gone = grown;
        app->cap_pin_gone = cap;
    }
    char *copy = strdup(qname);
    if (copy == NULL) {
        pins_patch_failed(app);
        return;
    }
    app->pin_gone[app->n_pin_gone++] = copy;
}

static void pins_gone_done(void *ud) {
    firc_app_t *app = ud;
    if (app->n_pin_gone == 0) { return; }
    pin_groups_t g;
    firc_err_t err = pins_paused(app) ? FIRC_OK : pin_groups(app, &g);
    for (int d = 0; err == FIRC_OK && !app->pins_redo && d < FIRC_KTCP_DEVICES; d++) {
        if (app->pins[d].n > 0) {
            err = pins_patch_dev(app, &g, (uint8_t)d, (const char *const *)app->pin_gone, app->n_pin_gone);
        }
    }
    for (size_t i = 0; i < app->n_pin_gone; i++) { free(app->pin_gone[i]); }
    app->n_pin_gone = 0;
    if (err != FIRC_OK) { pins_patch_failed(app); }
}

static void pin_issued(void *ud, firc_id_t group_id, const char *qname) { firc_app_pin_issued(ud, group_id, qname); }

void firc_app_pool_changed(firc_app_t *app) {
    if (app == NULL) { return; }
    app->grow_owed = false;
    if (!app->pins_current) {
        app->pins_current = true;
        pins_rebuild(app);
    }
    firc_err_t err = firc_app_refresh_pool_snapshot(app);
    if (err != FIRC_OK) {
        firc_lograte_say(&app->said_snapshot, 60000, FIRC_LOG_WARN, NULL, "failed to snapshot the address pool: %s",
                         firc_err_str(err));
    }
    if (app->committer) {
        firc_nfcommit_request_now(app->committer);
    } else {
        err = firc_app_rebuild_netfilter_kind(app, NULL, false);
        if (err != FIRC_OK) { FIRC_WARN("netfilter rebuild failed: %s", firc_err_str(err)); }
    }
}

static void on_grow_timer(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_t *app = ud;
    app->grow_timer = 0;
    if (app->grow_owed) { firc_app_pool_grew(app); }
}

void firc_app_pool_grew(firc_app_t *app) {
    if (app == NULL) { return; }
    if (app->grow_timer != 0) {
        app->grow_owed = true;
        return;
    }
    firc_app_pool_changed(app);
    if (app->loop == NULL) { return; }
    int id = 0;
    if (firc_loop_add_timer(app->loop, firc_nfcommit_round_ms(app->committer), 0, on_grow_timer, app, &id) == FIRC_OK) {
        app->grow_timer = id;
    }
}

firc_nfcommit_t *firc_app_committer_for_test(firc_app_t *app) {
    return app != NULL ? app->committer : NULL;
}

firc_err_t firc_app_start_netfilter_committer(firc_app_t *app) {
    if (app->committer) { return FIRC_ERR_STATE; }

    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) { return FIRC_ERR_SYS; }
    bool mu_ok = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) == 0 &&
                 pthread_mutex_init(&app->nf_mu, &attr) == 0;
    pthread_mutexattr_destroy(&attr);
    if (!mu_ok) { return FIRC_ERR_SYS; }

    app->committer = firc_nfcommit_new(rebuild_netfilter_cb, app);
    if (!app->committer) {
        pthread_mutex_destroy(&app->nf_mu);
        return FIRC_ERR_NOMEM;
    }

    firc_nfcommit_set_watch(app->committer, tables_moved_cb, FIRC_NFCOMMIT_WATCH_MS);

    app->nf_mu_ready = true; /* published before the thread starts, so the first webhook request already takes the lock */

    firc_err_t err = firc_nfcommit_start(app->committer);
    if (err != FIRC_OK) {
        app->nf_mu_ready = false;
        firc_nfcommit_free(app->committer);
        app->committer = NULL;
        pthread_mutex_destroy(&app->nf_mu);
        return err;
    }
    FIRC_DEBUG("netfilter table committer started");
    return FIRC_OK;
}

void firc_app_stop_netfilter_committer(firc_app_t *app) {
    if (!app || !app->committer) { return; }

    firc_nfcommit_free(app->committer); /* joins the thread, so no pass can still have the token attached to an engine by the time this returns */
    app->committer = NULL;

    app->nf_mu_ready = false;
    pthread_mutex_destroy(&app->nf_mu);
}

void firc_app_tables_rewritten(firc_app_t *app) { firc_nfcommit_look(app->committer); }

void firc_app_net_event(firc_app_t *app) { firc_nfcommit_alert(app->committer); }

firc_err_t firc_app_force_commit_iptables(firc_app_t *app) {
    if (app->committer) { /* nothing to wait for or report: the committer aborts whatever it is writing and rebuilds from scratch */
        firc_nfcommit_request(app->committer);
        return FIRC_OK;
    }
    return FIRC_ERR_STATE;
}

void firc_app_set_tunnels(firc_app_t *app, const uint16_t ports[FIRC_KTCP_DEVICES],
                          const char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP],
                          const bool desync[FIRC_KTCP_DEVICES], const bool v6[FIRC_KTCP_DEVICES]) {
    if (app == NULL || ports == NULL || names == NULL || desync == NULL || v6 == NULL) { return; }
    bool takes6[FIRC_KTCP_DEVICES];
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { takes6[d] = v6[d] && !desync[d]; }
    if (memcmp(app->ktcp_ports, ports, sizeof(app->ktcp_ports)) == 0 &&
        memcmp(app->ktcp_v6, takes6, sizeof(app->ktcp_v6)) == 0 &&
        memcmp(app->desync, desync, sizeof(app->desync)) == 0 &&
        memcmp(app->tun_names, names, sizeof(app->tun_names)) == 0) {
        return;
    }
    bool pins_moved = memcmp(app->desync, desync, sizeof(app->desync)) != 0 ||
                      memcmp(app->tun_names, names, sizeof(app->tun_names)) != 0;
    app_nf_enter(app);
    memcpy(app->ktcp_ports, ports, sizeof(app->ktcp_ports));
    memcpy(app->ktcp_v6, takes6, sizeof(app->ktcp_v6));
    memcpy(app->desync, desync, sizeof(app->desync));
    memcpy(app->tun_names, names, sizeof(app->tun_names));
    app_request_more_locked(app);
    firc_app_republish_resolve_routes(app);
    app_nf_leave(app);
    if (pins_moved) { pins_rebuild(app); }
}

void firc_app_set_local_wanted(firc_app_t *app, bool wanted) {
    if (app == NULL || app->local_wanted == wanted) { return; }
    app_nf_enter(app);
    app->local_wanted = wanted;
    app_request_more_locked(app);
    app_nf_leave(app);
}

void firc_app_local_saved(const firc_app_t *app, bool *v4, bool *v6) {
    *v4 = app != NULL && atomic_load(&app->local_saved[0]);
    *v6 = app != NULL && atomic_load(&app->local_saved[1]);
}

void firc_app_set_ktcp_sink(firc_app_t *app, const firc_app_ktcp_sink_t *sink) {
    if (app == NULL) { return; }
    if (sink != NULL) {
        app->ktcp_sink = *sink;
    } else {
        memset(&app->ktcp_sink, 0, sizeof(app->ktcp_sink));
    }
}

static void waits_enter(firc_app_t *app) {
    if (app->loop == NULL && app->nf_mu_ready) { pthread_mutex_lock(&app->nf_mu); }
}

static void waits_leave(firc_app_t *app) {
    if (app->loop == NULL && app->nf_mu_ready) { pthread_mutex_unlock(&app->nf_mu); }
}

void firc_app_ktcp_closed(firc_app_t *app, uint8_t dev) {
    if (app == NULL || dev >= FIRC_KTCP_DEVICES) { return; }
    waits_enter(app);
    if (app->owed[dev] > 0) {
        app->owed[dev]--;
        waits_leave(app);
        return;
    }
    for (size_t i = 0; i < app->n_waits; i++) {
        ct_wait_t *w = &app->waits[i];
        if (w->dev != dev || w->gen != app->child_gen[dev] || w->acks <= 0) { continue; }
        if (--app->waits[i].acks == 0) {
            wait_pay_at(app, i);
            waits_rearm(app);
        }
        break;
    }
    waits_leave(app);
}

void firc_app_ktcp_ready(firc_app_t *app, uint8_t dev) {
    if (app == NULL || dev >= FIRC_KTCP_DEVICES) { return; }
    waits_enter(app);
    app->owed[dev] = 0;
    app->child_gen[dev]++;
    waits_leave(app);
}

void firc_app_ktcp_due_for_test(firc_app_t *app) {
    waits_enter(app);
    waits_due(app);
    waits_leave(app);
}

const firc_ktcp_image_t *firc_app_ktcp_image(const firc_app_t *app) { return app != NULL ? &app->last_image : NULL; }

const firc_xt_acl_t *firc_app_ktcp_skipped(const firc_app_t *app, bool v6) {
    return app != NULL ? &app->last_redir.skip[v6] : NULL;
}

firc_ktcp_off_t firc_app_ktcp_off(const firc_app_t *app) { return app != NULL ? app->last_redir.off : FIRC_KTCP_OFF_NONE; }

void firc_app_set_ktcp_skipped_for_test(firc_app_t *app, const firc_xt_acl_t acl[2], firc_ktcp_off_t off) {
    take_redir(app, &(redir_seen_t){.skip = {acl[0], acl[1]}, .off = off});
}

bool firc_app_ktcp_real_of(firc_app_t *app, uint8_t dev, const firc_ip_t *fake, firc_ip_t *real) {
    if (app == NULL || dev >= FIRC_KTCP_DEVICES || app->ktcp_ports[dev] == 0 ||
        (fake->len == 16 && !app->ktcp_v6[dev])) {
        return false;
    }
    firc_ip_t r = {{0}, 0};
    const char *gid = NULL;
    firc_id_t id;
    if (!firc_fakeip_pair_of(app->pool, fake, &gid, &r) || firc_id_parse(gid, &id) != FIRC_OK) { return false; }
    const firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    if (rs == NULL || !firc_ruleset_routed(rs) || group_tunnel(app, rs) != dev) {
        return false;
    }
    *real = r;
    return true;
}

static void cf_done(void *ud, const char *gid, unsigned fam, uint64_t tag, const firc_cfprobe_t *r, size_t n) {
    firc_app_t *app = ud;
    firc_id_t id;
    if (app->pool == NULL || firc_id_parse(gid, &id) != FIRC_OK) { return; }
    app_nf_enter(app);
    cf_reconcile(app);
    const cf_group_t *e = cf_group_of(app, id);
    const firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    if (e == NULL || e->tag != tag || rs == NULL || !cf_eligible(app, rs)) {
        app_nf_leave(app);
        return;
    }
    (void)firc_cftable_apply(app->cf, gid, fam, r, n, (int64_t)(app->mono_ms() / 1000u));
    firc_fakeip_cf_cand_t t;
    bool has = firc_cftable_target(app->cf, gid, fam, &t);
    uint64_t before = firc_fakeip_gen(app->pool);
    firc_fakeip_set_cf_target(app->pool, gid, fam, has ? &t.addr : NULL);
    if (firc_fakeip_gen(app->pool) != before) {
        cf_say(firc_ruleset_group(rs)->name, fam, has ? &t.addr : NULL);
        firc_app_pool_changed(app);
    }
    app_nf_leave(app);
}

static size_t cf_probe_set(const firc_app_t *app, const char *gid, unsigned fam, firc_fakeip_cf_cand_t *c) {
    size_t n = firc_fakeip_cf_candidates(app->pool, gid, fam, c, FIRC_CFPROBE_MAX);
    firc_fakeip_cf_cand_t cur;
    if (!firc_cftable_target(app->cf, gid, fam, &cur)) { return n; }
    for (size_t i = 0; i < n; i++) {
        if (c[i].addr.len == cur.addr.len && memcmp(c[i].addr.b, cur.addr.b, cur.addr.len) == 0) { return n; }
    }
    if (n == FIRC_CFPROBE_MAX) { n--; }
    c[n++] = cur;
    return n;
}

static bool cf_tick_needed(firc_app_t *app, int64_t now) {
    for (size_t i = 0; i < app->n_cf_groups; i++) {
        const firc_ruleset_t *rs = firc_app_find_group_by_id(app, app->cf_groups[i].id);
        if (rs == NULL || !cf_eligible(app, rs) || cf_key_moved(&app->cf_groups[i], rs)) { return true; }
    }
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        if (!cf_eligible(app, rs)) { continue; }
        char gid[FIRC_ID_STR_LEN];
        firc_id_format(firc_ruleset_group(rs)->id, gid);
        for (unsigned fam = 0; fam < 2; fam++) {
            firc_fakeip_cf_cand_t c[1];
            if (!firc_cfjobs_busy(app->cf_jobs, gid, fam) &&
                (firc_cftable_target(app->cf, gid, fam, c) ||
                 firc_fakeip_cf_candidates(app->pool, gid, fam, c, 1) > 0) &&
                firc_cftable_due(app->cf, gid, fam, now)) {
                return true;
            }
        }
    }
    return false;
}

void firc_app_cf_tick(firc_app_t *app) {
    if (app == NULL || app->pool == NULL || app->cf_jobs == NULL) { return; }
    if (!cf_tick_needed(app, (int64_t)(app->mono_ms() / 1000u))) { return; }
    app_nf_enter(app);
    cf_reconcile(app);
    int64_t now = (int64_t)(app->mono_ms() / 1000u);
    for (size_t i = 0; i < app->n_rulesets; i++) {
        const firc_ruleset_t *rs = app->rulesets[i];
        if (!cf_eligible(app, rs)) { continue; }
        const cf_group_t *e = cf_group_add(app, rs);
        if (e == NULL) { continue; }
        uint64_t tag = e->tag;
        char gid[FIRC_ID_STR_LEN];
        firc_id_format(firc_ruleset_group(rs)->id, gid);
        uint32_t mark = firc_ruleset_mark_field(rs) | FIRC_MARK_HANDLED;
        for (unsigned fam = 0; fam < 2; fam++) {
            firc_fakeip_cf_cand_t c[FIRC_CFPROBE_MAX];
            size_t n = cf_probe_set(app, gid, fam, c);
            if (n == 0 || !firc_cftable_due(app->cf, gid, fam, now)) { continue; }
            (void)firc_cfjobs_start(app->cf_jobs, gid, fam, tag, mark, c, n);
        }
    }
    app_nf_leave(app);
}

void firc_app_set_cfprobe_for_test(firc_app_t *app, firc_cfprobe_fn probe, void *ud) {
    if (app != NULL) { firc_cfjobs_set_probe(app->cf_jobs, probe, ud); }
}

bool firc_app_cf_busy_for_test(const firc_app_t *app, firc_id_t id, unsigned fam) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(id, gid);
    return app != NULL && firc_cfjobs_busy(app->cf_jobs, gid, fam);
}
