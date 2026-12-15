#include "firc/ifwatch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "firc/checkroute.h"
#include "firc/duration.h"
#include "firc/log.h"
#include "firc/logrep.h"
#include "firc/mark.h"

typedef struct watched_if {
    char name[16];
    firc_if_track_t track;
    int64_t since_unix;
    bool tunnel;
    bool seen;
    bool in_flight;
    bool routed;
    uint32_t gen;
    bool pulled;
    int64_t pulled_ms;
    bool nudged;
    int64_t nudged_ms;
    int64_t due_ms;
    firc_checkroute_t route;
    firc_logrep_t said;
    firc_logrep_t route_failed;
} watched_if_t;

typedef struct watched_svc {
    char name[16];
    char url[FIRC_IFCHECK_URL_MAX];
    firc_if_track_t track;
    bool tunnel;
    bool desync;
    bool seen;
    bool in_flight;
    uint32_t gen;
    int64_t due_ms;
    char resolver[64];
    uint16_t resolver_port;
} watched_svc_t;

typedef struct watched_group {
    firc_id_t id;
    char name[64];
    char check[FIRC_IFCHECK_URL_MAX];
    char names[FIRC_GROUP_IFACES_MAX][16];
    size_t n;
    size_t active;
    bool blocked;
    bool seen;
    firc_logrep_t all_dead;
    firc_logrep_t move_failed;
} watched_group_t;

struct firc_ifwatch {
    firc_ifwatch_deps_t d;
    watched_if_t ifs[FIRC_IFWATCH_MAX_IFS];
    size_t n_ifs;
    watched_group_t groups[FIRC_MARK_MAX_GROUPS];
    size_t n_groups;
    watched_svc_t svcs[FIRC_IFWATCH_MAX_SVCS];
    size_t n_svcs;
    int64_t interval_ms;
    int64_t svc_interval_ms;
    int timer;
    uint32_t next_gen;
    firc_logrep_t full;
    firc_logrep_t svc_full;
    firc_logrep_t guard;
};

static const firc_if_track_t k_unknown = {.state = FIRC_IF_UNKNOWN, .clean_since_ms = -1};
static const char k_all_dead[] = "every interface of its list is dead; its traffic goes nowhere until one is alive";

static int64_t now_ms(const firc_ifwatch_t *w) {
    if (w->d.now_ms != NULL) { return w->d.now_ms(); }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static watched_if_t *find_if(firc_ifwatch_t *w, const char *name) {
    for (size_t i = 0; i < w->n_ifs; i++) {
        if (strcmp(w->ifs[i].name, name) == 0) { return &w->ifs[i]; }
    }
    return NULL;
}

static watched_svc_t *find_svc(firc_ifwatch_t *w, const char *name, const char *url) {
    for (size_t i = 0; i < w->n_svcs; i++) {
        if (strcmp(w->svcs[i].name, name) == 0 && strcmp(w->svcs[i].url, url) == 0) { return &w->svcs[i]; }
    }
    return NULL;
}

static const char *check_of(const firc_group_t *g) { return g->check != NULL ? g->check : ""; }

static watched_group_t *find_group(firc_ifwatch_t *w, firc_id_t id) {
    for (size_t i = 0; i < w->n_groups; i++) {
        if (firc_id_equal(w->groups[i].id, id)) { return &w->groups[i]; }
    }
    return NULL;
}

static void say_state(watched_if_t *wi, firc_if_step_t s, bool counted) {
    if (s == FIRC_IF_CHANGED) {
        wi->since_unix = (int64_t)time(NULL);
        if (wi->track.state == FIRC_IF_DEAD) {
            firc_logrep_fail(&wi->said, FIRC_LOG_WARN, NULL, "interface %s is dead: %s", wi->name, wi->track.error);
        } else if (wi->track.state == FIRC_IF_ALIVE && !firc_logrep_ok(&wi->said, NULL, "interface %s", wi->name)) {
            FIRC_INFO("interface %s is alive", wi->name);
        }
        return;
    }
    if (wi->track.state == FIRC_IF_DEAD && (counted || firc_logrep_due(&wi->said, UINT64_MAX))) {
        firc_logrep_fail_for_quiet(&wi->said, UINT64_MAX, NULL, "interface %s is dead: %s", wi->name,
                                   wi->track.error);
    }
}

static bool tunnel_known_name(firc_ifwatch_t *w, const char *name) {
    return w->d.tunnel_known != NULL && w->d.tunnel_known(w->d.ud, name);
}

static bool tunnel_known(firc_ifwatch_t *w, const watched_if_t *wi) { return tunnel_known_name(w, wi->name); }

static bool tunnel_still_starting_name(firc_ifwatch_t *w, const char *name, int64_t now) {
    int64_t since = 0;
    return w->d.tunnel_starting != NULL && w->d.tunnel_starting(w->d.ud, name, &since) &&
           now - since < FIRC_IFWATCH_TUNNEL_START_MS;
}

static bool tunnel_still_starting(firc_ifwatch_t *w, const watched_if_t *wi, int64_t now) {
    return wi->tunnel && tunnel_still_starting_name(w, wi->name, now);
}

static void tunnel_step(firc_ifwatch_t *w, watched_if_t *wi, int64_t now) {
    bool link = w->d.link_up == NULL || w->d.link_up(w->d.ud, wi->name);
    if (tunnel_still_starting(w, wi, now)) {
        if (wi->track.state != FIRC_IF_UNKNOWN) {
            firc_if_track_init(&wi->track, now);
            say_state(wi, FIRC_IF_CHANGED, false);
        }
        return;
    }
    bool up = link && (w->d.tunnel_down == NULL || !w->d.tunnel_down(w->d.ud, wi->name));
    say_state(wi, firc_if_track_tunnel(&wi->track, up, now), false);
}

static void classify(firc_ifwatch_t *w, watched_if_t *wi, int64_t now) {
    wi->tunnel = tunnel_known(w, wi);
    wi->gen = ++w->next_gen;
    wi->in_flight = false;
    wi->due_ms = now;
    if (wi->tunnel) {
        tunnel_step(w, wi, now);
    } else if (w->d.link_up != NULL && !w->d.link_up(w->d.ud, wi->name)) {
        say_state(wi, firc_if_track_link(&wi->track, false, now), true);
    }
}

static watched_if_t *add_if(firc_ifwatch_t *w, const char *name, int64_t now) {
    if (w->n_ifs == FIRC_IFWATCH_MAX_IFS) {
        firc_logrep_fail_for_quiet(&w->full, 0, NULL, "interface lists name more than %d interfaces; %s is not checked",
                                   FIRC_IFWATCH_MAX_IFS, name);
        return NULL;
    }
    watched_if_t *wi = &w->ifs[w->n_ifs++];
    memset(wi, 0, sizeof(*wi));
    snprintf(wi->name, sizeof(wi->name), "%s", name);
    firc_if_track_init(&wi->track, now);
    wi->since_unix = (int64_t)time(NULL);
    classify(w, wi, now);
    return wi;
}

static bool ensure_route(firc_ifwatch_t *w, watched_if_t *wi) {
    if (wi->routed || w->d.rtnl == NULL) { return true; }
    firc_err_t err = firc_checkroute_apply(w->d.rtnl, w->d.start_table, wi->name, &wi->route);
    wi->routed = err == FIRC_OK;
    if (wi->routed) {
        firc_logrep_reset(&wi->route_failed);
    } else if (err == FIRC_ERR_LIMIT) {
        firc_logrep_fail_for(&wi->route_failed, 0, NULL,
                             "interface %s cannot be checked: no mark field or table is left (%zu interfaces are checked)",
                             wi->name, w->n_ifs);
    } else {
        firc_logrep_fail(&wi->route_failed, FIRC_LOG_WARN, NULL, "interface %s cannot be checked: its check route: %s",
                         wi->name, firc_err_str(err));
    }
    return wi->routed;
}

static watched_group_t *group_rec(firc_ifwatch_t *w, const firc_group_t *g) {
    watched_group_t *wg = find_group(w, g->id);
    if (wg == NULL) {
        if (w->n_groups == FIRC_MARK_MAX_GROUPS) { return NULL; }
        wg = &w->groups[w->n_groups++];
        memset(wg, 0, sizeof(*wg));
        wg->id = g->id;
    }
    snprintf(wg->name, sizeof(wg->name), "%s", g->name != NULL ? g->name : "");
    snprintf(wg->check, sizeof(wg->check), "%s", check_of(g));
    size_t k = firc_group_n_ifaces(g);
    bool same = wg->n == k;
    for (size_t e = 0; same && e < k; e++) { same = strcmp(wg->names[e], firc_group_iface_at(g, e)) == 0; }
    if (same) { return wg; }
    char keep[16] = "";
    if (wg->n > 0) { snprintf(keep, sizeof(keep), "%s", wg->names[wg->active]); }
    wg->n = k;
    wg->active = 0;
    wg->blocked = false;
    for (size_t e = 0; e < k; e++) {
        snprintf(wg->names[e], sizeof(wg->names[e]), "%s", firc_group_iface_at(g, e));
        if (keep[0] != '\0' && strcmp(wg->names[e], keep) == 0) { wg->active = e; }
    }
    return wg;
}

typedef struct entry_tracks {
    const firc_if_track_t *e[FIRC_GROUP_IFACES_MAX];
    firc_if_track_t eff[FIRC_GROUP_IFACES_MAX];
} entry_tracks_t;

static void tracks_of(firc_ifwatch_t *w, const watched_group_t *wg, int64_t now, entry_tracks_t *t) {
    for (size_t i = 0; i < wg->n; i++) {
        watched_if_t *wi = find_if(w, wg->names[i]);
        if (wi == NULL) { wi = add_if(w, wg->names[i], now); }
        if (wi != NULL) { wi->seen = true; }
        t->e[i] = wi != NULL ? &wi->track : &k_unknown;
        const watched_svc_t *sv = wg->check[0] != '\0' ? find_svc(w, wg->names[i], wg->check) : NULL;
        if (sv != NULL && !sv->desync) {
            firc_if_track_merge(t->e[i], &sv->track, &t->eff[i]);
            t->e[i] = &t->eff[i];
        }
    }
}

static void svc_forget(watched_svc_t *sv, int64_t now) {
    firc_if_track_init(&sv->track, now);
    sv->in_flight = false;
    sv->due_ms = now;
}

static watched_svc_t *add_svc(firc_ifwatch_t *w, const char *name, const char *url, bool tunnel, int64_t now) {
    if (w->n_svcs == FIRC_IFWATCH_MAX_SVCS) {
        firc_logrep_fail_for_quiet(&w->svc_full, 0, NULL,
                                   "check URLs name more than %d interface and URL pairs; %s on %s is not checked",
                                   FIRC_IFWATCH_MAX_SVCS, url, name);
        return NULL;
    }
    watched_svc_t *sv = &w->svcs[w->n_svcs++];
    memset(sv, 0, sizeof(*sv));
    snprintf(sv->name, sizeof(sv->name), "%s", name);
    snprintf(sv->url, sizeof(sv->url), "%s", url);
    svc_forget(sv, now);
    sv->tunnel = tunnel;
    sv->gen = ++w->next_gen;
    return sv;
}

static void svc_follow(firc_ifwatch_t *w, const firc_group_t *g, const char *name, bool single, int64_t now) {
    bool tunnel = tunnel_known_name(w, name);
    if (single && !tunnel && find_if(w, name) == NULL) { return; }
    watched_svc_t *sv = find_svc(w, name, check_of(g));
    if (sv == NULL) { sv = add_svc(w, name, check_of(g), tunnel, now); }
    if (sv == NULL) { return; }
    if (sv->tunnel != tunnel) {
        svc_forget(sv, now);
        sv->tunnel = tunnel;
        sv->gen = ++w->next_gen;
    }
    sv->desync = tunnel && w->d.svc_state != NULL && w->d.svc_state(w->d.ud, name, sv->url) == -2;
    if (!sv->seen && !tunnel &&
        (w->d.resolver == NULL ||
         !w->d.resolver(w->d.ud, g, name, sv->resolver, sizeof(sv->resolver), &sv->resolver_port))) {
        sv->resolver[0] = '\0';
        sv->resolver_port = 0;
    }
    sv->seen = true;
}

static void reconcile_svcs(firc_ifwatch_t *w, int64_t now) {
    for (size_t i = 0; i < w->n_svcs; i++) { w->svcs[i].seen = false; }
    size_t n = w->d.n_groups != NULL ? w->d.n_groups(w->d.ud) : 0;
    for (size_t i = 0; i < n; i++) {
        const firc_group_t *g = w->d.group_at(w->d.ud, i);
        if (g == NULL || !g->enable || check_of(g)[0] == '\0') { continue; }
        size_t k = firc_group_n_ifaces(g);
        for (size_t e = 0; e < k; e++) { svc_follow(w, g, firc_group_iface_at(g, e), k < 2, now); }
    }
    size_t kept = 0;
    for (size_t i = 0; i < w->n_svcs; i++) {
        if (w->svcs[i].seen) { w->svcs[kept++] = w->svcs[i]; }
    }
    w->n_svcs = kept;
    if (w->n_svcs < FIRC_IFWATCH_MAX_SVCS) { firc_logrep_reset(&w->svc_full); }
}

static void reconcile(firc_ifwatch_t *w, int64_t now) {
    for (size_t i = 0; i < w->n_ifs; i++) { w->ifs[i].seen = false; }
    for (size_t i = 0; i < w->n_groups; i++) { w->groups[i].seen = false; }
    size_t n = w->d.n_groups != NULL ? w->d.n_groups(w->d.ud) : 0;
    for (size_t i = 0; i < n; i++) {
        const firc_group_t *g = w->d.group_at(w->d.ud, i);
        if (g == NULL || !g->enable || firc_group_n_ifaces(g) < 2) { continue; }
        watched_group_t *wg = group_rec(w, g);
        if (wg == NULL) { continue; }
        wg->seen = true;
        for (size_t e = 0; e < wg->n; e++) {
            watched_if_t *wi = find_if(w, wg->names[e]);
            if (wi != NULL) { wi->seen = true; }
        }
    }
    size_t kept = 0;
    for (size_t i = 0; i < w->n_groups; i++) {
        if (w->groups[i].seen) { w->groups[kept++] = w->groups[i]; }
    }
    w->n_groups = kept;
    kept = 0;
    for (size_t i = 0; i < w->n_ifs; i++) {
        if (w->ifs[i].seen) {
            w->ifs[kept++] = w->ifs[i];
        } else if (w->ifs[i].routed && w->d.rtnl != NULL) {
            (void)firc_checkroute_remove(w->d.rtnl, &w->ifs[i].route);
        }
    }
    w->n_ifs = kept;
    if (w->n_ifs < FIRC_IFWATCH_MAX_IFS) { firc_logrep_reset(&w->full); }
    for (size_t i = 0; i < w->n_groups; i++) {
        entry_tracks_t t;
        tracks_of(w, &w->groups[i], now, &t);
    }
    reconcile_svcs(w, now);
}

static int64_t spread_ms(const firc_ifwatch_t *w, const watched_if_t *wi) {
    int64_t slot = (int64_t)(wi - w->ifs) * 1000;
    return w->interval_ms > 0 ? slot % w->interval_ms : 0;
}

static int64_t svc_spread_ms(const firc_ifwatch_t *w, const watched_svc_t *sv) {
    int64_t slot = (int64_t)(sv - w->svcs) * 1000;
    return w->svc_interval_ms > 0 ? slot % w->svc_interval_ms : 0;
}

static bool end_all_dead(watched_group_t *wg) {
    if (wg->all_dead.count == 0) { return false; }
    firc_logrep_reset(&wg->all_dead);
    FIRC_INFO("group %s is back on %s", wg->name, wg->names[wg->active]);
    return true;
}

static firc_err_t apply(firc_ifwatch_t *w, watched_group_t *wg, firc_ifchoice_t c, const entry_tracks_t *t) {
    size_t from = wg->active;
    firc_err_t err = w->d.move != NULL ? w->d.move(w->d.ud, wg->id, c.active, c.all_dead) : FIRC_OK;
    if (err != FIRC_OK && err != FIRC_ERR_NOENT) {
        firc_logrep_fail_for(&wg->move_failed, FIRC_IFWATCH_MOVE_ERROR_MS, NULL, "group %s: the move to %s failed: %s",
                             wg->name, wg->names[c.active], firc_err_str(err));
        return err;
    }
    firc_logrep_reset(&wg->move_failed);
    wg->active = c.active;
    wg->blocked = c.all_dead;
    firc_err_t done = err == FIRC_ERR_NOENT ? FIRC_ERR_AGAIN : FIRC_OK;
    if (c.all_dead) {
        firc_logrep_fail_for(&wg->all_dead, FIRC_IFCHOOSE_ALL_DEAD_ERROR_MS, NULL, "group %s: %s", wg->name, k_all_dead);
        return done;
    }
    if (done != FIRC_OK) {
        firc_logrep_reset(&wg->all_dead);
        return done;
    }
    if (end_all_dead(wg)) { return FIRC_OK; }
    const firc_if_track_t *was = t->e[from];
    bool down = was->state == FIRC_IF_DEAD || t->e[c.active]->state != FIRC_IF_ALIVE;
    if (c.active > from || (c.active != from && down)) {
        FIRC_WARN("group %s moved from %s to %s: %s", wg->name, wg->names[from], wg->names[c.active], was->error);
    } else if (c.active < from) {
        FIRC_INFO("group %s moved back from %s to %s", wg->name, wg->names[from], wg->names[c.active]);
    }
    return FIRC_OK;
}

static firc_ifchoice_t choose(const watched_group_t *wg, const firc_if_track_t *const *e, int64_t now) {
    firc_ifchoice_t c = firc_ifchoose(e, wg->n, wg->active, now);
    if (!wg->blocked || c.all_dead) { return c; }
    for (size_t i = 0; i < wg->n; i++) {
        if (e[i]->state == FIRC_IF_ALIVE || (e[i]->state == FIRC_IF_DEAD && e[i]->by_url)) { return c; }
    }
    return (firc_ifchoice_t){wg->active, true};
}

static void choose_all(firc_ifwatch_t *w, int64_t now) {
    for (size_t i = 0; i < w->n_groups; i++) {
        watched_group_t *wg = &w->groups[i];
        entry_tracks_t t;
        tracks_of(w, wg, now, &t);
        firc_ifchoice_t c = choose(wg, t.e, now);
        if (c.active != wg->active || c.all_dead != wg->blocked) {
            (void)apply(w, wg, c, &t);
        } else if (c.all_dead && firc_logrep_due(&wg->all_dead, FIRC_IFCHOOSE_ALL_DEAD_ERROR_MS)) {
            firc_logrep_fail_for(&wg->all_dead, FIRC_IFCHOOSE_ALL_DEAD_ERROR_MS, NULL, "group %s: %s", wg->name,
                                 k_all_dead);
        }
    }
}

firc_ifwatch_t *firc_ifwatch_new(const firc_ifwatch_deps_t *d) {
    firc_ifwatch_t *w = calloc(1, sizeof(*w));
    if (w == NULL) { return NULL; }
    w->d = *d;
    w->interval_ms = 30000;
    w->svc_interval_ms = 300000;
    return w;
}

static void on_tick(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_ifwatch_tick(ud);
}

firc_err_t firc_ifwatch_start(firc_ifwatch_t *w) {
    if (w->d.loop == NULL || w->timer != 0) { return FIRC_ERR_STATE; }
    return firc_loop_add_timer(w->d.loop, FIRC_IFWATCH_TICK_MS, FIRC_IFWATCH_TICK_MS, on_tick, w, &w->timer);
}

void firc_ifwatch_free(firc_ifwatch_t *w) {
    if (w == NULL) { return; }
    if (w->timer != 0 && w->d.loop != NULL) { (void)firc_loop_del_timer(w->d.loop, w->timer); }
    for (size_t i = 0; i < w->n_ifs; i++) {
        if (w->ifs[i].routed && w->d.rtnl != NULL) { (void)firc_checkroute_remove(w->d.rtnl, &w->ifs[i].route); }
    }
    free(w);
}

void firc_ifwatch_configure(firc_ifwatch_t *w, const firc_app_config_t *a) {
    int64_t was = w->interval_ms, svc_was = w->svc_interval_ms;
    w->interval_ms = a->check.interval / FIRC_DURATION_MS;
    if (w->interval_ms <= 0) { w->interval_ms = 30000; }
    w->svc_interval_ms = a->check.service_interval / FIRC_DURATION_MS;
    if (w->svc_interval_ms <= 0) { w->svc_interval_ms = 300000; }
    int64_t now = now_ms(w);
    for (size_t i = 0; was != w->interval_ms && i < w->n_ifs; i++) {
        watched_if_t *wi = &w->ifs[i];
        if (!wi->in_flight && wi->due_ms > now + w->interval_ms) { wi->due_ms = now + w->interval_ms; }
    }
    for (size_t i = 0; svc_was != w->svc_interval_ms && i < w->n_svcs; i++) {
        watched_svc_t *sv = &w->svcs[i];
        if (!sv->in_flight && sv->due_ms > now + w->svc_interval_ms) { sv->due_ms = now + w->svc_interval_ms; }
    }
}

static void say_svc(const watched_svc_t *sv, firc_if_step_t s) {
    if (s != FIRC_IF_CHANGED) { return; }
    if (sv->track.state == FIRC_IF_DEAD) {
        FIRC_WARN("interface %s: %s", sv->name, sv->track.error);
    } else if (sv->track.state == FIRC_IF_ALIVE) {
        FIRC_INFO("interface %s: %s opens", sv->name, sv->url);
    }
}

static void svc_tunnel_step(watched_svc_t *sv, int ok, int64_t now) {
    firc_if_step_t s = firc_if_track_tunnel(&sv->track, ok == 1, now);
    if (ok != 1) { snprintf(sv->track.error, sizeof(sv->track.error), "%.120s: does not open", sv->url); }
    say_svc(sv, s);
}

static void tick_tunnel_svc(firc_ifwatch_t *w, watched_svc_t *sv, int64_t now) {
    bool down = tunnel_still_starting_name(w, sv->name, now) ||
                (w->d.tunnel_down != NULL && w->d.tunnel_down(w->d.ud, sv->name));
    if (down) {
        if (sv->track.state != FIRC_IF_UNKNOWN) { firc_if_track_init(&sv->track, now); }
        return;
    }
    if (sv->track.state != FIRC_IF_UNKNOWN || w->d.svc_state == NULL) { return; }
    int st = w->d.svc_state(w->d.ud, sv->name, sv->url);
    if (st == 0 || st == 1) { svc_tunnel_step(sv, st, now); }
}

static void tick_svcs(firc_ifwatch_t *w, int64_t now) {
    for (size_t i = 0; i < w->n_svcs; i++) {
        watched_svc_t *sv = &w->svcs[i];
        if (sv->desync) { continue; }
        if (sv->tunnel) {
            tick_tunnel_svc(w, sv, now);
            continue;
        }
        const watched_if_t *wi = find_if(w, sv->name);
        if (wi == NULL || wi->tunnel || !wi->routed || wi->track.state == FIRC_IF_DEAD) { continue; }
        if (sv->in_flight && now - sv->due_ms >= FIRC_IFWATCH_LOST_MS) { sv->in_flight = false; }
        if (sv->in_flight || now < sv->due_ms) { continue; }
        firc_ifcheck_job_t job = {.mark = wi->route.mark, .gen = sv->gen, .resolver_port = sv->resolver_port};
        snprintf(job.iface, sizeof(job.iface), "%s", sv->name);
        snprintf(job.url, sizeof(job.url), "%s", sv->url);
        snprintf(job.resolver, sizeof(job.resolver), "%s", sv->resolver);
        if (w->d.queue == NULL || w->d.queue(w->d.ud, &job) != FIRC_OK) {
            sv->due_ms = now + FIRC_IFWATCH_TICK_MS;
            continue;
        }
        sv->in_flight = true;
        sv->due_ms = now;
    }
}

void firc_ifwatch_tick(firc_ifwatch_t *w) {
    int64_t now = now_ms(w);
    reconcile(w, now);
    for (size_t i = 0; i < w->n_ifs; i++) {
        watched_if_t *wi = &w->ifs[i];
        if (tunnel_known(w, wi) != wi->tunnel) {
            firc_if_track_init(&wi->track, now);
            classify(w, wi, now);
            if (wi->tunnel) { continue; }
        } else if (wi->tunnel) {
            tunnel_step(w, wi, now);
            continue;
        }
        if (wi->in_flight && now - wi->due_ms >= FIRC_IFWATCH_LOST_MS) { wi->in_flight = false; }
        if (wi->in_flight || now < wi->due_ms) { continue; }
        if (!ensure_route(w, wi)) {
            wi->due_ms = now + w->interval_ms;
            continue;
        }
        firc_ifcheck_job_t job = {.mark = wi->route.mark, .gen = wi->gen};
        snprintf(job.iface, sizeof(job.iface), "%s", wi->name);
        if (w->d.queue == NULL || w->d.queue(w->d.ud, &job) != FIRC_OK) {
            wi->due_ms = now + FIRC_IFWATCH_TICK_MS;
            continue;
        }
        wi->in_flight = true;
        wi->due_ms = now;
    }
    tick_svcs(w, now);
    choose_all(w, now);
}

static void svc_due_now(firc_ifwatch_t *w, const char *name, int64_t now) {
    for (size_t i = 0; i < w->n_svcs; i++) {
        watched_svc_t *sv = &w->svcs[i];
        if (!sv->in_flight && strcmp(sv->name, name) == 0) { sv->due_ms = now; }
    }
}

static void svc_result(firc_ifwatch_t *w, const firc_ifcheck_result_t *r, int64_t now) {
    watched_svc_t *sv = find_svc(w, r->iface, r->url);
    if (sv == NULL || sv->tunnel || r->gen != sv->gen) { return; }
    sv->in_flight = false;
    char error[FIRC_IF_ERROR_MAX];
    snprintf(error, sizeof(error), "%.100s: %s", sv->url, r->error);
    firc_if_step_t s = firc_if_track_check(&sv->track, r->passed, r->control_failed, error, now);
    sv->due_ms = now + (s == FIRC_IF_CONFIRM ? FIRC_IFCHOOSE_CONFIRM_MS : w->svc_interval_ms + svc_spread_ms(w, sv));
    say_svc(sv, s);
}

void firc_ifwatch_results(firc_ifwatch_t *w, const firc_ifcheck_result_t *r, size_t n) {
    int64_t now = now_ms(w);
    const firc_ifcheck_result_t *guard = NULL;
    bool any_passed = false;
    char names[FIRC_IFCHECK_BATCH * 18] = "";
    size_t at = 0;
    for (size_t i = 0; i < n; i++) {
        if (r[i].control_failed && (guard == NULL || (r[i].control_ran && !guard->control_ran))) { guard = &r[i]; }
        any_passed = any_passed || r[i].passed;
        if (r[i].control_failed && !r[i].control_ran && at < sizeof(names)) {
            at += (size_t)snprintf(names + at, sizeof(names) - at, "%s%s", at > 0 ? ", " : "", r[i].iface);
        }
        if (r[i].url[0] != '\0') {
            svc_result(w, &r[i], now);
            continue;
        }
        watched_if_t *wi = find_if(w, r[i].iface);
        if (wi == NULL || wi->tunnel || r[i].gen != wi->gen) { continue; }
        wi->in_flight = false;
        firc_if_step_t s = firc_if_track_check(&wi->track, r[i].passed, r[i].control_failed, r[i].error, now);
        wi->due_ms = now + (s == FIRC_IF_CONFIRM ? FIRC_IFCHOOSE_CONFIRM_MS : w->interval_ms + spread_ms(w, wi));
        say_state(wi, s, true);
        if (s == FIRC_IF_CHANGED && wi->track.state == FIRC_IF_ALIVE) { svc_due_now(w, wi->name, now); }
    }
    if (guard != NULL && guard->control_ran) {
        firc_logrep_fail(&w->guard, FIRC_LOG_WARN, NULL, "the interface check fails, even through the WAN: %s",
                         guard->error);
    } else if (guard != NULL && any_passed) {
        firc_logrep_fail(&w->guard, FIRC_LOG_WARN, NULL, "cannot check %s: %s", names, guard->error);
    } else if (guard != NULL) {
        firc_logrep_fail(&w->guard, FIRC_LOG_WARN, NULL, "the interface check cannot run: %s", guard->error);
    } else if (n > 0) {
        (void)firc_logrep_ok(&w->guard, NULL, "the interface check");
    }
    choose_all(w, now);
}

static void pull(const firc_ifwatch_t *w, watched_if_t *wi, int64_t now, bool *done, int64_t *done_ms) {
    bool may_pull = !*done || now - *done_ms >= w->interval_ms;
    if (!wi->in_flight && !wi->track.suspect && may_pull && wi->due_ms > now) {
        wi->due_ms = now;
        *done = true;
        *done_ms = now;
    }
}

void firc_ifwatch_nudge(firc_ifwatch_t *w, const char *name) {
    watched_if_t *wi = find_if(w, name);
    if (wi != NULL) { pull(w, wi, now_ms(w), &wi->nudged, &wi->nudged_ms); }
}

void firc_ifwatch_link(firc_ifwatch_t *w, const char *name, bool up) {
    watched_if_t *wi = find_if(w, name);
    if (wi == NULL) { return; }
    int64_t now = now_ms(w);
    if (up) {
        if (wi->tunnel) { return; }
        if (wi->routed && w->d.rtnl != NULL) { (void)firc_checkroute_refresh(w->d.rtnl, &wi->route); }
        pull(w, wi, now, &wi->pulled, &wi->pulled_ms);
        return;
    }
    if (tunnel_still_starting(w, wi, now)) { return; }
    say_state(wi, firc_if_track_link(&wi->track, false, now), true);
    choose_all(w, now);
}

void firc_ifwatch_refresh(firc_ifwatch_t *w, const char *name) {
    for (size_t i = 0; i < w->n_ifs; i++) {
        const char *n = w->ifs[i].name;
        if (name != NULL && strcmp(n, name) != 0) { continue; }
        char copy[16];
        snprintf(copy, sizeof(copy), "%s", n);
        firc_ifwatch_link(w, copy, w->d.link_up == NULL || w->d.link_up(w->d.ud, copy));
    }
}

firc_ifchoice_t firc_ifwatch_pick(firc_ifwatch_t *w, const firc_group_t *g) {
    firc_ifchoice_t c = {0, false};
    if (w == NULL || g == NULL || firc_group_n_ifaces(g) < 2) { return c; }
    int64_t now = now_ms(w);
    watched_group_t *wg = group_rec(w, g);
    if (wg == NULL) { return c; }
    entry_tracks_t t;
    tracks_of(w, wg, now, &t);
    c = choose(wg, t.e, now);
    wg->active = c.active;
    wg->blocked = c.all_dead;
    if (!c.all_dead) {
        (void)end_all_dead(wg);
    } else if (wg->all_dead.count == 0) {
        firc_logrep_fail_for(&wg->all_dead, FIRC_IFCHOOSE_ALL_DEAD_ERROR_MS, NULL, "group %s: %s", wg->name, k_all_dead);
    }
    return c;
}

void firc_ifwatch_svc(firc_ifwatch_t *w, const char *device, const char *url, bool ok) {
    watched_svc_t *sv = w != NULL && device != NULL && url != NULL ? find_svc(w, device, url) : NULL;
    if (sv == NULL || !sv->tunnel || sv->desync) { return; }
    int64_t now = now_ms(w);
    svc_tunnel_step(sv, ok ? 1 : 0, now);
    choose_all(w, now);
}

static int8_t svc_check(const watched_svc_t *sv) {
    if (sv == NULL || sv->desync) { return -2; }
    switch (sv->track.state) {
    case FIRC_IF_ALIVE: return 1;
    case FIRC_IF_DEAD: return 0;
    case FIRC_IF_UNKNOWN: break;
    }
    return -1;
}

bool firc_ifwatch_view(firc_ifwatch_t *w, const char *name, const char *url, firc_if_view_t *out) {
    memset(out, 0, sizeof(*out));
    out->state = FIRC_IF_UNKNOWN;
    const watched_if_t *wi = w != NULL ? find_if(w, name) : NULL;
    const watched_svc_t *sv = w != NULL && url != NULL && url[0] != '\0' ? find_svc(w, name, url) : NULL;
    out->check = svc_check(sv);
    if (wi == NULL) { return sv != NULL; }
    out->state = wi->track.state;
    out->since_unix = wi->since_unix;
    snprintf(out->error, sizeof(out->error), "%s", wi->track.error);
    return true;
}

firc_err_t firc_ifwatch_move_up(firc_ifwatch_t *w, firc_id_t id) {
    watched_group_t *wg = find_group(w, id);
    if (wg == NULL) { return FIRC_ERR_NOENT; }
    if (wg->active == 0 && !wg->blocked) { return FIRC_OK; }
    entry_tracks_t t;
    tracks_of(w, wg, now_ms(w), &t);
    if (!firc_ifchoose_first_alive(t.e, wg->n)) { return FIRC_ERR_STATE; }
    return apply(w, wg, (firc_ifchoice_t){0, false}, &t);
}
