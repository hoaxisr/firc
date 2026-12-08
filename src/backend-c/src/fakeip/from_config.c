#include "firc/fakeip_from_config.h"

#include <stdio.h>
#include <string.h>

#include "firc/duration.h"
#include "firc/fakeip_ula.h"
#include "firc/log.h"

int64_t firc_fakeip_idle_for_clamp(int64_t clamp_secs) { return clamp_secs * 2 > 3600 ? clamp_secs * 2 : 3600; }

static firc_err_t family_from_text(const char *text, uint8_t chunk, uint8_t want_len,
                                   firc_fakeip_family_cfg_t *out) {
    /* Zeroed: firc_ip_parse_cidr leaves outputs untouched on failure. */
    firc_ip_t base = {{0}, 0};
    uint8_t prefix = 0;
    if (!firc_ip_parse_cidr(text, &base, &prefix)) { return FIRC_ERR_INVAL; }
    if (base.len != want_len) { return FIRC_ERR_INVAL; }
    out->base = base;
    out->pool_cidr = prefix;
    out->chunk_cidr = chunk;
    return FIRC_OK;
}

firc_err_t firc_fakeip_cfg_from_app(const firc_app_config_t *app, const char *ula_path,
                                    firc_fakeip_cfg_t *out) {
    if (app == NULL || out == NULL) { return FIRC_ERR_INVAL; }

    firc_fakeip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    if (app->fakeip.v4.pool == NULL) { return FIRC_ERR_INVAL; }
    firc_err_t err = family_from_text(app->fakeip.v4.pool, app->fakeip.v4.chunk, 4, &cfg.v4);
    if (err != FIRC_OK) { return err; }

    if (app->fakeip.v6.pool == NULL) { return FIRC_ERR_INVAL; }
    if (app->fakeip.v6.pool[0] == '\0') {
        /* Generated and persisted, so it survives a restart. */
        if (ula_path == NULL) { return FIRC_ERR_INVAL; }
        err = firc_fakeip_ula_load(ula_path, &cfg.v6.base, &cfg.v6.pool_cidr);
        if (err != FIRC_OK) { return err; }
        cfg.v6.chunk_cidr = app->fakeip.v6.chunk;
    } else {
        err = family_from_text(app->fakeip.v6.pool, app->fakeip.v6.chunk, 16, &cfg.v6);
        if (err != FIRC_OK) { return err; }
    }

    /* Division truncates; refuse sub-second values instead of rounding. */
    if (app->fakeip.ttl_clamp < FIRC_DURATION_SEC || app->fakeip.ttl_clamp % FIRC_DURATION_SEC != 0) {
        return FIRC_ERR_INVAL;
    }
    cfg.clamp_secs = app->fakeip.ttl_clamp / FIRC_DURATION_SEC;
    cfg.idle_secs = firc_fakeip_idle_for_clamp(cfg.clamp_secs);
    err = firc_fakeip_check_windows(cfg.idle_secs, cfg.clamp_secs);
    if (err != FIRC_OK) { return err; }
    cfg.max_names = app->fakeip.max_names;

    *out = cfg;
    return FIRC_OK;
}

typedef struct {
    const firc_config_t *cfg;
    char (*ids)[FIRC_ID_STR_LEN];
    bool *gone;
    size_t n, cap;
} unrouted_groups_t;

static void collect_unrouted_group(void *ud, const char *group_id, unsigned family, const firc_ip_t *base,
                                   uint8_t prefix) {
    (void)family;
    (void)base;
    (void)prefix;
    unrouted_groups_t *u = ud;
    bool gone = true;
    for (size_t i = 0; i < u->cfg->n_groups && gone; i++) {
        char id[FIRC_ID_STR_LEN];
        firc_id_format(u->cfg->groups[i]->id, id);
        if (strcmp(id, group_id) == 0) {
            if (!firc_group_without_pool(u->cfg->groups[i])) { return; }
            gone = false;
        }
    }
    for (size_t i = 0; i < u->n; i++) {
        if (strcmp(u->ids[i], group_id) == 0) { return; }
    }
    if (u->n < u->cap) {
        u->gone[u->n] = gone;
        snprintf(u->ids[u->n++], FIRC_ID_STR_LEN, "%s", group_id);
    }
}

void firc_fakeip_drop_unrouted_groups(firc_fakeip_t *pool, const firc_config_t *cfg, int64_t now) {
    char ids[64][FIRC_ID_STR_LEN];
    bool gone[64];
    unrouted_groups_t u = {.cfg = cfg, .ids = ids, .gone = gone, .n = 0, .cap = 64};
    firc_fakeip_walk_chunks(pool, NULL, collect_unrouted_group, &u);
    for (size_t i = 0; i < u.n; i++) {
        if (gone[i]) {
            FIRC_INFO("pool: group %s is no longer configured, releasing its names", ids[i]);
        } else {
            FIRC_INFO("pool: group %s issues no fake addresses now, releasing its names", ids[i]);
        }
        firc_fakeip_drop_group(pool, ids[i], now);
    }
    if (u.n == u.cap) {
        FIRC_WARN("pool: more than %zu groups are gone from the config or issue no fake addresses; the rest stay until they "
                  "idle out",
                  u.cap);
    }
}
