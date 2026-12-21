#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "firc/fakeip.h"
#include "firc/match.h"
#include "firc/models.h"
#include "firc/rulesnap.h"
#include "firc/tpins.h"

static double now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

static void add_rule(firc_group_t *g, const char *type, const char *text, const char *tcp, const char *quic)
{
    firc_rule_t *r = firc_rule_new();
    r->id = (firc_id_t){{(uint8_t)g->n_rules, 1, 2, 3}};
    r->type = strdup(type);
    r->rule = strdup(text);
    r->enable = true;
    if (tcp != NULL) { r->strategy_tcp = strdup(tcp); }
    if (quic != NULL) { r->strategy_quic = strdup(quic); }
    firc_group_add_rule(g, r);
}

typedef struct {
    firc_fakeip_t *pool;
    firc_pin_group_t *groups;
    firc_pin_table_t *t;
    char **gone;
    size_t n_gone;
    size_t lines;
    double patch_ms;
    int failed;
} sweep_t;

static void sweep_gone(void *ud, const char *qname, const char *group_id)
{
    (void)group_id;
    sweep_t *s = ud;
    if (firc_pin_table_find(s->t, qname) == NULL) { return; }
    char **grown = realloc(s->gone, (s->n_gone + 1) * sizeof(*grown));
    char *copy = grown != NULL ? strdup(qname) : NULL;
    if (grown != NULL) { s->gone = grown; }
    if (copy == NULL) {
        s->failed = 1;
        return;
    }
    s->gone[s->n_gone++] = copy;
}

static void sweep_done(void *ud)
{
    sweep_t *s = ud;
    double t0 = now_ms();
    firc_ktcp_cmds_t c = {0};
    if (firc_pins_patch(s->pool, s->groups, 1, 1, (const char *const *)s->gone, s->n_gone, s->t, NULL, NULL, &c) !=
        FIRC_OK) {
        s->failed = 1;
    }
    s->lines += c.n_cmds;
    free(c.text);
    free(c.counts);
    for (size_t i = 0; i < s->n_gone; i++) { free(s->gone[i]); }
    s->patch_ms = now_ms() - t0;
    s->n_gone = 0;
}

static double clash_rules_ms(const firc_group_t *g, size_t clashes, size_t groups)
{
    double t0 = now_ms();
    size_t found = 0;
    for (size_t k = 0; k < clashes; k++) {
        char name[64];
        snprintf(name, sizeof name, "n%zu.s%zu.example.com", k, k % 50);
        for (size_t s = 0; s < groups; s++) {
            for (size_t i = 0; i < g->n_rules; i++) {
                const firc_rule_t *r = g->rules[i];
                firc_rule_matcher_t *m = firc_rule_matcher_new(r->type, r->rule);
                int hit = m != NULL && firc_rule_matcher_match(m, name);
                firc_rule_matcher_free(m);
                if (hit) {
                    found++;
                    break;
                }
            }
        }
    }
    double ms = now_ms() - t0;
    return found == clashes * groups ? ms : -1;
}

static double clash_finder_ms(const firc_group_t *g, const firc_group_snapshot_t *gs, size_t clashes)
{
    double t0 = now_ms();
    size_t found = 0;
    firc_rule_finder_t sides[2];
    firc_rule_finder_init(&sides[0], g, gs);
    firc_rule_finder_init(&sides[1], g, NULL);
    for (size_t k = 0; k < clashes; k++) {
        char name[64];
        snprintf(name, sizeof name, "n%zu.s%zu.example.com", k, k % 50);
        for (size_t s = 0; s < 2; s++) { found += firc_rule_finder_first(&sides[s], name) != NULL; }
    }
    firc_rule_finder_free(&sides[0]);
    firc_rule_finder_free(&sides[1]);
    double ms = now_ms() - t0;
    return found == clashes * 2 ? ms : -1;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

int main(int argc, char **argv)
{
    size_t names = argc > 1 ? strtoul(argv[1], NULL, 10) : 20000;
    int eight = argc > 2 && atoi(argv[2]) == 8;
    int runs = argc > 3 ? atoi(argv[3]) : 30;

    firc_fakeip_cfg_t pc = {0};
    pc.v4.base.len = 4;
    pc.v4.base.b[0] = 198;
    pc.v4.base.b[1] = 18;
    pc.v4.pool_cidr = 15;
    pc.v4.chunk_cidr = 24;
    pc.v6.base.len = 16;
    pc.v6.base.b[0] = 0xfd;
    pc.v6.base.b[1] = 0x37;
    pc.v6.pool_cidr = 48;
    pc.v6.chunk_cidr = 64;
    pc.max_names = names + 1024;
    pc.idle_secs = 86400;
    pc.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    if (firc_fakeip_new(&pc, &pool) != FIRC_OK) { return 1; }
    for (size_t i = 0; i < names; i++) {
        char name[64];
        snprintf(name, sizeof name, "n%zu.s%zu.example.com", i, i % 50);
        firc_ip_t v4, v6;
        if (firc_fakeip_get(pool, name, "01010101", i % 20 == 0 ? 1000 : 50000, &v4, &v6) != FIRC_OK) {
            fprintf(stderr, "issue %zu failed\n", i);
            return 1;
        }
    }

    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{1, 1, 1, 1}};
    g->name = strdup("bench");
    g->iface = strdup("tunvless1");
    g->enable = true;
    if (eight) {
        add_rule(g, "domain", "x1.test", "golden:1", NULL);
        add_rule(g, "namespace", "a.test", NULL, NULL);
        add_rule(g, "wildcard", "*.foo.test", "golden:2", NULL);
        add_rule(g, "namespace", "bar.test", "golden:4", NULL);
        add_rule(g, "domain", "y.test", NULL, "quic:2");
        add_rule(g, "namespace", "z.test", "silver:1", NULL);
        add_rule(g, "regex", "^n[0-9]+\\.s1[0-9]\\.example\\.com$", NULL, "quic:3");
        add_rule(g, "namespace", "example.com", "golden:3", NULL);
    } else {
        add_rule(g, "namespace", "example.com", "golden:3", NULL);
    }
    firc_config_add_group(&cfg, g);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    if (snap == NULL || snap->n_groups != 1) { return 1; }
    firc_pin_group_t groups[1] = {{snap->groups[0], "01010101", 1}};

    static firc_pin_table_t old[FIRC_KTCP_DEVICES];
    double *t = calloc((size_t)runs, sizeof(*t));
    double first = 0;
    size_t rows = 0, lines = 0;
    for (int r = 0; r <= runs; r++) {
        static firc_pin_table_t next[FIRC_KTCP_DEVICES];
        double t0 = now_ms();
        if (firc_pins_build(pool, groups, 1, next, NULL, NULL, NULL) != FIRC_OK) { return 1; }
        for (int d = 0; d < FIRC_KTCP_DEVICES; d++) {
            if (old[d].n == 0 && next[d].n == 0) { continue; }
            firc_ktcp_cmds_t c = {0};
            if (firc_pins_diff(&old[d], &next[d], &c) != FIRC_OK) { return 1; }
            lines += r == 0 ? c.n_cmds : 0;
            free(c.text);
            free(c.counts);
            firc_pin_table_free(&old[d]);
            old[d] = next[d];
        }
        double ms = now_ms() - t0;
        if (r == 0) {
            first = ms;
        } else {
            t[r - 1] = ms;
        }
        rows = old[1].n;
    }
    qsort(t, (size_t)runs, sizeof(*t), cmp_double);
    printf("rebuild names=%zu rules=%d rows=%zu first_ms=%.2f median_ms=%.2f min_ms=%.2f max_ms=%.2f frames=%zu\n",
           names, eight ? 8 : 1, rows, first, t[runs / 2], t[0], t[runs - 1], lines);

    enum { PATCHES = 512 };
    static double p[PATCHES];
    for (int i = 0; i < PATCHES; i++) {
        char name[64];
        snprintf(name, sizeof name, "n%d.s%d.example.com", 7919 * (i + 1) % 1000003, i % 50);
        firc_ip_t v4, v6;
        if (firc_fakeip_get(pool, name, "01010101", 50000, &v4, &v6) != FIRC_OK) { return 1; }
        firc_ktcp_cmds_t c = {0};
        double t0 = now_ms();
        const char *one[] = {name};
        if (firc_pins_patch(pool, groups, 1, 1, one, 1, &old[1], NULL, NULL, &c) != FIRC_OK) { return 1; }
        p[i] = now_ms() - t0;
        free(c.text);
        free(c.counts);
    }
    qsort(p, PATCHES, sizeof(*p), cmp_double);
    printf("patch names=%zu rules=%d rows=%zu median_ms=%.4f p99_ms=%.4f max_ms=%.4f\n", names, eight ? 8 : 1,
           old[1].n, p[PATCHES / 2], p[PATCHES * 99 / 100], p[PATCHES - 1]);

    for (int i = 0; i < PATCHES; i++) {
        char name[64];
        snprintf(name, sizeof name, "n%d.s%d.example.com", 7919 * (i + 1) % 1000003, i % 50);
        firc_ktcp_cmds_t c = {0};
        double t0 = now_ms();
        const char *one[] = {name};
        if (firc_pins_patch(pool, groups, 1, 1, one, 1, &old[1], NULL, NULL, &c) != FIRC_OK || c.n_cmds != 0) {
            return 1;
        }
        p[i] = now_ms() - t0;
    }
    qsort(p, PATCHES, sizeof(*p), cmp_double);
    printf("same names=%zu rules=%d rows=%zu median_ms=%.4f p99_ms=%.4f max_ms=%.4f\n", names, eight ? 8 : 1,
           old[1].n, p[PATCHES / 2], p[PATCHES * 99 / 100], p[PATCHES - 1]);

    sweep_t sw = {.pool = pool, .groups = groups, .t = &old[1]};
    const firc_fakeip_drop_hook_t hook = {sweep_gone, sweep_done, &sw};
    firc_fakeip_set_drop_hook(pool, &hook);
    size_t before = old[1].n;
    double t0 = now_ms();
    firc_fakeip_reclaim(pool, 2000);
    double idle_ms = now_ms() - t0;
    t0 = now_ms();
    firc_fakeip_reclaim(pool, 1000 + 86400);
    double sweep_ms = now_ms() - t0;
    size_t swept = before - old[1].n;
    double sweep_patch = sw.patch_ms;
    before = old[1].n;
    t0 = now_ms();
    firc_fakeip_drop_group(pool, "01010101", 1000 + 86400);
    double drop_ms = now_ms() - t0;
    if (sw.failed || old[1].n != 0) { return 1; }
    printf("sweep names=%zu rules=%d idle_reclaim_ms=%.2f reclaimed=%zu reclaim_ms=%.2f of_which_patch_ms=%.2f "
           "dropped=%zu drop_group_ms=%.2f of_which_patch_ms=%.2f\n",
           names, eight ? 8 : 1, idle_ms, swept, sweep_ms, sweep_patch, before, drop_ms, sw.patch_ms);
    firc_fakeip_set_drop_hook(pool, NULL);
    free(sw.gone);
    printf("clash rules=%zu clashes=1000 groups=2 compile_each_ms=%.2f finder_ms=%.2f\n", g->n_rules,
           clash_rules_ms(g, 1000, 2), clash_finder_ms(g, snap->groups[0], 1000));
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { firc_pin_table_free(&old[d]); }
    free(t);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    return 0;
}
