#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/fakeip.h"
#include "firc/models.h"
#include "firc/rulesnap.h"
#include "firc/tpins.h"

void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t a, size_t b);
void *__wrap_realloc(void *p, size_t n);
char *__wrap_strdup(const char *s);
extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);
extern char *__real_strdup(const char *);

static size_t g_allocs;

void *__wrap_malloc(size_t n)
{
    g_allocs++;
    return __real_malloc(n);
}

void *__wrap_calloc(size_t a, size_t b)
{
    g_allocs++;
    return __real_calloc(a, b);
}

void *__wrap_realloc(void *p, size_t n)
{
    g_allocs++;
    return __real_realloc(p, n);
}

char *__wrap_strdup(const char *s)
{
    g_allocs++;
    return __real_strdup(s);
}

static size_t g_max_names = 64;

static firc_fakeip_t *new_pool(void)
{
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
    pc.max_names = g_max_names;
    pc.idle_secs = 86400;
    pc.clamp_secs = 300;
    firc_fakeip_t *f = NULL;
    return firc_fakeip_new(&pc, &f) == FIRC_OK ? f : NULL;
}

static bool issue(firc_fakeip_t *f, const char *name, const char *gid)
{
    firc_ip_t v4, v6;
    return firc_fakeip_get(f, name, gid, 1000, &v4, &v6) == FIRC_OK;
}

static firc_group_t *pin_group(uint8_t id, const char *name, const char *type, const char *text, const char *tcp,
                               const char *quic)
{
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{id, 0, 0, 0}};
    firc_strset(&g->name, name);
    firc_strset(&g->iface, "tunvless1");
    g->enable = true;
    firc_rule_t *r = firc_rule_new();
    r->id = (firc_id_t){{id, 1, 0, 0}};
    firc_strset(&r->type, type);
    firc_strset(&r->rule, text);
    r->enable = true;
    if (tcp != NULL) { r->strategy_tcp = strdup(tcp); }
    if (quic != NULL) { r->strategy_quic = strdup(quic); }
    firc_group_add_rule(g, r);
    return g;
}

static void free_tables(firc_pin_table_t t[FIRC_KTCP_DEVICES])
{
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { firc_pin_table_free(&t[d]); }
}

static void long_name(char *buf, size_t len)
{
    memset(buf, 'a', len);
    for (size_t i = 60; i < len; i += 61) { buf[i] = '.'; }
    buf[len] = '\0';
}

TEST the_name_grammar_is_tunvless_s(void)
{
    char n253[254], n254[255];
    long_name(n253, 253);
    long_name(n254, 254);
    ASSERT(firc_pin_name_ok("x_y-z.0"));
    ASSERT(firc_pin_name_ok("a"));
    ASSERT(firc_pin_name_ok(n253));
    ASSERT_FALSE(firc_pin_name_ok(n254));
    ASSERT_FALSE(firc_pin_name_ok(""));
    ASSERT_FALSE(firc_pin_name_ok(NULL));
    ASSERT_FALSE(firc_pin_name_ok("A.test"));
    ASSERT_FALSE(firc_pin_name_ok("a b"));
    ASSERT_FALSE(firc_pin_name_ok("Bad_Name!"));
    PASS();
}

TEST a_name_outside_the_grammar_is_left_out_of_the_table(void)
{
    firc_fakeip_t *f = new_pool();
    ASSERT(f != NULL);
    char n253[254], n254[255];
    long_name(n253, 253);
    long_name(n254, 254);
    ASSERT(issue(f, "cut7.test", "01000000"));
    ASSERT(issue(f, "Bad_Name!", "01000000"));
    ASSERT(issue(f, n254, "01000000"));
    ASSERT(issue(f, n253, "01000000"));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_config_add_group(&cfg, pin_group(1, "g", "regex", ".*", "golden:3", NULL));
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    firc_pin_group_t groups[1] = {{snap->groups[0], "01000000", 1}};
    static firc_pin_table_t t[FIRC_KTCP_DEVICES];
    size_t walked = 0;
    ASSERT_EQ(FIRC_OK, firc_pins_build(f, groups, 1, t, NULL, NULL, &walked));
    ASSERT_EQ_FMT((size_t)8, walked, "%zu");
    ASSERT_EQ_FMT((size_t)2, t[1].n, "%zu");
    ASSERT_STR_EQ(n253, t[1].v[0].name);
    ASSERT_STR_EQ("golden:3", t[1].v[0].tcp);
    ASSERT_STR_EQ("", t[1].v[0].quic);
    ASSERT_STR_EQ("cut7.test", t[1].v[1].name);
    ASSERT_EQ_FMT((size_t)0, t[0].n, "%zu");
    free_tables(t);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(f);
    PASS();
}

typedef struct {
    int calls;
    uint8_t dev;
    char name[64];
    char sides[96];
    bool quic;
} conflict_rec_t;

static void note_conflict(void *ud, uint8_t dev, const char *name, const firc_pin_side_t *sides, size_t n, bool quic)
{
    conflict_rec_t *r = ud;
    r->calls++;
    r->dev = dev;
    snprintf(r->name, sizeof r->name, "%s", name);
    r->sides[0] = '\0';
    for (size_t i = 0; i < n; i++) {
        size_t l = strlen(r->sides);
        snprintf(r->sides + l, sizeof r->sides - l, "%s=%s;", sides[i].gs->name, sides[i].id);
    }
    r->quic = quic;
}

TEST groups_that_differ_on_a_proto_mark_it_and_say_so(void)
{
    firc_fakeip_t *f = new_pool();
    ASSERT(f != NULL);
    ASSERT(issue(f, "x.test", "01000000"));
    ASSERT(issue(f, "x.test", "02000000"));
    ASSERT(issue(f, "x.test", "03000000"));
    ASSERT(issue(f, "y.test", "02000000"));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_config_add_group(&cfg, pin_group(1, "one", "namespace", "test", "golden:3", "quic:1"));
    firc_config_add_group(&cfg, pin_group(2, "two", "namespace", "test", "golden:3", NULL));
    firc_config_add_group(&cfg, pin_group(3, "three", "domain", "other.test", "golden:9", NULL));
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL && snap->n_groups == 3);
    firc_pin_group_t groups[3] = {
        {snap->groups[0], "01000000", 1}, {snap->groups[1], "02000000", 1}, {snap->groups[2], "03000000", 4}};
    static firc_pin_table_t t[FIRC_KTCP_DEVICES];
    conflict_rec_t rec = {0};
    ASSERT_EQ(FIRC_OK, firc_pins_build(f, groups, 3, t, note_conflict, &rec, NULL));
    ASSERT_EQ_FMT((size_t)2, t[1].n, "%zu");
    ASSERT_STR_EQ("x.test", t[1].v[0].name);
    ASSERT_STR_EQ("golden:3", t[1].v[0].tcp);
    ASSERT_STR_EQ("!", t[1].v[0].quic);
    ASSERT_STR_EQ("y.test", t[1].v[1].name);
    ASSERT_STR_EQ("golden:3", t[1].v[1].tcp);
    ASSERT_STR_EQ("", t[1].v[1].quic);
    ASSERT_EQ_FMT((size_t)0, t[4].n, "%zu");
    ASSERT_EQ(1, rec.calls);
    ASSERT_EQ(1, rec.dev);
    ASSERT_STR_EQ("x.test", rec.name);
    ASSERT_STR_EQ("one=quic:1;two=;", rec.sides);
    ASSERT(rec.quic);
    free_tables(t);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(f);
    PASS();
}

static bool patch_says(firc_fakeip_t *f, const firc_pin_group_t *g, size_t n, uint8_t dev, const char *name,
                       firc_pin_table_t *t, conflict_rec_t *rec, const char *want)
{
    firc_ktcp_cmds_t c = {0};
    const char *names[] = {name};
    bool ok = firc_pins_patch(f, g, n, dev, names, 1, t, note_conflict, rec, &c) == FIRC_OK &&
              (want == NULL ? c.n_cmds == 0 : c.n_cmds == 1 && strcmp(c.text, want) == 0);
    firc_ktcp_cmds_free(&c);
    return ok;
}

static bool table_is(const firc_pin_table_t *t, const char *const *names, size_t n)
{
    if (t->n != n) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (strcmp(t->v[i].name, names[i]) != 0) { return false; }
    }
    return true;
}

TEST a_patch_keeps_one_name_in_order_and_merged(void)
{
    firc_fakeip_t *f = new_pool();
    ASSERT(f != NULL);
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_config_add_group(&cfg, pin_group(1, "one", "namespace", "test", "golden:3", NULL));
    firc_config_add_group(&cfg, pin_group(2, "two", "namespace", "test", NULL, NULL));
    firc_config_add_group(&cfg, pin_group(3, "three", "domain", "b.test", "golden:9", NULL));
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL && snap->n_groups == 3);
    firc_pin_group_t g[3] = {
        {snap->groups[0], "01000000", 1}, {snap->groups[1], "02000000", 1}, {snap->groups[2], "03000000", 4}};
    static firc_pin_table_t t[FIRC_KTCP_DEVICES];
    conflict_rec_t rec = {0};

    ASSERT(issue(f, "m.test", "01000000"));
    ASSERT(patch_says(f, g, 3, 1, "m.test", &t[1], &rec, "pins\nm.test tcp=golden:3\n\n"));
    ASSERT(issue(f, "a.test", "01000000"));
    ASSERT(patch_says(f, g, 3, 1, "a.test", &t[1], &rec, "pins\na.test tcp=golden:3\n\n"));
    ASSERT(issue(f, "z.test", "01000000"));
    ASSERT(patch_says(f, g, 3, 1, "z.test", &t[1], &rec, "pins\nz.test tcp=golden:3\n\n"));
    static const char *const amz[] = {"a.test", "m.test", "z.test"};
    ASSERT(table_is(&t[1], amz, 3));

    ASSERT(issue(f, "z.test", "03000000"));
    ASSERT(patch_says(f, g, 3, 1, "z.test", &t[1], &rec, NULL));
    ASSERT_EQ(0, rec.calls);

    ASSERT(issue(f, "m.test", "02000000"));
    ASSERT(patch_says(f, g, 3, 1, "m.test", &t[1], &rec, "pins\nm.test tcp=!\n\n"));
    ASSERT_EQ(1, rec.calls);
    ASSERT_STR_EQ("one=golden:3;two=;", rec.sides);
    ASSERT_FALSE(rec.quic);
    ASSERT_STR_EQ("!", t[1].v[1].tcp);
    ASSERT(patch_says(f, g, 3, 1, "m.test", &t[1], &rec, NULL));
    ASSERT(table_is(&t[1], amz, 3));

    ASSERT(patch_says(f, g, 3, 1, "q.test", &t[1], &rec, NULL));
    ASSERT(issue(f, "Bad_Name!", "01000000"));
    ASSERT(patch_says(f, g, 3, 1, "Bad_Name!", &t[1], &rec, NULL));
    ASSERT(table_is(&t[1], amz, 3));

    ASSERT(issue(f, "b.test", "03000000"));
    ASSERT(patch_says(f, g, 3, 4, "b.test", &t[4], &rec, "pins\nb.test tcp=golden:9\n\n"));
    ASSERT_EQ_FMT((size_t)1, t[4].n, "%zu");

    firc_fakeip_drop_group(f, "01000000", 1000);
    ASSERT(patch_says(f, g, 3, 1, "a.test", &t[1], &rec, "pins\na.test -\n\n"));
    static const char *const mz[] = {"m.test", "z.test"};
    ASSERT(table_is(&t[1], mz, 2));
    ASSERT(patch_says(f, g, 3, 1, "m.test", &t[1], &rec, "pins\nm.test -\n\n"));
    static const char *const z[] = {"z.test"};
    ASSERT(table_is(&t[1], z, 1));

    free_tables(t);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(f);
    PASS();
}

TEST a_batch_patch_withdraws_inserts_and_keeps_the_rest_in_one_frame(void)
{
    firc_fakeip_t *f = new_pool();
    ASSERT(f != NULL);
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_config_add_group(&cfg, pin_group(1, "one", "namespace", "test", "golden:3", NULL));
    firc_config_add_group(&cfg, pin_group(2, "two", "namespace", "test", NULL, NULL));
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL && snap->n_groups == 2);
    firc_pin_group_t g[2] = {{snap->groups[0], "01000000", 1}, {snap->groups[1], "02000000", 1}};
    static const char *const held[] = {"b.test", "d.test", "f.test", "h.test", "k.test"};
    for (size_t i = 0; i < 5; i++) { ASSERT(issue(f, held[i], "01000000")); }
    ASSERT(issue(f, "f.test", "02000000"));
    static firc_pin_table_t t[FIRC_KTCP_DEVICES];
    ASSERT_EQ(FIRC_OK, firc_pins_build(f, g, 2, t, NULL, NULL, NULL));
    static const char *const before[] = {"b.test", "d.test", "f.test", "h.test", "k.test"};
    ASSERT(table_is(&t[1], before, 5));
    ASSERT_STR_EQ("!", t[1].v[2].tcp);

    firc_fakeip_t *other = new_pool();
    ASSERT(other != NULL);
    for (size_t i = 0; i < 5; i++) {
        if (strcmp(held[i], "d.test") != 0 && strcmp(held[i], "k.test") != 0) { ASSERT(issue(other, held[i], "01000000")); }
    }
    ASSERT(issue(other, "a.test", "01000000"));
    ASSERT(issue(other, "e.test", "01000000"));
    ASSERT(issue(other, "z.test", "01000000"));
    const char *names[] = {"z.test", "k.test", "f.test", "a.test", "Bad!", "d.test", "e.test", "k.test", "q.test"};
    firc_ktcp_cmds_t c = {0};
    conflict_rec_t rec = {0};
    ASSERT_EQ(FIRC_OK, firc_pins_patch(other, g, 2, 1, names, 9, &t[1], note_conflict, &rec, &c));
    ASSERT_EQ_FMT((size_t)1, c.n_cmds, "%zu");
    ASSERT_STR_EQ("pins\na.test tcp=golden:3\nd.test -\ne.test tcp=golden:3\nf.test tcp=golden:3\nk.test -\n"
                  "z.test tcp=golden:3\n\n",
                  c.text);
    ASSERT_EQ(0, rec.calls);
    static const char *const after[] = {"a.test", "b.test", "e.test", "f.test", "h.test", "z.test"};
    ASSERT(table_is(&t[1], after, 6));
    ASSERT_STR_EQ("golden:3", t[1].v[3].tcp);
    firc_ktcp_cmds_free(&c);
    ASSERT_EQ(FIRC_OK, firc_pins_patch(other, g, 2, 1, names, 9, &t[1], note_conflict, &rec, &c));
    ASSERT_EQ_FMT((size_t)0, c.n_cmds, "%zu");
    ASSERT(table_is(&t[1], after, 6));
    firc_ktcp_cmds_free(&c);
    free_tables(t);
    firc_fakeip_free(other);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(f);
    PASS();
}

static firc_pin_row_t row(const char *name, const char *tcp, const char *quic)
{
    firc_pin_row_t r = {(char *)name, "", ""};
    snprintf(r.tcp, sizeof r.tcp, "%s", tcp);
    snprintf(r.quic, sizeof r.quic, "%s", quic);
    return r;
}

TEST the_diff_names_new_changed_and_gone_rows_only(void)
{
    firc_pin_row_t o[] = {row("a.test", "golden:3", ""), row("c.test", "", "quic:1"),
                          row("d.test", "golden:1", "quic:1"), row("x.test", "golden:1", "")};
    firc_pin_row_t n[] = {row("a.test", "golden:3", ""), row("b.test", "user:seven", ""),
                          row("c.test", "", "quic:2"), row("d.test", "golden:1", "")};
    firc_pin_table_t old = {o, 4, 0}, next = {n, 4, 0};
    firc_ktcp_cmds_t c = {0};
    ASSERT_EQ(FIRC_OK, firc_pins_diff(&old, &next, &c));
    ASSERT_EQ_FMT((size_t)1, c.n_cmds, "%zu");
    ASSERT_EQ_FMT((size_t)4, c.counts[0], "%zu");
    ASSERT_STR_EQ("pins\nb.test tcp=user:seven\nc.test quic=quic:2\nd.test tcp=golden:1\nx.test -\n\n", c.text);
    ASSERT_EQ_FMT(strlen(c.text), c.len, "%zu");
    firc_ktcp_cmds_free(&c);
    ASSERT_EQ(FIRC_OK, firc_pins_diff(&next, &next, &c));
    ASSERT_EQ_FMT((size_t)0, c.n_cmds, "%zu");
    ASSERT_EQ_FMT((size_t)0, c.len, "%zu");
    firc_ktcp_cmds_free(&c);
    firc_pin_table_t none = {NULL, 0, 0};
    ASSERT_EQ(FIRC_OK, firc_pins_diff(&none, &old, &c));
    ASSERT_STR_EQ("pins\na.test tcp=golden:3\nc.test quic=quic:1\nd.test tcp=golden:1 quic=quic:1\n"
                  "x.test tcp=golden:1\n\n",
                  c.text);
    firc_ktcp_cmds_free(&c);
    PASS();
}

TEST all_sends_pinall_then_pins_of_4096_lines(void)
{
    firc_pin_table_t none = {NULL, 0, 0};
    firc_ktcp_cmds_t c = {0};
    ASSERT_EQ(FIRC_OK, firc_pins_all(&none, &c));
    ASSERT_EQ_FMT((size_t)1, c.n_cmds, "%zu");
    ASSERT_EQ_FMT((size_t)0, c.counts[0], "%zu");
    ASSERT_STR_EQ("pinall\n\n", c.text);
    firc_ktcp_cmds_free(&c);

    static char names[4097][16];
    static firc_pin_row_t rows[4097];
    for (size_t i = 0; i < 4097; i++) {
        snprintf(names[i], sizeof names[i], "n%05zu.test", i);
        rows[i] = row(names[i], "golden:1", "quic:2");
    }
    firc_pin_table_t t = {rows, 4097, 0};
    ASSERT_EQ(FIRC_OK, firc_pins_all(&t, &c));
    ASSERT_EQ_FMT((size_t)2, c.n_cmds, "%zu");
    ASSERT_EQ_FMT((size_t)4096, c.counts[0], "%zu");
    ASSERT_EQ_FMT((size_t)1, c.counts[1], "%zu");
    ASSERT_EQ(0, strncmp(c.text, "pinall\nn00000.test tcp=golden:1 quic=quic:2\n", 44));
    const char *tail = "\n\npins\nn04096.test tcp=golden:1 quic=quic:2\n\n";
    ASSERT_STR_EQ(tail, c.text + c.len - strlen(tail));
    ASSERT_EQ_FMT((size_t)7 + 4096 * 37 + 1 + 5 + 37 + 1, c.len, "%zu");
    firc_ktcp_cmds_free(&c);
    PASS();
}

TEST find_reads_a_sorted_table(void)
{
    firc_pin_row_t r[] = {row("a.test", "golden:3", ""), row("c.test", "", "quic:1"), row("x.test", "!", "")};
    firc_pin_table_t t = {r, 3, 0};
    ASSERT_EQ(&r[0], firc_pin_table_find(&t, "a.test"));
    ASSERT_EQ(&r[2], firc_pin_table_find(&t, "x.test"));
    ASSERT_EQ(NULL, firc_pin_table_find(&t, "b.test"));
    firc_pin_table_t none = {NULL, 0, 0};
    ASSERT_EQ(NULL, firc_pin_table_find(&none, "a.test"));
    PASS();
}

TEST a_built_table_is_in_name_order(void)
{
    firc_fakeip_t *f = new_pool();
    ASSERT(f != NULL);
    static const char *const issued[] = {"b", "abcdefghz", "a0", "abcdefgh", "a", "ab", "abcdefgha", "a-"};
    for (size_t i = 0; i < 8; i++) { ASSERT(issue(f, issued[i], "01000000")); }
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_config_add_group(&cfg, pin_group(1, "g", "regex", ".*", "golden:3", NULL));
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    firc_pin_group_t groups[1] = {{snap->groups[0], "01000000", 1}};
    static firc_pin_table_t t[FIRC_KTCP_DEVICES];
    ASSERT_EQ(FIRC_OK, firc_pins_build(f, groups, 1, t, NULL, NULL, NULL));
    static const char *const sorted[] = {"a", "a-", "a0", "ab", "abcdefgh", "abcdefgha", "abcdefghz", "b"};
    ASSERT(table_is(&t[1], sorted, 8));
    free_tables(t);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(f);
    PASS();
}

typedef struct {
    size_t allocs, moved, cmds;
    char text[128];
} work_t;

static bool patch_work(firc_fakeip_t *f, const firc_pin_group_t *g, uint8_t dev, const char *name, firc_pin_table_t *t,
                       work_t *w)
{
    firc_ktcp_cmds_t c = {0};
    const char *names[] = {name};
    size_t allocs = g_allocs, moved = firc_pins_moved_for_test();
    bool ok = firc_pins_patch(f, g, 1, dev, names, 1, t, NULL, NULL, &c) == FIRC_OK;
    w->allocs = g_allocs - allocs;
    w->moved = firc_pins_moved_for_test() - moved;
    w->cmds = c.n_cmds;
    snprintf(w->text, sizeof w->text, "%s", c.text != NULL ? c.text : "");
    firc_ktcp_cmds_free(&c);
    return ok;
}

TEST a_patch_moves_rows_only_for_names_it_adds_or_removes(void)
{
    g_max_names = 2048;
    firc_fakeip_t *f = new_pool();
    g_max_names = 64;
    ASSERT(f != NULL);
    char name[32];
    for (size_t i = 0; i < 1000; i++) {
        snprintf(name, sizeof name, "n%04zu.test", i);
        ASSERT(issue(f, name, "01000000"));
    }
    firc_config_t cfg, cfg7;
    firc_config_init_defaults(&cfg);
    firc_config_init_defaults(&cfg7);
    firc_config_add_group(&cfg, pin_group(1, "one", "namespace", "test", "golden:3", NULL));
    firc_config_add_group(&cfg7, pin_group(1, "one", "namespace", "test", "golden:7", NULL));
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    firc_ruleset_snapshot_t *snap7 = firc_ruleset_snapshot_build(&cfg7);
    ASSERT(snap != NULL && snap7 != NULL);
    firc_pin_group_t g[1] = {{snap->groups[0], "01000000", 1}};
    firc_pin_group_t g7[1] = {{snap7->groups[0], "01000000", 1}};
    static firc_pin_table_t t[FIRC_KTCP_DEVICES];
    ASSERT_EQ(FIRC_OK, firc_pins_build(f, g, 1, t, NULL, NULL, NULL));
    ASSERT_EQ_FMT((size_t)1000, t[1].n, "%zu");
    const firc_pin_row_t *v = t[1].v;
    work_t w;

    ASSERT(patch_work(f, g, 1, "n0500.test", &t[1], &w));
    ASSERT_EQ_FMT((size_t)0, w.cmds, "%zu");
    ASSERT_EQ_FMT((size_t)0, w.moved, "%zu");
    ASSERT_EQ_FMT((size_t)0, w.allocs, "%zu");

    ASSERT(patch_work(f, g7, 1, "n0500.test", &t[1], &w));
    ASSERT_STR_EQ("pins\nn0500.test tcp=golden:7\n\n", w.text);
    ASSERT_EQ_FMT((size_t)0, w.moved, "%zu");
    ASSERT_EQ_FMT((size_t)2, w.allocs, "%zu");
    ASSERT_EQ(v, t[1].v);
    ASSERT_STR_EQ("golden:7", t[1].v[500].tcp);
    ASSERT_STR_EQ("n0500.test", t[1].v[500].name);

    ASSERT(issue(f, "b.test", "01000000"));
    ASSERT(patch_work(f, g, 1, "b.test", &t[1], &w));
    ASSERT_STR_EQ("pins\nb.test tcp=golden:3\n\n", w.text);
    ASSERT_EQ_FMT((size_t)1000, w.moved, "%zu");
    ASSERT_EQ_FMT((size_t)4, w.allocs, "%zu");
    ASSERT(issue(f, "a.test", "01000000"));
    ASSERT(patch_work(f, g, 1, "a.test", &t[1], &w));
    ASSERT_EQ_FMT((size_t)1001, w.moved, "%zu");
    ASSERT_EQ_FMT((size_t)3, w.allocs, "%zu");
    ASSERT_EQ_FMT((size_t)1002, t[1].n, "%zu");
    ASSERT_STR_EQ("a.test", t[1].v[0].name);
    ASSERT_STR_EQ("b.test", t[1].v[1].name);
    ASSERT_STR_EQ("n0000.test", t[1].v[2].name);
    ASSERT_STR_EQ("golden:7", t[1].v[502].tcp);

    firc_fakeip_drop_group(f, "01000000", 1000);
    ASSERT(patch_work(f, g, 1, "n0999.test", &t[1], &w));
    ASSERT_STR_EQ("pins\nn0999.test -\n\n", w.text);
    ASSERT_EQ_FMT((size_t)0, w.moved, "%zu");
    ASSERT_EQ_FMT((size_t)2, w.allocs, "%zu");
    ASSERT(patch_work(f, g, 1, "a.test", &t[1], &w));
    ASSERT_EQ_FMT((size_t)1000, w.moved, "%zu");
    ASSERT_EQ_FMT((size_t)1000, t[1].n, "%zu");
    ASSERT_STR_EQ("b.test", t[1].v[0].name);
    ASSERT_STR_EQ("n0998.test", t[1].v[999].name);

    free_tables(t);
    firc_ruleset_snapshot_free(snap);
    firc_ruleset_snapshot_free(snap7);
    firc_config_clear(&cfg);
    firc_config_clear(&cfg7);
    firc_fakeip_free(f);
    PASS();
}

TEST an_unchanged_answer_of_a_clashing_name_allocates_nothing(void)
{
    firc_fakeip_t *f = new_pool();
    ASSERT(f != NULL);
    ASSERT(issue(f, "x.test", "01000000"));
    ASSERT(issue(f, "x.test", "02000000"));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_config_add_group(&cfg, pin_group(1, "one", "namespace", "test", "golden:3", NULL));
    firc_config_add_group(&cfg, pin_group(2, "two", "namespace", "test", NULL, NULL));
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    firc_pin_group_t g[2] = {{snap->groups[0], "01000000", 1}, {snap->groups[1], "02000000", 1}};
    static firc_pin_table_t t[FIRC_KTCP_DEVICES];
    ASSERT_EQ(FIRC_OK, firc_pins_build(f, g, 2, t, NULL, NULL, NULL));
    ASSERT_STR_EQ("!", t[1].v[0].tcp);
    conflict_rec_t rec = {0};
    firc_ktcp_cmds_t c = {0};
    const char *names[] = {"x.test"};
    size_t allocs = g_allocs;
    ASSERT_EQ(FIRC_OK, firc_pins_patch(f, g, 2, 1, names, 1, &t[1], note_conflict, &rec, &c));
    ASSERT_EQ_FMT((size_t)0, g_allocs - allocs, "%zu");
    ASSERT_EQ(1, rec.calls);
    ASSERT_STR_EQ("one=golden:3;two=;", rec.sides);
    ASSERT_EQ_FMT((size_t)0, c.n_cmds, "%zu");
    free_tables(t);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(f);
    PASS();
}

TEST a_table_grown_one_name_at_a_time_doubles_its_room(void)
{
    g_max_names = 2048;
    firc_fakeip_t *f = new_pool();
    g_max_names = 64;
    ASSERT(f != NULL);
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_config_add_group(&cfg, pin_group(1, "one", "namespace", "test", "golden:3", NULL));
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    firc_pin_group_t g[1] = {{snap->groups[0], "01000000", 1}};
    static firc_pin_table_t t[FIRC_KTCP_DEVICES];
    size_t allocs = 0, moved = 0;
    char name[32];
    for (size_t i = 0; i < 1000; i++) {
        snprintf(name, sizeof name, "n%04zu.test", i);
        ASSERT(issue(f, name, "01000000"));
        work_t w;
        ASSERT(patch_work(f, g, 1, name, &t[1], &w));
        ASSERT_EQ_FMT((size_t)1, w.cmds, "%zu");
        allocs += w.allocs;
        moved += w.moved;
    }
    ASSERT_EQ_FMT((size_t)1000, t[1].n, "%zu");
    ASSERT_EQ_FMT((size_t)0, moved, "%zu");
    ASSERT_EQ_FMT((size_t)(1000 * 3 + 7), allocs, "%zu");
    free_tables(t);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    firc_fakeip_free(f);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(the_name_grammar_is_tunvless_s);
    RUN_TEST(a_name_outside_the_grammar_is_left_out_of_the_table);
    RUN_TEST(groups_that_differ_on_a_proto_mark_it_and_say_so);
    RUN_TEST(a_patch_keeps_one_name_in_order_and_merged);
    RUN_TEST(a_batch_patch_withdraws_inserts_and_keeps_the_rest_in_one_frame);
    RUN_TEST(the_diff_names_new_changed_and_gone_rows_only);
    RUN_TEST(all_sends_pinall_then_pins_of_4096_lines);
    RUN_TEST(find_reads_a_sorted_table);
    RUN_TEST(a_built_table_is_in_name_order);
    RUN_TEST(a_patch_moves_rows_only_for_names_it_adds_or_removes);
    RUN_TEST(a_table_grown_one_name_at_a_time_doubles_its_room);
    RUN_TEST(an_unchanged_answer_of_a_clashing_name_allocates_nothing);
    GREATEST_MAIN_END();
}
