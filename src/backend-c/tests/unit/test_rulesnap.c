#include "greatest.h"

#include "firc/rulesnap.h"
#include "firc/hosts.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "firc/log.h"
#include "test_group_lists_util.h"

static firc_config_t make_cfg(void)
{
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    return cfg;
}

static firc_group_t *make_group(firc_id_t id, const char *name, bool enable)
{
    firc_group_t *g = firc_group_new();
    g->id = id;
    firc_strset(&g->name, name);
    g->enable = enable;
    return g;
}

static firc_rule_t *make_rule(firc_id_t id, const char *type, const char *rule,
                            bool enable)
{
    firc_rule_t *r = firc_rule_new();
    r->id = id;
    firc_rule_set_type(r, type);
    firc_strset(&r->rule, rule);
    r->enable = enable;
    return r;
}

static void add_entry(char ***list, size_t *n, const char *entry)
{
    char **grown = realloc(*list, (*n + 1) * sizeof(char *));
    if (grown == NULL) { abort(); }
    *list = grown;
    grown[(*n)++] = strdup(entry);
}

static firc_group_t *shared_group(firc_config_t *cfg, uint8_t id, const char *name, bool rule_on)
{
    firc_group_t *g = make_group((firc_id_t){{id, 0, 0, 0}}, name, true);
    firc_group_add_rule(g, make_rule((firc_id_t){{id, 1, 0, 0}}, "namespace", "shared.test", rule_on));
    firc_config_add_group(cfg, g);
    return g;
}

static firc_rule_t *pin_rule(uint8_t id, const char *type, const char *text, const char *tcp, const char *quic,
                             bool enable)
{
    firc_rule_t *r = make_rule((firc_id_t){{9, id, 0, 0}}, type, text, enable);
    if (tcp != NULL) { r->strategy_tcp = strdup(tcp); }
    if (quic != NULL) { r->strategy_quic = strdup(quic); }
    return r;
}

static const firc_group_snapshot_t *only_group(firc_config_t *cfg, firc_group_t *g, firc_ruleset_snapshot_t **snap)
{
    firc_config_add_group(cfg, g);
    *snap = firc_ruleset_snapshot_build(cfg);
    return *snap != NULL && (*snap)->n_groups == 1 ? (*snap)->groups[0] : NULL;
}

TEST an_unpinned_rule_above_a_pinned_one_exempts_its_names(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(1, "domain", "www.example.com", NULL, NULL, true));
    firc_group_add_rule(g, pin_rule(2, "namespace", "example.com", "golden:3", NULL, true));
    firc_ruleset_snapshot_t *snap = NULL;
    const firc_group_snapshot_t *gs = only_group(&cfg, g, &snap);
    ASSERT(gs != NULL);
    ASSERT(firc_ruleset_snapshot_pinned(snap));
    const char *tcp = "x", *quic = "x";
    ASSERT_FALSE(firc_group_snapshot_pin(gs, "www.example.com", &tcp, &quic));
    ASSERT(firc_group_snapshot_pin(gs, "a.example.com", &tcp, &quic));
    ASSERT_STR_EQ("golden:3", tcp);
    ASSERT_EQ(NULL, quic);
    ASSERT_FALSE(firc_group_snapshot_pin(gs, "other.test", &tcp, &quic));
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

static bool id_is(const firc_id_t *got, uint8_t a, uint8_t b)
{
    return got != NULL && firc_id_equal(*got, (firc_id_t){{a, b, 0, 0}});
}

TEST the_finder_names_the_first_enabled_name_rule_that_takes_a_name(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(1, "subnet", "10.0.0.0/8", NULL, NULL, true));
    firc_group_add_rule(g, pin_rule(2, "domain", "x.test", NULL, NULL, false));
    firc_group_add_rule(g, pin_rule(3, "namespace", "test", NULL, NULL, true));
    firc_group_add_rule(g, pin_rule(4, "domain", "x.test", NULL, NULL, true));
    firc_group_add_rule(g, pin_rule(5, "regex", "^r[0-9]+\\.other$", NULL, NULL, true));
    firc_ruleset_snapshot_t *snap = NULL;
    const firc_group_snapshot_t *gs = only_group(&cfg, g, &snap);
    ASSERT(gs != NULL);
    ASSERT_EQ_FMT((size_t)0, gs->n_pins, "%zu");
    firc_rule_finder_t f;
    firc_rule_finder_init(&f, g, gs);
    ASSERT(id_is(firc_rule_finder_first(&f, "x.test"), 9, 3));
    ASSERT(id_is(firc_rule_finder_first(&f, "y.test"), 9, 3));
    ASSERT(id_is(firc_rule_finder_first(&f, "r12.other"), 9, 5));
    ASSERT_EQ(NULL, firc_rule_finder_first(&f, "x.other"));
    firc_rule_finder_free(&f);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_dscp_rule_is_no_name_for_a_pin_to_judge(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(1, "dscp", "46", NULL, NULL, true));
    firc_group_add_rule(g, pin_rule(2, "domain", "x.test", "golden:3", NULL, true));
    firc_ruleset_snapshot_t *snap = NULL;
    const firc_group_snapshot_t *gs = only_group(&cfg, g, &snap);
    ASSERT(gs != NULL);
    ASSERT_EQ_FMT((size_t)1, gs->n_pins, "%zu");
    ASSERT_STR_EQ("x.test", gs->pins[0].text);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST the_finder_reads_a_pinned_group_from_its_snapshot(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(1, "domain", "www.example.com", NULL, NULL, true));
    firc_group_add_rule(g, pin_rule(2, "namespace", "example.com", "golden:3", NULL, true));
    firc_ruleset_snapshot_t *snap = NULL;
    const firc_group_snapshot_t *gs = only_group(&cfg, g, &snap);
    ASSERT(gs != NULL);
    firc_rule_finder_t f;
    firc_rule_finder_init(&f, NULL, gs);
    ASSERT(id_is(firc_rule_finder_first(&f, "www.example.com"), 9, 1));
    ASSERT(id_is(firc_rule_finder_first(&f, "a.example.com"), 9, 2));
    ASSERT_EQ(NULL, firc_rule_finder_first(&f, "other.test"));
    firc_rule_finder_free(&f);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_pinned_rule_above_an_unpinned_one_takes_every_name(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(2, "namespace", "example.com", "golden:3", NULL, true));
    firc_group_add_rule(g, pin_rule(1, "domain", "www.example.com", NULL, NULL, true));
    firc_ruleset_snapshot_t *snap = NULL;
    const firc_group_snapshot_t *gs = only_group(&cfg, g, &snap);
    ASSERT(gs != NULL);
    const char *tcp = NULL, *quic = NULL;
    ASSERT(firc_group_snapshot_pin(gs, "www.example.com", &tcp, &quic));
    ASSERT_STR_EQ("golden:3", tcp);
    tcp = NULL;
    ASSERT(firc_group_snapshot_pin(gs, "a.example.com", &tcp, &quic));
    ASSERT_STR_EQ("golden:3", tcp);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_list_rule_neither_decides_nor_exempts(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(2, "domain", "example.com", NULL, "quic:2", true));
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "https://lists.test/l.txt");
    firc_sub_rules_push(&g->lists[0]->rules, "example.com", FIRC_RULE_NAMESPACE, true, (firc_id_t){{9, 9, 0, 0}});
    firc_ruleset_snapshot_t *snap = NULL;
    const firc_group_snapshot_t *gs = only_group(&cfg, g, &snap);
    ASSERT(gs != NULL);
    const char *tcp = "x", *quic = NULL;
    ASSERT(firc_group_snapshot_pin(gs, "example.com", &tcp, &quic));
    ASSERT_EQ(NULL, tcp);
    ASSERT_STR_EQ("quic:2", quic);
    ASSERT(firc_matcher_match(gs->matcher, "b.example.com"));
    ASSERT_FALSE(firc_group_snapshot_pin(gs, "b.example.com", &tcp, &quic));
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_disabled_pinned_rule_decides_nothing(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(1, "domain", "x.test", "golden:3", NULL, false));
    firc_group_add_rule(g, pin_rule(2, "namespace", "x.test", NULL, "quic:2", true));
    firc_ruleset_snapshot_t *snap = NULL;
    const firc_group_snapshot_t *gs = only_group(&cfg, g, &snap);
    ASSERT(gs != NULL);
    const char *tcp = "x", *quic = NULL;
    ASSERT(firc_group_snapshot_pin(gs, "x.test", &tcp, &quic));
    ASSERT_EQ(NULL, tcp);
    ASSERT_STR_EQ("quic:2", quic);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);

    firc_config_t off = make_cfg();
    firc_group_t *h = make_group((firc_id_t){{2, 0, 0, 0}}, "h", true);
    firc_group_add_rule(h, pin_rule(3, "domain", "x.test", "golden:3", NULL, false));
    firc_group_add_rule(h, pin_rule(4, "domain", "y.test", NULL, NULL, true));
    const firc_group_snapshot_t *hs = only_group(&off, h, &snap);
    ASSERT(hs != NULL);
    ASSERT_FALSE(firc_ruleset_snapshot_pinned(snap));
    ASSERT_FALSE(firc_group_snapshot_pin(hs, "x.test", &tcp, &quic));
    ASSERT_EQ_FMT((size_t)0, hs->n_pins, "%zu");
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&off);
    PASS();
}

typedef struct {
    const char *exempt;
    const char *type;
    const char *tcp;
    const char *quic;
    const char *plain;
    bool extra;
} pins_shape_t;

static firc_ruleset_snapshot_t *shaped(pins_shape_t s, firc_config_t *cfg)
{
    *cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(1, "domain", s.exempt, NULL, NULL, true));
    firc_group_add_rule(g, pin_rule(2, s.type, "example.com", s.tcp, s.quic, true));
    firc_config_add_group(cfg, g);
    firc_group_t *h = make_group((firc_id_t){{2, 0, 0, 0}}, "h", true);
    firc_group_add_rule(h, make_rule((firc_id_t){{2, 1, 0, 0}}, "namespace", s.plain, true));
    firc_config_add_group(cfg, h);
    if (s.extra) { firc_config_add_group(cfg, make_group((firc_id_t){{3, 0, 0, 0}}, "x", true)); }
    return firc_ruleset_snapshot_build(cfg);
}

static bool same_as_base(pins_shape_t s)
{
    static const pins_shape_t base = {"www.example.com", "namespace", "golden:3", "quic:1", "plain.test", false};
    firc_config_t ca, cb;
    firc_ruleset_snapshot_t *a = shaped(base, &ca);
    firc_ruleset_snapshot_t *b = shaped(s, &cb);
    bool same = a != NULL && b != NULL && firc_ruleset_snapshot_pins_same(a, b);
    firc_ruleset_snapshot_free(a);
    firc_ruleset_snapshot_free(b);
    firc_config_clear(&ca);
    firc_config_clear(&cb);
    return same;
}

TEST pins_compare_on_what_decides_a_name_and_nothing_else(void)
{
    ASSERT(same_as_base((pins_shape_t){"www.example.com", "namespace", "golden:3", "quic:1", "plain.test", false}));
    ASSERT(same_as_base((pins_shape_t){"www.example.com", "namespace", "golden:3", "quic:1", "other.test", false}));
    ASSERT_FALSE(same_as_base((pins_shape_t){"m.example.com", "namespace", "golden:3", "quic:1", "plain.test", false}));
    ASSERT_FALSE(same_as_base((pins_shape_t){"www.example.com", "domain", "golden:3", "quic:1", "plain.test", false}));
    ASSERT_FALSE(same_as_base((pins_shape_t){"www.example.com", "namespace", "golden:4", "quic:1", "plain.test", false}));
    ASSERT_FALSE(same_as_base((pins_shape_t){"www.example.com", "namespace", "golden:3", NULL, "plain.test", false}));
    ASSERT_FALSE(same_as_base((pins_shape_t){"www.example.com", "namespace", "golden:3", "quic:1", "plain.test", true}));
    ASSERT(firc_ruleset_snapshot_pins_same(NULL, NULL));
    PASS();
}

TEST an_empty_strategy_text_is_no_pin(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, pin_rule(1, "domain", "x.test", "", "", true));
    firc_ruleset_snapshot_t *snap = NULL;
    const firc_group_snapshot_t *gs = only_group(&cfg, g, &snap);
    ASSERT(gs != NULL);
    ASSERT_FALSE(firc_ruleset_snapshot_pinned(snap));
    const char *tcp = NULL, *quic = NULL;
    ASSERT_FALSE(firc_group_snapshot_pin(gs, "x.test", &tcp, &quic));
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the boot wait for the device map kept when no enabled group selects devices, or skipped when one does. */
TEST only_an_enabled_group_with_a_selector_needs_the_device_map(void)
{
    firc_config_t cfg = make_cfg();
    bool none = firc_config_selects_devices(&cfg);
    firc_group_t *open = make_group((firc_id_t){{1, 0, 0, 0}}, "open", true);
    firc_config_add_group(&cfg, open);
    bool open_only = firc_config_selects_devices(&cfg);
    firc_group_t *off = make_group((firc_id_t){{2, 0, 0, 0}}, "off", false);
    add_entry(&off->devices.allow, &off->devices.n_allow, "policy:Kids");
    firc_config_add_group(&cfg, off);
    bool off_only = firc_config_selects_devices(&cfg);
    firc_group_t *deny = make_group((firc_id_t){{3, 0, 0, 0}}, "deny", true);
    add_entry(&deny->devices.deny, &deny->devices.n_deny, "192.168.0.5");
    firc_config_add_group(&cfg, deny);
    bool with_deny = firc_config_selects_devices(&cfg);
    firc_config_clear(&cfg);
    ASSERT_FALSE(none);
    ASSERT_FALSEm("a group without a selector", open_only);
    ASSERT_FALSEm("a selector on a disabled group", off_only);
    ASSERTm("a deny entry", with_deny);
    PASS();
}

/* Catches: an allow entry not counted. */
TEST an_allow_entry_needs_the_device_map(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "kids", true);
    add_entry(&g->devices.allow, &g->devices.n_allow, "mac:aa:bb:cc:dd:ee:ff");
    firc_config_add_group(&cfg, g);
    bool need = firc_config_selects_devices(&cfg);
    firc_config_clear(&cfg);
    ASSERT(need);
    PASS();
}

static firc_ip_t client_at(const char *text)
{
    firc_ip_t c = {{0}, 4};
    if (inet_pton(AF_INET, text, c.b) != 1) { abort(); }
    return c;
}

static const char *owner_for(const firc_ruleset_snapshot_t *snap, const char *client)
{
    firc_ip_t c = client_at(client);
    const firc_group_snapshot_t *g =
        firc_ruleset_snapshot_owner(snap, "x.shared.test", &c, NULL, NULL, NULL, NULL);
    return g != NULL ? g->name : "-";
}

static bool in_kids(const char *policy, const firc_ip_t *client, void *ud)
{
    (void)ud;
    return strcmp(policy, "Kids") == 0 && client->b[3] == 5;
}

/* Catches: the owner chosen by the device first, so a scoped group below takes an unscoped upper group's devices. */
TEST an_unscoped_upper_group_owns_every_device(void)
{
    firc_config_t cfg = make_cfg();
    shared_group(&cfg, 1, "upper", true);
    firc_group_t *lower = shared_group(&cfg, 2, "lower", true);
    add_entry(&lower->devices.allow, &lower->devices.n_allow, "192.168.1.5");
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_STR_EQ("upper", owner_for(snap, "192.168.1.5"));
    ASSERT_STR_EQ("upper", owner_for(snap, "192.168.1.9"));
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the first matching group kept for a device its selector turns away, or the search stopping there. */
TEST disjoint_selectors_split_one_name(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *upper = shared_group(&cfg, 1, "upper", true);
    add_entry(&upper->devices.allow, &upper->devices.n_allow, "192.168.1.5");
    firc_group_t *lower = shared_group(&cfg, 2, "lower", true);
    add_entry(&lower->devices.allow, &lower->devices.n_allow, "192.168.1.9");
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_STR_EQ("upper", owner_for(snap, "192.168.1.5"));
    ASSERT_STR_EQ("lower", owner_for(snap, "192.168.1.9"));
    ASSERT_STR_EQm("a device neither admits has no owner", "-", owner_for(snap, "192.168.1.7"));
    firc_ip_t stranger = client_at("192.168.1.7");
    const firc_group_snapshot_t *first = NULL;
    ASSERT_EQ(NULL, firc_ruleset_snapshot_owner(snap, "x.shared.test", &stranger, NULL, NULL, NULL, &first));
    ASSERTm("the first matching group is still named", first != NULL && strcmp(first->name, "upper") == 0);
    ASSERT_EQ(NULL, firc_ruleset_snapshot_owner(snap, "x.other.test", &stranger, NULL, NULL, NULL, &first));
    ASSERT_EQm("no match names no group", NULL, first);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a query without a client address given no owner instead of the first matching group. */
TEST a_query_without_a_client_goes_to_the_first_matching_group(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *upper = shared_group(&cfg, 1, "upper", true);
    add_entry(&upper->devices.allow, &upper->devices.n_allow, "192.168.1.5");
    shared_group(&cfg, 2, "lower", true);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    const firc_group_snapshot_t *g =
        firc_ruleset_snapshot_owner(snap, "x.shared.test", NULL, NULL, NULL, NULL, NULL);
    ASSERT(g != NULL);
    ASSERT_STR_EQ("upper", g->name);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a deny entry in the upper group read as the end of the search. */
TEST a_deny_in_the_upper_group_passes_that_device_down(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *upper = shared_group(&cfg, 1, "upper", true);
    add_entry(&upper->devices.deny, &upper->devices.n_deny, "192.168.1.5");
    shared_group(&cfg, 2, "lower", true);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_STR_EQ("lower", owner_for(snap, "192.168.1.5"));
    ASSERT_STR_EQ("upper", owner_for(snap, "192.168.1.9"));
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a disabled rule or a disabled group still taking the name. */
TEST a_disabled_rule_or_group_is_skipped(void)
{
    firc_config_t cfg = make_cfg();
    shared_group(&cfg, 1, "rule-off", false);
    firc_group_t *off = shared_group(&cfg, 2, "group-off", true);
    off->enable = false;
    shared_group(&cfg, 3, "lower", true);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_STR_EQ("lower", owner_for(snap, "192.168.1.5"));
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the selector asked without the caller's policy resolver. */
TEST a_policy_entry_is_resolved_by_the_callers_resolver(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *upper = shared_group(&cfg, 1, "upper", true);
    add_entry(&upper->devices.allow, &upper->devices.n_allow, "policy:Kids");
    shared_group(&cfg, 2, "lower", true);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    firc_ip_t kid = client_at("192.168.1.5"), other = client_at("192.168.1.9");
    const firc_group_snapshot_t *g = firc_ruleset_snapshot_owner(snap, "x.shared.test", &kid, in_kids, NULL, NULL, NULL);
    ASSERT(g != NULL && strcmp(g->name, "upper") == 0);
    g = firc_ruleset_snapshot_owner(snap, "x.shared.test", &other, in_kids, NULL, NULL, NULL);
    ASSERT(g != NULL && strcmp(g->name, "lower") == 0);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST disabled_group_excluded(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g1 = make_group((firc_id_t){{1, 0, 0, 0}}, "on", true);
    firc_group_add_rule(g1, make_rule((firc_id_t){{1, 1, 0, 0}}, "domain",
                                    "a.example.com", true));
    firc_group_t *g2 = make_group((firc_id_t){{2, 0, 0, 0}}, "off", false);
    firc_group_add_rule(g2, make_rule((firc_id_t){{2, 1, 0, 0}}, "domain",
                                    "b.example.com", true));
    firc_config_add_group(&cfg, g1);
    firc_config_add_group(&cfg, g2);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT_EQ(1u, (unsigned)snap->n_groups);
    ASSERT_STR_EQ("on", snap->groups[0]->name);

    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST disabled_rule_excluded_from_matcher(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, make_rule((firc_id_t){{1, 1, 0, 0}}, "domain",
                                   "enabled.example.com", true));
    firc_group_add_rule(g, make_rule((firc_id_t){{1, 2, 0, 0}}, "domain",
                                   "disabled.example.com", false));
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_EQ(1u, (unsigned)snap->n_groups);
    ASSERT(firc_matcher_match(snap->groups[0]->matcher, "enabled.example.com"));
    ASSERT_FALSE(
        firc_matcher_match(snap->groups[0]->matcher, "disabled.example.com"));

    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST multiple_groups_independently_match(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g1 = make_group((firc_id_t){{1, 0, 0, 0}}, "g1", true);
    firc_group_add_rule(
        g1, make_rule((firc_id_t){{1, 1, 0, 0}}, "namespace", "example.com",
                      true));
    firc_group_t *g2 = make_group((firc_id_t){{2, 0, 0, 0}}, "g2", true);
    firc_group_add_rule(
        g2, make_rule((firc_id_t){{2, 1, 0, 0}}, "wildcard", "*.example.com",
                      true));
    firc_config_add_group(&cfg, g1);
    firc_config_add_group(&cfg, g2);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_EQ(2u, (unsigned)snap->n_groups);
    int matched = 0;
    for (size_t i = 0; i < snap->n_groups; i++) {
        if (firc_matcher_match(snap->groups[i]->matcher, "sub.example.com")) {
            matched++;
        }
    }
    ASSERT_EQ(2, matched);

    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Pushes a rule into a group's list by hand, as a sync would install it. */
static void add_group_list_rule(firc_group_t *g, firc_id_t id, const char *type, const char *rule,
                                bool enable)
{
    if (g->n_lists == 0) {
        test_group_set_list(g);
    }
    firc_sub_rules_push(&g->lists[0]->rules, rule, type, enable, id);
}

/* Catches: a refcount that frees the snapshot under its second holder, or leaks it (under sanitize). */
TEST a_snapshot_with_two_holders_outlives_the_first_free(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{9, 0, 0, 0}}, "g1", true);
    add_group_list_rule(g, (firc_id_t){{9, 1, 0, 0}}, "domain", "sub.example.com", true);
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    firc_ruleset_snapshot_t *other = firc_ruleset_snapshot_ref(snap);
    ASSERT(other == snap);
    firc_ruleset_snapshot_free(snap);
    ASSERT(firc_ruleset_snapshot_owner(other, "sub.example.com", NULL, NULL, NULL, NULL, NULL) != NULL);
    firc_ruleset_snapshot_free(other);

    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a list rule not taking config-order priority like a hand rule. */
TEST a_list_group_above_a_manual_group_owns_a_shared_name(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *lg = make_group((firc_id_t){{1, 0, 0, 0}}, "list_group", true);
    add_group_list_rule(lg, (firc_id_t){{1, 1, 0, 0}}, FIRC_RULE_NAMESPACE, "shared.example", true);
    firc_config_add_group(&cfg, lg);

    firc_group_t *mg = make_group((firc_id_t){{2, 0, 0, 0}}, "manual_group", true);
    firc_group_add_rule(mg, make_rule((firc_id_t){{2, 1, 0, 0}}, FIRC_RULE_DOMAIN, "shared.example", true));
    firc_config_add_group(&cfg, mg);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    const firc_group_snapshot_t *owner =
        firc_ruleset_snapshot_owner(snap, "shared.example", NULL, NULL, NULL, NULL, NULL);
    ASSERT(owner != NULL);
    ASSERT(firc_id_equal(lg->id, owner->id));

    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_manual_group_above_a_list_group_owns_a_shared_name(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *mg = make_group((firc_id_t){{1, 0, 0, 0}}, "manual_group", true);
    firc_group_add_rule(mg, make_rule((firc_id_t){{1, 1, 0, 0}}, FIRC_RULE_DOMAIN, "shared.example", true));
    firc_config_add_group(&cfg, mg);

    firc_group_t *lg = make_group((firc_id_t){{2, 0, 0, 0}}, "list_group", true);
    add_group_list_rule(lg, (firc_id_t){{2, 1, 0, 0}}, FIRC_RULE_NAMESPACE, "shared.example", true);
    firc_config_add_group(&cfg, lg);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    const firc_group_snapshot_t *owner =
        firc_ruleset_snapshot_owner(snap, "shared.example", NULL, NULL, NULL, NULL, NULL);
    ASSERT(owner != NULL);
    ASSERT(firc_id_equal(mg->id, owner->id));

    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a group's hand and list rules building two entries instead of one. */
TEST a_hand_rule_and_a_list_rule_of_one_group_give_one_owner(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_add_rule(g, make_rule((firc_id_t){{1, 1, 0, 0}}, FIRC_RULE_DOMAIN, "a.example", true));
    add_group_list_rule(g, (firc_id_t){{1, 2, 0, 0}}, FIRC_RULE_DOMAIN, "b.example", true);
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_EQ_FMTm("one entry for the group, not two", (size_t)1, snap->n_groups, "%zu");
    const firc_group_snapshot_t *owner_a =
        firc_ruleset_snapshot_owner(snap, "a.example", NULL, NULL, NULL, NULL, NULL);
    const firc_group_snapshot_t *owner_b =
        firc_ruleset_snapshot_owner(snap, "b.example", NULL, NULL, NULL, NULL, NULL);
    ASSERT(owner_a != NULL);
    ASSERT(owner_b != NULL);
    ASSERT(firc_id_equal(g->id, owner_a->id));
    ASSERT(firc_id_equal(g->id, owner_b->id));

    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the snapshot reading only a group's first list. */
TEST a_name_of_the_second_list_belongs_to_the_group(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_list_t *l0 = test_group_set_list(g);
    firc_group_list_t *l1 = test_group_add_list_at(g, "http://t.example/1");
    ASSERT(l0 != NULL && l1 != NULL);
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&l0->rules, "a.com", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 1, 0, 0}}));
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&l1->rules, "b.com", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 2, 0, 0}}));
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    const firc_group_snapshot_t *owner = firc_ruleset_snapshot_owner(snap, "b.com", NULL, NULL, NULL, NULL, NULL);
    ASSERT(owner != NULL);
    ASSERT(firc_id_equal(g->id, owner->id));
    ASSERT(firc_ruleset_snapshot_owner(snap, "a.com", NULL, NULL, NULL, NULL, NULL) != NULL);
    ASSERT(firc_ruleset_snapshot_owner(snap, "c.com", NULL, NULL, NULL, NULL, NULL) == NULL);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a disabled rule of one list taking the same name from another list. */
TEST a_disabled_rule_of_one_list_leaves_the_other(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_list_t *l0 = test_group_set_list(g);
    firc_group_list_t *l1 = test_group_add_list_at(g, "http://t.example/1");
    ASSERT(l0 != NULL && l1 != NULL);
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&l0->rules, "c.com", FIRC_RULE_DOMAIN, false, (firc_id_t){{1, 1, 0, 0}}));
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&l1->rules, "c.com", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 2, 0, 0}}));
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(firc_ruleset_snapshot_owner(snap, "c.com", NULL, NULL, NULL, NULL, NULL) != NULL);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a list that failed its fetch keeping the snapshot provisional for good. */
TEST a_failed_list_does_not_keep_the_snapshot_provisional(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_list_t *l0 = test_group_set_list(g);
    firc_group_list_t *l1 = test_group_add_list_at(g, "http://t.example/1");
    ASSERT(l0 != NULL && l1 != NULL);
    l0->has_body_hash = true;
    l1->failed_fetches = 1;
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_FALSE(snap->provisional);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: only the first list deciding whether the snapshot is provisional. */
TEST an_untried_list_keeps_it_provisional(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_group_list_t *l0 = test_group_set_list(g);
    firc_group_list_t *l1 = test_group_add_list_at(g, "http://t.example/1");
    ASSERT(l0 != NULL && l1 != NULL);
    l0->has_body_hash = true;
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap->provisional);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a list group without a body not making the snapshot provisional. */
TEST a_list_group_without_a_body_makes_the_snapshot_provisional(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    test_group_set_list(g);
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERTm("no body hash yet: a name this list would route still passes today", snap->provisional);
    firc_ruleset_snapshot_free(snap);

    g->lists[0]->has_body_hash = true;
    snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_FALSEm("a list is in: nothing left to be provisional about", snap->provisional);
    firc_ruleset_snapshot_free(snap);

    g->lists[0]->has_body_hash = false;
    g->enable = false;
    snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_FALSEm("a disabled group can never route; its missing list is moot", snap->provisional);
    firc_ruleset_snapshot_free(snap);

    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a list group without an interface left out of the names. */
TEST a_list_group_without_an_interface_still_takes_its_names(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    ASSERT_EQ_FMTm("no interface set", (size_t)0, strlen(g->iface != NULL ? g->iface : ""), "%zu");
    add_group_list_rule(g, (firc_id_t){{1, 1, 0, 0}}, FIRC_RULE_DOMAIN, "list.example", true);
    firc_config_add_group(&cfg, g);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT_EQ_FMT((size_t)1, snap->n_groups, "%zu");
    ASSERT(firc_matcher_match(snap->groups[0]->matcher, "list.example"));

    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST empty_config_yields_empty_snapshot(void)
{
    firc_config_t cfg = make_cfg();
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT_EQ(0u, (unsigned)snap->n_groups);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the last matching group, or any, owning a name instead of the first in config order. */
TEST the_first_group_in_config_order_owns_the_name(void)
{
    firc_config_t cfg = make_cfg();

    firc_group_t *first = make_group((firc_id_t){{0x11, 0, 0, 0}}, "first", true);
    firc_group_add_rule(first, make_rule((firc_id_t){{0xaa, 0, 0, 0}}, FIRC_RULE_NAMESPACE, "example.com", true));
    firc_config_add_group(&cfg, first);

    firc_group_t *second = make_group((firc_id_t){{0x22, 0, 0, 0}}, "second", true);
    firc_group_add_rule(second, make_rule((firc_id_t){{0xbb, 0, 0, 0}}, FIRC_RULE_WILDCARD, "*.example.com", true));
    firc_config_add_group(&cfg, second);

    firc_group_t *third = make_group((firc_id_t){{0x33, 0, 0, 0}}, "third", true);
    firc_group_add_rule(third, make_rule((firc_id_t){{0xcc, 0, 0, 0}}, FIRC_RULE_DOMAIN, "other.test", true));
    firc_config_add_group(&cfg, third);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);

    const firc_group_snapshot_t *w =
        firc_ruleset_snapshot_owner(snap, "www.example.com", NULL, NULL, NULL, NULL, NULL);
    ASSERT(w != NULL);
    ASSERT_STR_EQm("the earlier group wins, not the later one", "first", w->name);

    w = firc_ruleset_snapshot_owner(snap, "other.test", NULL, NULL, NULL, NULL, NULL);
    ASSERT(w != NULL);
    ASSERT_STR_EQ("third", w->name);

    ASSERT_EQ(NULL, firc_ruleset_snapshot_owner(snap, "unmatched.invalid", NULL, NULL, NULL, NULL, NULL));

    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a rule the config load already reported said again at every rebuild, or one that does not compile taking the rest of its group with it. */
TEST a_rule_that_cannot_compile_is_skipped_quietly_at_rebuild(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "vpn", true);
    firc_group_add_rule(g, make_rule((firc_id_t){{1, 1, 0, 0}}, "regex", "^[a-z", true));
    firc_group_add_rule(g, make_rule((firc_id_t){{1, 2, 0, 0}}, "regex", "^(unclosed", true));
    firc_group_add_rule(g, make_rule((firc_id_t){{1, 3, 0, 0}}, "domain", "ok.example.com", true));
    firc_config_add_group(&cfg, g);

    for (int pass = 0; pass < 2; pass++) {
        int fds[2];
        ASSERT_EQ(0, pipe(fds));
        firc_log_set_output_floor(FIRC_LOG_INFO);
        firc_log_set_fd(fds[1]);
        firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
        firc_log_set_fd(STDOUT_FILENO);
        close(fds[1]);
        char out[2048];
        ssize_t got = read(fds[0], out, sizeof(out) - 1);
        close(fds[0]);
        if (got < 0) { got = 0; }
        out[got] = '\0';
        ASSERT(snap != NULL);

        size_t lines = 0;
        for (const char *c = out; *c != '\0'; c++) {
            if (*c == '\n') { lines++; }
        }
        ASSERT_EQ_FMTm(out, (size_t)0, lines, "%zu");

        ASSERT(firc_ruleset_snapshot_owner(snap, "ok.example.com", NULL, NULL, NULL, NULL, NULL) != NULL);
        firc_ruleset_snapshot_free(snap);
    }
    firc_config_clear(&cfg);
    PASS();
}

TEST a_group_that_compiles_rebuilds_quietly(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "fine", true);
    firc_group_add_rule(g, make_rule((firc_id_t){{1, 1, 0, 0}}, "regex", "^ok\\.example\\.com$", true));
    firc_config_add_group(&cfg, g);

    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    char out[1024];
    ssize_t got = read(fds[0], out, sizeof(out) - 1);
    close(fds[0]);
    if (got < 0) { got = 0; }
    ASSERT(snap != NULL);
    ASSERT_EQ_FMTm("nothing to say", (size_t)0, (size_t)got, "%zu");
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

static bool all_but_2(const firc_group_t *g, void *ud) {
    (void)ud;
    return g->id.b[0] != 2;
}

/* Catches: the view filter ignored, not applied to provisional, or NULL not meaning every group. */
TEST a_kept_out_group_is_out_of_the_view_and_of_provisional(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g1 = make_group((firc_id_t){{1, 0, 0, 0}}, "one", true);
    firc_group_add_rule(g1, make_rule((firc_id_t){{1, 1, 0, 0}}, "domain", "a.example.com", true));
    firc_group_t *g2 = make_group((firc_id_t){{2, 0, 0, 0}}, "two", true);
    firc_group_add_rule(g2, make_rule((firc_id_t){{2, 1, 0, 0}}, "domain", "b.example.com", true));
    test_group_set_list(g2);
    firc_config_add_group(&cfg, g1);
    firc_config_add_group(&cfg, g2);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build_where(&cfg, all_but_2, NULL);
    ASSERT(snap != NULL);
    ASSERT_EQ(1u, (unsigned)snap->n_groups);
    ASSERT(firc_ruleset_snapshot_owner(snap, "a.example.com", NULL, NULL, NULL, NULL, NULL) != NULL);
    ASSERT_EQ(NULL, firc_ruleset_snapshot_owner(snap, "b.example.com", NULL, NULL, NULL, NULL, NULL));
    ASSERT_FALSEm("a group out of the view makes nothing provisional", snap->provisional);
    firc_ruleset_snapshot_free(snap);

    snap = firc_ruleset_snapshot_build_where(&cfg, NULL, NULL);
    ASSERT(snap != NULL);
    ASSERT_EQ(2u, (unsigned)snap->n_groups);
    ASSERT(snap->provisional);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the snapshot dropping the answer, or marking a routing group as a block group. */
TEST the_snapshot_carries_a_block_groups_answer(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *b = make_group((firc_id_t){{1, 0, 0, 0}}, "b", true);
    firc_strset(&b->iface, FIRC_IFACE_BLOCK);
    b->block = FIRC_BLOCK_REFUSED;
    firc_group_t *n = make_group((firc_id_t){{2, 0, 0, 0}}, "n", true);
    firc_strset(&n->iface, "nwg0");
    n->block = FIRC_BLOCK_NXDOMAIN;
    firc_group_t *z = make_group((firc_id_t){{3, 0, 0, 0}}, "z", true);
    firc_strset(&z->iface, FIRC_IFACE_BLOCK);
    firc_config_add_group(&cfg, b);
    firc_config_add_group(&cfg, n);
    firc_config_add_group(&cfg, z);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT_EQ(3u, (unsigned)snap->n_groups);
    ASSERT_EQ((int)FIRC_BLOCK_REFUSED, (int)snap->groups[0]->block);
    ASSERT_EQ(-1, (int)snap->groups[1]->block);
    ASSERT_EQ((int)FIRC_BLOCK_NULL, (int)snap->groups[2]->block);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

TEST the_snapshot_marks_a_dns_group(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *d = make_group((firc_id_t){{1, 0, 0, 0}}, "d", true);
    firc_strset(&d->iface, FIRC_IFACE_DNS);
    firc_group_t *b = make_group((firc_id_t){{2, 0, 0, 0}}, "b", true);
    firc_strset(&b->iface, FIRC_IFACE_BLOCK);
    firc_group_t *r = make_group((firc_id_t){{3, 0, 0, 0}}, "r", true);
    firc_strset(&r->iface, "nwg0");
    firc_config_add_group(&cfg, d);
    firc_config_add_group(&cfg, b);
    firc_config_add_group(&cfg, r);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT_EQ(3u, (unsigned)snap->n_groups);
    ASSERT(snap->groups[0]->dns_only);
    ASSERT_FALSE(snap->groups[1]->dns_only);
    ASSERT_FALSE(snap->groups[2]->dns_only);
    ASSERT_EQ(-1, (int)snap->groups[0]->block);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

static int snap_no_fallback(const char *iface, bool tunnel, bool fallback)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = make_group((firc_id_t){{1, 0, 0, 0}}, "g", true);
    firc_strset(&g->iface, iface);
    g->resolve.tunnel = tunnel;
    g->resolve.fallback = fallback;
    firc_config_add_group(&cfg, g);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    int out = snap != NULL && snap->n_groups == 1 ? (int)snap->groups[0]->no_fallback : -1;
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    return out;
}

TEST a_routing_group_without_fallback_is_no_fallback(void)
{
    ASSERT_EQ(1, snap_no_fallback("nwg0", true, false));
    ASSERT_EQ(0, snap_no_fallback("nwg0", true, true));
    ASSERT_EQ(1, snap_no_fallback(FIRC_IFACE_DNS, true, false));
    PASS();
}

TEST a_tunnel_off_group_is_never_no_fallback(void)
{
    ASSERT_EQ(0, snap_no_fallback("nwg0", false, false));
    ASSERT_EQ(1, snap_no_fallback(FIRC_IFACE_DNS, false, false));
    PASS();
}

TEST a_block_hosts_or_blackhole_group_is_never_no_fallback(void)
{
    ASSERT_EQ(0, snap_no_fallback(FIRC_IFACE_BLOCK, true, false));
    ASSERT_EQ(0, snap_no_fallback(FIRC_IFACE_HOSTS, true, false));
    ASSERT_EQ(0, snap_no_fallback("blackhole", true, false));
    PASS();
}

TEST the_snapshot_carries_the_cloudflare_switch(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *a = make_group((firc_id_t){{1, 0, 0, 0}}, "a", true);
    firc_strset(&a->iface, "nwg0");
    a->cloudflare = true;
    firc_group_t *b = make_group((firc_id_t){{2, 0, 0, 0}}, "b", true);
    firc_strset(&b->iface, "nwg0");
    firc_config_add_group(&cfg, a);
    firc_config_add_group(&cfg, b);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT(snap->groups[0]->cloudflare);
    ASSERT_FALSE(snap->groups[1]->cloudflare);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    PASS();
}

static firc_group_t *hosts_group(firc_config_t *cfg)
{
    firc_group_t *h = make_group((firc_id_t){{1, 0, 0, 0}}, "h", true);
    firc_strset(&h->iface, FIRC_IFACE_HOSTS);
    firc_rule_t *r = make_rule((firc_id_t){{1, 1, 0, 0}}, FIRC_RULE_DOMAIN, "hand.example", true);
    firc_strset(&r->answer, "10.0.0.1");
    firc_group_add_rule(h, r);
    firc_rule_t *off = make_rule((firc_id_t){{1, 2, 0, 0}}, FIRC_RULE_DOMAIN, "off.example", false);
    firc_strset(&off->answer, "10.0.0.2");
    firc_group_add_rule(h, off);
    firc_group_list_t *l = test_group_set_list(h);
    firc_sub_rules_push(&l->rules, "bare.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 3, 0, 0}});
    firc_sub_rules_push_answer(&l->rules, "listed.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 4, 0, 0}},
                               "10.0.0.4");
    firc_sub_rules_push_answer(&l->rules, "broken.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 5, 0, 0}},
                               "not an address");
    firc_sub_rules_push_answer(&l->rules, "quiet.example", FIRC_RULE_DOMAIN, false, (firc_id_t){{1, 6, 0, 0}},
                               "10.0.0.6");
    firc_config_add_group(cfg, h);
    return h;
}

TEST a_hosts_group_matches_only_answered_rules(void)
{
    firc_config_t cfg = make_cfg();
    hosts_group(&cfg);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT_EQ(1u, (unsigned)snap->n_groups);
    firc_matcher_t *m = snap->groups[0]->matcher;
    bool hand = firc_matcher_match(m, "hand.example");
    bool listed = firc_matcher_match(m, "listed.example");
    bool bare = firc_matcher_match(m, "bare.example");
    bool off = firc_matcher_match(m, "off.example");
    bool quiet = firc_matcher_match(m, "quiet.example");
    bool broken = firc_matcher_match(m, "broken.example");
    bool table = snap->groups[0]->answers != NULL;
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(table);
    ASSERT(hand);
    ASSERT(listed);
    ASSERT_FALSE(bare);
    ASSERT_FALSE(off);
    ASSERT_FALSE(quiet);
    ASSERT_FALSE(broken);
    PASS();
}

TEST a_hosts_group_snapshot_answers_list_rules(void)
{
    firc_config_t cfg = make_cfg();
    hosts_group(&cfg);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    const firc_hosts_table_t *t = snap->groups[0]->answers;
    ASSERT(t != NULL);
    firc_hosts_answer_t hand, listed, bare, quiet;
    bool got_hand = firc_hosts_table_lookup(t, "hand.example", &hand);
    bool got_listed = firc_hosts_table_lookup(t, "listed.example", &listed);
    bool got_bare = firc_hosts_table_lookup(t, "bare.example", &bare);
    bool got_quiet = firc_hosts_table_lookup(t, "quiet.example", &quiet);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(got_hand);
    ASSERT_EQ(1u, (unsigned)hand.n4);
    ASSERT_MEM_EQ(((uint8_t[]){10, 0, 0, 1}), hand.v4[0], 4);
    ASSERT(got_listed);
    ASSERT_EQ(1u, (unsigned)listed.n4);
    ASSERT_MEM_EQ(((uint8_t[]){10, 0, 0, 4}), listed.v4[0], 4);
    ASSERT_FALSE(got_bare);
    ASSERT_FALSE(got_quiet);
    PASS();
}

TEST a_hand_answer_comes_before_a_list_answer_for_the_same_name(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *h = make_group((firc_id_t){{1, 0, 0, 0}}, "h", true);
    firc_strset(&h->iface, FIRC_IFACE_HOSTS);
    firc_group_list_t *l = test_group_set_list(h);
    firc_sub_rules_push_answer(&l->rules, "same.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 2, 0, 0}},
                               "fd00::b");
    firc_sub_rules_push_answer(&l->rules, "same.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 3, 0, 0}},
                               "list.example");
    firc_rule_t *r = make_rule((firc_id_t){{1, 1, 0, 0}}, FIRC_RULE_DOMAIN, "same.example", true);
    firc_strset(&r->answer, "hand.example");
    firc_group_add_rule(h, r);
    firc_config_add_group(&cfg, h);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    firc_hosts_answer_t a;
    bool got = snap->groups[0]->answers != NULL && firc_hosts_table_lookup(snap->groups[0]->answers, "same.example", &a);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(got);
    ASSERT(a.has_cname);
    ASSERT_STR_EQ("hand.example", a.cname);
    PASS();
}

TEST a_dns_group_gets_no_answer_table(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *d = make_group((firc_id_t){{2, 0, 0, 0}}, "d", true);
    firc_strset(&d->iface, FIRC_IFACE_DNS);
    firc_group_list_t *l = test_group_set_list(d);
    firc_sub_rules_push_answer(&l->rules, "d.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{2, 1, 0, 0}},
                               "10.0.0.9");
    firc_config_add_group(&cfg, d);
    firc_group_t *bh = make_group((firc_id_t){{3, 0, 0, 0}}, "bh", true);
    firc_strset(&bh->iface, "blackhole");
    firc_group_list_t *bl = test_group_set_list(bh);
    firc_sub_rules_push_answer(&bl->rules, "bh.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{3, 1, 0, 0}},
                               "10.0.0.8");
    firc_config_add_group(&cfg, bh);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    bool dns = snap->groups[0]->answers == NULL;
    bool blackhole = snap->groups[1]->answers == NULL;
    bool bh_owns = firc_matcher_match(snap->groups[1]->matcher, "bh.example");
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(dns);
    ASSERT(blackhole);
    ASSERT(bh_owns);
    PASS();
}

static firc_group_t *routing_group(firc_config_t *cfg, uint8_t id, const char *name)
{
    firc_group_t *g = make_group((firc_id_t){{id, 0, 0, 0}}, name, true);
    firc_strset(&g->iface, "nwg0");
    firc_config_add_group(cfg, g);
    return g;
}

static void add_answered(firc_group_t *g, uint8_t n, const char *type, const char *rule, const char *answer,
                         bool enable)
{
    firc_rule_t *r = make_rule((firc_id_t){{g->id.b[0], n, 0, 0}}, type, rule, enable);
    if (answer != NULL) { firc_strset(&r->answer, answer); }
    firc_group_add_rule(g, r);
}

TEST a_routing_group_with_an_answer_gets_an_answer_table(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = routing_group(&cfg, 1, "r");
    add_answered(g, 1, FIRC_RULE_DOMAIN, "plain.example", NULL, true);
    add_answered(g, 2, FIRC_RULE_DOMAIN, "pin.example", "10.8.0.5", true);
    firc_group_list_t *l = test_group_set_list(g);
    firc_sub_rules_push_answer(&l->rules, "listed.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 3, 0, 0}},
                               "fd00::5");
    firc_sub_rules_push(&l->rules, "bare.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 4, 0, 0}});
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    const firc_group_snapshot_t *gs = snap->groups[0];
    bool table = gs->answers != NULL;
    firc_hosts_answer_t pin, listed, plain, bare;
    memset(&pin, 0, sizeof(pin));
    memset(&listed, 0, sizeof(listed));
    bool got_pin = firc_hosts_table_lookup(gs->answers, "pin.example", &pin);
    bool got_listed = firc_hosts_table_lookup(gs->answers, "listed.example", &listed);
    bool got_plain = firc_hosts_table_lookup(gs->answers, "plain.example", &plain);
    bool got_bare = firc_hosts_table_lookup(gs->answers, "bare.example", &bare);
    bool m_plain = firc_matcher_match(gs->matcher, "plain.example");
    bool m_pin = firc_matcher_match(gs->matcher, "pin.example");
    bool m_listed = firc_matcher_match(gs->matcher, "listed.example");
    bool m_bare = firc_matcher_match(gs->matcher, "bare.example");
    bool flag = gs->hosts_group;
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(table);
    ASSERT_FALSE(flag);
    ASSERT(got_pin);
    ASSERT_EQ(1u, (unsigned)pin.n4);
    ASSERT_EQ(0u, (unsigned)pin.n6);
    ASSERT_MEM_EQ(((uint8_t[]){10, 8, 0, 5}), pin.v4[0], 4);
    ASSERT(got_listed);
    ASSERT_EQ(0u, (unsigned)listed.n4);
    ASSERT_EQ(1u, (unsigned)listed.n6);
    ASSERT_MEM_EQ(((uint8_t[]){0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}), listed.v6[0], 16);
    ASSERT_FALSE(got_plain);
    ASSERT_FALSE(got_bare);
    ASSERT(m_plain);
    ASSERT(m_pin);
    ASSERT(m_listed);
    ASSERT(m_bare);
    PASS();
}

TEST a_routing_group_without_answers_has_none(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = routing_group(&cfg, 1, "r");
    add_answered(g, 1, FIRC_RULE_DOMAIN, "plain.example", NULL, true);
    add_answered(g, 2, FIRC_RULE_DOMAIN, "off.example", "10.8.0.5", false);
    add_answered(g, 3, FIRC_RULE_DOMAIN, "bad..example", "10.8.0.6", true);
    firc_group_list_t *l = test_group_set_list(g);
    firc_sub_rules_push_answer(&l->rules, "quiet.example", FIRC_RULE_DOMAIN, false, (firc_id_t){{1, 4, 0, 0}},
                               "10.8.0.7");
    firc_sub_rules_push_answer(&l->rules, "odd.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 5, 0, 0}},
                               "not an address");
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    bool none = snap->groups[0]->answers == NULL;
    bool odd = firc_matcher_match(snap->groups[0]->matcher, "odd.example");
    bool plain = firc_matcher_match(snap->groups[0]->matcher, "plain.example");
    bool off = firc_matcher_match(snap->groups[0]->matcher, "off.example");
    bool quiet = firc_matcher_match(snap->groups[0]->matcher, "quiet.example");
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(none);
    ASSERT(plain);
    ASSERT(odd);
    ASSERT_FALSE(off);
    ASSERT_FALSE(quiet);
    PASS();
}

TEST a_sink_hosts_line_in_a_routing_group_list_stays_a_plain_rule(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = routing_group(&cfg, 1, "r");
    firc_group_list_t *l = test_group_set_list(g);
    const char *names[] = {"zero.example", "loop.example", "any6.example", "lo6.example", "mapped.example"};
    const char *sinks[] = {"0.0.0.0", "127.0.0.2", "::", "::1", "::ffff:127.0.0.1"};
    for (uint8_t i = 0; i < 5; i++) {
        firc_sub_rules_push_answer(&l->rules, names[i], FIRC_RULE_DOMAIN, true, (firc_id_t){{1, (uint8_t)(i + 1), 0, 0}},
                                   sinks[i]);
    }
    firc_group_t *mixed = routing_group(&cfg, 2, "m");
    firc_group_list_t *ml = test_group_set_list(mixed);
    firc_sub_rules_push_answer(&ml->rules, "ads.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{2, 1, 0, 0}},
                               "0.0.0.0");
    firc_sub_rules_push_answer(&ml->rules, "ads.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{2, 2, 0, 0}},
                               "10.8.0.5");
    firc_sub_rules_push_answer(&ml->rules, "v6.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{2, 3, 0, 0}},
                               "7f00::5");
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    bool none = snap->groups[0]->answers == NULL;
    bool owned[5];
    for (size_t i = 0; i < 5; i++) { owned[i] = firc_matcher_match(snap->groups[0]->matcher, names[i]); }
    firc_hosts_answer_t ads;
    memset(&ads, 0, sizeof(ads));
    bool got_ads = firc_hosts_table_lookup(snap->groups[1]->answers, "ads.example", &ads);
    firc_hosts_answer_t v6;
    memset(&v6, 0, sizeof(v6));
    bool got_v6 = firc_hosts_table_lookup(snap->groups[1]->answers, "v6.example", &v6);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(none);
    for (size_t i = 0; i < 5; i++) { ASSERTm(names[i], owned[i]); }
    ASSERT(got_ads);
    ASSERT_EQ(1u, (unsigned)ads.n4);
    ASSERT_MEM_EQ(((uint8_t[]){10, 8, 0, 5}), ads.v4[0], 4);
    ASSERT(got_v6);
    ASSERT_EQ(1u, (unsigned)v6.n6);
    ASSERT_EQ(0x7f, v6.v6[0][0]);
    ASSERT_EQ(0x05, v6.v6[0][15]);
    PASS();
}

TEST only_a_hosts_group_has_the_flag(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *h = make_group((firc_id_t){{1, 0, 0, 0}}, "h", true);
    firc_strset(&h->iface, FIRC_IFACE_HOSTS);
    add_answered(h, 1, FIRC_RULE_DOMAIN, "bare.example", NULL, true);
    firc_config_add_group(&cfg, h);
    firc_group_t *r = routing_group(&cfg, 2, "r");
    add_answered(r, 1, FIRC_RULE_DOMAIN, "pin.example", "10.8.0.5", true);
    firc_group_t *d = make_group((firc_id_t){{3, 0, 0, 0}}, "d", true);
    firc_strset(&d->iface, FIRC_IFACE_DNS);
    firc_config_add_group(&cfg, d);
    firc_group_t *b = make_group((firc_id_t){{4, 0, 0, 0}}, "b", true);
    firc_strset(&b->iface, FIRC_IFACE_BLOCK);
    b->block = FIRC_BLOCK_NXDOMAIN;
    firc_config_add_group(&cfg, b);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT_EQ(4u, (unsigned)snap->n_groups);
    bool flags[4];
    for (size_t i = 0; i < 4; i++) { flags[i] = snap->groups[i]->hosts_group; }
    bool hosts_empty = snap->groups[0]->answers == NULL;
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(flags[0]);
    ASSERT_FALSE(flags[1]);
    ASSERT_FALSE(flags[2]);
    ASSERT_FALSE(flags[3]);
    ASSERT(hosts_empty);
    PASS();
}

TEST an_unanswered_exact_rule_does_not_shadow_a_later_answered_namespace(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = routing_group(&cfg, 1, "r");
    add_answered(g, 1, FIRC_RULE_DOMAIN, "a.example.com", NULL, true);
    add_answered(g, 2, FIRC_RULE_NAMESPACE, "example.com", "10.8.0.5", true);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    firc_hosts_answer_t a;
    memset(&a, 0, sizeof(a));
    bool got = firc_hosts_table_lookup(snap->groups[0]->answers, "a.example.com", &a);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(got);
    ASSERT_EQ(1u, (unsigned)a.n4);
    ASSERT_MEM_EQ(((uint8_t[]){10, 8, 0, 5}), a.v4[0], 4);
    PASS();
}

TEST a_regex_answer_in_a_routing_group_is_found(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *g = routing_group(&cfg, 1, "r");
    add_answered(g, 1, FIRC_RULE_REGEX, "^api[0-9]+\\.example$", "10.8.0.7", true);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    firc_hosts_answer_t hit, miss;
    memset(&hit, 0, sizeof(hit));
    bool got = firc_hosts_table_lookup(snap->groups[0]->answers, "api12.example", &hit);
    bool other = firc_hosts_table_lookup(snap->groups[0]->answers, "apix.example", &miss);
    bool owned = firc_matcher_match(snap->groups[0]->matcher, "api12.example");
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(got);
    ASSERT_EQ(1u, (unsigned)hit.n4);
    ASSERT_MEM_EQ(((uint8_t[]){10, 8, 0, 7}), hit.v4[0], 4);
    ASSERT_FALSE(other);
    ASSERT(owned);
    PASS();
}

TEST a_hosts_line_in_a_block_group_list_blocks_its_names(void)
{
    firc_config_t cfg = make_cfg();
    firc_group_t *b = make_group((firc_id_t){{1, 0, 0, 0}}, "b", true);
    firc_strset(&b->iface, FIRC_IFACE_BLOCK);
    b->block = FIRC_BLOCK_NXDOMAIN;
    firc_group_list_t *l = test_group_set_list(b);
    firc_sub_rules_push_answer(&l->rules, "ads.example", FIRC_RULE_DOMAIN, true, (firc_id_t){{1, 1, 0, 0}},
                               "0.0.0.0");
    firc_config_add_group(&cfg, b);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    const firc_group_snapshot_t *owner = firc_ruleset_snapshot_owner(snap, "ads.example", NULL, NULL, NULL, NULL, NULL);
    bool found = owner != NULL;
    bool no_table = found && owner->answers == NULL;
    int block = found ? owner->block : -2;
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&cfg);
    ASSERT(found);
    ASSERT(no_table);
    ASSERT_EQ((int)FIRC_BLOCK_NXDOMAIN, block);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(a_rule_that_cannot_compile_is_skipped_quietly_at_rebuild);
    RUN_TEST(a_group_that_compiles_rebuilds_quietly);
    RUN_TEST(disabled_group_excluded);
    RUN_TEST(disabled_rule_excluded_from_matcher);
    RUN_TEST(multiple_groups_independently_match);
    RUN_TEST(the_first_group_in_config_order_owns_the_name);
    RUN_TEST(empty_config_yields_empty_snapshot);
    RUN_TEST(a_snapshot_with_two_holders_outlives_the_first_free);
    RUN_TEST(a_list_group_above_a_manual_group_owns_a_shared_name);
    RUN_TEST(a_manual_group_above_a_list_group_owns_a_shared_name);
    RUN_TEST(a_hand_rule_and_a_list_rule_of_one_group_give_one_owner);
    RUN_TEST(a_list_group_without_a_body_makes_the_snapshot_provisional);
    RUN_TEST(a_name_of_the_second_list_belongs_to_the_group);
    RUN_TEST(a_disabled_rule_of_one_list_leaves_the_other);
    RUN_TEST(a_failed_list_does_not_keep_the_snapshot_provisional);
    RUN_TEST(an_untried_list_keeps_it_provisional);
    RUN_TEST(a_list_group_without_an_interface_still_takes_its_names);
    RUN_TEST(a_kept_out_group_is_out_of_the_view_and_of_provisional);
    RUN_TEST(an_unscoped_upper_group_owns_every_device);
    RUN_TEST(disjoint_selectors_split_one_name);
    RUN_TEST(a_query_without_a_client_goes_to_the_first_matching_group);
    RUN_TEST(a_deny_in_the_upper_group_passes_that_device_down);
    RUN_TEST(a_disabled_rule_or_group_is_skipped);
    RUN_TEST(a_policy_entry_is_resolved_by_the_callers_resolver);
    RUN_TEST(the_snapshot_carries_a_block_groups_answer);
    RUN_TEST(the_snapshot_marks_a_dns_group);
    RUN_TEST(the_snapshot_carries_the_cloudflare_switch);
    RUN_TEST(only_an_enabled_group_with_a_selector_needs_the_device_map);
    RUN_TEST(an_allow_entry_needs_the_device_map);
    RUN_TEST(a_hosts_group_matches_only_answered_rules);
    RUN_TEST(a_hosts_group_snapshot_answers_list_rules);
    RUN_TEST(a_hand_answer_comes_before_a_list_answer_for_the_same_name);
    RUN_TEST(a_dns_group_gets_no_answer_table);
    RUN_TEST(a_routing_group_with_an_answer_gets_an_answer_table);
    RUN_TEST(a_routing_group_without_answers_has_none);
    RUN_TEST(a_sink_hosts_line_in_a_routing_group_list_stays_a_plain_rule);
    RUN_TEST(only_a_hosts_group_has_the_flag);
    RUN_TEST(an_unanswered_exact_rule_does_not_shadow_a_later_answered_namespace);
    RUN_TEST(a_regex_answer_in_a_routing_group_is_found);
    RUN_TEST(a_hosts_line_in_a_block_group_list_blocks_its_names);
    RUN_TEST(a_routing_group_without_fallback_is_no_fallback);
    RUN_TEST(a_tunnel_off_group_is_never_no_fallback);
    RUN_TEST(a_block_hosts_or_blackhole_group_is_never_no_fallback);
    RUN_TEST(an_unpinned_rule_above_a_pinned_one_exempts_its_names);
    RUN_TEST(the_finder_names_the_first_enabled_name_rule_that_takes_a_name);
    RUN_TEST(a_dscp_rule_is_no_name_for_a_pin_to_judge);
    RUN_TEST(the_finder_reads_a_pinned_group_from_its_snapshot);
    RUN_TEST(a_pinned_rule_above_an_unpinned_one_takes_every_name);
    RUN_TEST(a_list_rule_neither_decides_nor_exempts);
    RUN_TEST(a_disabled_pinned_rule_decides_nothing);
    RUN_TEST(an_empty_strategy_text_is_no_pin);
    RUN_TEST(pins_compare_on_what_decides_a_name_and_nothing_else);
    GREATEST_MAIN_END();
}
