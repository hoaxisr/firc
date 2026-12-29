#include "greatest.h"

#include "firc/listindex.h"
#include "firc/rulesnap.h"
#include "test_group_lists_util.h"

typedef struct {
    firc_config_t cfg;
    firc_group_t *g;
    firc_group_list_t *l;
} fix_t;

static void fix_open(fix_t *f, const char *iface)
{
    firc_config_init_defaults(&f->cfg);
    f->g = firc_group_new();
    f->g->id = (firc_id_t){{1, 0, 0, 0}};
    f->g->enable = true;
    firc_strset(&f->g->iface, iface);
    f->l = test_group_set_list(f->g);
    firc_config_add_group(&f->cfg, f->g);
}

static void push(fix_t *f, const char *type, const char *text)
{
    firc_sub_rules_push(&f->l->rules, text, type, true, (firc_id_t){{2, (uint8_t)f->l->rules.n, 0, 0}});
}

static void hand_rule(fix_t *f, const char *text)
{
    firc_rule_t *r = firc_rule_new();
    firc_rule_set_type(r, "domain");
    firc_strset(&r->rule, text);
    r->enable = true;
    firc_group_add_rule(f->g, r);
}

static bool routes(fix_t *f, const char *name)
{
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&f->cfg);
    bool hit = firc_matcher_match(snap->groups[0]->matcher, name);
    firc_ruleset_snapshot_free(snap);
    return hit;
}

TEST a_groups_change_keeps_the_index_of_its_list(void)
{
    fix_t f;
    fix_open(&f, "eth0");
    push(&f, "domain", "one.test");
    push(&f, "namespace", "two.test");
    push(&f, "wildcard", "w*.three.test");
    push(&f, "regex", "^r[0-9]+\\.four\\.test$");
    ASSERT(routes(&f, "one.test"));
    const firc_list_index_t *was = f.l->rules.index;
    ASSERT(was != NULL);

    ASSERT_FALSE(routes(&f, "hand.test"));
    hand_rule(&f, "hand.test");
    ASSERT(routes(&f, "hand.test"));
    ASSERT_EQ(was, f.l->rules.index);
    ASSERT(routes(&f, "one.test"));
    ASSERT_FALSE(routes(&f, "sub.one.test"));
    ASSERT(routes(&f, "sub.two.test"));
    ASSERT(routes(&f, "www.three.test"));
    ASSERT(routes(&f, "r12.four.test"));
    ASSERT_FALSE(routes(&f, "rx.four.test"));

    firc_config_clear(&f.cfg);
    PASS();
}

TEST two_lists_of_a_group_are_both_asked(void)
{
    fix_t f;
    fix_open(&f, "eth0");
    push(&f, "domain", "one.test");
    firc_group_list_t *second = test_group_add_list_at(f.g, "http://b.test/l");
    firc_sub_rules_push(&second->rules, "two.test", "domain", true, (firc_id_t){{3, 0, 0, 0}});
    ASSERT(routes(&f, "one.test"));
    ASSERT(routes(&f, "two.test"));
    firc_config_clear(&f.cfg);
    PASS();
}

TEST a_rule_pushed_after_the_index_is_matched(void)
{
    fix_t f;
    fix_open(&f, "eth0");
    push(&f, "domain", "one.test");
    ASSERT(routes(&f, "one.test"));
    push(&f, "domain", "late.test");
    ASSERT(routes(&f, "late.test"));
    firc_config_clear(&f.cfg);
    PASS();
}

TEST the_same_overrides_keep_the_index_and_others_drop_it(void)
{
    fix_t f;
    fix_open(&f, "eth0");
    push(&f, "domain", "one.test");
    push(&f, "domain", "two.test");
    bool off = false, on = true;
    firc_sub_rule_key_t key = {.text = "one.test"};
    firc_group_list_set_override(f.l, &key, NULL, &off);
    firc_sub_apply_overrides(f.l, &f.l->rules);
    ASSERT_FALSE(routes(&f, "one.test"));
    const firc_list_index_t *was = f.l->rules.index;

    firc_sub_apply_overrides(f.l, &f.l->rules);
    ASSERT_EQ(was, f.l->rules.index);

    firc_group_list_set_override(f.l, &key, NULL, &on);
    firc_sub_apply_overrides(f.l, &f.l->rules);
    ASSERT(routes(&f, "one.test"));

    firc_group_list_set_override(f.l, &key, "namespace", NULL);
    firc_sub_apply_overrides(f.l, &f.l->rules);
    ASSERT(routes(&f, "a.one.test"));
    firc_group_list_set_override(f.l, &key, "domain", NULL);
    firc_sub_apply_overrides(f.l, &f.l->rules);
    ASSERT_FALSE(routes(&f, "a.one.test"));
    firc_config_clear(&f.cfg);
    PASS();
}

TEST a_hosts_group_answers_from_a_list_of_sinks(void)
{
    fix_t f;
    fix_open(&f, "hosts");
    firc_sub_rules_push_answer(&f.l->rules, "ad.test", "domain", true, (firc_id_t){{2, 0, 0, 0}}, "0.0.0.0");
    (void)firc_list_index(&f.l->rules);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&f.cfg);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(snap->groups[0]->answers, "ad.test", &a));
    ASSERT_EQ(1, a.n4);
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&f.cfg);
    PASS();
}

TEST a_list_with_one_answer_still_gives_it_in_a_routed_group(void)
{
    fix_t f;
    fix_open(&f, "eth0");
    push(&f, "domain", "plain.test");
    firc_sub_rules_push_answer(&f.l->rules, "own.test", "domain", true, (firc_id_t){{2, 9, 0, 0}}, "10.1.2.3");
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&f.cfg);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(snap->groups[0]->answers, "own.test", &a));
    ASSERT_EQ(10, a.v4[0][0]);
    ASSERT(firc_matcher_match(snap->groups[0]->matcher, "plain.test"));
    ASSERT(firc_matcher_match(snap->groups[0]->matcher, "own.test"));
    firc_ruleset_snapshot_free(snap);
    firc_config_clear(&f.cfg);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(a_groups_change_keeps_the_index_of_its_list);
    RUN_TEST(two_lists_of_a_group_are_both_asked);
    RUN_TEST(a_rule_pushed_after_the_index_is_matched);
    RUN_TEST(the_same_overrides_keep_the_index_and_others_drop_it);
    RUN_TEST(a_hosts_group_answers_from_a_list_of_sinks);
    RUN_TEST(a_list_with_one_answer_still_gives_it_in_a_routed_group);
    GREATEST_MAIN_END();
}
