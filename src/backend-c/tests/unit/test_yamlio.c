#include "greatest.h"
#include "tmpdirs.h"
#include "test_ids.h"

#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <string.h>

#include "firc/yamlio.h"
#include <unistd.h>
#include "firc/events.h"
#include "firc/log.h"
#include "test_group_lists_util.h"

static firc_err_t load_str(firc_config_t *cfg, const char *doc)
{
    return firc_config_load_buffer(cfg, doc, strlen(doc));
}

static bool rule_is(const firc_config_t *c, size_t g, size_t i, const char *text)
{
    return c->n_groups > g && c->groups[g]->n_rules > i && strcmp(c->groups[g]->rules[i]->rule, text) == 0;
}

TEST anchored_rules_reach_every_group_that_names_them(void)
{
    firc_config_t c;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&c));
    ASSERT_EQ(FIRC_OK, load_str(&c, "groups:\n"
                                    "  - {id: aa000001, name: a, interface: x0, rules: &r [{id: 00000001, type: domain, "
                                    "rule: one.example, enable: true}, {id: 00000002, type: domain, rule: two.example, "
                                    "enable: true}]}\n"
                                    "  - {id: aa000002, name: b, interface: x0, rules: *r}\n"));
    ASSERT_EQ_FMT((size_t)2, c.n_groups, "%zu");
    for (size_t g = 0; g < 2; g++) {
        ASSERT_EQ_FMT((size_t)2, c.groups[g]->n_rules, "%zu");
        ASSERT(rule_is(&c, g, 0, "one.example"));
        ASSERT(rule_is(&c, g, 1, "two.example"));
    }
    firc_config_clear(&c);
    PASS();
}

TEST a_file_with_anchors_is_read_from_its_start_again(void)
{
    char dir[] = "/tmp/firc_yaml_XXXXXX", path[64];
    ASSERT(tmpdirs_make(dir) != NULL);
    snprintf(path, sizeof(path), "%s/groups.yaml", dir);
    FILE *f = fopen(path, "wb");
    ASSERT(f != NULL);
    fputs("groups:\n  - {id: aa000001, name: a, interface: x0, rules: [&r {id: 00000001, type: domain, "
          "rule: one.example}]}\n  - {id: aa000002, name: b, interface: x0, rules: [*r]}\n", f);
    ASSERT_EQ(0, fclose(f));
    firc_config_t c;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&c));
    ASSERT_EQ(FIRC_OK, firc_config_load_file(&c, path));
    ASSERT(rule_is(&c, 0, 0, "one.example"));
    ASSERT(rule_is(&c, 1, 0, "one.example"));
    firc_config_clear(&c);
    PASS();
}

TEST rules_of_each_group_stay_in_their_group_and_order(void)
{
    firc_config_t c;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&c));
    ASSERT_EQ(FIRC_OK, load_str(&c, "groups:\n"
                                    "  - rules:\n"
                                    "      - {id: 00000001, type: domain, rule: a1.example, strategy: {tcp: none}}\n"
                                    "      - {id: 00000002, type: domain, rule: a2.example, rules: [x], groups: [y]}\n"
                                    "    id: aa000001\n    name: a\n    interface: x0\n"
                                    "  - {id: aa000002, name: b, interface: x0}\n"
                                    "  - {id: aa000003, name: c, interface: x0, rules: []}\n"
                                    "  - {id: aa000004, name: d, interface: x0, rules: [{id: 00000003, type: domain, "
                                    "rule: d1.example}]}\n"));
    ASSERT_EQ_FMT((size_t)4, c.n_groups, "%zu");
    ASSERT_EQ_FMT((size_t)2, c.groups[0]->n_rules, "%zu");
    ASSERT(rule_is(&c, 0, 0, "a1.example"));
    ASSERT_STR_EQ("none", c.groups[0]->rules[0]->strategy_tcp);
    ASSERT(rule_is(&c, 0, 1, "a2.example"));
    ASSERT_EQ_FMT((size_t)0, c.groups[1]->n_rules, "%zu");
    ASSERT_EQ_FMT((size_t)0, c.groups[2]->n_rules, "%zu");
    ASSERT_EQ_FMT((size_t)1, c.groups[3]->n_rules, "%zu");
    ASSERT(rule_is(&c, 3, 0, "d1.example"));
    firc_config_clear(&c);
    PASS();
}

TEST a_file_broken_after_its_rules_is_refused_whole(void)
{
    firc_config_t c;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&c));
    ASSERT_EQ(FIRC_ERR_PROTO, load_str(&c, "groups:\n  - id: aa000001\n    rules:\n"
                                           "      - {id: 00000001, type: domain, rule: a.example}\n    name: \"b\n"));
    ASSERT_EQ_FMT((size_t)0, c.n_groups, "%zu");
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&c, "groups:\n  - id: aa000001\n    interface: x0\n    rules:\n"
                                           "      - {id: 00000001, type: domain, rule: a.example}\n      - word\n"));
    ASSERT_EQ_FMT((size_t)0, c.n_groups, "%zu");
    firc_config_clear(&c);
    PASS();
}

TEST a_value_nested_deeper_than_the_loader_follows_still_loads(void)
{
    char doc[1024];
    size_t n = (size_t)snprintf(doc, sizeof(doc), "x: ");
    memset(doc + n, '[', 200);
    memset(doc + n + 200, ']', 200);
    snprintf(doc + n + 400, sizeof(doc) - n - 400,
             "\ngroups: [{id: aa000001, name: a, interface: x0, rules: [{id: 00000001, type: domain, rule: a.example}]}]\n");
    firc_config_t c;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&c));
    ASSERT_EQ(FIRC_OK, load_str(&c, doc));
    ASSERT(rule_is(&c, 0, 0, "a.example"));
    firc_config_clear(&c);
    PASS();
}

TEST an_old_version_line_is_ignored(void)
{
    static const char *const docs[] = {
        "configVersion: 1.2.3\n",
        "configVersion: 1~git20261005154241.a39456ba\n",
        "configVersion: \"\"\n",
        "app: {}\n",
        "configVersion: 0.7.0\n",
    };
    for (size_t i = 0; i < sizeof(docs) / sizeof(docs[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        ASSERT_EQ(FIRC_OK, load_str(&cfg, docs[i]));
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST an_empty_document_is_refused(void)
{
    static const char *const docs[] = {"", "\n", "   \n\n", "# only a comment\n"};
    for (size_t i = 0; i < sizeof(docs) / sizeof(docs[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        ASSERT_EQ(FIRC_ERR_STATE, load_str(&cfg, docs[i]));
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST overlay_and_defaults(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "app:\n"
        "  dnsProxy:\n"
        "    host:\n"
        "      port: 5353\n"
        "  link: [br0]\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ(5353, cfg.app.dns_proxy.host.port);
    ASSERT_STR_EQ("[::]", cfg.app.dns_proxy.host.address);
    ASSERT_STR_EQ("127.0.0.1", cfg.app.dns_proxy.upstream.address);
    ASSERT_EQ(53, cfg.app.dns_proxy.upstream.port);
    ASSERT_EQ(5000 * FIRC_DURATION_MS, cfg.app.dns_proxy.timeout);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a device selector lost on a round trip, or an empty one written. */
TEST device_selector_round_trips_and_an_empty_one_is_not_written(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: kids\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    devices:\n"
        "      allow: [192.168.1.0/24, 'policy:Kids']\n"
        "      deny: [192.168.1.5]\n"
        "    rules: []\n"
        "  - id: 0a1b2c3e\n"
        "    name: all\n"
        "    interface: nwg1\n"
        "    enable: true\n"
        "    rules: []\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ_FMT((size_t)2, cfg.groups[0]->devices.n_allow, "%zu");
    ASSERT_STR_EQ("policy:Kids", cfg.groups[0]->devices.allow[1]);
    ASSERT_EQ_FMT((size_t)1, cfg.groups[0]->devices.n_deny, "%zu");
    ASSERT_EQ_FMT((size_t)0, cfg.groups[1]->devices.n_allow, "%zu");

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer(&cfg, &out, &out_len));
    ASSERT(strstr(out, "policy:Kids") != NULL);
    ASSERT(strstr(out, "192.168.1.5") != NULL);
    ASSERTm("one devices key: the group without a selector gets none",
            strstr(out, "devices") != NULL && strstr(strstr(out, "devices") + 7, "devices") == NULL);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_EQ_FMT((size_t)2, back.groups[0]->devices.n_allow, "%zu");
    ASSERT_STR_EQ("192.168.1.0/24", back.groups[0]->devices.allow[0]);
    ASSERT_EQ_FMT((size_t)1, back.groups[0]->devices.n_deny, "%zu");
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: an empty device entry accepted at load. */
TEST a_device_entry_that_is_nothing_fails_the_load(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: kids\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    devices:\n"
        "      allow: [the-tv]\n"
        "    rules: []\n";
    ASSERT(load_str(&cfg, doc) != FIRC_OK);
    firc_config_clear(&cfg);
    PASS();
}

TEST legacy_duration_normalization(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "app:\n"
        "  dnsProxy:\n"
        "    timeout: 5000\n"
        "  netfilter:\n"
        "    ipset:\n"
        "      additionalTTL: 3600\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ(5000 * FIRC_DURATION_MS, cfg.app.dns_proxy.timeout);
    firc_config_clear(&cfg);
    PASS();
}

TEST absent_enable_is_false(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    name: G\n"
        "    color: '#AABBCC'\n"
        "    rules:\n"
        "      - id: 6f34ee91\n"
        "        type: domain\n"
        "        rule: example.com\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ(1u, (unsigned)cfg.n_groups);
    ASSERT_FALSE(cfg.groups[0]->enable);
    ASSERT_FALSE(cfg.groups[0]->rules[0]->enable);
    firc_config_clear(&cfg);
    PASS();
}

TEST duplicate_ids_fail(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "  - id: d663876a\n";
    ASSERT_EQ(FIRC_ERR_EXIST, load_str(&cfg, doc));
    firc_config_clear(&cfg);
    PASS();
}

static const char *rules_doc(const char *a, const char *b, const char *c)
{
    static char doc[512];
    snprintf(doc, sizeof(doc),
             "configVersion: 0.7.0\n"
             "groups:\n"
             "  - id: d663876a\n"
             "    rules:\n"
             "      - {id: %s, type: domain, rule: a.com, enable: true}\n"
             "      - {id: %s, type: domain, rule: b.com, enable: true}\n"
             "      - {id: %s, type: domain, rule: c.com, enable: true}\n",
             a, b, c);
    return doc;
}

/* Catches: a repeated rule id let through, or only neighbours compared. */
TEST a_rule_id_repeated_anywhere_in_a_group_fails(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_EXIST, load_str(&cfg, rules_doc("0000aa01", "0000aa02", "0000aa01")));
    firc_config_clear(&cfg);
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, rules_doc("0000aa01", "0000aa02", "0000aa03")));
    ASSERT_EQ_FMT((size_t)3, cfg.groups[0]->n_rules, "%zu");
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the zero id slipping past a set that never stores it. */
TEST two_zero_rule_ids_fail_and_one_loads(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_EXIST, load_str(&cfg, rules_doc("00000000", "0000aa02", "00000000")));
    firc_config_clear(&cfg);
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, rules_doc("00000000", "0000aa02", "0000aa03")));
    firc_config_clear(&cfg);
    PASS();
}

TEST type_mismatch_fails(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str(&cfg, "configVersion: 0.7.0\napp:\n  httpWeb:\n"
                             "    enabled: 1\n"));
    firc_config_clear(&cfg);

    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str(&cfg, "configVersion: 0.7.0\napp:\n  httpWeb:\n"
                             "    host:\n      port: \"8080\"\n"));
    firc_config_clear(&cfg);

    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str(&cfg, "configVersion: 0.7.0\napp:\n  httpWeb:\n"
                             "    host:\n      port: 70000\n"));
    firc_config_clear(&cfg);
    PASS();
}

TEST corrupt_yaml_fails(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_PROTO, load_str(&cfg, "a: [unclosed\n  b: }{"));
    firc_config_clear(&cfg);
    PASS();
}

TEST a_subnet_rule_keeps_its_proto_and_ports(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    name: g\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules:\n"
        "      - id: 6f34ee91\n"
        "        type: subnet\n"
        "        rule: 10.0.0.0/8\n"
        "        enable: true\n"
        "        proto: udp\n"
        "        ports: 53,1000-2000\n"
        "      - id: 6f34ee92\n"
        "        type: subnet\n"
        "        rule: 10.1.0.0/16\n"
        "        enable: true\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ(2, (int)cfg.groups[0]->n_rules);
    ASSERT_STR_EQ("udp", cfg.groups[0]->rules[0]->proto);
    ASSERT_STR_EQ("53,1000-2000", cfg.groups[0]->rules[0]->ports);
    ASSERT(cfg.groups[0]->rules[1]->proto == NULL);
    ASSERT(cfg.groups[0]->rules[1]->ports == NULL);

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT(strstr(out, "proto: udp\n") != NULL);
    ASSERT(strstr(out, "ports: 53,1000-2000\n") != NULL);
    ASSERTm("written once, for the rule that has them",
            strstr(strstr(out, "proto:") + 1, "proto:") == NULL && strstr(strstr(out, "ports:") + 1, "ports:") == NULL);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_STR_EQ("53,1000-2000", back.groups[0]->rules[0]->ports);
    ASSERT(back.groups[0]->rules[1]->ports == NULL);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST check_interface_round_trips(void) {
    firc_config_t cfg, back;
    firc_config_init_defaults(&cfg);
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.99.0\napp:\n  autolist: {checkInterface: ppp0, mode: add, keepSubdomains: true}\n"));
    ASSERT_STR_EQ("ppp0", cfg.app.autolist.check_iface);
    ASSERT_STR_EQ("add", cfg.app.autolist.mode);
    char *out = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_SETTINGS, &out, &len));
    ASSERT(strstr(out, "checkInterface: ppp0") != NULL);
    firc_config_init_defaults(&back);
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_STR_EQ("ppp0", back.app.autolist.check_iface);
    ASSERT_STR_EQ("add", back.app.autolist.mode);
    ASSERT(back.app.autolist.keep_subdomains);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST recheck_interface_key_is_gone(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.99.0\napp:\n  autolist: {recheckInterface: wan}\n"));
    ASSERT_STR_EQ("", cfg.app.autolist.check_iface);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_rule_keeps_the_host_the_autolist_added_it_for(void)
{
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    const char *doc =
        "configVersion: 0.99.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    name: Autolist\n"
        "    interface: nwg0\n"
        "    rules:\n"
        "      - {id: 6f34ee91, type: namespace, rule: example.com, enable: false, autolist: www.example.com}\n"
        "      - {id: 6f34ee92, type: namespace, rule: bad.example, enable: true, autolist: 'not a host'}\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_STR_EQ("www.example.com", cfg.groups[0]->rules[0]->autolist);
    ASSERT_EQ(NULL, cfg.groups[0]->rules[1]->autolist);
    char *out = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &len));
    ASSERT(strstr(out, "autolist: www.example.com") != NULL);
    firc_config_t back;
    firc_config_init_defaults(&back);
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_STR_EQ("www.example.com", back.groups[0]->rules[0]->autolist);
    ASSERT_FALSE(back.groups[0]->rules[0]->enable);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_domain_listed_rule_keeps_its_flag(void)
{
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    const char *doc =
        "configVersion: 0.99.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    name: Autolist\n"
        "    interface: nwg0\n"
        "    rules:\n"
        "      - {id: 6f34ee91, type: namespace, rule: many.example, enable: true, autolist: b.many.example, "
        "autolistByDomain: true}\n"
        "      - {id: 6f34ee92, type: namespace, rule: one.example, enable: true, autolist: one.example}\n"
        "      - {id: 6f34ee93, type: namespace, rule: hand.example, enable: true, autolistByDomain: true}\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT(cfg.groups[0]->rules[0]->autolist_by_domain);
    ASSERT_FALSE(cfg.groups[0]->rules[1]->autolist_by_domain);
    ASSERT_FALSEm("a rule with no marker was never listed", cfg.groups[0]->rules[2]->autolist_by_domain);
    char *out = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &len));
    const char *first = strstr(out, "autolistByDomain: true");
    ASSERTm(out, first != NULL);
    ASSERTm(out, strstr(first + 1, "autolistByDomain") == NULL);
    firc_config_t back;
    firc_config_init_defaults(&back);
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT(back.groups[0]->rules[0]->autolist_by_domain);
    ASSERT_STR_EQ("b.many.example", back.groups[0]->rules[0]->autolist);
    ASSERT_FALSE(back.groups[0]->rules[1]->autolist_by_domain);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a key written to the wrong file, or the two files not loading back to the tree that was split. */
TEST the_two_halves_hold_the_whole_config(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "app:\n"
        "  httpWeb:\n"
        "    enabled: false\n"
        "    host:\n"
        "      address: 127.0.0.1\n"
        "      port: 9999\n"
        "  link: [br0, eth3]\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    name: Example\n"
        "    color: '#ffffff'\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules:\n"
        "      - id: 6f34ee91\n"
        "        name: Wildcard Example\n"
        "        type: wildcard\n"
        "        rule: '*wildcard.example.com'\n"
        "        enable: true\n"
        "  - id: aa11bb22\n"
        "    name: A list\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    lists:\n"
        "      - id: 7a7a7a01\n"
        "        url: https://example.com/list.txt\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));

    char *whole = NULL, *settings = NULL, *groups = NULL;
    size_t whole_len = 0, settings_len = 0, groups_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer(&cfg, &whole, &whole_len));
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_SETTINGS, &settings,
                                                    &settings_len));
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &groups, &groups_len));

    ASSERTm("settings carry the app block", strncmp(settings, "app:\n", 5) == 0);
    ASSERT_FALSEm("and not the groups", strstr(settings, "groups:") != NULL);
    ASSERT_FALSEm("nor a list", strstr(settings, "\n  lists:") != NULL);
    ASSERTm("groups carry the groups", strncmp(groups, "groups:\n", 8) == 0);
    ASSERTm("and their lists with them", strstr(groups, "\n  lists:\n") != NULL);
    ASSERT_FALSEm("and not the app block", strstr(groups, "\napp:") != NULL);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, firc_config_load_buffer(&back, settings, settings_len));
    ASSERT_EQ(FIRC_OK, firc_config_load_buffer(&back, groups, groups_len));

    char *again = NULL;
    size_t again_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer(&back, &again, &again_len));
    ASSERT_EQ_FMT(whole_len, again_len, "%zu");
    ASSERT_STR_EQ(whole, again);

    free(whole);
    free(settings);
    free(groups);
    free(again);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: groups.yaml looked for anywhere but beside the settings file. */
TEST the_groups_file_sits_next_to_the_settings_file(void)
{
    char out[64];
    ASSERT_EQ(FIRC_OK, firc_config_groups_path("/opt/etc/firc/firc.conf", out, sizeof(out)));
    ASSERT_STR_EQ("/opt/etc/firc/groups.yaml", out);

    ASSERT_EQ(FIRC_OK, firc_config_groups_path("firc.conf", out, sizeof(out)));
    ASSERT_STR_EQ("groups.yaml", out);

    ASSERT_EQ(FIRC_OK, firc_config_groups_path("/tmp/x/anything.yaml", out, sizeof(out)));
    ASSERT_STR_EQm("the name of the settings file does not matter", "/tmp/x/groups.yaml", out);

    char exact[sizeof("/opt/etc/firc/groups.yaml")];
    ASSERT_EQ(FIRC_OK, firc_config_groups_path("/opt/etc/firc/firc.conf", exact, sizeof(exact)));
    ASSERT_STR_EQ("/opt/etc/firc/groups.yaml", exact);
    ASSERT_EQ_FMTm("and one byte less is refused", FIRC_ERR_INVAL,
                   firc_config_groups_path("/opt/etc/firc/firc.conf", exact, sizeof(exact) - 1),
                   "%d");

    char tiny[8];
    ASSERT_EQ(FIRC_ERR_INVAL,
              firc_config_groups_path("/opt/etc/firc/firc.conf", tiny, sizeof(tiny)));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_config_groups_path(NULL, out, sizeof(out)));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_config_groups_path("firc.conf", out, 0));
    PASS();
}

TEST save_shape_matches_committed_fixture(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    name: Example\n"
        "    color: '#ffffff'\n"
        "    interface: nwg0\n"
        "    enable: false\n"
        "    rules:\n"
        "      - id: 6f34ee91\n"
        "        name: Wildcard Example\n"
        "        type: wildcard\n"
        "        rule: '*wildcard.example.com'\n"
        "        enable: true\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer(&cfg, &out, &out_len));

    const char *want =
        "app:\n"
        "  httpWeb:\n"
        "    enabled: true\n"
        "    host:\n"
        "      address: '[::]'\n"
        "      port: 666\n"
        "  dnsProxy:\n"
        "    host:\n"
        "      address: '[::]'\n"
        "      port: 3553\n"
        "    upstream:\n"
        "      address: 127.0.0.1\n"
        "      port: 53\n"
        "    disableRemap53: false\n"
        "    disableDropAAAA: false\n"
        "    dropHttps: false\n"
        "    disableStats: false\n"
        "    unmatchedTtl: 1m0s\n"
        "    maxIdleConns: 10\n"
        "    maxConcurrent: 100\n"
        "    timeout: 5s\n"
        "    groupTimeout: 1s\n"
        "  netfilter:\n"
        "    iptables:\n"
        "      chainPrefix: FIRC_\n"
        "    disableIPv4: false\n"
        "    disableIPv6: false\n"
        "    startMarkTableIndex: 1718186595\n"
        "  addressPool:\n"
        "    v4:\n"
        "      pool: 198.18.0.0/15\n"
        "      chunk: 24\n"
        "    v6:\n"
        "      pool: \"\"\n"
        "      chunk: 64\n"
        "    ttlClamp: 5m0s\n"
        "    maxNames: 65536\n"
        "  link:\n"
        "  - br0\n"
        "  update:\n"
        "    check: false\n"
        "  traffic:\n"
        "    disk: true\n"
        "  check:\n"
        "    url: http://cp.cloudflare.com/generate_204\n"
        "    wanUrl: \"\"\n"
        "    interval: 30s\n"
        "    timeout: 5s\n"
        "    serviceInterval: 5m0s\n"
        "  autolist:\n"
        "    enabled: false\n"
        "    group: \"\"\n"
        "    mode: candidates\n"
        "    keepSubdomains: false\n"
        "    failThreshold: 3\n"
        "    failTime: 1m0s\n"
        "    retransThreshold: 3\n"
        "    exclude: []\n"
        "    recheck: false\n"
        "    recheckInterval: 6h0m0s\n"
        "    checkInterface: \"\"\n"
        "  speedtest:\n"
        "    host: iperf3-vie-at.alwyzon.net\n"
        "    ports: 5201-5210\n"
        "groups:\n"
        "- id: d663876a\n"
        "  name: Example\n"
        "  interface: nwg0\n"
        "  enable: false\n"
        "  rules:\n"
        "  - id: 6f34ee91\n"
        "    type: wildcard\n"
        "    rule: '*wildcard.example.com'\n"
        "    enable: true\n";
    ASSERT_STR_EQ(want, out);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST quoted_id_shapes(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: \"12345678\"\n"
        "  - id: 666e0000\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer(&cfg, &out, &out_len));
    ASSERT(strstr(out, "- id: \"12345678\"\n") != NULL);
    ASSERT(strstr(out, "- id: \"666e0000\"\n") != NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: an addressPool field written but not read back, or read into the wrong field. */
TEST fakeip_block_is_read_back(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg,
                                "configVersion: 0.1.0\n"
                                "app:\n"
                                "  addressPool:\n"
                                "    v4:\n"
                                "      pool: 203.0.113.0/26\n"
                                "      chunk: 30\n"
                                "    v6:\n"
                                "      pool: fd00:dead:beef::/48\n"
                                "      chunk: 60\n"
                                "    ttlClamp: 90s\n"
                                "    maxNames: 1234\n"));

    ASSERT_STR_EQ("203.0.113.0/26", cfg.app.fakeip.v4.pool);
    ASSERT_EQ_FMT(30u, (unsigned)cfg.app.fakeip.v4.chunk, "%u");
    ASSERT_STR_EQ("fd00:dead:beef::/48", cfg.app.fakeip.v6.pool);
    ASSERT_EQ_FMT(60u, (unsigned)cfg.app.fakeip.v6.chunk, "%u");
    ASSERT_EQ_FMT((uint64_t)(90 * FIRC_DURATION_SEC), (uint64_t)cfg.app.fakeip.ttl_clamp, "%" PRIu64);
    ASSERT_EQ_FMT(1234u, cfg.app.fakeip.max_names, "%u");

    firc_config_clear(&cfg);

    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.1.0\napp:\n  link: []\n"));
    ASSERT_STR_EQ("198.18.0.0/15", cfg.app.fakeip.v4.pool);
    ASSERT_EQ_FMT(64u, (unsigned)cfg.app.fakeip.v6.chunk, "%u");
    ASSERT_EQ_FMT((uint64_t)(300 * FIRC_DURATION_SEC), (uint64_t)cfg.app.fakeip.ttl_clamp, "%" PRIu64);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a pool geometry the pool would refuse accepted at load, for either family. */
TEST fakeip_bad_geometry_is_refused(void)
{
    static const struct {
        const char *why;
        const char *block;
    } bad[] = {
        {"chunk wider than the pool leaves nothing to slice",
         "    v4:\n      pool: 198.18.0.0/15\n      chunk: 8\n"},
        {"chunk equal to the pool is a single chunk, not a slicing",
         "    v4:\n      pool: 198.18.0.0/15\n      chunk: 15\n"},
        {"a chunk past the address width does not exist",
         "    v4:\n      pool: 198.18.0.0/15\n      chunk: 100\n"},
        {"a /31 chunk holds two addresses, both of them reserved",
         "    v4:\n      pool: 198.18.0.0/15\n      chunk: 31\n"},
        {"not an address at all",
         "    v4:\n      pool: not-an-address\n      chunk: 24\n"},
        {"an address with no prefix is not a pool",
         "    v4:\n      pool: 198.18.0.0\n      chunk: 24\n"},
        {"a base with bits below the prefix is not a CIDR block",
         "    v4:\n      pool: 198.18.0.1/15\n      chunk: 24\n"},
        {"the family comes from the text, so this is not a v4 pool",
         "    v4:\n      pool: fd00::/48\n      chunk: 64\n"},
        {"and the reverse, in the v6 slot",
         "    v6:\n      pool: 198.18.0.0/15\n      chunk: 24\n"},
        {"2^48 chunks cannot be counted in 32 bits",
         "    v6:\n      pool: fd00::/16\n      chunk: 64\n"},
        {"the v6 pool is generated as a /48, so a /40 chunk is wider than it",
         "    v6:\n      chunk: 40\n"},
        {"a family is a mapping; a scalar here is a typo, not a pool",
         "    v4: 198.18.0.0/15\n"},
        {"a chunk wider than any address, past the getter's own ceiling — it is "
         "truncated to a byte on the way in, so 280 would become 24 and pass",
         "    v4:\n      pool: 198.18.0.0/15\n      chunk: 280\n"},
        {"and the v6 equivalent, where 320 would become 64",
         "    v6:\n      pool: fd00:dead:beef::/48\n      chunk: 320\n"},
        {"a /0 pool is the whole address space, which is not ours to claim",
         "    v4:\n      pool: 0.0.0.0/0\n      chunk: 24\n"},
        {"and the v6 equivalent",
         "    v6:\n      pool: ::/0\n      chunk: 64\n"},
        {"exactly 2^32 chunks is one too many for the uint32_t counting them",
         "    v6:\n      pool: fd00::/32\n      chunk: 64\n"},
        {"there is no generated v4 pool, so an empty one names nothing",
         "    v4:\n      pool: \"\"\n      chunk: 24\n"},
    };

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "configVersion: 0.1.0\napp:\n  addressPool:\n%s", bad[i].block);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        firc_err_t got = load_str(&cfg, doc);
        firc_config_clear(&cfg);
        if (got != FIRC_ERR_INVAL) {
            FAILm(bad[i].why);
        }
    }
    PASS();
}

/* Catches: a valid pool geometry refused at load. */
TEST fakeip_good_geometry_is_accepted(void)
{
    static const char *good[] = {
        "    v4:\n      pool: 198.18.0.0/15\n      chunk: 24\n",
        "    v4:\n      pool: 203.0.113.0/26\n      chunk: 30\n",
        "    v6:\n      pool: fd00:dead:beef:1::/96\n      chunk: 126\n",
        "    v6:\n      pool: fd12:3456:789a:b000::/52\n      chunk: 64\n",
        "    v6:\n      chunk: 64\n",
        "    ttlClamp: 60s\n",
    };

    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "configVersion: 0.1.0\napp:\n  addressPool:\n%s", good[i]);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        firc_err_t got = load_str(&cfg, doc);
        firc_config_clear(&cfg);
        if (got != FIRC_OK) {
            FAILm(good[i]);
        }
    }
    PASS();
}

/* Catches: maxNames 0 accepted, which the pool reads as the default bound. */
TEST fakeip_zero_max_names_is_refused(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str(&cfg, "configVersion: 0.1.0\napp:\n  addressPool:\n    maxNames: 0\n"));
    firc_config_clear(&cfg);

    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK,
              load_str(&cfg, "configVersion: 0.1.0\napp:\n  addressPool:\n    maxNames: 1\n"));
    ASSERT_EQ_FMT(1u, cfg.app.fakeip.max_names, "%u");
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a scalar or list addressPool accepted and silently replaced by the defaults. */
TEST an_address_pool_that_is_not_a_mapping_is_refused(void)
{
    static const char *bad[] = {
        "configVersion: 0.1.0\napp:\n  addressPool: 100.64.0.0/10\n",
        "configVersion: 0.1.0\napp:\n  addressPool: 42\n",
        "configVersion: 0.1.0\napp:\n  addressPool:\n    - v4\n    - v6\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        firc_err_t got = load_str(&cfg, bad[i]);
        firc_config_clear(&cfg);
        if (got != FIRC_ERR_INVAL) { FAILm(bad[i]); }
    }

    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.1.0\napp:\n  addressPool:\n"));
    ASSERT_STR_EQ("198.18.0.0/15", cfg.app.fakeip.v4.pool);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a clamp whose derived window passes the one-year ceiling accepted at load. */
TEST windows_past_the_ceiling_are_refused(void)
{
    static const char *bad[] = {
        "configVersion: 0.1.0\napp:\n  addressPool:\n    ttlClamp: 87600h\n",
        "configVersion: 0.1.0\napp:\n  addressPool:\n    ttlClamp: 4392h\n",
        "configVersion: 0.1.0\napp:\n  addressPool:\n    ttlClamp: 15724801s\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        firc_err_t got = load_str(&cfg, bad[i]);
        firc_config_clear(&cfg);
        if (got != FIRC_ERR_INVAL) { FAILm(bad[i]); }
    }

    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK,
              load_str(&cfg, "configVersion: 0.1.0\napp:\n  addressPool:\n    ttlClamp: 4368h\n"));
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a refused clamp not naming its key, or the cap off by a second either way. */
TEST a_clamp_past_182_days_is_refused_naming_its_key(void)
{
    char path[] = "/tmp/firc_clamp_log_XXXXXX";
    int fd = tmpdirs_mkstemp(path);
    ASSERT(fd >= 0);
    firc_log_set_fd(fd);
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_err_t got = load_str(&cfg, "configVersion: 0.1.0\napp:\n  addressPool:\n    ttlClamp: 15724801s\n");
    firc_config_clear(&cfg);
    firc_log_set_fd(2);
    char buf[512] = {0};
    ssize_t n = pread(fd, buf, sizeof(buf) - 1, 0);
    close(fd);
    ASSERT_EQ(FIRC_ERR_INVAL, got);
    ASSERT(n > 0);
    ASSERT(strstr(buf, "app.addressPool.ttlClamp") != NULL);

    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.1.0\napp:\n  addressPool:\n    ttlClamp: 15724800s\n"));
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: an idleWindow from an old file surviving into the saved file. */
TEST an_old_idle_window_is_dropped_by_the_next_save(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.1.0\napp:\n  addressPool:\n    ttlClamp: 90s\n    idleWindow: 12h\n"));
    char *out = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer(&cfg, &out, &len));
    ASSERT(strstr(out, "idleWindow") == NULL);
    ASSERT(strstr(out, "ttlClamp: 1m30s") != NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a second overlay without the block clearing a refusal from an earlier one. */
TEST a_later_load_cannot_launder_a_refused_geometry(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str(&cfg, "configVersion: 0.1.0\napp:\n  addressPool:\n"
                             "    v4:\n      pool: 198.18.0.0/15\n      chunk: 8\n"));
    ASSERT_EQ_FMT(8u, (unsigned)cfg.app.fakeip.v4.chunk, "%u");

    ASSERT_EQ_FMTm("the geometry is still the refused one, so this must refuse too",
                   (int)FIRC_ERR_INVAL,
                   (int)load_str(&cfg, "configVersion: 0.1.0\napp:\n  link: []\n"), "%d");
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a file that still has showAllInterfaces refused, its value type-checked, or the key written back. */
TEST a_file_with_show_all_interfaces_still_loads(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.7.0\napp:\n  showAllInterfaces: true\n  link: [br1]\n"));
    ASSERT_STR_EQ("br1", cfg.app.link[0]);
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.7.0\napp:\n  showAllInterfaces: [1]\n"));
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_SETTINGS, &out, &out_len));
    ASSERT_EQ(NULL, strstr(out, "showAllInterfaces"));
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the saver omitting the key, so the next page save turns the daily check off. */
TEST the_update_check_survives_load_and_save(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_FALSE(cfg.app.update.check);
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.7.0\napp:\n  update:\n    check: true\n"));
    ASSERT(cfg.app.update.check);
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_SETTINGS, &out, &out_len));
    ASSERT(strstr(out, "  update:\n    check: true\n") != NULL);
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, firc_config_load_buffer(&back, out, out_len));
    ASSERT(back.app.update.check);
    free(out);
    firc_config_clear(&back);
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.7.0\napp:\n  link: []\n"));
    ASSERTm("an absent key keeps the earlier value", cfg.app.update.check);
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&cfg, "configVersion: 0.7.0\napp:\n  update:\n    check: [1]\n"));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&cfg, "configVersion: 0.7.0\napp:\n  update: 3\n"));
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a log level still read from the file, refused, or written back. */
TEST a_log_level_in_the_file_loads_as_an_unknown_key(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.7.0\napp:\n  logLevel: loud\n"));
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_SETTINGS, &out, &out_len));
    ASSERT(strstr(out, "logLevel") == NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST an_upstream_that_is_not_an_address_is_refused(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&cfg, "configVersion: 0.7.0\napp:\n  dnsProxy:\n"
                                             "    upstream: {address: dns.example}\n"));
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the loader still reading `skin`, or the saver still writing it. */
TEST a_conf_that_still_names_a_skin_loads_and_drops_it(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.7.0\napp:\n  httpWeb:\n    skin: custom\n"));
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_SETTINGS, &out, &out_len));
    ASSERT_FALSE(strstr(out, "skin") != NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_conf_that_still_names_the_fake_ptr_switch_loads_and_drops_it(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "configVersion: 0.7.0\napp:\n  dnsProxy:\n    disableFakePTR: true\n"
                                      "    disableDropAAAA: true\n"));
    ASSERTm("control: the keys around it are still read", cfg.app.dns_proxy.disable_drop_aaaa);
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_SETTINGS, &out, &out_len));
    ASSERT_EQ(NULL, strstr(out, "FakePTR"));
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

#define LIST_GROUP_DOC                                                                             \
    "configVersion: 0.7.0\n"                                                                       \
    "groups:\n"                                                                                    \
    "  - id: 5eba1111\n"                                                                           \
    "    name: ads\n"                                                                              \
    "    interface: nwg0\n"                                                                        \
    "    enable: true\n"                                                                           \
    "    lists:\n"                                                                                 \
    "      - id: 7a7a7a01\n"                                                                       \
    "        url: 'https://example.invalid/l.txt'\n"                                               \
    "        interval: 86400\n"

/* Adds a group with a list to `cfg`; NULL on OOM. */
static firc_group_list_t *add_list_group(firc_config_t *cfg, const char *name)
{
    firc_group_t *g = firc_group_new();
    if (g == NULL) { return NULL; }
    g->id = test_random_id();
    test_group_set_list(g);
    if (g->n_lists == 0 || firc_strset(&g->name, name) != FIRC_OK ||
        firc_strset(&g->iface, "nwg0") != FIRC_OK ||
        firc_strset(&g->lists[0]->url, "https://example.invalid/l.txt") != FIRC_OK ||
        firc_config_add_group(cfg, g) != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    g->enable = true;
    return g->lists[0];
}

/* Catches: a group's list logging a line at every load. */
TEST a_group_list_in_the_new_shape_loads_quietly(void)
{
    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_err_t err = load_str(&cfg, LIST_GROUP_DOC
                              "        overrides:\n"
                              "          - rule: edited.example.com\n"
                              "            enable: false\n");
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    char out[1024];
    ssize_t got = read(fds[0], out, sizeof(out) - 1);
    close(fds[0]);
    if (got < 0) { got = 0; }
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMTm("nothing to say", (size_t)0, (size_t)got, "%zu");
    ASSERT_EQ(1, (int)cfg.n_groups);
    ASSERT(firc_group_list_find_override(cfg.groups[0]->lists[0],
                                         &(firc_sub_rule_key_t){.text = "edited.example.com"}) != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a saved list writing its fetched rules instead of only the overrides. */
TEST a_saved_group_list_carries_edits_not_rules(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_group_list_t *l = add_list_group(&cfg, "ads");
    ASSERT(l != NULL);
    l->interval = 86400;
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&l->rules, "fetched.example.com", "namespace", true,
                                           test_random_id()));
    bool off = false;
    ASSERT_EQ(FIRC_OK,
             firc_group_list_set_override(
                 l, &(firc_sub_rule_key_t){.text = "edited.example.com"}, "domain", &off));

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));

    ASSERTm("the file has an overrides list", strstr(out, "overrides:") != NULL);
    ASSERTm("naming the edited rule by its text", strstr(out, "edited.example.com") != NULL);
    ASSERTm("with the type it was given", strstr(out, "domain") != NULL);
    ASSERT_FALSEm("and the fetched rule is not in the file at all",
                  strstr(out, "fetched.example.com") != NULL);
    ASSERT_FALSEm("nor is a rules key under the list",
                  strstr(strstr(out, "lists:"), "rules:") != NULL);

    free(out);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: an untouched list writing anything but an empty overrides list. */
TEST a_group_list_with_no_edits_writes_an_empty_list(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_group_list_t *l = add_list_group(&cfg, "ads");
    ASSERT(l != NULL);
    for (int i = 0; i < 100; i++) {
        char text[64];
        snprintf(text, sizeof(text), "n%d.example.com", i);
        ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&l->rules, text, "namespace", true, test_random_id()));
    }

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT(strstr(out, "overrides: []") != NULL);
    ASSERT_FALSEm("a hundred rules add nothing to the file",
                  strstr(out, "n99.example.com") != NULL);
    ASSERT_FALSEm("nor the first of them", strstr(out, "n0.example.com") != NULL);

    free(out);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a list's overrides lost on a save and load. */
TEST overrides_round_trip(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: 'ads.example.com'\n"
                                "            type: domain\n"
                                "            enable: false\n"
                                "          - rule: 'other.example.com'\n"
                                "            type: wildcard\n"));
    ASSERT_EQ(1, (int)cfg.n_groups);
    const firc_sub_override_t *o =
        firc_group_list_find_override(cfg.groups[0]->lists[0],
                                      &(firc_sub_rule_key_t){.text = "ads.example.com"});
    ASSERT(o != NULL);
    ASSERT_STR_EQ("domain", o->type);
    ASSERTm("an enable key means an opinion about enable", o->has_enable);
    ASSERT_FALSE(o->enable);

    const firc_sub_override_t *o2 =
        firc_group_list_find_override(cfg.groups[0]->lists[0],
                                      &(firc_sub_rule_key_t){.text = "other.example.com"});
    ASSERT(o2 != NULL);
    ASSERT_STR_EQ("wildcard", o2->type);
    ASSERT_FALSEm("and no enable key means none", o2->has_enable);

    firc_config_clear(&cfg);
    PASS();
}

/* Catches: an override's list_type, proto or ports dropped on save or load, so its key stops matching. */
TEST an_override_with_a_full_key_round_trips(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: '10.0.0.0/8'\n"
                                "            list_type: subnet\n"
                                "            proto: udp\n"
                                "            ports: \"53\"\n"
                                "            enable: false\n"));
    firc_sub_rule_key_t key = {
        .text = "10.0.0.0/8", .list_type = "subnet", .proto = "udp", .ports = "53"};
    const firc_sub_override_t *o = firc_group_list_find_override(cfg.groups[0]->lists[0], &key);
    ASSERTm("the full key is found right after loading", o != NULL);
    ASSERT_FALSE(o->enable);

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERTm("list_type is saved", strstr(out, "list_type: subnet") != NULL);
    ASSERTm("proto is saved", strstr(out, "proto: udp") != NULL);
    ASSERTm("ports is saved", strstr(out, "ports: \"53\"") != NULL);
    firc_config_clear(&cfg);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, firc_config_load_buffer(&back, out, out_len));
    const firc_sub_override_t *o2 = firc_group_list_find_override(back.groups[0]->lists[0], &key);
    ASSERTm("the same full key finds it again after the reload", o2 != NULL);
    ASSERT_FALSE(o2->enable);
    free(out);
    firc_config_clear(&back);
    PASS();
}

/* Catches: an override key not folded at load, so it misses the folded rule it names. */
TEST an_override_key_is_folded_like_the_rule_it_names(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: 'Ads.Example.COM.'\n"
                                "            enable: false\n"
                                "          - rule: '\\A(?:^Ads\\.example\\.com$)\\z'\n"
                                "            enable: false\n"));
    ASSERT_EQ(1, (int)cfg.n_groups);
    ASSERT(firc_group_list_find_override(cfg.groups[0]->lists[0],
                                         &(firc_sub_rule_key_t){.text = "ads.example.com"}) != NULL);
    ASSERT(firc_group_list_find_override(cfg.groups[0]->lists[0],
                                         &(firc_sub_rule_key_t){.text = "Ads.Example.COM."}) == NULL);
    ASSERT(firc_group_list_find_override(cfg.groups[0]->lists[0],
                                         &(firc_sub_rule_key_t){.text = "\\A(?:^Ads\\.example\\.com$)\\z"}) != NULL);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_hand_typed_regex_override_key_is_not_folded(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: '^A\\D+\\.com$'\n"
                                "            enable: false\n"));
    ASSERT_EQ(1, (int)cfg.n_groups);
    ASSERT(firc_group_list_find_override(cfg.groups[0]->lists[0],
                                         &(firc_sub_rule_key_t){.text = "^A\\D+\\.com$"}) != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a list-typed regex key with no metacharacter folded at load. */
TEST a_list_typed_regex_override_key_is_not_folded_without_a_metacharacter(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: 'ABC'\n"
                                "            list_type: regex\n"
                                "            enable: false\n"));
    ASSERT_EQ(1, (int)cfg.n_groups);
    ASSERTm("the mixed-case key is kept as written",
            firc_group_list_find_override(
                cfg.groups[0]->lists[0], &(firc_sub_rule_key_t){.text = "ABC", .list_type = "regex"}) !=
                NULL);
    ASSERTm("it was not folded to lower case",
            firc_group_list_find_override(
                cfg.groups[0]->lists[0], &(firc_sub_rule_key_t){.text = "abc", .list_type = "regex"}) ==
                NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: an override with an unusable type dropped whole, switching its rule back on. */
TEST an_unusable_override_type_does_not_take_the_enable_with_it(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: 'ads.example.com'\n"
                                "            type: subnet\n"
                                "            enable: false\n"));
    const firc_sub_override_t *o =
        firc_group_list_find_override(cfg.groups[0]->lists[0],
                                      &(firc_sub_rule_key_t){.text = "ads.example.com"});
    ASSERTm("the entry survives", o != NULL);
    ASSERT_EQm("without the type nobody can use", NULL, o->type);
    ASSERTm("and with the switch the operator threw", o->has_enable);
    ASSERT_FALSE(o->enable);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: an override type checked without the rule's proto, keeping a type that cannot carry it. */
TEST an_override_type_unusable_with_its_own_proto_is_dropped(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: 'a.com'\n"
                                "            proto: udp\n"
                                "            type: domain\n"
                                "            enable: false\n"));
    const firc_sub_override_t *o = firc_group_list_find_override(
        cfg.groups[0]->lists[0], &(firc_sub_rule_key_t){.text = "a.com", .proto = "udp"});
    ASSERTm("the entry survives", o != NULL);
    ASSERT_EQm("domain cannot carry a proto, so the type is dropped", NULL, o->type);
    ASSERTm("and the switch the operator threw is kept", o->has_enable);
    ASSERT_FALSE(o->enable);
    firc_config_clear(&cfg);
    PASS();
}

TEST an_override_to_dscp_is_dropped(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: '46'\n"
                                "            type: dscp\n"
                                "            enable: false\n"));
    const firc_sub_override_t *o =
        firc_group_list_find_override(cfg.groups[0]->lists[0], &(firc_sub_rule_key_t){.text = "46"});
    ASSERT(o != NULL);
    ASSERT_EQ(NULL, o->type);
    ASSERT(o->has_enable);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a hand rule whose proto or ports cannot be used loaded without a word, left for every rebuild to say. */
TEST a_hand_rule_unusable_for_its_ports_is_said_at_load(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_event_reset_for_test();
    firc_log_set_output_floor(FIRC_LOG_ERROR);
    firc_err_t err = load_str(&cfg,
                              "groups:\n"
                              "  - id: d663876a\n"
                              "    name: g\n"
                              "    interface: nwg0\n"
                              "    enable: true\n"
                              "    rules:\n"
                              "      - id: 6f34ee91\n"
                              "        type: subnet\n"
                              "        rule: 10.0.0.0/8\n"
                              "        enable: true\n"
                              "        ports: 53\n");
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    ASSERT_EQ(FIRC_OK, err);
    firc_event_t ev[4];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 4, &next, &dropped);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT_EQ(FIRC_LOG_WARN, ev[0].u.log.level);
    ASSERTm(ev[0].u.log.text, strstr(ev[0].u.log.text, "ports need a protocol") != NULL);
    ASSERTm(ev[0].u.log.text, strstr(ev[0].u.log.text, "rule \"10.0.0.0/8\"") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

static const char *or_none(const char *s) { return s != NULL ? s : "(none)"; }

#define WEIRD_COMMENT "Meta: \xc2\xab" "CDN\xc2\xbb #1 \\ \"x\""

/* Catches: a comment cut, altered by quoting, lost on save, or written as an empty key for a rule without one. */
TEST a_rules_comment_round_trips_through_yaml(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "groups:\n"
        "  - id: d663876a\n"
        "    name: g\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules:\n"
        "      - id: 6f34ee91\n"
        "        type: domain\n"
        "        rule: example.com\n"
        "        enable: true\n"
        "        comment: 'Meta: \xc2\xab" "CDN\xc2\xbb #1 \\ \"x\"'\n"
        "      - id: 6f34ee92\n"
        "        type: domain\n"
        "        rule: example.org\n"
        "        enable: true\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_STR_EQ(WEIRD_COMMENT, or_none(cfg.groups[0]->rules[0]->comment));
    ASSERT(cfg.groups[0]->rules[1]->comment == NULL);

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT(strstr(out, "comment:") != NULL);
    ASSERTm("written once, for the rule that has one", strstr(strstr(out, "comment:") + 1, "comment:") == NULL);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_STR_EQ(WEIRD_COMMENT, or_none(back.groups[0]->rules[0]->comment));
    ASSERT(back.groups[0]->rules[1]->comment == NULL);
    char *again = NULL;
    size_t again_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&back, FIRC_CFG_GROUPS, &again, &again_len));
    ASSERT_EQ_FMT(out_len, again_len, "%zu");
    ASSERT_MEM_EQ(out, again, out_len);
    free(again);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_groups_icon_round_trips_and_none_is_not_written(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "groups:\n"
        "  - id: d663876a\n"
        "    name: YouTube\n"
        "    icon: orz3.Color!YouTube\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "  - id: d663876b\n"
        "    name: old\n"
        "    interface: nwg0\n"
        "    enable: true\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_STR_EQ("orz3.Color!YouTube", or_none(cfg.groups[0]->icon));
    ASSERT(cfg.groups[1]->icon == NULL);

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT(strstr(out, "icon: orz3.Color!YouTube\n") != NULL);
    ASSERTm("written once, for the group that has one", strstr(strstr(out, "icon:") + 1, "icon:") == NULL);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_STR_EQ("orz3.Color!YouTube", or_none(back.groups[0]->icon));
    ASSERT(back.groups[1]->icon == NULL);
    char *again = NULL;
    size_t again_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&back, FIRC_CFG_GROUPS, &again, &again_len));
    ASSERT_EQ_FMT(out_len, again_len, "%zu");
    ASSERT_MEM_EQ(out, again, out_len);
    free(again);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_group_check_url_round_trips_and_none_is_not_written(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "groups:\n"
        "  - id: d663876a\n"
        "    name: ai\n"
        "    check: https://chatgpt.com/\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "  - id: d663876b\n"
        "    name: old\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "  - id: d663876c\n"
        "    name: blank\n"
        "    check: ''\n"
        "    interface: nwg0\n"
        "    enable: true\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_STR_EQ("https://chatgpt.com/", or_none(cfg.groups[0]->check));
    ASSERT(cfg.groups[1]->check == NULL);
    ASSERT(cfg.groups[2]->check == NULL);
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT(strstr(out, "check: https://chatgpt.com/\n") != NULL);
    ASSERTm("written once", strstr(strstr(out, "check:") + 1, "check:") == NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_bad_icon_in_the_file_is_dropped_with_a_warning(void)
{
    static const char *const bad[] = {"../etc/passwd", "a b", "\"\"", "https://x.example/a.png",
                                      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "groups:\n"
                 "  - id: d663876a\n"
                 "    name: g\n"
                 "    icon: '%s'\n"
                 "    interface: nwg0\n"
                 "    enable: true\n"
                 "    rules:\n"
                 "      - id: 6f34ee91\n"
                 "        type: domain\n"
                 "        rule: example.com\n"
                 "        enable: true\n",
                 bad[i]);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        ASSERT_EQ_FMTm(bad[i], FIRC_OK, load_str(&cfg, doc), "%d");
        ASSERTm(bad[i], cfg.groups[0]->icon == NULL);
        ASSERT_EQ_FMTm(bad[i], (size_t)1, cfg.groups[0]->n_rules, "%zu");
        firc_config_clear(&cfg);
    }
    static const char *const shapes[] = {"[YouTube]", "{name: YouTube}", "\n      - YouTube"};
    for (size_t i = 0; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "groups:\n"
                 "  - id: d663876a\n"
                 "    name: g\n"
                 "    icon: %s\n"
                 "    interface: nwg0\n"
                 "    enable: true\n",
                 shapes[i]);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        ASSERT_EQ_FMTm(shapes[i], FIRC_OK, load_str(&cfg, doc), "%d");
        ASSERT_EQ_FMTm(shapes[i], (size_t)1, cfg.n_groups, "%zu");
        ASSERTm(shapes[i], cfg.groups[0]->icon == NULL);
        firc_config_clear(&cfg);
    }
    ASSERT(firc_group_icon_ok("Streaming!CN"));
    ASSERT(firc_group_icon_ok("iQIYI&bilibili"));
    ASSERT(firc_group_icon_ok("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    ASSERT_FALSE(firc_group_icon_ok(""));
    ASSERT_FALSE(firc_group_icon_ok(NULL));
    PASS();
}

/* Catches: a bad comment in the file failing the load or taking its rule along, kept unsaid, or padding kept. */
TEST a_bad_comment_in_the_file_is_dropped_with_a_warning(void)
{
    char long_comment[300] = "";
    for (int i = 0; i < 127; i++) { strcat(long_comment, "\xd1\x8f"); }
    strcat(long_comment, "a\xd1\x8f");
    char doc[2048];
    snprintf(doc, sizeof(doc),
             "groups:\n"
             "  - id: d663876a\n"
             "    name: g\n"
             "    interface: nwg0\n"
             "    enable: true\n"
             "    rules:\n"
             "      - id: 6f34ee91\n"
             "        type: domain\n"
             "        rule: long.example\n"
             "        enable: true\n"
             "        comment: %s\n"
             "      - id: 6f34ee92\n"
             "        type: domain\n"
             "        rule: tab.example\n"
             "        enable: true\n"
             "        comment: \"a\\tb\"\n"
             "      - id: 6f34ee93\n"
             "        type: domain\n"
             "        rule: c1.example\n"
             "        enable: true\n"
             "        comment: \"a\\u0085b\"\n"
             "      - id: 6f34ee94\n"
             "        type: domain\n"
             "        rule: padded.example\n"
             "        enable: true\n"
             "        comment: '  kept  '\n"
             "      - id: 6f34ee95\n"
             "        type: domain\n"
             "        rule: blank.example\n"
             "        enable: true\n"
             "        comment: '   '\n",
             long_comment);
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_event_reset_for_test();
    firc_log_set_output_floor(FIRC_LOG_ERROR);
    firc_err_t err = load_str(&cfg, doc);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMT((size_t)5, cfg.groups[0]->n_rules, "%zu");
    ASSERT(cfg.groups[0]->rules[0]->comment == NULL);
    ASSERT(cfg.groups[0]->rules[1]->comment == NULL);
    ASSERT(cfg.groups[0]->rules[2]->comment == NULL);
    ASSERT_STR_EQ("kept", or_none(cfg.groups[0]->rules[3]->comment));
    ASSERT(cfg.groups[0]->rules[4]->comment == NULL);
    firc_event_t ev[8];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 8, &next, &dropped);
    ASSERT_EQ_FMT((size_t)3, n, "%zu");
    ASSERT_EQ(FIRC_LOG_WARN, ev[0].u.log.level);
    ASSERT_STR_EQ("config: group \"g\", rule \"long.example\" (type \"domain\"): comment is longer than 256 bytes; "
                  "the comment is dropped",
                  ev[0].u.log.text);
    ASSERT_STR_EQ("config: group \"g\", rule \"tab.example\" (type \"domain\"): comment holds a control character; "
                  "the comment is dropped",
                  ev[1].u.log.text);
    ASSERTm(ev[2].u.log.text, strstr(ev[2].u.log.text, "rule \"c1.example\"") != NULL);
    ASSERTm(ev[2].u.log.text, strstr(ev[2].u.log.text, "control character") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

TEST an_override_that_was_only_a_bad_type_is_dropped(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: 'ads.example.com'\n"
                                "            type: subnet\n"));
    ASSERT_EQ_FMTm("nothing left to say", 0, (int)cfg.groups[0]->lists[0]->n_overrides, "%d");
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a `type:` key written for an override that set no type. */
TEST an_override_with_no_type_writes_no_type_key(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_group_list_t *l = add_list_group(&cfg, "ads");
    ASSERT(l != NULL);
    bool off = false;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(
                           l, &(firc_sub_rule_key_t){.text = "ads.example.com"}, NULL, &off));

    char *out = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &len));
    ASSERTm("the entry is there", strstr(out, "ads.example.com") != NULL);
    ASSERTm("with its enable", strstr(strstr(out, "ads.example.com"), "enable: false") != NULL);
    ASSERT_FALSEm("and no type key at all", strstr(out, "type:") != NULL);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, firc_config_load_buffer(&back, out, len));
    const firc_sub_override_t *o =
        firc_group_list_find_override(back.groups[0]->lists[0],
                                      &(firc_sub_rule_key_t){.text = "ads.example.com"});
    ASSERT(o != NULL);
    ASSERT_EQ(NULL, o->type);
    ASSERT(o->has_enable);
    ASSERT_FALSE(o->enable);

    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: proto or ports keys written for an override that set neither. */
TEST an_override_with_no_spec_writes_no_spec_keys(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_group_list_t *l = add_list_group(&cfg, "ads");
    ASSERT(l != NULL);
    bool off = false;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(
                           l, &(firc_sub_rule_key_t){.text = "ads.example.com"}, "domain", &off));

    char *out = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &len));
    ASSERTm("the entry is there", strstr(out, "ads.example.com") != NULL);
    ASSERT_FALSEm("no list_type key", strstr(out, "list_type:") != NULL);
    ASSERT_FALSEm("no proto key", strstr(out, "proto:") != NULL);
    ASSERT_FALSEm("no ports key", strstr(out, "ports:") != NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a full-key edit missing a legacy entry, so the rule reads as off again after a reload. */
TEST enabling_a_legacy_override_by_its_full_key_survives_a_reload(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: 'ads.example.com'\n"
                                "            enable: false\n"));
    firc_group_list_t *l = cfg.groups[0]->lists[0];
    bool on = true;
    ASSERT_EQ(FIRC_OK,
              firc_group_list_set_override(
                  l, &(firc_sub_rule_key_t){.text = "ads.example.com", .list_type = "domain"}, NULL,
                  &on));

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT_FALSEm("nothing left to disagree about -- the legacy entry is adopted and cleared",
                  strstr(out, "ads.example.com") != NULL);
    firc_config_clear(&cfg);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, firc_config_load_buffer(&back, out, out_len));
    free(out);

    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK,
              firc_sub_rules_push(&rules, "ads.example.com", "domain", true, test_random_id()));
    firc_sub_apply_overrides(back.groups[0]->lists[0], &rules);
    ASSERTm("the rule reads enabled after the reload", firc_sub_rules_enable(&rules, 0));

    firc_sub_rules_free(&rules);
    firc_config_clear(&back);
    PASS();
}

/* Catches: an older legacy entry shadowing a typed one after a reload, losing the chosen type. */
TEST a_type_edit_on_a_legacy_overridden_rule_survives_a_reload(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: 'ads.example.com'\n"
                                "            enable: false\n"));
    firc_group_list_t *l = cfg.groups[0]->lists[0];
    ASSERT_EQ(FIRC_OK,
              firc_group_list_set_override(
                  l, &(firc_sub_rule_key_t){.text = "ads.example.com", .list_type = "domain"},
                  "wildcard", NULL));
    ASSERT_EQ_FMTm("the legacy entry is adopted, not duplicated", 1, (int)l->n_overrides, "%d");

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    firc_config_clear(&cfg);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, firc_config_load_buffer(&back, out, out_len));
    free(out);

    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK,
              firc_sub_rules_push(&rules, "ads.example.com", "domain", true, test_random_id()));
    firc_sub_apply_overrides(back.groups[0]->lists[0], &rules);
    ASSERT_STR_EQm("the type survived the reload", "wildcard", firc_sub_rules_type(&rules, 0));
    ASSERT_FALSEm("and so did the old enable opinion", firc_sub_rules_enable(&rules, 0));

    firc_sub_rules_free(&rules);
    firc_config_clear(&back);
    PASS();
}

/* Loads a YAML document into `cfg` and copies what was logged at INFO and above into `out`. */
static firc_err_t load_str_logged(firc_config_t *cfg, const char *doc, char *out, size_t cap)
{
    int fds[2];
    if (pipe(fds) != 0) { return FIRC_ERR_IO; }
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    firc_err_t err = load_str(cfg, doc);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    ssize_t n = read(fds[0], out, cap - 1);
    close(fds[0]);
    if (n < 0) { n = 0; }
    out[n] = '\0';
    return err;
}

TEST a_mac_entry_is_loaded_and_saved_canonical(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: kids\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    devices:\n"
        "      allow: ['mac:AA-BB-CC-DD-EE-0F', '192.168.1.0/24']\n"
        "      deny: ['mac:AA-BB-CC-DD-EE-10']\n"
        "    rules: []\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_STR_EQm("held canonical", "mac:aa:bb:cc:dd:ee:0f", cfg.groups[0]->devices.allow[0]);
    ASSERT_STR_EQm("an address entry untouched", "192.168.1.0/24", cfg.groups[0]->devices.allow[1]);
    ASSERT_STR_EQm("deny is canonicalised too", "mac:aa:bb:cc:dd:ee:10", cfg.groups[0]->devices.deny[0]);

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer(&cfg, &out, &out_len));
    ASSERT(strstr(out, "mac:aa:bb:cc:dd:ee:0f") != NULL);
    ASSERT(strstr(out, "mac:aa:bb:cc:dd:ee:10") != NULL);
    ASSERT_FALSEm("no trace of the form it was written in", strstr(out, "AA-BB") != NULL);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_STR_EQ("mac:aa:bb:cc:dd:ee:0f", back.groups[0]->devices.allow[0]);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a bad device entry refused in silence, or naming the wrong list. */
TEST a_bad_device_entry_fails_the_load_naming_the_group_and_the_key(void)
{
    struct {
        const char *devices, *key, *entry, *word;
    } bad[] = {
        {"allow: ['mac:aa:bb:cc:dd:ee']", "devices.allow", "mac:aa:bb:cc:dd:ee", "MAC"},
        {"deny: [the-tv]", "devices.deny", "the-tv", "neither"},
        {"deny: ['policy:']", "devices.deny", "policy:", "no policy"},
        {"allow: not-a-list", "devices.allow", "is not a list of device names", "names"},
        {"deny: [{a: b}]", "devices.deny", "is not a list of device names", "names"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "configVersion: 0.7.0\n"
                 "groups:\n"
                 "  - id: 0a1b2c3d\n"
                 "    name: kids\n"
                 "    interface: nwg0\n"
                 "    enable: true\n"
                 "    devices: {%s}\n"
                 "    rules: []\n",
                 bad[i].devices);
        char log[2048];
        ASSERT_FALSEm(bad[i].entry, load_str_logged(&cfg, doc, log, sizeof(log)) == FIRC_OK);
        ASSERTm(log, strstr(log, "\"kids\"") != NULL);
        ASSERTm(log, strstr(log, bad[i].key) != NULL);
        ASSERTm(log, strstr(log, bad[i].entry) != NULL);
        ASSERTm(log, strstr(log, bad[i].word) != NULL);
        firc_config_clear(&cfg);
    }
    PASS();
}

/* Catches: a group without `resolve` not tunnelling, or a default `resolve` block written. */
TEST a_group_without_resolve_tunnels_and_writes_no_resolve_key(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: nl\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules: []\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT(cfg.groups[0]->resolve.tunnel);
    ASSERT(cfg.groups[0]->resolve.server == NULL || cfg.groups[0]->resolve.server[0] == '\0');
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT_FALSEm("no resolve key for the default", strstr(out, "resolve") != NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_group_resolve_round_trips(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: off\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    resolve: {tunnel: false}\n"
        "    rules: []\n"
        "  - id: 0a1b2c3e\n"
        "    name: own\n"
        "    interface: nwg1\n"
        "    enable: true\n"
        "    resolve:\n"
        "      server: '[2620:fe::fe]:853'\n"
        "    rules: []\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_FALSE(cfg.groups[0]->resolve.tunnel);
    ASSERT(cfg.groups[1]->resolve.tunnel);
    ASSERT_STR_EQ("[2620:fe::fe]:853", cfg.groups[1]->resolve.server);

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    free(out);
    ASSERT_FALSE(back.groups[0]->resolve.tunnel);
    ASSERT(back.groups[0]->resolve.server == NULL || back.groups[0]->resolve.server[0] == '\0');
    ASSERT(back.groups[1]->resolve.tunnel);
    ASSERT_STR_EQ("[2620:fe::fe]:853", back.groups[1]->resolve.server);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a sink resolve server accepted, or refused without naming the group and key. */
TEST a_sink_resolve_server_fails_the_load_and_names_the_key(void)
{
    const char *bad[] = {"127.0.0.1", "0.0.0.0:53", "::1", "dns.google", "9.9.9.9:0"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "configVersion: 0.7.0\n"
                 "groups:\n"
                 "  - id: 0a1b2c3d\n"
                 "    name: nl\n"
                 "    interface: nwg0\n"
                 "    enable: true\n"
                 "    resolve: {server: '%s'}\n"
                 "    rules: []\n",
                 bad[i]);
        char log[2048];
        ASSERT_FALSEm(bad[i], load_str_logged(&cfg, doc, log, sizeof(log)) == FIRC_OK);
        ASSERTm(log, strstr(log, "resolve.server") != NULL);
        ASSERTm(log, strstr(log, "\"nl\"") != NULL);
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_bad_group_check_url_fails_the_load_and_names_the_key(void)
{
    const char *bad[] = {"ftp://x", "chatgpt.com", "https://a b/", "https://[::1]/"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "groups:\n"
                 "  - id: 0a1b2c3d\n"
                 "    name: nl\n"
                 "    interface: nwg0\n"
                 "    enable: true\n"
                 "    check: '%s'\n",
                 bad[i]);
        char log[2048];
        ASSERT_FALSEm(bad[i], load_str_logged(&cfg, doc, log, sizeof(log)) == FIRC_OK);
        ASSERTm(log, strstr(log, "check") != NULL);
        ASSERTm(log, strstr(log, "\"nl\"") != NULL);
        firc_config_clear(&cfg);
    }
    PASS();
}

/* Catches: a list of servers refused, rewritten on save, or a bad list loading or refused without naming its entry. */
TEST a_resolve_server_list_loads_and_a_bad_one_names_its_entry(void)
{
    const char *good =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: nl\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    resolve: {server: '1.1.1.1, [2620:fe::fe]:853'}\n"
        "    rules: []\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, good));
    ASSERT_STR_EQ("1.1.1.1, [2620:fe::fe]:853", cfg.groups[0]->resolve.server);
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    free(out);
    ASSERT_STR_EQ("1.1.1.1, [2620:fe::fe]:853", back.groups[0]->resolve.server);
    firc_config_clear(&back);
    firc_config_clear(&cfg);

    struct { const char *server; const char *named; } bad[] = {
        {"1.1.1.1, dns.google", "\"dns.google\" is not an address literal"},
        {"1.1.1.1,,9.9.9.9", "\"1.1.1.1,,9.9.9.9\" has an empty entry"},
        {"1.1.1.1,", "\"1.1.1.1,\" has an empty entry"},
        {"1.1.1.1,1.0.0.1,9.9.9.9,8.8.8.8,8.8.4.4", "names more than 4 servers"},
        {"9.9.9.9, 9.9.9.9", "names \"9.9.9.9\" twice"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "configVersion: 0.7.0\n"
                 "groups:\n"
                 "  - id: 0a1b2c3d\n"
                 "    name: nl\n"
                 "    interface: nwg0\n"
                 "    enable: true\n"
                 "    resolve: {server: '%s'}\n"
                 "    rules: []\n",
                 bad[i].server);
        char log[2048];
        ASSERT_FALSEm(bad[i].server, load_str_logged(&cfg, doc, log, sizeof(log)) == FIRC_OK);
        ASSERTm(log, strstr(log, "resolve.server") != NULL);
        ASSERTm(log, strstr(log, bad[i].named) != NULL);
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_group_resolver_may_be_a_doh_url(void)
{
    const char *good =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: nl\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    resolve: {server: '1.1.1.1, https://dns.comss.one/dns-query'}\n"
        "    rules: []\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, good));
    ASSERT_STR_EQ("1.1.1.1, https://dns.comss.one/dns-query", cfg.groups[0]->resolve.server);
    firc_config_clear(&cfg);

    const char *bad = "    resolve: {server: 'http://dns.comss.one/dns-query'}\n";
    char doc[512];
    snprintf(doc, sizeof(doc),
             "configVersion: 0.7.0\ngroups:\n  - id: 0a1b2c3d\n    name: nl\n    interface: nwg0\n"
             "    enable: true\n%s    rules: []\n",
             bad);
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    char log[2048];
    ASSERT_FALSE(load_str_logged(&cfg, doc, log, sizeof(log)) == FIRC_OK);
    ASSERT(strstr(log, "resolve.server \"http://dns.comss.one/dns-query\"") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_group_resolver_may_be_a_dot_url(void)
{
    const char *good =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: nl\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    resolve: {server: '1.1.1.1, tls://1.1.1.1:853#one.one.one.one'}\n"
        "    rules: []\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, good));
    ASSERT_STR_EQ("1.1.1.1, tls://1.1.1.1:853#one.one.one.one", cfg.groups[0]->resolve.server);
    firc_config_clear(&cfg);

    const char *bad = "    resolve: {server: 'tls://dns.comss.one/dns-query'}\n";
    char doc[512];
    snprintf(doc, sizeof(doc),
             "configVersion: 0.7.0\ngroups:\n  - id: 0a1b2c3d\n    name: nl\n    interface: nwg0\n"
             "    enable: true\n%s    rules: []\n",
             bad);
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    char log[2048];
    ASSERT_FALSE(load_str_logged(&cfg, doc, log, sizeof(log)) == FIRC_OK);
    ASSERT(strstr(log, "resolve.server \"tls://dns.comss.one/dns-query\"") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a non-mapping `resolve` or a non-bool `tunnel` loading. */
TEST a_resolve_of_the_wrong_shape_fails_the_load(void)
{
    const char *bad[] = {"resolve: 9.9.9.9", "resolve: {tunnel: maybe}", "resolve: [9.9.9.9]"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        char doc[512];
        snprintf(doc, sizeof(doc),
                 "configVersion: 0.7.0\ngroups:\n  - id: 0a1b2c3d\n    name: nl\n"
                 "    interface: nwg0\n    enable: true\n    %s\n    rules: []\n",
                 bad[i]);
        ASSERT_FALSEm(bad[i], load_str(&cfg, doc) == FIRC_OK);
        firc_config_clear(&cfg);
    }
    PASS();
}

/* Catches: an old `subscriptions:` key dropped silently, or warned once per entry. */
TEST a_file_with_subscriptions_warns_once(void)
{
    char out[4096];
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_err_t err = load_str_logged(&cfg,
                                     "configVersion: 0.7.0\n"
                                     "groups:\n"
                                     "  - id: 0a1b2c3d\n"
                                     "    name: kids\n"
                                     "    interface: nwg0\n"
                                     "    enable: true\n"
                                     "    rules: []\n"
                                     "subscriptions:\n"
                                     "  - id: 5eba1111\n"
                                     "    name: ads\n"
                                     "    url: 'https://example.invalid/a.txt'\n"
                                     "  - id: 5eba2222\n"
                                     "    name: more\n"
                                     "    url: 'https://example.invalid/b.txt'\n",
                                     out, sizeof(out));
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMTm("the groups are loaded", (size_t)1, cfg.n_groups, "%zu");
    int lines = 0;
    for (const char *p = out; (p = strstr(p, "\"subscriptions\" key is no longer read")) != NULL; p++) {
        lines++;
    }
    ASSERT_EQ_FMTm("said once, not per entry", 1, lines, "%d");
    ASSERTm("as a warning", strstr(out, "WRN") != NULL);
    ASSERTm("the count", strstr(out, "2 entries are ignored") != NULL);
    ASSERTm("the first url", strstr(out, "https://example.invalid/a.txt") != NULL);
    ASSERTm("the second url", strstr(out, "https://example.invalid/b.txt") != NULL);
    ASSERTm("no tail for two", strstr(out, "more") == NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: every subscription url printed, or those past three dropped without a count. */
TEST a_long_subscriptions_key_names_three_urls_and_counts_the_rest(void)
{
    char out[4096];
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str_logged(&cfg,
                                       "configVersion: 0.7.0\n"
                                       "subscriptions:\n"
                                       "  - url: 'https://example.invalid/1.txt'\n"
                                       "  - url: 'https://example.invalid/2.txt'\n"
                                       "  - url: 'https://example.invalid/3.txt'\n"
                                       "  - url: 'https://example.invalid/4.txt'\n"
                                       "  - url: 'https://example.invalid/5.txt'\n",
                                       out, sizeof(out)));
    ASSERTm("the count", strstr(out, "5 entries are ignored") != NULL);
    ASSERTm("the third url", strstr(out, "https://example.invalid/3.txt") != NULL);
    ASSERTm("not the fourth", strstr(out, "https://example.invalid/4.txt") == NULL);
    ASSERTm("the rest counted", strstr(out, "and 2 more") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: `subscriptions: []` reported as ignored entries, or not at all. */
TEST an_empty_subscriptions_key_says_nothing_is_lost(void)
{
    char out[4096];
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str_logged(&cfg, "configVersion: 0.7.0\nsubscriptions: []\n", out, sizeof(out)));
    ASSERTm("said", strstr(out, "\"subscriptions\" key is no longer read") != NULL);
    ASSERTm("nothing lost", strstr(out, "it holds no entries, nothing is lost") != NULL);
    ASSERTm("no entries counted", strstr(out, "entries are ignored") == NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a group's list block not read, read at the wrong nesting, or saved with rules. */
TEST a_group_list_round_trips(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: ads\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules: []\n"
        "    lists:\n"
        "      - id: 7a7a7a01\n"
        "        url: 'https://example.invalid/l.txt'\n"
        "        interval: 86400\n"
        "        last_update: 1700000000\n"
        "        overrides:\n"
        "          - rule: 'Ads.Example.COM'\n"
        "            type: domain\n"
        "            enable: false\n"
        "          - rule: '\\A(?:^Weird\\.Example\\.com$)\\z'\n"
        "            enable: false\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ(1, (int)cfg.n_groups);
    ASSERT(cfg.groups[0]->n_lists != 0);
    ASSERT_STR_EQ("https://example.invalid/l.txt", cfg.groups[0]->lists[0]->url);
    ASSERT_EQ_FMT((uint32_t)86400, cfg.groups[0]->lists[0]->interval, "%u");
    ASSERT_EQ_FMTm("an old file's last_update loads and is not read", (uint32_t)0,
                   cfg.groups[0]->lists[0]->last_update, "%u");
    const firc_sub_override_t *o =
        firc_group_list_find_override(cfg.groups[0]->lists[0],
                                      &(firc_sub_rule_key_t){.text = "ads.example.com"});
    ASSERTm("a mixed-case key is folded", o != NULL);
    ASSERT_STR_EQ("domain", o->type);
    ASSERT_FALSE(o->enable);
    ASSERT_FALSEm("the unfolded original key is gone",
                  firc_group_list_find_override(cfg.groups[0]->lists[0],
                                                &(firc_sub_rule_key_t){.text = "Ads.Example.COM"}) != NULL);
    const firc_sub_override_t *o2 = firc_group_list_find_override(
        cfg.groups[0]->lists[0], &(firc_sub_rule_key_t){.text = "\\A(?:^Weird\\.Example\\.com$)\\z"});
    ASSERTm("a regex key is not folded", o2 != NULL);
    ASSERT_FALSE(o2->enable);

    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&cfg.groups[0]->lists[0]->rules,
                                           "must-not-be-written.example.com", FIRC_RULE_DOMAIN,
                                           true, (firc_id_t){{9, 9, 0, 0}}));

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    const char *rules_pos = strstr(out, "rules:");
    const char *list_pos = strstr(out, "lists:");
    ASSERT(rules_pos != NULL);
    ASSERTm("lists: is written", list_pos != NULL);
    ASSERTm("lists: comes after the group's own rules:", list_pos > rules_pos);
    ASSERT_FALSEm("the list's own rule is not written",
                  strstr(out, "must-not-be-written.example.com") != NULL);
    ASSERT_FALSEm("no list rules key is written", strstr(list_pos, "rules:") != NULL);
    cfg.groups[0]->lists[0]->last_update = 1700000000;
    char *again = NULL;
    size_t again_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &again, &again_len));
    ASSERT_FALSEm("last_update is not written", strstr(again, "last_update") != NULL);
    free(again);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    free(out);
    ASSERT(back.groups[0]->n_lists != 0);
    ASSERT_STR_EQ("https://example.invalid/l.txt", back.groups[0]->lists[0]->url);
    ASSERT_EQ_FMT((uint32_t)86400, back.groups[0]->lists[0]->interval, "%u");
    ASSERT(firc_group_list_find_override(back.groups[0]->lists[0],
                                         &(firc_sub_rule_key_t){.text = "ads.example.com"}) != NULL);
    ASSERT(firc_group_list_find_override(back.groups[0]->lists[0],
                                         &(firc_sub_rule_key_t){.text = "\\A(?:^Weird\\.Example\\.com$)\\z"}) != NULL);

    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a list without a url accepted at load. */
TEST a_group_list_without_a_url_fails_the_load(void)
{
    firc_config_t cfg;
    char buf[4096];
    int fds[2];

    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    const char *missing =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: ads\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules: []\n"
        "    lists:\n"
        "      - id: 7a7a7a01\n"
        "        interval: 86400\n";
    firc_err_t err = load_str(&cfg, missing);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    ssize_t n = read(fds[0], buf, sizeof(buf) - 1);
    close(fds[0]);
    ASSERT(err != FIRC_OK);
    if (n < 0) { n = 0; }
    buf[n] = '\0';
    ASSERTm("a missing url names the group in the error", strstr(buf, "ads") != NULL);
    firc_config_clear(&cfg);

    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_fd(fds[1]);
    const char *empty =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: ads\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules: []\n"
        "    lists:\n"
        "      - id: 7a7a7a01\n"
        "        url: ''\n";
    err = load_str(&cfg, empty);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    n = read(fds[0], buf, sizeof(buf) - 1);
    close(fds[0]);
    ASSERT(err != FIRC_OK);
    if (n < 0) { n = 0; }
    buf[n] = '\0';
    ASSERTm("an empty url names the group in the error", strstr(buf, "ads") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: `lists: null` refused instead of read as no list. */
TEST a_null_lists_is_no_lists(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: ads\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules: []\n"
        "    lists: null\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ(1, (int)cfg.n_groups);
    ASSERT(cfg.groups[0]->n_lists == 0);
    firc_config_clear(&cfg);
    PASS();
}

#define LISTS_HEAD                                                                                 \
    "configVersion: 0.7.0\n"                                                                       \
    "groups:\n"                                                                                    \
    "  - id: 0a1b2c3d\n"                                                                           \
    "    name: ads\n"                                                                              \
    "    interface: nwg0\n"                                                                        \
    "    enable: true\n"                                                                           \
    "    rules: []\n"

static void id_text(firc_id_t id, char *buf) { firc_id_format(id, buf); }

/* Catches: a list lost, reordered, or its id or overrides changed by a save and load. */
TEST lists_round_trip_three(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LISTS_HEAD
                                "    lists:\n"
                                "      - id: 0c0c0c03\n"
                                "        url: 'https://c.example/c.txt'\n"
                                "        interval: 300\n"
                                "        last_update: 1700000003\n"
                                "      - id: 0a0a0a01\n"
                                "        url: 'https://a.example/a.txt'\n"
                                "        interval: 100\n"
                                "        last_update: 1700000001\n"
                                "        overrides:\n"
                                "          - rule: x.example.com\n"
                                "            type: domain\n"
                                "            enable: false\n"
                                "      - id: 0b0b0b02\n"
                                "        url: 'https://b.example/b.txt'\n"
                                "        interval: 200\n"));
    ASSERT_EQ(3, (int)cfg.groups[0]->n_lists);
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_EQ(3, (int)back.groups[0]->n_lists);
    static const char *const ids[] = {"0c0c0c03", "0a0a0a01", "0b0b0b02"};
    static const char *const urls[] = {"https://c.example/c.txt", "https://a.example/a.txt",
                                       "https://b.example/b.txt"};
    static const uint32_t ivals[] = {300, 100, 200};
    for (size_t i = 0; i < 3; i++) {
        const firc_group_list_t *l = back.groups[0]->lists[i];
        char text[16];
        id_text(l->id, text);
        ASSERT_STR_EQ(ids[i], text);
        ASSERT_STR_EQ(urls[i], l->url);
        ASSERT_EQ_FMT(ivals[i], l->interval, "%u");
    }
    ASSERT_EQ(1, (int)back.groups[0]->lists[1]->n_overrides);
    ASSERT_FALSE(back.groups[0]->lists[1]->overrides[0]->enable);
    ASSERT_EQ(0, (int)back.groups[0]->lists[0]->n_overrides);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST fetch_via_round_trips_and_is_always_written(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LISTS_HEAD
                                "    lists:\n"
                                "      - id: 0a0a0a01\n"
                                "        url: 'https://a.example/a.txt'\n"
                                "        fetchVia: group\n"
                                "      - id: 0b0b0b02\n"
                                "        url: 'https://b.example/b.txt'\n"
                                "        fetchVia: tunnel1\n"
                                "      - id: 0c0c0c03\n"
                                "        url: 'https://c.example/c.txt'\n"
                                "        fetchVia: iface:PPPoE0\n"
                                "      - id: 0d0d0d04\n"
                                "        url: 'https://d.example/d.txt'\n"
                                "      - id: 0e0e0e05\n"
                                "        url: 'https://e.example/e.txt'\n"
                                "        fetchVia: '12345678'\n"));
    static const char *const want[] = {"group", "tunnel1", "iface:PPPoE0", "wan", "12345678"};
    for (size_t i = 0; i < 5; i++) { ASSERT_STR_EQ(want[i], cfg.groups[0]->lists[i]->fetch_via); }
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    const char *d = strstr(out, "https://d.example/d.txt");
    ASSERTm(out, d != NULL);
    ASSERTm(out, strstr(d, "fetchVia: wan\n") != NULL);
    ASSERTm(out, strstr(out, "fetchVia: group\n") != NULL);
    ASSERTm(out, strstr(out, "fetchVia: tunnel1\n") != NULL);
    ASSERTm(out, strstr(out, "fetchVia: iface:PPPoE0\n") != NULL);
    ASSERTm(out, strstr(out, "fetchVia: \"12345678\"\n") != NULL);
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    for (size_t i = 0; i < 5; i++) { ASSERT_STR_EQ(want[i], back.groups[0]->lists[i]->fetch_via); }
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST fetch_via_group_on_a_block_dns_or_hosts_group_refuses_the_file(void)
{
    static const struct {
        const char *head, *name;
    } groups[] = {
        {"groups:\n  - id: 0000af01\n    name: B\n    interface: block\n", "\"B\""},
        {"groups:\n  - id: 0000af02\n    name: D\n    interface: dns\n    resolve:\n      server: 9.9.9.9\n", "\"D\""},
        {"groups:\n  - id: 0000b201\n    name: H\n    interface: hosts\n", "\"H\""},
    };
    static const char *const fine[] = {"wan", "tunnel1", "iface:PPPoE0"};
    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        char doc[512];
        firc_config_t cfg;
        for (size_t j = 0; j < sizeof(fine) / sizeof(fine[0]); j++) {
            snprintf(doc, sizeof(doc), "%s    lists:\n      - url: https://a.example/list\n        fetchVia: '%s'\n",
                     groups[i].head, fine[j]);
            ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
            ASSERT_EQm(doc, FIRC_OK, load_str(&cfg, doc));
            firc_config_clear(&cfg);
        }
        snprintf(doc, sizeof(doc), "%s    lists:\n      - url: https://a.example/list\n        fetchVia: group\n",
                 groups[i].head);
        char log[2048];
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        ASSERT_EQm(doc, FIRC_ERR_INVAL, load_str_logged(&cfg, doc, log, sizeof(log)));
        ASSERTm(log, strstr(log, groups[i].name) != NULL);
        ASSERTm(log, strstr(log, "fetchVia group is not for a list of a group whose interface is block, dns or hosts") != NULL);
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_bad_fetch_via_refuses_the_file(void)
{
    static const char *const bad[] = {"WAN", "''", "7", "[wan]"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char doc[512];
        snprintf(doc, sizeof(doc), LISTS_HEAD "    lists:\n      - url: 'https://a.example/a.txt'\n        fetchVia: %s\n",
                 bad[i]);
        firc_config_t cfg;
        char log[2048];
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        ASSERT_EQm(bad[i], FIRC_ERR_INVAL, load_str_logged(&cfg, doc, log, sizeof(log)));
        ASSERTm(log, strstr(log, "group \"ads\": a list's fetchVia must be wan, group, a tunnel id or iface:<name>") != NULL);
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_list_naming_an_unknown_tunnel_loads(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LISTS_HEAD
                                "    lists:\n"
                                "      - url: 'https://a.example/a.txt'\n"
                                "        fetchVia: tunnelX\n"));
    ASSERT_STR_EQ("tunnelX", cfg.groups[0]->lists[0]->fetch_via);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_new_list_is_wan(void)
{
    firc_group_list_t *l = firc_group_list_new();
    ASSERT(l != NULL);
    ASSERT_STR_EQ("wan", l->fetch_via);
    firc_group_list_free(l);
    PASS();
}

/* Catches: a list with no id loading with the zero id, or the id it got not being saved. */
TEST a_list_without_an_id_gets_one(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LISTS_HEAD
                                "    lists:\n"
                                "      - url: 'https://a.example/a.txt'\n"));
    ASSERT_EQ(1, (int)cfg.groups[0]->n_lists);
    ASSERT_FALSE(firc_id_is_zero(cfg.groups[0]->lists[0]->id));
    char want[16];
    id_text(cfg.groups[0]->lists[0]->id, want);
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERTm(out, strstr(out, want) != NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_list_without_an_id_gets_the_same_one_on_every_load(void)
{
    for (int i = 0; i < 2; i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        ASSERT_EQ(FIRC_OK, load_str(&cfg, "groups:\n"
                                          "  - {id: aa000001, name: a, interface: x0, lists: [{url: 'https://a.example/a.txt'}]}\n"
                                          "  - {id: aa000002, name: b, interface: x0, lists: [{url: 'https://a.example/a.txt'}]}\n"));
        char got[16];
        id_text(cfg.groups[0]->lists[0]->id, got);
        ASSERT_STR_EQ("33dd7daa", got);
        id_text(cfg.groups[1]->lists[0]->id, got);
        ASSERT_STR_EQ("59f2fded", got);
        firc_config_clear(&cfg);
    }
    PASS();
}

/* Catches: a seventeenth list accepted, or the refusal not naming the group. */
TEST seventeen_lists_refuse_the_file(void)
{
    char doc[4096] = LISTS_HEAD "    lists:\n";
    size_t at = strlen(doc);
    for (int i = 1; i <= 17; i++) {
        at += (size_t)snprintf(doc + at, sizeof(doc) - at,
                               "      - id: %08x\n        url: 'https://e.example/%d.txt'\n", i, i);
    }
    char log[2048];
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str_logged(&cfg, doc, log, sizeof(log)));
    ASSERTm(log, strstr(log, "\"ads\"") != NULL);
    ASSERTm(log, strstr(log, "more than 16 lists") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: two lists with one url accepted. */
TEST a_duplicate_list_url_refuses_the_file(void)
{
    char log[2048];
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str_logged(&cfg, LISTS_HEAD
                                              "    lists:\n"
                                              "      - id: 0a0a0a01\n"
                                              "        url: 'https://a.example/a.txt'\n"
                                              "      - id: 0b0b0b02\n"
                                              "        url: 'https://a.example/a.txt'\n",
                                              log, sizeof(log)));
    ASSERTm(log, strstr(log, "\"ads\"") != NULL);
    ASSERTm(log, strstr(log, "a list url twice") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: two lists with one id accepted. */
TEST a_duplicate_list_id_refuses_the_file(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT(load_str(&cfg, LISTS_HEAD
                    "    lists:\n"
                    "      - id: 0a0a0a01\n"
                    "        url: 'https://a.example/a.txt'\n"
                    "      - id: 0a0a0a01\n"
                    "        url: 'https://b.example/b.txt'\n") != FIRC_OK);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the old `list:` key read as a list, warned per group, or missing urls in the warning. */
TEST the_old_list_key_warns_once_and_loads_the_group(void)
{
    char doc[8192];
    size_t at = (size_t)snprintf(doc, sizeof(doc), "configVersion: 0.7.0\ngroups:\n");
    char longurl[301];
    memset(longurl, 'a', sizeof(longurl) - 1);
    memcpy(longurl, "https://long.example/", 21);
    longurl[300] = '\0';
    const char *urls[5] = {longurl, "https://two.example/l", "https://three.example/l",
                           "https://four.example/l", "https://five.example/l"};
    for (int i = 0; i < 5; i++) {
        at += (size_t)snprintf(doc + at, sizeof(doc) - at,
                               "  - id: 0a1b2c0%d\n    name: g%d\n    interface: nwg0\n    enable: true\n"
                               "    list:\n      url: '%s'\n",
                               i + 1, i + 1, urls[i]);
    }
    char log[8192];
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str_logged(&cfg, doc, log, sizeof(log)));
    ASSERT_EQ(5, (int)cfg.n_groups);
    for (size_t i = 0; i < 5; i++) { ASSERT_EQ(0, (int)cfg.groups[i]->n_lists); }
    int lines = 0;
    for (const char *p = log; (p = strstr(p, "\"list\" key is no longer read")) != NULL; p++) { lines++; }
    ASSERT_EQ_FMTm("once for the load", 1, lines, "%d");
    ASSERTm(log, strstr(log, "WRN") != NULL);
    ASSERTm("url 1 cut to 200", strstr(log, longurl) == NULL);
    char clipped[202];
    memcpy(clipped, longurl, 200);
    clipped[200] = '\0';
    ASSERTm("its first 200 chars", strstr(log, clipped) != NULL);
    clipped[200] = 'a';
    clipped[201] = '\0';
    ASSERTm("and no more", strstr(log, clipped) == NULL);
    ASSERTm("url 2", strstr(log, "https://two.example/l") != NULL);
    ASSERTm("url 3", strstr(log, "https://three.example/l") != NULL);
    ASSERTm("not url 4", strstr(log, "https://four.example/l") == NULL);
    ASSERTm("not url 5", strstr(log, "https://five.example/l") == NULL);
    ASSERTm("the rest counted", strstr(log, "and 2 more") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: `list:` beside `lists:` replacing the lists, or its url left out of the warning. */
TEST a_group_with_both_keys_reads_lists_and_counts_the_old_url(void)
{
    char log[4096];
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str_logged(&cfg, LISTS_HEAD
                                       "    list:\n"
                                       "      url: 'https://old.example/o.txt'\n"
                                       "    lists:\n"
                                       "      - id: 0a0a0a01\n"
                                       "        url: 'https://new.example/n.txt'\n",
                                       log, sizeof(log)));
    ASSERT_EQ(1, (int)cfg.groups[0]->n_lists);
    ASSERT_STR_EQ("https://new.example/n.txt", cfg.groups[0]->lists[0]->url);
    ASSERTm(log, strstr(log, "https://old.example/o.txt") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: an unsaved empty lists key written, or a group with no lists writing the old key. */
TEST a_group_with_no_lists_writes_no_list_key(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LISTS_HEAD));
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT(strstr(out, "list") == NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a `list` key written for a group without a list. */
TEST a_group_without_a_list_writes_no_list_key(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: 0a1b2c3d\n"
        "    name: kids\n"
        "    interface: nwg0\n"
        "    enable: true\n"
        "    rules: []\n";
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT(cfg.groups[0]->n_lists == 0);

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK,
              firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT_FALSEm("no list key for a manual group", strstr(out, "list:") != NULL);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    free(out);
    ASSERT(back.groups[0]->n_lists == 0);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

static char *save_groups(const firc_config_t *cfg)
{
    char *out = NULL;
    size_t len = 0;
    if (firc_config_save_buffer_part(cfg, FIRC_CFG_GROUPS, &out, &len) != FIRC_OK) { return NULL; }
    return out;
}

TEST an_interface_list_loads_in_order_and_saves_back_as_a_list(void)
{
    static const char doc[] = "groups:\n"
                              "  - id: 0000ac01\n"
                              "    name: G\n"
                              "    interface: [nwg1, tunvless0, ppp0]\n"
                              "    enable: true\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    const firc_group_t *g = cfg.groups[0];
    ASSERT_EQ_FMT((size_t)3, firc_group_n_ifaces(g), "%zu");
    ASSERT_STR_EQ("nwg1", firc_group_iface_at(g, 0));
    ASSERT_STR_EQ("tunvless0", firc_group_iface_at(g, 1));
    ASSERT_STR_EQ("ppp0", firc_group_iface_at(g, 2));
    char *out = save_groups(&cfg);
    ASSERT(out != NULL);
    ASSERT_EQ(NULL, strstr(out, "interface: nwg1"));
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_EQ_FMT((size_t)3, firc_group_n_ifaces(back.groups[0]), "%zu");
    ASSERT_STR_EQ("ppp0", firc_group_iface_at(back.groups[0], 2));
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_list_of_one_saves_as_a_string(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "groups:\n  - id: 0000ac01\n    interface: [nwg2]\n"));
    ASSERT_EQ_FMT((size_t)1, firc_group_n_ifaces(cfg.groups[0]), "%zu");
    char *out = save_groups(&cfg);
    ASSERT(out != NULL);
    ASSERT(strstr(out, "interface: nwg2\n") != NULL);
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_bad_interface_list_is_refused(void)
{
    static const char *const lists[] = {
        "[]", "[nwg0, nwg0]", "[a0, a1, a2, a3, a4]", "[blackhole, nwg0]", "[nwg0, \"bad name\"]", "[nwg0, [x]]",
    };
    for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
        char doc[160];
        snprintf(doc, sizeof(doc), "groups:\n  - id: 0000ac01\n    interface: %s\n", lists[i]);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        int rc = (int)load_str(&cfg, doc);
        if (rc != FIRC_ERR_INVAL) { FAILm(lists[i]); }
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_string_interface_still_loads_as_before(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "groups:\n  - id: 0000ac01\n    interface: \"bad name\"\n"));
    ASSERT_STR_EQ("bad name", firc_group_iface_at(cfg.groups[0], 0));
    ASSERT_EQ_FMT((size_t)1, firc_group_n_ifaces(cfg.groups[0]), "%zu");
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a block group's answer dropped on save or load, or written when it is the default. */
TEST a_block_group_round_trips_its_answer(void)
{
    static const char doc[] = "groups:\n  - id: 0000ac01\n    name: B\n    interface: block\n    block: refused\n"
                              "  - id: 0000ac02\n    name: C\n    interface: block\n    block: null\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ(FIRC_BLOCK_REFUSED, cfg.groups[0]->block);
    ASSERT_EQ(FIRC_BLOCK_NULL, cfg.groups[1]->block);
    ASSERT(firc_group_is_block(cfg.groups[0]));
    char *out = save_groups(&cfg);
    ASSERT(out != NULL);
    const char *first = strstr(out, "block: refused\n");
    ASSERT(first != NULL);
    ASSERT_EQ(NULL, strstr(first + 1, "block: "));
    ASSERT(strstr(out, "interface: block\n") != NULL);
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_EQ(FIRC_BLOCK_REFUSED, back.groups[0]->block);
    ASSERT_EQ(FIRC_BLOCK_NULL, back.groups[1]->block);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a block key honoured on a group that routes, where it would never be answered. */
TEST a_block_key_on_a_routing_group_fails_the_load(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str(&cfg, "groups:\n  - id: 0000ac01\n    name: R\n    interface: nwg0\n    block: refused\n"));
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a misspelt or mistyped answer read as the default. */
TEST an_unknown_block_answer_fails_the_load(void)
{
    static const char *const bad[] = {"nxdomian", "7", "[nxdomain]", "\"\""};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char doc[160];
        snprintf(doc, sizeof(doc), "groups:\n  - id: 0000ac01\n    interface: block\n    block: %s\n", bad[i]);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        if (load_str(&cfg, doc) != FIRC_ERR_INVAL) { FAILm(bad[i]); }
        firc_config_clear(&cfg);
    }
    PASS();
}

/* Catches: block accepted inside an interface list, where it would be routed as a plain interface name. */
TEST block_cannot_be_one_of_several(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&cfg, "groups:\n  - id: 0000ac01\n    interface: [block, nwg0]\n"));
    firc_config_clear(&cfg);
    PASS();
}

TEST cloudflare_round_trips_and_is_written_only_when_true(void)
{
    static const char doc[] = "groups:\n  - id: 0000ae01\n    name: A\n    interface: nwg0\n    cloudflare: true\n"
                              "  - id: 0000ae02\n    name: B\n    interface: nwg0\n"
                              "  - id: 0000ae03\n    name: C\n    interface: nwg0\n    cloudflare: false\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT(cfg.groups[0]->cloudflare);
    ASSERT_FALSE(cfg.groups[1]->cloudflare);
    ASSERT_FALSE(cfg.groups[2]->cloudflare);
    char *out = save_groups(&cfg);
    ASSERT(out != NULL);
    const char *first = strstr(out, "cloudflare: true\n");
    ASSERT(first != NULL);
    ASSERT_EQ(NULL, strstr(first + 1, "cloudflare"));
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST cloudflare_on_a_block_group_fails_to_load(void)
{
    static const char doc[] = "groups:\n  - id: 0000ae04\n    name: B\n    interface: block\n    cloudflare: true\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT(load_str(&cfg, doc) != FIRC_OK);
    firc_config_clear(&cfg);
    PASS();
}

TEST cloudflare_false_on_a_block_group_loads(void)
{
    static const char doc[] = "groups:\n  - id: 0000ae05\n    name: B\n    interface: block\n    cloudflare: false\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_FALSE(cfg.groups[0]->cloudflare);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_dns_group_loads_and_round_trips(void)
{
    static const char doc[] = "groups:\n  - id: 0000af01\n    name: D\n    interface: dns\n    resolve:\n"
                              "      server: 9.9.9.9\n      fallback: false\n"
                              "  - id: 0000af02\n    name: E\n    interface: dns\n    resolve:\n      server: 1.1.1.1\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT(firc_group_is_dns(cfg.groups[0]));
    ASSERT_FALSE(firc_group_is_block(cfg.groups[0]));
    ASSERT_FALSE(cfg.groups[0]->resolve.fallback);
    ASSERT(cfg.groups[1]->resolve.fallback);
    char *out = save_groups(&cfg);
    ASSERT(out != NULL);
    const char *first = strstr(out, "fallback: false\n");
    ASSERT(first != NULL);
    ASSERT_EQ(NULL, strstr(first + 1, "fallback"));
    ASSERT(strstr(out, "interface: dns\n") != NULL);
    ASSERT_EQ(NULL, strstr(out, "tunnel"));
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_FALSE(back.groups[0]->resolve.fallback);
    ASSERT(back.groups[1]->resolve.fallback);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_routing_groups_fallback_on_is_not_written(void)
{
    static const char doc[] = "groups:\n  - id: 0000af03\n    name: R\n    interface: nwg0\n    resolve:\n"
                              "      server: 9.9.9.9\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT(cfg.groups[0]->resolve.fallback);
    char *out = save_groups(&cfg);
    ASSERT(out != NULL);
    ASSERT_EQ(NULL, strstr(out, "fallback"));
    free(out);
    firc_config_clear(&cfg);
    PASS();
}

TEST dns_cannot_be_one_of_several(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&cfg, "groups:\n  - id: 0000af04\n    interface: [dns, nwg0]\n"));
    firc_config_clear(&cfg);
    PASS();
}

TEST a_dns_group_without_a_server_fails_the_load(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&cfg, "groups:\n  - id: 0000af05\n    name: D\n    interface: dns\n"));
    firc_config_clear(&cfg);
    PASS();
}

TEST a_dns_group_with_a_subnet_rule_fails_the_load(void)
{
    static const char *const types[] = {"subnet", "subnet6"};
    static const char *const texts[] = {"10.0.0.0/8", "2001:db8::/32"};
    for (size_t i = 0; i < 2; i++) {
        char doc[400];
        snprintf(doc, sizeof(doc),
                 "groups:\n  - id: 0000af06\n    name: D\n    interface: dns\n    resolve:\n      server: 9.9.9.9\n"
                 "    rules:\n      - rule: %s\n        type: %s\n        enable: true\n",
                 texts[i], types[i]);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        if (load_str(&cfg, doc) != FIRC_ERR_INVAL) { FAILm(types[i]); }
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_dns_group_with_name_rules_loads(void)
{
    static const char doc[] = "groups:\n  - id: 0000af07\n    name: D\n    interface: dns\n    resolve:\n"
                              "      server: 9.9.9.9\n    rules:\n      - rule: example.com\n        type: namespace\n"
                              "        enable: true\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_EQ(1u, (unsigned)cfg.groups[0]->n_rules);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_routing_group_loads_with_fallback_off(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "groups:\n  - id: 0000af08\n    name: R\n    interface: nwg0\n"
                                      "    resolve:\n      fallback: false\n"));
    ASSERT_FALSE(cfg.groups[0]->resolve.fallback);
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERT(strstr(out, "fallback: false\n") != NULL);
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    free(out);
    ASSERT_FALSE(back.groups[0]->resolve.fallback);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_hosts_group_with_fallback_off_is_refused(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    char log[2048];
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str_logged(&cfg, "groups:\n  - id: 0000af0a\n    name: H\n    interface: hosts\n"
                                    "    resolve:\n      fallback: false\n", log, sizeof(log)));
    ASSERTm(log, strstr(log, "resolve.fallback can be off only on a group with a group resolver") != NULL);
    firc_config_clear(&cfg);
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "groups:\n  - id: 0000af0a\n    name: H\n    interface: hosts\n"));
    firc_config_clear(&cfg);
    PASS();
}

TEST group_timeout_round_trips_through_yaml(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "app:\n  dnsProxy:\n    groupTimeout: 2500ms\n"));
    ASSERT_EQ(2500 * FIRC_DURATION_MS, cfg.app.dns_proxy.group_timeout);
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_SETTINGS, &out, &out_len));
    ASSERT(strstr(out, "    timeout: 5s\n    groupTimeout: 2.5s\n") != NULL);
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    free(out);
    ASSERT_EQ(2500 * FIRC_DURATION_MS, back.app.dns_proxy.group_timeout);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_group_timeout_outside_300_to_5000_ms_is_refused_at_load(void)
{
    static const char *const docs[] = {"app:\n  dnsProxy:\n    groupTimeout: 200ms\n",
                                       "app:\n  dnsProxy:\n    groupTimeout: 5001ms\n"};
    for (size_t i = 0; i < sizeof(docs) / sizeof(docs[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        char logged[1024];
        ASSERT_EQm(docs[i], FIRC_ERR_INVAL, load_str_logged(&cfg, docs[i], logged, sizeof logged));
        ASSERTm(logged, strstr(logged, "config: app.dnsProxy.groupTimeout: 300 to 5000 ms") != NULL);
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_conf_with_timeout_below_group_timeout_still_loads(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, "app:\n  dnsProxy:\n    timeout: 1s\n"));
    ASSERT_EQ(1000 * FIRC_DURATION_MS, cfg.app.dns_proxy.timeout);
    ASSERT_EQ(1000 * FIRC_DURATION_MS, cfg.app.dns_proxy.group_timeout);
    firc_config_clear(&cfg);
    PASS();
}

TEST cloudflare_on_a_dns_group_fails_the_load(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str(&cfg, "groups:\n  - id: 0000af09\n    name: D\n    interface: dns\n    cloudflare: true\n"
                             "    resolve:\n      server: 9.9.9.9\n"));
    firc_config_clear(&cfg);
    PASS();
}

static size_t count_of(const char *hay, const char *needle)
{
    size_t n = 0;
    for (const char *p = strstr(hay, needle); p != NULL; p = strstr(p + 1, needle)) { n++; }
    return n;
}

TEST hosts_cannot_be_one_of_several(void)
{
    static const char *const names[] = {"hosts", "wan"};
    size_t bad = 9;
    ASSERT_STR_EQ("hosts cannot be one of several", firc_group_ifaces_check(names, 2, &bad));
    ASSERT_EQ(0u, (unsigned)bad);
    static const char *const later[] = {"wan", "hosts"};
    ASSERT_STR_EQ("hosts cannot be one of several", firc_group_ifaces_check(later, 2, &bad));
    ASSERT_EQ(1u, (unsigned)bad);
    static const char *const alone[] = {"hosts"};
    ASSERT_EQ(NULL, firc_group_ifaces_check(alone, 1, &bad));
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&cfg, "groups:\n  - id: 0000b001\n    interface: [hosts, nwg0]\n"));
    firc_config_clear(&cfg);
    PASS();
}

TEST a_hosts_group_has_no_kernel_and_no_pool(void)
{
    static const char doc[] = "groups:\n  - id: 0000b002\n    name: H\n    interface: hosts\n"
                              "  - id: 0000b003\n    name: B\n    interface: block\n"
                              "  - id: 0000b004\n    name: D\n    interface: dns\n    resolve:\n      server: 9.9.9.9\n"
                              "  - id: 0000b005\n    name: R\n    interface: nwg0\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT(firc_group_is_hosts(cfg.groups[0]));
    ASSERT_FALSE(firc_group_is_hosts(cfg.groups[1]));
    ASSERT_FALSE(firc_group_is_hosts(cfg.groups[2]));
    ASSERT_FALSE(firc_group_is_hosts(cfg.groups[3]));
    ASSERT(firc_group_no_kernel(cfg.groups[0]));
    ASSERT_FALSE(firc_group_no_kernel(cfg.groups[1]));
    ASSERT(firc_group_no_kernel(cfg.groups[2]));
    ASSERT_FALSE(firc_group_no_kernel(cfg.groups[3]));
    ASSERT(firc_group_without_pool(cfg.groups[0]));
    ASSERT(firc_group_without_pool(cfg.groups[1]));
    ASSERT(firc_group_without_pool(cfg.groups[2]));
    ASSERT_FALSE(firc_group_without_pool(cfg.groups[3]));
    ASSERT_FALSE(firc_group_is_dns(cfg.groups[0]));
    ASSERT_FALSE(firc_group_is_block(cfg.groups[0]));
    firc_config_clear(&cfg);
    PASS();
}

TEST a_hosts_rule_without_answer_is_refused(void)
{
    static const char doc[] = "groups:\n  - id: 0000b006\n    name: H\n    interface: hosts\n    rules:\n"
                              "      - id: 0000c001\n        rule: nas.lan\n        type: domain\n        enable: true\n        answer: 192.168.1.10\n"
                              "      - id: 0000c002\n        rule: tv.lan\n        type: domain\n        enable: false\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL, load_str(&cfg, doc));
    firc_config_clear(&cfg);

    firc_group_t *g = firc_group_new();
    ASSERT(g != NULL);
    const char *const names[] = {"hosts"};
    ASSERT_EQ(FIRC_OK, firc_group_set_ifaces(g, names, 1));
    firc_rule_t *a = firc_rule_new();
    firc_rule_t *b = firc_rule_new();
    ASSERT(a != NULL && b != NULL);
    ASSERT_EQ(FIRC_OK, firc_rule_set_type(a, "domain"));
    ASSERT_EQ(FIRC_OK, firc_strset(&a->rule, "nas.lan"));
    ASSERT_EQ(FIRC_OK, firc_strset(&a->answer, "192.168.1.10"));
    ASSERT_EQ(FIRC_OK, firc_rule_set_type(b, "domain"));
    ASSERT_EQ(FIRC_OK, firc_strset(&b->rule, "tv.lan"));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(g, a));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(g, b));
    const char *field = NULL;
    size_t idx = 0;
    ASSERT_STR_EQ("a rule of a hosts group needs an answer", firc_group_hosts_check(g, &field, &idx));
    ASSERT_STR_EQ("answer", field);
    ASSERT_EQ(1u, (unsigned)idx);
    ASSERT_EQ(FIRC_OK, firc_strset(&b->answer, ""));
    ASSERT_STR_EQ("a rule of a hosts group needs an answer", firc_group_hosts_check(g, &field, &idx));
    ASSERT_EQ(FIRC_OK, firc_strset(&b->answer, "tv..lan"));
    ASSERT(firc_group_hosts_check(g, &field, &idx) != NULL);
    ASSERT_STR_EQ("answer", field);
    ASSERT_EQ(1u, (unsigned)idx);
    ASSERT_EQ(FIRC_OK, firc_strset(&b->answer, "NAS.lan."));
    ASSERT_EQ(NULL, firc_group_hosts_check(g, &field, &idx));
    firc_group_free(g);
    PASS();
}

static firc_err_t load_answer_group(firc_config_t *cfg, const char *iface, const char *answer)
{
    char doc[480];
    snprintf(doc, sizeof(doc),
             "groups:\n  - id: 0000b007\n    name: R\n    interface: %s\n    rules:\n"
             "      - id: 0000c003\n        rule: nas.lan\n        type: domain\n        enable: true\n        answer: %s\n",
             iface, answer);
    if (firc_config_init_defaults(cfg) != FIRC_OK) { return FIRC_ERR_INVAL; }
    return load_str(cfg, doc);
}

TEST a_yaml_routing_answer_loads(void)
{
    static const char *const ifaces[] = {"nwg0", "[nwg0, nwg1]"};
    for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
        firc_config_t cfg;
        ASSERT_EQm(ifaces[i], FIRC_OK, load_answer_group(&cfg, ifaces[i], "10.8.0.5"));
        ASSERT_STR_EQm(ifaces[i], "10.8.0.5", cfg.groups[0]->rules[0]->answer);
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_yaml_sink_answer_in_a_routing_group_is_refused(void)
{
    static const char *const sinks[] = {"127.0.0.5", "0.0.0.0", "'::1'", "'::ffff:127.0.0.1'"};
    for (size_t i = 0; i < sizeof(sinks) / sizeof(sinks[0]); i++) {
        firc_config_t cfg;
        if (load_answer_group(&cfg, "nwg0", sinks[i]) != FIRC_ERR_INVAL) { FAILm(sinks[i]); }
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_yaml_answer_in_a_block_group_is_refused(void)
{
    static const char *const ifaces[] = {"block", "blackhole", "dns\n    resolve:\n      server: 9.9.9.9"};
    for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
        firc_config_t cfg;
        if (load_answer_group(&cfg, ifaces[i], "10.8.0.5") != FIRC_ERR_INVAL) { FAILm(ifaces[i]); }
        firc_config_clear(&cfg);
    }
    PASS();
}


TEST a_subnet_rule_in_a_hosts_group_is_refused(void)
{
    static const char *const types[] = {"subnet", "subnet6"};
    static const char *const texts[] = {"10.0.0.0/8", "2001:db8::/32"};
    for (size_t i = 0; i < 2; i++) {
        char doc[400];
        snprintf(doc, sizeof(doc),
                 "groups:\n  - id: 0000b008\n    name: H\n    interface: hosts\n"
                 "    rules:\n      - id: 0000c0ff\n        rule: %s\n        type: %s\n        enable: true\n        answer: 10.0.0.1\n",
                 texts[i], types[i]);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        if (load_str(&cfg, doc) != FIRC_ERR_INVAL) { FAILm(types[i]); }
        firc_config_clear(&cfg);
    }
    firc_group_t *g = firc_group_new();
    ASSERT(g != NULL);
    const char *const names[] = {"hosts"};
    ASSERT_EQ(FIRC_OK, firc_group_set_ifaces(g, names, 1));
    firc_rule_t *a = firc_rule_new();
    ASSERT(a != NULL);
    ASSERT_EQ(FIRC_OK, firc_rule_set_type(a, "subnet6"));
    ASSERT_EQ(FIRC_OK, firc_strset(&a->rule, "2001:db8::/32"));
    ASSERT_EQ(FIRC_OK, firc_strset(&a->answer, "2001:db8::1"));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(g, a));
    const char *field = NULL;
    size_t idx = 9;
    ASSERT_STR_EQ("a hosts group cannot hold subnet rules", firc_group_hosts_check(g, &field, &idx));
    ASSERT_STR_EQ("type", field);
    ASSERT_EQ(0u, (unsigned)idx);
    firc_group_free(g);
    PASS();
}

TEST cloudflare_on_a_hosts_group_fails_the_load(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_ERR_INVAL,
              load_str(&cfg, "groups:\n  - id: 0000b009\n    name: H\n    interface: hosts\n    cloudflare: true\n"));
    firc_config_clear(&cfg);
    firc_group_t *g = firc_group_new();
    ASSERT(g != NULL);
    const char *const names[] = {"hosts"};
    ASSERT_EQ(FIRC_OK, firc_group_set_ifaces(g, names, 1));
    g->cloudflare = true;
    const char *field = NULL;
    size_t idx = 0;
    ASSERT_STR_EQ("cloudflare is not for a group whose interface is hosts", firc_group_hosts_check(g, &field, &idx));
    ASSERT_STR_EQ("cloudflare", field);
    ASSERT_EQ(SIZE_MAX, idx);
    firc_group_free(g);
    PASS();
}

TEST an_answer_round_trips_through_yaml(void)
{
    static const char doc[] = "groups:\n  - id: 0000b00a\n    name: H\n    interface: hosts\n    rules:\n"
                              "      - id: 0000c004\n        rule: nas.lan\n        type: domain\n        enable: true\n        answer: 192.168.1.10\n"
                              "      - id: 0000c005\n        rule: nas.lan\n        type: domain\n        enable: true\n        answer: 2001:db8::10\n"
                              "      - id: 0000c006\n        rule: www.lan\n        type: namespace\n        enable: false\n        answer: NAS.Lan.\n"
                              "  - id: 0000b00b\n    name: R\n    interface: nwg0\n    rules:\n"
                              "      - id: 0000c007\n        rule: example.com\n        type: domain\n        enable: true\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_STR_EQ("192.168.1.10", cfg.groups[0]->rules[0]->answer);
    ASSERT_STR_EQ("2001:db8::10", cfg.groups[0]->rules[1]->answer);
    ASSERT_STR_EQ("NAS.Lan.", cfg.groups[0]->rules[2]->answer);
    ASSERT_EQ(NULL, cfg.groups[1]->rules[0]->answer);
    char *out = save_groups(&cfg);
    ASSERT(out != NULL);
    ASSERT(strstr(out, "answer: 192.168.1.10\n") != NULL);
    ASSERT_EQ(3u, (unsigned)count_of(out, "answer:"));
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_STR_EQ("192.168.1.10", back.groups[0]->rules[0]->answer);
    ASSERT_STR_EQ("2001:db8::10", back.groups[0]->rules[1]->answer);
    ASSERT_STR_EQ("NAS.Lan.", back.groups[0]->rules[2]->answer);
    ASSERT_EQ(NULL, back.groups[1]->rules[0]->answer);
    firc_rule_t *dup = NULL;
    ASSERT_EQ(FIRC_OK, firc_rule_dup(back.groups[0]->rules[1], &dup));
    ASSERT_STR_EQ("2001:db8::10", dup->answer);
    ASSERT(dup->answer != back.groups[0]->rules[1]->answer);
    firc_rule_free(dup);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_strategy_round_trips_through_yaml(void)
{
    static const char doc[] = "groups:\n  - id: 0000d001\n    name: S\n    interface: tunvless1\n    rules:\n"
                              "      - id: 0000d101\n        rule: a.com\n        type: domain\n        enable: true\n"
                              "        strategy:\n          tcp: golden:3\n          quic: quic:2\n"
                              "      - id: 0000d102\n        rule: b.com\n        type: namespace\n        enable: true\n"
                              "        strategy: {quic: quic:24}\n"
                              "      - id: 0000d103\n        rule: c.com\n        type: domain\n        enable: true\n";
    static const char want_both[] = "    enable: true\n    strategy:\n      tcp: golden:3\n      quic: quic:2\n";
    static const char want_quic[] = "    enable: true\n    strategy:\n      quic: quic:24\n";
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, doc));
    ASSERT_STR_EQ("golden:3", cfg.groups[0]->rules[0]->strategy_tcp);
    ASSERT_STR_EQ("quic:2", cfg.groups[0]->rules[0]->strategy_quic);
    ASSERT_EQ(NULL, cfg.groups[0]->rules[1]->strategy_tcp);
    ASSERT_STR_EQ("quic:24", cfg.groups[0]->rules[1]->strategy_quic);
    ASSERT_EQ(NULL, cfg.groups[0]->rules[2]->strategy_tcp);
    ASSERT_EQ(NULL, cfg.groups[0]->rules[2]->strategy_quic);
    char *out = save_groups(&cfg);
    ASSERT(out != NULL);
    ASSERT(strstr(out, want_both) != NULL);
    ASSERT(strstr(out, want_quic) != NULL);
    ASSERT_EQ(2u, (unsigned)count_of(out, "strategy:"));
    ASSERT_EQ(1u, (unsigned)count_of(out, "tcp:"));
    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, load_str(&back, out));
    ASSERT_STR_EQ("golden:3", back.groups[0]->rules[0]->strategy_tcp);
    ASSERT_STR_EQ("quic:2", back.groups[0]->rules[0]->strategy_quic);
    ASSERT_STR_EQ("quic:24", back.groups[0]->rules[1]->strategy_quic);
    ASSERT_EQ(NULL, back.groups[0]->rules[2]->strategy_quic);
    firc_rule_t *dup = NULL;
    ASSERT_EQ(FIRC_OK, firc_rule_dup(back.groups[0]->rules[0], &dup));
    ASSERT_STR_EQ("golden:3", dup->strategy_tcp);
    ASSERT_STR_EQ("quic:2", dup->strategy_quic);
    ASSERT(dup->strategy_tcp != back.groups[0]->rules[0]->strategy_tcp);
    ASSERT(dup->strategy_quic != back.groups[0]->rules[0]->strategy_quic);
    firc_rule_free(dup);
    free(out);
    firc_config_clear(&back);
    firc_config_clear(&cfg);
    PASS();
}

static firc_err_t load_strategy_rule(const char *iface, const char *type, const char *rule, const char *strategy,
                                     char *log, size_t cap)
{
    char doc[640];
    snprintf(doc, sizeof(doc),
             "groups:\n  - id: 0000d002\n    name: S\n    interface: %s\n    rules:\n"
             "      - id: 0000d104\n        rule: x.com\n        type: domain\n        enable: true\n%s"
             "      - id: 0000d105\n        rule: %s\n        type: %s\n        enable: true\n"
             "%s        strategy: %s\n",
             iface, strcmp(iface, "hosts") == 0 ? "        answer: 10.8.0.6\n" : "", rule, type,
             strcmp(iface, "hosts") == 0 ? "        answer: 10.8.0.5\n" : "", strategy);
    firc_config_t cfg;
    if (firc_config_init_defaults(&cfg) != FIRC_OK) { return FIRC_ERR_NOMEM; }
    firc_err_t err = load_str_logged(&cfg, doc, log, cap);
    firc_config_clear(&cfg);
    return err;
}

TEST a_bad_strategy_fails_the_load_naming_the_rule(void)
{
    static const struct {
        const char *iface, *type, *rule, *strategy, *line;
    } bad[] = {
        {"tunvless1", "subnet", "10.0.0.0/8", "{tcp: golden:3}",
         "config: group \"S\", rule 2: type: a subnet rule has no strategy"},
        {"tunvless1", "subnet6", "2001:db8::/32", "{quic: quic:1}",
         "config: group \"S\", rule 2: type: a subnet rule has no strategy"},
        {"tunvless1", "domain", "y.com", "{}", "config: group \"S\", rule 2: strategy: a strategy names tcp, quic or both"},
        {"tunvless1", "domain", "y.com", "{tcp: '', quic: ''}",
         "config: group \"S\", rule 2: strategy: a strategy names tcp, quic or both"},
        {"tunvless1", "domain", "y.com", "{tcp: golden:46}", "config: group \"S\", rule 2: strategy.tcp: not a tcp strategy id"},
        {"tunvless1", "domain", "y.com", "{tcp: user:Bad}", "config: group \"S\", rule 2: strategy.tcp: not a tcp strategy id"},
        {"tunvless1", "domain", "y.com", "{tcp: quic:1}", "config: group \"S\", rule 2: strategy.tcp: not a tcp strategy id"},
        {"tunvless1", "domain", "y.com", "{quic: golden:1}",
         "config: group \"S\", rule 2: strategy.quic: not a quic strategy id"},
        {"tunvless1", "domain", "y.com", "{tcp: golden:3, quic: quic:26}",
         "config: group \"S\", rule 2: strategy.quic: not a quic strategy id"},
        {"hosts", "domain", "y.com", "{tcp: golden:3}",
         "config: group \"S\", rule 2: strategy: strategy is not for a rule of a group whose interface is block, dns, "
         "hosts or blackhole"},
        {"block", "domain", "y.com", "{tcp: golden:3}",
         "config: group \"S\", rule 2: strategy: strategy is not for a rule of a group whose interface is block, dns, "
         "hosts or blackhole"},
        {"blackhole", "domain", "y.com", "{tcp: golden:3}",
         "config: group \"S\", rule 2: strategy: strategy is not for a rule of a group whose interface is block, dns, "
         "hosts or blackhole"},
        {"tunvless1", "domain", "y.com", "golden:3", NULL},
        {"tunvless1", "domain", "y.com", "{tcp: [golden:3]}", NULL},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char log[1024];
        ASSERT_EQm(bad[i].strategy, FIRC_ERR_INVAL,
                   load_strategy_rule(bad[i].iface, bad[i].type, bad[i].rule, bad[i].strategy, log, sizeof(log)));
        if (bad[i].line != NULL && strstr(log, bad[i].line) == NULL) {
            fprintf(stderr, "want: %s\ngot: %s\n", bad[i].line, log);
            FAILm(bad[i].strategy);
        }
    }
    PASS();
}

TEST a_dscp_rule_loads_only_into_a_group_that_routes(void)
{
    static const char *const ifaces[] = {"nwg0", "block", "hosts", "dns"};
    for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
        char doc[400], log[1024];
        snprintf(doc, sizeof(doc),
                 "groups:\n  - id: 0000d002\n    name: S\n    interface: %s\n    resolve:\n      server: 9.9.9.9\n"
                 "    rules:\n      - id: 0000d104\n        rule: \"46\"\n        type: dscp\n        enable: false\n",
                 ifaces[i]);
        firc_config_t cfg;
        ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
        ASSERT_EQm(ifaces[i], i == 0 ? FIRC_OK : FIRC_ERR_INVAL, load_str_logged(&cfg, doc, log, sizeof(log)));
        if (i == 0) {
            ASSERT_STR_EQ("dscp", cfg.groups[0]->rules[0]->type);
            char *out = NULL;
            size_t len = 0;
            ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &len));
            ASSERTm(out, strstr(out, "type: dscp") != NULL && strstr(out, "rule: \"46\"") != NULL);
            free(out);
        } else {
            ASSERTm(log, strstr(log, "rule 1: type: a group whose interface is block, dns or hosts cannot hold dscp rules") !=
                             NULL);
        }
        firc_config_clear(&cfg);
    }
    PASS();
}

TEST a_strategy_load_checks_the_shape_only(void)
{
    static const char *const good[] = {"{tcp: silver:20}", "{tcp: user:gone}", "{tcp: none, quic: none}",
                                       "{tcp: golden:45}", "{quic: quic:24}"};
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        char log[1024];
        ASSERT_EQm(good[i], FIRC_OK, load_strategy_rule("eth3", "domain", "y.com", good[i], log, sizeof(log)));
    }
    PASS();
}

TEST the_strategy_check_names_the_rule_and_field(void)
{
    firc_group_t *g = firc_group_new();
    ASSERT(g != NULL);
    const char *const names[] = {"tunvless1"};
    ASSERT_EQ(FIRC_OK, firc_group_set_ifaces(g, names, 1));
    firc_rule_t *a = firc_rule_new();
    firc_rule_t *b = firc_rule_new();
    ASSERT(a != NULL && b != NULL);
    ASSERT_EQ(FIRC_OK, firc_rule_set_type(a, "domain"));
    ASSERT_EQ(FIRC_OK, firc_strset(&a->rule, "a.com"));
    ASSERT_EQ(FIRC_OK, firc_rule_set_type(b, "wildcard"));
    ASSERT_EQ(FIRC_OK, firc_strset(&b->rule, "*.b.com"));
    ASSERT_EQ(FIRC_OK, firc_strset(&b->strategy_quic, "quic:2"));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(g, a));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(g, b));
    const char *field = "x";
    size_t idx = 7;
    ASSERT_EQ(NULL, firc_group_strategy_check(g, &field, &idx));
    ASSERT_EQ(NULL, field);
    ASSERT_EQ(SIZE_MAX, idx);
    ASSERT_EQ(FIRC_OK, firc_strset(&b->strategy_tcp, "silver:21"));
    ASSERT_STR_EQ("not a tcp strategy id", firc_group_strategy_check(g, &field, &idx));
    ASSERT_STR_EQ("strategy.tcp", field);
    ASSERT_EQ(1u, (unsigned)idx);
    ASSERT_EQ(FIRC_OK, firc_strset(&b->strategy_tcp, "user:ok-1"));
    ASSERT_EQ(FIRC_OK, firc_strset(&b->strategy_quic, "quic:0"));
    ASSERT_STR_EQ("not a quic strategy id", firc_group_strategy_check(g, &field, &idx));
    ASSERT_STR_EQ("strategy.quic", field);
    ASSERT_EQ(FIRC_OK, firc_rule_set_type(b, "subnet"));
    ASSERT_STR_EQ("a subnet rule has no strategy", firc_group_strategy_check(g, &field, &idx));
    ASSERT_STR_EQ("type", field);
    ASSERT_EQ(FIRC_OK, firc_rule_set_type(b, "regex"));
    ASSERT_EQ(FIRC_OK, firc_strset(&b->strategy_quic, "quic:1"));
    const char *const dns[] = {"dns"};
    ASSERT_EQ(FIRC_OK, firc_group_set_ifaces(g, dns, 1));
    ASSERT_STR_EQ("strategy is not for a rule of a group whose interface is block, dns, hosts or blackhole",
                  firc_group_strategy_check(g, &field, &idx));
    ASSERT_STR_EQ("strategy", field);
    ASSERT_EQ(1u, (unsigned)idx);
    firc_group_free(g);
    PASS();
}

static firc_group_list_t *mk_list(uint8_t id, const char *url)
{
    firc_group_list_t *l = firc_group_list_new();
    if (l == NULL) { return NULL; }
    l->id.b[3] = id;
    if (firc_strset(&l->url, url) != FIRC_OK) { firc_group_list_free(l); return NULL; }
    return l;
}

TEST add_list_refuses_a_seventeenth(void)
{
    firc_group_t *g = firc_group_new();
    ASSERT(g != NULL);
    for (uint8_t i = 1; i <= 16; i++) {
        char u[32];
        snprintf(u, sizeof u, "http://x/%u", i);
        ASSERT_EQ(FIRC_OK, firc_group_add_list(g, mk_list(i, u)));
    }
    firc_group_list_t *l = mk_list(17, "http://x/17");
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_group_add_list(g, l));
    ASSERT_EQ((size_t)16, g->n_lists);
    firc_group_list_free(l);
    firc_group_free(g);
    PASS();
}

TEST add_list_refuses_a_duplicate_id(void)
{
    firc_group_t *g = firc_group_new();
    ASSERT_EQ(FIRC_OK, firc_group_add_list(g, mk_list(1, "http://x/a")));
    firc_group_list_t *l = mk_list(1, "http://x/b");
    ASSERT_EQ(FIRC_ERR_INVAL, firc_group_add_list(g, l));
    ASSERT_EQ((size_t)1, g->n_lists);
    firc_group_list_free(l);
    firc_group_free(g);
    PASS();
}

TEST add_list_refuses_a_duplicate_url(void)
{
    firc_group_t *g = firc_group_new();
    ASSERT_EQ(FIRC_OK, firc_group_add_list(g, mk_list(1, "http://x/a")));
    firc_group_list_t *l = mk_list(2, "http://x/a");
    ASSERT_EQ(FIRC_ERR_INVAL, firc_group_add_list(g, l));
    ASSERT_EQ((size_t)1, g->n_lists);
    firc_group_list_free(l);
    firc_group_free(g);
    PASS();
}

TEST add_list_refuses_a_zero_id(void)
{
    firc_group_t *g = firc_group_new();
    firc_group_list_t *l = mk_list(0, "http://x/a");
    ASSERT_EQ(FIRC_ERR_INVAL, firc_group_add_list(g, l));
    ASSERT_EQ((size_t)0, g->n_lists);
    firc_group_list_free(l);
    firc_group_free(g);
    PASS();
}

TEST remove_list_keeps_the_order(void)
{
    firc_group_t *g = firc_group_new();
    ASSERT_EQ(FIRC_OK, firc_group_add_list(g, mk_list(1, "http://x/a")));
    ASSERT_EQ(FIRC_OK, firc_group_add_list(g, mk_list(2, "http://x/b")));
    ASSERT_EQ(FIRC_OK, firc_group_add_list(g, mk_list(3, "http://x/c")));
    firc_group_remove_list(g, 1);
    ASSERT_EQ((size_t)2, g->n_lists);
    ASSERT_EQ(1, g->lists[0]->id.b[3]);
    ASSERT_EQ(3, g->lists[1]->id.b[3]);
    firc_group_free(g);
    PASS();
}

TEST find_list_by_id(void)
{
    firc_group_t *g = firc_group_new();
    ASSERT_EQ(FIRC_OK, firc_group_add_list(g, mk_list(1, "http://x/a")));
    ASSERT_EQ(FIRC_OK, firc_group_add_list(g, mk_list(2, "http://x/b")));
    firc_id_t want = {{0, 0, 0, 2}}, none = {{0, 0, 0, 9}};
    ASSERT(g->lists[1] == firc_group_find_list(g, want));
    ASSERT(NULL == firc_group_find_list(g, none));
    ASSERT(g->lists[0] == g->lists[0]);
    firc_group_free(g);
    PASS();
}

TEST an_override_answer_round_trips_in_its_canonical_form(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    ASSERT_EQ(FIRC_OK, load_str(&cfg, LIST_GROUP_DOC
                                "        overrides:\n"
                                "          - rule: a.example\n"
                                "            answer: '2001:DB8::0:10'\n"
                                "            enable: false\n"
                                "          - rule: b.example\n"
                                "            answer: 10.0.0.1\n"
                                "            enable: false\n"));
    const firc_group_list_t *l = cfg.groups[0]->lists[0];
    const firc_sub_override_t *o =
        firc_group_list_find_override(l, &(firc_sub_rule_key_t){.text = "a.example", .answer = "2001:db8::10"});
    ASSERTm("the address is held as the parser writes it", o != NULL);
    ASSERT_STR_EQ("2001:db8::10", o->answer);
    ASSERT(firc_group_list_find_override(l, &(firc_sub_rule_key_t){.text = "a.example"}) == NULL);
    ASSERT(firc_group_list_find_override(l, &(firc_sub_rule_key_t){.text = "b.example", .answer = "10.0.0.1"}) != NULL);

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&cfg, FIRC_CFG_GROUPS, &out, &out_len));
    ASSERTm(out, strstr(out, "answer: 2001:db8::10") != NULL || strstr(out, "answer: \"2001:db8::10\"") != NULL);
    ASSERTm(out, strstr(out, "10.0.0.1") != NULL);
    firc_config_clear(&cfg);

    firc_config_t back;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&back));
    ASSERT_EQ(FIRC_OK, firc_config_load_buffer(&back, out, out_len));
    const firc_sub_override_t *o2 = firc_group_list_find_override(
        back.groups[0]->lists[0], &(firc_sub_rule_key_t){.text = "a.example", .answer = "2001:db8::10"});
    ASSERT(o2 != NULL);
    ASSERT_FALSE(o2->enable);
    free(out);
    firc_config_clear(&back);
    PASS();
}

TEST an_override_answer_that_does_not_parse_refuses_the_file(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    char log[2048];
    ASSERT_EQ(FIRC_ERR_INVAL, load_str_logged(&cfg, LIST_GROUP_DOC
                                              "        overrides:\n"
                                              "          - rule: a.example\n"
                                              "            answer: 'not an answer'\n"
                                              "            enable: false\n",
                                              log, sizeof log));
    ASSERTm(log, strstr(log, "answer") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

TEST an_override_answer_that_is_a_name_refuses_the_file(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    char log[2048];
    ASSERT_EQ(FIRC_ERR_INVAL, load_str_logged(&cfg, LIST_GROUP_DOC
                                              "        overrides:\n"
                                              "          - rule: a.example\n"
                                              "            answer: target.example\n"
                                              "            enable: false\n",
                                              log, sizeof log));
    ASSERTm(log, strstr(log, "answer") != NULL);
    firc_config_clear(&cfg);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(tmpdirs_teardown, NULL);
    RUN_TEST(a_group_list_in_the_new_shape_loads_quietly);
    RUN_TEST(a_saved_group_list_carries_edits_not_rules);
    RUN_TEST(a_group_list_with_no_edits_writes_an_empty_list);
    RUN_TEST(an_interface_list_loads_in_order_and_saves_back_as_a_list);
    RUN_TEST(a_list_of_one_saves_as_a_string);
    RUN_TEST(a_bad_interface_list_is_refused);
    RUN_TEST(a_string_interface_still_loads_as_before);
    RUN_TEST(a_block_group_round_trips_its_answer);
    RUN_TEST(cloudflare_round_trips_and_is_written_only_when_true);
    RUN_TEST(cloudflare_on_a_block_group_fails_to_load);
    RUN_TEST(cloudflare_false_on_a_block_group_loads);
    RUN_TEST(a_block_key_on_a_routing_group_fails_the_load);
    RUN_TEST(an_unknown_block_answer_fails_the_load);
    RUN_TEST(block_cannot_be_one_of_several);
    RUN_TEST(a_dns_group_loads_and_round_trips);
    RUN_TEST(a_routing_groups_fallback_on_is_not_written);
    RUN_TEST(dns_cannot_be_one_of_several);
    RUN_TEST(a_dns_group_without_a_server_fails_the_load);
    RUN_TEST(a_dns_group_with_a_subnet_rule_fails_the_load);
    RUN_TEST(a_dns_group_with_name_rules_loads);
    RUN_TEST(a_routing_group_loads_with_fallback_off);
    RUN_TEST(a_hosts_group_with_fallback_off_is_refused);
    RUN_TEST(group_timeout_round_trips_through_yaml);
    RUN_TEST(a_group_timeout_outside_300_to_5000_ms_is_refused_at_load);
    RUN_TEST(a_conf_with_timeout_below_group_timeout_still_loads);
    RUN_TEST(cloudflare_on_a_dns_group_fails_the_load);
    RUN_TEST(hosts_cannot_be_one_of_several);
    RUN_TEST(a_hosts_group_has_no_kernel_and_no_pool);
    RUN_TEST(a_hosts_rule_without_answer_is_refused);
    RUN_TEST(a_yaml_routing_answer_loads);
    RUN_TEST(a_yaml_sink_answer_in_a_routing_group_is_refused);
    RUN_TEST(a_yaml_answer_in_a_block_group_is_refused);
    RUN_TEST(a_subnet_rule_in_a_hosts_group_is_refused);
    RUN_TEST(cloudflare_on_a_hosts_group_fails_the_load);
    RUN_TEST(an_answer_round_trips_through_yaml);
    RUN_TEST(a_strategy_round_trips_through_yaml);
    RUN_TEST(a_bad_strategy_fails_the_load_naming_the_rule);
    RUN_TEST(a_strategy_load_checks_the_shape_only);
    RUN_TEST(a_dscp_rule_loads_only_into_a_group_that_routes);
    RUN_TEST(the_strategy_check_names_the_rule_and_field);
    RUN_TEST(overrides_round_trip);
    RUN_TEST(an_override_with_a_full_key_round_trips);
    RUN_TEST(an_override_key_is_folded_like_the_rule_it_names);
    RUN_TEST(a_hand_typed_regex_override_key_is_not_folded);
    RUN_TEST(a_list_typed_regex_override_key_is_not_folded_without_a_metacharacter);
    RUN_TEST(an_unusable_override_type_does_not_take_the_enable_with_it);
    RUN_TEST(an_override_type_unusable_with_its_own_proto_is_dropped);
    RUN_TEST(an_override_to_dscp_is_dropped);
    RUN_TEST(a_hand_rule_unusable_for_its_ports_is_said_at_load);
    RUN_TEST(a_rules_comment_round_trips_through_yaml);
    RUN_TEST(a_groups_icon_round_trips_and_none_is_not_written);
    RUN_TEST(a_group_check_url_round_trips_and_none_is_not_written);
    RUN_TEST(a_bad_group_check_url_fails_the_load_and_names_the_key);
    RUN_TEST(a_bad_icon_in_the_file_is_dropped_with_a_warning);
    RUN_TEST(a_bad_comment_in_the_file_is_dropped_with_a_warning);
    RUN_TEST(an_override_that_was_only_a_bad_type_is_dropped);
    RUN_TEST(an_override_with_no_type_writes_no_type_key);
    RUN_TEST(an_override_with_no_spec_writes_no_spec_keys);
    RUN_TEST(enabling_a_legacy_override_by_its_full_key_survives_a_reload);
    RUN_TEST(a_type_edit_on_a_legacy_overridden_rule_survives_a_reload);
    RUN_TEST(a_mac_entry_is_loaded_and_saved_canonical);
    RUN_TEST(a_bad_device_entry_fails_the_load_naming_the_group_and_the_key);
    RUN_TEST(a_group_without_resolve_tunnels_and_writes_no_resolve_key);
    RUN_TEST(a_group_resolve_round_trips);
    RUN_TEST(a_sink_resolve_server_fails_the_load_and_names_the_key);
    RUN_TEST(a_resolve_server_list_loads_and_a_bad_one_names_its_entry);
    RUN_TEST(a_group_resolver_may_be_a_doh_url);
    RUN_TEST(a_group_resolver_may_be_a_dot_url);
    RUN_TEST(a_resolve_of_the_wrong_shape_fails_the_load);
    RUN_TEST(a_file_with_subscriptions_warns_once);
    RUN_TEST(a_long_subscriptions_key_names_three_urls_and_counts_the_rest);
    RUN_TEST(an_empty_subscriptions_key_says_nothing_is_lost);
    RUN_TEST(a_group_list_round_trips);
    RUN_TEST(a_group_list_without_a_url_fails_the_load);
    RUN_TEST(a_null_lists_is_no_lists);
    RUN_TEST(lists_round_trip_three);
    RUN_TEST(fetch_via_round_trips_and_is_always_written);
    RUN_TEST(fetch_via_group_on_a_block_dns_or_hosts_group_refuses_the_file);
    RUN_TEST(a_bad_fetch_via_refuses_the_file);
    RUN_TEST(a_list_naming_an_unknown_tunnel_loads);
    RUN_TEST(a_new_list_is_wan);
    RUN_TEST(a_list_without_an_id_gets_one);
    RUN_TEST(a_list_without_an_id_gets_the_same_one_on_every_load);
    RUN_TEST(seventeen_lists_refuse_the_file);
    RUN_TEST(a_duplicate_list_url_refuses_the_file);
    RUN_TEST(a_duplicate_list_id_refuses_the_file);
    RUN_TEST(the_old_list_key_warns_once_and_loads_the_group);
    RUN_TEST(a_group_with_both_keys_reads_lists_and_counts_the_old_url);
    RUN_TEST(a_group_with_no_lists_writes_no_list_key);
    RUN_TEST(a_group_without_a_list_writes_no_list_key);
    RUN_TEST(anchored_rules_reach_every_group_that_names_them);
    RUN_TEST(a_file_with_anchors_is_read_from_its_start_again);
    RUN_TEST(rules_of_each_group_stay_in_their_group_and_order);
    RUN_TEST(a_file_broken_after_its_rules_is_refused_whole);
    RUN_TEST(a_value_nested_deeper_than_the_loader_follows_still_loads);
    RUN_TEST(an_old_version_line_is_ignored);
    RUN_TEST(an_empty_document_is_refused);
    RUN_TEST(overlay_and_defaults);
    RUN_TEST(device_selector_round_trips_and_an_empty_one_is_not_written);
    RUN_TEST(a_device_entry_that_is_nothing_fails_the_load);
    RUN_TEST(legacy_duration_normalization);
    RUN_TEST(absent_enable_is_false);
    RUN_TEST(duplicate_ids_fail);
    RUN_TEST(a_rule_id_repeated_anywhere_in_a_group_fails);
    RUN_TEST(two_zero_rule_ids_fail_and_one_loads);
    RUN_TEST(type_mismatch_fails);
    RUN_TEST(corrupt_yaml_fails);
    RUN_TEST(check_interface_round_trips);
    RUN_TEST(recheck_interface_key_is_gone);
    RUN_TEST(a_rule_keeps_the_host_the_autolist_added_it_for);
    RUN_TEST(a_domain_listed_rule_keeps_its_flag);
    RUN_TEST(the_two_halves_hold_the_whole_config);
    RUN_TEST(a_subnet_rule_keeps_its_proto_and_ports);
    RUN_TEST(the_groups_file_sits_next_to_the_settings_file);
    RUN_TEST(save_shape_matches_committed_fixture);
    RUN_TEST(quoted_id_shapes);
    RUN_TEST(fakeip_block_is_read_back);
    RUN_TEST(fakeip_bad_geometry_is_refused);
    RUN_TEST(fakeip_good_geometry_is_accepted);
    RUN_TEST(fakeip_zero_max_names_is_refused);
    RUN_TEST(an_address_pool_that_is_not_a_mapping_is_refused);
    RUN_TEST(windows_past_the_ceiling_are_refused);
    RUN_TEST(a_clamp_past_182_days_is_refused_naming_its_key);
    RUN_TEST(an_old_idle_window_is_dropped_by_the_next_save);
    RUN_TEST(a_later_load_cannot_launder_a_refused_geometry);
    RUN_TEST(a_log_level_in_the_file_loads_as_an_unknown_key);
    RUN_TEST(a_file_with_show_all_interfaces_still_loads);
    RUN_TEST(the_update_check_survives_load_and_save);
    RUN_TEST(an_upstream_that_is_not_an_address_is_refused);
    RUN_TEST(a_conf_that_still_names_a_skin_loads_and_drops_it);
    RUN_TEST(a_conf_that_still_names_the_fake_ptr_switch_loads_and_drops_it);
    RUN_TEST(add_list_refuses_a_seventeenth);
    RUN_TEST(add_list_refuses_a_duplicate_id);
    RUN_TEST(add_list_refuses_a_duplicate_url);
    RUN_TEST(add_list_refuses_a_zero_id);
    RUN_TEST(remove_list_keeps_the_order);
    RUN_TEST(find_list_by_id);
    RUN_TEST(an_override_answer_round_trips_in_its_canonical_form);
    RUN_TEST(an_override_answer_that_does_not_parse_refuses_the_file);
    RUN_TEST(an_override_answer_that_is_a_name_refuses_the_file);
    GREATEST_MAIN_END();
}
