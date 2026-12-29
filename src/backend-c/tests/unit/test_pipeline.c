#include "greatest.h"

#include <unistd.h>

#include "firc/log.h"
#include "firc/logrep.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "firc/dnspipeline.h"
#include "firc/events.h"
#include "firc/fakeip.h"
#include "firc/models.h"
#include "firc/recall.h"
#include "firc/rulesnap.h"
#include "firc/tap.h"
#include "test_group_lists_util.h"

static firc_config_t make_cfg(void) {
    firc_config_t c;
    firc_config_init_defaults(&c);
    return c;
}

static void add_group(firc_config_t *cfg, uint8_t id, const char *name, const char *type,
                      const char *rule) {
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{id, 0, 0, 0}};
    firc_strset(&g->name, name);
    g->enable = true;
    firc_rule_t *r = firc_rule_new();
    r->id = (firc_id_t){{id, 1, 0, 0}};
    firc_rule_set_type(r, type);
    firc_strset(&r->rule, rule);
    r->enable = true;
    firc_group_add_rule(g, r);
    firc_config_add_group(cfg, g);
}

static size_t put_name(uint8_t *buf, size_t p, const char *const *labels, size_t n) {
    for (size_t i = 0; i < n; i++) {
        size_t l = strlen(labels[i]);
        buf[p++] = (uint8_t)l;
        memcpy(buf + p, labels[i], l);
        p += l;
    }
    buf[p++] = 0;
    return p;
}

static size_t build_response(uint8_t *buf, const char *const *q, size_t nq,
                             const char *const *target, size_t ntarget) {
    size_t p = 0;
    buf[p++] = 0x12; buf[p++] = 0x34;
    buf[p++] = 0x81; buf[p++] = 0x80;
    buf[p++] = 0x00; buf[p++] = 0x01;
    buf[p++] = 0x00; buf[p++] = (uint8_t)(ntarget ? 2 : 1);
    buf[p++] = 0x00; buf[p++] = 0x00;
    buf[p++] = 0x00; buf[p++] = 0x00;
    p = put_name(buf, p, q, nq);
    buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_A;
    buf[p++] = 0x00; buf[p++] = 0x01;

    if (ntarget) {
        p = put_name(buf, p, q, nq);
        buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_CNAME;
        buf[p++] = 0x00; buf[p++] = 0x01;
        buf[p++] = 0; buf[p++] = 0; buf[p++] = 0; buf[p++] = 60;
        size_t at = p;
        buf[p++] = 0; buf[p++] = 0;
        size_t start = p;
        p = put_name(buf, p, target, ntarget);
        buf[at] = (uint8_t)((p - start) >> 8);
        buf[at + 1] = (uint8_t)(p - start);
    }

    const char *const *owner = ntarget ? target : q;
    size_t nowner = ntarget ? ntarget : nq;
    p = put_name(buf, p, owner, nowner);
    buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_A;
    buf[p++] = 0x00; buf[p++] = 0x01;
    buf[p++] = 0; buf[p++] = 0; buf[p++] = 0; buf[p++] = 60;
    buf[p++] = 0; buf[p++] = 4;
    buf[p++] = 93; buf[p++] = 184; buf[p++] = 216; buf[p++] = 34;
    return p;
}

#define MAX_SEEN 16
typedef struct {
    char group[MAX_SEEN][64];
    char name[MAX_SEEN][128];
    char real[MAX_SEEN][48];
    bool has_real[MAX_SEEN];
    unsigned family[MAX_SEEN];
    size_t n;
} seen_t;

static void record(void *ud, const char *qname, const char *group_id, const firc_ip_t *fake,
                   const firc_ip_t *real) {
    seen_t *s = ud;
    (void)fake;
    if (s->n >= MAX_SEEN) { return; }
    snprintf(s->group[s->n], sizeof(s->group[0]), "%s", group_id);
    snprintf(s->name[s->n], sizeof(s->name[0]), "%s", qname);
    s->family[s->n] = real != NULL && real->len == 16 ? 6 : 4;
    s->has_real[s->n] = real != NULL;
    if (real != NULL && real->len == 4) {
        snprintf(s->real[s->n], sizeof(s->real[0]), "%u.%u.%u.%u", real->b[0], real->b[1], real->b[2], real->b[3]);
    } else {
        s->real[s->n][0] = '\0';
    }
    s->n++;
}

static void seen_from(firc_fakeip_t *pool, seen_t *s) {
    memset(s, 0, sizeof(*s));
    firc_fakeip_walk(pool, record, s);
}

static bool saw_real(const seen_t *s, const char *real) {
    for (size_t i = 0; i < s->n; i++) {
        if (strcmp(s->real[i], real) == 0) { return true; }
    }
    return false;
}

/* Mappings under a group, by the group's id string */
static size_t count_for(const seen_t *s, const char *group_id) {
    size_t n = 0;
    for (size_t i = 0; i < s->n; i++) {
        if (strcmp(s->group[i], group_id) == 0) { n++; }
    }
    return n;
}

static firc_fakeip_cfg_t pool_cfg(size_t max_names) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4;
    c.v4.base.b[0] = 198;
    c.v4.base.b[1] = 18;
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base.len = 16;
    c.v6.base.b[0] = 0xfd;
    c.v6.base.b[1] = 0x37;
    c.v6.base.b[2] = 0x9a;
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = max_names;
    c.idle_secs = 86400;
    c.clamp_secs = 300;
    return c;
}

typedef struct {
    firc_config_t cfg;
    firc_fakeip_t *pool;
    firc_dns_pipeline_t *p;
    seen_t seen;
} rw_fixture_t;

/* The pipeline over `cfg` (taken over), with a pool of `max_names` */
static void rw_up_cfg(rw_fixture_t *f, firc_config_t cfg, size_t max_names) {
    f->cfg = cfg;
    firc_fakeip_cfg_t c = pool_cfg(max_names);
    if (firc_fakeip_new(&c, &f->pool) != FIRC_OK) { abort(); }
    memset(&f->seen, 0, sizeof(f->seen));
    f->p = firc_dns_pipeline_create();
    firc_dns_pipeline_set_snapshot(f->p, firc_ruleset_snapshot_build(&f->cfg));
    firc_dns_pipeline_set_pool(f->p, f->pool, 300);
}

static void rw_up(rw_fixture_t *f, size_t max_names) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "g", FIRC_RULE_NAMESPACE, "example.com");
    rw_up_cfg(f, cfg, max_names);
}

static void rw_down(rw_fixture_t *f) {
    firc_dns_pipeline_destroy(f->p);
    firc_fakeip_free(f->pool);
    firc_config_clear(&f->cfg);
}

/* shop.example.com CNAME cdn.example.net, cdn.example.net A 93.184.216.34 */
static firc_dns_msg_t *chain_answer(void) {
    uint8_t buf[512];
    static const char *q[] = {"shop", "example", "com"};
    static const char *t[] = {"cdn", "example", "net"};
    size_t len = build_response(buf, q, 3, t, 3);
    firc_dns_msg_t *msg = NULL;
    if (firc_dns_msg_parse(buf, len, &msg) != FIRC_OK) { abort(); }
    return msg;
}

/* Catches: the pool called once per matching group, or the later group winning the name. */
TEST only_the_first_matching_group_owns_the_name(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 2, "first", FIRC_RULE_NAMESPACE, "example.com");
    add_group(&cfg, 1, "second", FIRC_RULE_WILDCARD, "*.example.*");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    char first[FIRC_ID_STR_LEN], second[FIRC_ID_STR_LEN];
    firc_id_format(f.cfg.groups[0]->id, first);
    firc_id_format(f.cfg.groups[1]->id, second);

    uint8_t buf[512];
    static const char *org[] = {"www", "example", "org"};
    size_t len = build_response(buf, org, 3, NULL, 0);
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT_EQ_FMTm("the second group matches on its own, or this proves nothing", (size_t)2,
                   count_for(&seen, second), "%zu");
    firc_dns_msg_free(msg);

    static const char *q[] = {"www", "example", "com"};
    len = build_response(buf, q, 3, NULL, 0);
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));

    seen_from(f.pool, &seen);
    ASSERT_EQ_FMTm("one name, one mapping per family, not one per matching group", (size_t)4, seen.n, "%zu");
    ASSERT_EQ_FMTm("owned by the earlier group in config order, not the lower id", (size_t)2,
                   count_for(&seen, first), "%zu");
    ASSERT_EQ_FMTm("the second group holds only its own name", (size_t)2, count_for(&seen, second), "%zu");

    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: the owner fixed by the first match, so the lower group's device gets the real answer or the upper group's chunk. */
TEST two_clients_of_two_groups_get_one_name_from_two_chunks(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "headset", FIRC_RULE_NAMESPACE, "example.com");
    add_group(&cfg, 2, "everyone", FIRC_RULE_NAMESPACE, "example.com");
    firc_group_t *g = cfg.groups[0];
    g->devices.allow = calloc(1, sizeof(char *));
    g->devices.allow[0] = strdup("192.168.1.5");
    g->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    const firc_ip_t headset = {{192, 168, 1, 5}, 4}, phone = {{192, 168, 1, 9}, 4};
    static const uint8_t first_chunk[4] = {198, 18, 0, 1}, second_chunk[4] = {198, 18, 1, 1};

    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &headset, NULL));
    ASSERT_MEM_EQm("the headset's group's chunk", first_chunk, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);

    msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &phone, NULL));
    ASSERT_MEM_EQm("the phone's group's chunk, not the real answer", second_chunk, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);

    msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1001, &headset, NULL);
    ASSERT_MEM_EQm("the headset again: its own address, the name does not bounce", first_chunk,
                   msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);

    firc_tap_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.snap = firc_dns_pipeline_snapshot(f.p);
    ctx.pipeline = f.p;
    ctx.recall = firc_dns_pipeline_recall(f.p);
    const firc_ip_t real = {{93, 184, 216, 34}, 4};
    firc_tap_find_t found;
    ASSERT(firc_tap_judge_addr(&ctx, &headset, &real, &found));
    ASSERT_STR_EQm("the judge names the headset's group, as the pipeline did", "headset", found.group->name);
    ASSERT(firc_tap_judge_addr(&ctx, &phone, &real, &found));
    ASSERT_STR_EQ("everyone", found.group->name);
    rw_down(&f);
    PASS();
}

/* Catches: a device every matching group turns away given a fake address. */
TEST a_device_no_matching_group_admits_gets_the_real_answer(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "a", FIRC_RULE_NAMESPACE, "example.com");
    add_group(&cfg, 2, "b", FIRC_RULE_NAMESPACE, "example.com");
    for (size_t i = 0; i < 2; i++) {
        cfg.groups[i]->devices.allow = calloc(1, sizeof(char *));
        cfg.groups[i]->devices.allow[0] = strdup(i == 0 ? "192.168.1.5" : "192.168.1.6");
        cfg.groups[i]->devices.n_allow = 1;
    }
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    const firc_ip_t stranger = {{192, 168, 1, 7}, 4};
    static const uint8_t real[4] = {93, 184, 216, 34};
    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL));
    ASSERT_MEM_EQ(real, msg->answers[1].rdata, 4);
    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT_EQ_FMTm("no mapping for a device nobody admits", (size_t)0, seen.n, "%zu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_rule_on_the_chains_target_does_not_capture_the_query(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "cdnrule", FIRC_RULE_NAMESPACE, "cdn.example.net");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);

    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ_FMTm("the fixture must carry the chain", (size_t)2, msg->n_answers, "%zu");
    uint64_t gen = firc_fakeip_gen(f.pool);
    ASSERT_EQ_FMTm("the client asked about shop.example.com, which matches nothing",
                   (int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL), "%d");
    ASSERT_EQ_FMTm("and nothing was issued", (unsigned long long)gen, (unsigned long long)firc_fakeip_gen(f.pool), "%llu");
    ASSERT_EQ_FMT((size_t)2, msg->n_answers, "%zu");

    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: a matched answer not rewritten, issued to the CNAME target, or not held for its rule. */
TEST a_matched_name_gets_an_address_of_its_own_and_waits_for_its_rule(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = chain_answer();
    bool changed = false;
    firc_dns_verdict_t v = firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed);
    ASSERT_EQ_FMT((int)FIRC_DNS_HOLD, (int)v, "%d");
    ASSERTm("a chunk and a pair are new to the kernel", changed);

    ASSERT_EQ_FMTm("the chain collapsed to one record", (size_t)1, msg->n_answers, "%zu");
    ASSERT_EQ(FIRC_DNS_TYPE_A, msg->answers[0].rtype);
    char owner[256];
    firc_dns_name_to_string(msg->answers[0].name, msg->answers[0].name_len, owner, sizeof(owner), NULL);
    ASSERT_STR_EQ("shop.example.com.", owner);
    static const uint8_t first_issued[4] = {198, 18, 0, 1};
    ASSERT_MEM_EQm("the first address the pool issues", first_issued, msg->answers[0].rdata, 4);
    ASSERT_EQ_FMTm("the record's own TTL (60), under the clamp", 60u, msg->answers[0].ttl, "%u");

    char gid[FIRC_ID_STR_LEN];
    firc_id_format(f.cfg.groups[0]->id, gid);
    firc_ip_t fake4 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(f.pool, "shop.example.com", gid, 1000, &fake4, NULL));
    ASSERT_MEM_EQm("the same address the client got: issued to THIS name in THIS group",
                   first_issued, fake4.b, 4);
    ASSERT(firc_fakeip_needs_commit(f.pool, &fake4));

    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an answer held although a pass carrying its pair has already completed. */
TEST a_repeat_answer_for_a_committed_pair_is_not_held(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_dns_msg_free(msg);

    firc_fakeip_snapshot_t *s = firc_fakeip_snapshot_take(f.pool);
    firc_fakeip_mark_committed(f.pool, firc_fakeip_snapshot_gen(s));
    firc_fakeip_snapshot_free(s);

    msg = chain_answer();
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, msg, 1010, NULL, &changed));
    ASSERT_FALSEm("nothing new for the kernel", changed);
    static const uint8_t same[4] = {198, 18, 0, 1};
    ASSERT_MEM_EQm("the same address, every time", same, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST an_unmatched_name_passes_untouched(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    uint8_t buf[512];
    static const char *q[] = {"other", "example", "org"};
    static const char *t[] = {"cdn", "example", "net"};
    size_t len = build_response(buf, q, 3, t, 3);
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ_FMT((size_t)2, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

typedef struct {
    int calls;
    char name[128];
    firc_ip_t client, real;
    size_t n;
} told_t;

static void tell(void *ud, const firc_ip_t *client, const char *name, const firc_ip_t *reals, size_t n) {
    told_t *t = ud;
    t->calls++;
    snprintf(t->name, sizeof(t->name), "%s", name);
    t->client = *client;
    t->real = reals[0];
    t->n = n;
}

TEST an_unmatched_answer_is_told_with_its_chain_s_address(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    told_t told;
    memset(&told, 0, sizeof(told));
    firc_dns_pipeline_set_unmatched_fn(f.p, tell, &told);
    uint8_t buf[512];
    static const char *q[] = {"other", "example", "org"};
    static const char *t[] = {"cdn", "example", "net"};
    size_t len = build_response(buf, q, 3, t, 3);
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    const firc_ip_t client = {{192, 168, 1, 5}, 4};
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    ASSERT_EQ(1, told.calls);
    ASSERT_STR_EQ("other.example.org", told.name);
    ASSERT_EQ_FMT((size_t)1, told.n, "%zu");
    static const uint8_t real[4] = {93, 184, 216, 34};
    ASSERT_MEM_EQ(real, told.real.b, 4);
    ASSERT_MEM_EQ(client.b, told.client.b, 4);
    firc_dns_msg_free(msg);

    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1001, NULL, NULL);
    ASSERTm("an answer with no client to name is not told", told.calls == 1);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* An unmatched answer: one A record for other.example.org with TTL `ttl`. */
static firc_dns_msg_t *unmatched_answer(uint32_t ttl) {
    uint8_t buf[512];
    static const char *q[] = {"other", "example", "org"};
    size_t len = build_response(buf, q, 3, NULL, 0);
    firc_dns_msg_t *msg = NULL;
    if (firc_dns_msg_parse(buf, len, &msg) != FIRC_OK) { abort(); }
    msg->answers[0].ttl = ttl;
    return msg;
}

TEST an_unmatched_answer_is_clamped_to_unmatched_ttl(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_unmatched_ttl(f.p, 60);
    firc_dns_msg_t *msg = unmatched_answer(3600);
    ASSERT_EQ((int)FIRC_DNS_RETIMED,
             (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT(60u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an answer already at or below unmatchedTtl repacked, or its TTL raised to the ceiling. */
TEST an_unmatched_answer_already_short_is_passed_not_rewritten(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_unmatched_ttl(f.p, 60);
    firc_dns_msg_t *msg = unmatched_answer(30);
    ASSERT_EQm("nothing was lowered: no re-pack", (int)FIRC_DNS_PASS,
              (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMTm("not raised to the ceiling either", 30u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST unmatched_ttl_zero_leaves_the_answer_untouched(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_unmatched_ttl(f.p, 0);
    firc_dns_msg_t *msg = unmatched_answer(3600);
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT(3600u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: the NOT_COVERED path skipping the unmatchedTtl clamp on any of its records. */
TEST a_not_covered_client_gets_the_unmatched_ttl(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "g", FIRC_RULE_NAMESPACE, "example.com");
    firc_group_t *g = cfg.groups[0];
    g->devices.allow = calloc(1, sizeof(char *));
    g->devices.allow[0] = strdup("192.168.1.0/24");
    g->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_dns_pipeline_set_unmatched_ttl(f.p, 60);

    firc_ip_t stranger = {{10, 0, 0, 7}, 4};
    firc_dns_msg_t *msg = chain_answer();
    msg->answers[0].ttl = 3600;
    msg->answers[1].ttl = 3600;
    ASSERT_EQ((int)FIRC_DNS_RETIMED,
             (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL));
    for (size_t i = 0; i < msg->n_answers; i++) {
        ASSERT_EQ_FMTm("clamped like an unmatched name, not left at the upstream TTL", 60u,
                       msg->answers[i].ttl, "%u");
    }
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: unmatchedTtl applied to a fake answer instead of the pool's own clamp. */
TEST a_fake_answer_keeps_its_own_clamp_regardless_of_unmatched_ttl(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_unmatched_ttl(f.p, 60);
    firc_dns_msg_t *msg = chain_answer();
    msg->answers[1].ttl = 3600;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMTm("the pool's clamp, not unmatchedTtl", 300u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: unmatchedTtl applied to an MX or TXT answer. */
TEST a_non_address_unmatched_question_is_untouched_by_unmatched_ttl(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_unmatched_ttl(f.p, 60);
    firc_dns_msg_t *msg = unmatched_answer(3600);
    msg->questions[0].qtype = 16;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT(3600u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: unmatchedTtl cached instead of read on every message. */
TEST changing_unmatched_ttl_takes_effect_on_the_next_answer(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_unmatched_ttl(f.p, 60);
    firc_dns_msg_t *msg = unmatched_answer(3600);
    ASSERT_EQ((int)FIRC_DNS_RETIMED,
             (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT(60u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);

    firc_dns_pipeline_set_unmatched_ttl(f.p, 30);
    msg = unmatched_answer(3600);
    ASSERT_EQ((int)FIRC_DNS_RETIMED,
             (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMTm("the new value, not the one the pipeline started with", 30u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Adds a group whose list has no body hash yet, so the snapshot built from it is provisional. */
static void add_unfetched_list_group(firc_config_t *cfg) {
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{9, 0, 0, 0}};
    firc_strset(&g->name, "list1");
    firc_strset(&g->iface, "nwg0");
    g->enable = true;
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "https://example.invalid/l.txt");
    firc_config_add_group(cfg, g);
}

TEST an_unmatched_answer_is_clamped_while_the_snapshot_is_provisional(void) {
    firc_config_t cfg = make_cfg();
    add_unfetched_list_group(&cfg);

    firc_fakeip_cfg_t c = pool_cfg(64);
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_dns_pipeline_t *p = firc_dns_pipeline_create();
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERTm("the fixture must actually be provisional, or this proves nothing", snap->provisional);
    firc_dns_pipeline_set_snapshot(p, snap);
    firc_dns_pipeline_set_pool(p, pool, 30);

    uint8_t buf[512];
    static const char *q[] = {"other", "example", "com"};
    size_t len = build_response(buf, q, 3, NULL, 0);
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    msg->answers[0].ttl = 3600;
    ASSERT_EQ((int)FIRC_DNS_RETIMED,
             (int)firc_dns_pipeline_handle_message(p, msg, 1000, NULL, NULL));
    for (size_t i = 0; i < msg->n_answers; i++) {
        ASSERT_EQ_FMTm("clamped to the pool's clamp, not the upstream TTL", 30u, msg->answers[i].ttl,
                       "%u");
    }

    len = build_response(buf, q, 3, NULL, 0);
    firc_dns_msg_t *msg_short = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg_short));
    for (size_t i = 0; i < msg_short->n_answers; i++) { msg_short->answers[i].ttl = 20; }
    ASSERT_EQm("nothing was lowered: no re-pack", (int)FIRC_DNS_PASS,
               (int)firc_dns_pipeline_handle_message(p, msg_short, 1000, NULL, NULL));
    for (size_t i = 0; i < msg_short->n_answers; i++) {
        ASSERT_EQ_FMTm("and the TTL is not raised to the clamp either", 20u,
                       msg_short->answers[i].ttl, "%u");
    }
    firc_dns_msg_free(msg_short);

    firc_dns_msg_free(msg);
    firc_dns_pipeline_destroy(p);
    firc_fakeip_free(pool);
    firc_config_clear(&cfg);

    firc_config_t cfg2 = make_cfg();
    firc_fakeip_t *pool2 = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool2));
    firc_dns_pipeline_t *p2 = firc_dns_pipeline_create();
    firc_ruleset_snapshot_t *snap2 = firc_ruleset_snapshot_build(&cfg2);
    ASSERT_FALSE(snap2->provisional);
    firc_dns_pipeline_set_snapshot(p2, snap2);
    firc_dns_pipeline_set_pool(p2, pool2, 30);

    len = build_response(buf, q, 3, NULL, 0);
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    msg->answers[0].ttl = 3600;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(p2, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMTm("untouched outside the provisional window", 3600u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    firc_dns_pipeline_destroy(p2);
    firc_fakeip_free(pool2);
    firc_config_clear(&cfg2);
    PASS();
}

TEST a_provisional_clamp_is_further_lowered_by_unmatched_ttl(void) {
    firc_config_t cfg = make_cfg();
    add_unfetched_list_group(&cfg);

    firc_fakeip_cfg_t c = pool_cfg(64);
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_dns_pipeline_t *p = firc_dns_pipeline_create();
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERTm("the fixture must actually be provisional, or this proves nothing", snap->provisional);
    firc_dns_pipeline_set_snapshot(p, snap);
    firc_dns_pipeline_set_pool(p, pool, 300);
    firc_dns_pipeline_set_unmatched_ttl(p, 60);

    firc_dns_msg_t *msg = unmatched_answer(3600);
    ASSERT_EQ((int)FIRC_DNS_RETIMED,
             (int)firc_dns_pipeline_handle_message(p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMTm("the lower of the pool's clamp and unmatchedTtl", 60u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    firc_dns_pipeline_destroy(p);
    firc_fakeip_free(pool);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_provisional_clamp_is_unchanged_when_unmatched_ttl_is_off(void) {
    firc_config_t cfg = make_cfg();
    add_unfetched_list_group(&cfg);

    firc_fakeip_cfg_t c = pool_cfg(64);
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_dns_pipeline_t *p = firc_dns_pipeline_create();
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERTm("the fixture must actually be provisional, or this proves nothing", snap->provisional);
    firc_dns_pipeline_set_snapshot(p, snap);
    firc_dns_pipeline_set_pool(p, pool, 300);
    firc_dns_pipeline_set_unmatched_ttl(p, 0);

    firc_dns_msg_t *msg = unmatched_answer(3600);
    ASSERT_EQ((int)FIRC_DNS_RETIMED,
             (int)firc_dns_pipeline_handle_message(p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMTm("the pool's own clamp, unmatchedTtl off", 300u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    firc_dns_pipeline_destroy(p);
    firc_fakeip_free(pool);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the provisional flag checked before the owner lookup, passing a matched name real. */
TEST a_matched_answer_is_not_touched_by_the_provisional_flag(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "g", FIRC_RULE_NAMESPACE, "example.com");
    add_unfetched_list_group(&cfg);

    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    ASSERTm("the fixture must actually be provisional, or this proves nothing", snap->provisional);

    firc_fakeip_cfg_t c = pool_cfg(64);
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_dns_pipeline_t *p = firc_dns_pipeline_create();
    firc_dns_pipeline_set_snapshot(p, snap);
    firc_dns_pipeline_set_pool(p, pool, 300);

    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMTm("the chain still collapses to one record", (size_t)1, msg->n_answers, "%zu");
    static const uint8_t first_issued[4] = {198, 18, 0, 1};
    ASSERT_MEM_EQm("the group still mints its own fake address, as without the flag",
                   first_issued, msg->answers[0].rdata, 4);

    firc_dns_msg_free(msg);
    firc_dns_pipeline_destroy(p);
    firc_fakeip_free(pool);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a rewritten answer keeping a TTL above the clamp. */
TEST a_ttl_above_the_clamp_is_clamped(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = chain_answer();
    msg->answers[1].ttl = 86400;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT(300u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an exhausted pool answering the real address, or holding the blackhole answer. */
TEST pool_exhaustion_answers_the_blackhole_without_waiting(void) {
    rw_fixture_t f;
    rw_up(&f, 1);
    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_dns_msg_free(msg);

    uint8_t buf[512];
    static const char *q[] = {"second", "example", "com"};
    static const char *t[] = {"cdn", "example", "net"};
    size_t len = build_response(buf, q, 3, t, 3);
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed));
    ASSERT_FALSE(changed);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(f.cfg.groups[0]->id, gid);
    firc_ip_t blackhole = {{0}, 0};
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_fakeip_get(f.pool, "third.example.com", gid, 1000, &blackhole, NULL));
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_MEM_EQ(blackhole.b, msg->answers[0].rdata, 4);
    static const uint8_t real[4] = {93, 184, 216, 34};
    ASSERT(memcmp(real, msg->answers[0].rdata, 4) != 0);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_v4_only_name_gets_nodata_for_aaaa(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    uint8_t buf[512];
    static const char *q[] = {"shop", "example", "com"};
    static const char *t[] = {"cdn", "example", "net"};
    size_t len = build_response(buf, q, 3, t, 3);
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    free(msg->answers[1].rdata);
    msg->n_answers = 1;
    msg->questions[0].qtype = FIRC_DNS_TYPE_AAAA;
    bool changed = false;
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed));
    ASSERTm("the name was issued its addresses; the chunk is new to the kernel", changed);
    ASSERT_EQ_FMTm("NODATA", (size_t)0, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: a TXT or MX answer for a matched name minting a fake address. */
TEST a_non_address_question_is_left_alone(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = chain_answer();
    msg->questions[0].qtype = 16;
    uint64_t gen = firc_fakeip_gen(f.pool);
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ_FMTm("nothing minted", (unsigned long long)gen, (unsigned long long)firc_fakeip_gen(f.pool), "%llu");
    ASSERT_EQ_FMT((size_t)2, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an HTTPS answer for a matched name passed with its address hints, or minting an address. */
TEST an_https_question_for_a_matched_name_is_emptied(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = chain_answer();
    msg->questions[0].qtype = 65;
    msg->answers[1].rtype = 65;
    uint64_t gen = firc_fakeip_gen(f.pool);
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT((size_t)0, msg->n_answers, "%zu");
    ASSERT_EQ_FMT((unsigned long long)gen, (unsigned long long)firc_fakeip_gen(f.pool), "%llu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

static bool no_group_routes_v6(void *ud, firc_id_t group_id) {
    (void)ud;
    (void)group_id;
    return false;
}

/* Catches: a fake v6 address issued by a daemon without ip6tables, instead of NODATA. */
TEST no_fake_v6_where_v6_cannot_be_routed(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_v6_fn(f.p, no_group_routes_v6, NULL);
    firc_dns_msg_t *msg = chain_answer();
    msg->answers = realloc(msg->answers, 3 * sizeof(*msg->answers));
    msg->answers[2] = msg->answers[1];
    msg->answers[2].rtype = FIRC_DNS_TYPE_AAAA;
    msg->answers[2].rdata = malloc(16);
    memset(msg->answers[2].rdata, 0x26, 16);
    msg->answers[2].rdata_len = 16;
    msg->n_answers = 3;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_EQ(FIRC_DNS_TYPE_A, msg->answers[0].rtype);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

typedef struct {
    int calls;
    firc_id_t group;
    char name[64];
    bool held;
    firc_fakeip_t *pool;
} issued_rec_t;

static void note_issued(void *ud, firc_id_t group_id, const char *qname) {
    issued_rec_t *r = ud;
    r->calls++;
    r->group = group_id;
    snprintf(r->name, sizeof r->name, "%s", qname);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(group_id, gid);
    r->held = firc_fakeip_holds(r->pool, qname, gid);
}

TEST an_issued_name_is_told_once_it_is_held(void) {
    rw_fixture_t f;
    rw_up(&f, 1);
    issued_rec_t rec = {.pool = f.pool};
    firc_dns_pipeline_set_issued_fn(f.p, note_issued, &rec);
    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_dns_msg_free(msg);
    ASSERT_EQ(1, rec.calls);
    ASSERT_STR_EQ("shop.example.com", rec.name);
    ASSERT(firc_id_equal(f.cfg.groups[0]->id, rec.group));
    ASSERT(rec.held);
    uint8_t buf[512];
    static const char *www[] = {"www", "example", "com"};
    size_t len = build_response(buf, www, 3, NULL, 0);
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL);
    firc_dns_msg_free(msg);
    ASSERT_EQ(1, rec.calls);
    rw_down(&f);
    PASS();
}

static bool kids_policy(const char *policy, const firc_ip_t *client, void *ud) {
    (*(int *)ud)++;
    return strcmp(policy, "Kids") == 0 && client->len == 4 && client->b[3] == 42;
}

/* The listed device at 192.168.1.10, which also holds fd00::10. */
static size_t listed_device(const firc_ip_t *client, firc_ip_t *out, size_t cap, firc_mac_t *mac, void *ud) {
    (void)ud;
    (void)mac;
    static const firc_ip_t v6 = {{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}, 16};
    static const firc_ip_t v4 = {{192, 168, 1, 10}, 4};
    if (cap < 1 || client->len != 16 || memcmp(client->b, v6.b, 16) != 0) { return 0; }
    out[0] = v4;
    return 1;
}

/* Catches: a client outside the selector rewritten, or one inside it passed the real answer. */
TEST a_group_applies_only_to_the_devices_it_names(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "kids", FIRC_RULE_NAMESPACE, "example.com");
    firc_group_t *g = cfg.groups[0];
    g->devices.allow = calloc(2, sizeof(char *));
    g->devices.allow[0] = strdup("192.168.1.0/24");
    g->devices.allow[1] = strdup("policy:Kids");
    g->devices.n_allow = 2;
    g->devices.deny = calloc(1, sizeof(char *));
    g->devices.deny[0] = strdup("192.168.1.5");
    g->devices.n_deny = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    int asked = 0;
    firc_dns_pipeline_set_policy_resolver(f.p, kids_policy, listed_device, &asked);

    firc_ip_t listed = {{192, 168, 1, 10}, 4}, denied = {{192, 168, 1, 5}, 4};
    firc_ip_t stranger = {{10, 0, 0, 7}, 4}, kid = {{10, 0, 0, 42}, 4};

    firc_dns_msg_t *msg = chain_answer();
    uint64_t gen = firc_fakeip_gen(f.pool);
    bool changed = true;
    ASSERT_EQ_FMTm("a stranger gets the real answer", (int)FIRC_DNS_PASS,
                   (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, &changed), "%d");
    ASSERT_FALSE(changed);
    ASSERT_EQ_FMTm("and nothing was issued for it", (unsigned long long)gen, (unsigned long long)firc_fakeip_gen(f.pool), "%llu");
    ASSERT_EQ_FMT((size_t)2, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);

    msg = chain_answer();
    ASSERT_EQ_FMTm("a denied device too, whatever the allow list says", (int)FIRC_DNS_PASS,
                   (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &denied, NULL), "%d");
    firc_dns_msg_free(msg);

    msg = chain_answer();
    ASSERT_EQ_FMTm("a listed device is rewritten", (int)FIRC_DNS_HOLD,
                   (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &listed, NULL), "%d");
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);
    firc_fakeip_mark_committed(f.pool, firc_fakeip_gen(f.pool));

    msg = chain_answer();
    ASSERT_EQ_FMTm("a device the policy resolver puts in the policy is rewritten", (int)FIRC_DNS_REWRITTEN,
                   (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &kid, NULL), "%d");
    ASSERTm("the resolver was asked", asked > 0);
    firc_dns_msg_free(msg);

    msg = chain_answer();
    firc_ip_t listed6 = {{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}, 16};
    ASSERT_EQ_FMTm("the listed device asking over v6 is the listed device", (int)FIRC_DNS_REWRITTEN,
                   (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &listed6, NULL), "%d");
    firc_dns_msg_free(msg);

    msg = chain_answer();
    ASSERT_EQ_FMTm("an unknown client is admitted, as before selectors", (int)FIRC_DNS_REWRITTEN,
                   (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL), "%d");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an AAAA question on a v4-only daemon dropped instead of answered NODATA. */
TEST an_aaaa_question_where_v6_cannot_be_routed_is_nodata_not_dropped(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_v6_fn(f.p, no_group_routes_v6, NULL);
    firc_dns_msg_t *msg = chain_answer();
    msg->questions[0].qtype = FIRC_DNS_TYPE_AAAA;
    msg->answers[1].rtype = FIRC_DNS_TYPE_AAAA;
    free(msg->answers[1].rdata);
    msg->answers[1].rdata = malloc(16);
    memset(msg->answers[1].rdata, 0x26, 16);
    msg->answers[1].rdata_len = 16;
    bool changed = false;
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed));
    ASSERT_EQ_FMTm("NODATA", (size_t)0, msg->n_answers, "%zu");
    ASSERTm("the name was issued its addresses: the kernel has a chunk to learn", changed);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

static bool only_group_1_routes_v6(void *ud, firc_id_t group_id) {
    (*(int *)ud)++;
    return group_id.b[0] == 1;
}

static firc_dns_msg_t *aaaa_answer(const char *domain) {
    uint8_t buf[512];
    const char *q[] = {"shop", domain, "com"};
    size_t len = build_response(buf, q, 3, NULL, 0);
    firc_dns_msg_t *msg = NULL;
    if (firc_dns_msg_parse(buf, len, &msg) != FIRC_OK) { abort(); }
    msg->questions[0].qtype = FIRC_DNS_TYPE_AAAA;
    msg->answers[0].rtype = FIRC_DNS_TYPE_AAAA;
    free(msg->answers[0].rdata);
    msg->answers[0].rdata = malloc(16);
    memset(msg->answers[0].rdata, 0x26, 16);
    msg->answers[0].rdata_len = 16;
    return msg;
}

/* Catches: the v6 gate asked about another group than the owner, ignored, or applied to every group. */
TEST an_owner_whose_table_routes_no_v6_answers_nodata_and_its_neighbour_a_fake(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "dual", FIRC_RULE_NAMESPACE, "dual.com");
    add_group(&cfg, 2, "v4only", FIRC_RULE_NAMESPACE, "v4only.com");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    int asked = 0;
    firc_dns_pipeline_set_v6_fn(f.p, only_group_1_routes_v6, &asked);

    firc_dns_msg_t *dual = aaaa_answer("dual");
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, dual, 1000, NULL, NULL));
    ASSERT_EQ_FMT((size_t)1, dual->n_answers, "%zu");
    ASSERT_EQ(FIRC_DNS_TYPE_AAAA, dual->answers[0].rtype);
    ASSERT_EQ_FMT((size_t)16, (size_t)dual->answers[0].rdata_len, "%zu");
    const uint8_t pool6[3] = {0xfd, 0x37, 0x9a};
    ASSERTm("the pool's v6 address, not the real one", memcmp(pool6, dual->answers[0].rdata, 3) == 0);

    firc_dns_msg_t *v4only = aaaa_answer("v4only");
    bool changed = false;
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, v4only, 1000, NULL, &changed));
    ASSERT_EQ_FMTm("NODATA", (size_t)0, v4only->n_answers, "%zu");
    ASSERTm("still issued: the pool holds both families", changed);
    ASSERT_EQ_FMTm("asked once per answer", 2, asked, "%d");

    firc_dns_msg_free(dual);
    firc_dns_msg_free(v4only);
    rw_down(&f);
    PASS();
}

typedef struct {
    bool seen4;
    uint8_t real4[4];
} recorded_t;

static void record_real(void *ud, const char *group_id, unsigned family, const firc_ip_t *fake,
                        const firc_ip_t *real) {
    (void)group_id;
    (void)fake;
    recorded_t *r = ud;
    if (family == FIRC_FAM_V4 && real != NULL) {
        r->seen4 = true;
        memcpy(r->real4, real->b, 4);
    }
}

/* Catches: a stranger's address recorded instead of the chain's, or a changed address not committed. */
TEST the_chains_real_address_is_recorded_and_a_change_asks_for_a_commit(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = chain_answer();
    msg->answers = realloc(msg->answers, 3 * sizeof(*msg->answers));
    memset(&msg->answers[2], 0, sizeof(msg->answers[2]));
    static const uint8_t junk[] = {4, 'j', 'u', 'n', 'k', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'n', 'e', 't', 0};
    memcpy(msg->answers[2].name, junk, sizeof(junk));
    msg->answers[2].name_len = sizeof(junk);
    msg->answers[2].rtype = FIRC_DNS_TYPE_A;
    msg->answers[2].rclass = 1;
    msg->answers[2].ttl = 5;
    msg->answers[2].rdata = malloc(4);
    memcpy(msg->answers[2].rdata, (uint8_t[]){203, 0, 113, 9}, 4);
    msg->answers[2].rdata_len = 4;
    msg->n_answers = 3;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMTm("the stranger's TTL (5) is not the answer's; the chain's record (60) is", 60u,
                   msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);

    firc_fakeip_snapshot_t *s0 = firc_fakeip_snapshot_take(f.pool);
    recorded_t rec = {0};
    firc_fakeip_snapshot_walk(s0, record_real, &rec);
    firc_fakeip_snapshot_free(s0);
    static const uint8_t chain_real[4] = {93, 184, 216, 34};
    ASSERT(rec.seen4);
    ASSERT_MEM_EQ(chain_real, rec.real4, 4);

    firc_fakeip_snapshot_t *s = firc_fakeip_snapshot_take(f.pool);
    firc_fakeip_mark_committed(f.pool, firc_fakeip_snapshot_gen(s));
    firc_fakeip_snapshot_free(s);

    msg = chain_answer();
    msg->answers[1].rdata[3] = 35;
    bool changed = false;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1010, NULL, &changed));
    ASSERTm("a changed pair is something for the kernel", changed);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_chain_is_followed_whatever_the_case_of_its_names(void) {
    rw_fixture_t f;
    rw_up(&f, 0);
    static const char *q[] = {"shop", "example", "com"};
    static const char *t[] = {"cdn", "example", "net"};
    uint8_t buf[512];
    size_t len = build_response(buf, q, 3, t, 3);
    const size_t cname_owner = 34, a_owner = 79;
    ASSERT_EQ('s', buf[cname_owner + 1]);
    ASSERT_EQ('c', buf[a_owner + 1]);
    buf[cname_owner + 1] = 'S';
    buf[a_owner + 1] = 'C';
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    ASSERT_EQ(FIRC_DNS_HOLD, firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    seen_from(f.pool, &f.seen);
    ASSERT(saw_real(&f.seen, "93.184.216.34"));
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_rule_on_the_queried_name_fires_through_a_chain(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "shoprule", FIRC_RULE_DOMAIN, "shop.example.com");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);

    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    seen_t seen;
    seen_from(f.pool, &seen);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(f.cfg.groups[0]->id, gid);
    ASSERT_EQ_FMTm("the queried name matches, so it is issued an address under that group",
                   (size_t)2, count_for(&seen, gid), "%zu");
    ASSERTm("behind it, the address at the END of the chain", saw_real(&seen, "93.184.216.34"));
    ASSERT_STR_EQm("keyed by the queried name", "shop.example.com", seen.name[0]);
    ASSERT_EQ_FMTm("the answer collapsed to the one issued record", (size_t)1, msg->n_answers, "%zu");
    ASSERTm("carrying a pool address, not the real one",
            msg->answers[0].rdata_len == 4 && msg->answers[0].rdata[0] == 198 && (msg->answers[0].rdata[1] & 0xfe) == 18);

    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: NXDOMAIN logged as a warning on every response, flooding the syslog ring. */
TEST an_unresolved_name_is_not_logged_as_a_problem(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    uint8_t buf[512];
    static const char *q[] = {"nx", "example", "com"};
    size_t len = build_response(buf, q, 3, NULL, 0);
    buf[3] = 0x83;
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));

    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    char out[1024];
    ssize_t n = read(fds[0], out, sizeof(out) - 1);
    close(fds[0]);
    if (n < 0) { n = 0; }
    out[n] = '\0';
    ASSERT_EQ_FMTm("nothing is said about an ordinary answer at the shipped level", (size_t)0,
                   (size_t)n, "%zu");

    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Runs `rcodes` through the pipeline; returns the lines logged at INFO and above, copied into `out`. */
static size_t rcodes_through(rw_fixture_t *f, const uint8_t *rcodes, size_t n, char *out,
                             size_t cap) {
    static const char *q[] = {"www", "example", "com"};
    int fds[2];
    if (pipe(fds) != 0) { return (size_t)-1; }
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    for (size_t i = 0; i < n; i++) {
        uint8_t buf[512];
        size_t len = build_response(buf, q, 3, NULL, 0);
        buf[3] = (uint8_t)(0x80u | rcodes[i]);
        firc_dns_msg_t *msg = NULL;
        if (firc_dns_msg_parse(buf, len, &msg) != FIRC_OK) { continue; }
        (void)firc_dns_pipeline_handle_message(f->p, msg, 1000, NULL, NULL);
        firc_dns_msg_free(msg);
    }
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    ssize_t got = read(fds[0], out, cap - 1);
    close(fds[0]);
    if (got < 0) { got = 0; }
    out[got] = '\0';
    size_t lines = 0;
    for (const char *c = out; *c != '\0'; c++) {
        if (*c == '\n') { lines++; }
    }
    return lines;
}

/* Catches: a failure run keyed on the current rcode, so mixed failures log a line per response. */
TEST an_upstream_that_fails_intermittently_is_not_an_outage(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    char out[8192];

    uint8_t sparse[400];
    for (size_t i = 0; i < sizeof(sparse); i++) { sparse[i] = (i % 10 == 3) ? 2 : 0; }
    size_t lines = rcodes_through(&f, sparse, sizeof(sparse), out, sizeof(out));
    ASSERT(lines != (size_t)-1);
    ASSERT_EQ_FMTm("nothing is said about a resolver having a bad minute", (size_t)0, lines, "%zu");

    rw_down(&f);
    PASS();
}

TEST an_upstream_alternating_failures_is_one_outage(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    char out[8192];

    uint8_t alt[60];
    for (size_t i = 0; i < 52; i++) { alt[i] = (i % 2) ? 5 : 2; }
    for (size_t i = 52; i < sizeof(alt); i++) { alt[i] = 0; }
    size_t lines = rcodes_through(&f, alt, sizeof(alt), out, sizeof(out));
    ASSERT(lines != (size_t)-1);
    ASSERT_EQ_FMTm("one line in, one line out", (size_t)2, lines, "%zu");
    ASSERTm("the count is of the whole run, whichever rcode each response was",
            strstr(out, "52 failed") != NULL);

    rw_down(&f);
    PASS();
}

/* Catches: one good answer ending a failure run, so a flaky upstream logs a start and end per answer. */
TEST one_good_answer_in_a_dead_minute_is_not_a_recovery(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    char out[8192];

    uint8_t spotty[96];
    for (size_t i = 0; i < sizeof(spotty); i++) { spotty[i] = (i % 8 == 7) ? 0 : 2; }
    size_t lines = rcodes_through(&f, spotty, sizeof(spotty), out, sizeof(out));
    ASSERT(lines != (size_t)-1);
    ASSERT_EQ_FMTm("one outage, still going", (size_t)1, lines, "%zu");
    ASSERTm("and it is the start", strstr(out, "names it refuses are not routed") != NULL);

    rw_down(&f);
    PASS();
}

static uint64_t g_rep_ms = 1000;
static uint64_t rep_clock(void) { return g_rep_ms; }

static size_t answers_from(rw_fixture_t *f, uint8_t rcode, size_t n, firc_dns_resolver_t resolver, char *out,
                           size_t cap) {
    static const char *q[] = {"www", "example", "com"};
    int fds[2];
    if (pipe(fds) != 0) { return (size_t)-1; }
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    for (size_t i = 0; i < n; i++) {
        uint8_t buf[512];
        size_t len = build_response(buf, q, 3, NULL, 0);
        buf[3] = (uint8_t)(0x80u | rcode);
        firc_dns_msg_t *msg = NULL;
        if (firc_dns_msg_parse(buf, len, &msg) != FIRC_OK) { continue; }
        (void)firc_dns_pipeline_handle_message_from(f->p, msg, 1000, NULL, resolver, false, NULL);
        firc_dns_msg_free(msg);
    }
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    ssize_t got = read(fds[0], out, cap - 1);
    close(fds[0]);
    out[got > 0 ? got : 0] = '\0';
    return (size_t)(got > 0 ? got : 0);
}

static size_t journal_lines(firc_log_level_t level, const char *needle) {
    static firc_event_t ev[1024];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 1024, &next, &dropped), c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == level && strstr(ev[i].u.log.text, needle) != NULL) {
            c++;
        }
    }
    return c;
}

/* Catches: one name that always fails among good answers raised to an ERROR the operator cannot act on, or a DEBUG line per failing response. */
TEST a_failing_name_among_good_answers_is_no_error(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    g_rep_ms = 1000;
    firc_logrep_set_clock_for_test(rep_clock);
    firc_event_reset_for_test();
    static char out[4096];
    for (int round = 0; round < 20; round++) {
        (void)answers_from(&f, 2, 1, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
        (void)answers_from(&f, 0, 7, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
        g_rep_ms += 6000;
    }
    firc_logrep_set_clock_for_test(NULL);
    rw_down(&f);
    ASSERT_EQ_FMT((size_t)0, journal_lines(FIRC_LOG_ERROR, "upstream is answering rcode="), "%zu");
    ASSERT_EQ_FMT((size_t)1, journal_lines(FIRC_LOG_WARN, "upstream is answering rcode="), "%zu");
    ASSERT_EQ_FMT((size_t)0, journal_lines(FIRC_LOG_DEBUG, "upstream is answering rcode="), "%zu");
    PASS();
}

/* Catches: one good answer early in a run keeping a later total outage at WARN for good, or the ERROR before a minute without a good answer. */
TEST an_outage_after_a_failing_name_errs_a_minute_after_the_last_good_answer(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    g_rep_ms = 1000;
    firc_logrep_set_clock_for_test(rep_clock);
    firc_event_reset_for_test();
    static char out[4096];
    for (int round = 0; round < 20; round++) {
        (void)answers_from(&f, 2, 1, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
        (void)answers_from(&f, 0, 7, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
        g_rep_ms += 6000;
    }
    uint64_t last_good = g_rep_ms - 6000;
    g_rep_ms = last_good + 59999;
    (void)answers_from(&f, 2, 1, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
    size_t early = journal_lines(FIRC_LOG_ERROR, "upstream is answering rcode=");
    g_rep_ms = last_good + 60000;
    (void)answers_from(&f, 2, 1, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
    firc_logrep_set_clock_for_test(NULL);
    rw_down(&f);
    ASSERT_EQ_FMTm("not before a minute without a good answer", (size_t)0, early, "%zu");
    ASSERT_EQ_FMT((size_t)1, journal_lines(FIRC_LOG_ERROR, "upstream is answering rcode="), "%zu");
    PASS();
}

/* Catches: group-resolver or cached answers counted in the common upstream's refusal run, so they end it before its minute. */
TEST group_and_cached_answers_do_not_end_an_upstream_outage(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    g_rep_ms = 1000;
    firc_logrep_set_clock_for_test(rep_clock);
    static char out[4096];
    (void)answers_from(&f, 5, 8, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
    ASSERT(strstr(out, " WRN upstream is answering rcode=5") != NULL);
    (void)answers_from(&f, 0, 8, FIRC_DNS_RESOLVER_GROUP, out, sizeof(out));
    (void)answers_from(&f, 0, 8, FIRC_DNS_RESOLVER_CACHE, out, sizeof(out));
    ASSERTm(out, strstr(out, "answering again") == NULL);
    g_rep_ms += 60000;
    (void)answers_from(&f, 5, 1, FIRC_DNS_RESOLVER_FALLBACK_TIMEOUT, out, sizeof(out));
    firc_logrep_set_clock_for_test(NULL);
    rw_down(&f);
    ASSERTm(out, strstr(out, " ERR upstream is answering rcode=5") != NULL);
    PASS();
}

/* Catches: an upstream refusing everything for a minute never raised to ERROR, raised before the minute, or raised again at once. */
TEST an_upstream_refusing_for_a_minute_is_an_error(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    g_rep_ms = 1000;
    firc_logrep_set_clock_for_test(rep_clock);
    char out[4096];
    uint8_t run[8];
    for (size_t i = 0; i < sizeof(run); i++) { run[i] = 5; }
    size_t lines = rcodes_through(&f, run, sizeof(run), out, sizeof(out));
    ASSERT(strstr(out, " WRN upstream is answering rcode=5") != NULL);
    g_rep_ms += 59999;
    uint8_t one[1] = {5};
    lines = rcodes_through(&f, one, 1, out, sizeof(out));
    ASSERT_EQ_FMTm("not before a minute", (size_t)0, lines, "%zu");
    g_rep_ms += 1;
    lines = rcodes_through(&f, one, 1, out, sizeof(out));
    ASSERT_EQ_FMT((size_t)1, lines, "%zu");
    ASSERTm(out, strstr(out, " ERR upstream is answering rcode=5") != NULL);
    lines = rcodes_through(&f, one, 1, out, sizeof(out));
    ASSERT_EQ_FMTm("once", (size_t)0, lines, "%zu");
    firc_logrep_set_clock_for_test(NULL);
    rw_down(&f);
    PASS();
}

/* Catches: an upstream that SERVFAILs everything logged on every response, or never, or its end said as a warning instead of a recovery. */
TEST an_upstream_answering_servfail_to_everything_is_said_once(void) {
    rw_fixture_t f;
    rw_up(&f, 64);

    char out[4096];
    uint8_t run[48];
    for (size_t i = 0; i < 40; i++) { run[i] = 2; }
    for (size_t i = 40; i < sizeof(run); i++) { run[i] = 0; }
    size_t lines = rcodes_through(&f, run, sizeof(run), out, sizeof(out));
    ASSERT(lines != (size_t)-1);
    ASSERT_EQ_FMTm("one line when it starts, one when it ends -- not forty", (size_t)2, lines,
                   "%zu");
    ASSERTm("the start names the rcode", strstr(out, " WRN upstream is answering rcode=2") != NULL);
    ASSERTm("the end carries the count", strstr(out, " INF upstream is answering again, after 40 failed") != NULL);

    uint8_t again[10];
    for (size_t i = 0; i < sizeof(again); i++) { again[i] = 2; }
    lines = rcodes_through(&f, again, sizeof(again), out, sizeof(out));
    ASSERT(lines != (size_t)-1);
    ASSERTm("the next outage is said, not swallowed by the last one",
            strstr(out, "names it refuses are not routed") != NULL);
    ASSERT_EQ_FMTm("one line, and not a stale count from the run that ended", (size_t)1, lines,
                   "%zu");
    ASSERTm("counted from zero", strstr(out, "for 8 responses") != NULL);

    rw_down(&f);
    PASS();
}

/* Catches: a run of NXDOMAIN logged at the shipped level. */
TEST a_run_of_nxdomain_is_still_not_a_problem(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    static const char *q[] = {"nx", "example", "com"};
    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    for (int i = 0; i < 40; i++) {
        uint8_t buf[512];
        size_t len = build_response(buf, q, 3, NULL, 0);
        buf[3] = 0x83;
        firc_dns_msg_t *msg = NULL;
        ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
        (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL);
        firc_dns_msg_free(msg);
    }
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    char out[1024];
    ssize_t got = read(fds[0], out, sizeof(out) - 1);
    close(fds[0]);
    if (got < 0) { got = 0; }
    ASSERT_EQ_FMTm("nothing is said about a name that does not exist", (size_t)0, (size_t)got,
                   "%zu");
    rw_down(&f);
    PASS();
}

TEST a_failed_response_is_ignored(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    uint8_t buf[512];
    static const char *q[] = {"www", "example", "com"};
    size_t len = build_response(buf, q, 3, NULL, 0);
    buf[3] = 0x83;
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    uint64_t gen = firc_fakeip_gen(f.pool);
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT((unsigned long long)gen, (unsigned long long)firc_fakeip_gen(f.pool), "%llu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: a CNAME the question does not reach extending the chain, letting an injected address in. */
TEST an_unreachable_cname_does_not_extend_the_chain(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "vpn", FIRC_RULE_DOMAIN, "shop.example.com");
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ruleset_snapshot_free(snap);
    firc_dns_pipeline_t *p = f.p;

    uint8_t buf[512];
    size_t pp = 0;
    buf[pp++] = 0x12; buf[pp++] = 0x34;
    buf[pp++] = 0x81; buf[pp++] = 0x80;
    buf[pp++] = 0x00; buf[pp++] = 0x01;
    buf[pp++] = 0x00; buf[pp++] = 0x03;
    buf[pp++] = 0x00; buf[pp++] = 0x00;
    buf[pp++] = 0x00; buf[pp++] = 0x00;
    static const char *q[] = {"shop", "example", "com"};
    pp = put_name(buf, pp, q, 3);
    buf[pp++] = 0x00; buf[pp++] = FIRC_DNS_TYPE_A;
    buf[pp++] = 0x00; buf[pp++] = 0x01;

    static const char *evil[] = {"evil", "invalid"};
    static const char *att[] = {"attacker", "net"};
    pp = put_name(buf, pp, evil, 2);
    buf[pp++] = 0x00; buf[pp++] = FIRC_DNS_TYPE_CNAME;
    buf[pp++] = 0x00; buf[pp++] = 0x01;
    buf[pp++] = 0; buf[pp++] = 0; buf[pp++] = 0; buf[pp++] = 60;
    size_t at = pp;
    buf[pp++] = 0; buf[pp++] = 0;
    size_t start = pp;
    pp = put_name(buf, pp, att, 2);
    buf[at] = (uint8_t)((pp - start) >> 8);
    buf[at + 1] = (uint8_t)(pp - start);

    pp = put_name(buf, pp, att, 2);
    buf[pp++] = 0x00; buf[pp++] = FIRC_DNS_TYPE_A;
    buf[pp++] = 0x00; buf[pp++] = 0x01;
    buf[pp++] = 0; buf[pp++] = 0; buf[pp++] = 0; buf[pp++] = 60;
    buf[pp++] = 0; buf[pp++] = 4;
    buf[pp++] = 203; buf[pp++] = 0; buf[pp++] = 113; buf[pp++] = 9;

    pp = put_name(buf, pp, q, 3);
    buf[pp++] = 0x00; buf[pp++] = FIRC_DNS_TYPE_A;
    buf[pp++] = 0x00; buf[pp++] = 0x01;
    buf[pp++] = 0; buf[pp++] = 0; buf[pp++] = 0; buf[pp++] = 60;
    buf[pp++] = 0; buf[pp++] = 4;
    buf[pp++] = 93; buf[pp++] = 184; buf[pp++] = 216; buf[pp++] = 34;

    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, pp, &msg));
    ASSERT_EQ_FMTm("the name is matched and rewritten", (int)FIRC_DNS_HOLD,
                   (int)firc_dns_pipeline_handle_message(p, msg, 1000, NULL, NULL), "%d");

    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT(saw_real(&seen, "93.184.216.34"));
    ASSERT_FALSEm("a CNAME the question does not reach is not part of its chain",
                  saw_real(&seen, "203.0.113.9"));

    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: the pool keyed by the name's spelling, so case variants get two fake addresses. */
TEST the_pool_is_keyed_by_the_folded_name(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "g", FIRC_RULE_DOMAIN, "www.example.com");
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&cfg);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ruleset_snapshot_free(snap);
    firc_dns_pipeline_t *p = f.p;

    uint8_t buf[512];
    static const char *q[] = {"WwW", "ExAmPlE", "CoM"};
    size_t len = build_response(buf, q, 3, NULL, 0);
    firc_dns_msg_t *msg = NULL;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    firc_dns_pipeline_handle_message(p, msg, 1000, NULL, NULL);

    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT_EQ_FMTm("the folded routing key matches the rule", (size_t)2, seen.n, "%zu");
    ASSERT_STR_EQm("and the pool is keyed on the folded name", "www.example.com", seen.name[0]);

    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

static size_t journal(firc_event_t *out, size_t cap) {
    uint64_t next = 0, dropped = 0;
    return firc_event_read(0, out, cap, &next, &dropped);
}

static size_t dns_events(firc_event_t *all, size_t n, firc_event_t *out) {
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        if (all[i].kind == FIRC_EVENT_DNS) { out[k++] = all[i]; }
    }
    return k;
}

static firc_ip_t fake_at(const firc_event_dns_t *d, size_t i) {
    firc_ip_t fake, real;
    (void)firc_event_dns_at(d, i, &fake, &real);
    return fake;
}

static firc_ip_t real_at(const firc_event_dns_t *d, size_t i) {
    firc_ip_t fake, real;
    (void)firc_event_dns_at(d, i, &fake, &real);
    return real;
}

static size_t n_reals(const firc_event_dns_t *d) { return d->real_len != 0 ? d->n_addrs : 0; }

/* One question, one A record, no chain: the name answered with 93.184.216.34. */
static firc_dns_msg_t *plain_answer(const char *const *labels, size_t n, uint8_t rcode) {
    uint8_t buf[1024];
    size_t len = build_response(buf, labels, n, NULL, 0);
    buf[3] = (uint8_t)(0x80 | rcode);
    firc_dns_msg_t *msg = NULL;
    if (firc_dns_msg_parse(buf, len, &msg) != FIRC_OK) { abort(); }
    return msg;
}

static const char *const k_ntc[] = {"ntc", "example", "com"};

static const char *const k_shop[] = {"shop", "example", "com"};

static void set_rdata(firc_dns_rr_t *rr, const uint8_t *b, uint16_t len) {
    free(rr->rdata);
    rr->rdata = malloc(len);
    memcpy(rr->rdata, b, len);
    rr->rdata_len = len;
}

/* Catches: an owned name a blocker answered 0.0.0.0 still handed a fake address. */
TEST an_owned_name_answered_0_0_0_0_passes_without_a_fake(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = plain_answer(k_shop, 3, 0);
    static const uint8_t zero4[4] = {0};
    set_rdata(&msg->answers[0], zero4, 4);
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_MEM_EQ(zero4, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: the sink test applied to A answers only. */
TEST an_owned_name_answered_unspecified_v6_passes_without_a_fake(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = aaaa_answer("example");
    static const uint8_t zero6[16] = {0};
    set_rdata(&msg->answers[0], zero6, 16);
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed));
    ASSERT_FALSE(changed);
    ASSERT_MEM_EQ(zero6, msg->answers[0].rdata, 16);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: one sink among real addresses taking the whole answer out of routing. */
TEST an_answer_with_a_real_address_beside_0_0_0_0_still_gets_a_fake(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = plain_answer(k_shop, 3, 0);
    msg->answers = realloc(msg->answers, 2 * sizeof(msg->answers[0]));
    msg->answers[1] = msg->answers[0];
    msg->answers[1].rdata = NULL;
    static const uint8_t zero4[4] = {0};
    set_rdata(&msg->answers[1], zero4, 4);
    msg->n_answers = 2;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    static const uint8_t first_issued[4] = {198, 18, 0, 1};
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_MEM_EQ(first_issued, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}
static firc_dns_msg_t *a_answer_of(size_t n) {
    firc_dns_msg_t *msg = plain_answer(k_shop, 3, 0);
    msg->answers = realloc(msg->answers, n * sizeof(msg->answers[0]));
    for (size_t i = 0; i < n; i++) {
        if (i > 0) {
            msg->answers[i] = msg->answers[0];
            msg->answers[i].rdata = NULL;
        }
        const uint8_t addr[4] = {203, 0, 113, (uint8_t)(i + 1)};
        set_rdata(&msg->answers[i], addr, 4);
    }
    msg->n_answers = n;
    return msg;
}

/* Catches: a multi-A answer collapsing to one fake, or a fake pointing at another real. */
TEST four_reals_give_four_fakes_each_behind_its_own_real(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = a_answer_of(4);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT((size_t)4, msg->n_answers, "%zu");
    for (size_t i = 0; i < 4; i++) {
        firc_ip_t fake = {{0}, 4};
        memcpy(fake.b, msg->answers[i].rdata, 4);
        const char *gid = NULL;
        firc_ip_t real = {{0}, 0};
        ASSERT(firc_fakeip_pair_of(f.pool, &fake, &gid, &real));
        ASSERT(real.len == 4 && real.b[3] == (uint8_t)(i + 1));
    }
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: no cap on the answer, so one CDN could take the group's chunk. */
TEST twelve_reals_leave_eight_records(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = a_answer_of(12);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT((size_t)8, msg->n_answers, "%zu");
    for (size_t i = 0; i < 8; i++) {
        firc_ip_t fake = {{0}, 4};
        memcpy(fake.b, msg->answers[i].rdata, 4);
        const char *gid = NULL;
        firc_ip_t real = {{0}, 0};
        ASSERT(firc_fakeip_pair_of(f.pool, &fake, &gid, &real));
        ASSERT_EQ_FMTm("the first eight of the answer are kept, in order", (unsigned)(i + 1), (unsigned)real.b[3], "%u");
    }
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

static firc_ip_t v4_of(uint8_t a, uint8_t b, uint8_t c, uint8_t d) { return (firc_ip_t){{a, b, c, d}, 4}; }

static bool journalled(firc_event_t *out) {
    firc_event_t all[16];
    size_t n = journal(all, 16), k = 0;
    for (size_t i = 0; i < n; i++) {
        if (all[i].kind == FIRC_EVENT_DNS) {
            *out = all[i];
            k++;
        }
    }
    return k > 0;
}

TEST the_journal_pairs_every_fake_with_its_real(void) {
    static const struct { size_t reals, pairs; unsigned more; } c[] = {{1, 1, 0}, {3, 3, 0}, {8, 8, 0}, {12, 8, 4}};
    for (size_t k = 0; k < sizeof(c) / sizeof(c[0]); k++) {
        firc_event_reset_for_test();
        rw_fixture_t f;
        rw_up(&f, 64);
        firc_ip_t client = v4_of(192, 168, 1, 42);
        firc_dns_msg_t *msg = a_answer_of(c[k].reals);
        (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
        firc_event_t ev;
        ASSERT(journalled(&ev));
        const firc_event_dns_t *d = &ev.u.dns;
        ASSERT_EQ_FMT(c[k].pairs, (size_t)d->n_addrs, "%zu");
        ASSERT_EQ_FMT(c[k].more, (unsigned)d->more, "%u");
        for (size_t i = 0; i < c[k].pairs; i++) {
            ASSERT_MEM_EQ(msg->answers[i].rdata, fake_at(d, i).b, 4);
            const firc_ip_t want = v4_of(203, 0, 113, (uint8_t)(i + 1));
            ASSERT_EQ_FMT(4u, (unsigned)real_at(d, i).len, "%u");
            ASSERT_MEM_EQ(want.b, real_at(d, i).b, 4);
        }
        firc_dns_msg_free(msg);
        rw_down(&f);
    }
    PASS();
}

TEST the_journal_does_not_pair_a_fake_with_a_real_it_does_not_lead_to(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = v4_of(192, 168, 1, 42);
    firc_dns_msg_t *first = a_answer_of(8);
    (void)firc_dns_pipeline_handle_message(f.p, first, 1000, &client, NULL);
    firc_dns_msg_free(first);
    firc_dns_msg_t *msg = a_answer_of(1);
    const uint8_t fresh[4] = {203, 0, 113, 99};
    set_rdata(&msg->answers[0], fresh, 4);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1001, &client, NULL);
    firc_event_t ev;
    ASSERT(journalled(&ev));
    ASSERT_EQ_FMT(1u, (unsigned)ev.u.dns.n_addrs, "%u");
    ASSERT_MEM_EQ(msg->answers[0].rdata, fake_at(&ev.u.dns, 0).b, 4);
    ASSERT_EQ_FMT(0u, (unsigned)real_at(&ev.u.dns, 0).len, "%u");
    ASSERT_EQ_FMT(1u, (unsigned)ev.u.dns.more, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: HOLD decided by the first fake only, the last only, or none of the later ones. */
TEST the_answer_waits_while_any_one_of_its_fakes_has_no_rule(void) {
    for (int newest_first = 0; newest_first < 2; newest_first++) {
        rw_fixture_t f;
        rw_up(&f, 64);
        firc_dns_msg_t *seed = a_answer_of(1);
        ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, seed, 1000, NULL, NULL));
        firc_fakeip_mark_committed(f.pool, firc_fakeip_gen(f.pool));
        firc_dns_msg_free(seed);
        firc_dns_msg_t *msg = a_answer_of(3);
        if (newest_first) {
            const uint8_t one[4] = {203, 0, 113, 1}, nine[4] = {203, 0, 113, 9};
            set_rdata(&msg->answers[0], nine, 4);
            set_rdata(&msg->answers[2], one, 4);
        }
        ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1001, NULL, NULL));
        firc_dns_msg_free(msg);
        rw_down(&f);
    }
    PASS();
}

/* Catches: an answer whose reals all found no entry going out empty or with a real address. */
TEST an_answer_of_only_unplaceable_reals_still_carries_one_fake_of_the_name(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *first = a_answer_of(8);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, first, 1000, NULL, NULL));
    firc_dns_msg_free(first);
    firc_dns_msg_t *msg = a_answer_of(1);
    const uint8_t fresh[4] = {203, 0, 113, 99};
    set_rdata(&msg->answers[0], fresh, 4);
    firc_dns_pipeline_handle_message(f.p, msg, 1001, NULL, NULL);
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_EQ_FMT(198u, (unsigned)msg->answers[0].rdata[0], "%u");
    ASSERT_EQ_FMT(18u, (unsigned)msg->answers[0].rdata[1], "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

static void count_pool_walk(void *ud, const char *qname, const char *group_id, const firc_ip_t *fake, const firc_ip_t *real) {
    (void)qname; (void)group_id; (void)fake; (void)real;
    (*(size_t *)ud)++;
}

/* Catches: entries made for a family the answer will not carry, which costs pool and max_names for nothing. */
TEST addresses_of_a_family_that_is_not_answered_make_no_entries(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_v6_fn(f.p, no_group_routes_v6, NULL);
    firc_dns_msg_t *msg = a_answer_of(1);
    msg->answers = realloc(msg->answers, 5 * sizeof(msg->answers[0]));
    for (size_t i = 1; i < 5; i++) {
        msg->answers[i] = msg->answers[0];
        msg->answers[i].rdata = NULL;
        msg->answers[i].rtype = FIRC_DNS_TYPE_AAAA;
        uint8_t v6[16];
        memset(v6, 0x26, 16);
        v6[15] = (uint8_t)i;
        set_rdata(&msg->answers[i], v6, 16);
    }
    msg->n_answers = 5;
    firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL);
    size_t callbacks = 0;
    firc_fakeip_walk(f.pool, count_pool_walk, &callbacks);
    ASSERT_EQ_FMTm("one entry, its v4 and v6 fake", (size_t)2, callbacks, "%zu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

static const uint8_t k_ntc_v6[16] = {0x2a, 0x02, 0x0e, 0x00, 0xff, 0xec, 0x04, 0xb8, 0, 0, 0, 0, 0, 0, 0, 1};

static firc_dns_msg_t *empty_a(void) {
    firc_dns_msg_t *msg = plain_answer(k_ntc, 3, 0);
    free(msg->answers[0].rdata);
    msg->n_answers = 0;
    return msg;
}

static firc_dns_msg_t *follow_up(const uint8_t *addr, uint32_t ttl) {
    uint8_t buf[512];
    size_t p = 0;
    buf[p++] = 0x12; buf[p++] = 0x34;
    buf[p++] = 0x81; buf[p++] = 0x80;
    buf[p++] = 0x00; buf[p++] = 0x01;
    buf[p++] = 0x00; buf[p++] = (uint8_t)(addr != NULL ? 1 : 0);
    buf[p++] = 0x00; buf[p++] = 0x00;
    buf[p++] = 0x00; buf[p++] = 0x00;
    p = put_name(buf, p, k_ntc, 3);
    buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_AAAA;
    buf[p++] = 0x00; buf[p++] = 0x01;
    if (addr != NULL) {
        p = put_name(buf, p, k_ntc, 3);
        buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_AAAA;
        buf[p++] = 0x00; buf[p++] = 0x01;
        buf[p++] = (uint8_t)(ttl >> 24); buf[p++] = (uint8_t)(ttl >> 16);
        buf[p++] = (uint8_t)(ttl >> 8); buf[p++] = (uint8_t)ttl;
        buf[p++] = 0; buf[p++] = 16;
        memcpy(buf + p, addr, 16);
        p += 16;
    }
    firc_dns_msg_t *msg = NULL;
    if (firc_dns_msg_parse(buf, p, &msg) != FIRC_OK) { abort(); }
    return msg;
}

static bool cross_for(void *ud, firc_id_t group_id) {
    return firc_id_equal(*(const firc_id_t *)ud, group_id);
}

static bool packs_to(const firc_dns_msg_t *msg, const uint8_t *want, size_t want_len) {
    uint8_t *out = NULL;
    size_t len = 0;
    if (firc_dns_msg_pack(msg, &out, &len) != FIRC_OK) { return false; }
    bool same = len == want_len && memcmp(out, want, len) == 0;
    free(out);
    return same;
}

static bool real_behind(const firc_fakeip_t *f, const firc_ip_t *fake, firc_ip_t *real) {
    const char *group_id = NULL;
    return firc_fakeip_pair_of(f, fake, &group_id, real);
}

static firc_ip_t ntc_fake4(rw_fixture_t *f) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(f->cfg.groups[0]->id, gid);
    firc_ip_t v4 = {{0}, 0}, v6 = {{0}, 0};
    if (firc_fakeip_get(f->pool, "ntc.example.com", gid, 1000, &v4, &v6) != FIRC_OK) { abort(); }
    return v4;
}

/* Catches: an empty A answer for a cross-capable owner rewritten or issued instead of asking for AAAA. */
TEST an_a_question_for_a_v6_only_name_asks_for_aaaa(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_dns_msg_t *msg = empty_a();
    uint8_t *before = NULL;
    size_t before_len = 0;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_pack(msg, &before, &before_len));
    uint64_t gen = firc_fakeip_gen(f.pool);
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ_FMT((unsigned long long)gen, (unsigned long long)firc_fakeip_gen(f.pool), "%llu");
    seen_from(f.pool, &f.seen);
    ASSERT_EQ_FMT((size_t)0, f.seen.n, "%zu");
    ASSERT(packs_to(msg, before, before_len));
    free(before);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: a follow-up asked for an owner the cross test says no for. */
TEST no_follow_up_without_kernel_tcp_or_v6(void) {
    firc_id_t other = {{9, 9, 9, 9}};
    rw_fixture_t f, today;
    rw_up(&f, 64);
    rw_up(&today, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &other);
    firc_dns_msg_t *msg = empty_a(), *ref = empty_a();
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(today.p, ref, 1000, NULL, NULL));
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT((size_t)0, msg->n_answers, "%zu");
    uint8_t *want = NULL;
    size_t want_len = 0;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_pack(ref, &want, &want_len));
    ASSERT(packs_to(msg, want, want_len));
    free(want);
    firc_dns_msg_free(msg);
    firc_dns_msg_free(ref);
    rw_down(&f);
    rw_down(&today);
    PASS();
}

/* Catches: addresses that return after a transient A-NODATA landing behind other fakes than the ones clients cached. */
TEST addresses_back_after_a_nodata_keep_their_fakes(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *first = a_answer_of(3);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, first, 1000, &client, NULL));
    ASSERT_EQ_FMT((size_t)3, first->n_answers, "%zu");
    firc_dns_msg_t *empty = plain_answer(k_shop, 3, 0);
    free(empty->answers[0].rdata);
    empty->n_answers = 0;
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, empty, 1001, &client, NULL));
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, empty, NULL, 1001, &client,
                                                                      FIRC_DNS_RESOLVER_GROUP, false, NULL));
    firc_dns_msg_t *again = a_answer_of(3);
    const uint8_t r3[4] = {203, 0, 113, 3}, r1[4] = {203, 0, 113, 1}, r2[4] = {203, 0, 113, 2};
    set_rdata(&again->answers[0], r3, 4);
    set_rdata(&again->answers[1], r1, 4);
    set_rdata(&again->answers[2], r2, 4);
    firc_dns_pipeline_handle_message(f.p, again, 1002, &client, NULL);
    ASSERT_EQ_FMT((size_t)3, again->n_answers, "%zu");
    ASSERT_MEM_EQ(first->answers[2].rdata, again->answers[0].rdata, 4);
    ASSERT_MEM_EQ(first->answers[0].rdata, again->answers[1].rdata, 4);
    ASSERT_MEM_EQ(first->answers[1].rdata, again->answers[2].rdata, 4);
    firc_dns_msg_free(first);
    firc_dns_msg_free(empty);
    firc_dns_msg_free(again);
    rw_down(&f);
    PASS();
}

/* Catches: a follow-up asked for an AAAA question, or for an A answer that has an A record. */
TEST no_follow_up_for_an_aaaa_question_or_a_name_with_an_a(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_dns_msg_t *msg = empty_a();
    msg->questions[0].qtype = FIRC_DNS_TYPE_AAAA;
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT((size_t)0, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);
    msg = plain_answer(k_ntc, 3, 0);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    firc_ip_t fake = ntc_fake4(&f);
    ASSERT_MEM_EQ(fake.b, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: the follow-up answering the real v6, the v6 fake, no record, an unclamped TTL or an unrecorded real. */
TEST the_aaaa_follow_up_answers_the_v4_fake(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = empty_a();
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL));
    firc_dns_msg_t *aaaa = follow_up(k_ntc_v6, 600);
    bool changed = false;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, &client,
                                                                      FIRC_DNS_RESOLVER_GROUP, false, &changed));
    ASSERT(changed);
    firc_ip_t fake = ntc_fake4(&f);
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_EQ(FIRC_DNS_TYPE_A, msg->answers[0].rtype);
    ASSERT_EQ_FMT(4u, (unsigned)msg->answers[0].rdata_len, "%u");
    ASSERT_MEM_EQ(fake.b, msg->answers[0].rdata, 4);
    ASSERT_EQ_FMT(300u, msg->answers[0].ttl, "%u");
    firc_ip_t real = {{0}, 0};
    ASSERT(real_behind(f.pool, &fake, &real));
    ASSERT_EQ_FMT(16u, (unsigned)real.len, "%u");
    ASSERT_MEM_EQ(k_ntc_v6, real.b, 16);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    const firc_event_dns_t *d = &ev[0].u.dns;
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_ISSUED, (unsigned)d->decision, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_TYPE_A, (unsigned)d->qtype, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_GROUP, (unsigned)d->resolver, "%u");
    ASSERT_EQ_FMT(4u, (unsigned)fake_at(d, 0).len, "%u");
    ASSERT_MEM_EQ(fake.b, fake_at(d, 0).b, 4);
    ASSERT_EQ_FMT(1u, (unsigned)n_reals(d), "%u");
    ASSERT_MEM_EQ(k_ntc_v6, real_at(d, 0).b, 16);
    firc_dns_msg_free(aaaa);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: the follow-up answered with the v4 fake after the tunnel stopped taking the owner's v6. */
TEST a_follow_up_rechecks_the_tunnel(void) {
    firc_id_t other = {{9, 9, 9, 9}};
    for (int i = 0; i < 2; i++) {
        rw_fixture_t f;
        rw_up(&f, 64);
        firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
        firc_dns_msg_t *msg = empty_a();
        ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
        uint8_t *before = NULL;
        size_t before_len = 0;
        ASSERT_EQ(FIRC_OK, firc_dns_msg_pack(msg, &before, &before_len));
        if (i == 0) {
            firc_dns_pipeline_set_cross_fn(f.p, cross_for, &other);
        } else {
            firc_dns_pipeline_set_cross_fn(f.p, NULL, NULL);
        }
        firc_dns_msg_t *aaaa = follow_up(k_ntc_v6, 600);
        ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, NULL,
                                                                          FIRC_DNS_RESOLVER_GROUP, false, NULL));
        ASSERT(packs_to(msg, before, before_len));
        firc_ip_t fake = ntc_fake4(&f), real = {{0}, 0};
        ASSERT_FALSE(real_behind(f.pool, &fake, &real));
        free(before);
        firc_dns_msg_free(aaaa);
        firc_dns_msg_free(msg);
        rw_down(&f);
    }
    PASS();
}

/* Catches: a loopback or pool AAAA taken as the real behind the v4 fake. */
TEST a_sink_aaaa_is_no_real_for_a_v4_client(void) {
    static const uint8_t loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t in_pool[16] = {0xfd, 0x37, 0x9a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
    const uint8_t *sinks[] = {loopback, in_pool};
    for (size_t i = 0; i < 2; i++) {
        rw_fixture_t f;
        rw_up(&f, 64);
        firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
        firc_dns_msg_t *msg = empty_a();
        ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
        uint8_t *before = NULL;
        size_t before_len = 0;
        ASSERT_EQ(FIRC_OK, firc_dns_msg_pack(msg, &before, &before_len));
        firc_dns_msg_t *aaaa = follow_up(sinks[i], 600);
        ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, NULL,
                                                                          FIRC_DNS_RESOLVER_GROUP, false, NULL));
        ASSERT(packs_to(msg, before, before_len));
        firc_ip_t fake = ntc_fake4(&f), real = {{0}, 0};
        ASSERT_FALSE(real_behind(f.pool, &fake, &real));
        free(before);
        firc_dns_msg_free(aaaa);
        firc_dns_msg_free(msg);
        rw_down(&f);
    }
    PASS();
}

/* Catches: an AAAA carried by an error answer taken as the real behind the v4 fake. */
TEST an_error_aaaa_answer_is_no_real_for_a_v4_client(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_dns_msg_t *msg = empty_a();
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    uint8_t *before = NULL;
    size_t before_len = 0;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_pack(msg, &before, &before_len));
    firc_dns_msg_t *aaaa = follow_up(k_ntc_v6, 600);
    aaaa->flags = (uint16_t)((aaaa->flags & 0xfff0u) | 2u);
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, NULL,
                                                                      FIRC_DNS_RESOLVER_UPSTREAM, false, NULL));
    ASSERT(packs_to(msg, before, before_len));
    firc_ip_t fake = ntc_fake4(&f), real = {{0}, 0};
    ASSERT_FALSE(real_behind(f.pool, &fake, &real));
    free(before);
    firc_dns_msg_free(aaaa);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: a failed follow-up journalled or recalled other than the NODATA answer it stands for, or not at all. */
TEST a_failed_follow_up_is_journalled_as_the_nodata(void) {
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_event_reset_for_test();
    rw_fixture_t today;
    rw_up(&today, 64);
    firc_dns_msg_t *ref = empty_a();
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(today.p, ref, 1000, &client, NULL));
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    firc_event_dns_t want = ev[0].u.dns;
    firc_dns_msg_free(ref);
    rw_down(&today);

    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_dns_msg_t *msg = empty_a();
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL));
    ASSERT_EQ_FMTm("nothing journalled before the follow-up", (size_t)0, dns_events(all, journal(all, 8), ev), "%zu");
    uint8_t *before = NULL;
    size_t before_len = 0;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_pack(msg, &before, &before_len));
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, msg, NULL, 1000, &client,
                                                                      FIRC_DNS_RESOLVER_UPSTREAM, false, NULL));
    ASSERT(packs_to(msg, before, before_len));
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    const firc_event_dns_t *d = &ev[0].u.dns;
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_ISSUED, (unsigned)d->decision, "%u");
    ASSERT_EQ_FMT((unsigned)want.decision, (unsigned)d->decision, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_TYPE_A, (unsigned)d->qtype, "%u");
    ASSERT_EQ_FMT((unsigned)want.rcode, (unsigned)d->rcode, "%u");
    ASSERT_EQ_FMT((unsigned)want.resolver, (unsigned)d->resolver, "%u");
    ASSERT_EQ_FMT(0u, (unsigned)fake_at(d, 0).len, "%u");
    ASSERT_EQ_FMT(0u, (unsigned)n_reals(d), "%u");
    ASSERT_STR_EQ(want.name, d->name);
    ASSERT_STR_EQ(want.group_id, d->group_id);
    ASSERT_STR_EQ(want.group_name, d->group_name);
    ASSERT_MEM_EQ(client.b, d->client.b, 4);
    firc_recall_answer_t out;
    ASSERT(firc_recall_last_answer(firc_dns_pipeline_recall(f.p), &client, "ntc.example.com", FIRC_RECALL_V4, 1010,
                                   &out));
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_ISSUED, (unsigned)out.decision, "%u");
    ASSERT_EQ_FMT(0u, (unsigned)out.fake.len, "%u");
    free(before);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: a name that lost its A still dialled at the v4 real it held before. */
TEST an_empty_a_answer_drops_a_held_v4_real(void) {
    static const uint8_t v4_real[4] = {93, 184, 216, 34};
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = plain_answer(k_ntc, 3, 0);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_dns_msg_free(msg);
    firc_ip_t fake = ntc_fake4(&f), real = {{0}, 0};
    ASSERT(real_behind(f.pool, &fake, &real));
    ASSERT_EQ_FMT(4u, (unsigned)real.len, "%u");
    ASSERT_MEM_EQ(v4_real, real.b, 4);

    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    msg = empty_a();
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1010, NULL, NULL));
    firc_dns_msg_t *aaaa = follow_up(k_ntc_v6, 600);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1010, NULL,
                                                                      FIRC_DNS_RESOLVER_UPSTREAM, false, NULL));
    ASSERT(real_behind(f.pool, &fake, &real));
    ASSERT_EQ_FMT(16u, (unsigned)real.len, "%u");
    ASSERT_MEM_EQ(k_ntc_v6, real.b, 16);
    firc_dns_msg_free(aaaa);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: a failed follow-up keeping the v4 real the name held, or leaving the pool unchanged for the commit. */
TEST a_failed_follow_up_drops_a_held_v4_real(void) {
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_event_t all[8], ev[8];
    firc_event_reset_for_test();
    rw_fixture_t today;
    rw_up(&today, 64);
    firc_dns_msg_t *msg = plain_answer(k_ntc, 3, 0);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(today.p, msg, 1000, NULL, NULL));
    firc_dns_msg_free(msg);
    msg = empty_a();
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(today.p, msg, 1010, &client, NULL));
    firc_dns_msg_free(msg);
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    firc_event_dns_t want = ev[0].u.dns;
    rw_down(&today);

    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    msg = plain_answer(k_ntc, 3, 0);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_dns_msg_free(msg);
    firc_ip_t fake = ntc_fake4(&f), real = {{0}, 0};
    ASSERT(real_behind(f.pool, &fake, &real));
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    msg = empty_a();
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1010, &client, NULL));
    bool changed = false;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, msg, NULL, 1010, &client,
                                                                      FIRC_DNS_RESOLVER_UPSTREAM, false, &changed));
    ASSERT_FALSE(real_behind(f.pool, &fake, &real));
    ASSERTm("the dropped real reaches the commit", changed);
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    const firc_event_dns_t *d = &ev[0].u.dns;
    ASSERT_EQ_FMT((unsigned)want.decision, (unsigned)d->decision, "%u");
    ASSERT_EQ_FMT((unsigned)want.rcode, (unsigned)d->rcode, "%u");
    ASSERT_EQ_FMT((unsigned)fake_at(&want, 0).len, (unsigned)fake_at(d, 0).len, "%u");
    ASSERT_EQ_FMT((unsigned)n_reals(&want), (unsigned)n_reals(d), "%u");
    ASSERT_STR_EQ(want.group_id, d->group_id);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an A record riding in the AAAA follow-up recorded as the v4 real, outranking the v6 one. */
TEST an_a_record_in_the_aaaa_answer_is_not_a_v4_real(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_dns_msg_t *msg = empty_a();
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_dns_msg_t *aaaa = follow_up(k_ntc_v6, 600);
    aaaa->answers = realloc(aaaa->answers, 2 * sizeof(*aaaa->answers));
    aaaa->answers[1] = aaaa->answers[0];
    aaaa->answers[1].rtype = FIRC_DNS_TYPE_A;
    aaaa->answers[1].rdata = malloc(4);
    memcpy(aaaa->answers[1].rdata, (uint8_t[]){203, 0, 113, 7}, 4);
    aaaa->answers[1].rdata_len = 4;
    aaaa->n_answers = 2;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, NULL,
                                                                      FIRC_DNS_RESOLVER_UPSTREAM, false, NULL));
    firc_ip_t fake = ntc_fake4(&f), real = {{0}, 0};
    ASSERT(real_behind(f.pool, &fake, &real));
    ASSERT_EQ_FMT(16u, (unsigned)real.len, "%u");
    ASSERT_MEM_EQ(k_ntc_v6, real.b, 16);
    firc_dns_msg_free(aaaa);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an issued answer not journalled, or journalled without client, name, addresses or group. */
TEST an_issued_answer_is_journalled_with_both_addresses(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);

    firc_event_t all[8], ev[8];
    size_t n = dns_events(all, journal(all, 8), ev);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    const firc_event_dns_t *d = &ev[0].u.dns;
    ASSERT_MEM_EQ(client.b, d->client.b, 4);
    ASSERT_STR_EQ("shop.example.com", d->name);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_TYPE_A, (unsigned)d->qtype, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_ISSUED, (unsigned)d->decision, "%u");
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(f.cfg.groups[0]->id, gid);
    ASSERT_STR_EQ(gid, d->group_id);
    ASSERT_STR_EQ("g", d->group_name);
    ASSERT_EQ_FMT(4u, (unsigned)fake_at(d, 0).len, "%u");
    ASSERT_MEM_EQ(msg->answers[0].rdata, fake_at(d, 0).b, 4);
    ASSERT_EQ_FMT(1u, (unsigned)n_reals(d), "%u");
    static const uint8_t real[4] = {93, 184, 216, 34};
    ASSERT_MEM_EQ(real, real_at(d, 0).b, 4);
    ASSERTm("the event has a time", ev[0].at == 1000);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: the answer's source dropped on the issued or rcode path, or the wrapper passing another. */
TEST the_journal_says_where_the_answer_came_from(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};

    firc_dns_msg_t *msg = chain_answer();
    (void)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, &client, FIRC_DNS_RESOLVER_GROUP, false, NULL);
    firc_dns_msg_free(msg);
    static const char *q[] = {"ya", "ru"};
    msg = plain_answer(q, 2, 3 );
    (void)firc_dns_pipeline_handle_message_from(f.p, msg, 1001, &client, FIRC_DNS_RESOLVER_FALLBACK_TIMEOUT, false, NULL);
    firc_dns_msg_free(msg);
    msg = plain_answer(q, 2, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1002, &client, NULL);
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)3, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_GROUP, (unsigned)ev[0].u.dns.resolver, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_FALLBACK_TIMEOUT, (unsigned)ev[1].u.dns.resolver, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_UPSTREAM, (unsigned)ev[2].u.dns.resolver, "%u");
    rw_down(&f);
    PASS();
}

/* Catches: an unmatched name from a covered client not journalled. */
TEST an_unmatched_name_from_a_covered_client_is_journalled(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const char *q[] = {"ya", "ru"};
    firc_dns_msg_t *msg = plain_answer(q, 2, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_STR_EQ("ya.ru", ev[0].u.dns.name);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_NO_MATCH, (unsigned)ev[0].u.dns.decision, "%u");
    ASSERT_STR_EQ("", ev[0].u.dns.group_id);
    ASSERT_EQ_FMT(0u, (unsigned)fake_at(&ev[0].u.dns, 0).len, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: the journal's group name cut by bytes, leaving half a Cyrillic letter. */
TEST a_long_group_name_is_cut_on_a_character_in_the_event(void) {
    firc_event_reset_for_test();
    char name[200] = "";
    for (int i = 0; i < 30; i++) { strcat(name, "\xd0\x96"); }
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, name, FIRC_RULE_NAMESPACE, "example.com");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const char *q[] = {"nx", "example", "com"};
    firc_dns_msg_t *msg = plain_answer(q, 3, 3);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((size_t)46, strlen(ev[0].u.dns.group_name), "%zu");
    ASSERT(memcmp(name, ev[0].u.dns.group_name, 46) == 0);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an NXDOMAIN not journalled, or journalled without its rcode. */
TEST a_failed_answer_is_journalled_with_its_rcode(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const char *q[] = {"nx", "example", "com"};
    firc_dns_msg_t *msg = plain_answer(q, 3, 3);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_STR_EQ("nx.example.com", ev[0].u.dns.name);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_PASSED, (unsigned)ev[0].u.dns.decision, "%u");
    ASSERT_EQ_FMT(3u, (unsigned)ev[0].u.dns.rcode, "%u");
    ASSERT_STR_EQm("the name matched a group, and the event says which", "g",
                   ev[0].u.dns.group_name);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

static void block_group(firc_config_t *cfg, firc_block_answer_t answer) {
    add_group(cfg, 5, "ads", FIRC_RULE_NAMESPACE, "example.com");
    firc_group_t *g = cfg->groups[cfg->n_groups - 1];
    firc_strset(&g->iface, FIRC_IFACE_BLOCK);
    g->block = answer;
}

/* Catches: a blocked answer journalled without its rcode, group or local resolver, a NULL client dropped, or the recall fed only on rcode 0. */
TEST a_blocked_answer_is_journalled_with_its_rcode(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    block_group(&cfg, FIRC_BLOCK_NXDOMAIN);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const char *q[] = {"x", "example", "com"};
    firc_dns_msg_t *msg = plain_answer(q, 3, 0);
    int64_t before = (int64_t)time(NULL);
    firc_dns_pipeline_note_blocked(f.p, msg, &client, FIRC_BLOCK_NXDOMAIN);
    firc_dns_pipeline_note_blocked(f.p, msg, NULL, FIRC_BLOCK_REFUSED);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)2, dns_events(all, journal(all, 8), ev), "%zu");
    const firc_event_dns_t *d = &ev[0].u.dns;
    ASSERT_STR_EQ("x.example.com", d->name);
    ASSERT_MEM_EQ(client.b, d->client.b, 4);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_TYPE_A, (unsigned)d->qtype, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_BLOCKED, (unsigned)d->decision, "%u");
    ASSERT_EQ_FMT(3u, (unsigned)d->rcode, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_LOCAL, (unsigned)d->resolver, "%u");
    ASSERT_STR_EQ("ads", d->group_name);
    ASSERT_EQ_FMT(0u, (unsigned)fake_at(d, 0).len, "%u");
    ASSERT(ev[0].at >= before);
    const firc_event_dns_t *n = &ev[1].u.dns;
    ASSERT_EQ_FMT(0u, (unsigned)n->client.len, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_BLOCKED, (unsigned)n->decision, "%u");
    ASSERT_EQ_FMT(5u, (unsigned)n->rcode, "%u");
    ASSERT_STR_EQ("ads", n->group_name);

    firc_recall_answer_t last;
    ASSERT(firc_recall_last_answer(firc_dns_pipeline_recall(f.p), &client, "x.example.com", FIRC_RECALL_V4,
                                   (int64_t)time(NULL), &last));
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_BLOCKED, (unsigned)last.decision, "%u");
    ASSERT_EQ_FMT(0u, (unsigned)last.fake.len, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: an upstream answer for a block owner rewritten to a fake, passed real, or an NXDOMAIN let through. */
TEST an_upstream_answer_for_a_block_owner_is_blocked_not_issued(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    block_group(&cfg, FIRC_BLOCK_NULL);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = chain_answer();
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN,
              (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, &client, FIRC_DNS_RESOLVER_UPSTREAM, false,
                                                         &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ(0x1234, msg->id);
    ASSERT_EQ(FIRC_DNS_FLAG_QR | FIRC_DNS_FLAG_RD | FIRC_DNS_FLAG_RA, msg->flags);
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_EQ(FIRC_DNS_TYPE_A, msg->answers[0].rtype);
    ASSERT_EQ_FMT(300u, msg->answers[0].ttl, "%u");
    ASSERT_MEM_EQ("\0\0\0\0", msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);

    static const char *q[] = {"nx", "example", "com"};
    msg = plain_answer(q, 3, 3);
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL));
    ASSERT_EQ(0u, msg->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_MEM_EQ("\0\0\0\0", msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)2, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_BLOCKED, (unsigned)ev[0].u.dns.decision, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_LOCAL, (unsigned)ev[0].u.dns.resolver, "%u");
    ASSERT_EQ_FMT(0u, (unsigned)ev[0].u.dns.rcode, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_BLOCKED, (unsigned)ev[1].u.dns.decision, "%u");
    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT_EQ_FMTm("the pool was never asked", (size_t)0, seen.n, "%zu");
    rw_down(&f);
    PASS();
}

/* Catches: a NOTIFY answer for a block owner rewritten to the block answer instead of taking its old path. */
TEST a_notify_for_a_block_owner_is_not_blocked(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    block_group(&cfg, FIRC_BLOCK_NXDOMAIN);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const char *q[] = {"x", "example", "com"};
    firc_dns_msg_t *msg = plain_answer(q, 3, 0);
    msg->flags = (uint16_t)(msg->flags | (4u << 11));
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    ASSERT_EQ(0u, msg->flags & 0x000fu);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT(ev[0].u.dns.decision != FIRC_DNS_BLOCKED);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_non_blockable_answer_for_a_block_owner_issues_no_fake(void) {
    for (int ch = 0; ch < 2; ch++) {
        firc_event_reset_for_test();
        firc_config_t cfg = make_cfg();
        block_group(&cfg, FIRC_BLOCK_NULL);
        rw_fixture_t f;
        rw_up_cfg(&f, cfg, 64);
        firc_ip_t client = {{192, 168, 1, 42}, 4};
        firc_dns_msg_t *msg = chain_answer();
        if (ch) {
            msg->questions[0].qclass = 3;
        } else {
            msg->flags = (uint16_t)(msg->flags | (4u << 11));
        }
        ASSERT_FALSE(firc_dns_blockable(msg));
        bool changed = false;
        int rc = (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, &client, FIRC_DNS_RESOLVER_UPSTREAM, false,
                                                            &changed);
        seen_t seen;
        seen_from(f.pool, &seen);
        ASSERT_EQ_FMTm(ch ? "class CH" : "NOTIFY", (size_t)0, seen.n, "%zu");
        ASSERT_EQ((int)FIRC_DNS_PASS, rc);
        firc_dns_msg_free(msg);
        rw_down(&f);
    }
    PASS();
}

/* Catches: a log line written per answer beside the answer's own event. */
TEST an_answer_is_journalled_as_its_event_only(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const char *nx[] = {"nx", "example", "com"};
    static const char *ya[] = {"ya", "ru"};
    firc_dns_msg_t *msg = plain_answer(nx, 3, 3);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_dns_msg_free(msg);
    msg = plain_answer(ya, 2, 2);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1001, NULL, NULL);
    firc_dns_msg_free(msg);
    firc_event_t all[8], ev[8];
    size_t n = journal(all, 8);
    ASSERT_EQ_FMT((size_t)1, dns_events(all, n, ev), "%zu");
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    rw_down(&f);
    PASS();
}

/* Catches: a failed answer tagged with the owning group although its selector excludes the client. */
TEST a_failed_answer_names_a_group_only_for_a_client_it_covers(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "kids", FIRC_RULE_NAMESPACE, "example.com");
    add_group(&cfg, 2, "all", FIRC_RULE_NAMESPACE, "other.net");
    cfg.groups[0]->devices.allow = calloc(1, sizeof(char *));
    cfg.groups[0]->devices.allow[0] = strdup("192.168.1.0/24");
    cfg.groups[0]->devices.n_allow = 1;
    cfg.groups[1]->devices.allow = calloc(1, sizeof(char *));
    cfg.groups[1]->devices.allow[0] = strdup("10.0.0.0/8");
    cfg.groups[1]->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);

    firc_ip_t other = {{10, 0, 0, 7}, 4}, kid = {{192, 168, 1, 42}, 4};
    static const char *q[] = {"nx", "example", "com"};
    firc_dns_msg_t *msg = plain_answer(q, 3, 3);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &other, NULL);
    firc_dns_msg_free(msg);
    msg = plain_answer(q, 3, 3);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &kid, NULL);
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)2, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_MEM_EQ(other.b, ev[0].u.dns.client.b, 4);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_PASSED, (unsigned)ev[0].u.dns.decision, "%u");
    ASSERT_STR_EQm("kids does not cover 10.0.0.7", "", ev[0].u.dns.group_id);
    ASSERT_STR_EQ("", ev[0].u.dns.group_name);
    ASSERT_MEM_EQ(kid.b, ev[1].u.dns.client.b, 4);
    ASSERT_STR_EQm("kids covers 192.168.1.42", "kids", ev[1].u.dns.group_name);
    rw_down(&f);
    PASS();
}

/* Catches: a failed answer naming the first matching group, or none, for a client only a later group admits. */
TEST a_failed_answer_names_the_first_group_that_admits_the_client(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "headset", FIRC_RULE_NAMESPACE, "example.com");
    add_group(&cfg, 2, "everyone", FIRC_RULE_NAMESPACE, "example.com");
    cfg.groups[0]->devices.allow = calloc(1, sizeof(char *));
    cfg.groups[0]->devices.allow[0] = strdup("192.168.1.5");
    cfg.groups[0]->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);

    firc_ip_t headset = {{192, 168, 1, 5}, 4}, phone = {{192, 168, 1, 9}, 4};
    static const char *q[] = {"nx", "example", "com"};
    firc_dns_msg_t *msg = plain_answer(q, 3, 3);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &headset, NULL);
    firc_dns_msg_free(msg);
    msg = plain_answer(q, 3, 3);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &phone, NULL);
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)2, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_MEM_EQ(headset.b, ev[0].u.dns.client.b, 4);
    ASSERT_STR_EQ("headset", ev[0].u.dns.group_name);
    ASSERT_MEM_EQ(phone.b, ev[1].u.dns.client.b, 4);
    ASSERT_STR_EQm("the phone is admitted by the second group only", "everyone", ev[1].u.dns.group_name);
    rw_down(&f);
    PASS();
}

/* Catches: an uncovered client journalled, NOT_COVERED never produced, or coverage from the owner only. */
TEST coverage_decides_who_is_journalled(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "kids", FIRC_RULE_NAMESPACE, "example.com");
    add_group(&cfg, 2, "all", FIRC_RULE_NAMESPACE, "other.net");
    cfg.groups[0]->devices.allow = calloc(1, sizeof(char *));
    cfg.groups[0]->devices.allow[0] = strdup("192.168.1.0/24");
    cfg.groups[0]->devices.n_allow = 1;
    cfg.groups[1]->devices.allow = calloc(1, sizeof(char *));
    cfg.groups[1]->devices.allow[0] = strdup("10.0.0.0/8");
    cfg.groups[1]->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);

    firc_ip_t other = {{10, 0, 0, 7}, 4}, stranger = {{172, 16, 0, 1}, 4};
    firc_dns_msg_t *msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &other, NULL);
    firc_dns_msg_free(msg);
    msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL);
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMTm("only the covered client", (size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_MEM_EQ(other.b, ev[0].u.dns.client.b, 4);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_NOT_COVERED, (unsigned)ev[0].u.dns.decision, "%u");
    ASSERT_STR_EQ("kids", ev[0].u.dns.group_name);
    rw_down(&f);
    PASS();
}

/* Catches: a refused issue journalled as ISSUED, or without the blackhole address. */
TEST a_refused_issue_is_journalled_as_refused(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 1);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_dns_msg_free(msg);
    uint8_t buf[512];
    static const char *q[] = {"second", "example", "com"};
    static const char *t[] = {"cdn", "example", "net"};
    size_t len = build_response(buf, q, 3, t, 3);
    ASSERT_EQ(FIRC_OK, firc_dns_msg_parse(buf, len, &msg));
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)2, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_POOL_REFUSED, (unsigned)ev[1].u.dns.decision, "%u");
    ASSERT_EQ_FMT(4u, (unsigned)fake_at(&ev[1].u.dns, 0).len, "%u");
    ASSERT_MEM_EQ(msg->answers[0].rdata, fake_at(&ev[1].u.dns, 0).b, 4);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* Catches: a crash or an event when there is no snapshot, or an unknown client journalled. */
TEST no_snapshot_and_no_client_journal_nothing(void) {
    firc_event_reset_for_test();
    firc_dns_pipeline_t *p = firc_dns_pipeline_create();
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(p, msg, 1000, &client, NULL));
    firc_dns_msg_free(msg);
    firc_dns_pipeline_destroy(p);

    rw_fixture_t f;
    rw_up(&f, 64);
    msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL);
    firc_dns_msg_free(msg);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)0, dns_events(all, journal(all, 8), ev), "%zu");
    rw_down(&f);
    PASS();
}

/* Catches: who covers everyone not recomputed with a new snapshot. */
TEST coverage_follows_the_snapshot(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t stranger = {{172, 16, 0, 1}, 4};
    static const char *q[] = {"ya", "ru"};
    firc_dns_msg_t *msg = plain_answer(q, 2, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL);
    firc_dns_msg_free(msg);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMTm("covered while a group admits everyone", (size_t)1,
                   dns_events(all, journal(all, 8), ev), "%zu");

    firc_config_t narrow = make_cfg();
    add_group(&narrow, 1, "g", FIRC_RULE_NAMESPACE, "example.com");
    narrow.groups[0]->devices.allow = calloc(1, sizeof(char *));
    narrow.groups[0]->devices.allow[0] = strdup("192.168.1.0/24");
    narrow.groups[0]->devices.n_allow = 1;
    firc_dns_pipeline_set_snapshot(f.p, firc_ruleset_snapshot_build(&narrow));
    firc_event_reset_for_test();
    msg = plain_answer(q, 2, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL);
    firc_dns_msg_free(msg);
    ASSERT_EQ_FMTm("not covered once the group is narrowed", (size_t)0,
                   dns_events(all, journal(all, 8), ev), "%zu");

    firc_dns_pipeline_set_snapshot(f.p, firc_ruleset_snapshot_build(&f.cfg));
    msg = plain_answer(q, 2, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL);
    firc_dns_msg_free(msg);
    ASSERT_EQ_FMTm("and covered again when it is widened", (size_t)1,
                   dns_events(all, journal(all, 8), ev), "%zu");
    firc_config_clear(&narrow);
    rw_down(&f);
    PASS();
}

/* Adds a fetched list group routing example.com through nwg0 for 192.168.1.0/24 only. */
static void add_scoped_list_group(firc_config_t *cfg) {
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{9, 0, 0, 0}};
    firc_strset(&g->name, "kids-list");
    firc_strset(&g->iface, "nwg0");
    g->enable = true;
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "https://example.invalid/l.txt");
    g->lists[0]->has_body_hash = true;
    firc_sub_rules_push(&g->lists[0]->rules, "example.com", FIRC_RULE_NAMESPACE, true, (firc_id_t){{9, 1, 0, 0}});
    g->devices.allow = calloc(1, sizeof(char *));
    g->devices.allow[0] = strdup("192.168.1.0/24");
    g->devices.n_allow = 1;
    firc_config_add_group(cfg, g);
}

TEST a_list_group_applies_only_to_the_devices_it_names(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 2, "all", FIRC_RULE_NAMESPACE, "other.net");
    add_scoped_list_group(&cfg);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);

    firc_ip_t kid = {{192, 168, 1, 42}, 4}, other = {{10, 0, 0, 7}, 4};
    firc_dns_msg_t *msg = chain_answer();
    uint64_t gen = firc_fakeip_gen(f.pool);
    bool changed = true;
    ASSERT_EQ_FMTm("a device outside the selector gets the real answer", (int)FIRC_DNS_PASS,
                   (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &other, &changed), "%d");
    ASSERT_FALSE(changed);
    ASSERT_EQ_FMTm("and nothing was issued for it", (unsigned long long)gen,
                   (unsigned long long)firc_fakeip_gen(f.pool), "%llu");
    ASSERT_EQ_FMTm("the upstream's chain, untouched", (size_t)2, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);

    msg = chain_answer();
    ASSERT_EQ_FMTm("a device inside it is issued a fake address", (int)FIRC_DNS_HOLD,
                   (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &kid, NULL), "%d");
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)2, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_MEM_EQ(other.b, ev[0].u.dns.client.b, 4);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_NOT_COVERED, (unsigned)ev[0].u.dns.decision, "%u");
    ASSERT_STR_EQ("kids-list", ev[0].u.dns.group_name);
    ASSERT_MEM_EQ(kid.b, ev[1].u.dns.client.b, 4);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_ISSUED, (unsigned)ev[1].u.dns.decision, "%u");
    ASSERT_STR_EQ("kids-list", ev[1].u.dns.group_name);
    rw_down(&f);
    PASS();
}

/* Catches: a scoped list group's snapshot entry without its selector, journalling every client. */
TEST a_scoped_list_group_does_not_cover_a_stranger(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_scoped_list_group(&cfg);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);

    firc_ip_t kid = {{192, 168, 1, 42}, 4}, stranger = {{172, 16, 0, 1}, 4};
    static const char *q[] = {"ya", "ru"};
    firc_dns_msg_t *msg = plain_answer(q, 2, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL);
    firc_dns_msg_free(msg);
    msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL));
    firc_dns_msg_free(msg);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMTm("the stranger is nobody's", (size_t)0, dns_events(all, journal(all, 8), ev), "%zu");

    msg = plain_answer(q, 2, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &kid, NULL);
    firc_dns_msg_free(msg);
    ASSERT_EQ_FMTm("the device it names is journalled", (size_t)1,
                   dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_MEM_EQ(kid.b, ev[0].u.dns.client.b, 4);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_NO_MATCH, (unsigned)ev[0].u.dns.decision, "%u");
    rw_down(&f);
    PASS();
}

/* Catches: a 253-character name cut or overrunning the journal slot. */
TEST a_longest_name_is_journalled_whole(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    static char l63[64], l57[58];
    memset(l63, 'a', 63);
    memset(l57, 'b', 57);
    const char *q[] = {l63, l63, l63, l57, "com"};
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = plain_answer(q, 5, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((size_t)253, strlen(ev[0].u.dns.name), "%zu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

/* shop.example.com answered with six A records, 93.184.216.1 to .6. */
static firc_dns_msg_t *six_answer(void) {
    uint8_t buf[1024];
    static const char *q[] = {"shop", "example", "com"};
    size_t p = 0;
    buf[p++] = 0x12; buf[p++] = 0x34;
    buf[p++] = 0x81; buf[p++] = 0x80;
    buf[p++] = 0x00; buf[p++] = 0x01;
    buf[p++] = 0x00; buf[p++] = 6;
    buf[p++] = 0x00; buf[p++] = 0x00;
    buf[p++] = 0x00; buf[p++] = 0x00;
    p = put_name(buf, p, q, 3);
    buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_A;
    buf[p++] = 0x00; buf[p++] = 0x01;
    for (uint8_t i = 1; i <= 6; i++) {
        p = put_name(buf, p, q, 3);
        buf[p++] = 0x00; buf[p++] = FIRC_DNS_TYPE_A;
        buf[p++] = 0x00; buf[p++] = 0x01;
        buf[p++] = 0; buf[p++] = 0; buf[p++] = 0; buf[p++] = 60;
        buf[p++] = 0; buf[p++] = 4;
        buf[p++] = 93; buf[p++] = 184; buf[p++] = 216; buf[p++] = i;
    }
    firc_dns_msg_t *msg = NULL;
    if (firc_dns_msg_parse(buf, p, &msg) != FIRC_OK) { abort(); }
    return msg;
}

TEST an_issued_answer_feeds_every_real_address(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = six_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT(6u, (unsigned)n_reals(&ev[0].u.dns), "%u");

    firc_recall_t *r = firc_dns_pipeline_recall(f.p);
    ASSERT(r != NULL);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(f.cfg.groups[0]->id, gid);
    for (uint8_t i = 1; i <= 6; i++) {
        firc_ip_t real = {{93, 184, 216, i}, 4};
        char name[256], group[FIRC_ID_STR_LEN];
        ASSERTm("every real address is recalled",
                firc_recall_by_real(r, &real, name, sizeof(name), group));
        ASSERT_STR_EQ("shop.example.com", name);
        ASSERT_STR_EQ(gid, group);
    }
    ASSERT_EQ_FMT((size_t)6, firc_recall_real_count(r), "%zu");
    rw_down(&f);
    PASS();
}

/* Catches: an answer not recalled, recalled for an uncovered client, or without decision or fake. */
TEST a_covered_answer_is_recalled_and_an_uncovered_one_is_not(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "kids", FIRC_RULE_NAMESPACE, "example.com");
    cfg.groups[0]->devices.allow = calloc(1, sizeof(char *));
    cfg.groups[0]->devices.allow[0] = strdup("192.168.1.0/24");
    cfg.groups[0]->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);

    firc_ip_t kid = {{192, 168, 1, 42}, 4}, stranger = {{172, 16, 0, 1}, 4};
    firc_dns_msg_t *msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &kid, NULL);
    uint8_t told[4];
    memcpy(told, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);
    msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL);
    firc_dns_msg_free(msg);

    firc_recall_t *r = firc_dns_pipeline_recall(f.p);
    firc_recall_answer_t out;
    ASSERT(firc_recall_last_answer(r, &kid, "shop.example.com", FIRC_RECALL_V4, 1010, &out));
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_ISSUED, (unsigned)out.decision, "%u");
    ASSERT_EQ_FMT((long long)1000, (long long)out.at, "%lld");
    ASSERT_EQ_FMT(4u, (unsigned)out.fake.len, "%u");
    ASSERT_MEM_EQ(told, out.fake.b, 4);
    ASSERTm("the stranger is nobody the journal is for",
            !firc_recall_last_answer(r, &stranger, "shop.example.com", FIRC_RECALL_V4, 1010, &out));
    rw_down(&f);
    PASS();
}

TEST an_answer_left_as_it_came_is_seen_apart_from_the_recall(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "kids", FIRC_RULE_NAMESPACE, "example.com");
    cfg.groups[0]->devices.allow = calloc(1, sizeof(char *));
    cfg.groups[0]->devices.allow[0] = strdup("192.168.1.0/24");
    cfg.groups[0]->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t kid = {{192, 168, 1, 42}, 4}, stranger = {{172, 16, 0, 1}, 4}, real = {{93, 184, 216, 6}, 4};
    char name[256];
    firc_dns_msg_t *msg = six_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &kid, NULL);
    firc_dns_msg_free(msg);
    ASSERTm("a name given a fake is the recall's", !firc_recall_by_real(firc_dns_pipeline_seen(f.p), &real, name, sizeof name, NULL));

    msg = six_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &stranger, NULL);
    firc_dns_msg_free(msg);
    ASSERT_EQ_FMT((size_t)6, firc_recall_real_count(firc_dns_pipeline_seen(f.p)), "%zu");
    ASSERT(firc_recall_by_real(firc_dns_pipeline_seen(f.p), &real, name, sizeof name, NULL));
    ASSERT_STR_EQ("shop.example.com", name);
    rw_down(&f);
    PASS();
}

TEST an_unmatched_name_is_seen_and_never_recalled(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "other", FIRC_RULE_NAMESPACE, "example.org");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4}, real = {{93, 184, 216, 1}, 4};
    char name[256];
    firc_dns_msg_t *msg = six_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_dns_msg_free(msg);
    ASSERT(firc_recall_by_real(firc_dns_pipeline_seen(f.p), &real, name, sizeof name, NULL));
    ASSERT_STR_EQ("shop.example.com", name);
    ASSERT_EQ_FMTm("the capture must not take it for a bypass", (size_t)0,
                   firc_recall_real_count(firc_dns_pipeline_recall(f.p)), "%zu");
    rw_down(&f);
    PASS();
}

/* Catches: a failed answer overwriting the recall of what firc last told the client. */
TEST a_servfail_after_an_issued_answer_does_not_overwrite_the_recall(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    uint8_t told[4];
    memcpy(told, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);

    static const char *q[] = {"shop", "example", "com"};
    msg = plain_answer(q, 3, 2);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1010, &client, NULL);
    firc_dns_msg_free(msg);

    firc_recall_t *r = firc_dns_pipeline_recall(f.p);
    firc_recall_answer_t out;
    ASSERT(firc_recall_last_answer(r, &client, "shop.example.com", FIRC_RECALL_V4, 1010, &out));
    ASSERT_EQ_FMTm("still the issued answer, not the servfail",
                   (unsigned)FIRC_DNS_ISSUED, (unsigned)out.decision, "%u");
    ASSERT_EQ_FMT((long long)1000, (long long)out.at, "%lld");
    ASSERT_EQ_FMT(4u, (unsigned)out.fake.len, "%u");
    ASSERT_MEM_EQ(told, out.fake.b, 4);
    rw_down(&f);
    PASS();
}

/* Catches: recall keyed without the family, or an HTTPS answer overwriting an address answer. */
TEST each_address_answer_is_recalled_under_its_family_and_nothing_else_is(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = chain_answer();
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    uint8_t told[4];
    memcpy(told, msg->answers[0].rdata, 4);
    firc_dns_msg_free(msg);

    msg = chain_answer();
    free(msg->answers[1].rdata);
    msg->n_answers = 1;
    msg->questions[0].qtype = FIRC_DNS_TYPE_AAAA;
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1001, &client, NULL);
    ASSERT_EQ_FMTm("NODATA", (size_t)0, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);

    msg = chain_answer();
    msg->questions[0].qtype = 65;
    msg->answers[1].rtype = 65;
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1002, &client, NULL);
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMTm("all three journalled", (size_t)3, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_PASSED, (unsigned)ev[2].u.dns.decision, "%u");

    firc_recall_t *r = firc_dns_pipeline_recall(f.p);
    firc_recall_answer_t out;
    memset(&out, 0xff, sizeof(out));
    ASSERT(firc_recall_last_answer(r, &client, "shop.example.com", FIRC_RECALL_V4, 1010, &out));
    ASSERT_EQ_FMTm("the A answer, not the HTTPS one", (unsigned)FIRC_DNS_ISSUED,
                   (unsigned)out.decision, "%u");
    ASSERT_EQ_FMT((long long)1000, (long long)out.at, "%lld");
    ASSERT_EQ_FMT(4u, (unsigned)out.fake.len, "%u");
    ASSERT_MEM_EQ(told, out.fake.b, 4);
    memset(&out, 0xff, sizeof(out));
    ASSERT(firc_recall_last_answer(r, &client, "shop.example.com", FIRC_RECALL_V6, 1010, &out));
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_ISSUED, (unsigned)out.decision, "%u");
    ASSERT_EQ_FMTm("the AAAA answer", (long long)1001, (long long)out.at, "%lld");
    ASSERT_EQ_FMTm("no v6 address in it", 0u, (unsigned)out.fake.len, "%u");
    rw_down(&f);
    PASS();
}

/* Catches: every answer fed to the recall, pushing out pairs the judge can read. */
TEST an_unowned_name_and_a_non_address_question_are_not_recalled(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const char *q[] = {"ya", "ru"};
    firc_dns_msg_t *msg = plain_answer(q, 2, 0);
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_dns_msg_free(msg);
    msg = chain_answer();
    msg->questions[0].qtype = 16;
    (void)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL);
    firc_dns_msg_free(msg);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMTm("both journalled", (size_t)2, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_NO_MATCH, (unsigned)ev[0].u.dns.decision, "%u");

    firc_recall_t *r = firc_dns_pipeline_recall(f.p);
    firc_recall_answer_t out;
    static const unsigned fam[2] = {FIRC_RECALL_V4, FIRC_RECALL_V6};
    for (int i = 0; i < 2; i++) {
        ASSERTm("no NO_MATCH pair", !firc_recall_last_answer(r, &client, "ya.ru", fam[i], 1001, &out));
        ASSERTm("no TXT pair",
                !firc_recall_last_answer(r, &client, "shop.example.com", fam[i], 1001, &out));
    }
    rw_down(&f);
    PASS();
}

/* Catches: a coverage predicate that is not the pipeline's own. */
TEST the_pipeline_says_who_is_covered(void) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "kids", FIRC_RULE_NAMESPACE, "example.com");
    cfg.groups[0]->devices.allow = calloc(1, sizeof(char *));
    cfg.groups[0]->devices.allow[0] = strdup("192.168.1.0/24");
    cfg.groups[0]->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t kid = {{192, 168, 1, 42}, 4}, stranger = {{172, 16, 0, 1}, 4};
    ASSERT(firc_dns_pipeline_covers(f.p, &kid));
    ASSERT(!firc_dns_pipeline_covers(f.p, &stranger));
    ASSERTm("nobody is no one", !firc_dns_pipeline_covers(f.p, NULL));
    rw_down(&f);
    PASS();
}

static firc_dns_msg_t *addrs_answer(const char *host, uint16_t qtype, const uint8_t *flat, size_t each, size_t count) {
    uint8_t buf[512];
    const char *q[] = {host, "example", "com"};
    size_t len = build_response(buf, q, 3, NULL, 0);
    firc_dns_msg_t *msg = NULL;
    if (firc_dns_msg_parse(buf, len, &msg) != FIRC_OK) { abort(); }
    msg->questions[0].qtype = qtype;
    for (size_t i = count; i < msg->n_answers; i++) { free(msg->answers[i].rdata); }
    msg->answers = realloc(msg->answers, count * sizeof(msg->answers[0]));
    for (size_t i = 0; i < count; i++) {
        if (i > 0) {
            msg->answers[i] = msg->answers[0];
            msg->answers[i].rdata = NULL;
        }
        msg->answers[i].rtype = qtype;
        set_rdata(&msg->answers[i], flat + i * each, (uint16_t)each);
    }
    msg->n_answers = count;
    return msg;
}

typedef struct {
    firc_ip_t fake;
    int kind;
} kind_probe_t;

static void probe_kind(void *ud, const char *group_id, unsigned family, const firc_ip_t *fake,
                       const firc_ip_t *real, unsigned kind) {
    kind_probe_t *k = ud;
    (void)group_id; (void)family; (void)real;
    if (fake->len == k->fake.len && memcmp(fake->b, k->fake.b, fake->len) == 0) { k->kind = (int)kind; }
}

static int kind_of(firc_fakeip_t *pool, const firc_ip_t *fake) {
    kind_probe_t k = {*fake, -1};
    firc_fakeip_snapshot_t *s = firc_fakeip_snapshot_take(pool);
    firc_fakeip_snapshot_walk_kind(s, probe_kind, &k);
    firc_fakeip_snapshot_free(s);
    return k.kind;
}

static firc_ip_t fake_of(rw_fixture_t *f, const char *name, bool v6) {
    firc_ip_t v4 = {{0}, 0}, a6 = {{0}, 0};
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(f->cfg.groups[0]->id, gid);
    if (firc_fakeip_get(f->pool, name, gid, 1000, &v4, &a6) != FIRC_OK) { abort(); }
    return v6 ? a6 : v4;
}

static void rw_up_cf(rw_fixture_t *f, bool cloudflare) {
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 1, "g", FIRC_RULE_NAMESPACE, "example.com");
    cfg.groups[0]->cloudflare = cloudflare;
    rw_up_cfg(f, cfg, 64);
}

static const char *gid_of(rw_fixture_t *f) {
    static char gid[FIRC_ID_STR_LEN];
    firc_id_format(f->cfg.groups[0]->id, gid);
    return gid;
}

static void commit_all(firc_fakeip_t *pool) {
    firc_fakeip_snapshot_t *s = firc_fakeip_snapshot_take(pool);
    firc_fakeip_mark_committed(pool, firc_fakeip_snapshot_gen(s));
    firc_fakeip_snapshot_free(s);
}

static const uint8_t k_cf_two[8] = {104, 16, 0, 1, 172, 64, 0, 1};
static const uint8_t k_cf_and_other[8] = {104, 16, 0, 1, 93, 184, 216, 34};
static const uint8_t k_cf_one[4] = {104, 16, 0, 1};
static const uint8_t k_cf_v6[16] = {0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_other_v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

TEST a_cloudflare_answer_in_a_cloudflare_group_is_issued_from_the_cf_chunk(void) {
    rw_fixture_t f;
    rw_up_cf(&f, true);
    firc_dns_msg_t *msg = addrs_answer("shop", FIRC_DNS_TYPE_A, k_cf_two, 4, 2);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_ip_t fake = fake_of(&f, "shop.example.com", false);
    ASSERT_EQ_FMT(1, kind_of(f.pool, &fake), "%d");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST one_address_outside_cloudflare_makes_the_name_plain(void) {
    rw_fixture_t f;
    rw_up_cf(&f, true);
    firc_dns_msg_t *msg = addrs_answer("shop", FIRC_DNS_TYPE_A, k_cf_and_other, 4, 2);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_ip_t fake = fake_of(&f, "shop.example.com", false);
    ASSERT_EQ_FMT(0, kind_of(f.pool, &fake), "%d");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST the_switch_off_keeps_cloudflare_names_plain(void) {
    rw_fixture_t f;
    rw_up_cf(&f, false);
    firc_dns_msg_t *msg = addrs_answer("shop", FIRC_DNS_TYPE_A, k_cf_two, 4, 2);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, NULL, NULL));
    firc_ip_t fake = fake_of(&f, "shop.example.com", false);
    ASSERT_EQ_FMT(0, kind_of(f.pool, &fake), "%d");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_cross_answer_is_plain(void) {
    rw_fixture_t f;
    rw_up_cf(&f, true);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = addrs_answer("shop", FIRC_DNS_TYPE_A, k_cf_one, 4, 1);
    free(msg->answers[0].rdata);
    msg->answers[0].rdata = NULL;
    msg->n_answers = 0;
    ASSERT_EQ((int)FIRC_DNS_ASK_AAAA, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL));
    firc_dns_msg_t *aaaa = addrs_answer("shop", FIRC_DNS_TYPE_AAAA, k_cf_v6, 16, 1);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, &client,
                                                                      FIRC_DNS_RESOLVER_GROUP, false, NULL));
    firc_ip_t fake = fake_of(&f, "shop.example.com", false);
    ASSERT_EQ_FMT(0, kind_of(f.pool, &fake), "%d");
    firc_dns_msg_free(aaaa);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST two_cloudflare_names_get_two_fakes(void) {
    rw_fixture_t f;
    rw_up_cf(&f, true);
    firc_dns_msg_t *a = addrs_answer("shop", FIRC_DNS_TYPE_A, k_cf_one, 4, 1);
    firc_dns_msg_t *b = addrs_answer("shop2", FIRC_DNS_TYPE_A, k_cf_one, 4, 1);
    firc_dns_pipeline_handle_message(f.p, a, 1000, NULL, NULL);
    firc_dns_pipeline_handle_message(f.p, b, 1001, NULL, NULL);
    firc_ip_t f1 = fake_of(&f, "shop.example.com", false);
    firc_ip_t f2 = fake_of(&f, "shop2.example.com", false);
    ASSERT_FALSE(memcmp(f1.b, f2.b, 4) == 0);
    ASSERT_EQ_FMT(1, kind_of(f.pool, &f1), "%d");
    ASSERT_EQ_FMT(1, kind_of(f.pool, &f2), "%d");
    firc_dns_msg_free(a);
    firc_dns_msg_free(b);
    rw_down(&f);
    PASS();
}

TEST an_aaaa_outside_cloudflare_leaves_that_family_uncovered(void) {
    rw_fixture_t f;
    rw_up_cf(&f, true);
    firc_dns_msg_t *a = addrs_answer("shop", FIRC_DNS_TYPE_A, k_cf_one, 4, 1);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, a, 1000, NULL, NULL));
    firc_ip_t fake4 = fake_of(&f, "shop.example.com", false);
    ASSERT_EQ_FMT(1, kind_of(f.pool, &fake4), "%d");
    static const uint8_t t4[4] = {104, 16, 0, 9};
    firc_ip_t target4 = {{0}, 4};
    memcpy(target4.b, t4, 4);
    firc_ip_t target6 = {{0}, 16};
    memcpy(target6.b, k_cf_v6, 16);
    firc_fakeip_set_cf_target(f.pool, gid_of(&f), FIRC_FAM_V4, &target4);
    firc_fakeip_set_cf_target(f.pool, gid_of(&f), FIRC_FAM_V6, &target6);
    commit_all(f.pool);
    firc_dns_msg_t *b = addrs_answer("shop", FIRC_DNS_TYPE_AAAA, k_other_v6, 16, 1);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, b, 1001, NULL, NULL));
    firc_ip_t fake6 = fake_of(&f, "shop.example.com", true);
    ASSERT(firc_fakeip_needs_commit(f.pool, &fake6));
    ASSERT_FALSE(firc_fakeip_needs_commit(f.pool, &fake4));
    firc_dns_msg_free(a);
    firc_dns_msg_free(b);
    rw_down(&f);
    PASS();
}

TEST a_covered_cloudflare_answer_is_not_held(void) {
    rw_fixture_t f;
    rw_up_cf(&f, true);
    firc_dns_msg_t *a = addrs_answer("shop", FIRC_DNS_TYPE_A, k_cf_one, 4, 1);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, a, 1000, NULL, NULL));
    firc_ip_t target4 = {{104, 16, 0, 9}, 4};
    firc_fakeip_set_cf_target(f.pool, gid_of(&f), FIRC_FAM_V4, &target4);
    commit_all(f.pool);
    firc_dns_msg_t *b = addrs_answer("shop2", FIRC_DNS_TYPE_A, k_cf_one, 4, 1);
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message(f.p, b, 1001, NULL, NULL));
    firc_dns_msg_free(a);
    firc_dns_msg_free(b);
    rw_down(&f);
    PASS();
}

GREATEST_MAIN_DEFS();

static void dns_group(firc_config_t *cfg, uint8_t id, const char *name) {
    add_group(cfg, id, name, FIRC_RULE_NAMESPACE, "example.com");
    firc_group_t *g = cfg->groups[cfg->n_groups - 1];
    firc_strset(&g->iface, FIRC_IFACE_DNS);
    firc_strset(&g->resolve.server, "1.1.1.1");
}

static firc_dns_msg_t *plain_answer_ttl(const char *const *labels, size_t n, uint32_t ttl) {
    firc_dns_msg_t *msg = plain_answer(labels, n, 0);
    msg->answers[0].ttl = ttl;
    return msg;
}

TEST a_dns_owners_answer_passes_untouched(void) {
    firc_config_t cfg = make_cfg();
    dns_group(&cfg, 5, "dns");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = chain_answer();
    uint8_t *before = NULL, *after = NULL;
    size_t nb = 0, na = 0;
    ASSERT_EQ(FIRC_OK, firc_dns_msg_pack(msg, &before, &nb));
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, &client,
                                                                              FIRC_DNS_RESOLVER_GROUP, false, &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ(FIRC_OK, firc_dns_msg_pack(msg, &after, &na));
    ASSERT_EQ_FMT(nb, na, "%zu");
    ASSERT_MEM_EQ(before, after, nb);
    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT_EQ_FMTm("no mapping exists", (size_t)0, seen.n, "%zu");
    free(before);
    free(after);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_dns_owners_answer_is_journalled_dns_only(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    dns_group(&cfg, 5, "dns");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = plain_answer(k_ntc, 3, 0);
    (void)firc_dns_pipeline_handle_message_from(f.p, msg, (int64_t)time(NULL), &client,
                                                FIRC_DNS_RESOLVER_FALLBACK_TIMEOUT, false, NULL);
    firc_dns_msg_free(msg);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    const firc_event_dns_t *d = &ev[0].u.dns;
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_DNS_ONLY, (unsigned)d->decision, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_FALLBACK_TIMEOUT, (unsigned)d->resolver, "%u");
    ASSERT_STR_EQ("dns", d->group_name);
    ASSERT_EQ_FMT(0u, (unsigned)fake_at(d, 0).len, "%u");
    firc_recall_answer_t last;
    ASSERT(firc_recall_last_answer(firc_dns_pipeline_recall(f.p), &client, "ntc.example.com", FIRC_RECALL_V4,
                                   (int64_t)time(NULL), &last));
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_DNS_ONLY, (unsigned)last.decision, "%u");
    rw_down(&f);
    PASS();
}

TEST a_dns_owners_ttl_is_not_clamped(void) {
    firc_config_t cfg = make_cfg();
    dns_group(&cfg, 5, "dns");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = plain_answer_ttl(k_ntc, 3, 3000);
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &client, NULL));
    ASSERT_EQ_FMT(3000u, msg->answers[0].ttl, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_device_outside_the_dns_groups_selector_gets_the_next_owner(void) {
    firc_config_t cfg = make_cfg();
    dns_group(&cfg, 5, "dns");
    firc_group_t *g = cfg.groups[0];
    g->devices.allow = calloc(1, sizeof(char *));
    g->devices.allow[0] = strdup("192.168.1.5");
    g->devices.n_allow = 1;
    add_group(&cfg, 6, "routed", FIRC_RULE_NAMESPACE, "example.com");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    const firc_ip_t member = {{192, 168, 1, 5}, 4}, other = {{192, 168, 1, 9}, 4};
    firc_dns_msg_t *msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &member, NULL));
    ASSERT_MEM_EQ("\x5d\xb8\xd8\x22", msg->answers[1].rdata, 4);
    firc_dns_msg_free(msg);
    msg = chain_answer();
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(f.p, msg, 1000, &other, NULL));
    ASSERT_EQ_FMT(4u, (unsigned)msg->answers[0].rdata_len, "%u");
    ASSERT_EQ_FMT(198u, (unsigned)msg->answers[0].rdata[0], "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST a_dns_owners_nxdomain_is_journalled_dns_only(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    dns_group(&cfg, 5, "dns");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = plain_answer(k_ntc, 3, 3);
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, &client,
                                                                              FIRC_DNS_RESOLVER_GROUP, false, NULL));
    ASSERT_EQ(3u, msg->flags & 0x000fu);
    firc_dns_msg_free(msg);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_DNS_ONLY, (unsigned)ev[0].u.dns.decision, "%u");
    ASSERT_EQ_FMT(3u, (unsigned)ev[0].u.dns.rcode, "%u");
    rw_down(&f);
    PASS();
}

TEST a_cross_answer_for_a_dns_owner_issues_no_fake(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    dns_group(&cfg, 5, "dns");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = empty_a();
    firc_dns_msg_t *aaaa = follow_up(k_ntc_v6, 600);
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, &client,
                                                                      FIRC_DNS_RESOLVER_GROUP, false, &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ_FMT((size_t)0, msg->n_answers, "%zu");
    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT_EQ_FMT((size_t)0, seen.n, "%zu");
    firc_dns_msg_free(msg);
    firc_dns_msg_free(aaaa);
    rw_down(&f);
    PASS();
}

static void hosts_group_cfg(firc_config_t *cfg) {
    add_group(cfg, 5, "hosts", FIRC_RULE_NAMESPACE, "example.com");
    firc_group_t *g = cfg->groups[cfg->n_groups - 1];
    firc_strset(&g->iface, FIRC_IFACE_HOSTS);
    firc_strset(&g->rules[0]->answer, "10.0.0.1");
}

static void note_as(firc_dns_pipeline_t *p, const char *host, uint16_t qtype, const uint8_t *flat, size_t each,
                    size_t count, uint8_t rcode, const firc_ip_t *client, firc_dns_resolver_t resolver,
                    firc_dns_decision_t why) {
    firc_dns_msg_t *m = addrs_answer(host, qtype, flat, each, count);
    m->flags = (uint16_t)((m->flags & ~0x000fu) | rcode);
    uint8_t *wire = NULL;
    size_t len = 0;
    if (firc_dns_msg_pack(m, &wire, &len) != FIRC_OK) { abort(); }
    firc_dns_pipeline_note_answered(p, m, wire, len, client, why, resolver);
    free(wire);
    firc_dns_msg_free(m);
}

static void note_hosts(firc_dns_pipeline_t *p, const char *host, uint16_t qtype, const uint8_t *flat, size_t each,
                       size_t count, uint8_t rcode, const firc_ip_t *client, firc_dns_resolver_t resolver) {
    note_as(p, host, qtype, flat, each, count, rcode, client, resolver, FIRC_DNS_HOSTS);
}

TEST an_https_cut_is_journalled_only_for_a_covered_client(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    hosts_group_cfg(&cfg);
    firc_group_t *g = cfg.groups[cfg.n_groups - 1];
    g->devices.allow = calloc(1, sizeof(char *));
    g->devices.allow[0] = strdup("192.168.1.0/24");
    g->devices.n_allow = 1;
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t outside = {{192, 168, 2, 7}, 4};
    firc_ip_t inside = {{192, 168, 1, 42}, 4};
    note_as(f.p, "x", FIRC_DNS_TYPE_HTTPS, NULL, 0, 0, 0, &outside, FIRC_DNS_RESOLVER_LOCAL, FIRC_DNS_HTTPS_CUT);
    note_as(f.p, "y", FIRC_DNS_TYPE_HTTPS, NULL, 0, 0, 0, &inside, FIRC_DNS_RESOLVER_LOCAL, FIRC_DNS_HTTPS_CUT);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_STR_EQ("y.example.com", ev[0].u.dns.name);
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_HTTPS_CUT, (unsigned)ev[0].u.dns.decision, "%u");
    rw_down(&f);
    PASS();
}

TEST a_hosts_answer_is_journalled_local(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    hosts_group_cfg(&cfg);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const uint8_t two[] = {10, 0, 0, 1, 10, 0, 0, 2};
    int64_t before = (int64_t)time(NULL);
    note_hosts(f.p, "x", FIRC_DNS_TYPE_A, two, 4, 2, 0, &client, FIRC_DNS_RESOLVER_LOCAL);
    note_hosts(f.p, "y", FIRC_DNS_TYPE_A, two, 4, 0, 2, NULL, FIRC_DNS_RESOLVER_UPSTREAM);

    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)2, dns_events(all, journal(all, 8), ev), "%zu");
    const firc_event_dns_t *d = &ev[0].u.dns;
    ASSERT_STR_EQ("x.example.com", d->name);
    ASSERT_MEM_EQ(client.b, d->client.b, 4);
    ASSERT_EQ_FMT(4u, (unsigned)d->client.len, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_TYPE_A, (unsigned)d->qtype, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_HOSTS, (unsigned)d->decision, "%u");
    ASSERT_EQ_FMT(0u, (unsigned)d->rcode, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_LOCAL, (unsigned)d->resolver, "%u");
    ASSERT_STR_EQ("hosts", d->group_name);
    ASSERT(d->group_id[0] != '\0');
    ASSERT_EQ_FMT(0u, (unsigned)fake_at(d, 0).len, "%u");
    ASSERT_EQ_FMT(2u, (unsigned)n_reals(d), "%u");
    ASSERT_EQ_FMT(4u, (unsigned)real_at(d, 0).len, "%u");
    ASSERT_MEM_EQ(two, real_at(d, 0).b, 4);
    ASSERT_MEM_EQ(two + 4, real_at(d, 1).b, 4);
    ASSERT(ev[0].at >= before);
    const firc_event_dns_t *n = &ev[1].u.dns;
    ASSERT_STR_EQ("y.example.com", n->name);
    ASSERT_EQ_FMT(0u, (unsigned)n->client.len, "%u");
    ASSERT_EQ_FMT(2u, (unsigned)n->rcode, "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_UPSTREAM, (unsigned)n->resolver, "%u");
    ASSERT_EQ_FMT(0u, (unsigned)n_reals(n), "%u");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_HOSTS, (unsigned)n->decision, "%u");
    ASSERT_STR_EQ("hosts", n->group_name);
    rw_down(&f);
    PASS();
}

TEST a_hosts_answer_is_recalled(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    hosts_group_cfg(&cfg);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    static const uint8_t v4[] = {10, 0, 0, 1};
    static const uint8_t v6[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    note_hosts(f.p, "x", FIRC_DNS_TYPE_A, v4, 4, 1, 0, &client, FIRC_DNS_RESOLVER_LOCAL);
    note_hosts(f.p, "z", FIRC_DNS_TYPE_AAAA, v6, 16, 1, 0, &client, FIRC_DNS_RESOLVER_LOCAL);
    note_hosts(f.p, "s", FIRC_DNS_TYPE_A, v4, 4, 0, 2, &client, FIRC_DNS_RESOLVER_LOCAL);
    note_hosts(f.p, "m", FIRC_DNS_TYPE_MX, v4, 4, 0, 0, &client, FIRC_DNS_RESOLVER_LOCAL);
    firc_recall_t *rc = firc_dns_pipeline_recall(f.p);
    int64_t now = (int64_t)time(NULL);
    firc_recall_answer_t last;
    ASSERT(firc_recall_last_answer(rc, &client, "x.example.com", FIRC_RECALL_V4, now, &last));
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_HOSTS, (unsigned)last.decision, "%u");
    ASSERT_EQ_FMT(0u, (unsigned)last.fake.len, "%u");
    ASSERT_FALSE(firc_recall_last_answer(rc, &client, "x.example.com", FIRC_RECALL_V6, now, &last));
    ASSERT(firc_recall_last_answer(rc, &client, "z.example.com", FIRC_RECALL_V6, now, &last));
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_HOSTS, (unsigned)last.decision, "%u");
    ASSERT_FALSE(firc_recall_last_answer(rc, &client, "s.example.com", FIRC_RECALL_V4, now, &last));
    ASSERT_FALSE(firc_recall_last_answer(rc, &client, "m.example.com", FIRC_RECALL_V6, now, &last));
    ASSERT_FALSE(firc_recall_last_answer(rc, &client, "m.example.com", FIRC_RECALL_V4, now, &last));
    rw_down(&f);
    PASS();
}

TEST an_upstream_answer_for_a_hosts_name_issues_no_fake_address(void) {
    for (int ch = 0; ch < 2; ch++) {
        firc_event_reset_for_test();
        firc_config_t cfg = make_cfg();
        hosts_group_cfg(&cfg);
        rw_fixture_t f;
        rw_up_cfg(&f, cfg, 64);
        firc_ip_t client = {{192, 168, 1, 42}, 4};
        firc_dns_msg_t *msg = chain_answer();
        if (ch) { msg->questions[0].qclass = 3; }
        bool changed = true;
        int rc = (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, &client, FIRC_DNS_RESOLVER_UPSTREAM, false,
                                                            &changed);
        seen_t seen;
        seen_from(f.pool, &seen);
        ASSERT_EQ_FMTm(ch ? "class CH" : "class IN", (size_t)0, seen.n, "%zu");
        ASSERT_EQ((int)FIRC_DNS_PASS, rc);
        ASSERT_FALSE(changed);
        ASSERT_EQ_FMT((size_t)2, msg->n_answers, "%zu");
        firc_event_t all[8], ev[8];
        ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
        ASSERT_EQ_FMT((unsigned)FIRC_DNS_HOSTS, (unsigned)ev[0].u.dns.decision, "%u");
        ASSERT_EQ_FMT((unsigned)FIRC_DNS_RESOLVER_UPSTREAM, (unsigned)ev[0].u.dns.resolver, "%u");
        ASSERT_STR_EQ("hosts", ev[0].u.dns.group_name);
        firc_dns_msg_free(msg);
        rw_down(&f);
    }
    PASS();
}

TEST a_hosts_owner_gets_no_cross_answer(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    add_group(&cfg, 5, "hosts", FIRC_RULE_NAMESPACE, "example.com");
    firc_group_t *g = cfg.groups[cfg.n_groups - 1];
    firc_strset(&g->iface, FIRC_IFACE_HOSTS);
    firc_strset(&g->rules[0]->answer, "10.0.0.1");
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = empty_a();
    firc_dns_msg_t *aaaa = follow_up(k_ntc_v6, 600);
    bool changed = true;
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, &client,
                                                                      FIRC_DNS_RESOLVER_GROUP, false, &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ_FMT((size_t)0, msg->n_answers, "%zu");
    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT_EQ_FMT((size_t)0, seen.n, "%zu");
    firc_dns_msg_free(msg);
    firc_dns_msg_free(aaaa);
    rw_down(&f);
    PASS();
}

static void answered_routing_cfg(firc_config_t *cfg) {
    add_group(cfg, 1, "g", FIRC_RULE_NAMESPACE, "example.com");
    firc_strset(&cfg->groups[cfg->n_groups - 1]->rules[0]->answer, "10.8.0.5");
}

TEST a_routing_owner_with_answers_still_gets_cross_answers(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    answered_routing_cfg(&cfg);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    ASSERT(firc_dns_pipeline_snapshot(f.p)->groups[0]->answers != NULL);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = empty_a();
    firc_dns_msg_t *aaaa = follow_up(k_ntc_v6, 600);
    bool changed = false;
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, &client,
                                                                      FIRC_DNS_RESOLVER_GROUP, false, &changed));
    ASSERT(changed);
    firc_ip_t fake = ntc_fake4(&f);
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_MEM_EQ(fake.b, msg->answers[0].rdata, 4);
    firc_ip_t real = {{0}, 0};
    ASSERT(real_behind(f.pool, &fake, &real));
    ASSERT_MEM_EQ(k_ntc_v6, real.b, 16);
    firc_dns_msg_free(msg);
    firc_dns_msg_free(aaaa);
    rw_down(&f);
    PASS();
}

TEST a_routing_owner_with_answers_is_rewritten_not_passed(void) {
    firc_event_reset_for_test();
    firc_config_t cfg = make_cfg();
    answered_routing_cfg(&cfg);
    rw_fixture_t f;
    rw_up_cfg(&f, cfg, 64);
    ASSERT(firc_dns_pipeline_snapshot(f.p)->groups[0]->answers != NULL);
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    firc_dns_msg_t *msg = chain_answer();
    bool changed = false;
    int rc = (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, &client, FIRC_DNS_RESOLVER_UPSTREAM, false,
                                                        &changed);
    ASSERT_EQ((int)FIRC_DNS_HOLD, rc);
    ASSERT(changed);
    seen_t seen;
    seen_from(f.pool, &seen);
    ASSERT(count_for(&seen, "01000000") >= 1);
    ASSERT(saw_real(&seen, "93.184.216.34"));
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_EQ(198, msg->answers[0].rdata[0]);
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_ISSUED, (unsigned)ev[0].u.dns.decision, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST servfails_for_a_dns_owner_never_count_as_an_upstream_outage(void) {
    static char out[4096];
    for (int dns = 0; dns < 2; dns++) {
        firc_config_t cfg = make_cfg();
        if (dns) {
            dns_group(&cfg, 5, "dns");
        } else {
            add_group(&cfg, 5, "plain", FIRC_RULE_NAMESPACE, "example.com");
        }
        rw_fixture_t f;
        rw_up_cfg(&f, cfg, 64);
        g_rep_ms = 1000;
        firc_logrep_set_clock_for_test(rep_clock);
        firc_event_reset_for_test();
        (void)answers_from(&f, 2, 40, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
        firc_logrep_set_clock_for_test(NULL);
        size_t lines = journal_lines(FIRC_LOG_WARN, "upstream is answering rcode=");
        if (dns) {
            ASSERT_EQ_FMT((size_t)0, lines, "%zu");
        } else {
            ASSERTm("the detector still counts other owners", lines > 0);
        }
        rw_down(&f);
    }
    PASS();
}

TEST a_local_servfail_is_not_an_upstream_outage(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    static char out[4096];
    (void)answers_from(&f, 2, 16, FIRC_DNS_RESOLVER_LOCAL, out, sizeof(out));
    ASSERTm(out, strstr(out, "upstream is answering rcode=") == NULL);
    (void)answers_from(&f, 2, 8, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
    ASSERTm(out, strstr(out, " WRN upstream is answering rcode=2") != NULL);
    rw_down(&f);
    PASS();
}

TEST local_answers_do_not_end_an_upstream_outage(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    static char out[4096];
    (void)answers_from(&f, 5, 8, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
    ASSERT(strstr(out, " WRN upstream is answering rcode=5") != NULL);
    (void)answers_from(&f, 0, 8, FIRC_DNS_RESOLVER_LOCAL, out, sizeof(out));
    ASSERTm(out, strstr(out, "answering again") == NULL);
    (void)answers_from(&f, 0, 8, FIRC_DNS_RESOLVER_UPSTREAM, out, sizeof(out));
    ASSERTm(out, strstr(out, " INF upstream is answering again, after 8 failed") != NULL);
    rw_down(&f);
    PASS();
}

static const uint8_t k_pool_and_real[8] = {198, 18, 200, 7, 10, 8, 0, 5};

TEST an_answered_real_inside_the_pool_gets_no_mapping(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = addrs_answer("shop", FIRC_DNS_TYPE_A, k_pool_and_real, 4, 2);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, NULL,
                                                                              FIRC_DNS_RESOLVER_LOCAL, true, NULL));
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    ASSERT_EQ(198, msg->answers[0].rdata[0]);
    ASSERT_EQ(18, msg->answers[0].rdata[1]);
    ASSERT_EQ(0, msg->answers[0].rdata[2]);
    seen_from(f.pool, &f.seen);
    ASSERT(saw_real(&f.seen, "10.8.0.5"));
    ASSERT_FALSE(saw_real(&f.seen, "198.18.200.7"));
    firc_dns_msg_free(msg);

    rw_down(&f);

    rw_up(&f, 64);
    msg = addrs_answer("only", FIRC_DNS_TYPE_A, k_pool_and_real, 4, 1);
    bool changed = false;
    ASSERT_EQ((int)FIRC_DNS_DROP, (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, NULL,
                                                                              FIRC_DNS_RESOLVER_LOCAL, true, &changed));
    ASSERTm("the name's first fake opened the group's chunk", changed);
    firc_dns_msg_free(msg);
    seen_from(f.pool, &f.seen);
    ASSERT_FALSE(saw_real(&f.seen, "198.18.200.7"));
    rw_down(&f);
    PASS();
}

TEST an_unanswered_real_inside_the_pool_is_no_drop(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_msg_t *msg = addrs_answer("only", FIRC_DNS_TYPE_A, k_pool_and_real, 4, 1);
    int v = (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, NULL, FIRC_DNS_RESOLVER_UPSTREAM, false, NULL);
    ASSERT(v == (int)FIRC_DNS_HOLD || v == (int)FIRC_DNS_REWRITTEN);
    ASSERT_EQ_FMT((size_t)1, msg->n_answers, "%zu");
    firc_ip_t fake = {{0}, 4}, real = {{0}, 0};
    memcpy(fake.b, msg->answers[0].rdata, 4);
    ASSERT_FALSE(real_behind(f.pool, &fake, &real));
    seen_from(f.pool, &f.seen);
    ASSERT_FALSE(saw_real(&f.seen, "198.18.200.7"));
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST an_answered_aaaa_where_v6_cannot_be_routed_is_nodata_not_dropped(void) {
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_v6_fn(f.p, no_group_routes_v6, NULL);
    firc_dns_msg_t *msg = aaaa_answer("example");
    ASSERT_EQ((int)FIRC_DNS_REWRITTEN, (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, NULL,
                                                                                   FIRC_DNS_RESOLVER_LOCAL, true, NULL));
    ASSERT_EQ_FMT((size_t)0, msg->n_answers, "%zu");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST an_answered_cross_aaaa_inside_the_pool_is_nodata(void) {
    static const uint8_t in_pool[16] = {0xfd, 0x37, 0x9a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_dns_msg_t *msg = empty_a();
    firc_dns_msg_t *aaaa = follow_up(in_pool, 600);
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_cross_answer(f.p, msg, aaaa, 1000, NULL,
                                                                      FIRC_DNS_RESOLVER_LOCAL, true, NULL));
    ASSERT_EQ_FMT((size_t)0, msg->n_answers, "%zu");
    firc_ip_t fake = ntc_fake4(&f), real = {{0}, 0};
    ASSERT_FALSE(real_behind(f.pool, &fake, &real));
    firc_dns_msg_free(aaaa);
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST an_answered_cloudflare_real_gets_a_plain_fake(void) {
    rw_fixture_t f;
    rw_up_cf(&f, true);
    firc_dns_msg_t *msg = addrs_answer("shop", FIRC_DNS_TYPE_A, k_cf_two, 4, 2);
    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, NULL,
                                                                              FIRC_DNS_RESOLVER_GROUP, true, NULL));
    firc_ip_t fake = fake_of(&f, "shop.example.com", false);
    ASSERT_EQ_FMT(0, kind_of(f.pool, &fake), "%d");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

TEST an_answered_empty_a_of_a_cross_owner_passes_without_asking_aaaa(void) {
    firc_event_reset_for_test();
    rw_fixture_t f;
    rw_up(&f, 64);
    firc_dns_pipeline_set_cross_fn(f.p, cross_for, &f.cfg.groups[0]->id);
    firc_dns_msg_t *msg = empty_a();
    firc_ip_t client = {{192, 168, 1, 42}, 4};
    ASSERT_EQ((int)FIRC_DNS_PASS, (int)firc_dns_pipeline_handle_message_from(f.p, msg, 1000, &client,
                                                                              FIRC_DNS_RESOLVER_GROUP, true, NULL));
    ASSERT_EQ_FMT((size_t)0, msg->n_answers, "%zu");
    firc_event_t all[8], ev[8];
    ASSERT_EQ_FMT((size_t)1, dns_events(all, journal(all, 8), ev), "%zu");
    ASSERT_EQ_FMT((unsigned)FIRC_DNS_PASSED, (unsigned)ev[0].u.dns.decision, "%u");
    firc_dns_msg_free(msg);
    rw_down(&f);
    PASS();
}

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(only_the_first_matching_group_owns_the_name);
    RUN_TEST(two_clients_of_two_groups_get_one_name_from_two_chunks);
    RUN_TEST(a_device_no_matching_group_admits_gets_the_real_answer);
    RUN_TEST(a_rule_on_the_chains_target_does_not_capture_the_query);
    RUN_TEST(a_matched_name_gets_an_address_of_its_own_and_waits_for_its_rule);
    RUN_TEST(a_repeat_answer_for_a_committed_pair_is_not_held);
    RUN_TEST(an_owned_name_answered_0_0_0_0_passes_without_a_fake);
    RUN_TEST(an_owned_name_answered_unspecified_v6_passes_without_a_fake);
    RUN_TEST(an_answer_with_a_real_address_beside_0_0_0_0_still_gets_a_fake);
    RUN_TEST(four_reals_give_four_fakes_each_behind_its_own_real);
    RUN_TEST(twelve_reals_leave_eight_records);
    RUN_TEST(the_journal_pairs_every_fake_with_its_real);
    RUN_TEST(the_journal_does_not_pair_a_fake_with_a_real_it_does_not_lead_to);
    RUN_TEST(the_answer_waits_while_any_one_of_its_fakes_has_no_rule);
    RUN_TEST(an_answer_of_only_unplaceable_reals_still_carries_one_fake_of_the_name);
    RUN_TEST(addresses_of_a_family_that_is_not_answered_make_no_entries);
    RUN_TEST(addresses_back_after_a_nodata_keep_their_fakes);
    RUN_TEST(an_unmatched_name_passes_untouched);
    RUN_TEST(an_unmatched_answer_is_told_with_its_chain_s_address);
    RUN_TEST(an_unmatched_answer_is_clamped_to_unmatched_ttl);
    RUN_TEST(an_unmatched_answer_already_short_is_passed_not_rewritten);
    RUN_TEST(unmatched_ttl_zero_leaves_the_answer_untouched);
    RUN_TEST(a_not_covered_client_gets_the_unmatched_ttl);
    RUN_TEST(a_fake_answer_keeps_its_own_clamp_regardless_of_unmatched_ttl);
    RUN_TEST(a_non_address_unmatched_question_is_untouched_by_unmatched_ttl);
    RUN_TEST(changing_unmatched_ttl_takes_effect_on_the_next_answer);
    RUN_TEST(an_unmatched_answer_is_clamped_while_the_snapshot_is_provisional);
    RUN_TEST(a_provisional_clamp_is_further_lowered_by_unmatched_ttl);
    RUN_TEST(a_provisional_clamp_is_unchanged_when_unmatched_ttl_is_off);
    RUN_TEST(a_matched_answer_is_not_touched_by_the_provisional_flag);
    RUN_TEST(a_ttl_above_the_clamp_is_clamped);
    RUN_TEST(pool_exhaustion_answers_the_blackhole_without_waiting);
    RUN_TEST(a_v4_only_name_gets_nodata_for_aaaa);
    RUN_TEST(an_a_question_for_a_v6_only_name_asks_for_aaaa);
    RUN_TEST(no_follow_up_without_kernel_tcp_or_v6);
    RUN_TEST(no_follow_up_for_an_aaaa_question_or_a_name_with_an_a);
    RUN_TEST(the_aaaa_follow_up_answers_the_v4_fake);
    RUN_TEST(a_follow_up_rechecks_the_tunnel);
    RUN_TEST(a_sink_aaaa_is_no_real_for_a_v4_client);
    RUN_TEST(an_error_aaaa_answer_is_no_real_for_a_v4_client);
    RUN_TEST(a_failed_follow_up_is_journalled_as_the_nodata);
    RUN_TEST(an_empty_a_answer_drops_a_held_v4_real);
    RUN_TEST(a_failed_follow_up_drops_a_held_v4_real);
    RUN_TEST(an_a_record_in_the_aaaa_answer_is_not_a_v4_real);
    RUN_TEST(a_non_address_question_is_left_alone);
    RUN_TEST(a_group_applies_only_to_the_devices_it_names);
    RUN_TEST(an_https_question_for_a_matched_name_is_emptied);
    RUN_TEST(no_fake_v6_where_v6_cannot_be_routed);
    RUN_TEST(an_issued_name_is_told_once_it_is_held);
    RUN_TEST(an_aaaa_question_where_v6_cannot_be_routed_is_nodata_not_dropped);
    RUN_TEST(an_owner_whose_table_routes_no_v6_answers_nodata_and_its_neighbour_a_fake);
    RUN_TEST(the_chains_real_address_is_recorded_and_a_change_asks_for_a_commit);
    RUN_TEST(a_chain_is_followed_whatever_the_case_of_its_names);
    RUN_TEST(a_rule_on_the_queried_name_fires_through_a_chain);
    RUN_TEST(an_upstream_that_fails_intermittently_is_not_an_outage);
    RUN_TEST(an_upstream_alternating_failures_is_one_outage);
    RUN_TEST(one_good_answer_in_a_dead_minute_is_not_a_recovery);
    RUN_TEST(an_upstream_answering_servfail_to_everything_is_said_once);
    RUN_TEST(an_upstream_refusing_for_a_minute_is_an_error);
    RUN_TEST(group_and_cached_answers_do_not_end_an_upstream_outage);
    RUN_TEST(a_failing_name_among_good_answers_is_no_error);
    RUN_TEST(an_outage_after_a_failing_name_errs_a_minute_after_the_last_good_answer);
    RUN_TEST(a_run_of_nxdomain_is_still_not_a_problem);
    RUN_TEST(a_failed_response_is_ignored);
    RUN_TEST(an_unresolved_name_is_not_logged_as_a_problem);
    RUN_TEST(an_unreachable_cname_does_not_extend_the_chain);
    RUN_TEST(the_pool_is_keyed_by_the_folded_name);
    RUN_TEST(an_issued_answer_is_journalled_with_both_addresses);
    RUN_TEST(the_journal_says_where_the_answer_came_from);
    RUN_TEST(an_unmatched_name_from_a_covered_client_is_journalled);
    RUN_TEST(a_failed_answer_is_journalled_with_its_rcode);
    RUN_TEST(a_long_group_name_is_cut_on_a_character_in_the_event);
    RUN_TEST(a_blocked_answer_is_journalled_with_its_rcode);
    RUN_TEST(a_dns_owners_answer_passes_untouched);
    RUN_TEST(a_dns_owners_answer_is_journalled_dns_only);
    RUN_TEST(a_dns_owners_ttl_is_not_clamped);
    RUN_TEST(a_device_outside_the_dns_groups_selector_gets_the_next_owner);
    RUN_TEST(a_dns_owners_nxdomain_is_journalled_dns_only);
    RUN_TEST(a_cross_answer_for_a_dns_owner_issues_no_fake);
    RUN_TEST(a_hosts_owner_gets_no_cross_answer);
    RUN_TEST(a_routing_owner_with_answers_still_gets_cross_answers);
    RUN_TEST(a_routing_owner_with_answers_is_rewritten_not_passed);
    RUN_TEST(servfails_for_a_dns_owner_never_count_as_an_upstream_outage);
    RUN_TEST(an_upstream_answer_for_a_block_owner_is_blocked_not_issued);
    RUN_TEST(a_notify_for_a_block_owner_is_not_blocked);
    RUN_TEST(a_non_blockable_answer_for_a_block_owner_issues_no_fake);
    RUN_TEST(a_hosts_answer_is_journalled_local);
    RUN_TEST(a_hosts_answer_is_recalled);
    RUN_TEST(an_https_cut_is_journalled_only_for_a_covered_client);
    RUN_TEST(an_upstream_answer_for_a_hosts_name_issues_no_fake_address);
    RUN_TEST(an_answer_is_journalled_as_its_event_only);
    RUN_TEST(a_failed_answer_names_a_group_only_for_a_client_it_covers);
    RUN_TEST(a_failed_answer_names_the_first_group_that_admits_the_client);
    RUN_TEST(coverage_decides_who_is_journalled);
    RUN_TEST(a_refused_issue_is_journalled_as_refused);
    RUN_TEST(no_snapshot_and_no_client_journal_nothing);
    RUN_TEST(coverage_follows_the_snapshot);
    RUN_TEST(a_longest_name_is_journalled_whole);
    RUN_TEST(a_list_group_applies_only_to_the_devices_it_names);
    RUN_TEST(a_scoped_list_group_does_not_cover_a_stranger);
    RUN_TEST(an_issued_answer_feeds_every_real_address);
    RUN_TEST(a_covered_answer_is_recalled_and_an_uncovered_one_is_not);
    RUN_TEST(an_answer_left_as_it_came_is_seen_apart_from_the_recall);
    RUN_TEST(an_unmatched_name_is_seen_and_never_recalled);
    RUN_TEST(a_servfail_after_an_issued_answer_does_not_overwrite_the_recall);
    RUN_TEST(each_address_answer_is_recalled_under_its_family_and_nothing_else_is);
    RUN_TEST(an_unowned_name_and_a_non_address_question_are_not_recalled);
    RUN_TEST(the_pipeline_says_who_is_covered);
    RUN_TEST(a_cloudflare_answer_in_a_cloudflare_group_is_issued_from_the_cf_chunk);
    RUN_TEST(one_address_outside_cloudflare_makes_the_name_plain);
    RUN_TEST(the_switch_off_keeps_cloudflare_names_plain);
    RUN_TEST(a_cross_answer_is_plain);
    RUN_TEST(two_cloudflare_names_get_two_fakes);
    RUN_TEST(an_aaaa_outside_cloudflare_leaves_that_family_uncovered);
    RUN_TEST(a_covered_cloudflare_answer_is_not_held);
    RUN_TEST(a_local_servfail_is_not_an_upstream_outage);
    RUN_TEST(local_answers_do_not_end_an_upstream_outage);
    RUN_TEST(an_answered_real_inside_the_pool_gets_no_mapping);
    RUN_TEST(an_unanswered_real_inside_the_pool_is_no_drop);
    RUN_TEST(an_answered_aaaa_where_v6_cannot_be_routed_is_nodata_not_dropped);
    RUN_TEST(an_answered_cross_aaaa_inside_the_pool_is_nodata);
    RUN_TEST(an_answered_cloudflare_real_gets_a_plain_fake);
    RUN_TEST(an_answered_empty_a_of_a_cross_owner_passes_without_asking_aaaa);
    GREATEST_MAIN_END();
}
