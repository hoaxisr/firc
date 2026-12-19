#include "greatest.h"
#include "strategy_test_util.h"

#include <stdio.h>
#include <string.h>

#include "firc/strategy_compat.h"
#include "firc/tunnel_strategy.h"
#include "firc/tunnels.h"

#define D1_TCP_NOOP "d1:259bea637e64e6d3af65d7fe4b0ad5cf0dd9f50f9f21f89501931755ae5b650b"
#define D1_TCP_1 "d1:586e3cfb42982b159ef50bd88e58aeb883fc64f05f5cb0ecfd04277dfad866cc"
#define D1_QUIC_NOOP "d1:785db20edb9c978cfbba7a2de2d11efa313bdc19034321fe289e23d045119227"

static firc_d2_ir_t *clone_ir(const firc_d2_ir_t *ir) {
    if (ir == NULL) { return NULL; }
    size_t size = firc_d2_ir_resident_bytes(ir);
    firc_d2_ir_t *copy = malloc(size);
    if (copy != NULL) { memcpy(copy, ir, size); }
    return copy;
}

static void manual_tunnel(firc_tunnel_t *t, const char *id) {
    memset(t, 0, sizeof *t);
    t->desync = true;
    t->enable = true;
    t->strategy_mode = FIRC_STRATEGY_MANUAL;
    snprintf(t->strategy, sizeof t->strategy, "%s", id);
}

TEST auto_is_ok_without_a_catalog(void) {
    firc_tunnel_t t;
    memset(&t, 0, sizeof t);
    t.desync = true;
    firc_tunnel_strategy_t out;
    memset(&out, 0x5a, sizeof out);
    char why[32] = "stale";
    ASSERT_EQ(FIRC_OK, firc_tunnel_strategy_check(&t, NULL, &out, why, sizeof why));
    ASSERT(out.entry == NULL);
    ASSERT_EQ(0u, out.d1_slot);
    ASSERT_STR_EQ("", why);
    /* Non-desync auto is also untouched, and NULL optional outputs are safe. */
    t.desync = false;
    ASSERT_EQ(FIRC_OK, firc_tunnel_strategy_check(&t, NULL, NULL, NULL, 0));
    PASS();
}

TEST manual_d1_resolves_every_slot_and_protocol(void) {
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    ASSERT(snap != NULL);
    ASSERT_EQ(71u, snap->count);

    static const struct {
        uint32_t proto;
        uint8_t max_slot;
    } ranges[] = {{FIRC_PROTO_TCP, 45}, {FIRC_PROTO_QUIC, 24}};
    for (size_t r = 0; r < sizeof ranges / sizeof ranges[0]; r++) {
        for (uint8_t slot = 0; slot <= ranges[r].max_slot; slot++) {
            const firc_snapshot_entry_t *e = strat_test_d1(snap, ranges[r].proto, slot);
            ASSERT(e != NULL);
            firc_tunnel_t t;
            manual_tunnel(&t, e->id);
            firc_tunnel_strategy_t out;
            char why[160] = "stale";
            ASSERT_EQ(FIRC_OK, firc_tunnel_strategy_check(&t, snap, &out, why, sizeof why));
            ASSERT(out.entry == e);
            ASSERT_EQ(FIRC_ENGINE_DESYNC1, out.engine);
            ASSERT_EQ(ranges[r].proto, out.d1_protocol);
            ASSERT_EQ(slot, out.d1_slot);
            ASSERT_EQ(ranges[r].proto, (uint32_t)out.protocols);
            ASSERT_EQ(0u, out.d1_protocol & FIRC_PROTO_UDP);
            ASSERT_STR_EQ("", why);
        }
    }
    const firc_snapshot_entry_t *tcp0 = strat_test_d1(snap, FIRC_PROTO_TCP, 0);
    const firc_snapshot_entry_t *quic0 = strat_test_d1(snap, FIRC_PROTO_QUIC, 0);
    ASSERT_STR_EQ(D1_TCP_NOOP, tcp0->id);
    ASSERT_STR_EQ(D1_QUIC_NOOP, quic0->id);
    ASSERT_STR_EQ("None (TCP)", tcp0->name);
    ASSERT_STR_EQ("None (QUIC)", quic0->name);
    ASSERT_STR_EQ(D1_TCP_1, strat_test_d1(snap, FIRC_PROTO_TCP, 1)->id);
    firc_strategy_snapshot_host_free(host);
    PASS();
}

TEST manual_requires_catalog_snapshot(void) {
    firc_tunnel_t t;
    manual_tunnel(&t, D1_TCP_1);
    char why[160] = "";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, NULL, NULL, why, sizeof why));
    ASSERT_STR_EQ("strategy catalog is not available", why);
    PASS();
}

TEST manual_missing_id_is_refused(void) {
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    firc_tunnel_t t;
    manual_tunnel(&t, "d1:0000000000000000000000000000000000000000000000000000000000000000");
    char why[160] = "";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, snap, NULL, why, sizeof why));
    ASSERT_STR_EQ("no strategy with this id", why);
    /* A D1-shaped ID absent from a D1-only catalog is the same missing lookup. */
    firc_strategy_snapshot_host_free(host);
    PASS();
}

TEST manual_static_validity_and_compat_reasons(void) {
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    const firc_snapshot_entry_t *real = strat_test_d1(snap, FIRC_PROTO_TCP, 1);
    ASSERT(real != NULL);

    firc_snapshot_t fake;
    firc_snapshot_entry_t *entries = strat_test_clone_entries(snap, &fake);
    ASSERT(entries != NULL);
    firc_snapshot_entry_t *e = &entries[real - snap->entries];
    firc_tunnel_t t;
    manual_tunnel(&t, e->id);
    char why[160] = "";

    e->compatible = false;
    snprintf(e->unavailable_reason, sizeof e->unavailable_reason, "%s", "static requirement missing");
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, NULL, why, sizeof why));
    ASSERT_STR_EQ("static requirement missing", why);

    e->unavailable_reason[0] = '\0';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, NULL, why, sizeof why));
    ASSERT_STR_EQ("strategy is unavailable", why);

    e->valid = false;
    snprintf(e->unavailable_reason, sizeof e->unavailable_reason, "%s", "invalid strategy metadata");
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, NULL, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy metadata", why);
    e->unavailable_reason[0] = '\0';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, NULL, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);

    free(entries);
    firc_strategy_snapshot_host_free(host);
    PASS();
}

TEST d2_flow_and_raw_accepted_and_invalid_rejected(void) {
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    ASSERT_EQ(72u, snap->count);
    const firc_snapshot_entry_t *d2 = strat_test_d2(snap);
    ASSERT(d2 != NULL);
    ASSERT(d2->valid);
    ASSERT(d2->compatible);
    ASSERT_STR_EQ("", d2->unavailable_reason);

    firc_tunnel_t t;
    manual_tunnel(&t, d2->id);
    char why[160] = "stale";
    firc_tunnel_strategy_t out;
    memset(&out, 0x5a, sizeof out);
    ASSERT_EQ(FIRC_OK, firc_tunnel_strategy_check(&t, snap, &out, why, sizeof why));
    ASSERT(out.entry == d2);
    ASSERT_EQ(FIRC_ENGINE_DESYNC2, out.engine);
    ASSERT_EQ((uint8_t)FIRC_PROTO_TCP, out.protocols);
    ASSERT_EQ(0u, out.d1_protocol);
    ASSERT_EQ(0u, out.d1_slot);
    ASSERT_STR_EQ("", why);
    const char *engine_why = NULL;
    ASSERT(firc_strategy_engine_available(FIRC_ENGINE_DESYNC2, &engine_why));
    ASSERT_STR_EQ("", engine_why);

    /* Snapshot-derived validation errors preserve the established reasons. */
    firc_snapshot_t fake;
    firc_snapshot_entry_t *entries = strat_test_clone_entries(snap, &fake);
    ASSERT(entries != NULL);
    firc_snapshot_entry_t *e = &entries[d2 - snap->entries];
    e->compatible = false;
    snprintf(e->unavailable_reason, sizeof e->unavailable_reason, "%s", "static requirement missing");
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, &out, why, sizeof why));
    ASSERT_STR_EQ("static requirement missing", why);
    e->compatible = true;
    e->unavailable_reason[0] = '\0';
    e->protocols = FIRC_PROTO_QUIC;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, &out, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);
    e->protocols = FIRC_PROTO_TCP;
    e->source = FIRC_SOURCE_BUILTIN_D1;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, &out, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);
    e->source = FIRC_SOURCE_EXTERNAL_D2;
    e->ir = NULL;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, &out, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);
    e->valid = false;
    snprintf(e->unavailable_reason, sizeof e->unavailable_reason, "%s", "invalid strategy metadata");
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, &out, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy metadata", why);
    ASSERT(e->compatible); /* check never mutates the snapshot */
    free(entries);

    /* PR-5 raw-required D2 strategies are statically compatible and accepted
       for manual D2 with the same resolved engine/protocols shape. */
    firc_strategy_snapshot_host_t *raw_host = strat_test_host(STRAT_TEST_D2_RAW_DOC);
    ASSERT(raw_host != NULL);
    const firc_snapshot_t *raw_snap = strat_test_snap(raw_host);
    ASSERT_EQ(72u, raw_snap->count);
    const firc_snapshot_entry_t *raw = strat_test_d2(raw_snap);
    ASSERT(raw != NULL);
    ASSERT(raw->valid);
    ASSERT(raw->compatible);
    ASSERT_STR_EQ("", raw->unavailable_reason);
    manual_tunnel(&t, raw->id);
    why[0] = '\0';
    memset(&out, 0x5a, sizeof out);
    ASSERT_EQ(FIRC_OK, firc_tunnel_strategy_check(&t, raw_snap, &out, why, sizeof why));
    ASSERT(out.entry == raw);
    ASSERT_EQ(FIRC_ENGINE_DESYNC2, out.engine);
    ASSERT_EQ((uint8_t)FIRC_PROTO_TCP, out.protocols);
    ASSERT_EQ(0u, out.d1_protocol);
    ASSERT_EQ(0u, out.d1_slot);
    ASSERT_STR_EQ("", why);

    /* Defense in depth still honours static incompatibility and derive failure
       on an artificially compatible raw entry. */
    firc_snapshot_t raw_fake;
    firc_snapshot_entry_t *raw_entries = strat_test_clone_entries(raw_snap, &raw_fake);
    ASSERT(raw_entries != NULL);
    firc_snapshot_entry_t *re = &raw_entries[raw - raw_snap->entries];
    re->compatible = false;
    snprintf(re->unavailable_reason, sizeof re->unavailable_reason, "%s", "static requirement missing");
    why[0] = '\0';
    memset(&out, 0x5a, sizeof out);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &raw_fake, &out, why, sizeof why));
    ASSERT_STR_EQ("static requirement missing", why);
    ASSERT(out.entry == NULL);

    re->compatible = true;
    re->unavailable_reason[0] = '\0';
    firc_d2_ir_t *bad_ir = clone_ir(raw->ir);
    ASSERT(bad_ir != NULL);
    bad_ir->protocols = FIRC_PROTO_UDP;
    re->ir = bad_ir;
    why[0] = '\0';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &raw_fake, &out, why, sizeof why));
    ASSERT_STR_EQ("unsupported protocol mask 0x2", why);
    re->ir = raw->ir;
    why[0] = '\0';
    memset(&out, 0x5a, sizeof out);
    ASSERT_EQ(FIRC_OK, firc_tunnel_strategy_check(&t, &raw_fake, &out, why, sizeof why));
    ASSERT(out.entry == re);
    ASSERT_EQ(FIRC_ENGINE_DESYNC2, out.engine);
    ASSERT_STR_EQ("", why);
    free(bad_ir);
    free(raw_entries);
    firc_strategy_snapshot_host_free(raw_host);

    /* A D2 ID missing from a D1-only catalog is simply not found. */
    firc_strategy_snapshot_host_t *d1_only = strat_test_host(NULL);
    ASSERT(d1_only != NULL);
    manual_tunnel(&t, d2->id);
    firc_strategy_snapshot_host_free(host);
    why[0] = '\0';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, strat_test_snap(d1_only), NULL, why, sizeof why));
    ASSERT_STR_EQ("no strategy with this id", why);
    firc_strategy_snapshot_host_free(d1_only);
    PASS();
}

TEST invalid_d1_descriptor_is_refused(void) {
    firc_strategy_snapshot_host_t *host = strat_test_host(NULL);
    ASSERT(host != NULL);
    const firc_snapshot_t *snap = strat_test_snap(host);
    const firc_snapshot_entry_t *real = strat_test_d1(snap, FIRC_PROTO_TCP, 1);
    ASSERT(real != NULL);
    firc_snapshot_t fake;
    firc_snapshot_entry_t *entries = strat_test_clone_entries(snap, &fake);
    ASSERT(entries != NULL);
    firc_snapshot_entry_t *e = &entries[real - snap->entries];
    firc_tunnel_t t;
    manual_tunnel(&t, e->id);
    char why[160] = "";

    e->d1.slot = 46;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, NULL, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);
    e->d1.slot = 1;

    e->d1.protocols = FIRC_PROTO_UDP;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, NULL, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);
    e->d1.protocols = FIRC_PROTO_TCP;

    e->protocols = FIRC_PROTO_QUIC;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, NULL, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);
    e->protocols = FIRC_PROTO_TCP;

    e->source = FIRC_SOURCE_EXTERNAL_D2;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &fake, NULL, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);

    free(entries);
    firc_strategy_snapshot_host_free(host);
    PASS();
}

TEST manual_invariants_and_null_inputs(void) {
    firc_tunnel_t t;
    manual_tunnel(&t, D1_TCP_1);
    char why[160] = "";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(NULL, NULL, NULL, why, sizeof why));
    ASSERT_STR_EQ("invalid strategy", why);

    t.desync = false;
    why[0] = '\0';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, NULL, NULL, why, sizeof why));
    ASSERT_STR_EQ("only a desync tunnel has a strategy", why);

    /* Empty/zero-length snapshot: manual id cannot be found. */
    t.desync = true;
    firc_snapshot_t empty;
    memset(&empty, 0, sizeof empty);
    why[0] = '\0';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnel_strategy_check(&t, &empty, NULL, why, sizeof why));
    ASSERT_STR_EQ("no strategy with this id", why);
    PASS();
}

static void teardown(void *ud) {
    (void)ud;
    tmpdirs_sweep();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(auto_is_ok_without_a_catalog);
    RUN_TEST(manual_d1_resolves_every_slot_and_protocol);
    RUN_TEST(manual_requires_catalog_snapshot);
    RUN_TEST(manual_missing_id_is_refused);
    RUN_TEST(manual_static_validity_and_compat_reasons);
    RUN_TEST(d2_flow_and_raw_accepted_and_invalid_rejected);
    RUN_TEST(invalid_d1_descriptor_is_refused);
    RUN_TEST(manual_invariants_and_null_inputs);
    GREATEST_MAIN_END();
}
