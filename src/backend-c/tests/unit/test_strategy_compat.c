#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/strategy.h"
#include "firc/strategy_compat.h"
#include "firc/strategy_snapshot.h"

static const char FLOW_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Flow Split\",\"description\":\"split\",\"tags\":[\"tls\"]},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static const char RAW_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Raw Fake\"},"
    "\"assets\":{\"f\":\"hex:1603010001\"},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}";

static const char MIXED_PROFILES_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Flow And Raw\"},"
    "\"assets\":{\"f\":\"hex:1603010001\"},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]},"
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}";

static const char SAME_PROFILE_RAW_FLOW_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Raw Then Split\"},"
    "\"assets\":{\"f\":\"hex:1603010001\"},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"},"
    "{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static firc_d2_strategy_t *compile_doc(const char *doc) {
    firc_d2_strategy_t *s = NULL;
    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    if (firc_d2_strategy_compile(doc, strlen(doc), &s, &err) != FIRC_OK) {
        return NULL;
    }
    return s;
}

static firc_d2_ir_t *clone_ir(const firc_d2_ir_t *ir) {
    if (ir == NULL) { return NULL; }
    size_t size = firc_d2_ir_resident_bytes(ir);
    firc_d2_ir_t *copy = malloc(size);
    if (copy != NULL) { memcpy(copy, ir, size); }
    return copy;
}

TEST engine_availability_is_static_and_exact(void) {
    static const char sentinel[] = "unset";
    const char *why = sentinel;
    ASSERT(firc_strategy_engine_available(FIRC_ENGINE_DESYNC1, &why));
    ASSERT(why == NULL || why[0] == '\0');
    ASSERT(firc_strategy_engine_available(FIRC_ENGINE_DESYNC1, NULL));

    why = NULL;
    ASSERT(firc_strategy_engine_available(FIRC_ENGINE_DESYNC2, &why));
    ASSERT(why != NULL);
    ASSERT_STR_EQ("", why);

    /* Repeated calls are pure: no runtime state changes the answer. */
    why = sentinel;
    ASSERT(firc_strategy_engine_available(FIRC_ENGINE_DESYNC2, &why));
    ASSERT_STR_EQ("", why);
    ASSERT(firc_strategy_engine_available(FIRC_ENGINE_DESYNC2, NULL));

    why = NULL;
    union {
        int raw;
        firc_strategy_engine_t engine;
    } bad = {.raw = 99};
    ASSERT(!firc_strategy_engine_available(bad.engine, &why));
    ASSERT(why != NULL && why[0] != '\0');
    PASS();
}

TEST static_compat_flow_raw_mixed_and_invalid(void) {
    firc_d2_strategy_t *flow = compile_doc(FLOW_DOC);
    firc_d2_strategy_t *raw = compile_doc(RAW_DOC);
    firc_d2_strategy_t *mixed = compile_doc(MIXED_PROFILES_DOC);
    firc_d2_strategy_t *same_profile = compile_doc(SAME_PROFILE_RAW_FLOW_DOC);
    ASSERT(flow != NULL && raw != NULL && mixed != NULL && same_profile != NULL);
    firc_d2_ir_t *derive_fail_ir = clone_ir(flow->ir);
    ASSERT(derive_fail_ir != NULL);
    derive_fail_ir->protocols = FIRC_PROTO_UDP;

    static firc_snapshot_entry_t d1;
    memset(&d1, 0, sizeof d1);
    snprintf(d1.id, sizeof d1.id, "%s", "d1:placeholder");
    d1.name = "unused";
    d1.engine = FIRC_ENGINE_DESYNC1;
    d1.source = FIRC_SOURCE_BUILTIN_D1;
    d1.valid = true;
    d1.compatible = false;
    snprintf(d1.unavailable_reason, sizeof d1.unavailable_reason, "%s", "stale");

    static firc_snapshot_entry_t d2;
    memset(&d2, 0, sizeof d2);
    snprintf(d2.id, sizeof d2.id, "%s", "d2:placeholder");
    d2.engine = FIRC_ENGINE_DESYNC2;
    d2.source = FIRC_SOURCE_EXTERNAL_D2;
    d2.valid = true;
    d2.compatible = false;
    snprintf(d2.unavailable_reason, sizeof d2.unavailable_reason, "%s", "stale");
    d2.ir = flow->ir;

    static firc_snapshot_entry_t raw_d2;
    memset(&raw_d2, 0, sizeof raw_d2);
    snprintf(raw_d2.id, sizeof raw_d2.id, "%s", "d2:raw");
    raw_d2.engine = FIRC_ENGINE_DESYNC2;
    raw_d2.source = FIRC_SOURCE_EXTERNAL_D2;
    raw_d2.valid = true;
    raw_d2.compatible = false;
    snprintf(raw_d2.unavailable_reason, sizeof raw_d2.unavailable_reason, "%s", "stale raw");
    raw_d2.ir = raw->ir;

    static firc_snapshot_entry_t mixed_d2;
    memset(&mixed_d2, 0, sizeof mixed_d2);
    snprintf(mixed_d2.id, sizeof mixed_d2.id, "%s", "d2:mixed");
    mixed_d2.engine = FIRC_ENGINE_DESYNC2;
    mixed_d2.source = FIRC_SOURCE_EXTERNAL_D2;
    mixed_d2.valid = true;
    mixed_d2.compatible = false;
    snprintf(mixed_d2.unavailable_reason, sizeof mixed_d2.unavailable_reason, "%s", "stale mixed");
    mixed_d2.ir = mixed->ir;

    static firc_snapshot_entry_t same_d2;
    memset(&same_d2, 0, sizeof same_d2);
    snprintf(same_d2.id, sizeof same_d2.id, "%s", "d2:same");
    same_d2.engine = FIRC_ENGINE_DESYNC2;
    same_d2.source = FIRC_SOURCE_EXTERNAL_D2;
    same_d2.valid = true;
    same_d2.compatible = false;
    snprintf(same_d2.unavailable_reason, sizeof same_d2.unavailable_reason, "%s", "stale same");
    same_d2.ir = same_profile->ir;

    static firc_snapshot_entry_t derive_fail;
    memset(&derive_fail, 0, sizeof derive_fail);
    snprintf(derive_fail.id, sizeof derive_fail.id, "%s", "d2:derive-fail");
    derive_fail.engine = FIRC_ENGINE_DESYNC2;
    derive_fail.source = FIRC_SOURCE_EXTERNAL_D2;
    derive_fail.valid = true;
    derive_fail.compatible = true;
    derive_fail.ir = derive_fail_ir;

    static firc_snapshot_entry_t no_ir;
    memset(&no_ir, 0, sizeof no_ir);
    snprintf(no_ir.id, sizeof no_ir.id, "%s", "d2:noir");
    no_ir.engine = FIRC_ENGINE_DESYNC2;
    no_ir.source = FIRC_SOURCE_EXTERNAL_D2;
    no_ir.valid = true;
    no_ir.compatible = true;

    static firc_snapshot_entry_t invalid_d2;
    memset(&invalid_d2, 0, sizeof invalid_d2);
    invalid_d2.engine = FIRC_ENGINE_DESYNC2;
    invalid_d2.source = FIRC_SOURCE_EXTERNAL_D2;
    invalid_d2.valid = false;
    invalid_d2.compatible = true;

    static firc_snapshot_entry_t invalid_preserves_reason;
    memset(&invalid_preserves_reason, 0, sizeof invalid_preserves_reason);
    invalid_preserves_reason.engine = FIRC_ENGINE_DESYNC1;
    invalid_preserves_reason.source = FIRC_SOURCE_BUILTIN_D1;
    invalid_preserves_reason.valid = false;
    invalid_preserves_reason.compatible = true;
    snprintf(invalid_preserves_reason.unavailable_reason,
             sizeof invalid_preserves_reason.unavailable_reason, "%s", "schema broken");

    static firc_snapshot_entry_t wrong_engine;
    memset(&wrong_engine, 0, sizeof wrong_engine);
    wrong_engine.engine = FIRC_ENGINE_DESYNC2;
    wrong_engine.source = FIRC_SOURCE_BUILTIN_D1;
    wrong_engine.valid = true;
    wrong_engine.compatible = true;

    firc_strategy_apply_static_compat(NULL);
    firc_strategy_apply_static_compat(&d1);
    firc_strategy_apply_static_compat(&d2);
    firc_strategy_apply_static_compat(&raw_d2);
    firc_strategy_apply_static_compat(&mixed_d2);
    firc_strategy_apply_static_compat(&same_d2);
    firc_strategy_apply_static_compat(&derive_fail);
    firc_strategy_apply_static_compat(&no_ir);
    firc_strategy_apply_static_compat(&invalid_d2);
    firc_strategy_apply_static_compat(&invalid_preserves_reason);
    firc_strategy_apply_static_compat(&wrong_engine);

    ASSERT(d1.valid);
    ASSERT(d1.compatible);
    ASSERT_STR_EQ("", d1.unavailable_reason);
    ASSERT_STR_EQ("d1:placeholder", d1.id);

    ASSERT(d2.valid);
    ASSERT(d2.compatible);
    ASSERT_STR_EQ("", d2.unavailable_reason);
    ASSERT_STR_EQ("d2:placeholder", d2.id);

    /* PR-5 static compatibility is build-level only: raw-required, mixed
       profiles and same-profile raw+flow IRs accepted by requirements
       derivation are compatible with an empty reason (no runtime probe). */
    ASSERT(raw_d2.valid);
    ASSERT(raw_d2.compatible);
    ASSERT_STR_EQ("", raw_d2.unavailable_reason);
    ASSERT_STR_EQ("d2:raw", raw_d2.id);

    ASSERT(mixed_d2.valid);
    ASSERT(mixed_d2.compatible);
    ASSERT_STR_EQ("", mixed_d2.unavailable_reason);

    ASSERT(same_d2.valid);
    ASSERT(same_d2.compatible);
    ASSERT_STR_EQ("", same_d2.unavailable_reason);
    ASSERT_STR_EQ("d2:same", same_d2.id);

    ASSERT(!derive_fail.compatible);
    ASSERT_STR_EQ("unsupported protocol mask 0x2", derive_fail.unavailable_reason);

    ASSERT(!no_ir.compatible);
    ASSERT_STR_EQ("desync2 strategy has no IR", no_ir.unavailable_reason);

    ASSERT(!invalid_d2.valid);
    ASSERT(!invalid_d2.compatible);
    ASSERT_STR_EQ("invalid strategy", invalid_d2.unavailable_reason);

    ASSERT(!invalid_preserves_reason.compatible);
    ASSERT_STR_EQ("schema broken", invalid_preserves_reason.unavailable_reason);

    ASSERT(!wrong_engine.compatible);
    ASSERT_STR_EQ("unsupported strategy source or engine", wrong_engine.unavailable_reason);

    /* Static storage keeps this test's frame small (7 full snapshot entries
       would exceed the 2048-byte frame budget); the function runs once and
       fills every entry before use. */
    static firc_snapshot_entry_t entries[7];
    firc_snapshot_entry_t *const entry_srcs[7] = {&d1, &d2, &raw_d2, &mixed_d2, &same_d2,
                                                  &derive_fail, &invalid_d2};
    for (size_t i = 0; i < 7; i++) { entries[i] = *entry_srcs[i]; }
    firc_snapshot_t snap = {.abi_version = 1, .count = 7, .entries = entries};
    for (size_t i = 0; i < snap.count; i++) {
        entries[i].compatible = false;
        entries[i].unavailable_reason[0] = '\0';
    }
    snprintf(entries[2].unavailable_reason, sizeof entries[2].unavailable_reason, "%s", "stale raw");
    firc_strategy_snapshot_apply_static_compat(&snap);
    ASSERT(entries[0].compatible);
    ASSERT_STR_EQ("", entries[0].unavailable_reason);
    ASSERT(entries[1].compatible);
    ASSERT_STR_EQ("", entries[1].unavailable_reason);
    ASSERT(entries[2].compatible);
    ASSERT_STR_EQ("", entries[2].unavailable_reason);
    ASSERT(entries[3].compatible);
    ASSERT_STR_EQ("", entries[3].unavailable_reason);
    ASSERT(entries[4].compatible);
    ASSERT_STR_EQ("", entries[4].unavailable_reason);
    ASSERT(!entries[5].compatible);
    ASSERT_STR_EQ("unsupported protocol mask 0x2", entries[5].unavailable_reason);
    ASSERT(!entries[6].compatible);
    ASSERT_STR_EQ("invalid strategy", entries[6].unavailable_reason);
    firc_strategy_snapshot_apply_static_compat(NULL);

    free(derive_fail_ir);
    firc_d2_strategy_free(flow);
    firc_d2_strategy_free(raw);
    firc_d2_strategy_free(mixed);
    firc_d2_strategy_free(same_profile);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(engine_availability_is_static_and_exact);
    RUN_TEST(static_compat_flow_raw_mixed_and_invalid);
    GREATEST_MAIN_END();
}
