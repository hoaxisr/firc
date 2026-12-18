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

static firc_d2_strategy_t *compile_doc(const char *doc) {
    firc_d2_strategy_t *s = NULL;
    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    if (firc_d2_strategy_compile(doc, strlen(doc), &s, &err) != FIRC_OK) {
        return NULL;
    }
    return s;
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

TEST static_compat_flow_only_vs_raw_and_invalid(void) {
    firc_d2_strategy_t *flow = compile_doc(FLOW_DOC);
    firc_d2_strategy_t *raw = compile_doc(RAW_DOC);
    ASSERT(flow != NULL && raw != NULL);

    firc_snapshot_entry_t d1;
    memset(&d1, 0, sizeof d1);
    snprintf(d1.id, sizeof d1.id, "%s", "d1:placeholder");
    d1.name = "unused";
    d1.engine = FIRC_ENGINE_DESYNC1;
    d1.source = FIRC_SOURCE_BUILTIN_D1;
    d1.valid = true;
    d1.compatible = false;
    snprintf(d1.unavailable_reason, sizeof d1.unavailable_reason, "%s", "stale");

    firc_snapshot_entry_t d2;
    memset(&d2, 0, sizeof d2);
    snprintf(d2.id, sizeof d2.id, "%s", "d2:placeholder");
    d2.engine = FIRC_ENGINE_DESYNC2;
    d2.source = FIRC_SOURCE_EXTERNAL_D2;
    d2.valid = true;
    d2.compatible = false;
    d2.ir = flow->ir;

    firc_snapshot_entry_t raw_d2;
    memset(&raw_d2, 0, sizeof raw_d2);
    snprintf(raw_d2.id, sizeof raw_d2.id, "%s", "d2:raw");
    raw_d2.engine = FIRC_ENGINE_DESYNC2;
    raw_d2.source = FIRC_SOURCE_EXTERNAL_D2;
    raw_d2.valid = true;
    raw_d2.compatible = true;
    raw_d2.ir = raw->ir;

    firc_snapshot_entry_t no_ir;
    memset(&no_ir, 0, sizeof no_ir);
    snprintf(no_ir.id, sizeof no_ir.id, "%s", "d2:noir");
    no_ir.engine = FIRC_ENGINE_DESYNC2;
    no_ir.source = FIRC_SOURCE_EXTERNAL_D2;
    no_ir.valid = true;
    no_ir.compatible = true;

    firc_snapshot_entry_t invalid_d2;
    memset(&invalid_d2, 0, sizeof invalid_d2);
    invalid_d2.engine = FIRC_ENGINE_DESYNC2;
    invalid_d2.source = FIRC_SOURCE_EXTERNAL_D2;
    invalid_d2.valid = false;
    invalid_d2.compatible = true;

    firc_snapshot_entry_t invalid_preserves_reason;
    memset(&invalid_preserves_reason, 0, sizeof invalid_preserves_reason);
    invalid_preserves_reason.engine = FIRC_ENGINE_DESYNC1;
    invalid_preserves_reason.source = FIRC_SOURCE_BUILTIN_D1;
    invalid_preserves_reason.valid = false;
    invalid_preserves_reason.compatible = true;
    snprintf(invalid_preserves_reason.unavailable_reason,
             sizeof invalid_preserves_reason.unavailable_reason, "%s", "schema broken");

    firc_snapshot_entry_t wrong_engine;
    memset(&wrong_engine, 0, sizeof wrong_engine);
    wrong_engine.engine = FIRC_ENGINE_DESYNC2;
    wrong_engine.source = FIRC_SOURCE_BUILTIN_D1;
    wrong_engine.valid = true;
    wrong_engine.compatible = true;

    firc_strategy_apply_static_compat(NULL);
    firc_strategy_apply_static_compat(&d1);
    firc_strategy_apply_static_compat(&d2);
    firc_strategy_apply_static_compat(&raw_d2);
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

    ASSERT(!raw_d2.compatible);
    ASSERT_STR_EQ(FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON, raw_d2.unavailable_reason);

    ASSERT(!no_ir.compatible);
    ASSERT_STR_EQ("desync2 strategy has no IR", no_ir.unavailable_reason);

    ASSERT(!invalid_d2.valid);
    ASSERT(!invalid_d2.compatible);
    ASSERT(invalid_d2.unavailable_reason[0] != '\0');

    ASSERT(!invalid_preserves_reason.compatible);
    ASSERT_STR_EQ("schema broken", invalid_preserves_reason.unavailable_reason);

    ASSERT(!wrong_engine.compatible);
    ASSERT(wrong_engine.unavailable_reason[0] != '\0');

    firc_snapshot_entry_t entries[4] = {d1, d2, raw_d2, invalid_d2};
    firc_snapshot_t snap = {.abi_version = 1, .count = 4, .entries = entries};
    entries[0].compatible = false;
    entries[0].unavailable_reason[0] = '\0';
    entries[1].compatible = false;
    entries[1].unavailable_reason[0] = '\0';
    entries[2].compatible = true;
    entries[2].unavailable_reason[0] = '\0';
    firc_strategy_snapshot_apply_static_compat(&snap);
    ASSERT(entries[0].compatible);
    ASSERT_STR_EQ("", entries[0].unavailable_reason);
    ASSERT(entries[1].compatible);
    ASSERT_STR_EQ("", entries[1].unavailable_reason);
    ASSERT(!entries[2].compatible);
    ASSERT_STR_EQ(FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON, entries[2].unavailable_reason);
    ASSERT(!entries[3].compatible);
    firc_strategy_snapshot_apply_static_compat(NULL);

    firc_d2_strategy_free(flow);
    firc_d2_strategy_free(raw);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(engine_availability_is_static_and_exact);
    RUN_TEST(static_compat_flow_only_vs_raw_and_invalid);
    GREATEST_MAIN_END();
}
