#include "greatest.h"

#include <stdio.h>
#include <string.h>

#include "firc/strategy.h"
#include "firc/strategy_compat.h"
#include "firc/strategy_snapshot.h"

TEST engine_availability_is_static_and_exact(void) {
    const char *why = (const char *)(uintptr_t)1;
    ASSERT(firc_strategy_engine_available(FIRC_ENGINE_DESYNC1, &why));
    ASSERT(why == NULL || why[0] == '\0');
    ASSERT(firc_strategy_engine_available(FIRC_ENGINE_DESYNC1, NULL));

    why = NULL;
    ASSERT(!firc_strategy_engine_available(FIRC_ENGINE_DESYNC2, &why));
    ASSERT(why != NULL);
    ASSERT_STR_EQ("desync2 engine is not available in this build", why);
    ASSERT_STR_EQ(FIRC_STRATEGY_D2_UNAVAILABLE_REASON, why);

    /* Repeated calls are pure: no runtime state changes the answer. */
    why = (const char *)(uintptr_t)1;
    ASSERT(!firc_strategy_engine_available(FIRC_ENGINE_DESYNC2, &why));
    ASSERT_STR_EQ("desync2 engine is not available in this build", why);
    ASSERT(!firc_strategy_engine_available(FIRC_ENGINE_DESYNC2, NULL));

    why = NULL;
    ASSERT(!firc_strategy_engine_available((firc_strategy_engine_t)99, &why));
    ASSERT(why != NULL && why[0] != '\0');
    PASS();
}

TEST static_compat_updates_only_entry_compat_fields(void) {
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
    d2.compatible = true;
    d2.unavailable_reason[0] = '\0';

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
    firc_strategy_apply_static_compat(&invalid_d2);
    firc_strategy_apply_static_compat(&invalid_preserves_reason);
    firc_strategy_apply_static_compat(&wrong_engine);

    ASSERT(d1.valid);
    ASSERT(d1.compatible);
    ASSERT_STR_EQ("", d1.unavailable_reason);
    ASSERT_STR_EQ("d1:placeholder", d1.id);

    ASSERT(d2.valid);
    ASSERT(!d2.compatible);
    ASSERT_STR_EQ("desync2 engine is not available in this build", d2.unavailable_reason);
    ASSERT_STR_EQ("d2:placeholder", d2.id);

    ASSERT(!invalid_d2.valid);
    ASSERT(!invalid_d2.compatible);
    ASSERT(invalid_d2.unavailable_reason[0] != '\0');

    ASSERT(!invalid_preserves_reason.compatible);
    ASSERT_STR_EQ("schema broken", invalid_preserves_reason.unavailable_reason);

    ASSERT(!wrong_engine.compatible);
    ASSERT(wrong_engine.unavailable_reason[0] != '\0');

    firc_snapshot_entry_t entries[3] = {d1, d2, invalid_d2};
    firc_snapshot_t snap = {.abi_version = 1, .count = 3, .entries = entries};
    entries[0].compatible = false;
    entries[0].unavailable_reason[0] = '\0';
    entries[1].compatible = true;
    entries[1].unavailable_reason[0] = '\0';
    firc_strategy_snapshot_apply_static_compat(&snap);
    ASSERT(entries[0].compatible);
    ASSERT_STR_EQ("", entries[0].unavailable_reason);
    ASSERT(!entries[1].compatible);
    ASSERT_STR_EQ("desync2 engine is not available in this build", entries[1].unavailable_reason);
    ASSERT(!entries[2].compatible);
    firc_strategy_snapshot_apply_static_compat(NULL);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(engine_availability_is_static_and_exact);
    RUN_TEST(static_compat_updates_only_entry_compat_fields);
    GREATEST_MAIN_END();
}
