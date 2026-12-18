#include "firc/strategy_compat.h"

#include <stdio.h>

#include "firc/strategy_requirements.h"

bool firc_strategy_engine_available(firc_strategy_engine_t engine, const char **why) {
    switch (engine) {
    case FIRC_ENGINE_DESYNC1:
        if (why != NULL) { *why = ""; }
        return true;
    case FIRC_ENGINE_DESYNC2:
        /* PR-4/PR-5: the Desync2 flow and raw engines are statically included in
         * this build.  Static compatibility stays build-level only; runtime
         * capabilities are probed by the child before TUN/ready. */
        if (why != NULL) { *why = ""; }
        return true;
    }
    if (why != NULL) { *why = "unsupported strategy engine"; }
    return false;
}

void firc_strategy_apply_static_compat(firc_snapshot_entry_t *entry) {
    if (entry == NULL) { return; }
    if (!entry->valid) {
        entry->compatible = false;
        if (entry->unavailable_reason[0] == '\0') {
            (void)snprintf(entry->unavailable_reason, sizeof entry->unavailable_reason, "%s",
                           "invalid strategy");
        }
        return;
    }
    bool compatible = false;
    const char *why = "";
    char req_why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
    if (entry->source == FIRC_SOURCE_BUILTIN_D1 && entry->engine == FIRC_ENGINE_DESYNC1) {
        compatible = true;
        why = "";
    } else if (entry->source == FIRC_SOURCE_EXTERNAL_D2 && entry->engine == FIRC_ENGINE_DESYNC2) {
        compatible = firc_strategy_engine_available(entry->engine, &why);
        if (compatible) {
            if (entry->ir == NULL) {
                compatible = false;
                why = "desync2 strategy has no IR";
            } else {
                uint32_t req = 0;
                if (firc_d2_requirements_derive(entry->ir, &req, req_why, sizeof req_why) != FIRC_OK) {
                    compatible = false;
                    why = req_why[0] != '\0' ? req_why : "desync2 strategy is not supported in this build";
                } else {
                    /* PR-5: every supported requirement combination (flow-only,
                     * raw-required and mixed profiles) is statically compatible.
                     * Structural runtime constraints and capability probing belong
                     * exclusively to tunvless before TUN/ready. */
                    compatible = true;
                    why = "";
                }
            }
        } else if (why == NULL || why[0] == '\0') {
            why = "strategy engine is not available in this build";
        }
    } else {
        compatible = false;
        why = "unsupported strategy source or engine";
    }
    entry->compatible = compatible;
    (void)snprintf(entry->unavailable_reason, sizeof entry->unavailable_reason, "%s",
                   why != NULL ? why : "");
}

void firc_strategy_snapshot_apply_static_compat(firc_snapshot_t *snapshot) {
    if (snapshot == NULL || snapshot->entries == NULL) { return; }
    for (size_t i = 0; i < snapshot->count; i++) {
        firc_strategy_apply_static_compat(&snapshot->entries[i]);
    }
}
