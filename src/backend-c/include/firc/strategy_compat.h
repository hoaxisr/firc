#ifndef FIRC_STRATEGY_COMPAT_H
#define FIRC_STRATEGY_COMPAT_H

#include <stdbool.h>

#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"

/* Historical PR-2/3 static reason token, retained for source compatibility. */
#define FIRC_STRATEGY_D2_UNAVAILABLE_REASON "desync2 engine is not available in this build"

/* PR-4 builds include the Desync2 flow-only engine; raw-required D2 strategies
 * stay statically unavailable until PR-5 adds raw engine support. */
#define FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON \
    "desync2 raw operations are not available in this flow-only build"

/*
 * Static build compatibility only: no sockets, getsockopt, uname, privileges
 * or runtime probes.  PR-4: both desync1 and desync2 are statically included
 * in this build (an empty reason is returned in *why).  Returns true iff the
 * engine is included and statically supported by this build.
 */
bool firc_strategy_engine_available(firc_strategy_engine_t engine, const char **why);

/*
 * Applies static build compatibility to one mutable, host-owned snapshot entry
 * and to every entry of an owned snapshot.  Updates only `compatible` and
 * `unavailable_reason`; never copies or mutates model/strings/IR/ID/order.
 * Valid D1 entries are compatible with an empty reason.  Valid D2 entries are
 * compatible when the engine is statically available (PR-4), the requirements
 * derivation succeeds and the strategy is flow-only; raw-required D2 entries
 * are incompatible with FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON until PR-5
 * enables raw engine support.  Invalid entries are never compatible and carry
 * a static reason.  NULL-safe.
 */
void firc_strategy_apply_static_compat(firc_snapshot_entry_t *entry);
void firc_strategy_snapshot_apply_static_compat(firc_snapshot_t *snapshot);

#endif /* FIRC_STRATEGY_COMPAT_H */
