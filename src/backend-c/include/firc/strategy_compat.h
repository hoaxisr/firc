#ifndef FIRC_STRATEGY_COMPAT_H
#define FIRC_STRATEGY_COMPAT_H

#include <stdbool.h>

#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"

/* Exact static build-compatibility reason for Desync2 until PR-4 enables the engine. */
#define FIRC_STRATEGY_D2_UNAVAILABLE_REASON "desync2 engine is not available in this build"

/*
 * Static build compatibility only: no sockets, getsockopt, uname, privileges
 * or runtime probes.  PR-2/3: desync1 is available; desync2 is unavailable
 * with exactly FIRC_STRATEGY_D2_UNAVAILABLE_REASON in *why when why != NULL.
 * Returns true iff the engine is included and statically supported by this
 * build.
 */
bool firc_strategy_engine_available(firc_strategy_engine_t engine, const char **why);

/*
 * Applies static build compatibility to one mutable, host-owned snapshot entry
 * and to every entry of an owned snapshot.  Updates only `compatible` and
 * `unavailable_reason`; never copies or mutates model/strings/IR/ID/order.
 * Valid D1 entries are compatible with an empty reason; valid D2 entries are
 * compatible only when the engine is statically available in this build
 * (PR-2/3: false with the exact reason above).  Invalid entries are never
 * compatible and carry a static reason.  NULL-safe.
 */
void firc_strategy_apply_static_compat(firc_snapshot_entry_t *entry);
void firc_strategy_snapshot_apply_static_compat(firc_snapshot_t *snapshot);

#endif /* FIRC_STRATEGY_COMPAT_H */
