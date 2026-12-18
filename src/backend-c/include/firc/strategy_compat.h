#ifndef FIRC_STRATEGY_COMPAT_H
#define FIRC_STRATEGY_COMPAT_H

#include <stdbool.h>

#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"

/* Historical PR-2/3 static reason token, retained for source compatibility. */
#define FIRC_STRATEGY_D2_UNAVAILABLE_REASON "desync2 engine is not available in this build"

/*
 * Static build compatibility only: no sockets, getsockopt, uname, privileges
 * or runtime probes.  PR-4 included the Desync2 flow engine and PR-5 includes
 * the raw engine: both desync1 and desync2 are statically included in this
 * build (an empty reason is returned in *why).  Returns true iff the engine is
 * included and statically supported by this build.
 */
bool firc_strategy_engine_available(firc_strategy_engine_t engine, const char **why);

/*
 * Applies static build compatibility to one mutable, host-owned snapshot entry
 * and to every entry of an owned snapshot.  Updates only `compatible` and
 * `unavailable_reason`; never copies or mutates model/strings/IR/ID/order.
 * Valid D1 entries are compatible with an empty reason.  Valid D2 entries are
 * compatible when the engine is statically available, the IR is present and
 * requirements derivation succeeds, including raw-required and mixed
 * flow/raw profiles: static compatibility is build-level engine/schema/ops
 * support only.  Runtime capability availability is probed exclusively by
 * tunvless before TUN/ready and is never encoded here (missing caps cause a
 * manual child bad_config refusal or, in future Auto, local candidate
 * exclusion).  Invalid entries are never compatible and carry a static
 * reason.  NULL-safe.
 */
void firc_strategy_apply_static_compat(firc_snapshot_entry_t *entry);
void firc_strategy_snapshot_apply_static_compat(firc_snapshot_t *snapshot);

#endif /* FIRC_STRATEGY_COMPAT_H */
