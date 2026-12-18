#ifndef FIRC_STRATEGIES_API_H
#define FIRC_STRATEGIES_API_H

#include <cjson/cJSON.h>

#include "firc/httpd.h"
#include "firc/strategy_snapshot.h"

/*
 * Serializes one host-owned snapshot entry as the public read-only strategy
 * object: id, engine, name, description, tags, protocols, source, valid,
 * compatible, unavailableReason.  The entry's compatible / unavailableReason
 * fields are serialized as-is: the host snapshot loader applies static build
 * compatibility (firc/strategy_compat.h) before publication; this serializer
 * never probes runtime and never recomputes compatibility.  D1 slot-0 no-op
 * entries carry the extra metadata tag "noop" in the view (the snapshot entry
 * itself is not mutated).  Returns NULL on allocation failure; release with
 * cJSON_Delete.
 */
cJSON *firc_strategy_json(const firc_snapshot_entry_t *e);

/*
 * Registers the read-only GET /api/v1/strategies route on `h`.  `snap` is
 * borrowed and must outlive the httpd server; it may be NULL (answers 500
 * "strategy catalog is not available").  Only GET is registered.
 */
void firc_strategies_register_routes(firc_httpd_t *h, const firc_snapshot_t *snap);

#endif /* FIRC_STRATEGIES_API_H */
