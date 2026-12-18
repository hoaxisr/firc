#ifndef FIRC_TUNNEL_STRATEGY_H
#define FIRC_TUNNEL_STRATEGY_H

#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"
#include "firc/tunnels.h"

/*
 * Resolved tunnel strategy for callers of firc_tunnel_strategy_check().
 * `entry` is owned by the borrowed P1/PR-2 snapshot and stays valid while the
 * snapshot lives; NULL in auto mode.  D1 fields are set only for a D1
 * strategy; `d1_slot` 0 is the explicit no-op slot, 1..45 TCP / 1..24 QUIC.
 */
typedef struct {
    const firc_snapshot_entry_t *entry;
    firc_strategy_engine_t engine;
    uint8_t protocols;   /* capability bitmask: FIRC_PROTO_TCP/QUIC/UDP */
    uint8_t d1_protocol; /* FIRC_PROTO_TCP or FIRC_PROTO_QUIC */
    uint8_t d1_slot;
} firc_tunnel_strategy_t;

/*
 * Single authority for static tunnel strategy resolution, shared by PUT
 * validation and the tunnel supervisor.  Auto tunnels are always accepted
 * without a catalog.  Manual tunnels require a catalog snapshot, a valid
 * statically compatible entry for the configured ID, and an engine available
 * in this build (Desync2 manual means external D2, TCP, non-NULL IR and
 * successful requirements derivation; flow-only, raw-required and mixed
 * profiles are all statically accepted from PR-5).  Runtime capability
 * availability is never probed here; the child probes it before TUN/ready and
 * /state + why report a manual bad_config refusal (future Auto excludes the
 * local candidate).  On error why (when non-empty) receives the exact server
 * reason.  NULL-safe.
 */
firc_err_t firc_tunnel_strategy_check(const firc_tunnel_t *t, const firc_snapshot_t *snap,
                                      firc_tunnel_strategy_t *out, char *why, size_t why_cap);

#endif /* FIRC_TUNNEL_STRATEGY_H */
