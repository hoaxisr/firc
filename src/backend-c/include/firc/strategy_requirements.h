#ifndef FIRC_STRATEGY_REQUIREMENTS_H
#define FIRC_STRATEGY_REQUIREMENTS_H

#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/strategy_ir.h"

/*
 * Deterministic capability requirements derived from a decoded Desync2 IR.
 *
 * There is no requirements field in the PR-1 snapshot/IR wire format.  Every
 * consumer (tunvless runtime probe/registry, fircd static compatibility) must
 * use this single helper:
 *   - every schema v1 D2 IR requires FIRC_D2_REQ_FLOW_STREAM;
 *   - fake / multisplit / multidisorder stages require raw IPv4 send plus
 *     TCP_REPAIR_SENDQ and TCP_REPAIR_OFF_NO_WP (any raw stage makes the whole
 *     strategy require raw; raw stages are never silently skipped);
 *   - flow-only tlsrec + split stages require no raw bits;
 *   - unsupported protocol/operation/flag/network combinations are rejected
 *     with an error rather than ignored.
 */
#define FIRC_D2_REQ_FLOW_STREAM 0x01u
#define FIRC_D2_REQ_RAW_IPV4 0x02u
#define FIRC_D2_REQ_TCP_REPAIR_SENDQ 0x04u
#define FIRC_D2_REQ_REPAIR_NO_WP 0x08u
#define FIRC_D2_REQ_RAW_MASK \
    (FIRC_D2_REQ_RAW_IPV4 | FIRC_D2_REQ_TCP_REPAIR_SENDQ | FIRC_D2_REQ_REPAIR_NO_WP)
#define FIRC_D2_REQ_KNOWN_MASK (FIRC_D2_REQ_FLOW_STREAM | FIRC_D2_REQ_RAW_MASK)

/*
 * Validates the IR subset relevant to requirements and returns
 * FIRC_ERR_INVAL (with *out zeroed, or untouched if out is NULL) on NULL
 * arguments or unsupported/unknown combinations.  Zero-allocation; why may
 * be NULL.
 */
firc_err_t firc_d2_requirements_derive(const firc_d2_ir_t *ir, uint32_t *out,
                                       char *why, size_t why_cap);

/*
 * Convenience bitmask accessor: same derivation, returns 0 when ir is NULL or
 * contains an unsupported combination (use _derive to distinguish the error).
 */
uint32_t firc_d2_requirements(const firc_d2_ir_t *ir);

#endif /* FIRC_STRATEGY_REQUIREMENTS_H */
