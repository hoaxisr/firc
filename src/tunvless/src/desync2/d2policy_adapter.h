#ifndef TUNVLESS_DESYNC2_D2POLICY_ADAPTER_H
#define TUNVLESS_DESYNC2_D2POLICY_ADAPTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/strategy.h"
#include "desync2/d2caps.h"
#include "desync2/d2io.h"
#include "desync2/d2registry.h"
#include "desync/dsypolicy.h"

/*
 * Desync2 policy candidate view adapter (PR-6 WP4 candidate/caps side).
 *
 * Builds the borrowed, pointer-only pol_candidate_desc array from the
 * process-lifetime d2_registry_t.  No ID/name/IR/requirements bytes are
 * copied: desc[i].id points into the registry entry's id, strategy_name into
 * its metadata name, and handle points at the borrowed d2_entry_view_t in
 * views[i].  Runtime order is frozen:
 *   D1 TCP slot 0..45, D1 QUIC slot 0..24 (both slot 0 no-op descriptors
 *   included), then D2 entries bytewise by ID (registry snapshot order).
 * Only statically valid and compatible entries are included; invalid or
 * incompatible entries are skipped with diagnostics (never made into policy
 * candidates).
 *
 * Local capability classification for D2 candidates:
 *   - flow-only strategies (requirements == FIRC_D2_REQ_FLOW_STREAM) need no
 *     raw probe and are locally available structurally;
 *   - raw-required strategies run d2_raw_ir_check() and, only when at least
 *     one structurally valid raw-required candidate exists, probe runtime raw
 *     capabilities once via d2_caps_process_once() (or use the injected
 *     caps_override).  Missing/unsupported raw capabilities mark that
 *     candidate locally unavailable without failing the snapshot/Auto start;
 *   - unsupported requirement combinations mark the candidate unavailable.
 *
 * WP4 live-execution seam (PR-6 child): the D2 live attempt/dial coordination
 * in dsydial.c is intentionally NOT wired in this PR-6 child commit.  D2
 * candidate descriptors are therefore built with CAN_PLAY/CAN_PROBE clear
 * (flags 0) so the policy core never selects an unimplemented D2 executor;
 * D1-only live/learner behavior remains active and safe, and D2 rows can
 * still be emitted from policy memory when stats exist (for example imported
 * stats).  The local classification/diagnostics below are the exact inputs a
 * subsequent WP4 live adapter will consume; implementing the live bridge is
 * the remaining WP4 work documented in the PR-6 report.
 */

enum d2policy_local {
    D2POLICY_LOCAL_OK = 0,          /* structurally available (flow-only or raw caps ok) */
    D2POLICY_LOCAL_RAW_NO_CAPS = 1, /* raw-required, runtime caps missing */
    D2POLICY_LOCAL_RAW_UNSUPPORTED = 2, /* raw IR non-consuming/unsupported/invalid */
    D2POLICY_LOCAL_UNSUPPORTED = 3  /* requirements unsupported / not flow-stream */
};

struct d2policy_cands {
    d2_entry_view_t *views;              /* ncand borrowed registry views */
    struct pol_candidate_desc *desc;     /* ncand descriptors pointing into registry */
    uint8_t *local;                      /* enum d2policy_local per candidate */
    const char **local_reason;           /* static diagnostic string per candidate */
    size_t count;
    size_t d1_count;
    size_t d2_count;
};

struct d2policy_diag {
    size_t registry_entries;
    size_t included;
    size_t included_d1;
    size_t included_d2;
    size_t skipped_invalid;
    size_t skipped_incompatible;
    size_t skipped_unsupported;
    size_t skipped_duplicate;
    size_t skipped_unknown;
    size_t d1_noop;
    size_t d2_flow_local_ok;
    size_t d2_raw_local_ok;
    size_t d2_raw_missing_caps;
    size_t d2_raw_unsupported;
    size_t d2_unsupported;
    size_t d2_live_adapter_pending; /* equals included_d2 in PR-6 */
    bool raw_caps_probed;
};

/*
 * Validates the supervisor reservation and loads the PR-1 snapshot from an
 * inherited FD through d2_registry_load_fd_ops (no manual ID validation).
 * The FD is closed on every outcome (invalid reservation/fd included when
 * valid; io == NULL selects &d2_io_sys).  reserve_given semantics match the
 * child contract: numeric 0 is a real zero-byte grant and is rejected as
 * SET_LIMIT; false passes D2_REGISTRY_GRANT_NONE (self-check only).
 */
firc_err_t d2policy_registry_load_fd(int fd, bool reserve_given, size_t reserve,
                                     const d2_io_ops_t *io, d2_registry_t *reg,
                                     firc_strategy_error_t *err);

/* Builds candidate views in frozen runtime order.  caps_override != NULL is
 * used for local raw classification instead of d2_caps_process_once(). */
int d2policy_cands_build(struct d2policy_cands *out, const d2_registry_t *reg,
                         const d2_caps_t *caps_override, struct d2policy_diag *diag,
                         char *why, size_t why_len);
void d2policy_cands_free(struct d2policy_cands *c);

/* Lookup helpers over the built candidate views (pointer-only, no copies). */
bool d2policy_cands_has_id(const struct d2policy_cands *c, const uint8_t *id, size_t len);
int d2policy_cands_find_d1_slot(const struct d2policy_cands *c, uint8_t pol_proto, int slot,
                                uint16_t *out_index);
const char *d2policy_local_reason_name(uint8_t local);

#endif
