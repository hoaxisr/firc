#ifndef TUNVLESS_DESYNC2_D2REGISTRY_H
#define TUNVLESS_DESYNC2_D2REGISTRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/strategy.h"
#include "firc/strategy_ir.h"
#include "firc/strategy_snapshot.h"
#include "desync2/d2io.h"

/*
 * Process-lifetime immutable Desync2 registry bootstrap (PR-4/5 S1).
 *
 * The registry owns exactly one decoded PR-1 firc_snapshot_t (all model/IR/
 * string copies within the PR-1 decode accounting); it allocates no lookup
 * table, order array, requirement cache or per-entry heap.  Views are
 * pointer-only and borrowed from the decoded snapshot.  The struct itself is
 * caller-owned and static-friendly; caller may free with d2_registry_free.
 *
 * Accounting note (G3): PR-1's estimate/resident_bytes account the decoded
 * snapshot bytes only, not this small control header or allocator metadata.
 * Never claim actual RSS <= reservation.  PR-1 caps each D2 strategy at
 * 64 KiB and the accounted D2 set at 512 KiB (d2_resident_bytes); the FULL
 * decoded snapshot resident bytes (D1 descriptors/containers/overhead
 * included) are intentionally NOT capped at 512 KiB and may exceed it within
 * a valid 32-D2 snapshot / supervisor reservation.  Loads check the D2-set
 * limit and full decoded resident accounting against the estimate and optional
 * grant only.
 *
 * Snapshot FD transport: one inherited read-only FD is read once into a
 * bounded 2 MiB + 1 byte transient buffer, the FD is closed on every outcome,
 * the buffer is freed immediately after decode, and no filename/second
 * transport is accepted.  granted_reserve contract:
 *   - D2_REGISTRY_GRANT_NONE is the only sentinel meaning "no supervisor
 *     reservation supplied" (self-check of estimate/limits only).
 *   - Any other value, including 0, is an actual grant and must satisfy
 *     estimate.resident_bytes <= granted_reserve (and actual <= granted);
 *     short/zero grants fail with SET_LIMIT, field "reserve" (the supervisor
 *     grant_insufficient semantics).  Numeric 0 is NOT "no grant".
 *   - Supervisor/manual launch always passes the exact positive estimate.
 */

#define D2_REGISTRY_GRANT_NONE ((size_t)SIZE_MAX)

typedef struct d2_entry_view {
    const firc_snapshot_entry_t *entry;
    const firc_d2_ir_t *ir;          /* D2 only, otherwise NULL */
    const firc_d1_descriptor_t *d1;  /* D1 only, borrowed entry->d1 */
    uint32_t requirements;           /* D2 derived bitmask; 0 for D1 */
} d2_entry_view_t;

/* Visit callback: return true to continue, false to stop early. */
typedef bool (*d2_registry_visit_fn)(const d2_entry_view_t *view, void *ud);

typedef struct d2_registry {
    firc_snapshot_t snap;   /* owned decoded PR-1 snapshot, entries sorted by ID */
    size_t accounted_bytes; /* firc_snapshot_resident_bytes(&snap) */
    size_t d2_accounted_bytes; /* firc_snapshot_d2_resident_bytes(&snap) */
} d2_registry_t;

/*
 * Loads/validates a snapshot from an inherited FD.  fd is always closed on
 * every outcome (including argument/read/estimate/decode failures).  Optional
 * id_required, when non-NULL, must identify a valid D2 entry or load fails
 * atomically.  On failure reg is zeroed and any partial allocations are freed.
 * granted_reserve follows the D2_REGISTRY_GRANT_NONE contract above.
 */
firc_err_t d2_registry_load_fd(int fd, size_t granted_reserve, const char *id_required,
                               d2_registry_t *reg, firc_strategy_error_t *err);

/*
 * Same as d2_registry_load_fd with explicit injectable transport ops (tests).
 * io == NULL selects &d2_io_sys.  fd is closed through io->close on every
 * outcome.
 */
firc_err_t d2_registry_load_fd_ops(int fd, size_t granted_reserve, const char *id_required,
                                   const d2_io_ops_t *io, d2_registry_t *reg,
                                   firc_strategy_error_t *err);

/*
 * Loads/validates snapshot bytes already in memory.  Does not own or retain
 * `data`; decoded snapshot copies everything it needs.  On failure reg is
 * zeroed and all partial allocations are freed.  granted_reserve follows the
 * D2_REGISTRY_GRANT_NONE contract above.
 */
firc_err_t d2_registry_load_bytes(const uint8_t *data, size_t len, size_t granted_reserve,
                                  const char *id_required, d2_registry_t *reg,
                                  firc_strategy_error_t *err);

void d2_registry_free(d2_registry_t *reg);

/* Borrowed immutable snapshot and registry counters; NULL-safe. */
const firc_snapshot_t *d2_registry_snapshot(const d2_registry_t *reg);
size_t d2_registry_count(const d2_registry_t *reg);
size_t d2_registry_accounted_bytes(const d2_registry_t *reg);
size_t d2_registry_d2_accounted_bytes(const d2_registry_t *reg);
const firc_snapshot_entry_t *d2_registry_entry(const d2_registry_t *reg, size_t index);

/* Pointer-only borrowed view for snapshot entry index; no allocation/copy. */
bool d2_registry_view_at(const d2_registry_t *reg, size_t index, d2_entry_view_t *out);

/* Exact ID lookup (binary search over PR-1's ID-sorted entry array). */
const firc_snapshot_entry_t *d2_registry_find_id(const d2_registry_t *reg, const char *id);

/*
 * Allocates nothing; visits entries in frozen runtime order for one flow
 * protocol bit: D1 entries matching the protocol sorted by legacy slot
 * (TCP 0..45, QUIC 0..24, including slot 0, skipping absent slots), then D2
 * entries in snapshot ID order.  Invalid/unsupported protocol bits visit
 * nothing.  Returns number of entries visited (including a final entry when
 * the callback returns false to stop).
 */
size_t d2_registry_iter_runtime(const d2_registry_t *reg, uint32_t protocol_bit,
                                d2_registry_visit_fn cb, void *ud);

/*
 * Manual D2 ID validation: exact d2: + 64 lowercase hex, entry exists, source
 * D2, engine Desync2, valid == true, IR present and requirements derivable.
 * Fills optional view_out on success.  Structured errors use kind OTHER.
 */
firc_err_t d2_registry_validate_manual_id(const d2_registry_t *reg, const char *id,
                                          d2_entry_view_t *view_out,
                                          firc_strategy_error_t *err);

#endif /* TUNVLESS_DESYNC2_D2REGISTRY_H */
