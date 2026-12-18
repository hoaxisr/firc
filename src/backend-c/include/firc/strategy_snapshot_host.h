#ifndef FIRC_STRATEGY_SNAPSHOT_HOST_H
#define FIRC_STRATEGY_SNAPSHOT_HOST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/strategy_snapshot.h"

/*
 * Host-owned immutable strategy catalog snapshot for fircd.
 *
 * Loaded once at startup from firc_strategies_dir() (or `dir` when non-NULL):
 *   - all 71 built-in D1 entries are always present (including both slot-0
 *     no-op entries); D2 files are regular, visible, *.json files only
 *     (symlinks/hidden/dirs are skipped), sorted by file name before parsing
 *     so diagnostics and log order are deterministic;
 *   - a missing directory reads as D1-only; an unreadable directory reads as
 *     D1-only with a warning;
 *   - per-document schema/DOC_LIMIT/DUPLICATE errors are logged explicitly and
 *     skip only that document; D1 and other valid D2 documents remain;
 *   - aggregate SET_LIMIT (32 D2, 103 entries, 2 MiB serialized, 512 KiB D2
 *     resident per P1 accounting) discards the entire D2 staging atomically
 *     and publishes D1-only (71) with the structured P1 reason logged;
 *   - static build compatibility (firc/strategy_compat.h) is applied to the
 *     snapshot entries after load; no runtime probes are performed.
 *
 * Ownership/peak staging: the loader builds a private P1 staging catalog
 * (D1 + staged D2), encodes it into P1 snapshot bytes once and frees the
 * catalog before decoding the snapshot.  After load the host retains those
 * exact P1 serialized bytes (borrowed through
 * firc_strategy_snapshot_host_bytes) plus one decoded P1 snapshot (no extra
 * model/IR/string copies) whose entries stay in P1 ID order.  The serialized
 * bytes are never re-encoded.  Static build compatibility is applied by the
 * host to the decoded snapshot after decoding the retained bytes, so the
 * published snapshot is exactly
 * firc_strategy_snapshot_apply_static_compat(decode(bytes)); the retained
 * bytes carry the PR-1 catalog compatibility fields and a consumer that
 * decodes them must apply the same static compatibility overlay (never trust
 * wire `compatible` for build availability).  The loader does not call
 * firc_strategy_snapshot_estimate, does not own any admission ledger or
 * last-good cache, and has no watcher/hot reload: the snapshot and bytes are
 * immutable until freed.
 *
 * Returns NULL only on allocation failure or malformed built-in descriptors;
 * callers must keep D1 auto tunnels working and answer /api/v1/strategies with
 * 500 in that case.
 */
typedef struct firc_strategy_snapshot_host firc_strategy_snapshot_host_t;

firc_strategy_snapshot_host_t *firc_strategy_snapshot_host_load(const char *dir);
void firc_strategy_snapshot_host_free(firc_strategy_snapshot_host_t *host);

/* Borrowed views; valid until firc_strategy_snapshot_host_free.  NULL-safe. */
const firc_snapshot_t *firc_strategy_snapshot_host_snapshot(const firc_strategy_snapshot_host_t *host);

/*
 * Borrowed exact serialized PR-1 snapshot bytes produced when this host
 * loaded its catalog (never repacked or re-encoded).  Returns false when the
 * host/bytes are unavailable or for NULL outputs.  See the ownership and
 * static-compatibility ordering note above: decode(bytes) followed by
 * firc_strategy_snapshot_apply_static_compat() reproduces the published host
 * snapshot.  Used by firc_tunsnap_cache_acquire_host() to create content-keyed
 * handles without re-encoding.
 */
bool firc_strategy_snapshot_host_bytes(const firc_strategy_snapshot_host_t *host,
                                       const uint8_t **out_bytes, size_t *out_len);
size_t firc_strategy_snapshot_host_count(const firc_strategy_snapshot_host_t *host);
const firc_snapshot_entry_t *firc_strategy_snapshot_host_at(const firc_strategy_snapshot_host_t *host,
                                                           size_t index);
const firc_snapshot_entry_t *firc_strategy_snapshot_host_find(const firc_strategy_snapshot_host_t *host,
                                                             const char *id);

/*
 * PR-3 seam: lookup a built-in D1 entry by protocol bit (FIRC_PROTO_TCP or
 * FIRC_PROTO_QUIC) and slot (0 no-op, 1..45 TCP / 1..24 QUIC).  Returns NULL
 * for invalid protocol bits, slots out of range or when no snapshot exists.
 */
const firc_snapshot_entry_t *firc_strategy_snapshot_host_find_d1(const firc_strategy_snapshot_host_t *host,
                                                                uint32_t protocol, uint8_t slot);

#endif /* FIRC_STRATEGY_SNAPSHOT_HOST_H */
