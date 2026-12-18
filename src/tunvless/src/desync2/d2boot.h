#ifndef TUNVLESS_DESYNC2_D2BOOT_H
#define TUNVLESS_DESYNC2_D2BOOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"
#include "desync2/d2pool.h"
#include "desync2/d2registry.h"

/*
 * Manual Desync2 boot (PR-4/5 S5): inherited snapshot FD -> PR-1 JSON-free
 * registry -> manual ID/requirements validation -> process first-flight pool.
 * Runs strictly before TUN creation / ready; no JSON, no files, no threads.
 *
 * Failure is atomic: the snapshot FD is closed on every outcome (including
 * argument errors once an fd is supplied), the decoded registry and pool are
 * released, and *err carries the structured PR-1 kind/why for bad_config.
 */

/*
 * Sanity bound for the supervisor reservation argument.  A single child
 * reservation cannot exceed the supervisor's 4 MiB registry ledger budget
 * (PR-4/5 plan §3.4); larger grants are rejected as SET_LIMIT.
 */
#define D2_BOOT_RESERVE_MAX ((size_t)4u * 1024u * 1024u)

typedef struct d2_boot {
    d2_registry_t registry; /* owned decoded snapshot */
    d2_entry_view_t view;   /* borrowed pointer-only view into registry */
    d2_pool_t pool;         /* process first-flight arena over pool_arena */
    uint8_t *pool_arena;    /* malloc'd D2_POOL_BYTES, freed by d2_boot_free */
    bool registry_loaded;
    bool pool_ready;
} d2_boot_t;

/* Exact manual D2 ID syntax: "d2:" + 64 lowercase hex digits. */
bool d2_boot_id_syntax(const char *id);

/* Strict decimal argv parsers for the internal supervisor arguments. */
bool d2_boot_parse_snapshot_fd(const char *s, int *out); /* >2, <= INT_MAX */
bool d2_boot_parse_reserve(const char *s, size_t *out);  /* decimal size_t */

/*
 * Loads the snapshot from snapshot_fd exactly once.  snapshot_fd is always
 * closed on every outcome.  If reserve_given is true, granted_reserve must be
 * nonzero and <= D2_BOOT_RESERVE_MAX and the snapshot estimate must fit in it
 * (the exact positive grant is passed to d2_registry_load_fd); false passes
 * D2_REGISTRY_GRANT_NONE for self-check only (no grant comparison).  Numeric
 * zero is never the "no reservation" sentinel.  Manual ID must exist, be a
 * valid compatible Desync2 strategy, and require
 * only flow execution (raw-requirement strategies fail with kind OTHER because
 * this build has no raw execution).  The 1 MiB pool is allocated only after
 * all checks pass.  On failure boot is zeroed and safe to pass to d2_boot_free.
 */
firc_err_t d2_boot_load(int snapshot_fd, bool reserve_given, size_t granted_reserve,
                        const char *id, d2_boot_t *boot, firc_strategy_error_t *err);

/* Releases the pool arena and decoded registry; idempotent/NULL-safe. */
void d2_boot_free(d2_boot_t *boot);

/*
 * Synchronous supervisor-start handshake on fd (STDIN): reads one byte at a
 * time so bytes after the accepted line remain for the later control-map
 * reader.  Skips empty lines ("\n" or "\r\n"); accepts exactly "d2start\n"
 * and returns 0.  EOF, read error, an overlong line, a line with CR before
 * LF or any other non-empty line returns -1.  No allocation, no threads.
 */
int d2_boot_await_start(int fd);

#endif /* TUNVLESS_DESYNC2_D2BOOT_H */
