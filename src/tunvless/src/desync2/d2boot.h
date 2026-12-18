#ifndef TUNVLESS_DESYNC2_D2BOOT_H
#define TUNVLESS_DESYNC2_D2BOOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"
#include "desync2/d2caps.h"
#include "desync2/d2pool.h"
#include "desync2/d2registry.h"

/*
 * Manual Desync2 boot (PR-4/5 S5 + S8 raw): inherited snapshot FD -> PR-1
 * JSON-free registry -> manual ID/requirements validation -> raw IR structural
 * check + one-shot runtime capability probe when requirements contain raw bits
 * -> process first-flight pool.  Runs strictly before TUN creation / ready; no
 * JSON, no files, no threads.
 *
 * Raw startup contract (PR-5 S8):
 *  - flow-only strategies (no FIRC_D2_REQ_RAW_MASK bits) never probe raw caps
 *    and never consult a caps override; PR-4 flow behavior is unchanged;
 *  - any raw bit makes the whole IR raw-required (including a mixed IR with
 *    flow-only profiles + raw profiles): d2_raw_ir_check(view.ir) must return
 *    OK (NON_CONSUMING e.g. fake-only, UNSUPPORTED e.g. same-profile
 *    raw+tlsrec/split, INVAL are structured refusals before TUN/ready/pool)
 *    and every required bit (FLOW_STREAM + RAW_IPV4 + TCP_REPAIR_SENDQ +
 *    REPAIR_NO_WP) must be present in the immutable probe result
 *    (d2_caps_process_once(&d2_caps_sys), once per process; tests may inject
 *    caps via d2_boot_load_with_caps/d2_boot_attach_view).  Missing caps fail
 *    with structured kind OTHER and a d2_caps_missing_reason() why; raw is
 *    never replaced by a socket-only fallback;
 *  - capability checks happen after IR structural checks and before pool
 *    allocation, so a fake-only raw fixture is rejected deterministically even
 *    on a privileged host.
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
    d2_caps_t caps;         /* immutable caps used for raw-required strategies */
    bool caps_valid;        /* caps holds a probe/override result */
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
 * valid compatible Desync2 strategy; raw-required strategies additionally
 * pass d2_raw_ir_check and the one-shot runtime capability probe (kind OTHER
 * with a missing-capabilities/raw reason on refusal).  The 1 MiB pool is
 * allocated only after all checks pass.  On failure boot is zeroed and safe to
 * pass to d2_boot_free.
 */
firc_err_t d2_boot_load(int snapshot_fd, bool reserve_given, size_t granted_reserve,
                        const char *id, d2_boot_t *boot, firc_strategy_error_t *err);

/*
 * Same as d2_boot_load() with an injectable capability result for unit tests:
 * caps_override != NULL is used as the immutable probe result and
 * d2_caps_process_once(&d2_caps_sys) is not called; caps_override == NULL
 * behaves exactly like d2_boot_load() (probes once only when the selected
 * strategy requires raw bits; flow-only strategies never consult caps).
 */
firc_err_t d2_boot_load_with_caps(int snapshot_fd, bool reserve_given, size_t granted_reserve,
                                  const char *id, const d2_caps_t *caps_override,
                                  d2_boot_t *boot, firc_strategy_error_t *err);

/*
 * Validates an already-derived manual strategy view and allocates the 1 MiB
 * pool (no registry is loaded; boot->registry_loaded stays false and the
 * entry/IR must stay alive for the boot lifetime).  Applies the exact same
 * compatible / requirements / raw IR / caps checks as d2_boot_load*.
 * caps_override == NULL probes raw caps once via d2_caps_process_once only
 * when requirements contain raw bits.  Exposed as the unit-test seam for
 * synthetic consuming raw IRs because the checked-in raw fixture is fake-only
 * (NON_CONSUMING).  On success boot->view = *view, boot->caps is stored when
 * consulted, and boot->pool_ready is true; on failure boot is zeroed.
 */
firc_err_t d2_boot_attach_view(d2_boot_t *boot, const d2_entry_view_t *view,
                               const d2_caps_t *caps_override, firc_strategy_error_t *err);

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
