#ifndef TUNVLESS_DESYNC2_D2_H
#define TUNVLESS_DESYNC2_D2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Shared Desync2 engine constants and result codes (PR-4/5 plan §2.1).
 * This header intentionally contains no socket, policy or JSON code.
 */

/* Child FD number agreed with the supervisor for the inherited snapshot FD. */
#define FIRC_D2_SNAPSHOT_FD 198

#define D2_FLIGHT_MAX ((size_t)64u * 1024u)
#define D2_PLAN_MAX ((size_t)16u * 1024u)
#define D2_STEPS_MAX 256u
#define D2_POOL_BYTES ((size_t)1024u * 1024u)
#define D2_RAW_LEASE_BYTES ((size_t)512u * 1024u)
#define D2_RAW_LEASES 8u
#define D2_RAW_FDS 8u
#define D2_QUANTUM_BYTES ((size_t)32u * 1024u)
#define D2_QUANTUM_FRAMES 16u
#define D2_ADMIT_WAIT_MS 1000u

/*
 * G10 assumptions frozen for PR-4 (documented in d2flight.h/d2engine.h and
 * exercised by tests/d2_flightmatch.c and tests/d2_enginematch.c):
 *   - collection window: 250 ms from the first accepted byte;
 *   - admission/resource wait: <= 1000 ms from the first accepted byte;
 *   - resource wait retry granularity: 50 ms (bounded backoff, no busy loop).
 */
#define D2_COLLECT_TIMEOUT_MS 250u
#define D2_ADMIT_RETRY_MS 50u

/*
 * PR-5 S8 raw attempt send deadline: absolute monotonic bound from the start
 * of raw fixation (d2_repair_prepare success) to completion of raw frames,
 * suffix and send-buffer restore.  Matches the 1000 ms admission bound; raw
 * retry backoff is 10..100 ms (d2raw.h §15), so the attempt performs bounded
 * work and fails local_abort on expiry without blocking or busy-spinning.
 */
#define D2_RAW_ATTEMPT_DEADLINE_MS 1000u

/* Maximum literal prefix bytes stored in a flow plan step (TLS record header). */
#define D2_STEP_LITERAL_MAX 5u

/* Generic status codes for engine/pool/flight entry points. */
enum d2_result {
    D2_OK = 0,
    D2_ERR_INVAL = 1,
    D2_ERR_NOMEM = 2,
    D2_ERR_LIMIT = 3,
    D2_ERR_IO = 4,
    D2_ERR_STATE = 5,
    D2_ERR_PROTO = 6,
    D2_ERR_NOENT = 7
};

/* One-shot terminal outcome of an attempt (ENGINE §7.2/§8.1). */
enum d2_attempt_result {
    D2_RESULT_NONE = 0,
    D2_RESULT_NOT_APPLICABLE = 1,
    D2_RESULT_LOCAL_ERROR_CLEAN = 2,
    D2_RESULT_APPLIED = 3,
    D2_RESULT_LOCAL_ABORT = 4,
    D2_RESULT_TRANSPORT_FAILURE = 5,
    D2_RESULT_CANCELLED = 6
};

/* Active attempt phases (ENGINE §8.1).  Terminal state is carried by result. */
enum d2_phase {
    D2_PHASE_OPEN = 0,
    D2_PHASE_COLLECTING = 1,
    D2_PHASE_PLANNING = 2,
    D2_PHASE_READY_TO_COMMIT = 3,
    D2_PHASE_COMMITTED = 4,
    D2_PHASE_RELAY = 5
};

#endif /* TUNVLESS_DESYNC2_D2_H */
